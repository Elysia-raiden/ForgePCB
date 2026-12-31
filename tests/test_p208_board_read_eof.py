"""Pure in-memory EOF and explicit upstream rejection boundaries."""
import io
import json
import unittest

from forgepcb.board_read_client import (
    BoardReadClient, BoardClientProtocolError, BoardClientStateError,
)


_KEY = "c7" * 16
_OTHER = "d9" * 16
_REG = dict(status="REGISTERED", observation_id=_KEY)
_NEW = dict(status="REGISTERED", observation_id=_OTHER)
_ERROR = dict(status="ERROR", reason="invalid_request_or_unavailable_input")
_STALE = dict(status="STALE")
_CLOSED = dict(status="CLOSED")
_REF = dict(status="REFERENCE_ONLY", scope="retained_board_census",
            board="p208-board", pcb="p208-pcb", pages=2, covered=12,
            rows=19, transferred=13, excluded=1, repeated_uids=0,
            attribution="UNVERIFIED", connectivity="UNVERIFIED",
            engineering_approval=False, authorizes_write=False, authorizes_release=False)
_GENERIC = "invalid board host response or broken pipe"
_EOF = _GENERIC + ": response stream ended before a reply"


class _Requests(io.BytesIO):
    def close(self):
        if not self.closed:
            self.final = self.getvalue()
        super().close()


class _Fault(io.BytesIO):
    def readline(self, *args):
        if self.tell() == len(self.getvalue()):
            raise OSError("not-for-display")
        return super().readline(*args)


def _client(*rows, fault=False):
    outgoing = _Requests()
    data = b"".join(x if type(x) is bytes else json.dumps(x).encode() + b"\n" for x in rows)
    incoming = (_Fault if fault else io.BytesIO)(data)
    return BoardReadClient(outgoing, incoming), outgoing, incoming


class BoardReadEofTests(unittest.TestCase):
    def _prior(self, c):
        self.assertEqual(c.observe().status, "REGISTERED")
        previous = c.read()
        self.assertEqual(previous.status, "REFERENCE_ONLY")
        self.assertEqual(previous.census.attribution, "UNVERIFIED")
        return previous

    def _wire(self, streams, expected):
        c, out, incoming = streams
        self.assertTrue(out.closed and incoming.closed)
        self.assertEqual([json.loads(line) for line in out.final.splitlines()], expected)
        for op in (c.read, c.observe, c.close):
            with self.assertRaises(BoardClientStateError):
                op()
        self.assertEqual([json.loads(line) for line in out.final.splitlines()], expected)

    def test_eof_on_read_or_close_after_complete_response(self):
        for op, outgoing in (("read", dict(op="board-observation", observation_id=_KEY)),
                             ("close", dict(op="close"))):
            with self.subTest(op=op):
                streams = _client(_REG, _REF)
                c = streams[0]
                previous = self._prior(c)
                with self.assertRaises(BoardClientProtocolError) as caught:
                    getattr(c, op)()
                self.assertEqual(caught.exception.args, (_EOF,))
                self.assertEqual(previous.census.pages, 2)
                self._wire(streams, [dict(op="observe"), dict(op="board-observation", observation_id=_KEY), outgoing])

    def test_explicit_error_and_stale_are_not_eof(self):
        for row in (_ERROR, _STALE):
            with self.subTest(status=row["status"]):
                streams = _client(_REG, _REF, row, _NEW, _REF, _CLOSED)
                c = streams[0]
                previous = self._prior(c)
                refusal = c.read()
                self.assertEqual(refusal.status, row["status"])
                self.assertEqual(refusal.reason, row.get("reason"))
                with self.assertRaises(BoardClientStateError):
                    c.read()
                self.assertEqual(c.observe().status, "REGISTERED")
                self.assertEqual(c.read(), previous)
                self.assertEqual(c.close().status, "CLOSED")
                self._wire(streams, [dict(op="observe"), dict(op="board-observation", observation_id=_KEY),
                                     dict(op="board-observation", observation_id=_KEY), dict(op="observe"),
                                     dict(op="board-observation", observation_id=_OTHER), dict(op="close")])

    def test_nonempty_truncation_and_io_error_keep_old_diagnostic(self):
        for frame, fault in ((b'{"status":"STALE","private":"not-for-display"}', False), (None, True)):
            with self.subTest(fault=fault):
                rows = (_REG, _REF) if fault else (_REG, _REF, frame)
                streams = _client(*rows, fault=fault)
                c = streams[0]
                self._prior(c)
                with self.assertRaises(BoardClientProtocolError) as caught:
                    c.read()
                self.assertEqual(caught.exception.args, (_GENERIC,))
                self._wire(streams, [dict(op="observe"), dict(op="board-observation", observation_id=_KEY),
                                     dict(op="board-observation", observation_id=_KEY)])

    def test_two_reads_and_normal_or_explicit_error_close(self):
        for close in (_CLOSED, _ERROR):
            with self.subTest(status=close["status"]):
                streams = _client(_REG, _REF, _REF, close)
                c = streams[0]
                previous = self._prior(c)
                self.assertEqual(c.read(), previous)
                self.assertEqual(c.close().status, close["status"])
                self._wire(streams, [dict(op="observe"), dict(op="board-observation", observation_id=_KEY),
                                     dict(op="board-observation", observation_id=_KEY), dict(op="close")])
