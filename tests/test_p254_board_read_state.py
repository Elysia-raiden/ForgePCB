"""Local read diagnostics over prebuilt synthetic byte buffers only."""
from dataclasses import asdict
import io
import json
import unittest

from forgepcb.board_read_client import BoardReadClient, BoardClientProtocolError, BoardClientStateError


class Recording(io.BytesIO):
    def close(self):
        if not self.closed:
            self.retained = self.getvalue()
        super().close()

    def written(self):
        return self.retained if self.closed else self.getvalue()


def memory(*rows):
    request = Recording()
    response = io.BytesIO(b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in rows))
    return BoardReadClient(request, response), request, response


class BoardReadStateTests(unittest.TestCase):
    def local_message(self, client, request, response, expected, closed):
        before = request.written()
        with self.assertRaises(BoardClientStateError) as failure:
            client.read()
        self.assertEqual(str(failure.exception), expected)
        self.assertEqual(request.written(), before)
        self.assertEqual((request.closed, response.closed), (closed, closed))

    def test_eof_and_never_observed_have_different_messages(self):
        fresh, request, response = memory()
        self.local_message(fresh, request, response, "board channel has no registration", False)
        self.assertEqual(request.written(), b"")
        fresh.disconnect()

        eof, request, response = memory()
        with self.assertRaisesRegex(BoardClientProtocolError, "response stream ended before a reply"):
            eof.observe()
        self.local_message(eof, request, response, "board channel is closed", True)
        self.assertEqual(request.written(), b'{"op":"observe"}\n')

    def test_remote_invalidation_only_forgets_registration(self):
        for status in ("ERROR", "STALE"):
            with self.subTest(status=status):
                key = "b" * 32
                invalidation = ({"status": "ERROR", "reason": "invalid_request_or_unavailable_input"}
                                if status == "ERROR" else {"status": "STALE"})
                client, request, response = memory(
                    {"status": "REGISTERED", "observation_id": key},
                    invalidation, {"status": "CLOSED"})
                self.assertEqual(client.observe().status, "REGISTERED")
                self.assertEqual(client.read().status, status)
                self.local_message(client, request, response, "board channel has no registration", False)
                self.assertEqual(client.close().status, "CLOSED")
                self.local_message(client, request, response, "board channel is closed", True)
                self.assertEqual([json.loads(line)["op"] for line in request.written().splitlines()],
                                 ["observe", "board-observation", "close"])

    def test_explicit_close_error_is_not_acknowledgment(self):
        client, request, response = memory({"status": "ERROR",
                                            "reason": "invalid_request_or_unavailable_input"})
        result = client.close()
        self.assertEqual((result.status, result.census), ("ERROR", None))
        self.local_message(client, request, response, "board channel is closed", True)
        self.assertEqual(request.written(), b'{"op":"close"}\n')
