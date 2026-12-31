"""P389: source line for the existing malformed EOF record rejection."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import board


def _row(key, payload, ticket=1, escaped=False):
    head = json.dumps({"type": "LINE", "id": key, "ticket": ticket})
    if escaped:
        head = head.replace("|", "\\u007c")
    return head + "||" + json.dumps(payload) + "|\n"


_DOC = '{"type":"DOCHEAD"}||{"docType":"PCB","uuid":"toy","client":"toy"}|\n'


class EofNativeLineTests(TestCase):
    def setUp(self):
        self.tmp = self.enterContext(TemporaryDirectory())
        self.path = Path(self.tmp) / "only-toy.epcb2"

    def _records(self, text):
        self.path.write_bytes(text.encode("utf-8"))
        return list(board.records(self.path))

    def test_malformed_eof_retains_decoder_and_adds_physical_line(self):
        bad = '{"note":'
        with self.assertRaises(json.JSONDecodeError) as raw:
            json.loads(bad)
        with self.assertRaises(json.JSONDecodeError) as got:
            self._records(_DOC + "\n" + _row("earlier", {"note": "toy"})
                          + "\n" + '{"type":"LINE","id":"final||toy","ticket":1}||' + bad)
        err = got.exception
        self.assertEqual((err.lineno, err.colno, err.pos),
                         (raw.exception.lineno, raw.exception.colno, raw.exception.pos))
        self.assertEqual(err.msg, "\u7b2c 5 \u884c\u672b\u5c3e JSON \u89e3\u7801\u5931\u8d25\uff1a" + raw.exception.msg)
        self.assertNotIn(str(self.path), str(err))

    def test_prior_conflict_stays_first(self):
        text = (_DOC + _row("same", {"note": "one"}) + _row("same", {"note": "two"})
                + '\n{"type":"LINE","id":"last","ticket":1}||{"note":')
        with self.assertRaisesRegex(ValueError, "\u7b2c 3 \u884c\u76f8\u540c\u7248\u672c\u5185\u5bb9\u51b2\u7a81"):
            self._records(text)

    def test_true_complete_eof_and_quoted_separator(self):
        key = 'toy||"\\'
        payload = {"note": "opaque||text"}
        row = _row(key, payload)
        self.assertEqual(self._records(_DOC + "\n" + row[:-2]), [("LINE", key, payload, 3)])
        self.assertEqual(self._records(_DOC + row + _row(key, payload, escaped=True)),
                         [("LINE", key, payload, 2)])

    def test_duplicate_key_is_not_caught_as_jsondecodeerror(self):
        text = _DOC + '{"type":"LINE","id":"toy","ticket":1}||{"opaque":1,"opaque":2}'
        with self.assertRaises(ValueError) as got:
            self._records(text)
        self.assertNotIsInstance(got.exception, json.JSONDecodeError)
        self.assertEqual(str(got.exception), "JSON \u952e\u91cd\u590d\uff1aopaque")

    def test_other_envelope_and_json_failures_unchanged(self):
        header = '{"type":"LINE","id":"toy","ticket":1}||'
        with self.assertRaises(json.JSONDecodeError) as raw:
            json.loads('{"note":')
        with self.assertRaises(json.JSONDecodeError) as got:
            self._records(_DOC + "\n" + header + '{"note":|\n')
        self.assertEqual(str(got.exception), str(raw.exception))
        with self.assertRaisesRegex(ValueError, "\u7b2c 3 \u884c\u672b\u5c3e\u7f3a\u5c11\u5b8c\u6574\u5bf9\u8c61"):
            self._records(_DOC + "\n" + header + '[]')
        with self.assertRaisesRegex(ValueError, "\u7b2c 3 \u884c\u8bb0\u5f55\u4e0d\u5b8c\u6574"):
            self._records(_DOC + "\n" + header + '{}\n')
