"""Portable R2 contract additions only; the R1 test file is not forked."""
from hashlib import sha256
import json
import unittest

from forgepcb.live_page_sample import observed_change, sample


PAGE = "6" * 32


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def head(*, client="display-instance-1", version="1", time=1, attrs=None):
    return (encode({"type": "DOCHEAD", "ticket": 0} | (attrs or {})) + b"||" +
            encode(dict(docType="SCH_PAGE", uuid=PAGE, client=client, version=version, updateTime=time)) + b"|\n")


def record(*, pipe=False, newline=False, ticket=9, header_client=None, body_client=None):
    header = {"type": "TEXT", "ticket": ticket, "id": "e492"}
    body = {"value": "电源"}
    if header_client is not None:
        header["client"] = header_client
    if body_client is not None:
        body["client"] = body_client
    return encode(header) + b"||" + encode(body) + (b"|" if pipe else b"") + (b"\n" if newline else b"")


def take(data):
    return sample(data, page=PAGE, target="e492", text="电源")


class R2Tests(unittest.TestCase):
    def test_raw_complete_final_target_without_delimiter(self):
        raw = head() + record()
        self.assertTrue(raw.endswith(b"}"))
        seen = take(raw)
        self.assertEqual(seen.capture_digest, sha256(raw).hexdigest())
        self.assertFalse(observed_change(seen, (take(raw),)))
        # Current implementation allows only physical EOF without a framing pipe.
        with self.assertRaisesRegex(ValueError, "^incomplete page record$"):
            take(raw + b"\n")
        with self.assertRaisesRegex(ValueError, "^incomplete page record$"):
            take(raw + b"\n" + record(pipe=True))

    def test_invalid_final_rows_do_not_get_a_waiver(self):
        raw = head() + record()
        with self.assertRaisesRegex(ValueError, "^incomplete page record$"):
            take(raw[:-1])
        with self.assertRaises(json.JSONDecodeError):
            take(raw[:-1] + b",}")
        with self.assertRaisesRegex(ValueError, "JSON 键重复"):
            take(raw[:-1] + encode({"value": "another reading"}).replace(b"{", b",", 1))
        with self.assertRaisesRegex(ValueError, "^text mismatch$"):
            take(raw.replace(encode({"value": "电源"}), encode({"wrongKey": "电源"})))

    def test_only_dochead_body_client_and_timestamps_are_ignored(self):
        a = take(head() + record())
        for new_head in (head(client="different-client"), head(version="9", time=9),
                         head(client="regenerated", version="9", time=9)):
            b = take(new_head + record())
            self.assertNotEqual(a.capture_digest, b.capture_digest)
            self.assertEqual(a.body_digest, b.body_digest)
            self.assertFalse(observed_change(a, (b,)))
        for attrs in ({"client": "header-client"}, {"ticket": 1}):
            self.assertTrue(observed_change(a, (take(head(attrs=attrs) + record()),)))

    def test_non_dochead_header_client_body_client_and_ticket_veto(self):
        a = take(head() + record())
        for changed in (record(header_client="still changes"), record(body_client="also changes"), record(ticket=10)):
            b = take(head() + changed)
            self.assertNotEqual(a.body_digest, b.body_digest)
            self.assertTrue(observed_change(a, (b,)))

    def test_a_a_b_a_retains_changed_sample_not_just_latest_sample(self):
        a = take(head() + record())
        a_observed_again = take(head(client="fresh metadata") + record())
        b = take(head() + record(ticket=10))
        a_at_end = take(head() + record())
        self.assertFalse(observed_change(a, (a_observed_again, a_at_end)))
        self.assertTrue(observed_change(a, (a, a_observed_again, b, a_at_end)))
        self.assertFalse(hasattr(a_at_end, "revision"))
        self.assertFalse(hasattr(a_at_end, "authorization"))
