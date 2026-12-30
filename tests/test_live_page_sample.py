"""Portable contracts for observation-only veto, using no editor or workspace files."""
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb.live_page_sample import PageSample, observed_change, sample


A_PAGE = "0" * 31 + "a"
B_PAGE = "0" * 31 + "b"
TEXT = "电源\n3.3V"


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def frame(kind, data, **attrs):
    return encode({"type": kind, **attrs}) + b"||" + encode(data) + b"|\n"


def page_bytes(*, page=A_PAGE, value=TEXT, header=None, meta=None,
               include_target=True, extras=(), variant="anchor"):
    doc = frame("DOCHEAD", dict(docType="SCH_PAGE", uuid=page, version="historic-1", updateTime=100,
                               editVersion="4.1.140") | (meta or {}), **({"ticket": 8} | (header or {})))
    target = frame("TEXT", {"value": value}, id="e492", ticket=10) if include_target else b""
    other = frame("TEXT", {"value": variant}, id="e999", ticket=11)
    return doc + target + other + b"".join(extras)


def take(raw=None, *, page=A_PAGE, target="e492", text=TEXT):
    return sample(page_bytes() if raw is None else raw, page=page, target=target, text=text)


class LiveSampleTests(unittest.TestCase):
    def test_complete_capture_baseline_is_observation_only(self):
        raw = page_bytes()
        a, b = take(raw), take(raw)
        self.assertEqual(a, b)
        self.assertEqual((a.page, a.target, a.capture_digest), (A_PAGE, "e492", sha256(raw).hexdigest()))
        self.assertIs(type(a), PageSample)
        self.assertFalse(observed_change(a, (b,)))  # only equal observed samples
        self.assertFalse(hasattr(a, "authorizes"))
        self.assertFalse(hasattr(a, "source_revision"))

    def test_empty_or_missing_observation_always_vetoes(self):
        for no_source in (b"", None, bytearray(b"x")):
            with self.subTest(source=no_source), self.assertRaisesRegex(ValueError, "^invalid page sample$"):
                take(no_source) if no_source is not None else sample(None, page=A_PAGE, target="e492", text=TEXT)
        a = take()
        for baseline, rest in ((None, (a,)), (a, None), (a, ()), (a, [a]), (a, (a, None))):
            with self.subTest(baseline=baseline, rest=rest):
                self.assertTrue(observed_change(baseline, rest))

    def test_same_target_and_value_from_different_page_is_not_substituted(self):
        wrong = page_bytes(page=B_PAGE)
        with self.assertRaisesRegex(ValueError, "^page mismatch$"):
            take(wrong)
        other_page = take(wrong, page=B_PAGE)
        self.assertTrue(observed_change(take(), (other_page,)))
        other_target = take(target="e999", text="anchor")
        self.assertTrue(observed_change(take(), (other_target,)))

    def test_floating_focus_is_not_measured_or_authorized_by_this_api(self):
        raw = page_bytes()
        with self.assertRaises(TypeError):
            sample(raw, page=A_PAGE, target="e492", text=TEXT, active_page=B_PAGE)
        # Producer-owned focus observation is missing here. Giving the function
        # the same A bytes again can only report equality of those bytes.
        off_path_focus = B_PAGE
        self.assertNotEqual(off_path_focus, A_PAGE)
        self.assertFalse(observed_change(take(raw), (take(raw),)))

    def test_only_dochead_version_and_update_time_are_digest_noise(self):
        a = take()
        metadata_noise = take(page_bytes(meta={"version": "other", "updateTime": 999}))
        self.assertNotEqual(a.capture_digest, metadata_noise.capture_digest)
        self.assertEqual(a.body_digest, metadata_noise.body_digest)
        self.assertFalse(observed_change(a, (metadata_noise,)))
        for newer in (take(page_bytes(meta={"editVersion": "other"})), take(page_bytes(header={"ticket": 9})),
                      take(page_bytes(variant="new non-target content"))):
            self.assertTrue(observed_change(a, (newer,)))

    def test_visible_aba_is_detected_but_hidden_aba_is_not(self):
        a = take()
        b = take(page_bytes(value="temporary"), text="temporary")
        end = take()
        self.assertEqual(a, end)
        self.assertTrue(observed_change(a, (b, end)))
        self.assertFalse(observed_change(a, (end,)))

    def test_repeated_target_or_document_always_rejected(self):
        for extra, reason in (
            (frame("TEXT", {"value": TEXT}, id="e492"), "text mismatch"),
            (frame("META", {"value": TEXT}, id="e492"), "text mismatch"),
            (frame("DOCHEAD", {"docType": "SCH_PAGE", "uuid": A_PAGE}), "ambiguous page"),
            (frame("DELETE_DOC", {"uuid": A_PAGE}), "ambiguous page"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                take(page_bytes(extras=(extra,)))

    def test_unrelated_repeats_are_content_not_global_identity_proof(self):
        duplicate_other = page_bytes(extras=(frame("TEXT", {"value": "anchor"}, id="e999", ticket=11),))
        again = take(duplicate_other)
        self.assertTrue(observed_change(take(), (again,)))
        self.assertFalse(observed_change(again, (take(duplicate_other),)))

    def test_incomplete_or_malformed_target_is_not_an_empty_text(self):
        incomplete = page_bytes(include_target=False)
        with self.assertRaisesRegex(ValueError, "^missing observed text$"):
            take(incomplete)
        for extra, reason in (
            (frame("TEXT", {}, id="e492"), "text mismatch"),
            (frame("TEXT", {"value": None}, id="e492"), "text mismatch"),
            (frame("TEXT", {"value": TEXT}, id="e492", pend=False), "unexpected page header"),
            (b'{"type":"TEXT","id":"e492"}||{"value":"a","value":"b"}|\n', "JSON 键重复"),
            (b'{"type":"TEXT","id":"e492"}||{"value":"unfinished"}\n', "incomplete page record"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                take(incomplete + extra)
        with self.assertRaisesRegex(ValueError, "text mismatch"):
            take(text="not the same read value")
        with self.assertRaisesRegex(ValueError, "invalid page sample"):
            take(target=" ")
        self.assertEqual(take(page_bytes(value=""), text="").target, "e492")
