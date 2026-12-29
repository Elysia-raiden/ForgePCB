"""Synthetic only; use python -I -B -X utf8 test_saved_font_projection.py."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import saved_font_projection as target

TEXT, FACE = "synthetic-text-private", "synthetic-face-private"
GLYPH = {"width": 5, "height": 4, "path": [[0, 0, "L", 3, 2, 0, 0]]}


def js(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True)


def row(head, body):
    return (js(head) + "||" + (js(body) if body is not None else "") + "|\n").encode()


def doc(kind, uid=None, **body):
    return row({"type": "DOCHEAD"}, dict(docType=kind, uuid=uid or kind, **body))


FONT = doc("FONT", editVersion="4.1.128")
PCB = doc("PCB", "board-a")


def font(size="2.5", *, name=TEXT, face=FACE, glyph=GLYPH, suffix=(10, 0, 0, 0, 0), **head):
    key = js([name, face, "__SIZE__", *suffix]).replace('"__SIZE__"', size)
    return row(dict(type="FONT", id=key, ticket=1) | head, glyph)


def string(uid="label", **body):
    return row(dict(type="STRING", id=uid, ticket=1),
               dict(text=TEXT, fontFamily=FACE, fontSize=25, expansion=0,
                    bold=False, italic=False, mirror=False, reverse=False) | body)


def sample(fonts=None, strings=None):
    return FONT + (font() if fonts is None else fonts) + PCB + (string() if strings is None else strings)


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


class SavedFontProjectionTests(unittest.TestCase):
    def run_one(self, raw, **kwargs):
        got = target.diagnose_saved_font(raw, **kwargs)
        self.assertEqual(got["string_rows_parsed"], 1)
        return got, got["observations"][0]

    def test_exact_key_is_candidate_only_and_data_not_exposed(self):
        raw = sample()
        got, clue = self.run_one(raw)
        self.assertEqual(clue, {"string_line": 4, "font_line": 2, "status": "candidate_only"})
        output = js(got)
        for hidden in (TEXT, FACE, "board-a", "width", "path", "ticket", "glyph"):
            self.assertNotIn(hidden, output)

    def test_missing_text_and_family_are_not_fuzzy_matched(self):
        for kwargs in ({"text": TEXT + " "}, {"fontFamily": FACE.upper()}):
            with self.subTest(kwargs=kwargs):
                _, clue = self.run_one(sample(strings=string(**kwargs)))
                self.assertEqual(clue, {"string_line": 4, "status": "key_missing"})

    def test_other_sizes_are_not_borrowed(self):
        _, clue = self.run_one(sample(fonts=font("2.499")))
        self.assertEqual(clue["status"], "different_cached_size")
        self.assertNotIn("font_line", clue)

    def test_strict_window_endpoints_are_excluded(self):
        for size in ("2.4999999999", "2.5000000001"):
            with self.subTest(size=size):
                _, clue = self.run_one(sample(fonts=font(size)))
                self.assertEqual(clue["status"], "different_cached_size")

    def test_distinct_keys_in_same_window_ambiguous(self):
        _, clue = self.run_one(sample(fonts=font("2.499999999999") + font("2.5")))
        self.assertEqual(clue, {"string_line": 5, "status": "ambiguous_size_window",
                                "candidate_lines": [2, 3], "matching_key_count": 2})

    def test_duplicate_numeric_equivalent_keys_not_first_or_last_wins(self):
        for size in ("2.5", "2.500"):
            with self.subTest(size=size):
                got, clue = self.run_one(sample(fonts=font() + font(size)))
                self.assertEqual(got["duplicate_font_key_count"], 1)
                self.assertEqual(clue["status"], "duplicate_full_key")
                self.assertEqual(clue["candidate_lines"], [2, 3])
                self.assertNotIn("font_line", clue)

    def test_duplicate_rows_limit_locator_list(self):
        _, clue = self.run_one(sample(fonts=font() * 40))
        self.assertEqual(clue["candidate_lines"], [2, 3, 4, 5])

    def test_cross_source_same_key_conflict_and_equal_bytes_never_provenance(self):
        raw = sample()
        changed = sample(fonts=font(glyph=GLYPH | {"width": 6}))
        for ref, state in ((changed, "same_key_payload_conflict"),
                           (b"\n" + raw, "payload_equal_source_unverified"),
                           (raw, "same_input_bytes_not_independent")):
            with self.subTest(state=state):
                _, clue = self.run_one(raw, reference=ref, reference_sha256=pin(ref))
                self.assertEqual(clue["status"], state)

    def test_reference_absent_pin_bad_pin_and_invalid_profile_not_used(self):
        raw = sample()
        different = raw + b"\n"
        malformed = raw + doc("UNREVIEWED")
        for ref, anchored, reason in ((different, None, "missing_or_invalid_reference_pin"),
                                      (different, pin(raw), "reference_pin_mismatch"),
                                      (malformed, pin(malformed), "unsupported_document")):
            with self.subTest(reason=reason):
                got, clue = self.run_one(raw, reference=ref, reference_sha256=anchored)
                self.assertEqual(got["reference_fault_counts"], {reason: 1})
                self.assertEqual(clue["status"], "reference_unverified")
                self.assertNotIn("reference_font_line", clue)

    def test_reference_exact_key_cannot_borrow_near_or_duplicate(self):
        for ref, state in ((sample(fonts=font("2.500000000001")), "key_missing_from_reference"),
                           (sample(fonts=font() + font()), "duplicate_reference_key")):
            with self.subTest(state=state):
                _, clue = self.run_one(sample(), reference=ref, reference_sha256=pin(ref))
                self.assertEqual(clue["status"], state)

    def test_font_record_in_other_domain_and_extra_doc_never_overlay(self):
        raw = sample()
        for extra, reason in ((font(), "font_record_out_of_scope"),
                              (FONT + font(), "multiple_font_documents"),
                              (PCB + string(), "multiple_pcb_documents"),
                              (doc("UNREVIEWED") + font(), "unsupported_document")):
            with self.subTest(reason=reason):
                got, clue = self.run_one(raw + extra)
                self.assertIn(reason, got["candidate_fault_counts"])
                self.assertEqual(got["scope"], "unverified")
                self.assertEqual(clue["status"], "scope_unverified")
                self.assertNotIn("font_line", clue)

    def test_string_in_library_not_board_string_even_with_same_id(self):
        extra = doc("SYMBOL", "library") + string()
        got, clue = self.run_one(extra + sample())
        self.assertEqual(got["scope"], "observed_profile_only")
        self.assertEqual(clue["string_line"], 6)

    def test_tombstone_bad_payload_ticket_or_font_profile_fails_scope(self):
        for rows, reason in ((font(glyph=None), "unsupported_font_tombstone"),
                             (font(glyph=GLYPH | {"secret": 1}), "unsupported_font_payload_shape"),
                             (font(ticket=2), "unsupported_font_header"),
                             (font(glyph=GLYPH | {"width": True}), "unsupported_font_payload_shape"),
                             (font().replace(b'"width":5', b'"width":5,"width":4'),
                              "duplicate_json_member")):
            with self.subTest(reason=reason):
                got, clue = self.run_one(sample(fonts=rows))
                self.assertEqual(got["candidate_fault_counts"], {reason: 1})
                self.assertEqual(clue["status"], "scope_unverified")
        bad = doc("FONT", editVersion="not-pinned-profile") + font() + PCB + string()
        self.assertIn("unsupported_font_document_profile",
                      target.diagnose_saved_font(bad)["candidate_fault_counts"])

    def test_string_style_and_historical_rows_are_not_resolved(self):
        _, clue = self.run_one(sample(strings=string(mirror=True)))
        self.assertEqual(clue["status"], "outside_observed_string_profile")
        known = sample()
        for extra, reason in ((string(), "multiple_string_rows_for_identity"),
                              (row(dict(type="STRING", id="label", ticket=2), None),
                               "unsupported_string_tombstone"),
                              (row(dict(type="LINE", id="label", ticket=3), {"irrelevant": True}),
                               "string_key_cross_kind")):
            with self.subTest(reason=reason):
                got, clue = self.run_one(known + extra)
                self.assertIn(reason, got["candidate_fault_counts"])
                self.assertEqual(clue["status"], "scope_unverified")

    def test_plain_and_reverse_same_text_family_size_use_distinct_keys(self):
        inverted = font(suffix=(10, 0, 0, 1, 0))
        raw = sample(fonts=font() + inverted, strings=string("normal") + string("reverse", reverse=True))
        got = target.diagnose_saved_font(raw)
        self.assertEqual(got["association_counts"], {"candidate_only": 2})
        self.assertEqual([(x["string_line"], x["font_line"]) for x in got["observations"]], [(5, 2), (6, 3)])

    def test_reverse_does_not_borrow_an_opposite_key_in_either_direction(self):
        inverted = font(suffix=(10, 0, 0, 1, 0))
        for key, reverse in ((font(), True), (inverted, False)):
            with self.subTest(reverse=reverse):
                _, clue = self.run_one(sample(fonts=key, strings=string(reverse=reverse)))
                self.assertEqual(clue, {"string_line": 4, "status": "different_cached_reverse"})

    def test_same_reverse_key_duplicates_or_near_sizes_are_unresolved(self):
        rev = (10, 0, 0, 1, 0)
        for alternative, expected in ((font(suffix=rev), "duplicate_full_key"),
                                      (font("2.500000000001", suffix=rev), "ambiguous_size_window")):
            with self.subTest(expected=expected):
                _, clue = self.run_one(sample(fonts=font()+font(suffix=rev)+alternative,
                                              strings=string(reverse=True)))
                self.assertEqual(clue["status"], expected)
                self.assertEqual(clue["candidate_lines"], [3, 4])
                self.assertNotIn("font_line", clue)

    def test_unproved_style_profiles_are_bounded_and_do_not_index(self):
        for suffix in ((8, 0, 0, 1, 0), (10, 1, 0, 1, 0), (10, 0, 1, 1, 0),
                       (10, 0, 0, 2, 0), (10, 0, 0, 1, 1), (10, 0, 0, 1, -2)):
            with self.subTest(suffix=suffix):
                raw = sample(fonts=font(suffix=(10,0,0,1,0))+font(suffix=suffix),
                             strings=string(reverse=True))
                got = target.diagnose_saved_font(raw, max_rows=1)
                self.assertEqual(got["scope"], "unverified")
                self.assertEqual(got["candidate_fault_counts"], {"unsupported_font_key_profile": 1})
                self.assertEqual(got["faults"], [{"source":"candidate","line":3,"reason":"unsupported_font_key_profile"}])
                self.assertEqual(got["association_counts"], {"scope_unverified": 1})
                self.assertEqual(got["observations"], [])
                self.assertEqual(got["observation_rows_omitted"], 1)

    def test_reverse_does_not_enable_other_string_styles_or_coerce_types(self):
        inverted = font(suffix=(10, 0, 0, 1, 0))
        for changes in ({"reverse": 1}, {"reverse": True, "mirror": True}, {"reverse": True, "bold": True},
                        {"reverse": True, "italic": True}, {"reverse": True, "expansion": 1}):
            with self.subTest(changes=changes):
                _, clue = self.run_one(sample(fonts=inverted, strings=string(**changes)))
                self.assertEqual(clue, {"string_line": 4, "status": "outside_observed_string_profile"})
        malformed = sample(fonts=font(suffix=(10, 0, 0, True, 0)), strings=string(reverse=True))
        got, _ = self.run_one(malformed)
        self.assertEqual(got["candidate_fault_counts"], {"unsupported_font_key": 1})

    def test_pinned_reference_uses_the_exact_reverse_key_and_payload(self):
        rev = (10,0,0,1,0)
        raw = sample(fonts=font(suffix=rev), strings=string(reverse=True))
        plain = sample(fonts=font(), strings=string())
        opposite, clue = self.run_one(raw, reference=plain, reference_sha256=pin(plain))
        self.assertEqual(clue["status"], "key_missing_from_reference")
        self.assertNotIn("reference_font_line", clue)
        changed = sample(fonts=font(suffix=rev,glyph=GLYPH | {"width":6}), strings=string(reverse=True))
        _, clue = self.run_one(raw, reference=changed, reference_sha256=pin(changed))
        self.assertEqual(clue["status"], "same_key_payload_conflict")

    def test_bom_and_crlf_retain_physical_lines(self):
        raw = b"\xef\xbb\xbf" + sample().replace(b"\n", b"\r\n")
        _, clue = self.run_one(raw)
        self.assertEqual((clue["string_line"], clue["font_line"]), (4, 2))
        _, clue = self.run_one(sample()[:-2])
        self.assertEqual(clue["status"], "candidate_only")

    def test_invalid_bytes_and_truncation_are_redacted(self):
        for extra in (b"\xff", b'{"type":"STRING"'):
            with self.subTest(extra=extra):
                got, clue = self.run_one(sample() + extra)
                self.assertEqual(sum(got["candidate_fault_counts"].values()), 1)
                self.assertEqual(clue["status"], "scope_unverified")
                self.assertEqual(got["faults"][0]["line"], 5)

    def test_output_budget_shared_without_cutting_counts(self):
        raw = sample(strings=b"".join(string(str(n)) for n in range(75)))
        got = target.diagnose_saved_font(raw, max_rows=3)
        self.assertEqual(got["association_counts"], {"candidate_only": 75})
        self.assertEqual(len(got["observations"]), 3)
        self.assertEqual(got["observation_rows_omitted"], 72)
        got = target.diagnose_saved_font(raw + b"broken\n" * 4, max_rows=3)
        self.assertEqual(len(got["faults"]), 3)
        self.assertEqual(got["fault_rows_omitted"], 1)
        self.assertEqual(got["observations"], [])
        self.assertEqual(got["association_counts"], {"scope_unverified": 75})
        got = target.diagnose_saved_font(raw, max_rows=0)
        self.assertEqual(got["association_counts"], {"candidate_only": 75})
        self.assertEqual(got["observations"], [])

    def test_explicit_bytes_and_bounded_scan(self):
        for invalid in (Path("board.epcb2"), bytearray(sample())):
            with self.subTest(invalid=type(invalid)):
                with self.assertRaises(TypeError):
                    target.diagnose_saved_font(invalid)
        with self.assertRaises(ValueError):
            target.diagnose_saved_font(sample(), max_rows=33)
        with patch.object(target, "_MAX_BYTES", 1):
            self.assertEqual(target.diagnose_saved_font(sample())["candidate_fault_counts"],
                             {"byte_limit": 1})
        with patch.object(target, "_MAX_LINES", 2):
            self.assertIn("line_count_limit", target.diagnose_saved_font(sample())["candidate_fault_counts"])
        with patch.object(target, "_MAX_LINE", 20):
            self.assertIn("line_size_limit", target.diagnose_saved_font(sample())["candidate_fault_counts"])
        with patch.object(target, "_MAX_TARGET_ROWS", 1):
            self.assertIn("font_record_limit",
                          target.diagnose_saved_font(sample(fonts=font() * 2))["candidate_fault_counts"])
            self.assertIn("string_record_limit",
                          target.diagnose_saved_font(sample(strings=string() + string("next")))["candidate_fault_counts"])


    def test_unindexed_object_syntax_is_not_ignored(self):
        header = {"type": "LINE", "id": "unrelated", "ticket": 1}
        good = row(header, {"payload": 1})
        bad = good[:-3] + b"|\n"
        raw = sample()
        self.assertEqual(self.run_one(raw + good)[1]["status"], "candidate_only")
        for damaged in (raw + bad, doc("SYMBOL", "lib") + bad + raw):
            with self.subTest(scope=damaged.startswith(b'{"type":"DOCHEAD"}||{"docType":"SYMBOL"')):
                got, clue = self.run_one(damaged)
                self.assertEqual(got["candidate_fault_counts"], {"invalid_utf8_or_json": 1})
                self.assertEqual(clue["status"], "scope_unverified")
                ref, clue = self.run_one(raw, reference=damaged, reference_sha256=pin(damaged))
                self.assertEqual(ref["reference_fault_counts"], {"invalid_utf8_or_json": 1})
                self.assertEqual(clue["status"], "reference_unverified")
                self.assertNotIn("reference_font_line", clue)

    def test_non_target_tombstone_remains_unindexed(self):
        extra = row({"type": "LINE", "id": "unrelated", "ticket": 1}, None)
        _, clue = self.run_one(sample() + extra)
        self.assertEqual(clue["status"], "candidate_only")

    def test_equivalent_native_array_keys_share_identity(self):
        canonical = '["STRING","label"]'
        alias = '[ "STRING" , "label" ]'
        raw = sample(strings=string(canonical))
        self.assertEqual(self.run_one(raw)[1]["status"], "candidate_only")
        for collision, reason in (
            (string(alias), "multiple_string_rows_for_identity"),
            (row({"type": "LINE", "id": alias, "ticket": 2}, {"x": 1}), "string_key_cross_kind"),
        ):
            got, clue = self.run_one(raw + collision)
            self.assertEqual(got["candidate_fault_counts"], {reason: 1})
            self.assertEqual(clue["status"], "scope_unverified")
            self.assertNotIn("font_line", clue)

    def test_record_delimiter_inside_quoted_key_is_text(self):
        text = 'a||b "quote" \\ literal'
        raw = sample(fonts=font(name=text), strings=string("label||key", text=text))
        _, clue = self.run_one(raw)
        self.assertEqual(clue, {"string_line": 4, "font_line": 2, "status": "candidate_only"})

    def test_real_terminating_object_required_even_at_eof(self):
        raw = sample() + row({"type": "LINE", "id": "unrelated", "ticket": 1}, {"x": 1})
        _, control = self.run_one(raw[:-2])
        self.assertEqual(control["status"], "candidate_only")
        got, damaged = self.run_one((raw[:-3] + b"|").rstrip(b"\n"))
        self.assertEqual(got["candidate_fault_counts"], {"invalid_utf8_or_json": 1})
        self.assertEqual(damaged["status"], "scope_unverified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
