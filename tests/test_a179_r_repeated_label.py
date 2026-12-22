"""Repeated references are selections, not additional glyphs in the geometry."""

import ast
from dataclasses import asdict
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import schematic_review as sr
from forgepcb.project import digest


_RULE = "SCHEM.GEOM.REPEATED_LABEL"
_A = sr.Box((9000, 2800), (10000, 3200))
_B = sr.Box((27000, 2800), (27500, 3200))


def _fixture():
    # Only the two allowed public page constructors and the literals they use.
    statements = []
    for node in ast.parse(Path(__file__).with_name("test_schematic_review.py").read_bytes()).body:
        if isinstance(node, ast.FunctionDef) and node.name in {"page", "pages"}:
            statements.append(node)
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in {"SHEET", "BOUNDARY"}):
            statements.append(node)
    assert len(statements) == 4
    namespace = {"Sheet": sr.Sheet, "Page": sr.Page, "Box": sr.Box, "Symbol": sr.Symbol, "digest": digest}
    exec(compile(ast.Module(body=statements, type_ignores=[]), "public page fixtures", "exec"), namespace)
    return namespace["SHEET"], namespace["page"], namespace["pages"]


def _input(refs, glyphs):
    sheet, page, pages = _fixture()
    lead = sr.Stroke("lead", (4000, 2000), (7000, 2000))
    area = sr.Region("mcu", "high_pin", ("lead",), (("lead",),), 1000, 5, glyph_ids=refs)
    return sheet, pages(page(wires=(lead,), glyphs=glyphs, regions=(area,)))


class RepeatedLabelSelectionTests(TestCase):
    def checked(self, scene, verdict, rules=(), gap=""):
        sheet, pages = scene
        raw = [asdict(sheet), [asdict(page) for page in pages]]
        report, metrics = sr.geometry(sheet, pages)
        self.assertEqual((report.verdict, report.gap), (verdict, gap))
        self.assertEqual(sorted(f.rule for f in report.findings), sorted(rules))
        self.assertEqual([asdict(sheet), [asdict(page) for page in pages]], raw)
        self.assertEqual(report.input_hash, digest(raw))
        self.assertEqual(metrics, {"logic/mcu": {"style": "high_pin", "excess_lead_nm": 0,
                                                  "crossings": 0, "broken_paths": None}})
        return report

    def test_same_glyph_two_or_three_references_is_still_one_label(self):
        glyphs = (sr.Glyph("a", _A, "FB"),)
        single = self.checked(_input(("a",), glyphs), "PASS")
        for refs in (("a", "a"), ("a", "a", "a")):
            with self.subTest(refs=refs):
                repeated = self.checked(_input(refs, glyphs), "PASS")
                self.assertNotEqual(single.input_hash, repeated.input_hash)
                self.assertEqual(single.output_hash, repeated.output_hash)

    def test_missing_glyph_gap_survives_both_reference_orders(self):
        glyphs = (sr.Glyph("a", _A, "FB"),)
        gap = "logic/mcu:缺区域文字标注"
        original = self.checked(_input(("a", "missing"), glyphs), "UNKNOWN", gap=gap)
        for refs in (("a", "a", "missing"), ("missing", "a", "a")):
            with self.subTest(refs=refs):
                current = self.checked(_input(refs, glyphs), "UNKNOWN", gap=gap)
                self.assertEqual(original.output_hash, current.output_hash)

    def test_two_distinct_glyphs_and_references_preserve_real_finding(self):
        glyphs = (sr.Glyph("a", _A, "FB"), sr.Glyph("b", _B, "FB"))
        baseline = self.checked(_input(("a", "b"), glyphs), "FAIL", (_RULE,))
        for refs, wanted in ((("a", "b", "a", "b"), ("mcu", "a", "b")),
                             (("b", "a", "b", "a"), ("mcu", "b", "a"))):
            with self.subTest(refs=refs):
                # Observe the input to the real normalizer, and pass it through.
                with patch.object(sr, "_finding", wraps=sr._finding) as real:
                    actual = self.checked(_input(refs, glyphs), "FAIL", (_RULE,))
                call, = (c for c in real.call_args_list if c.args[0] == _RULE)
                self.assertEqual(call.args[2], wanted)
                self.assertEqual(actual.findings[0].objects, ("logic/a", "logic/b", "logic/mcu"))
                self.assertEqual(actual.findings[0].observed, "FB")
                self.assertEqual(baseline.output_hash, actual.output_hash)

    def test_equal_coordinates_are_not_a_reason_to_merge_glyphs(self):
        glyphs = (sr.Glyph("a", _A, "FB"), sr.Glyph("b", _A, "FB"))
        report = self.checked(_input(("a", "b", "b"), glyphs), "FAIL", (_RULE, "SCHEM.GEOM.TEXT_OVERLAP"))
        witnesses = {f.rule: f.objects for f in report.findings}
        self.assertEqual(witnesses, {
            _RULE: ("logic/a", "logic/b", "logic/mcu"), "SCHEM.GEOM.TEXT_OVERLAP": ("logic/a", "logic/b"),
        })

    def test_empty_label_keys_do_not_count(self):
        glyphs = (sr.Glyph("a", _A, ""), sr.Glyph("b", _B, ""))
        self.checked(_input(("a", "b", "a", "b"), glyphs), "PASS")

    def test_duplicate_real_glyph_ids_still_rejected(self):
        glyphs = (sr.Glyph("a", _A, "FB"), sr.Glyph("a", _B, "different"))
        with self.assertRaisesRegex(ValueError, "重复对象 ID"):
            sr.geometry(*_input(("a",), glyphs))
