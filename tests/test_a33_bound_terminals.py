"""Declared two-page template on the existing public saved Coupon, never a reopen."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import emit, project, terminals
import test_schematic_readability_flow as public


class BoundTerminalTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.endpoints = terminals.expected(public.CIRCUIT, public.TIPS)
        # The original Coupon PLAN independently declares path + members but
        # no native UUID, saved UID/channel or folder entry.
        self.bindings = tuple(terminals.PageBinding(p.sheet, p.path, None, tuple(b.ref for b in p.bindings))
                              for p in public.PLAN.pages)

    def read(self, fixture, *, reverse=False, **options):
        return terminals.read_bound_pages(fixture.paths[::-1] if reverse else fixture.paths, root=fixture.root,
                                          bindings=options.pop("bindings", self.bindings), **options)

    def test_real_coupon_two_orders_share_literal_rows_and_legacy_stays_available(self):
        coupon = public.Coupon(self.root, "rev-a")
        original = coupon.state()
        want = {"status": "PASS", "ends": 6, "nets": 3, "sheets": 2}
        actual = []
        for order in (coupon.paths, coupon.paths[::-1]):
            actual.append(terminals.read_bound_pages(order, root=coupon.root, bindings=self.bindings))
            self.assertEqual(terminals.verify_bound_pages(actual[-1], self.endpoints), want)
            self.assertEqual(terminals.saved_bound(order, self.endpoints, root=coupon.root, bindings=self.bindings), want)
            self.assertEqual(terminals.saved(order, self.endpoints), want)
        self.assertEqual(actual[0], actual[1])
        self.assertEqual([p.binding_basis for p in actual[0]], ["declared_path_and_members"] * 2)
        self.assertEqual([(p.sheet, p.path, p.uuid) for p in actual[0]],
                         [(1, public.PATHS[0], "page-1"), (2, public.PATHS[1], "page-2")])
        self.assertEqual([(p.sheet, r.id, r.line) for p in actual[0] for r in p.rows if r.id == "line-FB"],
                         [(1, "line-FB", 15), (2, "line-FB", 15)])
        self.assertEqual(coupon.state(), original)

    def test_saved_broken_feedback_points_to_same_actual_second_page_row_both_orders(self):
        coupon = public.Coupon(self.root, "only-return-page-split", feedback_gap=True, feedback_page=2)
        actual = []
        for reverse in (False, True):
            pages = self.read(coupon, reverse=reverse)
            with self.assertRaises(ValueError) as error:
                terminals.verify_bound_pages(pages, self.endpoints)
            actual.append(str(error.exception))
            self.assertIn("第 2 页 U22.F", actual[-1])
            self.assertIn(f"{public.PATHS[1]}:15 line-FB", actual[-1])
            self.assertIn("(660, 410)", actual[-1])
        self.assertEqual(actual[0], actual[1])
        with self.assertRaisesRegex(ValueError, r"第 1 页 U11\.F"):
            terminals.saved(coupon.paths[::-1], self.endpoints)  # legacy intentionally takes declared order

    def test_single_read_immutable_rows_and_real_line_after_library_section(self):
        coupon = public.Coupon(self.root, "retained")
        # Existing production parser also accepts sections before primary; use
        # the original fixture's framing on an isolated temporary contrast.
        page = coupon.paths[0]
        page.write_bytes(public.native_text("SYMBOL", "fixture-companion") + page.read_bytes())
        access = []
        open_file = Path.open
        def recorded(path, *args, **kwargs):
            access.append(path)
            return open_file(path, *args, **kwargs)
        with patch.object(Path, "open", recorded):
            pages = self.read(coupon, reverse=True)
            self.assertEqual(terminals.verify_bound_pages(pages, self.endpoints)["status"], "PASS")
        self.assertCountEqual(access, coupon.paths)
        self.assertEqual(pages[0].rows[0].line, 2)
        line, = [row for row in pages[0].rows if row.id == "line-FB"]
        self.assertEqual(line.line, 16)
        with self.assertRaises(TypeError):
            line.body["endX"] = 660

    def test_missing_duplicate_wrong_path_members_and_uuid_fail_closed(self):
        coupon = public.Coupon(self.root, "rev-a")
        for paths in (coupon.paths[:1], (coupon.paths[0],) * 2):
            with self.assertRaisesRegex(ValueError, "重复|集合"):
                terminals.read_bound_pages(paths, root=coupon.root, bindings=self.bindings)
        for bindings, clue in (
            ((replace(self.bindings[0], members=("U22",)), self.bindings[1]), "集合"),
            ((replace(self.bindings[0], members=("U99",)), self.bindings[1]), "实际页内实例"),
            ((replace(self.bindings[0], uuid="page-2"), self.bindings[1]), "原生页 UUID"),
            ((replace(self.bindings[0], path="../evil.esch2"), self.bindings[1]), "已声明"),
        ):
            with self.subTest(clue=clue), self.assertRaisesRegex(ValueError, clue):
                self.read(coupon, bindings=bindings)
        # Arbitrary UUIDs do not supply the logical sheet and need not have
        # any relation to filenames or Plan order. Duplicate observed UUIDs fail.
        p0, p1 = coupon.paths
        p0.write_bytes(p0.read_bytes().replace(b'"page-1"', b'"actual-uuid"'))
        self.assertEqual(self.read(coupon, reverse=True)[0].sheet, 1)
        p1.write_bytes(p1.read_bytes().replace(b'"page-2"', b'"actual-uuid"'))
        with self.assertRaisesRegex(ValueError, "实际保存页原生 UUID 重复"):
            self.read(coupon)

    def test_old_or_during_read_changed_page_is_not_used_as_current(self):
        frozen = public.Coupon(self.root, "rev-a")
        new = public.Coupon(self.root, "rev-b", long_leads=True)
        held = {file.name: sha256(file.read_bytes()).hexdigest() for file in frozen.paths}
        self.assertEqual(self.read(frozen, expected_sha256=held)[0].sha256, held[public.PATHS[0]])
        with self.assertRaisesRegex(ValueError, "留存版本"):
            self.read(new, expected_sha256=held)
        original = terminals._page
        def change_after_first(binding, raw, landings):
            saved = original(binding, raw, landings)
            if binding.sheet == 2:
                target = frozen.paths[0]
                target.write_bytes(target.read_bytes() + b" ")
            return saved
        with patch.object(terminals, "_page", side_effect=change_after_first):
            with self.assertRaisesRegex(ValueError, "整组读取期间变化"):
                self.read(frozen, expected_sha256=held)

    def test_unknown_raw_visible_without_allowing_unverified_template_pass_and_duplicates_reject(self):
        fixture = public.Coupon(self.root, "unknown", unknown=True)
        pages = self.read(fixture)
        self.assertTrue(any(w.id == "opaque-note" and w.line == 19 for w in pages[0].rows))
        with self.assertRaisesRegex(ValueError, "opaque-note"):
            terminals.verify_bound_pages(pages, self.endpoints)
        page = fixture.paths[1]
        raw = page.read_bytes()
        line, = [part for part in raw.splitlines(keepends=True) if b'"id":"line-FB"' in part]
        page.write_bytes(raw + line)
        with self.assertRaisesRegex(ValueError, "对象 ID.*重复.*line-FB"):
            self.read(fixture)

    @staticmethod
    def change(path, ident, update):
        lines = path.read_bytes().splitlines(keepends=True)
        for i, line in enumerate(lines):
            header, sep, data = line.partition(b"||")
            if json.loads(header).get("id") == ident:
                body = json.loads(data.rstrip(b"\r\n").removesuffix(b"|"))
                lines[i] = header + sep + project.canonical(update(body)).encode() + b"|\n"
                path.write_bytes(b"".join(lines))
                return
        raise AssertionError(ident)

    def test_contradictory_inline_marker_and_wire_claims_do_not_pass_even_with_current_hash(self):
        for owner, field, outer, owner_line, outer_line in (
            ("marker-FB", "Global Net Name", "marker-FB-name", 17, 18),
            ("wire-FB", "NET", "wire-FB-net", 14, 16),
        ):
            for declared in ("FB", "NOT_FB", ["FB"]):
                with self.subTest(owner=owner, declared=declared):
                    coupon = public.Coupon(self.root, f"inline-{owner}-{declared}")
                    page = coupon.paths[1]
                    self.change(page, owner, lambda body: body | {"attrs": {"keep": "x", field: declared}})
                    held = {file.name: sha256(file.read_bytes()).hexdigest() for file in coupon.paths}
                    self.assertEqual(terminals.saved(coupon.paths, self.endpoints)["status"], "PASS")
                    for reverse in (False, True):
                        pages = self.read(coupon, reverse=reverse, expected_sha256=held)
                        if declared == "FB":
                            self.assertEqual(terminals.verify_bound_pages(pages, self.endpoints)["status"], "PASS")
                        else:
                            with self.assertRaises(ValueError) as caught:
                                terminals.verify_bound_pages(pages, self.endpoints)
                            note = str(caught.exception)
                            self.assertIn("第 2 页", note)
                            self.assertIn(f"{page.name}:{owner_line} {owner}", note)
                            self.assertIn(f"{page.name}:{outer_line} {outer}", note)
                            self.assertIn("冲突", note)

    def test_static_pin_tips_are_not_an_independent_native_pin_pose_or_reopen(self):
        fixture = public.Coupon(self.root, "supplied-tips-not-observed")
        by_name = fixture.paths[1]
        self.change(by_name, "symbol", lambda body: body | {"x": body["x"] + 15})
        held = {file.name: sha256(file.read_bytes()).hexdigest() for file in fixture.paths}
        pages = self.read(fixture, expected_sha256=held)
        self.assertEqual(pages[1].rows[1].body["x"], 185)
        # The same supplied TIPS still happen to fit the saved lines. Do not
        # treat this narrow result as proof of where the symbol's pins landed.
        result = terminals.verify_bound_pages(pages, self.endpoints)
        self.assertEqual(result, {"status": "PASS", "ends": 6, "nets": 3, "sheets": 2})

    def test_coupon_cannot_claim_frozen_native_instance_identity(self):
        coupon = public.Coupon(self.root, "rev-a")
        landings = tuple(emit.PageLanding(p.sheet, p.path, f"page-{p.sheet}", p.bindings) for p in public.PLAN.pages)
        with self.assertRaisesRegex(ValueError, "原生 Unique ID 与该页的独立清单不符"):
            self.read(coupon, bindings=landings)
