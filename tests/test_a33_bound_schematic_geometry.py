"""Same saved Coupon bytes through the bound template reader and geometry."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, emit, native_schematic_geometry as geometry, terminals
from forgepcb import schematic_review as review
from test_schematic_readability_flow import CIRCUIT, PATHS, PROJECT, TIPS, Coupon, native_text, point


_BINDINGS = (terminals.PageBinding(1, PATHS[0], None, ("U11",)),
             terminals.PageBinding(2, PATHS[1], None, ("U22",)))
_SHORT = "4adb98164f2bc7fe56517a604a3b9317e9269d0218188ed5e9a8a3e3fd0d6aa1"
_LONG = "e85359cc328de11a330dd830a77b706ed6f14b4732d56aab9a90455158cd56d7"
_RETURN = "6dc37b18785eedf0f2844f6702c42f2239d2173706e0fddad6d016cd3f7c4657"
_BROKEN = "3d6df8f3456a6c7c7724f401224ffd1d6716526492fcce454893c7ff2b10571d"
_FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
_FANOUT = review.Region("signal-fanout", "high_pin", ("line-A", "line-B"),
                        (("line-A",), ("line-B",)), 40 * 25400, 3)
_FEEDBACK = review.Region("power-return", "power", ("line-FB",), traces=(
    review.Trace("feedback-to-port", point(220, 410), point(720, 410), ("line-FB",)),))


def retained(revision, first=_SHORT, second=_RETURN, *, frame=_FRAME, feedback=_FEEDBACK):
    # Explicit test-authored geometry contract, not computed from capture.
    return geometry.GeometryInput("fixture:independently-declared-geometry", PROJECT, revision, (
        geometry.PageInput(1, PATHS[0], "page-1", first, "mil", frame, (_FANOUT,)),
        geometry.PageInput(2, PATHS[1], "page-2", second, "mil", frame, (feedback,)),
    ))


class BoundSchematicGeometryTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.expected = terminals.expected(CIRCUIT, TIPS)

    @staticmethod
    def append(page, kind, key, body):
        # Target an isolated copy of one existing Coupon. Preserve all its
        # original rows; only the named control row is appended.
        extra = native_text("SCH_PAGE", "fixture-writer", ((kind, key, body),)).splitlines(keepends=True)[1]
        extra = extra.replace(b'"ticket":2', b'"ticket":50', 1)
        page.write_bytes(page.read_bytes() + extra)

    @staticmethod
    def bound(coupon, *, reverse=False, supplied=None):
        hashes = None if supplied is None else {p.path:p.sha256 for p in supplied.pages}
        paths = coupon.paths[::-1] if reverse else coupon.paths
        return terminals.read_bound_pages(paths, root=coupon.root, bindings=_BINDINGS,
                                          expected_sha256=hashes)

    def test_short_long_and_second_page_gap_use_the_same_admitted_rows_both_orders(self):
        def no_reopen(*args, **kwargs):
            raise AssertionError("consumer must not re-open admitted files")

        for revision, long, broken, first, second, excess in (
                ("rev-a", False, False, _SHORT, _RETURN, 0),
                ("rev-b", True, False, _LONG, _RETURN, 25_400_000),
                ("rev-c", False, True, _SHORT, _BROKEN, 0)):
            with self.subTest(revision=revision):
                coupon = Coupon(self.root, revision, long_leads=long,
                                feedback_gap=broken, feedback_page=2)
                before = coupon.state()
                supplied = retained(revision, first, second)
                results = []
                for reverse in (False, True):
                    pages = self.bound(coupon, reverse=reverse, supplied=supplied)
                    with patch.object(Path, "open", side_effect=no_reopen), patch.object(
                            emit, "sections", side_effect=no_reopen):
                        if broken:
                            with self.assertRaisesRegex(ValueError, r"第 2 页 U22.F.*A 后页.esch2:15 line-FB"):
                                terminals.verify_bound_pages(pages, self.expected)
                        else:
                            self.assertEqual(terminals.verify_bound_pages(pages, self.expected),
                                             dict(status="PASS", ends=6, nets=3, sheets=2))
                        results.append(geometry.project(pages, supplied=supplied))
                self.assertEqual(coupon.state(), before)
                self.assertEqual(*results)
                report = results[0]
                self.assertEqual(report.visual_state, "UNKNOWN")
                self.assertEqual(tuple(p.path for p in report.pages), PATHS)
                self.assertEqual(tuple(p.uuid for p in report.pages), ("page-1", "page-2"))
                a, b = (p.lines[-1] for p in report.pages)
                self.assertEqual(a.source.id, b.source.id)
                self.assertEqual((a.source.line, b.source.line), (15, 15))
                self.assertNotEqual(a.source.path, b.source.path)
                self.assertEqual(b.group.id, "wire-FB")
                marker = report.pages[1].markers[-1]
                self.assertEqual((marker.label, marker.source.line, marker.attribute.line), ("FB", 17, 18))
                self.assertEqual((report.metrics[0].page, report.metrics[0].excess_lead_nm,
                                  report.metrics[1].page, report.metrics[1].broken_paths),
                                 ("page-1", excess, "page-2", int(broken)))
                if not (long or broken):
                    self.assertEqual((report.state, report.findings), ("UNKNOWN", ()))
                if long:
                    self.assertEqual(report.state, "FAIL")
                    self.assertEqual({g.finding.rule for g in report.findings}, {"SCHEM.GEOM.LONG_LEAD"})
                    self.assertEqual({g.finding.margin for g in report.findings}, {-12_700_000})
                    self.assertEqual({(s.path,s.line) for g in report.findings for s in g.native_sources},
                                     {(PATHS[0], 5), (PATHS[0], 10)})
                if broken:
                    finding, = report.findings
                    self.assertEqual(report.state, "FAIL")
                    self.assertEqual(finding.finding.rule, "SCHEM.GEOM.TRACE_GAP")
                    self.assertEqual(finding.native_sources, (b.source,))
                    self.assertEqual(finding.declaration_source, supplied.source)
                    self.assertEqual(b.end, (660, 410))

    def test_absent_or_stale_declaration_preserves_literals_without_nm_comparison(self):
        coupon = Coupon(self.root, "rev-a")
        pages = self.bound(coupon)
        options = (None, retained("rev-a", second=_BROKEN), retained("rev-a", frame=None),
                   replace(retained("rev-a"), source=PATHS[0]))
        for supplied in options:
            with self.subTest(supplied=supplied):
                report = geometry.project(pages, supplied=supplied)
                self.assertEqual((report.state, report.findings, report.metrics), ("UNKNOWN", (), ()))
                self.assertEqual(report.pages[0].lines[0].start, (220, 220))
        with self.assertRaises(ValueError):
            self.bound(coupon, supplied=retained("retained-old", second=_BROKEN))

    def test_unknown_rows_do_not_supply_coverage_and_duplicate_local_keys_are_rejected(self):
        unknown = Coupon(self.root, "unknown", long_leads=True, unknown=True)
        # The author freezes actual isolated control bytes before the read.
        first = sha256(unknown.paths[0].read_bytes()).hexdigest()
        report = geometry.project(self.bound(unknown, supplied=retained("unknown", first)),
                                  supplied=retained("unknown", first))
        opaque, = [g.source for g in report.gaps if g.code == "UNCLASSIFIED_NATIVE_ROW"]
        self.assertEqual((opaque.path, opaque.line, opaque.id), (PATHS[0], 19, "opaque-note"))
        self.assertEqual(report.state, "FAIL")   # known long leads survive unknown sibling
        self.assertEqual(len(report.findings), 2)
        duplicate = Coupon(self.root, "duplicate")
        self.append(duplicate.paths[1], "LINE", "line-FB", dict(lineGroup="wire-FB",
                    startX=220,startY=410,endX=660,endY=410))
        with self.assertRaisesRegex(ValueError, r"A 后页.esch2:19.*line-FB"):
            self.bound(duplicate)
        with self.assertRaises(ValueError):
            terminals.read_bound_pages((unknown.paths[0], unknown.paths[0]), root=unknown.root,
                                       bindings=_BINDINGS)

    def test_multiple_lines_never_receive_an_assumed_junction(self):
        coupon = Coupon(self.root, "explicit-branch-gap")
        self.append(coupon.paths[1], "LINE", "branch", dict(lineGroup="wire-FB",
                    startX=480,startY=411,endX=480,endY=460))
        trace = review.Trace("branch-path", point(220,410), point(480,460), ("line-FB", "branch"))
        region = replace(_FEEDBACK, wires=trace.members, traces=(trace,))
        supplied = retained("explicit-branch-gap", second=sha256(coupon.paths[1].read_bytes()).hexdigest(),
                            feedback=region)
        report = geometry.project(self.bound(coupon, supplied=supplied), supplied=supplied)
        self.assertEqual((report.state, report.findings), ("UNKNOWN", ()))
        self.assertEqual((report.pages[1].lines[-1].source.line, report.pages[1].lines[-1].start), (19,(480,411)))
        self.assertEqual(tuple(m.page for m in report.metrics), ("page-1",))
        self.assertIn(geometry.Gap("DECLARED_PATH_JUNCTIONS_UNVERIFIED", PATHS[1],
                                   region="power-return"), report.gaps)


    def test_unproved_line_scope_keeps_raw_coordinates_but_cannot_measure(self):
        coupon = Coupon(self.root, "line-scope", long_leads=True)
        path = coupon.paths[1]
        original = path.read_bytes()
        old = b'"lineGroup":"wire-FB","startX":220'
        self.assertEqual(original.count(old), 1)
        path.write_bytes(original.replace(old, b'"groupId":"unproved","lineGroup":"wire-FB","startX":220'))
        supplied = retained("line-scope", _LONG, sha256(path.read_bytes()).hexdigest())
        report = geometry.project(self.bound(coupon, supplied=supplied), supplied=supplied)
        line = report.pages[1].lines[-1]
        self.assertEqual((line.source.line, line.start, line.end), (15, (220,410), (720,410)))
        self.assertFalse(line.scope_supported)
        self.assertIn(geometry.Gap("UNSUPPORTED_LINE_SCOPE_OR_FIELDS", path.name, line.source), report.gaps)
        self.assertEqual(tuple(m.page for m in report.metrics), ("page-1",))
        self.assertEqual({f.finding.rule for f in report.findings}, {"SCHEM.GEOM.LONG_LEAD"})

    def test_on_disk_other_page_resave_does_not_rebind_retained_geometry(self):
        coupon = Coupon(self.root, "rev-a")
        supplied = retained("rev-a")
        before = self.bound(coupon, supplied=supplied)
        self.append(coupon.paths[1], "TEXT", "other-display-row", dict(x=50, y=60, value="display only"))
        with self.assertRaisesRegex(ValueError, r"A 后页.esch2.*摘要"):
            self.bound(coupon, supplied=supplied)
        now = self.bound(coupon)
        self.assertEqual(before[0], now[0])
        self.assertNotEqual(before[1].sha256, now[1].sha256)
        current = geometry.project(now, supplied=supplied)
        self.assertEqual((current.state, current.metrics, current.findings), ("UNKNOWN", (), ()))
        self.assertIn(geometry.Gap("GEOMETRY_DECLARATION_CUT_UNVERIFIED"), current.gaps)
        self.assertEqual(current.pages[1].lines[-1].end, (720,410))
