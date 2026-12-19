"""Y12: compare presentation and saved endpoints on the same bounded synthetic pages."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import emit, sch_scope, schematic_review as review, terminals
from forgepcb.constraints import scaled_integer
from forgepcb.project import canonical, digest


PROJECT = "public-schematic-readability"
PATHS = ("第二排序.esch2", "A 后页.esch2")  # The declared logical order is not lexical.
TYPES = ("A", "B", "FB")
CIRCUIT = {
    "parts": {
        "U11": {"sheet": 1, "pins": {"01": "A", "1": "B", "F": "FB"}},
        "U22": {"sheet": 2, "pins": {"01": "A", "1": "B", "F": "FB"}},
    },
}
PLAN = emit.Plan((
    emit.Page(1, (emit.Binding("U11", "source-uid", "p-source"),), PATHS[0]),
    emit.Page(2, (emit.Binding("U22", "return-uid", "p-return"),), PATHS[1]),
), {}, None, None)
# Independent, pinned symbol-tip fixture for the template's terminals. None of
# these expectations is reconstructed from a saved LINE or label.
TIPS = {"parts": [
    {"ref": "U11", "sheet": 1, "pins": [
        {"num": "01", "sheetAt": (220, 220)}, {"num": "1", "sheetAt": (220, 260)},
        {"num": "F", "sheetAt": (220, 410)},
    ]},
    {"ref": "U22", "sheet": 2, "pins": [
        {"num": "01", "sheetAt": (220, 220)}, {"num": "1", "sheetAt": (220, 260)},
        {"num": "F", "sheetAt": (220, 410)},
    ]},
]}

# Explicit local ink and symbol measurements for these synthetic layouts.
# Not guessed from the number of characters or attributed to a real renderer.
SHORT_INK = (
    ((252, 227), (262, 237)), ((252, 267), (262, 277)), ((722, 417), (738, 427)),
)
LONG_INK = (
    ((842, 227), (852, 237)), ((842, 267), (852, 277)), ((722, 417), (738, 427)),
)


def point(x, y):
    # This coupon declares mil-grid coordinates explicitly; no blanket
    # assertion about the scale of arbitrary native schematic documents.
    return scaled_integer(str(x), "mil"), scaled_integer(str(y), "mil")


def rows(page_number, long_leads, *, feedback_gap=False, unknown=False):
    ref = ("U11", "U22")[page_number - 1]
    result = [
        ("COMPONENT", "symbol", dict(x=170, y=300, attrs={})),
        ("ATTR", "symbol-ref", dict(parentId="symbol", key="Designator", value=ref)),
    ]
    # The same pinned source tips and net names in each saved alternative.
    # Only the positions of the two signal lead ends/markers change by style.
    for net, y, mark_x in (("A", 220, 840 if long_leads else 250),
                           ("B", 260, 840 if long_leads else 250), ("FB", 410, 720)):
        wire, lead, marker = f"wire-{net}", f"line-{net}", f"marker-{net}"
        end_x = 660 if net == "FB" and feedback_gap else mark_x
        result.extend((
            ("WIRE", wire, {"zIndex": 1}),
            ("LINE", lead, dict(lineGroup=wire, startX=220, startY=y, endX=end_x, endY=y)),
            ("ATTR", wire + "-net", dict(parentId=wire, key="NET", value=net)),
            ("COMPONENT", marker, dict(x=mark_x, y=y, attrs={})),
            ("ATTR", marker + "-name", dict(parentId=marker, key="Global Net Name", value=net)),
        ))
    if unknown:
        result.append(("UNCLASSIFIED_DRAWING", "opaque-note", {"x": 70, "y": 70}))
    return result


def native_text(kind, uuid, items=()):
    header = [(dict(type="DOCHEAD", ticket=1), dict(docType=kind, uuid=uuid))]
    header.extend((dict(type=k, id=uid, ticket=i), body) for i, (k, uid, body) in enumerate(items, 2))
    return "".join(canonical(h) + "||" + canonical(b) + "|\n" for h, b in header).encode("utf-8")


class Coupon:
    def __init__(self, root, revision, *, long_leads=False, feedback_gap=False,
                 feedback_page=1, unknown=False):
        self.root = root / revision
        self.root.mkdir()
        self.paths = tuple(self.root / path for path in PATHS)
        self.board = self.root / "board-sentinel.epcb2"
        # Required for the actual plan resolver's inventory. The SCH-only
        # checker does not consume any PCB geometry or board connectivity.
        self.board.write_bytes(native_text("PCB", "unused-board-sentinel"))
        self.ink = (LONG_INK if long_leads else SHORT_INK, SHORT_INK)
        for i, path in enumerate(self.paths, 1):
            path.write_bytes(native_text("SCH_PAGE", f"page-{i}", rows(
                i, i == 1 and long_leads,
                feedback_gap=i == feedback_page and feedback_gap, unknown=i == 1 and unknown,
            )))
        pinned = [(f"page-{i}", sha256(path.read_bytes()).hexdigest()) for i, path in enumerate(self.paths, 1)]
        self.sheet = review.Sheet(PROJECT, revision, digest(pinned), tuple(page for page, _ in pinned))

    def state(self):
        return tuple((p.name, p.read_bytes()) for p in (*self.paths, self.board))

    def document(self, ordinal):
        doc, = emit.sections(self.paths[ordinal - 1], "SCH_PAGE", saved=True)
        return doc

    def scope(self):
        plan = sch_scope.admitted_plan(self.root, CIRCUIT, PLAN)
        for i in (1, 2):
            doc = self.document(i)
            plan.render_page(doc, emit.properties(doc), i)
        return plan

    def endpoints(self):
        return terminals.saved(self.paths, terminals.expected(CIRCUIT, TIPS))

    def normalized(self, ordinal):
        # Narrow test fixture handoff: actual parsed LINE positions in the
        # declared coordinate frame, plus separately recorded boxes and design
        # regions. This is not a product adapter or a native render receipt.
        doc = self.document(ordinal)
        properties = emit.properties(doc)
        lines = tuple(review.Stroke(head["id"], point(body["startX"], body["startY"]),
                                   point(body["endX"], body["endY"]))
                      for head, body in doc if head["type"] == "LINE")
        glyphs = tuple(review.Glyph("marker-" + net, review.Box(point(*lo), point(*hi)),
                                    properties["marker-" + net]["Global Net Name"]["value"])
                       for net, (lo, hi) in zip(TYPES, self.ink[ordinal - 1], strict=True))
        areas = (
            review.Region("signal-fanout", "high_pin", ("line-A", "line-B"),
                          (("line-A",), ("line-B",)), scaled_integer("40", "mil"), 3,
                          glyph_ids=("marker-A", "marker-B")),
            review.Region("power-return", "power", ("line-FB",), traces=(
                # The required visible path stays pinned to the original
                # tip and feedback marker even if the supplied line falls short.
                review.Trace("feedback-to-port", point(220, 410), point(720, 410), ("line-FB",)),
            )),
        )
        return review.Page(
            doc[0][1]["uuid"], self.paths[ordinal - 1].name, self.sheet.artifact_sha256,
            review.Box(point(40, 40), point(1000, 650)),
            (review.Symbol("symbol", review.Box(point(120, 190), point(220, 430))),),
            glyphs, lines, (), areas,
        )

    def geometry(self):
        return review.geometry(self.sheet, (self.normalized(1), self.normalized(2)))


class SchematicReadabilityFlowTests(unittest.TestCase):
    def world(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return Path(temp.name)

    def test_actual_short_and_parallel_pages_keep_the_same_endpoints(self):
        root = self.world()
        short, long = Coupon(root, "rev-a"), Coupon(root, "rev-b", long_leads=True)
        self.assertNotEqual(short.sheet.artifact_sha256, long.sheet.artifact_sha256)
        self.assertEqual(short.paths[1].read_bytes(), long.paths[1].read_bytes())
        want = {(1, 220, 220): ("A", "U11.01"), (1, 220, 260): ("B", "U11.1"),
                (1, 220, 410): ("FB", "U11.F"), (2, 220, 220): ("A", "U22.01"),
                (2, 220, 260): ("B", "U22.1"), (2, 220, 410): ("FB", "U22.F")}
        self.assertEqual(terminals.expected(CIRCUIT, TIPS), want)
        outcomes, statistics = [], []
        for candidate in (short, long):
            state = candidate.state()
            self.assertEqual(candidate.scope().pages, PLAN.pages)
            self.assertEqual(candidate.endpoints(), dict(status="PASS", ends=6, nets=3, sheets=2))
            result, metrics = candidate.geometry()
            outcomes.append(result)
            statistics.append(metrics)
            self.assertEqual(candidate.state(), state)
        compact, parallel = outcomes
        self.assertEqual((compact.verdict, parallel.verdict), ("PASS", "FAIL"))
        self.assertEqual({f.rule for f in parallel.findings}, {"SCHEM.GEOM.LONG_LEAD"})
        self.assertCountEqual([(f.objects, f.margin, f.unit) for f in parallel.findings], (
            (("page-1/line-A", "page-1/signal-fanout"), -12_700_000, "nm"),
            (("page-1/line-B", "page-1/signal-fanout"), -12_700_000, "nm"),
        ))
        self.assertEqual(statistics[0]["page-1/signal-fanout"]["excess_lead_nm"], 0)
        self.assertEqual(statistics[1]["page-1/signal-fanout"]["excess_lead_nm"], 25_400_000)
        # The longer style still carries the same compliant power path;
        # the independent evidence does not say any real editor rendered it.
        for style in statistics:
            self.assertEqual(style["page-1/power-return"]["broken_paths"], 0)
        for candidate in (short, long):
            self.assertEqual(review.visual(candidate.sheet, generator="fixture").verdict, "UNKNOWN")
            self.assertEqual(review.electrical(candidate.sheet).verdict, "UNKNOWN")

    def test_one_detached_power_line_does_not_reconnect_by_an_unchanged_fb_label(self):
        root = self.world()
        good, broken = Coupon(root, "continuous"), Coupon(root, "split", feedback_gap=True)
        original, modified = good.document(1), broken.document(1)
        one, = [(a, b) for a, b in zip(original, modified, strict=True) if a != b]
        self.assertEqual((one[0][0]["id"], one[1][0]), ("line-FB", one[0][0]))
        self.assertEqual(one[1][1], one[0][1] | {"endX": 660})
        self.assertEqual(good.paths[1].read_bytes(), broken.paths[1].read_bytes())

        initial = (good.state(), broken.state())
        self.assertEqual(good.scope().pages, broken.scope().pages)
        self.assertEqual(good.endpoints(), dict(status="PASS", ends=6, nets=3, sheets=2))
        with self.assertRaisesRegex(ValueError, r"第 1 页 U11\.F 缺失、重复或错位的端口 FB.*660"):
            broken.endpoints()
        connected, complete = good.geometry()
        separated, metrics = broken.geometry()
        self.assertEqual((connected.verdict, separated.verdict), ("PASS", "FAIL"),
                         "a retained FB label must not heal a geometrically detached path")
        gap, = separated.findings
        self.assertEqual((gap.rule, gap.objects),
                         ("SCHEM.GEOM.TRACE_GAP", ("page-1/feedback-to-port", "page-1/power-return")))
        self.assertEqual(complete["page-1/power-return"]["broken_paths"], 0)
        self.assertEqual(metrics["page-1/power-return"]["broken_paths"], 1)
        self.assertEqual(review.visual(broken.sheet, generator="fixture").verdict, "UNKNOWN")
        self.assertEqual(review.electrical(broken.sheet).verdict, "UNKNOWN")
        self.assertEqual((good.state(), broken.state()), initial)

    def test_saved_endpoint_pass_does_not_admit_an_unclassified_page_record(self):
        fixture = Coupon(self.world(), "out-of-scope", unknown=True)
        initial = fixture.state()
        self.assertEqual(fixture.endpoints(), dict(status="PASS", ends=6, nets=3, sheets=2))
        with self.assertRaisesRegex(ValueError, r"SCH_PAGE 改写范围 UNKNOWN.*未证实可改写的页图元 UNCLASSIFIED_DRAWING"):
            fixture.scope()
        self.assertEqual(fixture.state(), initial)

    def test_second_page_feedback_is_checked_independently_of_the_first_page(self):
        root = self.world()
        good = Coupon(root, "both-pages-continuous")
        broken = Coupon(root, "only-return-page-split", feedback_gap=True, feedback_page=2)
        initial = (good.state(), broken.state())
        self.assertEqual(broken.paths[0].read_bytes(), good.paths[0].read_bytes())
        for coupon in (good, broken):
            self.assertEqual(tuple(coupon.document(i)[0][1]["uuid"] for i in (1, 2)),
                             ("page-1", "page-2"))
            self.assertEqual(coupon.scope().pages, PLAN.pages)

        original, modified = good.document(2), broken.document(2)
        (old_line, new_line), = [(a, b) for a, b in zip(original, modified, strict=True) if a != b]
        self.assertEqual(old_line[0]["id"], "line-FB")
        self.assertEqual(new_line, (old_line[0], old_line[1] | {"endX": 660}))
        marker = emit.properties(modified)["marker-FB"]["Global Net Name"]
        self.assertEqual(marker["value"], "FB")
        self.assertEqual(terminals.expected(CIRCUIT, TIPS)[(2, 220, 410)], ("FB", "U22.F"))

        self.assertEqual(good.endpoints(), dict(status="PASS", ends=6, nets=3, sheets=2))
        with self.assertRaisesRegex(ValueError, r"第 2 页 U22\.F 缺失、重复或错位的端口 FB.*660"):
            broken.endpoints()

        connected, complete = good.geometry()
        separated, metrics = broken.geometry()
        self.assertEqual((connected.verdict, separated.verdict), ("PASS", "FAIL"))
        gap, = separated.findings
        self.assertEqual((gap.rule, gap.objects),
                         ("SCHEM.GEOM.TRACE_GAP", ("page-2/feedback-to-port", "page-2/power-return")))
        self.assertEqual(complete["page-2/power-return"]["broken_paths"], 0)
        self.assertEqual(metrics["page-2/power-return"]["broken_paths"], 1)
        self.assertEqual(metrics["page-1/power-return"], complete["page-1/power-return"])
        self.assertEqual(review.visual(broken.sheet, generator="fixture").verdict, "UNKNOWN")
        self.assertEqual(review.electrical(broken.sheet).verdict, "UNKNOWN")
        self.assertEqual((good.state(), broken.state()), initial)
