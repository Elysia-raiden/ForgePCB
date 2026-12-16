import unittest
from dataclasses import replace

from forgepcb import identity
from forgepcb.project import digest
from forgepcb.schematic_review import (
    Box, Canvas, Glyph, Junction, Page, Port, Region, Sheet, Stroke, Symbol,
    Topology, Trace, VisualReview, electrical, geometry, visual,
)


SHEET = Sheet("project", "R2", digest("saved-native"), ("logic", "other"))
BOUNDARY = Box((0, 0), (40000, 40000))


def page(*, wires=(), glyphs=(), junctions=(), regions=()):
    return Page("logic", "native:page1", SHEET.artifact_sha256, BOUNDARY,
                (Symbol("chip", Box((1000,1000), (4000,4000))),),
                glyphs, wires, junctions, regions)


def pages(main):
    return (main, Page("other", "native:page2", SHEET.artifact_sha256, BOUNDARY,
                       (), (), (), (), ()))


def topology():
    ports = (Port("tx", "logic", "serial", "n1"), Port("rx", "other", "serial", "n1"))
    circuit = identity.Snapshot("project", {"logic":"Logic", "other":"Other"}, {"n1":"A", "n2":"B"}, (
        identity.Component(("top",), "device", "logic", "U1", "TSSOP",
                           {"1":identity.Pin("n1"), "2":identity.Pin("n2")}),))
    expected = Topology(replace(SHEET, revision="R1", artifact_sha256=digest("previous-native")),
                        circuit, ports, "contract:topology", True)
    reopened = Topology(SHEET, circuit, ports, "readback:topology", True, True)
    return expected, reopened


class SchematicTests(unittest.TestCase):
    def test_equivalent_long_and_short_mcu_fanout_only_changes_geometry(self):
        long = (Stroke("a", (4000,2000), (34000,2000)), Stroke("b", (4000,3000), (34000,3000)))
        short = tuple(replace(w, b=(7000,w.b[1])) for w in long)
        area = Region("mcu", "high_pin", ("a","b"), (("a",),("b",)), 1000, 5)
        g1,m1 = geometry(SHEET, pages(page(wires=long, regions=(area,))))
        g2,m2 = geometry(SHEET, pages(page(wires=short, regions=(area,))))
        self.assertEqual((g1.verdict,g2.verdict), ("FAIL","PASS"))
        self.assertEqual({f.rule for f in g1.findings}, {"SCHEM.GEOM.LONG_LEAD"})
        self.assertEqual(m1["logic/mcu"]["excess_lead_nm"], 50000)
        self.assertEqual(m2["logic/mcu"]["excess_lead_nm"], 0)
        self.assertEqual(electrical(SHEET, *topology()).verdict, "PASS")
        self.assertEqual(visual(SHEET, generator="author").verdict, "UNKNOWN")

    def test_long_power_feedback_preferred_to_disjoint_labels(self):
        wire = Stroke("feedback", (4000,2500), (30000,2500))
        path = Trace("feedback", wire.a, wire.b, (wire.id,))
        area = Region("power", "power", (wire.id,), pin_pitch_nm=1000, max_lead_pitches=3, traces=(path,))
        good, _ = geometry(SHEET, pages(page(wires=(wire,), regions=(area,))))
        isolated_labels = (Glyph("left",Box((9000,2800),(10000,3200)), "FB"),
                           Glyph("right",Box((27000,2800),(27500,3200)), "FB"))
        broken, metrics = geometry(SHEET, pages(page(wires=(replace(wire,b=(6000,2500)),),
                                                     glyphs=isolated_labels, regions=(area,))))
        self.assertEqual(good.verdict, "PASS")
        self.assertEqual({f.rule for f in broken.findings}, {"SCHEM.GEOM.TRACE_GAP"})
        self.assertEqual(metrics["logic/power"]["broken_paths"], 1)
        self.assertEqual(electrical(SHEET, *topology()).verdict, "PASS")

    def test_t_gap_not_inferred_from_crossings_or_repaired_by_same_net(self):
        trunk = Stroke("trunk", (4000,2000), (15000,2000))
        t = Stroke("branch", (9000,2000), (9000,5000))
        j = Junction("T", (9000,2000), ("trunk","branch"))
        area = Region("amp","analog",("trunk","branch"),traces=(
            Trace("fb",trunk.a,t.b,("trunk","branch")),))
        good, _ = geometry(SHEET,pages(page(wires=(trunk,t),junctions=(j,),regions=(area,))))
        self.assertEqual(good.verdict, "PASS")
        for branch,junctions,expected_rule in (
                (replace(t,a=(9000,2001)),(j,),"SCHEM.GEOM.JOINT_GAP"),
                (replace(t,a=(9000,1000)),(),"SCHEM.GEOM.CROSSING")):
            with self.subTest(branch=branch):
                bad, _ = geometry(SHEET, pages(page(wires=(trunk,branch), junctions=junctions, regions=(area,))))
                self.assertIn(expected_rule, {f.rule for f in bad.findings})
                self.assertIn("SCHEM.GEOM.TRACE_GAP", {f.rule for f in bad.findings})

    def test_real_bounding_boxes_and_missing_glyphs_or_geometry(self):
        wire = Stroke("lead",(4000,2100),(7000,2100))
        area = Region("mcu","high_pin",("lead",),(("lead",),),1000,5)
        title = Glyph("title", Box((5000,2000),(6100,2200)))
        port = Glyph("port", Box((4900,2050),(5200,2300)))
        p = page(wires=(wire,), glyphs=(title,port), regions=(area,))
        wrong, _ = geometry(SHEET,pages(p))
        self.assertEqual({f.rule for f in wrong.findings}, {"SCHEM.GEOM.TEXT_WIRE","SCHEM.GEOM.TEXT_OVERLAP"})
        unknowns = (replace(p,glyphs=(replace(title,ink=None),)),
                    replace(p,glyphs=None), replace(p,artifact_sha256=digest("stale")),
                    replace(p,glyphs=(),wires=None))
        for unknown in unknowns:
            self.assertEqual(geometry(SHEET,pages(unknown))[0].verdict, "UNKNOWN")
        self.assertTrue(wrong.evidence)

    def test_separate_native_canvas_and_blind_visual_review(self):
        screen = Canvas(SHEET,"multi","render:native",(("logic","render:1"),("other","render:2")))
        review = VisualReview(screen.fingerprint,"second-reader",True,SHEET.page_ids,"review:summary")
        self.assertEqual(visual(SHEET,screen,review,generator="author").verdict,"PASS")
        for missing in (None,replace(review,independent=False),replace(review,reader="author"),
                        replace(review,scope_pages=("logic",)),replace(review,canvas_hash=digest("different"))):
            self.assertEqual(visual(SHEET,screen,missing,generator="author").verdict,"UNKNOWN")
        for invalid in (replace(screen,container="single"),replace(screen,page_refs=(("logic","render:1"),)),
                        replace(screen,page_refs=(("logic","render:1"),("logic","render:1")))):
            self.assertEqual(visual(SHEET,invalid,review,generator="author").verdict,"UNKNOWN")
        observed = replace(review,issues=(("logic","title","图签文字被遮挡"),))
        result = visual(SHEET,screen,observed,generator="author")
        self.assertEqual(result.verdict,"FAIL")
        self.assertEqual(result.findings[0].objects,("logic/title",))

    def test_missing_cross_page_port_and_pin_swap_confirmed_independent_of_render(self):
        expected, reopened = topology()
        missing = replace(reopened,ports=reopened.ports[:1])
        failure = electrical(SHEET,expected,missing)
        self.assertEqual(failure.verdict, "FAIL")
        self.assertEqual(failure.findings[0].rule, "SCHEM.ELEC.PORT")
        self.assertEqual(failure.findings[0].objects, ("other/rx",))
        for unknown in (replace(reopened,ports=None),replace(missing,complete=False),
                        replace(reopened,reopened=False),replace(reopened,evidence_ref=expected.evidence_ref)):
            self.assertEqual(electrical(SHEET,expected,unknown).verdict,"UNKNOWN")
        self.assertEqual(electrical(SHEET,replace(expected,ports=expected.ports[:1]),missing).verdict,
                         "UNKNOWN")
        chip, = reopened.snapshot.components
        swapped = replace(chip,pins={"1":identity.Pin("n2"),"2":identity.Pin("n1")})
        swapped_topology = replace(reopened,snapshot=replace(reopened.snapshot,components=(swapped,)))
        self.assertEqual({f.rule for f in electrical(SHEET,expected,swapped_topology).findings},
                         {"SCHEM.ELEC.ENDPOINT"})
        self.assertEqual(visual(SHEET, generator="author").verdict,"UNKNOWN")
