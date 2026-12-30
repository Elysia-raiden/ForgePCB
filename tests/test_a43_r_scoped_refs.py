"""A43 R: saved declarations are not physical library selection or world registration."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import test_a33_bound_schematic_geometry as geo
import test_a41_native_device_references as refs
import test_build_join as join
from forgepcb import adapters


def capture(paths):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def source_rows(path):
    """Independent raw-file locator for the known complete UTF-8 synthetic originals only."""
    rows = {}
    domain = None
    for n, line in enumerate(path.read_bytes().splitlines(), 1):
        header, body = line.removesuffix(b"|").split(b"||", 1)
        header, body = json.loads(header), json.loads(body)
        if header["type"] == "DOCHEAD":
            domain = body["docType"], body["uuid"]
        rows[n] = (domain, header, body)
    return rows


class ScopedReferences(TestCase):
    def scene(self, k):
        obj = k()
        obj.setUp()
        self.addCleanup(obj.doCleanups)
        return obj

    def test_two_pages_same_local_attributes_duplicate_candidates_in_either_order(self):
        a = self.scene(refs.NativeDeviceReferencesTests)
        a.b = refs.head("SCH_PAGE","sheet-b") + refs.part() + refs.attr() + refs.device("shared")
        a.write_docs()
        fs = (a.f.entry, *a.f.pages, a.f.pcb)
        before = capture(fs)
        for p in (*a.f.pages,a.f.pcb):
            rows = source_rows(p)
            self.assertEqual((rows[2][1]["id"],rows[3][2]["parentId"],rows[3][2]["value"]),
                             ("local","local","shared"))
            self.assertEqual((rows[4][0],rows[5][2]["attributes"]),(("DEVICE","shared"),{}))
        for rev in (False,True):
            out = a.cli(reverse=rev,strict=True)
            hint = a.status(out)
            self.assertEqual((out["state"],out["strict"]["state"],hint["candidate_total"],hint["selected_library"]),
                             ("HOLD","UNVERIFIED",3,None))
            self.assertEqual({(r["component"]["document_id"],r["component"]["line"],r["attribute"]["line"])
                              for r in hint["references"]},{("sheet-a",2,3),("sheet-b",2,3)})
        self.assertEqual(before,capture(fs))

    def test_declared_second_hop_located_without_selecting_an_instance_library(self):
        scene = self.scene(join.BuildJoinTests)
        scene.set_case(library_first=True, exact_reopen=True)
        scene.run_join()  # existing public pure-Python offline double; no vendor EDA
        folder = scene.out/"project"
        originals = tuple(sorted(folder.rglob("*.esch2"))) + tuple(folder.glob("*.epcb2"))
        self.assertEqual({p.name for p in originals},{"s-a.esch2","s-z.esch2","b.epcb2"})
        before = capture(originals)
        by_file = {p.name:source_rows(p) for p in originals}
        for name, component, attr, device, meta in (("s-a.esch2",9,11,21,22),("b.epcb2",67,69,25,26)):
            r = by_file[name]
            self.assertEqual((r[component][1]["type"],r[component][1]["id"]),("COMPONENT","local:uid-b"))
            self.assertEqual((r[attr][2]["parentId"],r[attr][2]["key"],r[attr][2]["value"]),
                             ("local:uid-b","Device","device:uid-b"))
            self.assertEqual((r[device][0],r[device][1]["type"]),(("DEVICE","device:uid-b"),"DOCHEAD"))
            self.assertEqual((r[meta][0],r[meta][1]["type"]),(("DEVICE","device:uid-b"),"META"))
            self.assertEqual([r[meta][2]["attributes"][k] for k in ("Symbol","Footprint")],["simple","SMT-bottom"])
        pcb = by_file["b.epcb2"]
        self.assertEqual([pcb[n][0] for n in (1,14)],[("SYMBOL","simple"),("FOOTPRINT","SMT-bottom")])
        self.assertEqual([(pcb[n][1]["type"],pcb[n][1]["id"],pcb[n][2]["num"]) for n in (16,17)],
                         [("PAD","e6","01"),("PAD","e8","1")])
        # Complete literal candidate inventory in this original. No default winner.
        self.assertEqual({(f,n) for f,r in by_file.items() for n,(ctx,h,b) in r.items()
                          if h["type"]=="DOCHEAD" and ctx==("DEVICE","device:uid-b")},
                         {("s-a.esch2",21),("b.epcb2",25)})
        self.assertEqual(before,capture(originals))

    def test_coordinate_frame_controls_and_stale_or_absent_basis(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        c = geo.Coupon(root,"rev-a")
        before = c.state()
        pages = geo.BoundSchematicGeometryTests.bound(c)
        for frame, end_nm in (
                (adapters.Frame((0,0),(1,0),(0,1),"front"),(18288000,10414000)),
                (adapters.Frame((0,0),(-1,0),(0,1),"back"),(-18288000,10414000)),
                (adapters.Frame((100,200),(0,1),(-1,0),"front"),(-10413900,18288200))):
            supplied = geo.retained("rev-a",frame=frame)
            projected = geo.geometry.project(pages,supplied=supplied)
            line = projected.pages[1].lines[-1]
            self.assertEqual((line.source.line,line.start,line.end),(15,(220,410),(720,410)))
            self.assertEqual(frame.point(tuple(adapters.Quantity(str(n),"mil") for n in line.end)),end_nm)
            self.assertEqual(projected.visual_state,"UNKNOWN")
        for supplied in (None,geo.retained("rev-a",second=geo._BROKEN)):
            report = geo.geometry.project(pages,supplied=supplied)
            self.assertEqual((report.state,report.metrics,report.pages[1].lines[-1].end),("UNKNOWN",(),(720,410)))
        broken = geo.Coupon(root,"rev-c",feedback_gap=True,feedback_page=2)
        report = geo.geometry.project(geo.BoundSchematicGeometryTests.bound(broken),
                                      supplied=geo.retained("rev-c",second=geo._BROKEN))
        self.assertEqual((report.state,report.pages[1].lines[-1].end),("FAIL",(660,410)))
        self.assertEqual(c.state(),before)

    def test_recreated_component_and_mixed_kind_do_not_reassign_the_other_page(self):
        a = self.scene(refs.NativeDeviceReferencesTests)
        a.a = (refs.head("SCH_PAGE","sheet-a") + refs.part() + refs.attr() +
               refs.record("COMPONENT",None,"local",4) + refs.part() + refs.device("shared"))
        a.b = refs.head("SCH_PAGE","sheet-b") + refs.part() + refs.attr() + refs.device("shared")
        # Independent page sections are identical bytes, distinct source contexts.
        self.assertEqual(a.a[a.a.index(refs.head("DEVICE","shared")):],
                         a.b[a.b.index(refs.head("DEVICE","shared")):])
        a.board += refs.head("SYMBOL","other-kind") + refs.record("META",{},"META")
        a.a += refs.device("other-kind")
        a.write_docs()
        for rev in (False,True):
            out = a.cli(strict=True,reverse=rev)
            hint = a.status(out)
            self.assertEqual((hint["candidate_total"],hint["selected_library"]), (3,None))
            self.assertEqual([(r["component"]["document_id"],r["attribute"]["line"])
                              for r in hint["references"]],[("sheet-b",3)])
            mixed = [g for g in out["gaps"] if g.get("object_id")=="other-kind" and g["reason"]=="duplicate_document_uuid"]
            self.assertEqual([g["conflict_kind"] for g in mixed],["different_document_type"])
            self.assertEqual({(v["document_type"],v["file"]) for v in mixed[0]["sources"]},
                             {("DEVICE","a.esch2"),("SYMBOL","b.epcb2")})
            self.assertEqual((out["state"],out["strict"]["state"]),("HOLD","UNVERIFIED"))
