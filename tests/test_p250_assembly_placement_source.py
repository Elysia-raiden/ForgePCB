"""Only an already verified current assembly conflict names its two original rows."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_cut as cut, assembly_workbook as aw
import test_assembly_cut as fixture
import test_assembly_cut_ownership as ownership


def conflict_fixture():
    row=list(fixture.pnp_row(face="B",angle=270))
    row[5:7]=["1.288mm","-2.540mm"]
    return fixture.fixture(pnp_file=fixture.pnp(tuple(row)))


def selected(held,reg):
    return next(d for d in reg.inventory.documents if d.uid==held.requested.pcb and d.role=="pcb")


def peer_with_same_ref(held,reg,kw):
    chosen=selected(held,reg)
    peer=next(d for d in reg.inventory.documents if d.uid!=chosen.uid and d.role=="pcb")
    rows=[]
    for raw in kw["files"][chosen.path].splitlines(keepends=True):
        h,b=map(json.loads,raw.rstrip(b"\r\n").removesuffix(b"|").split(b"||",1))
        if h["type"]=="COMPONENT":
            h["id"]="peer-private-component"
            b["attrs"]["Unique ID"]="peer-private-uid"
            rows.append(ownership._row(h,b))
        elif h["type"]=="ATTR" and b.get("key")=="Designator":
            h["id"]="peer-private-ref";b["parentId"]="peer-private-component"
            rows.append(ownership._row(h,b))
    files={**kw["files"],peer.path:kw["files"][peer.path]+b"".join(rows)}
    documents=tuple(replace(d,sha256=fixture.digest(files[d.path])) if d.path==peer.path else d for d in reg.inventory.documents)
    stamps=tuple(fixture.stamp(n,b) for n,b in sorted(files.items()))
    digest=fixture.digest(fixture.wire([(x.name,x.size,x.sha256) for x in stamps]))
    return replace(held,saved_members=stamps,board_snapshot_sha256=digest,workbook_snapshot_sha256=digest),replace(reg,inventory=replace(reg.inventory,documents=documents)),{**kw,"files":files}


class P250PlacementSourceTests(TestCase):
    def test_verified_conflict_uses_existing_component_and_actual_pnp_addresses(self):
        h,r,kw=conflict_fixture()
        d=selected(h,r)
        with patch.object(cut,"_saved_positions",wraps=cut._saved_positions) as read:
            report=cut.review_assembly_cut(h,r,**kw)
        saved,=read.call_args_list
        self.assertEqual(saved.args,(d.path,kw["files"][d.path],h.requested.pcb))
        row,=report["placement"]["coordinate_conflicts"]
        self.assertEqual(row["saved_source"],dict(role="saved_pcb",path=d.path,document=d.uid,
                                                   uid="synthetic-uid-42",primitive="r42-local",line=row["saved_line"]))
        pnp=aw.parse_pick_place(kw["pnp_raw"])
        place,=pnp.placements
        self.assertEqual(row["placement_source"],dict(role="PNP",worksheet_member="xl/worksheets/sheet1.xml",
              row=place.row,ref_cells=[place.cells[aw.PNP_HEAD.index(k)].address for k in ("Ref X","Ref Y")]))
        self.assertEqual((report["status"],report["physical_identity"],report["procurement_identity"]),
                         ("REFERENCE_ONLY","UNVERIFIED","UNVERIFIED"))

    def test_peer_same_name_never_gets_current_location(self):
        h,r,kw=peer_with_same_ref(*conflict_fixture())
        with patch.object(cut,"_saved_positions",wraps=cut._saved_positions) as read:
            report=cut.review_assembly_cut(h,r,**kw)
        read.assert_called_once()
        row,=report["placement"]["coordinate_conflicts"]
        d=selected(h,r)
        self.assertEqual(row["saved_source"]["path"],d.path)
        self.assertEqual(row["saved_source"]["uid"],"synthetic-uid-42")
        self.assertNotIn("peer-private",json.dumps(row))

    def test_unverified_saved_member_rejects_before_parser_and_location(self):
        h,r,kw=conflict_fixture();d=selected(h,r)
        bad=kw["files"][d.path]+b" "
        with (patch.object(aw,"parse_bom",wraps=aw.parse_bom) as b,
              patch.object(aw,"parse_pick_place",wraps=aw.parse_pick_place) as p,
              patch.object(cut,"_saved_positions",wraps=cut._saved_positions) as s):
            with self.assertRaisesRegex(cut.CutMismatch,"saved archive"):
                cut.review_assembly_cut(h,r,**(kw|{"files":{**kw["files"],d.path:bad}}))
        b.assert_not_called();p.assert_not_called();s.assert_not_called()

    def test_normal_and_other_conflict_do_not_gain_coordinate_sources(self):
        h,r,kw=fixture.fixture()
        normal=cut.review_assembly_cut(h,r,**kw)
        self.assertEqual(normal["placement"]["coordinate_conflicts"],[])
        for x in normal["placement"]["midpoint_not_used"]:
            self.assertNotIn("saved_source",x)
            self.assertNotIn("placement_source",x)
        row=list(fixture.pnp_row(face="T",angle=270));row[5:7]=["1.270mm","-2.540mm"]
        h,r,kw=fixture.fixture(pnp_file=fixture.pnp(tuple(row)))
        position=cut.review_assembly_cut(h,r,**kw)["placement"]
        self.assertEqual(position["coordinate_conflicts"],[])
        face,=position["face_conflicts"]
        self.assertNotIn("saved_source",face);self.assertNotIn("placement_source",face)
