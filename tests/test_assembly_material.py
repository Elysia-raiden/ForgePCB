"""Material outcomes from independently built synthetic single-window archives."""
from dataclasses import replace
import json
import unittest

from forgepcb import assembly_cut as cut, assembly_material as material
from test_assembly_cut import digest, wire
from test_assembly_window_contract import bind, frame, inputs
from test_assembly_workbook import BLANK, MISSING, bom, bom_row, pnp, pnp_row

ORIGINAL_UID = "synthetic-uid-42"
UID = "ordinary-device-uid"
ALT_UID = "different-device-uid"
REF = "Q318"
UNSET = object()


def archive(session, *, uid=UID, ref=REF, sch_value="2kΩ", pcb_value="2kΩ", bom_value="2kΩ",
            sch_supplier="SCH1", pcb_supplier="PCB1", bom_supplier="PCB1", bom_ref=None):
    h, r, files, art = inputs()
    y1,y2=(json.loads(art[k]) for k in ("PRE_SCH","PRE_PCB"))
    for doc, v, sp in ((y1,sch_value,sch_supplier),(y2,pcb_value,pcb_supplier)):
        target,=[p["props"] for p in doc["components"].values()]
        for field,value in (("Value",v),("Supplier Part",sp),("Manufacturer Part","M1"),
                            ("Manufacturer","Example"),("Supplier","Supplier")):
            if value is UNSET:
                target.pop(field,None)
            else:
                target[field]=value
    # Distinct native role records even when all requested material fields agree.
    next(iter(y1["components"].values()))["props"]["Name"]="={Value}"
    next(iter(y2["components"].values()))["props"]["Name"]="saved board name"
    a,b=wire(y1),wire(y2)
    art.update(PRE_SCH=a,POST_SCH=a,PRE_PCB=b,POST_PCB=b,PCB_MIDDLE=b)
    for i,page in enumerate(h.page_order):
        art["PAGE:"+page]=frame(h,page,a,"schematic-r42" if i==0 else "schematic-netflag",i==0)
        art["PAGE_SCH:"+page]=a
    def change(raw):
        return raw.replace(ORIGINAL_UID.encode(),uid.encode()).replace(b"R42",ref.encode())
    files={n:change(b) for n,b in files.items()}
    art={n:change(b) if n not in ("BOM","PNP") else b for n,b in art.items()}
    row=list(bom_row(ref=bom_ref or ref,supplier=bom_supplier))
    row[5:7]=[bom_value,"M1"]
    art["BOM"]=bom(tuple(row))
    p=list(pnp_row(ref=ref,face="B",angle=270))
    p[3:7]=["4.250mm","-2.125mm","1.270mm","-2.540mm"]
    art["PNP"]=pnp(tuple(p))
    inv=replace(r.inventory,entry_sha256=digest(files[r.inventory.entry]),
                documents=tuple(replace(d,sha256=digest(files[d.path])) for d in r.inventory.documents))
    reg=replace(r,inventory=inv,session=session,schematic_sha256=digest(art["PRE_SCH"]),pcb_sha256=digest(art["PRE_PCB"]))
    saved=tuple(cut.Stamp(n,len(b),digest(b)) for n,b in sorted(files.items()))
    held=replace(h,session=session,saved_members=saved,
                 saved_snapshot_sha256=cut._snapshot_digest({s.name:s for s in saved}),
                 workbook_roster=(replace(h.workbook_roster[0],uid=uid,ref=ref),))
    held,journal=bind(held,art)
    return material.MaterialWindow(held,reg,files,art,journal)


class MaterialReviewTests(unittest.TestCase):
    def no_authority(self, out):
        self.assertEqual(out["status"],"REFERENCE_ONLY")
        self.assertEqual(out["procurement_identity"],"UNVERIFIED")
        self.assertTrue(all(out[k] is False for k in ("engineering_approval","live_grant","authorizes_write","authorizes_release")))

    def test_verified_arbitrary_instance_and_same_ref_bom_locator(self):
        out=material.review_material_window(archive("first"))
        self.no_authority(out)
        i=out["instances"][UID]
        self.assertEqual(i["ref"],REF)
        self.assertEqual(i["saved_pcb"]["primitive"],"r42-local")
        self.assertEqual(i["fields"]["Value"]["observed"]["bom"]["cell"],"F2")
        rel=i["fields"]["Supplier Part"]["relations"]
        self.assertEqual(rel,{"schematic:pcb":"LITERAL_CONFLICT","schematic:bom":"LITERAL_CONFLICT","pcb:bom":"LITERAL_MATCH"})
        self.assertEqual(out["counts"]["conflicts"],2)

    def test_explicit_empty_is_observed_but_absent_and_missing_cells_are_not(self):
        for symbol,state in ((MISSING,"MISSING_CELL"),(BLANK,"BLANK_CELL"),("","EMPTY")):
            with self.subTest(state=state):
                r=material.review_material_window(archive("first",sch_supplier=UNSET,pcb_supplier="",bom_supplier=symbol))
                f=r["instances"][UID]["fields"]["Supplier Part"]
                self.assertEqual(f["observed"]["schematic"]["state"],"ABSENT")
                self.assertEqual(f["observed"]["pcb"]["state"],"EMPTY")
                self.assertEqual(f["observed"]["bom"]["state"],state)
                self.assertEqual(f["relations"]["schematic:pcb"],"UNVERIFIED")
                self.assertEqual(f["relations"]["pcb:bom"],"EXPLICIT_EMPTY_BOTH" if symbol=="" else "UNVERIFIED")

    def test_literal_against_known_empty_is_actionable_but_not_against_null(self):
        for v,relation in (("","EXPLICIT_EMPTY_VS_LITERAL"),(None,"UNVERIFIED"),(UNSET,"UNVERIFIED")):
            with self.subTest(v=v):
                r=material.review_material_window(archive("first",pcb_supplier=v))
                self.assertEqual(r["instances"][UID]["fields"]["Supplier Part"]["relations"]["schematic:pcb"],relation)

    def test_bom_with_wrong_ref_does_not_supply_an_instance_value(self):
        r=material.review_material_window(archive("first",bom_ref="Q999"))
        self.assertEqual(r["unbound_bom_refs"],["Q999"])
        self.assertEqual(r["instances"][UID]["fields"]["Value"]["observed"]["bom"],dict(state="NO_BOM_ROW",role="BOM",column="Value"))
        self.assertEqual(r["instances"][UID]["fields"]["Value"]["relations"]["pcb:bom"],"UNVERIFIED")

    def test_borrowed_bom_or_journal_rejected_before_a_material_report(self):
        a,b=archive("first"),archive("second",bom_supplier="DIFFERENT")
        for alt,error in ((replace(a,artifacts=a.artifacts|{"BOM":b.artifacts["BOM"]}),"digest mismatch: BOM"),
                          (replace(a,journal=b.journal),"journal digest mismatch")):
            with self.subTest(error=error),self.assertRaisesRegex(cut.CutMismatch,error):
                material.review_material_window(alt)

    def test_exact_text_not_normalized_into_engineering_equivalence(self):
        r=material.review_material_window(archive("first",pcb_value="2000Ω",bom_value="2000Ω"))
        self.assertEqual(r["instances"][UID]["fields"]["Value"]["relations"]["schematic:pcb"],"LITERAL_CONFLICT")


class MaterialComparisonTests(unittest.TestCase):
    def lifecycle(self,out,field,sides):
        return [v for v in out["conflict_lifecycle"] if v["field"]==field and tuple(v["sides"])==sides]

    def test_same_uid_retained_conflict_and_independently_added_conflict(self):
        out=material.compare_material_windows(archive("before"),archive("current",pcb_value="3kΩ",bom_value="3kΩ"))
        self.assertEqual(out["chronology"],"NOT_ESTABLISHED_BY_THIS_COMPARISON")
        self.assertEqual(self.lifecycle(out,"Supplier Part",("schematic","pcb"))[0]["lifecycle"],"PRE_EXISTING_UNCHANGED")
        self.assertEqual(self.lifecycle(out,"Value",("schematic","pcb"))[0]["lifecycle"],"NEW_CONFLICT_AGAINST_KNOWN_BASELINE")
        self.assertEqual({(x["field"],x["source"]) for x in out["literal_or_observation_changes"]},
                         {("Value","pcb"),("Value","bom")})

    def test_empty_new_conflict_with_missing_previous_is_not_known_new(self):
        a=archive("before",sch_supplier=UNSET)
        b=archive("current",sch_supplier="",pcb_supplier="PCB1")
        out=material.compare_material_windows(a,b)
        f,=self.lifecycle(out,"Supplier Part",("schematic","pcb"))
        self.assertEqual(f["lifecycle"],"CURRENT_CONFLICT_BASELINE_UNVERIFIED")
        self.assertEqual(f["baseline"]["schematic"]["state"],"ABSENT")

    def test_prior_conflict_unobserved_is_not_a_resolution(self):
        a=archive("before")
        for supplier,wanted in ((UNSET,"PRIOR_CONFLICT_NOW_UNVERIFIED"),("", "PRE_EXISTING_CHANGED"),
                                 ("PCB1","LITERAL_CONFLICT_RESOLVED")):
            with self.subTest(supplier=supplier):
                b=archive("current",sch_supplier=supplier)
                out=material.compare_material_windows(a,b)
                f,=self.lifecycle(out,"Supplier Part",("schematic","pcb"))
                self.assertEqual(f["lifecycle"],wanted)

    def test_same_designator_different_uid_never_inherits_history(self):
        out=material.compare_material_windows(archive("before"),archive("current",uid=ALT_UID))
        self.assertEqual(out["same_reference_different_uid"],[dict(ref=REF,baseline_uid=UID,current_uid=ALT_UID)])
        self.assertEqual(out["baseline_only_uids"],[UID])
        self.assertEqual(out["current_only_uids"],[ALT_UID])
        self.assertEqual(out["literal_or_observation_changes"],[])
        f=self.lifecycle(out,"Supplier Part",("schematic","pcb"))
        self.assertEqual({v["lifecycle"] for v in f},
                         {"PRIOR_CONFLICT_INSTANCE_NOT_IN_CURRENT","CURRENT_CONFLICT_INSTANCE_NOT_IN_BASELINE"})

    def test_same_uid_ref_rename_retains_conflict_and_not_cell_as_value(self):
        out=material.compare_material_windows(archive("before"),archive("current",ref="Q319"))
        self.assertEqual(out["same_uid_reference_changes"],[dict(uid=UID,baseline_ref=REF,current_ref="Q319")])
        self.assertEqual(self.lifecycle(out,"Supplier Part",("schematic","pcb"))[0]["lifecycle"],"PRE_EXISTING_UNCHANGED")

    def test_reused_session_and_unverified_input_do_not_compare(self):
        a=archive("first")
        with self.assertRaisesRegex(material.MaterialMismatch,"two distinct"):
            material.compare_material_windows(a,a)
        with self.assertRaisesRegex(material.MaterialMismatch,"held material window"):
            material.compare_material_windows(a,{"status":"REFERENCE_ONLY"})

if __name__=="__main__":
    unittest.main()
