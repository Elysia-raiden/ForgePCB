"""Dual duplicate rejection must not erase already validated assembly-source conflicts."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import json

from forgepcb.native_file_endpoints import inspect
from test_a22_native_file_endpoints import NativeFileEndpointsTests as _A22


class IntentOriginTests(TestCase):
    FP="89703535eef8b2177c51a8ae29a5a786f670fe915b15bb72c01ced508a4f7047"

    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        f=_A22();f.root=Path(temp.name);self.snapshot,fp=f.capture();self.assertEqual(fp,self.FP)
        self.inventory=f.inventory();self.tables=f.netlists(fp);old=f.assembly_intent(fp)
        d=json.loads(old.data);d["parts"][0]["pins"]={"01":{},"1":{}}
        raw=json.dumps(d,ensure_ascii=False).encode()
        self.intent=replace(old,data=raw,expected_sha256=sha256(raw).hexdigest())
        self.root=f.root
        names=("入口 .eprj3","图 .epcb2","页 added.esch2","页 p.esch2",old.location)
        self.held={n:(f.root/n).read_bytes() for n in names}

    def duplicate(self,kind):
        a,b=self.tables.schematic,self.tables.pcb
        if kind=="id":b=replace(b,source_id=a.source_id)
        elif kind=="location":b=replace(b,location=a.location)
        elif kind=="sha":b=replace(b,data=a.data,expected_sha256=sha256(a.data).hexdigest())
        elif kind=="json":
            raw=json.dumps(json.loads(a.data),ensure_ascii=False,indent=2).encode()
            self.assertNotEqual(raw,a.data)
            b=replace(b,data=raw,expected_sha256=sha256(raw).hexdigest())
        else:raise AssertionError(kind)
        return replace(self.tables,schematic=a,pcb=b)

    def reused(self,tables,side,field):
        source=tables.schematic if side=="sch" else tables.pcb
        if field=="sha":
            return replace(self.intent,data=source.data,expected_sha256=sha256(source.data).hexdigest())
        return replace(self.intent,**{field:getattr(source,field)})

    def run_case(self,tables,intent,pins=True,snapshot=None):
        s=self.snapshot if snapshot is None else snapshot
        before=tuple((v.relative_path,v.role,v.sha256,v.data) for v in (s.entry,*s.pages,s.pcb))
        x=inspect(s,pin_inventory=self.inventory if pins else None,netlists=tables,assembly_intent=intent)
        self.assertEqual(tuple((v.relative_path,v.role,v.sha256,v.data) for v in (s.entry,*s.pages,s.pcb)),before)
        self.assertEqual({n:(self.root/n).read_bytes() for n in self.held},self.held)
        self.assertEqual(x["assembly"]["state"],"UNVERIFIED")
        return x

    def assert_dual_rejected(self,x):
        self.assertEqual(x["dual_netlist"],{"state":"UNVERIFIED","reason":"netlist_sources_not_distinct"})

    def assert_native(self,x,pins=True):
        n=x["native_endpoints"]
        if not pins:
            self.assertEqual((n["state"],n["components"],n["gaps"]),
                             ("UNVERIFIED",(),({"reason":"independent_pin_inventory_missing"},)))
            return
        self.assertEqual(n["state"],"READ")
        c,=n["components"];self.assertEqual((c["uid"],c["designator"],c["footprint"]),("gge-稳定-3","β-417","PKG-8"))
        self.assertEqual([(p["number"],p["local_pad_id"],p["pcb_pad_net"],p["pad_net_source"]["locator"]) for p in c["pins"]],
                         [("01","e7","$3","图 .epcb2:15"),("1","e8","$3","图 .epcb2:16")])

    def assert_stop(self,x,reason,locator=None):
        a=x["assembly"]
        self.assertEqual(a["intent"],{"state":"UNVERIFIED","reason":reason})
        self.assertEqual(a["saved_comparison"],{"state":"UNVERIFIED","scope":"declared_vs_saved_identity_pins_footprint_face","objects":(),
                         "issues":({"state":"UNVERIFIED","reason":reason,"field":"assembly","uid":None,"locator":locator,
                                    "next_action":"provide_independently_retained_same_version_declaration"},)})

    def assert_conflict(self,x,intent,pins=True,duplicate=True):
        if duplicate:self.assert_dual_rejected(x)
        self.assert_native(x,pins)
        self.assert_stop(x,"assembly_intent_source_not_distinct",intent.location)

    def assert_discrete(self,x,intent):
        self.assert_native(x)
        a=x["assembly"]
        self.assertEqual(a["intent"],{"state":"UNVERIFIED","reason":"assembly_intent_requires_current_independent_netlist_identities"})
        c=a["saved_comparison"];self.assertEqual((c["state"],c["issues"]),("MATCH",()))
        obj,=c["objects"];self.assertEqual((obj["uid"],obj["designator"],obj["declared_locator"],obj["position_state"]),
                                      ("gge-稳定-3","β-417",intent.location+"#/parts/0","UNVERIFIED"))
        self.assertEqual(obj["declared_disposition"],{"state":"DECLARED_ONLY","value":"DNP","installation":None,
                                                       "locator":intent.location+"#/assembly/items/0"})

    def test_same_id_duplicate_conflicts(self):
        t=self.duplicate("id")
        for side,field in (("pcb","source_id"),("sch","location"),("pcb","location")):
            with self.subTest(side=side,field=field):
                i=self.reused(t,side,field);self.assert_conflict(self.run_case(t,i),i)

    def test_same_location_duplicate_conflicts(self):
        t=self.duplicate("location")
        for side,field in (("pcb","location"),("sch","source_id"),("pcb","source_id")):
            with self.subTest(side=side,field=field):
                i=self.reused(t,side,field);self.assert_conflict(self.run_case(t,i),i)

    def test_actual_equal_sha_and_equal_json_conflicts(self):
        for kind,values in (("sha",(("sch","sha"),("pcb","source_id"),("sch","location"))),
                            ("json",(("pcb","source_id"),("sch","location"),("pcb","sha")))):
            t=self.duplicate(kind)
            for side,field in values:
                with self.subTest(kind=kind,side=side,field=field):
                    i=self.reused(t,side,field);self.assert_conflict(self.run_case(t,i),i)

    def test_independent_and_literal_only_controls(self):
        for kind in ("id","location","sha","json"):
            t=self.duplicate(kind);x=self.run_case(t,self.intent)
            self.assert_dual_rejected(x);self.assert_discrete(x,self.intent)
        t=self.duplicate("id")
        for i in (replace(self.intent,source_id=t.pcb.location),
                  replace(self.intent,location=t.schematic.source_id),
                  replace(self.intent,source_id=t.pcb.expected_sha256),
                  replace(self.intent,location=t.schematic.location.upper())):
            x=self.run_case(t,i);self.assert_dual_rejected(x);self.assert_discrete(x,i)
        x=self.run_case(self.tables,self.intent)
        self.assertEqual((x["dual_netlist"]["state"],x["assembly"]["intent"]["state"],x["assembly"]["saved_comparison"]["state"]),
                         ("MATCH","READ","MATCH"))

    def test_two_conflict_fields_and_missing_pin_inventory(self):
        t=self.duplicate("location")
        i=replace(self.intent,source_id=t.pcb.source_id,location=t.schematic.location)
        with self.subTest(kind="two-fields"):
            self.assert_conflict(self.run_case(t,i),i)
        t=self.duplicate("id");i=self.reused(t,"pcb","source_id")
        with self.subTest(kind="no-pin"):
            self.assert_conflict(self.run_case(t,i,pins=False),i,pins=False)

    def test_existing_and_earlier_rejections_not_widened(self):
        t=self.duplicate("id")
        i=replace(self.intent,source_id=self.inventory.source_id)
        self.assert_conflict(self.run_case(t,i),i)
        self.assert_stop(self.run_case(t,None),"independent_assembly_intent_missing")
        for i in (replace(self.reused(t,"pcb","source_id"),expected_sha256="e"*64),
                  replace(self.reused(t,"pcb","source_id"),revision="old"),
                  replace(self.reused(t,"pcb","source_id"),native_fingerprint="0"*64),
                  replace(self.intent,location="图 .epcb2")):
            self.assert_stop(self.run_case(t,i),"assembly_intent_source_or_cut_unverified")
        for b in (replace(t.pcb,expected_sha256="f"*64),replace(t.pcb,role="SCHEMATIC"),replace(t.pcb,revision="old")):
            bad=replace(t,pcb=b);i=self.reused(bad,"pcb","source_id");x=self.run_case(bad,i)
            self.assertEqual(x["dual_netlist"],{"state":"UNVERIFIED","reason":"netlist_source_or_cut_unverified"})
            self.assert_discrete(x,i)
        i=self.reused(self.tables,"pcb","source_id")
        self.assert_conflict(self.run_case(self.tables,i),i,duplicate=False)
        x=self.run_case(None,i);self.assert_discrete(x,i)
        s=self.snapshot
        bad=replace(s,pages=(s.pcb,s.pages[1]),pcb=s.pages[0])
        self.assert_stop(self.run_case(t,self.reused(t,"pcb","source_id"),snapshot=bad),"native_file_cut_unverified")
        self.assert_stop(self.run_case(t,self.reused(t,"pcb","source_id"),snapshot=replace(s,matched_identity=None)),
                         "independent_native_identity_required")
