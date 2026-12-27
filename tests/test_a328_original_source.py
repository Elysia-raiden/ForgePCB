"""A328 ordinary native spelling only, independent retained file evidence."""
import json
from hashlib import sha256
from dataclasses import replace
from unittest import TestCase
from forgepcb import native_file_endpoints as ep
from test_a22_native_file_endpoints import NativeFileEndpointsTests
from test_a23_native_assembly_saved import A23SavedAssemblyTests


class A328OriginalSourceTests(TestCase):
    DIRECT={"state":"UNVERIFIED","reason":"pcb_netlist_source_or_cut_unverified"}
    DUAL={"state":"UNVERIFIED","reason":"netlist_source_or_cut_unverified"}
    INTENT={"state":"UNVERIFIED","reason":"assembly_intent_source_or_cut_unverified"}
    NATIVE=("入口 .eprj3","图 .epcb2","页 p.esch2","页 added.esch2")

    def setUp(self):
        owner=A23SavedAssemblyTests("test_saved_bottom_270_and_literal_roster_match_declared_dnp_not_physical_assembly")
        owner.setUp()
        self.addCleanup(owner.doCleanups)
        owner.capture()
        self.snapshot=owner.snapshot
        self.pair=NativeFileEndpointsTests.netlists(self,owner.fp)
        self.pin=NativeFileEndpointsTests.inventory(self)
        data=json.dumps(owner.declaration(),ensure_ascii=False).encode()
        self.intent=ep.PinnedAssemblyIntent("held-intent","held-intent.json",data,sha256(data).hexdigest(),"r1",owner.fp)
        self.assertEqual({x.relative_path for x in (self.snapshot.entry,*self.snapshot.pages,self.snapshot.pcb)},set(self.NATIVE))

    def inspect(self,pin=None,pair=None,intent=None):
        return ep.inspect(self.snapshot,pin_inventory=self.pin if pin is None else pin,
                          netlists=self.pair if pair is None else pair,
                          assembly_intent=self.intent if intent is None else intent)

    def test_pcb_dot_alias_direct_dual(self):
        for path in self.NATIVE:
            for prefix in ("./",".//./"):
                source=replace(self.pair.pcb,location=prefix+path)
                with self.subTest(path=path,prefix=prefix,consumer="direct"):
                    self.assertEqual(ep.compare_saved_pcb_nets(self.snapshot,source),self.DIRECT)
                with self.subTest(path=path,prefix=prefix,consumer="dual"):
                    self.assertEqual(self.inspect(pair=replace(self.pair,pcb=source))["dual_netlist"],self.DUAL)

    def test_schematic_and_pin_aliases(self):
        for path in self.NATIVE:
            for prefix in ("./",".//./"):
                loc=prefix+path
                with self.subTest(path=path,prefix=prefix,role="schematic"):
                    self.assertEqual(self.inspect(pair=replace(self.pair,schematic=replace(self.pair.schematic,location=loc)))["dual_netlist"],self.DUAL)
                with self.subTest(path=path,prefix=prefix,role="pin"):
                    end=self.inspect(pin=replace(self.pin,location=loc))["native_endpoints"]
                    self.assertEqual(end["state"],"UNVERIFIED")
                    self.assertEqual(end["gaps"],({"reason":"independent_pin_inventory_unverified"},))

    def test_intent_aliases(self):
        for path in self.NATIVE:
            for prefix in ("./",".//./"):
                with self.subTest(path=path,prefix=prefix):
                    result=self.inspect(intent=replace(self.intent,location=prefix+path))["assembly"]
                    self.assertEqual(result["intent"],self.INTENT)
                    self.assertEqual(result["saved_comparison"]["issues"][0]["reason"],"assembly_intent_source_or_cut_unverified")

    def test_excluded_spelling_preserves_raw_location(self):
        path="图 .epcb2"
        variants=("other/"+path,"."+path,"/"+path,path+"/",path+"/.","../"+path,"x/../"+path,
                  ".\\ "+path,"./"+path+"?","./"+path+"#"," ./"+path,"./"+path+" ","./图 .EPCB2",
                  "\n./"+path,".."+path,"./x:"+path)
        for loc in variants:
            with self.subTest(loc=loc):
                source=replace(self.pair.pcb,location=loc)
                direct=ep.compare_saved_pcb_nets(self.snapshot,source)
                dual=self.inspect(pair=replace(self.pair,pcb=source))["dual_netlist"]
                self.assertEqual(direct["state"],"MATCH")
                self.assertEqual(direct["source"]["location"],loc)
                self.assertEqual(dual["state"],"MATCH")
                self.assertEqual(dual["sources"][1]["location"],loc)

    def test_literal_digest_cut_and_external_distinction(self):
        s=self.snapshot;path=s.pcb.relative_path
        for source in (replace(self.pair.pcb,location=path),
                       replace(self.pair.pcb,data=s.entry.data,expected_sha256=s.entry.sha256),
                       replace(self.pair.pcb,location="./"+path,revision="older"),
                       replace(self.pair.pcb,location="./"+path,expected_sha256="0"*64)):
            self.assertEqual(ep.compare_saved_pcb_nets(s,source),self.DIRECT)
            self.assertEqual(self.inspect(pair=replace(self.pair,pcb=source))["dual_netlist"],self.DUAL)
        sch=replace(self.pair.schematic,location="external/table.json")
        pcb=replace(self.pair.pcb,location="./external/table.json")
        self.assertEqual(self.inspect(pair=ep.IndependentNetlists(sch,pcb))["dual_netlist"]["state"],"MATCH")
        self.assertEqual(self.inspect(pair=ep.IndependentNetlists(sch,replace(pcb,location=sch.location)))["dual_netlist"],{"state":"UNVERIFIED","reason":"netlist_sources_not_distinct"})
        pin=replace(self.pin,location="external/pin.json")
        intent=replace(self.intent,location="./external/pin.json")
        self.assertEqual(self.inspect(pin=pin,intent=intent)["assembly"]["intent"]["state"],"READ")
        self.assertEqual(self.inspect(pin=pin,intent=replace(intent,location=pin.location))["assembly"]["intent"],{"state":"UNVERIFIED","reason":"assembly_intent_source_not_distinct"})

    def test_independent_hard_01_survives_other_rejections_and_restore(self):
        body=json.loads(self.pair.pcb.data)
        body["components"]["pcb:71"]["pinInfoMap"]["01"]["net"]="WRONG"
        data=json.dumps(body,ensure_ascii=False).encode()
        wrong=replace(self.pair.pcb,data=data,expected_sha256=sha256(data).hexdigest())
        before=ep.compare_saved_pcb_nets(self.snapshot,wrong)
        self.assertEqual(before["state"],"MISMATCH")
        row=before["issues"][0]
        self.assertEqual((row["uid"],row["pin"],row["saved_source"]["line"]),("gge-稳定-3","01",15))
        self.assertEqual(row["comparison"]["input"]["location"],"/components/pcb:71/pinInfoMap/01/net")
        self.assertEqual(row["comparison"]["saved"]["location"],"图 .epcb2:15")
        pair=replace(self.pair,pcb=wrong);alias="./"+self.snapshot.pcb.relative_path
        for role in ("sch","pin","intent"):
            with self.subTest(role=role):
                if role=="sch":
                    full=self.inspect(pair=replace(pair,schematic=replace(pair.schematic,location=alias)))
                    self.assertEqual(full["dual_netlist"],self.DUAL)
                elif role=="pin":
                    full=self.inspect(pair=pair,pin=replace(self.pin,location=alias))
                    self.assertEqual(full["native_endpoints"]["state"],"UNVERIFIED")
                else:
                    full=self.inspect(pair=pair,intent=replace(self.intent,location=alias))
                    self.assertEqual(full["assembly"]["intent"],self.INTENT)
            self.assertEqual(ep.compare_saved_pcb_nets(self.snapshot,wrong),before)
        bad=replace(wrong,location=alias)
        with self.subTest(role="pcb",consumer="direct"):
            self.assertEqual(ep.compare_saved_pcb_nets(self.snapshot,bad),self.DIRECT)
        with self.subTest(role="pcb",consumer="dual"):
            self.assertEqual(self.inspect(pair=replace(self.pair,pcb=bad))["dual_netlist"],self.DUAL)
        self.assertEqual(ep.compare_saved_pcb_nets(self.snapshot,self.pair.pcb)["state"],"MATCH")
