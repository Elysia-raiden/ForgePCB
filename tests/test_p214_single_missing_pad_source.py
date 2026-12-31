"""Exact same-cut missing PAD_NET localization without releasing sibling rows."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import json

from forgepcb import native_file_pads as pads, native_files as native, pcb_preflight, project
import test_build_join as maker
import test_native_poses as grammar


class SingleMissingPadSourceTests(TestCase):
    def fixture(self, missing=(), wrong=False):
        directory=TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root=Path(directory.name)
        entry=root/"entry.eprj3"
        page=root/"page.esch2"
        pcb=root/"board.epcb2"
        entry.write_text(json.dumps({"format":"folder","name":"test214","profile":{"pcbs":{"pcb214":{}},"sheets":{"page214":{}}}}),encoding="utf8")
        page.write_bytes(grammar.doc("SCH_PAGE","page214").encode())
        rows=[("CANVAS","CANVAS",dict(originX=0,originY=0,unit="mil"))]
        for layer,role in ((1,"TOP"),(2,"BOTTOM")):
            rows.extend((("LAYER",["LAYER",layer],dict(layerId=layer,layerType=role,use=True)),
                         ("LAYER_PHYS",["LAYER_PHYS",layer],dict(zIndex=layer))))
        for owner,uid,ref,x in (("local-a","saved-a","X1",80),("local-b","saved-b","X2",220)):
            rows.append(("COMPONENT",owner,dict(attrs={},x=x,y=120,angle=0,layerId=1,locked=False)))
            for key,val in (("Designator",ref),("Unique ID",uid),("Footprint","common-package")):
                rows.append(("ATTR",owner+":"+key,dict(parentId=owner,key=key,value=val)))
            for pin,local in (("1","p1"),("007","p7")):
                if (owner,pin) not in missing:
                    key="p1" if wrong and owner=="local-a" and pin=="007" else local
                    rows.append(("PAD_NET",["PAD_NET",owner,pin,key],dict(padNet=owner+pin)))
        embedded=[("CANVAS","CANVAS",dict(originX=0,originY=0,unit="mil"))]
        for pin,local,x in (("1","p1",0),("007","p7",40)):
            embedded.append(("PAD",local,dict(num=pin,centerX=x,centerY=0,layerId=1,padAngle=0,hole=None,
                specialPad=[],defaultPad=dict(padType="RECT",width=20,height=22,radius=0))))
        pcb.write_bytes((maker.text_doc("PCB","pcb214",rows)+maker.text_doc("FOOTPRINT","common-package",embedded)).encode())
        files=native.NativeFileSet(entry,(page,),pcb)
        held=native.NativeFileIdentity("fixture214","v1","test214",tuple(
            native.ExpectedNativeFile(p.name,role,doc,sha256(p.read_bytes()).hexdigest())
            for p,role,doc in ((entry,"ENTRY",None),(page,"SCHEMATIC","page214"),(pcb,"PCB","pcb214"))))
        report,snapshot=native._inspect(files,expected=held)
        self.assertEqual(report.identity_state,"MATCH")
        physical={}
        domain=None
        for n,raw in enumerate(pcb.read_bytes().splitlines(),1):
            a,_,b=raw.partition(b"||");head=json.loads(a);body=json.loads(b[:-1])
            if head["type"]=="DOCHEAD":
                domain=body["uuid"]
            physical[(domain,head["id"])]=n
        return snapshot,physical

    def observe(self,snapshot,**kw):
        with (patch.object(Path,"open",side_effect=AssertionError("unexpected path read")),
              patch.object(pcb_preflight,"_read",side_effect=AssertionError("unexpected directory read")),
              patch.object(project,"snapshot",side_effect=AssertionError("unexpected scan"))):
            return pads.inspect(snapshot,**kw)

    def test_single_gap_precise_on_each_owner_and_no_sibling_projection(self):
        for owner,pin,local in (("local-a","007","p7"),("local-b","1","p1")):
            with self.subTest(owner=owner):
                snapshot,raw=self.fixture(((owner,pin),))
                result=self.observe(snapshot)
                self.assertEqual(result["assignments"],dict(state="UNVERIFIED",items=[]))
                self.assertEqual(result["status"],"UNVERIFIED")
                gap,=(x for x in result["gaps"] if x["code"]=="PAD_NET_COVERAGE")
                self.assertEqual(gap["location"]["line"],raw[("pcb214",owner)])
                self.assertEqual(gap["pin"],pin)
                pad,=gap["related"]
                self.assertEqual((pad["path"],pad["domain"],pad["document"],pad["kind"],pad["object_id"],pad["line"]),
                                 ("board.epcb2","FOOTPRINT","common-package","PAD",local,raw[("common-package",local)]))
                self.assertEqual(result["board_frame"],dict(state="UNVERIFIED"))
                partial=self.observe(snapshot,partial_assignments=True)
                self.assertEqual(len(partial["assignments"]["items"]),3)

    def test_multiple_missing_or_other_error_preserve_old_ambiguity(self):
        snapshot,_=self.fixture((("local-a","007"),("local-b","1")))
        found=self.observe(snapshot)
        gap,=(x for x in found["gaps"] if x["code"]=="PAD_NET_COVERAGE")
        self.assertNotIn("pin",gap)
        self.assertNotIn("related",gap)
        self.assertEqual(found["assignments"],dict(state="UNVERIFIED",items=[]))
        wrong,_=self.fixture(wrong=True)
        gap,=(x for x in self.observe(wrong)["gaps"] if x["code"]=="PAD_NET_OWNER")
        self.assertNotIn("pin",gap)

    def test_normal_and_distinct_geometry_lane_not_changed(self):
        snapshot,_=self.fixture()
        self.assertEqual(len(self.observe(snapshot)["assignments"]["items"]),4)
        missing,_=self.fixture((("local-a","007"),))
        result=self.observe(missing,compare=("rectangular_copper",))
        gap,=(x for x in result["gaps"] if x["code"]=="PAD_NET_COVERAGE")
        self.assertNotIn("pin",gap)
        self.assertNotIn("related",gap)
        self.assertEqual(result["assignments"],dict(state="UNVERIFIED",items=[]))
        self.assertEqual(self.observe(None)["assignments"],dict(state="UNVERIFIED",items=[]))
