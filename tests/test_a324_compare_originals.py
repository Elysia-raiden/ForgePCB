"""A324: only direct saved PCB-net comparison rejects malformed original shapes."""
import json
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase

from forgepcb import native_file_endpoints as consumer
from forgepcb.native_files import NativeFile
from test_a22_native_file_endpoints import NativeFileEndpointsTests
from test_a23_native_assembly_saved import A23SavedAssemblyTests


class A324CompareOriginalsTests(TestCase):
    CUT = {"state":"UNVERIFIED","reason":"pcb_netlist_source_or_cut_unverified"}
    SAVED_CUT = {"state":"UNVERIFIED","reason":"saved_endpoint_cut_unverified"}

    def setUp(self):
        owner = A23SavedAssemblyTests("test_saved_bottom_270_and_literal_roster_match_declared_dnp_not_physical_assembly")
        owner.setUp()
        self.addCleanup(owner.doCleanups)
        owner.capture()
        self.snapshot = owner.snapshot
        self.source = NativeFileEndpointsTests.netlists(self, owner.fp).pcb
        self.good={"state":"MATCH","scope":"saved_pcb_pad_net_vs_retained_pcb_netlist_only",
                   "source":{"role":"PCB","location":self.source.location,"sha256":self.source.expected_sha256},
                   "coverage":{"saved":2,"retained":2,"common":2},"issues":[]}
        self.assertIs(type(self.snapshot.pages),tuple)
        self.assertEqual(len(self.snapshot.pages),2)
        for row in (self.snapshot.entry,*self.snapshot.pages,self.snapshot.pcb):
            self.assertIs(type(row),NativeFile)
            self.assertIs(type(row.data),bytes)

    def mutate(self, slot, row):
        s=self.snapshot
        if slot in ("entry","pcb"):
            return replace(s,**{slot:row})
        pages=list(s.pages)
        pages[int(slot[-1])]=row
        return replace(s,pages=tuple(pages))

    def originals(self):
        s=self.snapshot
        return (("entry",s.entry),("page0",s.pages[0]),("page1",s.pages[1]),("pcb",s.pcb))

    def test_malformed_page_collection(self):
        class TupleChild(tuple):pass
        for pages in (None,7,list(self.snapshot.pages),TupleChild(self.snapshot.pages)):
            with self.subTest(shape=type(pages).__name__):
                self.assertEqual(consumer.compare_saved_pcb_nets(replace(self.snapshot,pages=pages),self.source),self.CUT)

    def test_malformed_original_rows(self):
        class FileChild(NativeFile):pass
        for slot,old in self.originals():
            for value in (None,FileChild(old.relative_path,old.role,old.document_id,old.sha256,old.data),
                          SimpleNamespace(relative_path=old.relative_path,role=old.role,document_id=old.document_id,
                                          sha256=old.sha256,data=old.data)):
                with self.subTest(slot=slot,shape=type(value).__name__):
                    self.assertEqual(consumer.compare_saved_pcb_nets(self.mutate(slot,value),self.source),self.CUT)

    def test_malformed_original_data(self):
        class BytesChild(bytes):pass
        for slot,old in self.originals():
            for data in (bytearray(old.data),BytesChild(old.data),memoryview(old.data),None,old.data.decode()):
                with self.subTest(slot=slot,shape=type(data).__name__):
                    modified=replace(old,data=data)
                    self.assertEqual(consumer.compare_saved_pcb_nets(self.mutate(slot,modified),self.source),self.CUT)

    def test_valid_shape_and_early_source_precedence(self):
        s=self.snapshot
        self.assertEqual(consumer.compare_saved_pcb_nets(s,self.source),self.good)
        self.assertEqual(consumer.compare_saved_pcb_nets(replace(s,pages=tuple(reversed(s.pages))),self.source),self.good)
        for pages in ((),s.pages[:1]):
            self.assertEqual(consumer.compare_saved_pcb_nets(replace(s,pages=pages),self.source),self.SAVED_CUT)
        for slot,row in self.originals():
            wrong=replace(row,role="SCHEMATIC" if slot in ("entry","pcb") else "PCB")
            self.assertEqual(consumer.compare_saved_pcb_nets(self.mutate(slot,wrong),self.source),self.SAVED_CUT)
        cases=((replace(s,matched_identity=None,pages=None),self.source),
               (replace(s,pages=None),replace(self.source,role="SCHEMATIC")),
               (replace(s,pcb=None),replace(self.source,expected_sha256="0"*64)),
               (replace(s,entry=None),replace(self.source,revision="older")))
        for snap,src in cases:
            self.assertEqual(consumer.compare_saved_pcb_nets(snap,src),self.CUT)

    def changed_source(self,body):
        data=json.dumps(body,ensure_ascii=False).encode()
        return replace(self.source,data=data,expected_sha256=sha256(data).hexdigest())

    def test_true_hard_01_locator_then_restore(self):
        body=json.loads(self.source.data)
        body["components"]["pcb:71"]["pinInfoMap"]["01"]["net"]="WRONG"
        wrong=self.changed_source(body)
        uid="gge-稳定-3";owner="789810ffbbcc2a1c"
        wanted={"state":"MISMATCH","scope":"saved_pcb_pad_net_vs_retained_pcb_netlist_only",
                "source":{"role":"PCB","location":wrong.location,"sha256":wrong.expected_sha256},
                "coverage":{"saved":2,"retained":2,"common":2},
                "issues":[{"reason":"pcb_pad_net_mismatch","uid":uid,"pin":"01","owner_id":owner,"local_pad_id":"e7",
                           "saved_source":{"path":"图 .epcb2","line":15,"domain":"PCB","document":"board-id",
                                           "kind":"PAD_NET","object_id":'["PAD_NET","789810ffbbcc2a1c","01","e7"]'},
                           "comparison":{"input":{"role":"pcb_netlist","file":wrong.location,"object_id":uid,
                                                  "raw":{"pin":"01","net":"WRONG"},"location":"/components/pcb:71/pinInfoMap/01/net"},
                                         "saved":{"role":"saved_pcb","file":"图 .epcb2","object_id":uid,
                                                  "raw":{"pin":"01","net":"$3"},"location":"图 .epcb2:15"}}}]}
        self.assertEqual(consumer.compare_saved_pcb_nets(self.snapshot,wrong),wanted)
        self.assertEqual(consumer.compare_saved_pcb_nets(replace(self.snapshot,pages=tuple(reversed(self.snapshot.pages))),wrong),wanted)
        with self.subTest(bad_entry="bytearray"):
            snap=replace(self.snapshot,entry=replace(self.snapshot.entry,data=bytearray(self.snapshot.entry.data)))
            self.assertEqual(consumer.compare_saved_pcb_nets(snap,wrong),self.CUT)
        self.assertEqual(consumer.compare_saved_pcb_nets(self.snapshot,self.source),self.good)

    def test_source_conflict_and_parse_protection(self):
        s=self.snapshot;src=self.source
        for bad in (replace(src,location=s.entry.relative_path),
                    replace(src,data=s.entry.data,expected_sha256=s.entry.sha256),
                    replace(src,native_fingerprint="0"*64),replace(src,expected_sha256="0"*64)):
            self.assertEqual(consumer.compare_saved_pcb_nets(s,bad),self.CUT)
        body=json.loads(src.data)
        body["projectId"]="other"
        self.assertEqual(consumer.compare_saved_pcb_nets(s,self.changed_source(body)),
                         {"state":"UNVERIFIED","reason":"netlist_project_unverified"})
        for bad in (self.changed_source({}),replace(src,data=b"{",expected_sha256=sha256(b"{").hexdigest())):
            self.assertEqual(consumer.compare_saved_pcb_nets(s,bad),{"state":"UNVERIFIED","reason":"invalid_netlist_original"})
        self.assertEqual(consumer.compare_saved_pcb_nets(s,src),self.good)
