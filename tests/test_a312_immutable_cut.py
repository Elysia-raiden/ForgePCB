"""A312 consumer-local immutable NativeFile cut guard, existing A23 fixture only."""
from dataclasses import replace, fields
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest import TestCase

import test_a23_native_assembly_saved as established
import test_a22_native_file_endpoints as endpoints
from forgepcb import native_file_endpoints as consumer
from forgepcb.native_files import NativeFile


class A312ImmutableCutTests(TestCase):
    def setUp(self):
        fixture = established.A23SavedAssemblyTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.capture()
        self.snapshot = fixture.snapshot
        self.pins = endpoints.NativeFileEndpointsTests.inventory(fixture)
        self.pair = endpoints.NativeFileEndpointsTests.netlists(fixture, fixture.fp)
        raw = json.dumps(fixture.declaration(), ensure_ascii=False).encode("utf-8")
        self.intent = consumer.PinnedAssemblyIntent("A312-held-intent", "intent.json",
                                                   raw, sha256(raw).hexdigest(), "r1", fixture.fp)

    def inspect(self, s, pair=None):
        return consumer.inspect(s, pin_inventory=self.pins, netlists=self.pair if pair is None else pair,
                                assembly_intent=self.intent)

    def at(self, slot, value):
        s = self.snapshot
        if slot in ("entry", "pcb"):
            return replace(s, **{slot: value})
        return replace(s, pages=tuple(value if i == slot else x for i, x in enumerate(s.pages)))

    def rows(self):
        s = self.snapshot
        return (("entry", s.entry), ("pcb", s.pcb), *enumerate(s.pages))

    def cut(self, s, *, compare=True, compare_reason="saved_endpoint_cut_unverified"):
        direct = consumer.read_saved_pcb_endpoints(s)
        self.assertEqual((direct["state"], direct["observed_fingerprint"], direct["items"]),
                         ("UNVERIFIED", None, ()))
        issue, = direct["issues"]
        self.assertEqual(issue["reason"], "saved_endpoint_cut_unverified")
        self.assertTrue(all(v is None for k, v in issue.items() if k != "reason"))
        whole = self.inspect(s)
        self.assertEqual(whole["native_endpoints"], dict(state="UNVERIFIED", pages=(), components=(),
                                                         gaps=({"reason": "native_file_cut_unverified"},)))
        self.assertEqual(whole["dual_netlist"], dict(state="UNVERIFIED", reason="native_file_cut_unverified"))
        self.assertEqual(whole["assembly"]["intent"], dict(state="UNVERIFIED", reason="native_file_cut_unverified"))
        self.assertEqual(whole["assembly"]["saved_comparison"]["objects"], ())
        if compare:
            self.assertEqual(consumer.compare_saved_pcb_nets(s, self.pair.pcb),
                             dict(state="UNVERIFIED", reason=compare_reason))

    def test_page_list_tuple_subclass_and_noniterable_are_cut_not_read(self):
        class OtherTuple(tuple):
            pass
        for pages in (list(self.snapshot.pages), OtherTuple(self.snapshot.pages), None, 7):
            with self.subTest(kind=type(pages).__name__):
                self.cut(replace(self.snapshot, pages=pages), compare=pages is not None and type(pages) is not int,
                         compare_reason="pcb_netlist_source_or_cut_unverified")

    def test_each_native_role_mutable_and_view_same_bytes_rejected(self):
        for slot, row in self.rows():
            for factory in (bytearray, memoryview):
                with self.subTest(slot=slot, type=factory.__name__):
                    self.cut(self.at(slot, replace(row, data=factory(row.data))),
                             compare_reason="pcb_netlist_source_or_cut_unverified")

    def test_strict_bytes_subclass_not_admitted(self):
        class ByteChild(bytes):
            pass
        for slot, row in self.rows():
            with self.subTest(slot=slot):
                self.cut(self.at(slot, replace(row, data=ByteChild(row.data))),
                         compare_reason="pcb_netlist_source_or_cut_unverified")

    def test_strict_file_type_and_bad_row_not_dereferenced(self):
        class OtherFile(NativeFile):
            pass
        class Poison:
            def __getattr__(self, key):
                raise AssertionError("not a NativeFile; do not touch its fields")
        for slot, row in self.rows():
            values = {f.name: getattr(row, f.name) for f in fields(row)}
            for supplied in (OtherFile(**values), SimpleNamespace(**values), Poison()):
                with self.subTest(slot=slot, kind=type(supplied).__name__):
                    self.cut(self.at(slot, supplied), compare=not isinstance(supplied, Poison),
                             compare_reason="pcb_netlist_source_or_cut_unverified")

    def test_prior_absent_identity_wins_even_broken_pages(self):
        s = replace(self.snapshot, matched_identity=None, pages=None)
        a = consumer.read_saved_pcb_endpoints(s)
        self.assertEqual(a["issues"][0]["reason"], "independent_saved_endpoint_identity_required")
        self.assertEqual(self.inspect(s)["native_endpoints"]["gaps"][0]["reason"], "independent_native_identity_required")
        self.assertEqual(consumer.compare_saved_pcb_nets(s, self.pair.pcb)["reason"],
                         "pcb_netlist_source_or_cut_unverified")

    def test_valid_reverse_and_real_hard_error_preserved(self):
        s = self.snapshot
        original = consumer.read_saved_pcb_endpoints(s)
        self.assertEqual(original["state"], "READ")
        self.assertEqual([(x["uid"], x["pin"], x["pcb_pad_net"]) for x in original["items"]],
                         [("gge-稳定-3", "01", "$3"), ("gge-稳定-3", "1", "$3")])
        reverse = replace(s, pages=s.pages[::-1])
        self.assertEqual(consumer.read_saved_pcb_endpoints(reverse), original)
        self.assertEqual(self.inspect(reverse)["dual_netlist"]["native_link"]["state"], "MATCH")
        data = json.loads(self.pair.pcb.data)
        next(iter(data["components"].values()))["pinInfoMap"]["01"]["net"] = "$A312-wrong"
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        hard = replace(self.pair.pcb, data=raw, expected_sha256=sha256(raw).hexdigest())
        pair = replace(self.pair, pcb=hard)
        for snapshot in (s, reverse):
            direct = consumer.compare_saved_pcb_nets(snapshot, hard)
            self.assertEqual(direct["state"], "MISMATCH")
            issue, = direct["issues"]
            self.assertEqual((issue["reason"], issue["pin"], issue["saved_source"]["line"]),
                             ("pcb_pad_net_mismatch", "01", 15))
            self.assertEqual(self.inspect(snapshot, pair)["dual_netlist"]["native_link"]["state"], "MISMATCH")
        self.assertEqual(consumer.compare_saved_pcb_nets(s, self.pair.pcb)["state"], "MATCH")
        self.assertEqual(self.inspect(s)["assembly"]["saved_comparison"]["state"], "MATCH")

    def test_wrong_role_and_digest_protection(self):
        for slot, row in self.rows():
            for bad in (replace(row, role="INVALID"), replace(row, sha256="0"*64)):
                with self.subTest(slot=slot, bad=bad.role):
                    self.cut(self.at(slot, bad))

    def test_malformed_cut_cannot_admit_a_hard_table(self):
        s = replace(self.snapshot, entry=replace(self.snapshot.entry, data=bytearray(self.snapshot.entry.data)))
        data = json.loads(self.pair.pcb.data)
        next(iter(data["components"].values()))["pinInfoMap"]["01"]["net"] = "$A312-wrong"
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        hard = replace(self.pair.pcb, data=raw, expected_sha256=sha256(raw).hexdigest())
        self.assertEqual(consumer.compare_saved_pcb_nets(s, hard),
                         dict(state="UNVERIFIED", reason="pcb_netlist_source_or_cut_unverified"))
        self.assertEqual(self.inspect(s, replace(self.pair, pcb=hard))["dual_netlist"],
                         dict(state="UNVERIFIED", reason="native_file_cut_unverified"))
