"""Exact saved-cut refusal for snapshot project-name or role-slot mismatch."""
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.native_file_endpoints import inspect, read_saved_pcb_endpoints
from test_a22_native_file_endpoints import NativeFileEndpointsTests as _A22


class SnapshotRolesTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory(); self.addCleanup(temp.cleanup)
        f = _A22(); f.root = Path(temp.name)
        self.snapshot, self.fp = f.capture()
        self.inv = f.inventory(); self.nets = f.netlists(self.fp)
        held = f.assembly_intent(self.fp); d = json.loads(held.data)
        d["parts"][0]["pins"] = {"01": {}, "1": {}}
        raw = json.dumps(d, ensure_ascii=False).encode()
        self.intent = replace(held, data=raw, expected_sha256=sha256(raw).hexdigest())
        by_path = {v.relative_path: v for v in self.snapshot.pages}
        self.p = by_path["页 p.esch2"]; self.added = by_path["页 added.esch2"]
        self.original_paths = ("入口 .eprj3", "图 .epcb2", "页 p.esch2", "页 added.esch2", held.location)
        self.disk = {p: (f.root/p).read_bytes() for p in self.original_paths}
        self.root = f.root

    def expected(self, reason):
        return {
            "native_endpoints": {"state": "UNVERIFIED", "pages": (), "components": (), "gaps": ({"reason": reason},)},
            "dual_netlist": {"state": "UNVERIFIED", "reason": reason},
            "unverified": {"footprint_pad_geometry": "embedded_footprint_pad_readback_not_available",
                           "schematic_pin_connectivity": "static_projection_uses_pcb_pad_net_not_schematic_pin_graph",
                           "drc": "independent_native_drc_missing", "layout": "independent_layout_evidence_missing"},
            "assembly": {"state": "UNVERIFIED",
                         "reconcile": "missing_same_cut_intent_verification_report_and_tables",
                         "pose_audit": "missing_same_cut_intent_report_tables_and_native_pose_observations",
                         "intent": {"state": "UNVERIFIED", "reason": reason},
                         "saved_comparison": {"state": "UNVERIFIED", "scope": "declared_vs_saved_identity_pins_footprint_face",
                             "objects": (), "issues": ({"state": "UNVERIFIED", "reason": reason, "field": "assembly",
                               "uid": None, "locator": None,
                               "next_action": "provide_independently_retained_same_version_declaration"},)}}}

    def both(self, s):
        before = tuple((v.relative_path,v.role,v.data,v.sha256) for v in (s.entry,*s.pages,s.pcb))
        x = inspect(s, pin_inventory=self.inv, netlists=self.nets, assembly_intent=self.intent)
        y = read_saved_pcb_endpoints(s)
        self.assertEqual(tuple((v.relative_path,v.role,v.data,v.sha256) for v in (s.entry,*s.pages,s.pcb)), before)
        self.assertEqual({p:(self.root/p).read_bytes() for p in self.original_paths}, self.disk)
        return x,y

    def blocked(self, s, reason="native_file_cut_unverified", saved_reason="saved_endpoint_cut_unverified"):
        x,y=self.both(s)
        self.assertEqual(y, {"state":"UNVERIFIED","observed_fingerprint":None,"items":(),
                             "issues":({"reason":saved_reason,"file":None,"line":None,"owner_id":None,
                                        "object_id":None,"pin":None,"native_object_id":None},)})
        self.assertEqual(x, self.expected(reason))

    def test_project_name_exact(self):
        for name in ("工程-异名", "工程 "):
            with self.subTest(name=name):
                self.blocked(replace(self.snapshot, project_name=name))

    def test_board_and_page_slots(self):
        s=self.snapshot
        for page, other in ((self.p,self.added),(self.added,self.p)):
            with self.subTest(page=page.relative_path):
                self.blocked(replace(s,pcb=page,pages=(s.pcb,other)))

    def test_entry_and_other_slots(self):
        s=self.snapshot
        variants=[replace(s,entry=s.pcb,pcb=s.entry),
                  replace(s,entry=self.p,pages=(s.entry,self.added)),
                  replace(s,entry=self.added,pages=(self.p,s.entry))]
        for v in variants:
            with self.subTest(entry=v.entry.relative_path):
                self.blocked(v)

    def test_three_way_cycle(self):
        s=self.snapshot
        self.blocked(replace(s,entry=self.added,pages=(self.p,s.pcb),pcb=s.entry))

    def test_page_permutation_and_restore(self):
        s=self.snapshot
        cases=(s, replace(s,pages=tuple(reversed(s.pages))), s)
        retained=[]
        for v in cases:
            x,y=self.both(v); retained.append((x,y))
            self.assertEqual((x["native_endpoints"]["state"],x["dual_netlist"]["state"],
                              x["assembly"]["intent"]["state"],x["assembly"]["saved_comparison"]["state"]),("READ","MATCH","READ","MATCH"))
            self.assertEqual([p["location"] for p in x["native_endpoints"]["pages"]],[p.relative_path for p in v.pages])
            self.assertEqual(x["assembly"]["state"],"UNVERIFIED")
            comp,=x["native_endpoints"]["components"]
            self.assertEqual((comp["uid"],comp["designator"],comp["footprint"]),("gge-稳定-3","β-417","PKG-8"))
            self.assertEqual([(a["number"],a["local_pad_id"],a["pcb_pad_net"]) for a in comp["pins"]],
                             [("01","e7","$3"),("1","e8","$3")])
            self.assertEqual(y["state"],"READ")
        self.assertEqual(retained[0],retained[2])
        self.assertEqual(retained[0][1],retained[1][1])

    def test_identity_and_old_cut_checks_precede(self):
        s=self.snapshot
        for v in (replace(s,matched_identity=None),replace(s,matched_identity=None,project_name="other"),
                  replace(s,matched_identity=None,entry=s.pcb,pcb=s.entry)):
            self.blocked(v, "independent_native_identity_required", "independent_saved_endpoint_identity_required")
        self.blocked(replace(s,observed_fingerprint="0"*64))
        self.blocked(replace(s,pcb=replace(s.pcb,data=s.pcb.data+b"\n")))
