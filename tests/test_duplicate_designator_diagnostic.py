"""Portable tests: prove the duplicate diagnostic follows the real parse stop."""
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import __main__ as main, native_file_endpoints, nets
import test_a44_f_same_version as fixture

SLOT = "duplicate_designator_diagnostic"


def pointer(data, path):
    for part in path.split("/")[1:]:
        data = data[part.replace("~1", "/").replace("~0", "~")]
    return data


class DuplicateDesignatorDiagnosticTests(TestCase):
    def make(self, change):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        _, raw, slots = fixture.inputs("BASE")
        originals = [json.loads(raw[slots[r]]) for r in ("schematic_netlist", "pcb_netlist")]
        for role, data in zip(("SCHEMATIC", "PCB"), originals, strict=True):
            data["test_operand_role"] = role  # only for the parse-call spy
        change(*originals)
        binding = json.loads(raw["evidence.json"])
        for r, obj in zip(("schematic", "pcb"), originals, strict=True):
            name = slots[r + "_netlist"]
            raw[name] = fixture.wire(obj)
            binding["netlists"][r]["sha256"] = sha256(raw[name]).hexdigest()
        raw["evidence.json"] = fixture.wire(binding)
        for name, payload in raw.items():
            (root / name).write_bytes(payload)
        args = ["native-files", "inspect", "--entry", str(root / "A44-F.eprj3"), "--pcb", str(root / "board.epcb2"),
                "--page", str(root / "first.esch2"), "--page", str(root / "second.esch2"),
                "--identity", str(root / "identity.json"), "--evidence", str(root / "evidence.json"),
                "--schematic-netlist", str(root / slots["schematic_netlist"]),
                "--pcb-netlist", str(root / slots["pcb_netlist"])]
        return args, originals

    def run_cli(self, args, *, strict=True, replacement=None):
        called = []
        real = replacement or nets.parse

        def observe(doc):
            called.append(doc.get("test_operand_role"))
            return real(doc)

        wire = StringIO()
        with patch.object(nets, "parse", side_effect=observe), redirect_stdout(wire):
            rc = main.main(args + (["--require", "dual-netlist"] if strict else []))
        return rc, json.loads(wire.getvalue()), called

    def withheld(self, op):
        rc, result, calls = op
        first = result["strict"]["summary"]["first"]
        self.assertEqual((rc, result["strict"]["state"], first["state"], first["reason"]),
                         (1, "UNVERIFIED", "UNVERIFIED", "invalid_netlist_original"))
        issue, = result["strict"]["domains"][0]["issues"]
        self.assertEqual(first.get(SLOT), issue.get(SLOT))
        return first.get(SLOT), calls

    def collide(self, doc, *, same_uid=False, key=None):
        table = doc["components"]
        keys = tuple(table)
        a, b = table.values()
        b["props"]["Designator"] = a["props"]["Designator"]
        if same_uid:
            b["props"]["Unique ID"] = a["props"]["Unique ID"]
        if key:
            table[key] = table.pop(keys[1])
        return b

    def bad_pin(self, doc):
        row = next(iter(doc["components"].values()))
        next(iter(row["pinInfoMap"].values()))["number"] = "unrelated broken first pin"

    def test_other_role_earlier_error_prevents_candidate_from_finding_pcb_duplicate(self):
        def change(sch, pcb):
            self.bad_pin(sch)
            self.collide(pcb)
        args, _ = self.make(change)
        diag, calls = self.withheld(self.run_cli(args))
        self.assertEqual(calls, ["SCHEMATIC"])
        self.assertIsNone(diag)

    def test_same_role_earlier_pin_error_does_not_scan_later_duplicate(self):
        def change(sch, pcb):
            self.collide(pcb)
            self.bad_pin(pcb)
        args, _ = self.make(change)
        diag, calls = self.withheld(self.run_cli(args))
        self.assertEqual(calls, ["SCHEMATIC", "PCB"])
        self.assertIsNone(diag)

    def test_both_roles_repeat_only_reports_the_first_reached_role(self):
        def change(sch, pcb):
            self.collide(sch, key="sch~/record")
            self.collide(pcb, key="later-pcb-role")
        args, originals = self.make(change)
        diag, calls = self.withheld(self.run_cli(args))
        self.assertEqual(calls, ["SCHEMATIC"])
        self.assertEqual(diag["role"], "schematic_netlist")
        self.assertEqual(len(diag["operands"]), 2)
        self.assertIn("/components/sch~0~1record/props/Designator",
                      {r["location"] for r in diag["operands"]})
        for r in diag["operands"]:
            self.assertEqual(pointer(originals[0],r["location"]),diag["designator"])

    def test_first_reached_pcb_collision_and_original_keys(self):
        def change(sch, pcb):
            self.collide(pcb, key="pcb~/record")
            rows=pcb["components"]
            for key,uid in (("later1","later-uid-enter"),("later2","later-uid-repeat")):
                body=deepcopy(next(iter(rows.values())))
                body["props"]["Unique ID"]=uid
                body["props"]["Designator"]="LATER-DUPLICATE"
                rows[key]=body
        args, originals = self.make(change)
        diag, calls = self.withheld(self.run_cli(args))
        self.assertEqual(calls, ["SCHEMATIC", "PCB"])
        self.assertEqual(diag["role"], "pcb_netlist")
        self.assertEqual(diag["uid_uniqueness"], "not_verified_outside_visited_prefix")
        self.assertEqual(len(diag["operands"]), 2)
        self.assertNotIn("LATER-DUPLICATE", json.dumps(diag))
        self.assertIn("/components/pcb~0~1record/props/Designator",
                      {r["location"] for r in diag["operands"]})
        for r in diag["operands"]:
            loc=r["location"]
            self.assertEqual(pointer(originals[1],loc),diag["designator"])
            self.assertEqual(pointer(originals[1],loc.removesuffix("/Designator")+"/Unique ID"),r["observed_uid"])
        ordinary=self.run_cli(args,strict=False)
        self.assertNotIn(SLOT,json.dumps(ordinary[1]))

    def test_uid_only_is_not_a_name_collision_and_composite_has_no_unique_location(self):
        def uid_only(sch, pcb):
            a,b=pcb["components"].values()
            b["props"]["Unique ID"]=a["props"]["Unique ID"]
        def both(sch, pcb):
            self.collide(pcb,same_uid=True)
        a,_=self.make(uid_only)
        b,_=self.make(both)
        uid_only_diag, _ = self.withheld(self.run_cli(a))
        both_diag,calls = self.withheld(self.run_cli(b))
        self.assertIsNone(uid_only_diag)
        self.assertEqual(calls,["SCHEMATIC","PCB"])
        self.assertEqual(len(both_diag["operands"]),2)
        for r in both_diag["operands"]:
            self.assertNotIn("location",r)
            self.assertEqual(r["reason"],"duplicate_uid_in_visited_prefix")

    def test_unstructured_same_message_cannot_trigger_and_public_error_is_unchanged(self):
        args, docs = self.make(lambda sch,pcb:self.collide(pcb))
        with self.assertRaises(ValueError) as caught:
            nets.parse(docs[1])
        self.assertIs(type(caught.exception),ValueError)
        ref = next(iter(docs[1]["components"].values()))["props"]["Designator"]
        self.assertEqual(str(caught.exception), f"器件身份重复：{ref}；不自动合并")
        def plain(data):
            raise ValueError(str(caught.exception))
        diagnostic,calls=self.withheld(self.run_cli(args,replacement=plain))
        self.assertEqual(calls,["SCHEMATIC"])
        self.assertIsNone(diagnostic)

    def test_retained_operand_drift_removes_computed_diagnostic(self):
        args,_=self.make(lambda sch,pcb:self.collide(pcb))
        target=Path(args[args.index("--pcb-netlist")+1])
        real=native_file_endpoints._duplicate_designator_diagnostic

        def change(source,cause):
            found=real(source,cause)
            self.assertIsNotNone(found)
            target.write_bytes(target.read_bytes()+b"\n")
            return found
        with patch.object(native_file_endpoints,"_duplicate_designator_diagnostic",side_effect=change):
            rc,report,calls=self.run_cli(args)
        self.assertEqual(calls,["SCHEMATIC","PCB"])
        first=report["strict"]["summary"]["first"]
        self.assertEqual((rc,report["state"],report["strict"]["state"],first["reason"]),
                         (1,"HOLD","UNVERIFIED","consumer_input_drifted"))
        self.assertNotIn(SLOT,first)
