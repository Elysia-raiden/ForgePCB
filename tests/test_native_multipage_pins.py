"""Actual native-files CLI: opt-in pairing is data, never an acceptance domain."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_strict, native_files, native_multipage_pins, project
from forgepcb.multipage_pin_pairing import Issue
import test_a44_f_same_version as fixture
from test_jlc_adapter import attr, row


DOMAINS = ("dual-netlist", "saved-pcb-nets")
SLOT = native_multipage_pins.SLOT
ROOT = Path(__file__).resolve().parents[1]


class NativeMultipagePinTests(TestCase):
    def make(self, kind):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        _, raw, paths = fixture.inputs("BASE")
        entry = json.loads(raw["A44-F.eprj3"])
        for z, page in enumerate(("a44-first","a44-second"),1):
            entry["profile"]["sheets"][page] = {"uuid":page,"zIndex":3-z if kind == "reordered" else z}
        raw["A44-F.eprj3"] = fixture.wire(entry)
        if kind != "order_only":
            for name, owner, channel in (("first.esch2","sch-a","$1A"),("second.esch2","sch-b","$2B")):
                raw[name] += attr(owner,"Channel ID",
                                  "$1A" if kind == "wrong_page" and owner == "sch-b" else channel,73).encode()
        for role in ("schematic_netlist","pcb_netlist"):
            file = paths[role]
            netlist = json.loads(raw[file])
            for part in netlist["components"].values():
                ref = part["props"]["Designator"]
                part["props"]["Channel ID"] = "$1A" if ref == "U1" else "$2B"
                if role == "pcb_netlist" and ref == "U2" and kind == "duplicate_ref":
                    part["props"]["Designator"] = "U1"
                if role == "pcb_netlist" and ref == "U2" and kind == "duplicate_uid":
                    part["props"]["Unique ID"] = "A44-F-U1"
                if role == "schematic_netlist" and ref == "U2" and kind != "same_nets":
                    part["pinInfoMap"]["01"]["net"] = ""
            raw[file] = fixture.wire(netlist)
        if kind == "duplicate_ref":
            old = attr("pcb-b","Designator","U2",9).encode()
            assert raw["board.epcb2"].count(old) == 1
            raw["board.epcb2"] = raw["board.epcb2"].replace(old,attr("pcb-b","Designator","U1",9).encode())
        if kind == "board_open":
            key = ["PAD_NET","pcb-b","01","e1"]
            old = row("PAD_NET",key,{"padNet":"N21"},16).encode()
            assert raw["board.epcb2"].count(old) == 1
            raw["board.epcb2"] = raw["board.epcb2"].replace(old,row("PAD_NET",key,{"padNet":""},16).encode())
        identity = json.loads(raw["identity.json"])
        for item in identity["files"]:
            item["sha256"] = sha256(raw[item["relative_path"]]).hexdigest()
        evidence = json.loads(raw["evidence.json"])
        evidence["native_fingerprint"] = project.digest({r["relative_path"]:r["sha256"] for r in identity["files"]})
        for key, role in (("schematic","schematic_netlist"),("pcb","pcb_netlist")):
            evidence["netlists"][key]["sha256"] = sha256(raw[paths[role]]).hexdigest()
        if kind == "shared_custody":
            evidence["netlists"]["pcb"]["source_id"] = evidence["netlists"]["schematic"]["source_id"]
        raw["identity.json"], raw["evidence.json"] = fixture.wire(identity),fixture.wire(evidence)
        for name, body in raw.items():
            (root / name).write_bytes(body)
        files = native_files.NativeFileSet(root/"A44-F.eprj3", (root/"first.esch2",root/"second.esch2"), root/"board.epcb2")
        paths = dict(identity_path=root/"identity.json", evidence_path=root/"evidence.json",
                     schematic_netlist_path=root/paths["schematic_netlist"], pcb_netlist_path=root/paths["pcb_netlist"])
        return root,files,paths

    def cold(self, root, paths, *, opt=False, domains=DOMAINS):
        argv = [sys.executable,"-X","utf8","-B","-m","forgepcb","native-files","inspect",
                "--entry","A44-F.eprj3","--page","first.esch2","--page","second.esch2","--pcb","board.epcb2"]
        for role,path in paths.items():
            argv.extend(("--" + role.removesuffix("_path").replace("_","-"),path.name))
        for domain in domains:
            argv.extend(("--require",domain))
        if opt:
            argv.append("--diagnose-multipage-pins")
        before = {p:p.stat().st_mtime_ns for p in root.iterdir()}
        child = subprocess.run(argv,cwd=root,env=dict(os.environ,PYTHONPATH=str(ROOT)),
                               capture_output=True,encoding="utf8",timeout=30)
        self.assertEqual((child.stderr,{p:p.stat().st_mtime_ns for p in root.iterdir()}),("",before))
        return child.returncode,json.loads(child.stdout)

    def test_cold_unchanged_except_for_opt_in_diagnostic(self):
        for arm, reason, old, diagnostic in (
            ("direct",None,"MISMATCH","IDENTITIES_MAPPED"),
            ("reordered",None,"MISMATCH","IDENTITIES_MAPPED"),
            ("board_open",None,"MISMATCH","IDENTITIES_MAPPED"),
            ("same_nets",None,"MATCH","IDENTITIES_MAPPED"),
            ("duplicate_ref",None,"UNVERIFIED","IDENTITIES_MAPPED"),
            ("order_only","missing_independent_channel_page_binding","MISMATCH","UNVERIFIED"),
            ("wrong_page","explicit_channel_page_conflict","MISMATCH","UNVERIFIED"),
            ("duplicate_uid","multipage_operand_unverified","UNVERIFIED","UNVERIFIED"),
            ("shared_custody","netlist_sources_not_distinct","UNVERIFIED","UNVERIFIED"),
        ):
            with self.subTest(arm=arm):
                root,_,paths = self.make(arm)
                prev, off = self.cold(root,paths)
                now, on = self.cold(root,paths,opt=True)
                proof = on.pop(SLOT)
                self.assertEqual((now,on),(prev,off))
                self.assertEqual((off["strict"]["state"],proof["state"],proof.get("reason")),
                                 (old,diagnostic,reason))
                if diagnostic == "IDENTITIES_MAPPED":
                    self.assertEqual(proof["paired_pins"],4)
                    self.assertEqual(proof["naming"]["total"],5 if arm == "duplicate_ref" else 0)
                    if arm == "duplicate_ref":
                        self.assertEqual(proof["naming"]["omitted"],1)
                self.assertNotIn(str(root),json.dumps(proof))

    def test_service_reads_same_slots_and_unselected_pair_is_not_opened(self):
        _,files,paths = self.make("direct")
        old = native_files._json_input
        for domains,want in ((DOMAINS,4),(("saved-pcb-nets",),3)):
            with patch.object(native_files,"_json_input",wraps=old) as off:
                orig = native_file_strict.inspect(files,required=domains,**paths)
            with patch.object(native_files,"_json_input",wraps=old) as on:
                observed = native_file_strict.inspect(files,required=domains,diagnose_multipage_pins=True,**paths)
            proof = observed.pop(SLOT)
            self.assertEqual(orig,observed)
            self.assertEqual(on.call_args_list,off.call_args_list)
            self.assertEqual(len(on.call_args_list),want)
            if domains != DOMAINS:
                self.assertEqual(proof["reason"],"independent_dual_netlists_missing")

    def test_drift_discards_computed_diagnostic(self):
        _,files,paths = self.make("direct")
        old = native_files._still_current
        def drift(asset):
            return asset[1] != paths["pcb_netlist_path"].name and old(asset)
        with (patch.object(native_multipage_pins,"diagnose",wraps=native_multipage_pins.diagnose) as used,
              patch.object(native_files,"_still_current",side_effect=drift)):
            report = native_file_strict.inspect(files,required=DOMAINS,diagnose_multipage_pins=True,**paths)
        used.assert_called_once()
        self.assertEqual((report["state"],report[SLOT]["state"]),("HOLD","UNVERIFIED"))
        self.assertNotIn("paired_pins",report[SLOT])

    def test_ordinary_opt_in_not_duplicated_and_no_identity_stays_unverified(self):
        root,_,paths = self.make("direct")
        prev,off = self.cold(root,paths,domains=())
        now,on = self.cold(root,paths,opt=True,domains=())
        self.assertEqual(on.pop(SLOT)["paired_pins"],4)
        self.assertEqual((now,on),(prev,off))
        without = {}
        prev,off = self.cold(root,without,domains=())
        now,on = self.cold(root,without,opt=True,domains=())
        self.assertEqual(on.pop(SLOT)["state"],"UNVERIFIED")
        self.assertEqual((now,on),(prev,off))

    def test_preview_bounds_findings_and_nested_duplicate_members(self):
        issues = tuple(Issue("duplicate_designator","pcb_live","",detail=tuple(map(str,range(12))))
                       for _ in range(20))
        preview = native_multipage_pins._preview(issues)
        self.assertEqual((preview["total"],preview["omitted"],len(preview["issues"])),(20,16,4))
        self.assertTrue(all(len(i["detail"]) == 4 and i["detail_omitted"] == 8 for i in preview["issues"]))
