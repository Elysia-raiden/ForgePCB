"""A single captured board and a separately held PCB netlist, never a SCH verdict."""
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files
from test_a22_native_files_combined import _json
import test_a41_native_file_pcb_net_diagnostic as embedded


DOMAIN = "saved-pcb-nets"


class SavedNetTests(TestCase):
    def setUp(self):
        self.scene = embedded.A41SavedPCBNetDiagnosticTests()
        self.addCleanup(self.scene.doCleanups)
        self.scene.setUp()
        self.f = self.scene.fixture
        self.table = self.f.netlists[1]

    def read(self, *extra, state="UNVERIFIED"):
        f = self.f
        before = f._freeze()
        code, out = f._cold("--identity", f.identity, "--evidence", f.evidence, "--pcb-netlist", self.table,
                            "--require", DOMAIN, *extra)
        self.assertEqual(f._freeze(), before)
        strict = out["strict"]
        self.assertEqual((code, strict["state"]), (int(state != "MATCH"), state))
        self.assertNotIn("consumers", out)
        self.assertNotIn(str(f.root), json.dumps(out))
        return {r["domain"]: r for r in strict["domains"]}

    def test_table_only_and_two_sources_with_equal_but_wrong_pair(self):
        lane = self.read(state="MATCH")[DOMAIN]
        self.assertEqual(lane["coverage"], {"saved": 2, "retained": 2, "common": 2})
        self.assertEqual(lane["source"]["sha256"], sha256(self.table.read_bytes()).hexdigest())
        self.scene.net("$wrong")
        result = self.read("--schematic-netlist", self.f.netlists[0], "--pin-inventory", self.f.pins,
                           "--require", "dual-netlist", "--require", "saved-endpoints", state="MISMATCH")
        self.assertEqual(result["dual-netlist"]["state"], "MATCH")
        self.assertEqual(result["saved-endpoints"]["state"], "UNVERIFIED")
        issue, = result[DOMAIN]["issues"]
        self.assertEqual((issue["pin"], issue["saved_source"]["line"]), ("01", 15))
        self.assertEqual(issue["comparison"]["input"]["location"], "/components/board-instance/pinInfoMap/01/net")
        self.assertEqual(issue["comparison"]["saved"]["raw"]["net"], "$3")

    def test_mismatch_survives_missing_pin_and_clipped_preview(self):
        self.scene.net("", roles=("pcb",))
        doc = json.loads(self.table.read_bytes())
        pins = doc["components"]["board-instance"]["pinInfoMap"]
        del pins["1"]
        for n in range(8):
            pins[str(n + 3)] = {"number": str(n + 3), "net": ""}
        self.table.write_bytes(_json(doc))
        self.scene.evidence["netlists"]["pcb"]["sha256"] = sha256(self.table.read_bytes()).hexdigest()
        self.scene.save_evidence()
        lane = self.read(state="MISMATCH")[DOMAIN]
        self.assertEqual((lane["total"], lane["omitted"], lane["by_state"]["UNVERIFIED"]), (10, 6, 9))
        self.assertEqual(lane["issues"][0]["comparison"]["input"]["raw"]["net"], "")

    def test_wrong_owner_and_obsolete_table_are_not_negative_net_proof(self):
        self.scene.net("$different", roles=("pcb",), uid="alien")
        lane = self.read()[DOMAIN]
        self.assertEqual(lane["coverage"]["common"], 0)
        self.assertEqual(lane["by_state"]["MISMATCH"], 0)
        self.scene.net("$stale", roles=("pcb",), hold=False)
        self.assertNotIn("source", self.read()[DOMAIN])

    def test_no_schematic_read_or_reuse_on_late_change(self):
        from forgepcb import native_file_strict
        f = self.f
        files = native_files.NativeFileSet(f.entries[0], tuple(f.entries[2:]), f.entries[1])
        def run():
            return native_file_strict.inspect(files, required=[DOMAIN], identity_path=f.identity,
                evidence_path=f.evidence, pcb_netlist_path=self.table, schematic_netlist_path=f.netlists[0])
        with patch.object(native_files, "_json_input", wraps=native_files._json_input) as capture:
            self.assertEqual(run()["strict"]["state"], "MATCH")
        self.assertNotIn(f.netlists[0], [call.args[0] for call in capture.call_args_list])
        self.scene.net("$wrong", roles=("pcb",))
        current = native_files._still_current
        def drift(asset):
            if asset[1] == self.table.name:
                self.table.write_bytes(b"{}")
            return current(asset)
        with patch.object(native_files, "_still_current", side_effect=drift):
            output = run()
        self.assertEqual((output["state"], output["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        self.assertNotIn("$wrong", json.dumps(output))
        self.assertNotIn("source", output["strict"]["domains"][0])

    def test_lost_schematic_or_mismatched_cut(self):
        self.scene.net("$different", roles=("pcb",))
        # No SCH table was supplied to either selected domain.
        domains = self.read("--require", "dual-netlist", state="MISMATCH")
        self.assertEqual(domains["dual-netlist"]["state"], "UNVERIFIED")
        self.assertEqual(domains[DOMAIN]["state"], "MISMATCH")
        self.scene.evidence["revision"] = "wrong-cut"
        self.scene.save_evidence()
        self.assertNotIn("source", self.read()[DOMAIN])

    def test_foreign_table_and_non_distinct_declaration(self):
        doc = json.loads(self.table.read_bytes())
        doc["projectId"] = "different-project"
        self.table.write_bytes(_json(doc))
        refs = self.scene.evidence["netlists"]
        refs["pcb"]["sha256"] = sha256(self.table.read_bytes()).hexdigest()
        self.scene.save_evidence()
        issue, = self.read()[DOMAIN]["issues"]
        self.assertEqual(issue["reason"], "netlist_project_unverified")
        refs["pcb"]["source_id"] = refs["schematic"]["source_id"]
        self.scene.save_evidence()
        issue, = self.read()[DOMAIN]["issues"]
        self.assertEqual(issue["reason"], "pcb_netlist_input_unverified")

    def test_missing_board_netlist_does_not_reuse_the_other_table(self):
        f = self.f
        before = f._freeze()
        code, out = f._cold("--identity", f.identity, "--evidence", f.evidence,
                            "--schematic-netlist", f.netlists[0], "--require", DOMAIN)
        self.assertEqual((code, out["strict"]["state"]), (1, "UNVERIFIED"))
        self.assertNotIn("source", out["strict"]["domains"][0])
        self.assertEqual(f._freeze(), before)

    def add_owner_without_endpoints(self, uid):
        # Synthetic second owner, independently retained board; no PAD_NET for it.
        board = self.f.entries[1]
        raw = board.read_bytes()
        point = raw.index(embedded.doc("FOOTPRINT", "PKG-8").encode())
        instance = embedded.row("COMPONENT", "owner-b", dict(x=32, y=0, angle=0, layerId=1,
                                 attrs={"Unique ID": uid, "Designator": "X2"}), 18).encode()
        board.write_bytes(raw[:point] + instance + raw[point:])
        pcb, = (row for row in self.f.held if row["role"] == "PCB")
        pcb["sha256"] = sha256(board.read_bytes()).hexdigest()
        identity = json.loads(self.f.identity.read_bytes())
        identity["files"] = self.f.held
        self.f.identity.write_bytes(_json(identity))
        self.scene.evidence["native_fingerprint"] = self.f._held_fingerprint()
        self.scene.save_evidence()

    def test_uncovered_owner_blocks_agreement_but_not_another_owners_proven_error(self):
        self.add_owner_without_endpoints("uid-b")
        before = self.read()[DOMAIN]
        self.assertEqual(before["issues"][0]["reason"], "saved_endpoint_owner_coverage_missing")
        self.scene.net("$wrong", roles=("pcb",))
        lane = self.read(state="MISMATCH")[DOMAIN]
        wrong, missing = lane["issues"]
        self.assertEqual((wrong["object_id"], wrong["pin"], wrong["saved_source"]["line"]),
                         (embedded.UID, "01", 15))
        self.assertEqual((missing["object_id"], missing["state"], missing["reason"]),
                         ("uid-b", "UNVERIFIED", "saved_endpoint_owner_coverage_missing"))
        self.assertEqual(lane["by_state"]["MISMATCH"], 1)
        self.scene.net("$3", roles=("pcb",))
        self.assertEqual(self.read()[DOMAIN], before)

    def test_conflicted_owner_inventory_cannot_be_used_for_partial_attribution(self):
        self.add_owner_without_endpoints(embedded.UID)
        self.scene.net("$wrong", roles=("pcb",))
        lane = self.read()[DOMAIN]
        self.assertEqual(lane["by_state"]["MISMATCH"], 0)
        self.assertNotIn("source", lane)
