"""Three-source first breakpoint: scoped PCB contradictions, never native-link PASS."""

from hashlib import sha256
import json
from unittest import TestCase

import test_a22_native_files_combined as combined
import test_a23_assembly_cli as previous
from test_jlc_adapter import PCB_ID, UID, doc, row


class A41SavedPCBNetDiagnosticTests(TestCase):
    def setUp(self):
        source = previous.A23AssemblyCliTests()
        source.setUp()
        self.addCleanup(source.doCleanups)
        self.fixture = f = source.fixture
        self.evidence = json.loads(f.evidence.read_bytes())
        # Select a new, explicitly held synthetic board fixture with genuine
        # embedded PAD records; none of the legacy page or PAD_NET rows change.
        board = f.entries[1]

        def pad(local, literal_pin, x):
            return row("PAD", local, dict(num=literal_pin, centerX=x, centerY=0, layerId=2,
                       padAngle=0, hole=None, specialPad=[],
                       defaultPad=dict(padType="RECT", width=15, height=15, radius=0)), 2)

        board.write_bytes(board.read_bytes() + (
            doc("FOOTPRINT", "PKG-8") + row("CANVAS", "CANVAS", dict(originX=0, originY=0, unit="mil"))
            + pad("e7", "01", 0) + pad("e8", "1", 16)).encode())
        native_board, = (chosen for chosen in f.held if chosen["role"] == "PCB")
        native_board["sha256"] = sha256(board.read_bytes()).hexdigest()
        identity = json.loads(f.identity.read_bytes())
        identity["files"] = f.held
        f.identity.write_bytes(combined._json(identity))
        self.evidence["native_fingerprint"] = f._held_fingerprint()
        self.evidence["assembly_intent"] = None
        self.save_evidence()

    def save_evidence(self):
        self.fixture.evidence.write_bytes(combined._json(self.evidence))

    def net(self, net, *, roles=("schematic", "pcb"), uid=UID, hold=True):
        # Mutate only the independently authored declaration being compared;
        # no native facts or product JSON are used to generate operands.
        for role, path in zip(("schematic", "pcb"), self.fixture.netlists, strict=True):
            if role not in roles:
                continue
            original = json.loads(path.read_bytes())
            part, = original["components"].values()
            part["props"]["Unique ID"] = uid
            part["pinInfoMap"]["01"]["net"] = net
            path.write_bytes(combined._json(original))
            if hold:
                self.evidence["netlists"][role]["sha256"] = sha256(path.read_bytes()).hexdigest()
        self.save_evidence()

    def cold(self, *extra, pcb=True):
        f = self.fixture
        before = f._freeze()
        flags = ("--identity", f.identity, "--evidence", f.evidence, "--pin-inventory", f.pins,
                 "--schematic-netlist", f.netlists[0])
        if pcb:
            flags += ("--pcb-netlist", f.netlists[1])
        code, answer = f._cold(*flags, *extra)
        self.assertEqual(f._freeze(), before)
        self.assertEqual((answer["state"], answer["identity_state"]), ("OBSERVED", "MATCH"))
        return code, answer

    def ordinary(self, *, pcb=True):
        code, report = self.cold(pcb=pcb)
        self.assertEqual(code, 0)
        result = report["consumers"]["endpoints"]["dual_netlist"]
        self.assertEqual(result.get("native_link", {}).get("state", "UNVERIFIED"), "UNVERIFIED")
        return result

    def test_two_equal_original_tables_disagree_with_real_saved_pcb_at_one_literal_pin(self):
        self.net("$other")
        result = self.ordinary()
        self.assertEqual(result["state"], "MATCH")  # Only the two held tables agree.
        diagnostic = result["saved_pcb_net_diagnostic"]
        self.assertEqual((diagnostic["state"], diagnostic["schematic_saved_state"],
                          diagnostic["total"], diagnostic["omitted"]), ("MISMATCH", "UNVERIFIED", 1, 0))
        row_, = diagnostic["issues"]
        self.assertEqual((row_["reason"], row_["uid"], row_["pin"], row_["owner_id"], row_["local_pad_id"]),
                         ("pcb_pad_net_mismatch", UID, "01", PCB_ID, "e7"))
        self.assertEqual(row_["saved_source"], {
            "path": "图 .epcb2", "line": 15, "kind": "PAD_NET", "domain": "PCB", "document": "board-id",
            "object_id": json.dumps(["PAD_NET", PCB_ID, "01", "e7"], separators=(",", ":"))})
        self.assertEqual(row_["comparison"]["saved"]["raw"], {"pin": "01", "net": "$3"})
        self.assertEqual(row_["comparison"]["input"]["raw"], {"pin": "01", "net": "$other"})
        self.assertEqual(row_["comparison"]["input"]["location"], "/components/board-instance/pinInfoMap/01/net")
        self.assertIn("pcb.json", row_["comparison"]["input"]["file"])
        code, strict = self.cold("--require", "saved-endpoints")
        self.assertEqual((code, strict["strict"]["state"]), (1, "UNVERIFIED"))
        lane, = strict["strict"]["domains"]
        self.assertIn("unsupported_document", {issue["reason"] for issue in lane["issues"]})
        self.assertNotIn("saved_pcb_net_diagnostic", lane)

    def test_agreement_does_not_add_diagnostic_and_does_not_upgrade_native_link(self):
        result = self.ordinary()
        self.assertEqual(result["state"], "MATCH")
        self.assertNotIn("saved_pcb_net_diagnostic", result)

    def test_same_name_different_uid_is_not_a_saved_pcb_operand(self):
        self.net("$different", uid="other-synthetic-uid")
        result = self.ordinary()
        self.assertEqual(result["state"], "MATCH")
        self.assertNotIn("saved_pcb_net_diagnostic", result)

    def test_missing_and_stale_held_pcb_table_are_not_operands(self):
        self.net("$different")
        self.assertNotIn("saved_pcb_net_diagnostic", self.ordinary(pcb=False))
        self.net("$changed-after-holding", roles=("pcb",), hold=False)
        result = self.ordinary()
        self.assertEqual(result["state"], "UNVERIFIED")
        self.assertNotIn("saved_pcb_net_diagnostic", result)

    def test_empty_net_is_a_literal_operand_not_missing_metadata(self):
        self.net("")
        row_, = self.ordinary()["saved_pcb_net_diagnostic"]["issues"]
        self.assertEqual((row_["pin"], row_["comparison"]["input"]["raw"]),
                         ("01", {"pin": "01", "net": ""}))
