"""P91: existing strict saved-copper-path entry separates labels and evidence."""
from unittest import TestCase
from forgepcb import board
import test_a27_saved_copper_path_cli as existing
import test_pcb_preflight as preflight


def key(expected):
    import json
    return board.normalized(json.dumps(("PAD_NET", expected["owner_id"], expected["pin"], expected["local_pad_id"])))


class RetainedCopperPathEvidenceTests(TestCase):
    def setUp(self):
        self.scene = existing.A27SavedCopperPathCliTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def lane(self):
        code, body, domains = self.scene.cold(("saved-copper-path",))
        row = domains["saved-copper-path"]
        self.assertIsInstance(row["copper_path"]["evaluated"], bool)
        return code, body, row

    def labels_and_rows(self, row):
        terminals = row["terminal_evidence"]["terminals"]
        self.assertEqual(row["terminal_evidence"]["state"], "BOUND")
        self.assertEqual({t["pad_net_source"]["object_id"] for t in terminals},
                         {key(t) for t in existing._PAIR})
        labels = [t["pcb_pad_net"] for t in terminals]
        self.assertEqual(len(labels), 2)
        self.assertTrue(labels[0])
        self.assertEqual(labels[0], labels[1])
        for t in terminals:
            at = t["pad_net_source"]
            self.assertEqual(at["line"], preflight.location(self.scene.pad.pcb, at["document"], at["object_id"]))
        return labels

    def test_same_nominal_membership_known_route_has_exact_raw_witness(self):
        self.scene.fixture(end=360)
        code, _, lane = self.lane()
        self.labels_and_rows(lane)
        self.assertEqual((code, lane["state"], lane["copper_path"]["state"],
                          lane["copper_path"]["evaluated"]), (0, "MATCH", "CONNECTED", True))
        witness = lane["copper_path"]["witness"]
        self.assertGreaterEqual(len(witness), 2)
        for edge in witness:
            for at in edge["sources"]:
                self.assertEqual(at["line"], preflight.location(self.scene.pad.pcb, at["document"], at["object_id"]))
        self.assertNotIn("manufacturing", lane.get("scope", ""))

    def test_same_nominal_membership_known_gap_is_not_a_route(self):
        self.scene.fixture(end=339)
        code, _, lane = self.lane()
        self.labels_and_rows(lane)
        self.assertEqual((code, lane["state"], lane["copper_path"]["state"],
                          lane["copper_path"]["evaluated"]), (1, "MISMATCH", "DISCONNECTED", True))
        self.assertTrue(lane["coverage"]["complete"])
        self.assertNotIn("witness", lane["copper_path"])
        self.assertIn("EXPECTED_SAVED_COPPER_PATH_DISCONNECTED", {i["reason"] for i in lane["issues"]})

    def test_same_nominal_membership_unread_supported_layer_is_not_disconnection(self):
        self.scene.fixture(end=339, unsupported=True)
        code, _, lane = self.lane()
        self.labels_and_rows(lane)
        self.assertEqual((code, lane["state"], lane["copper_path"]["state"]), (1, "UNVERIFIED", "UNKNOWN"))
        self.assertFalse(lane["coverage"]["complete"])
        self.assertNotIn("witness", lane["copper_path"])
        self.assertTrue(lane["issues"])

    def test_unread_one_expected_endpoint_does_not_become_a_path(self):
        self.scene.fixture(end=360)
        wanted = key(existing._PAIR[1])
        other = key(existing._PAIR[0])
        pcb = self.scene.pad.pcb
        self.assertGreater(preflight.location(pcb, "p-b", other), 0)
        self.assertGreater(preflight.location(pcb, "p-b", wanted), 0)
        def remove(rows):
            matches = [i for i, (h, b) in enumerate(rows) if board.normalized(h["id"]) == wanted]
            self.assertEqual(len(matches), 1)
            del rows[matches[0]]
        preflight.edit(pcb, "PCB", "p-b", remove)
        self.assertGreater(preflight.location(pcb, "p-b", other), 0)
        with self.assertRaises(AssertionError):
            preflight.location(pcb, "p-b", wanted)
        # Synthetic criteria still explicitly declare the same pair, not a reconstructed actual holder.
        self.scene.pad.bind_identity()
        self.scene.scene._rules()
        self.scene.declaration()
        code, _, lane = self.lane()
        self.assertEqual((code, lane["state"], lane["terminal_evidence"]["state"],
                          lane["copper_path"]["state"], lane["copper_path"]["evaluated"]),
                         (1, "UNVERIFIED", "UNVERIFIED", "UNKNOWN", False))
        self.assertNotIn("witness", lane["copper_path"])
        self.assertTrue(lane["issues"])
