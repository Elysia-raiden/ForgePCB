"""合成归一化事实，不读取 EDA、实板或私有工程。"""
from dataclasses import replace
import json
import unittest

from forgepcb.copper_paths import (Assembly, Contact, CopperModel, DeviceLink, ModeLink,
                                  Node, Reference, Via, ViaContact, analyze)


def node(name, layer="L1", kind="pad", actual=True):
    return Node(name, layer, kind, actual, "readback:" + name)


def contact(contact_id, a, b, touches=True):
    return Contact(contact_id, a, b, touches, "observed:" + contact_id)


def model(*nodes, contacts=(), vias=(), complete=True, source="snapshot:one"):
    return CopperModel(("L1", "L2", "L3", "L4"), nodes, contacts, vias, complete, source)


def assembly(*links, complete=True):
    return Assembly("population:A", links, complete, "CPL:synthetic:one")


def proxy(model, start="A", end="Z", **kw):
    return analyze(model, start, end, **({"mode": "on", "assembly": assembly()} | kw))


def device(link_id, a, b, kind, expected=True, observed=True, modes=()):
    return DeviceLink(link_id, a, b, kind, expected, observed, modes, "observed:" + link_id)


class CopperPathTests(unittest.TestCase):
    def test_names_order_and_same_xy_cannot_create_contacts(self):
        board = model(node("A"), node("Z", "L4"))
        result = proxy(board, logical_nets=(("A", "GND"), ("Z", "GND")))
        self.assertEqual(result["logical_nets"], ("GND", "GND"))
        self.assertEqual(result["bare"]["status"], "DISCONNECTED")
        with self.assertRaises(ValueError):
            replace(board, contacts=(contact("cross_layer", "A", "Z"),))

    def test_explicit_contacts_keep_parallel_paths_and_terminal_branch(self):
        board = model(*(node(n) for n in ("A", "B", "C", "Z", "stub")),
                      contacts=(contact("ab", "A", "B"), contact("bz", "B", "Z"),
                                contact("ac", "A", "C"), contact("cz", "C", "Z"),
                                contact("stub", "B", "stub")))
        result = proxy(board, logical_nets=(("A", "net1"), ("Z", "net2")))
        self.assertEqual(result["bare"]["status"], "CONNECTED")
        self.assertEqual({vertices for vertices, _ in result["bare"]["paths"]},
                         {("A", "B", "Z"), ("A", "C", "Z")})
        self.assertEqual(result["bare"]["outside_channel_edges"], (("contact", "stub"),))
        reversed_board = replace(board, nodes=board.nodes[::-1], contacts=board.contacts[::-1])
        self.assertEqual(result, proxy(reversed_board, logical_nets=(("Z", "net2"), ("A", "net1"))))
        json.dumps(result, allow_nan=False)

    def test_lollipop_cycle_is_off_channel_not_an_alternate_path(self):
        board = model(*(node(n) for n in ("A", "B", "C", "D", "Z")),
                      contacts=(contact("ab", "A", "B"), contact("bz", "B", "Z"),
                                contact("bc", "B", "C"), contact("cd", "C", "D"), contact("db", "D", "B")))
        report = proxy(board)["bare"]
        self.assertEqual([v for v, _ in report["paths"]], [("A", "B", "Z")])
        self.assertEqual(report["outside_channel_edges"],
                         (("contact", "bc"), ("contact", "cd"), ("contact", "db")))
        capped = proxy(board, walk_limit=1)["bare"]
        self.assertEqual(capped["status"], "CONNECTED")
        self.assertFalse(capped["paths_complete"])
        self.assertEqual(capped["outside_channel_edges"], ())

    def test_verified_barrel_connects_only_supported_explicit_layers(self):
        top = node("A", "L1", "annulus")
        middle = node("M", "L2", "plane")
        bottom = node("Z", "L4", "annulus")
        v = Via("V1", "L1", "L4", True, (
            ViaContact("A", True, "pad:top"), ViaContact("Z", True, "pad:bottom"),
            ViaContact("M", False, "clearance:L2")), "drill:one")
        board = model(top, middle, bottom, vias=(v,))
        self.assertEqual(proxy(board)["bare"]["paths"][0][0], ("A", "V1", "Z"))
        self.assertEqual(proxy(board, end="M")["bare"]["status"], "DISCONNECTED")
        self.assertEqual(proxy(replace(board, vias=(replace(v, plated=False),)))["bare"]["status"],
                         "DISCONNECTED")
        self.assertEqual(proxy(replace(board, vias=(replace(v, plated=None),)))["bare"]["status"], "UNKNOWN")
        with self.assertRaises(ValueError):
            replace(board, vias=(replace(v, end_layer="L3"),))

    def test_unknown_contact_does_not_prove_connectivity_or_dead_branch(self):
        base = model(*(node(x) for x in ("A", "B", "Z")), contacts=(
            contact("ab", "A", "B"), contact("bz", "B", "Z", None)))
        self.assertEqual(proxy(base)["bare"]["status"], "UNKNOWN")
        combined = replace(base, contacts=(*base.contacts, contact("az", "A", "Z")))
        result = proxy(combined)["bare"]
        self.assertEqual(result["status"], "CONNECTED")
        self.assertFalse(result["paths_complete"])
        self.assertFalse(result["outside_channel_edges"])
        partial = replace(base, contacts=(), complete=False)
        self.assertEqual(proxy(partial)["bare"]["status"], "UNKNOWN")

    def test_mode_channel_crosses_capacitor_but_dc_does_not(self):
        board = model(*(node(n) for n in ("A", "C1.1", "C1.2", "Z")),
                      contacts=(contact("left", "A", "C1.1"), contact("right", "C1.2", "Z")))
        cap = device("C1", "C1.1", "C1.2", "capacitor",
                     modes=(ModeLink("on", True, "cap:finite-ac-band"),
                            ModeLink("off", False, "cap:cold-dc")))
        report = proxy(board, assembly=assembly(cap), logical_nets=(("A", "n1"), ("Z", "n2")))
        self.assertEqual(report["bare"]["status"], "DISCONNECTED")
        self.assertEqual(report["assembled_dc"]["status"], "DISCONNECTED")
        self.assertEqual(report["conditional_channel"]["status"], "CONNECTED")
        self.assertIn(("device", "C1"), report["conditional_channel"]["paths"][0][1])
        self.assertEqual(report["si_pi"], "UNKNOWN")
        self.assertEqual(proxy(board, assembly=assembly(cap), mode="off")["conditional_channel"]["status"],
                         "DISCONNECTED")
        self.assertEqual(proxy(board, assembly=assembly(cap), mode="unknown")["conditional_channel"]["status"],
                         "UNKNOWN")

    def test_switch_variant_open_closed_and_population_mismatch(self):
        board = model(node("A"), node("Z"))
        switch = device("SW", "A", "Z", "switch", modes=(ModeLink("on", True, "readback:on"),
                                                        ModeLink("off", False, "readback:off")))
        observed = assembly(switch)
        self.assertEqual(proxy(board, assembly=observed)["assembled_dc"]["status"], "CONNECTED")
        self.assertEqual(proxy(board, assembly=observed, mode="off")["assembled_dc"]["status"], "DISCONNECTED")
        missing = proxy(board, assembly=assembly(replace(switch, observed_fit=False)))
        self.assertEqual(missing["assembled_dc"]["status"], "DISCONNECTED")
        self.assertEqual(missing["assembly_mismatches"][0]["link_id"], "SW")
        unexpected = proxy(board, assembly=assembly(replace(switch, expected_fit=False)))
        self.assertFalse(unexpected["assembly_mismatches"][0]["expected_fit"])
        unknown = proxy(board, assembly=assembly(replace(switch, observed_fit=None)))
        self.assertEqual(unknown["assembled_dc"]["status"], "UNKNOWN")
        self.assertEqual(unknown["assembly_unknown"][0]["link_id"], "SW")

    def test_same_net_jumper_preserves_parallel_path(self):
        board = model(node("A"), node("Z"), contacts=(contact("bare", "A", "Z"),))
        bridge = device("J1", "A", "Z", "jumper")
        result = proxy(board, assembly=assembly(bridge), logical_nets=(("A", "x"), ("Z", "x")))
        self.assertEqual(len(result["bare"]["paths"]), 1)
        self.assertEqual(len(result["assembled_dc"]["paths"]), 2)
        self.assertIn(("device", "J1"), {edge for _, path in result["assembled_dc"]["paths"] for edge in path})

    def test_reference_gap_separate_from_channel_and_not_covered_by_outline(self):
        board = model(node("A"), node("Z"), node("P1", "L2", "plane"), node("P2", "L2", "plane"),
                      contacts=(contact("signal", "A", "Z"), contact("plane", "P1", "P2")))
        row = Reference(("contact", "signal"), "P1", "P2", True, "independent:coverage", board.source_ref)
        self.assertEqual(proxy(board, references=(row,))["reference"]["status"], "COVERED")
        cut = replace(board, contacts=(board.contacts[0],), source_ref="repour:two")
        self.assertEqual(proxy(cut, references=(row,))["reference"]["edges"][0]["reason"],
                         "stale_reference_evidence")
        cut_report = proxy(cut, references=(replace(row, copper_source_ref=cut.source_ref),))
        self.assertEqual(cut_report["reference"]["status"], "GAP")
        self.assertEqual(cut_report["reference"]["edges"][0]["reason"], "reference_plane_disconnected")
        self.assertEqual(cut_report["conditional_channel"]["status"], "CONNECTED")
        outline = replace(board, nodes=(*board.nodes[:-1], replace(board.nodes[-1], actual=False)))
        self.assertEqual(proxy(outline, references=(row,))["reference"]["edges"][0]["reason"],
                         "plane_fill_unverified")
        self.assertEqual(proxy(board, references=(replace(row, source_ref=board.source_ref),))
                         ["reference"]["status"], "UNKNOWN")
        self.assertEqual(proxy(board)["reference"]["status"], "UNKNOWN")

    def test_reference_transition_requires_evidence_on_both_barrel_sides(self):
        a, z = node("A", "L1"), node("Z", "L4")
        p, q = node("P", "L2", "plane"), node("Q", "L3", "plane")
        via = Via("V", "L1", "L4", True, (ViaContact("A", True, "on:1"),
                                       ViaContact("Z", True, "on:4")), "plate")
        stitching = Via("R", "L2", "L3", True, (ViaContact("P", True, "stitch:1"),
                                             ViaContact("Q", True, "stitch:2")), "stitch")
        board = model(a, z, p, q, vias=(via,))
        ru = Reference(("barrel", "V", "A"), "P", "Q", True, "probe:transition", board.source_ref)
        rd = replace(ru, edge=("barrel", "V", "Z"))
        self.assertEqual(proxy(board, references=(ru, rd))["reference"]["status"], "GAP")
        board = replace(board, vias=(via, stitching), source_ref="snapshot:stitched")
        ru = replace(ru, copper_source_ref=board.source_ref)
        rd = replace(rd, copper_source_ref=board.source_ref)
        self.assertEqual(proxy(board, references=(ru,))["reference"]["status"], "UNKNOWN")
        self.assertEqual(proxy(board, references=(ru, rd))["reference"]["status"], "COVERED")


if __name__ == "__main__":
    unittest.main()
