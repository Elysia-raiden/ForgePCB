"""Synthetic counterexamples; actual native originals are replayed separately."""

from base64 import b64encode
import json
from unittest import TestCase

from forgepcb import single_board_net_reference as nets
from test_single_board_reference import B, K, PATHS, doc, fixtures, hashes, row, wire


OWNER = "pcb-instance"


def _pad(number, net, *, owner=OWNER, pad=None):
    key = wire(["PAD_NET", owner, number, pad or f"pad-{number}"]).decode()
    return row("PAD_NET", key, {"padNet": net})


def _sample(*, sch=("PWR", "LED"), pcb=("PWR", "LED"), saved=("PWR", "LED"),
            names=("PWR", "LED"), orphan=False, duplicate=False, misbound=False):
    members, caps = fixtures(sch_value="1kΩ")
    placement = {"x": 50, "y": -100, "angle": 0, "layerId": 1, "locked": False, "attrs": {"Unique ID": "test-uid"}}
    members[PATHS["pcb"]] = (
        doc("PCB", K) + row("META", "META", {"title": "PCB1", "board": B})
        + row("CANVAS", "CANVAS", {"originX": 0, "originY": 0, "unit": "mil"})
        + row("LAYER", '["LAYER",1]', {"layerId": 1, "layerType": "TOP", "use": True})
        + row("LAYER", '["LAYER",2]', {"layerId": 2, "layerType": "BOTTOM", "use": True})
        + row("COMPONENT", OWNER, placement)
        + row("ATTR", "saved-ref", {"key": "Designator", "parentId": OWNER, "value": "R1"})
        + _pad("1", saved[0], owner="unknown" if orphan else OWNER) + _pad("2", saved[1])
        + (_pad("1", "PWR", pad="extra-pad") if duplicate else b"")
    )
    recorded = json.loads(caps["result.json"])
    recorded["preserved"] = {k: hashes(v) for k, v in members.items()}
    for name, assignment in (("sch", sch), ("pcb", pcb)):
        p, r = f"{name}-native-raw.json", f"{name}-native-original.reply.json"
        original, response = json.loads(caps[p]), json.loads(caps[r])
        pins = original["components"]["test-uid"]["pinInfoMap"]
        for number, value in zip(("1", "2"), assignment, strict=True):
            pins[number]["net"] = value
        caps[p] = wire(original)
        response["value"]["file"] = {"data": b64encode(caps[p]).decode("ascii"), "size": len(caps[p])}
        if name == "sch" and misbound:
            response["value"]["rows"][0]["id"] = "plausible-but-absent-owner"
        caps[r] = wire(response)
        recorded["netlists"][name.upper()] = hashes(caps[p])
    caps["result.json"] = wire(recorded)
    pin = {"schema": "forgepcb.single-board-net-reference/1", "nets": list(names),
           "files": {k: {"path": p, **hashes(members[p])} for k, p in PATHS.items()},
           "captures": {k: hashes(v) for k, v in caps.items()}}
    return {"members": members, "captures": caps, "pin": pin}


class SingleBoardNetReferenceTests(TestCase):
    def test_two_exact_net_sets_remain_non_actionable(self):
        report = nets.inspect(**_sample())
        self.assertEqual((report["state"], report["copper_connectivity"], report["operating_model"]),
                         ("OBSERVED", "UNVERIFIED", "NOT_EVALUATED"))
        self.assertEqual(report["identity"], "UNBOUND")
        for k in ("engineering_approval", "authorizes_write", "authorizes_dispatch", "authorizes_release"):
            self.assertIs(report[k], False)
        pwr, led = report["nets"]["PWR"], report["nets"]["LED"]
        self.assertEqual(pwr["schematic_export"], [{"uid": "test-uid", "ref": "R1", "number": "1"}])
        self.assertEqual(pwr["pcb_export"], pwr["schematic_export"])
        self.assertEqual(led["saved_pcb_pad_net"],
                         [{"uid": "test-uid", "ref": "R1", "number": "2", "pad_id": "pad-2",
                           "saved_record_line": 9}])

    def test_matching_export_counts_do_not_cover_saved_pad_swap(self):
        result = nets.inspect(**_sample(saved=("LED", "PWR")))
        self.assertEqual(result["state"], "HOLD")
        pwr = result["nets"]["PWR"]
        self.assertEqual((pwr["state"], pwr["schematic_export"][0]["number"],
                          pwr["pcb_export"][0]["number"], pwr["saved_pcb_pad_net"][0]["number"]),
                         ("DIFFER", "1", "1", "2"))

    def test_schematic_swap_not_hidden_by_pcb_agreement(self):
        result = nets.inspect(**_sample(sch=("LED", "PWR")))
        self.assertEqual(result["state"], "HOLD")
        self.assertEqual(result["nets"]["LED"]["schematic_export"][0]["number"], "1")
        self.assertEqual(result["nets"]["LED"]["pcb_export"][0]["number"], "2")

    def test_absent_name_does_not_turn_equal_empty_sets_into_agreement(self):
        result = nets.inspect(**_sample(names=("DRIVER",)))
        self.assertEqual(result["state"], "HOLD")
        self.assertEqual(result["nets"]["DRIVER"],
                         {"state": "ABSENT", "schematic_export": [], "pcb_export": [], "saved_pcb_pad_net": []})

    def test_blank_and_repeated_names_rejected(self):
        for names in (("",), ("PWR", "PWR"), ()):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, "distinct_named_nets"):
                nets.inspect(**_sample(names=names))

    def test_ambiguous_saved_pad_and_foreign_owner_fail(self):
        with self.assertRaisesRegex(ValueError, "saved_pad_net_assignment"):
            nets.inspect(**_sample(duplicate=True))
        with self.assertRaisesRegex(ValueError, "saved_pad_net_owner"):
            nets.inspect(**_sample(orphan=True))

    def test_runtime_schematic_identity_for_nonexistent_saved_owner_fails(self):
        with self.assertRaisesRegex(ValueError, "saved_schematic_owner_mismatch"):
            nets.inspect(**_sample(misbound=True))

    def test_valid_files_but_different_recorded_cut_fails(self):
        old, new = _sample(), _sample(saved=("LED", "PWR"))
        old["members"] = new["members"]
        old["pin"]["files"] = new["pin"]["files"]
        with self.assertRaisesRegex(ValueError, "capture_cut_mismatch"):
            nets.inspect(**old)
