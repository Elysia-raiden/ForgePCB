"""Strict native comparison diagnostics over the already published offline fixture."""

import json
from unittest import TestCase

import test_a22_native_files_combined as fixture


class A24NativeDiagnosticTests(TestCase):
    def setUp(self):
        self.scene = fixture.A22NativeFilesCombinedTests()
        self.addCleanup(self.scene.doCleanups)
        self.scene.setUp()
        self.scene._external_netlists()

    def amend(self, side, mutate):
        scene = self.scene
        index = ("schematic", "pcb").index(side)
        path = scene.netlists[index]
        original = json.loads(path.read_bytes())
        key, = original["components"]
        mutate(original, key)
        path.write_bytes(fixture._json(original))
        evidence = json.loads(scene.evidence.read_bytes())
        evidence["netlists"][side] = scene._ref(path, evidence["netlists"][side]["source_id"])
        scene.evidence.write_bytes(fixture._json(evidence))

    def cli(self, *domains):
        before = self.scene._freeze()
        flags = [flag for domain in domains for flag in ("--require", domain)]
        result = self.scene._cold(*self.scene._arguments(), *flags)
        self.assertEqual(self.scene._freeze(), before)
        return result

    def line(self, path, *, kind, number=None):
        hits = []
        for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            header, body = (json.loads(text.rstrip("|")) for text in line.split("||", 1))
            if kind == "Designator":
                matched = header["type"] == "ATTR" and body.get("key") == kind
            else:
                matched = header["type"] == kind and json.loads(header["id"])[2] == number
            if matched:
                hits.append(f"{path.name}:{index}")
        result, = hits
        return result

    @staticmethod
    def domains(output):
        return {row["domain"]: row for row in output["strict"]["domains"]}

    def test_designator_rename_proves_two_literals_and_locates_the_actual_saved_attr(self):
        def editing(document, key):
            row = document["components"].pop(key)
            row["props"]["Designator"] = "only-SCH-ref"
            document["components"]["literal/key~source"] = row

        self.amend("schematic", editing)
        code, output = self.cli("dual-netlist", "saved-endpoints")
        dual, saved = (self.domains(output)[key] for key in ("dual-netlist", "saved-endpoints"))
        self.assertEqual((code, dual["state"], saved["state"]), (1, "MISMATCH", "MISMATCH"))
        graph, = dual["issues"]
        actual, = saved["issues"]
        self.assertEqual((graph["reason"], graph["input"], graph["file"], graph["object_id"], graph["pin"]),
                         ("designator_mismatch", "dual_netlist_pair", None, None, None))
        self.assertEqual(graph["pair"], {
            "schematic": dict(role="schematic_netlist", file="schematic_netlist/schematic.json",
                              object_id=None, raw={"designator": "only-SCH-ref"}, location=None),
            "pcb": dict(role="pcb_netlist", file="pcb_netlist/pcb.json", object_id=None,
                        raw={"designator": "β-417"}, location=None),
        })
        path = self.scene.entries[3]
        self.assertEqual(actual["comparison"], {
            "input": dict(role="schematic_netlist", file="schematic_netlist/schematic.json",
                          object_id=fixture.UID, raw={"designator": "only-SCH-ref"},
                          location="/components/literal~1key~0source/props/Designator"),
            "saved": dict(role="saved_schematic", file=path.name, object_id=fixture.UID,
                          raw={"designator": "β-417"}, location=self.line(path, kind="Designator")),
        })

    def test_same_pin_count_on_schematic_still_shows_saved_pcb_pin_inventory_disagreement(self):
        def swapping(document, key):
            pins = document["components"][key]["pinInfoMap"]
            pins["001"] = pins.pop("01") | {"number": "001"}

        self.amend("schematic", swapping)
        code, output = self.cli("dual-netlist", "saved-endpoints")
        dual, saved = (self.domains(output)[key] for key in ("dual-netlist", "saved-endpoints"))
        self.assertEqual((code, dual["state"], saved["state"]), (1, "MISMATCH", "MISMATCH"))
        self.assertEqual({row["pin"] for row in dual["issues"] if row["reason"] == "pin_net_mismatch"}, {"001", "01"})
        issue, = saved["issues"]
        self.assertEqual((issue["reason"], issue["pin"]), ("pin_inventory_mismatch", None))
        operands = issue["comparison"]
        self.assertEqual((operands["input"]["role"], operands["input"]["raw"]),
                         ("schematic_netlist", {"only_pins": ["001"], "omitted_pins": 0}))
        path = self.scene.entries[1]
        self.assertEqual(operands["saved"], dict(role="saved_pcb", file=path.name, object_id=fixture.UID,
                        raw={"only_pins": ["01"], "omitted_pins": 0},
                        location=self.line(path, kind="PAD_NET", number="01")))

    def test_two_independent_raw_tables_may_both_agree_but_conflict_with_01_and_1_saved_rows(self):
        def same_wrong_nets(document, key):
            pins = document["components"][key]["pinInfoMap"]
            for number in ("01", "1"):
                pins[number]["net"] = "$wrong-" + number

        for side in ("schematic", "pcb"):
            self.amend(side, same_wrong_nets)
        code, observation = self.cli()
        self.assertEqual((code, observation["state"]), (0, "OBSERVED"))
        code, strict = self.cli("dual-netlist", "saved-endpoints")
        dual, saved = (self.domains(strict)[key] for key in ("dual-netlist", "saved-endpoints"))
        self.assertEqual((code, dual["state"], saved["state"]), (1, "MATCH", "MISMATCH"))
        self.assertEqual([row["pin"] for row in saved["issues"]], ["01", "1"])
        path = self.scene.entries[1]
        for issue in saved["issues"]:
            number = issue["pin"]
            self.assertEqual((issue["input"], issue["file"], issue["object_id"]),
                             ("saved_endpoint_comparison", self.line(path, kind="PAD_NET", number=number), fixture.UID))
            self.assertEqual(issue["comparison"], {
                "input": dict(role="pcb_netlist", file="pcb_netlist/pcb.json", object_id=fixture.UID,
                              raw={"pin": number, "net": "$wrong-" + number},
                              location=f"/components/board-instance/pinInfoMap/{number}/net"),
                "saved": dict(role="saved_pcb", file=path.name, object_id=fixture.UID,
                              raw={"pin": number, "net": "$3"}, location=self.line(path, kind="PAD_NET", number=number)),
            })

    def test_same_designator_does_not_bind_an_unrelated_netlist_uid_to_a_saved_row(self):
        def different_identity(document, key):
            document["components"][key]["props"]["Unique ID"] = "different-synthetic-uid"

        self.amend("pcb", different_identity)
        code, output = self.cli("saved-endpoints")
        saved = self.domains(output)["saved-endpoints"]
        self.assertEqual((code, saved["state"], saved["total"]), (1, "MISMATCH", 2))
        issues = {row["reason"]: row["comparison"] for row in saved["issues"]}
        extra = issues["uid_not_in_native_endpoints"]
        self.assertEqual((extra["input"]["object_id"], extra["saved"]["object_id"], extra["saved"]["location"]),
                         ("different-synthetic-uid", None, None))
        missing = issues["missing_uid"]
        self.assertEqual((missing["input"]["object_id"], missing["input"]["location"], missing["saved"]["object_id"]),
                         (None, None, fixture.UID))
        self.assertEqual(missing["saved"]["raw"], {"designator": "β-417"})

    def test_whole_net_rename_has_existing_two_sides_and_no_fabricated_pin(self):
        def renaming(document, key):
            for pin in document["components"][key]["pinInfoMap"].values():
                pin["net"] = "$schematic-net-name"

        self.amend("schematic", renaming)
        code, output = self.cli("dual-netlist", "saved-endpoints")
        dual, saved = (self.domains(output)[key] for key in ("dual-netlist", "saved-endpoints"))
        self.assertEqual((code, dual["state"], saved["state"]), (1, "MISMATCH", "MATCH"))
        issue, = dual["issues"]
        self.assertEqual((issue["reason"], issue["object_id"], issue["pin"]), ("net_name_mismatch", None, None))
        self.assertEqual(issue["pair"], {
            "schematic": {"file": "schematic_netlist/schematic.json", "net": "$schematic-net-name"},
            "pcb": {"file": "pcb_netlist/pcb.json", "net": "$3"},
        })

    def test_bounded_preview_never_hides_mismatch_behind_other_domain_missing_proof(self):
        def many_pins(document, key):
            pins = document["components"][key]["pinInfoMap"]
            pins["01"]["net"] = "$one-wrong"
            for index in range(8):
                number = f"8{index}"
                pins[number] = {"number": number, "net": "$extra"}

        self.amend("pcb", many_pins)
        code, output = self.cli("saved-poses", "dual-netlist", "saved-endpoints")
        rows = self.domains(output)
        summary = output["strict"]["summary"]
        self.assertEqual((code, output["strict"]["state"], rows["saved-poses"]["state"]),
                         (1, "MISMATCH", "UNVERIFIED"))
        dual = rows["dual-netlist"]
        self.assertEqual((dual["total"], dual["omitted"], len(dual["issues"])), (9, 5, 4))
        self.assertGreater(summary["by_state"]["UNVERIFIED"], 0)
        self.assertEqual((summary["omitted"], summary["by_state"]["MISMATCH"]), (5, 11))
        self.assertEqual((summary["first"]["domain"], summary["first"]["pin"]), ("saved-endpoints", "01"))
