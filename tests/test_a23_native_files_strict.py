"""Actual offline CLI: observation, strict domain selection, and scoped blockers."""

import json
from unittest import TestCase
from unittest.mock import patch

import test_a22_native_files_combined as previous
from forgepcb import native_file_strict, native_files


class A23NativeFilesStrictTests(TestCase):
    def setUp(self):
        self.scene = previous.A22NativeFilesCombinedTests()
        self.addCleanup(self.scene.doCleanups)
        self.scene.setUp()
        self.scene._external_netlists()

    def run_cli(self, *domains, extra=None):
        flags = [value for domain in domains for value in ("--require", domain)]
        evidence = self.scene._arguments() if extra is None else extra
        before = self.scene._freeze()
        code, body = self.scene._cold(*evidence, *flags)
        self.assertEqual(self.scene._freeze(), before)
        if domains:
            self.assertEqual(body["strict"]["required"], list(dict.fromkeys(domains)))
            self.assertNotIn("consumers", body)
        return code, body

    def replace_netlist(self, idx, *, pin="1", value="$only-changed-net", preserve_evidence=False,
                        extra_pins=()):
        scene = self.scene
        path = scene.netlists[idx]
        raw = json.loads(path.read_bytes())
        row, = raw["components"].values()
        row["pinInfoMap"][pin]["net"] = value
        for number in extra_pins:
            row["pinInfoMap"][number] = {"number": number, "net": "$only-extra"}
        path.write_bytes(previous._json(raw))
        if not preserve_evidence:
            evidence = json.loads(scene.evidence.read_bytes())
            side = ("schematic", "pcb")[idx]
            previous_source = evidence["netlists"][side]["source_id"]
            evidence["netlists"][side] = scene._ref(path, previous_source)
            scene.evidence.write_bytes(previous._json(evidence))

    def amend_operand(self, idx, edit):
        scene = self.scene
        file = scene.netlists[idx]
        raw = json.loads(file.read_bytes())
        edit(raw["components"])
        file.write_bytes(previous._json(raw))
        evidence = json.loads(scene.evidence.read_bytes())
        role = ("schematic", "pcb")[idx]
        evidence["netlists"][role]["sha256"] = scene._ref(file, role)["sha256"]
        scene.evidence.write_bytes(previous._json(evidence))

    @staticmethod
    def domains(body):
        return {row["domain"]: row for row in body["strict"]["domains"]}

    def test_real_match_and_explicit_narrow_domains_do_not_consume_unrelated_assumptions(self):
        default_code, default = self.run_cli()
        self.assertEqual((default_code, default["state"]), (0, "OBSERVED"))
        self.assertNotIn("strict", default)
        self.assertEqual(default["consumers"]["endpoints"]["assembly"]["state"], "UNVERIFIED")

        code, matched = self.run_cli("dual-netlist", "saved-endpoints", "dual-netlist")
        self.assertEqual((code, matched["strict"]["state"]), (0, "MATCH"))
        self.assertEqual((matched["strict"]["summary"]["total"], matched["strict"]["summary"]["first"]),
                         (0, None))
        self.replace_netlist(0)  # Compare only the independently retained schematic graph.
        code, split = self.run_cli("saved-endpoints")
        self.assertEqual((code, split["strict"]["state"]), (0, "MATCH"))
        code, split = self.run_cli("dual-netlist", "saved-endpoints")
        self.assertEqual((code, split["strict"]["state"]), (1, "MISMATCH"))
        self.assertEqual({key: row["state"] for key, row in self.domains(split).items()},
                         {"dual-netlist": "MISMATCH", "saved-endpoints": "MATCH"})
        issue, = self.domains(split)["dual-netlist"]["issues"]
        self.assertEqual((issue["input"], issue["file"], issue["pin"], issue["object_id"]),
                         ("dual_netlist_pair", None, "1", None))
        self.assertEqual(issue["pair"], {
            "schematic": {"file": "schematic_netlist/schematic.json", "net": "$only-changed-net",
                          "location": "/components/sch-symbol/pinInfoMap/1/net"},
            "pcb": {"file": "pcb_netlist/pcb.json", "net": "$3",
                    "location": "/components/board-instance/pinInfoMap/1/net"},
        })

    def test_entire_literal_net_rename_keeps_both_retained_sources_without_inventing_a_pin(self):
        scene = self.scene
        path = scene.netlists[0]
        schematic = json.loads(path.read_bytes())
        part, = schematic["components"].values()
        for row in part["pinInfoMap"].values():
            row["net"] = "$schematic-side-rename"
        path.write_bytes(previous._json(schematic))
        retained = json.loads(scene.evidence.read_bytes())
        retained["netlists"]["schematic"] = scene._ref(path, retained["netlists"]["schematic"]["source_id"])
        scene.evidence.write_bytes(previous._json(retained))
        code, output = self.run_cli("dual-netlist", "saved-endpoints")
        graph, saved = (self.domains(output)[name] for name in ("dual-netlist", "saved-endpoints"))
        self.assertEqual((code, graph["state"], saved["state"], graph["total"]),
                         (1, "MISMATCH", "MATCH", 1))
        issue, = graph["issues"]
        self.assertEqual((issue["reason"], issue["input"], issue["file"], issue["pin"], issue["object_id"]),
                         ("net_name_mismatch", "dual_netlist_pair", None, None, None))
        self.assertEqual(list(issue["pair"]), ["schematic", "pcb"])
        self.assertEqual(issue["pair"], {
            "schematic": {"file": "schematic_netlist/schematic.json", "net": "$schematic-side-rename"},
            "pcb": {"file": "pcb_netlist/pcb.json", "net": "$3"},
        })

    def test_real_wrong_pcb_pin_reports_both_distinct_issues_without_changing_default_zero(self):
        self.replace_netlist(1)
        code, output = self.run_cli()
        self.assertEqual((code, output["state"], output["consumers"]["endpoints"]["dual_netlist"]["state"]),
                         (0, "OBSERVED", "MISMATCH"))
        code, output = self.run_cli("dual-netlist", "saved-endpoints")
        self.assertEqual((code, output["state"], output["strict"]["state"]), (1, "OBSERVED", "MISMATCH"))
        graph, saved = (self.domains(output)[name] for name in ("dual-netlist", "saved-endpoints"))
        pin, = graph["issues"]
        actual, = saved["issues"]
        self.assertEqual((pin["file"], pin["object_ref"], pin["object_id"], pin["pin"]),
                         (None, "β-417", None, "1"))
        self.assertEqual(pin["pair"], {
            "schematic": {"file": "schematic_netlist/schematic.json", "net": "$3",
                          "location": "/components/sch-symbol/pinInfoMap/1/net"},
            "pcb": {"file": "pcb_netlist/pcb.json", "net": "$only-changed-net",
                    "location": "/components/board-instance/pinInfoMap/1/net"},
        })
        self.assertEqual((actual["reason"], actual["object_id"], actual["pin"]),
                         ("pcb_pad_net_mismatch", previous.UID, "1"))
        self.assertTrue(actual["file"].startswith("图 .epcb2:"))
        summary = output["strict"]["summary"]
        self.assertEqual((summary["total"], summary["omitted"], summary["first"]["domain"]),
                         (2, 0, "saved-endpoints"))

    def test_pin_locations_use_each_real_key_and_escape_each_segment(self):
        physical = "0/1~"

        def edit(old, actual, value):
            def operation(parts):
                part = parts[actual] = parts.pop(old)
                pin = part["pinInfoMap"].pop("01")
                pin.update(number=physical, net=value)
                part["pinInfoMap"][physical] = pin
            return operation

        for case in (("GND", ""), ("", "GND")):
            with self.subTest(nets=case):
                self.amend_operand(0, edit("sch-symbol", "from/sch~1", case[0]))
                self.amend_operand(1, edit("board-instance", "to~pcb/1", case[1]))
                code, output = self.run_cli("dual-netlist")
                issue, = self.domains(output)["dual-netlist"]["issues"]
                self.assertEqual((code, issue["pin"]), (1, physical))
                self.assertEqual(issue["pair"]["schematic"],
                    {"file": "schematic_netlist/schematic.json", "net": case[0],
                     "location": "/components/from~1sch~01/pinInfoMap/0~11~0/net"})
                self.assertEqual(issue["pair"]["pcb"],
                    {"file": "pcb_netlist/pcb.json", "net": case[1],
                     "location": "/components/to~0pcb~11/pinInfoMap/0~11~0/net"})
                # Restore raw keys and test shape before reversing the net operands.
                for idx, alias, original in ((0, "from/sch~1", "sch-symbol"),
                                             (1, "to~pcb/1", "board-instance")):
                    def restore(parts):
                        part = parts[original] = parts.pop(alias)
                        part["pinInfoMap"]["01"] = part["pinInfoMap"].pop(physical) | {"number": "01"}
                    self.amend_operand(idx, restore)

    def test_pin_locations_withhold_absent_duplicate_and_unprintable_operands(self):
        self.replace_netlist(0, pin="01", value="")
        self.amend_operand(1, lambda parts: parts["board-instance"]["pinInfoMap"].pop("01"))
        code, output = self.run_cli("dual-netlist")
        issue, = self.domains(output)["dual-netlist"]["issues"]
        self.assertEqual((code, issue["pair"]["schematic"]["net"], issue["pair"]["pcb"]["net"]),
                         (1, "", None))
        self.assertIn("location", issue["pair"]["schematic"])
        self.assertNotIn("location", issue["pair"]["pcb"])
        self.amend_operand(0, lambda parts: parts.update({"ambiguous/sch": parts["sch-symbol"]}))
        code, output = self.run_cli("dual-netlist")
        lane = self.domains(output)["dual-netlist"]
        self.assertEqual((code, lane["state"], lane["issues"][0]["reason"]),
                         (1, "UNVERIFIED", "invalid_netlist_original"))
        self.assertNotIn("pair", lane["issues"][0])
        self.amend_operand(0, lambda parts: parts.pop("ambiguous/sch"))
        self.amend_operand(0, lambda parts: parts.update({"hidden​key": parts.pop("sch-symbol")}))
        code, output = self.run_cli("dual-netlist")
        issue, = self.domains(output)["dual-netlist"]["issues"]
        self.assertEqual(code, 1)
        self.assertTrue(all("location" not in operand for operand in issue["pair"].values()))

    def test_pin_location_uses_no_extra_reads_and_default_report_does_not_include_it(self):
        self.replace_netlist(1, pin="01", value="")
        _, ordinary = self.run_cli()
        self.assertNotIn("pin_locations", ordinary["consumers"]["endpoints"]["dual_netlist"])
        self.assertNotIn("pin_locations", json.dumps(ordinary))
        scene = self.scene
        entry, pcb, first, second = scene.entries
        files = native_files.NativeFileSet(entry, (first, second), pcb)
        with patch.object(native_files, "_json_input", wraps=native_files._json_input) as reads:
            report = native_file_strict.inspect(files, required=("dual-netlist",),
                identity_path=scene.identity, evidence_path=scene.evidence,
                schematic_netlist_path=scene.netlists[0], pcb_netlist_path=scene.netlists[1],
                pin_inventory_path=scene.pins, assembly_intent_path=scene.intent)
        self.assertCountEqual([call.args[0] for call in reads.call_args_list],
                              [scene.identity, scene.evidence, *scene.netlists])
        issue, = self.domains(report)["dual-netlist"]["issues"]
        self.assertIn("location", issue["pair"]["pcb"])

    def test_pin_locations_do_not_borrow_cross_role_keys_or_shared_sources(self):
        self.replace_netlist(1, pin="01", value="")

        def decoy(key):
            return lambda parts: parts.update({key: {
                "props": {"Unique ID": "unrelated", "Designator": "unrelated"},
                "pinInfoMap": {"01": {"number": "01", "net": "$3"}},
            }})

        self.amend_operand(0, decoy("board-instance"))
        self.amend_operand(1, decoy("sch-symbol"))
        code, output = self.run_cli("dual-netlist")
        issue, = self.domains(output)["dual-netlist"]["issues"]
        self.assertEqual((code, issue["pair"]["schematic"]["location"], issue["pair"]["pcb"]["location"]),
                         (1, "/components/sch-symbol/pinInfoMap/01/net",
                          "/components/board-instance/pinInfoMap/01/net"))
        f = self.scene.evidence
        evidence = json.loads(f.read_bytes())
        evidence["netlists"]["pcb"]["source_id"] = evidence["netlists"]["schematic"]["source_id"]
        f.write_bytes(previous._json(evidence))
        code, output = self.run_cli("dual-netlist")
        lane = self.domains(output)["dual-netlist"]
        self.assertEqual((code, lane["state"], lane["issues"][0]["reason"]),
                         (1, "UNVERIFIED", "netlist_sources_not_distinct"))
        self.assertNotIn("pair", lane["issues"][0])

    def test_stale_raw_netlist_and_absent_pair_support_neither_strict_domain(self):
        self.replace_netlist(1, preserve_evidence=True)
        code, output = self.run_cli("dual-netlist", "saved-endpoints")
        self.assertEqual((code, output["state"], output["identity_state"], output["strict"]["state"]),
                         (1, "OBSERVED", "MATCH", "UNVERIFIED"))
        for row in self.domains(output).values():
            issue, = row["issues"]
            self.assertEqual((issue["reason"], issue["input"], issue["file"], issue["object_id"], issue["pin"]),
                             ("netlist_source_or_cut_unverified", "dual_netlist_pair", None, None, None))
        code, output = self.run_cli("saved-endpoints", extra=("--identity", self.scene.identity))
        self.assertEqual((code, output["strict"]["state"]), (1, "UNVERIFIED"))
        self.assertEqual(output["strict"]["summary"]["first"]["reason"], "independent_dual_netlists_missing")

    def test_pinned_wrong_pair_survives_only_endpoint_evidence_missing(self):
        self.replace_netlist(1)
        arguments = self.scene._arguments()
        without_pins = arguments[:4] + arguments[6:]
        code, output = self.run_cli("saved-endpoints", "dual-netlist", extra=without_pins)
        summary = output["strict"]["summary"]
        self.assertEqual((code, output["strict"]["state"], summary["first"]["domain"]),
                         (1, "MISMATCH", "dual-netlist"))
        self.assertEqual({key: row["state"] for key, row in self.domains(output).items()},
                         {"dual-netlist": "MISMATCH", "saved-endpoints": "UNVERIFIED"})
        self.assertEqual(summary["by_state"], {"MISMATCH": 1, "UNVERIFIED": 1, "MATCH": 0})

    def test_complete_totals_and_omissions_preserve_literal_string_pins(self):
        self.replace_netlist(1, pin="01", extra_pins=tuple(f"8{i}" for i in range(8)))
        code, output = self.run_cli("dual-netlist", "saved-endpoints")
        graph, saved = (self.domains(output)[name] for name in ("dual-netlist", "saved-endpoints"))
        self.assertEqual((code, graph["total"], graph["omitted"], len(graph["issues"])), (1, 9, 5, 4))
        self.assertEqual(graph["issues"][0]["pin"], "01")
        self.assertEqual(saved["issues"][0]["pin"], "01")
        self.assertEqual(output["strict"]["summary"]["omitted"], 5)

    def test_service_projection_distinguishes_native_identity_block_before_looking_at_consumers(self):
        scene = self.scene
        entry, pcb, _, _ = scene.entries
        denied = native_files.inspect_retained(native_files.NativeFileSet(entry, (scene.entries[2],), pcb),
                                                identity_path=scene.identity)
        report = native_file_strict.record(denied, required=("dual-netlist",))
        issue = report["strict"]["summary"]["first"]
        self.assertEqual((report["state"], report["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        self.assertEqual((issue["reason"], issue["object_id"], issue["pin"]),
                         ("missing_declared_document", "added", None))

    def test_strict_service_opens_no_supplemental_paths_outside_requested_domain(self):
        scene = self.scene
        entry, pcb, first, second = scene.entries
        chosen = native_files.NativeFileSet(entry, (first, second), pcb)
        opened = native_files._json_input
        before = scene._freeze()
        with patch.object(native_files, "_json_input", wraps=opened) as reads:
            body = native_file_strict.inspect(chosen, required=("dual-netlist",),
                identity_path=scene.identity, evidence_path=scene.evidence, pin_inventory_path=scene.pins,
                schematic_netlist_path=scene.netlists[0], pcb_netlist_path=scene.netlists[1],
                assembly_intent_path=scene.intent)
        self.assertEqual(body["strict"]["state"], "MATCH")
        self.assertEqual({call.args[0] for call in reads.call_args_list},
                         {scene.identity, scene.evidence, *scene.netlists})
        self.assertEqual(scene._freeze(), before)
