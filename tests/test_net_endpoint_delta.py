"""Actual export/decoding and independent synthetic cross-version endpoint oracles."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli, net_endpoint_delta, nets, project


PROJECT = "公开双网表·精确比较"
F0, F1 = "1"*64, "2"*64


def part(uid, ref, pins):
    return {"props": {"Unique ID": uid, "Designator": ref},
            "pinInfoMap": {number: {"number": number, "net": net} for number, net in pins.items()}}


def native(rows, project_id=PROJECT):
    return {"version": "2.0.0", "projectId": project_id, "components": {f"row-{i}": p for i, p in enumerate(rows)}}


def normal():
    return native([part("a-stable", "U01", {"01": "left A", "1": "right:B", "NC":""}),
                   part("b-stable", "R27", {"1": "left A", "2": "right:B", "D":""})])


def double(a, b=None):
    return {"ok": True, "value": {"sch": deepcopy(a), "pcb": deepcopy(a if b is None else b)}}


def seal(doc, fingerprint, *, schema=None):
    doc = deepcopy(doc)
    doc["forgepcb"] = nets.seal(doc, fingerprint, "synthetic-editor/4.1")
    if schema is not None:
        doc["forgepcb"]["schema"] = schema
    return json.dumps(doc, ensure_ascii=False).encode()


def pin(document, uid, index):
    entry = next(row for row in document["components"].values() if row["props"]["Unique ID"] == uid)
    return entry["pinInfoMap"][index]


def by_ref(document, uid, ref):
    entry = next(row for row in document["components"].values() if row["props"]["Unique ID"] == uid)
    entry["props"]["Designator"] = ref


class NetEndpointDeltaTests(unittest.TestCase):
    def compare(self, before, after, **kwargs):
        call = {"project_id": PROJECT, "before_fingerprint": F0, "after_fingerprint": F1} | kwargs
        result = net_endpoint_delta.compare(before, after, **call)
        self.assertFalse(result["write_authorized"])
        self.assertIn("physical_connectivity_and_pinout", result["unverified"])
        self.assertNotEqual(result["status"], "PASS")
        return result

    def actual_export(self, base, label, value):
        source = base/label
        source.mkdir()
        all_inputs = {"stage.eprj3": json.dumps(dict(name=label, format="folder",
                      profile={"pcbs": {"board": {}}, "sheets": {"page": {}}})).encode(),
                      "board.epcb2": ("synthetic capture " + label).encode(), "page.esch2": b"fixture page"}
        for name, body in all_inputs.items():
            (source/name).write_bytes(body)
        expected = project.digest(project.snapshot(source))  # independent of the adapter's sealed result
        output = base/(label+" nets.json")
        scripts = base/"scripts"
        scripts.mkdir(exist_ok=True)
        seen = []

        def run(args):
            if args[-1] == "doctor":
                return '{"ok":true,"value":{"ok":true,"version":"synthetic editor"}}'
            scratch = Path(args[args.index("--dir")+1])
            seen.append(scratch)
            self.assertNotEqual(source, scratch)
            self.assertEqual({name: (scratch/name).read_bytes() for name in all_inputs}, all_inputs)
            self.assertEqual(Path(args[args.index("--file")+1]).name, "export-nets.js")
            return json.dumps(value, ensure_ascii=False)

        with patch.object(cli, "run", side_effect=run) as edges:
            report = cli.export(SimpleNamespace(project=source, out=output, scripts=scripts, node="node", limit=8))
        self.assertEqual(edges.call_count, 2)
        self.assertEqual(report["fingerprint"], expected)
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0].exists())
        self.assertEqual({name: (source/name).read_bytes() for name in all_inputs}, all_inputs)
        return output, expected, report

    def test_real_exports_jointly_swapped_pins_still_detected_against_independent_before(self):
        old, changed = normal(), normal()
        self.assertEqual(pin(changed, "a-stable", "01")["net"], "left A")
        pin(changed, "a-stable", "01")["net"] = "right:B"
        pin(changed, "a-stable", "1")["net"] = "left A"
        with TemporaryDirectory() as folder:
            root = Path(folder)
            before, f0, a = self.actual_export(root, "before", double(old))
            after, f1, b = self.actual_export(root, "after", double(changed))
            self.assertNotEqual(f0, f1)
            self.assertEqual((a["connectivity"], b["connectivity"]), ("PASS", "PASS"))
            original = before.read_bytes(), after.read_bytes()
            listing = set(root.rglob("*"))
            result = self.compare(*original, before_fingerprint=f0, after_fingerprint=f1)
            self.assertEqual((before.read_bytes(), after.read_bytes()), original)
            self.assertEqual(set(root.rglob("*")), listing)
        self.assertEqual((result["status"], result["partition_status"]), ("CHANGED", "CHANGED"))
        self.assertFalse(result["delta"]["net_renames"])
        self.assertEqual([(x["object_id"], x["pin"], x["before_net"], x["after_net"])
                          for x in result["delta"]["migrated_pins"]],
                         [("a-stable", "01", "left A", "right:B"), ("a-stable", "1", "right:B", "left A")])
        self.assertEqual({s["before_net"] for s in result["delta"]["splits"]}, {"left A", "right:B"})
        self.assertEqual({m["after_net"] for m in result["delta"]["merges"]}, {"left A", "right:B"})

    def test_real_export_rename_ref_and_keys_reverse_keep_endpoint_partition(self):
        old, changed = normal(), normal()
        rename = "左侧:已变 文本"
        for uid in ("a-stable", "b-stable"):
            pin(changed, uid, "01" if uid == "a-stable" else "1")["net"] = rename
        by_ref(changed, "a-stable", "R27")
        by_ref(changed, "b-stable", "U01")
        for p in changed["components"].values():
            p["pinInfoMap"] = dict(reversed(tuple(p["pinInfoMap"].items())))
        changed["components"] = {f"different-order-{i}": p for i,p in enumerate(reversed(tuple(changed["components"].values())))}
        with TemporaryDirectory() as folder:
            root = Path(folder)
            before, f0, _ = self.actual_export(root, "before", double(old))
            after, f1, _ = self.actual_export(root, "after", double(changed))
            report = self.compare(before.read_bytes(), after.read_bytes(), before_fingerprint=f0, after_fingerprint=f1)
        self.assertEqual((report["status"], report["partition_status"]), ("CHANGED", "MATCH"))
        delta = report["delta"]
        self.assertEqual(delta["net_renames"], [{"before_net": "left A", "after_net": rename,
                   "endpoints": [{"object_id":"a-stable", "pin":"01"}, {"object_id":"b-stable", "pin":"1"}]}])
        self.assertEqual([row["object_id"] for row in delta["reference_changes"]], ["a-stable", "b-stable"])
        for key in ("migrated_pins", "ambiguous_pin_assignments", "splits", "merges", "empty_endpoint_changes"):
            self.assertFalse(delta[key])

    def test_true_split_merge_and_unnamed_without_merging_empty_pins(self):
        old = native([part("a", "U1", {"01":"split", "1":"split", "2":"old-left", "3":"old-right", "4":"", "5":""}),
                      part("b", "U2", {"1":"split"})])
        new = native([part("a", "U1", {"01":"split", "1":"branch", "2":"join", "3":"join", "4":"join", "5":""}),
                      part("b", "U2", {"1":""})])
        report = self.compare(seal(double(old), F0), seal(double(new), F1))
        self.assertEqual(report["status"], "CHANGED")
        delta = report["delta"]
        self.assertEqual([(s["before_net"], [v["net"] for v in s["after_nets"]]) for s in delta["splits"]],
                         [("split", ["branch", "split"])])
        self.assertEqual([(m["after_net"], [v["net"] for v in m["before_nets"]]) for m in delta["merges"]],
                         [("join", ["old-left", "old-right"])])
        self.assertEqual({(x["object_id"],x["pin"],x["before_net"],x["after_net"]) for x in delta["empty_endpoint_changes"]},
                         {("a", "4", "", "join"), ("b", "1", "split", "")})
        self.assertEqual([(x["object_id"], x["pin"]) for x in delta["empty_endpoints"]["after"]], [("a","5"),("b","1")])
        self.assertFalse(delta["added_endpoints"] or delta["removed_endpoints"])

    def test_complete_endpoint_sets_exchanging_labels_are_visible_not_assumed_renames_or_moves(self):
        old = native([part("one", "J1", {"01": "A", "1": "B"})])
        after = native([part("one", "J1", {"01": "B", "1": "A"})])
        result = self.compare(seal(double(old), F0), seal(double(after), F1))
        self.assertEqual((result["status"], result["partition_status"]), ("UNKNOWN", "MATCH"))
        delta = result["delta"]
        self.assertFalse(delta["net_renames"] or delta["migrated_pins"])
        self.assertEqual([(r["pin"],r["before_net"],r["after_net"]) for r in delta["ambiguous_pin_assignments"]],
                         [("01", "A", "B"), ("1", "B", "A")])
        self.assertEqual(delta["same_labels_without_overlap"], ["A", "B"])

    def test_same_ref_and_net_do_not_identify_replacement_or_invent_empty_pins(self):
        old = native([part("original", "U1", {"01":"retained name", "1":""})])
        new = native([part("replacement", "U1", {"01":"retained name"})])
        result = self.compare(seal(double(old), F0), seal(double(new), F1))
        delta = result["delta"]
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["partition_status"], "CHANGED")
        self.assertEqual(delta["removed_components"], [{"object_id":"original", "ref":"U1"}])
        self.assertEqual(delta["added_components"], [{"object_id":"replacement", "ref":"U1"}])
        self.assertFalse(delta["net_renames"] or delta["migrated_pins"] or delta["empty_endpoint_changes"])
        self.assertEqual(delta["removed_nets"][0]["net"], "retained name")
        self.assertEqual(delta["added_nets"][0]["net"], "retained name")
        self.assertIn({"object_id":"original", "pin":"1", "net":""}, delta["removed_endpoints"])

    def test_exact_added_and_removed_unconnected_pin_are_not_assignments_or_missing_values(self):
        first = native([part("stable", "U1", {"01":"A", "1":""})])
        later = native([part("stable", "U1", {"01":"A", "001":""})])
        result = self.compare(seal(double(first), F0), seal(double(later), F1))
        self.assertEqual((result["status"], result["partition_status"]), ("CHANGED", "CHANGED"))
        delta = result["delta"]
        self.assertEqual(delta["added_endpoints"], [{"object_id":"stable", "pin":"001", "net":""}])
        self.assertEqual(delta["removed_endpoints"], [{"object_id":"stable", "pin":"1", "net":""}])
        self.assertFalse(delta["migrated_pins"] or delta["empty_endpoint_changes"] or delta["net_renames"])

    def test_dual_mismatch_unknown_no_preference_even_for_valid_seal(self):
        old = normal()
        other_pin = normal()
        pin(other_pin, "a-stable", "01")["net"] = "right:B"
        later_alias = normal()
        by_ref(later_alias, "b-stable", "R1")
        other_project = native([part("a-stable", "U01", {"01":"test"})], "different")
        first=seal(double(old), F0)
        for new, code in ((double(old, other_pin), "dual_endpoint_disagreement"),
                          (double(other_project), "project_identity_mismatch"),
                          (double(old, later_alias), "dual_reference_disagreement")):
            with self.subTest(code=code):
                result = self.compare(first, seal(new, F1))
                self.assertEqual(result["issues"][0]["code"], code)
                self.assertEqual(result["issues"][0]["side"], "after")
                self.assertNotIn("delta", result)
        self.assertEqual(self.compare(first, seal(double(old, other_pin), F1))["issues"][0]["pin"], "01")

    def test_version_and_identity_gaps_stop_before_mapping(self):
        source = double(normal())
        accepted = seal(source, F0)
        duplicate = normal()
        duplicate["components"]["extra"] = part("a-stable", "U55", {"1": "right:B"})
        no_uid = normal()
        del no_uid["components"]["row-0"]["props"]["Unique ID"]
        bad_pin = normal()
        pin(bad_pin, "a-stable", "01")["number"] = 1
        without_one_domain = normal()
        del without_one_domain["components"]["row-1"]
        rewrapped_wrong = json.loads(seal(source, F1))
        pin(rewrapped_wrong["value"]["sch"], "a-stable", "01")["net"] = "right:B"
        pin(rewrapped_wrong["value"]["pcb"], "a-stable", "01")["net"] = "right:B"
        for raw, code in ((seal(source, F0), "export_fingerprint_mismatch"),
                          (json.dumps(source).encode(), "no_versioned_export_binding"),
                          (seal(source, F1, schema=True), "no_versioned_export_binding"),
                          (seal(double(duplicate), F1), "invalid_dual_export"),
                          (seal(double(no_uid), F1), "invalid_dual_export"),
                          (seal(double(normal(), without_one_domain), F1), "dual_identity_disagreement"),
                          (json.dumps(rewrapped_wrong).encode(), "invalid_dual_export"),
                          (seal(double(bad_pin), F1), "invalid_dual_export"),
                          (b'{"ok":true,"ok":true}', "invalid_dual_export")):
            with self.subTest(code=code):
                result = self.compare(accepted, raw)
                self.assertEqual((result["status"], result["issues"][0]["code"]), ("UNKNOWN", code))
                self.assertNotIn("delta", result)
        result = self.compare(accepted, seal(source, F1), before_fingerprint="self-report invalid")
        self.assertEqual(result["issues"][0]["code"], "independent_project_and_fingerprints_required")
        changed = normal()
        pin(changed,"a-stable","01")["net"] = "right:B"
        result = self.compare(accepted, seal(double(changed), F0), after_fingerprint=F0)
        self.assertEqual(result["issues"][0]["code"], "conflicting_facts_at_one_fingerprint")

    def test_order_only_is_match_and_property_differences_are_out_of_scope(self):
        original = normal()
        reordered = dict(original, components=dict(reversed(tuple(original["components"].items()))))
        for row in reordered["components"].values():
            row["pinInfoMap"] = dict(reversed(tuple(row["pinInfoMap"].items())))
            row["props"]["Value"] = "not authority for endpoints"
        result = self.compare(seal(double(normal()), F0), seal(double(reordered), F1))
        self.assertEqual((result["status"], result["partition_status"]), ("MATCH", "MATCH"))
        self.assertEqual(result["delta"]["empty_endpoints"]["before"], result["delta"]["empty_endpoints"]["after"])
