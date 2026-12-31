"""P370: existing software-only JSON attribute review, no physical inference."""
import json
import unittest

from forgepcb import nets


def _pair(left, right, *, left_name="literal", right_name="literal", version="2.0.0"):
    def side(props, name, ver):
        return {
            "version": ver, "projectId": "toy-only",
            "components": {"opaque": {
                "props": {"Unique ID": "toy-uid", "Designator": "Toy", **props},
                "pinInfoMap": {"01": {"number": "01", "net": name}},
            }},
        }
    raw = {"ok": True, "value": {
        "sch": side(left, left_name, version),
        "pcb": side(right, right_name, "2.0.0"),
    }}
    return nets.decode(json.dumps(raw).encode("utf-8"))[:2]


class NestedPropertyTypes(unittest.TestCase):
    def test_nested_bool_number_and_limit(self):
        a, b = _pair({"Device": {"a": [False, {"b": 1.0}]},
                      "Footprint": [True], "Value": {"d": [[0]]}},
                     {"Device": {"a": [0, {"b": True}]},
                      "Footprint": [1], "Value": {"d": [[False]]}})
        report = nets.check(a, b, 1)
        self.assertEqual(report["counts"], {"property": 3})
        self.assertEqual(report["properties"], "REVIEW")
        self.assertEqual(report["connectivity"], "PASS")
        self.assertEqual(report["omitted"], 2)
        self.assertEqual(report["sample_object_ids"], {"property": ["toy-uid"]})
        row = report["sample"]["property"][0]
        self.assertEqual(row[:2], ["Toy", "Device"])
        self.assertIs(row[2]["a"][0], False)
        self.assertIs(type(row[3]["a"][0]), int)
        self.assertIs(type(row[2]["a"][1]["b"]), float)
        self.assertIs(row[3]["a"][1]["b"], True)
        full = nets.check(a, b, 5)
        self.assertEqual([x[1] for x in full["sample"]["property"]],
                         ["Device", "Footprint", "Value"])
        self.assertEqual(full["omitted"], 0)

    def test_key_order_and_numeric_value_equivalence(self):
        a, b = _pair({"Device": {"z": [True, 1], "a": False}, "Value": [0, 1.0]},
                     {"Device": {"a": False, "z": [True, 1.0]}, "Value": [0.0, 1]})
        report = nets.check(a, b)
        self.assertEqual(report["counts"], {})
        self.assertEqual(report["properties"], "MATCH")
        self.assertEqual(report["connectivity"], "PASS")

    def test_existing_top_and_container_semantics(self):
        a, b = _pair({"Device": [1, 2], "Footprint": {}, "Manufacturer Part": None,
                      "Value": [1, 2], "Add into BOM": False, "Channel ID": None},
                     {"Device": [1], "Footprint": [], "Value": [2, 1],
                      "Add into BOM": 0, "Channel ID": 0})
        report = nets.check(a, b)
        self.assertEqual(report["counts"], {"property": 5})
        self.assertEqual([x[1] for x in report["sample"]["property"]],
                         ["Device", "Footprint", "Value", "Add into BOM", "Channel ID"])
        self.assertEqual(report["properties"], "REVIEW")
        self.assertEqual(report["connectivity"], "PASS")

    def test_existing_hard_literal_report_not_weakened(self):
        a, b = _pair({"Value": {"opaque": True}}, {"Value": {"opaque": 1}},
                     left_name="literal-old", right_name="literal-new")
        report = nets.check(a, b)
        self.assertEqual(report["counts"], {"net_rename": 1, "property": 1})
        self.assertEqual(report["sample"]["net_rename"], [["literal-old", "literal-new"]])
        self.assertEqual(report["connectivity"], "FAIL")
        self.assertEqual(report["properties"], "REVIEW")

    def test_original_version_rejection(self):
        with self.assertRaises(ValueError):
            _pair({}, {}, version="invalid-toy-format")
