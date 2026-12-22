"""Channel declarations are review evidence, not net or component identity."""
from copy import deepcopy
import json
import unittest

from forgepcb import nets


def side(**extra):
    props = {"Unique ID": "u", "Designator": "C7", **extra}
    pins = {p: {"number": p, "net": ""} for p in ("01", "1")}
    return {"projectId": "same", "version": "2.0.0",
            "components": {"local": {"props": props, "pinInfoMap": pins}}}


def reports(a, b, limit=5):
    packet = {"ok": True, "value": {"sch": a, "pcb": b}}
    left, right, _ = nets.decode(json.dumps(packet).encode())
    return nets.check(left, right, limit)


class ChannelAttributeTests(unittest.TestCase):
    def test_same_uid_and_two_empty_nets_do_not_hide_a_channel_change(self):
        for before, after in (("$2I8", ""), ("", "$2I8"), ("01", "1"), ("A", "a"), (True, 1)):
            with self.subTest(before=before, after=after):
                a, b = (side(**{"Channel ID": value}) for value in (before, after))
                report = reports(a, b)
                self.assertEqual(report["properties"], "REVIEW")
                self.assertEqual(report["connectivity"], "PASS")
                self.assertEqual(report["counts"], {"property": 1})
                self.assertEqual(report["sample"]["property"], [["C7", "Channel ID", before, after]])
                self.assertEqual(report["after"]["unnamed"], 2)
                self.assertEqual(report["after"]["nets"], 0)

    def test_absent_and_empty_are_distinct_and_only_samples_are_limited(self):
        missing, empty = side(), side(**{"Channel ID": ""})
        report = reports(missing, empty, 0)
        self.assertEqual((report["properties"], report["counts"], report["omitted"]),
                         ("REVIEW", {"property": 1}, 1))
        self.assertEqual(report["sample"], {"property": []})
        self.assertEqual(reports(empty, missing)["sample"]["property"], [["C7", "Channel ID", "", None]])
        for a in (missing, empty, side(**{"Channel ID": "$1I2"})):
            self.assertEqual(reports(a, deepcopy(a))["properties"], "MATCH")

    def test_independent_pin_and_earlier_property_remain_visible(self):
        a, b = side(Device="d1"), side(Device="d2", **{"Channel ID": "slot-B"})
        b["components"]["local"]["pinInfoMap"]["01"]["net"] = "N"
        report = reports(a, b, 1)
        self.assertEqual((report["connectivity"], report["properties"]), ("FAIL", "REVIEW"))
        self.assertEqual(report["counts"], {"property": 2, "pin": 1})
        self.assertEqual(report["sample"]["property"], [["C7", "Device", "d1", "d2"]])
        self.assertEqual(report["sample"]["pin"], [["C7", "01", "", "N"]])
        self.assertEqual(report["omitted"], 1)

    def test_channel_does_not_pair_different_uids_or_allow_foreign_projects(self):
        a = side(**{"Channel ID": "H"})
        b = deepcopy(a)
        b["components"]["local"]["props"]["Unique ID"] = "different"
        self.assertEqual(reports(a, b)["counts"], {"removed": 1, "added": 1})
        b["projectId"] = "different"
        with self.assertRaisesRegex(ValueError, "不属于同一工程"):
            reports(a, b)
