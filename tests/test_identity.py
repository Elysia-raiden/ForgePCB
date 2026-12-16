from dataclasses import replace
import json
import unittest

from forgepcb.identity import Component, Pin, Snapshot, compare


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.a = Component(("root", "left"), "part", "front", "U1", "QFN",
                           {"01": Pin("n1"), "1": Pin("n2"), "B3": Pin(None, "intentional_nc")})
        self.b = replace(self.a, instance=("root", "right"), page_id="back")
        self.old = Snapshot("project", {"front": "同名页", "back": "同名页"},
                            {"n1": "", "n2": "SDA"}, (self.a, self.b))

    def update(self, *parts):
        return replace(self.old, components=parts)

    def test_renumber_rename_and_repaginate(self):
        a = replace(self.a, ref="U17", page_id="new", pins=dict(reversed(self.a.pins.items())))
        after = replace(self.update(self.b, a), pages={"new": "新页", "back": "背面"},
                        nets={"n2": "数据", "n1": "$42"})
        result = compare(self.old, after)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["endpoint_changes"], [])
        self.assertEqual([r["basis"] for r in result["mappings"]], ["native_id"] * 2)
        self.assertEqual(result["mappings"][0]["instance"], ["root", "left"])
        self.assertEqual({x["kind"] for x in result["name_changes"]}, {"net", "page", "ref"})
        self.assertEqual(result["page_changes"][0]["after"], "new")
        self.assertEqual(result, compare(self.update(self.b, self.a),
                                         replace(after, components=(a, self.b))))
        json.dumps(result, allow_nan=False)

    def test_alias_preserves_identity_across_pin_swap(self):
        pins = self.a.pins | {"01": Pin("n2"), "1": Pin("n1")}
        changed = replace(self.a, native_id="migrated", aliases=("part",), pins=pins)
        result = compare(self.old, self.update(changed, self.b))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["mappings"][0]["basis"], "alias")
        self.assertEqual(result["mappings"][0]["claims"], ["part"])
        self.assertEqual([(x["pin"], x["before"]["net_id"], x["after"]["net_id"])
                          for x in result["endpoint_changes"]], [("01", "n1", "n2"), ("1", "n2", "n1")])
        self.assertEqual(result["name_changes"], [])

    def test_equal_display_names_do_not_join_nets(self):
        old = replace(self.old, nets={"n1": "DATA", "n2": "DATA"})
        a = replace(self.a, pins=self.a.pins | {"1": Pin("n1")})
        result = compare(old, replace(old, components=(a, self.b)))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(len(result["endpoint_changes"]), 1)

    def test_unique_package_and_pin_evidence_only(self):
        a = replace(self.a, native_id="new", ref="U77")
        result = compare(self.old, self.update(a, self.b))
        self.assertEqual(result["mappings"][0]["basis"], "package_endpoints")
        self.assertEqual(result["status"], "PASS")
        for other in (replace(a, package="LGA"), replace(a, instance=("root", "third")),
                      replace(a, pins={"01": Pin("n1")})):
            with self.subTest(other=other):
                result = compare(self.old, self.update(other, self.b))
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(len(result["mappings"]), 1)
                self.assertTrue(result["unmatched_before"])
                self.assertTrue(result["unmatched_after"])

    def test_duplicate_identity_and_alias_collisions_block_claims(self):
        for extra in (replace(self.a, ref="U2"), replace(self.a, native_id="dup", aliases=("part",)),
                      replace(self.a, native_id="dup", aliases=("x", "x"))):
            with self.subTest(extra=extra):
                result = compare(self.old, self.update(self.a, self.b, extra))
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertTrue(result["ambiguities"])
                self.assertEqual(result["mappings"], [])

    def test_multiple_candidates_never_resolved_by_name_or_order(self):
        old2 = replace(self.a, native_id="second", page_id="back")
        new1 = replace(self.a, native_id="new1")
        new2 = replace(old2, native_id="new2")
        for old, new in ((self.update(self.a, old2), self.update(new1)),
                         (self.update(self.a), self.update(new1, new2)),
                         (self.update(self.a, old2), self.update(new1, new2)),
                         (self.update(self.a, old2), self.update(replace(new1, aliases=("part", "second"))))):
            result = compare(old, new)
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertEqual(result["mappings"], [])
            self.assertTrue(result["ambiguities"])
            self.assertEqual(result, compare(old, replace(new, components=new.components[::-1])))

    def test_missing_nc_unconnected_and_unresolved_are_distinct(self):
        for pin in (None, Pin(None, "unconnected"), Pin(None, "unresolved")):
            pins = dict(self.a.pins)
            if pin is None:
                del pins["B3"]
            else:
                pins["B3"] = pin
            result = compare(self.old, self.update(replace(self.a, pins=pins), self.b))
            self.assertNotEqual(result["status"], "PASS")
            self.assertEqual([x["pin"] for x in result["endpoint_changes"]], ["B3"])
        old = self.update(replace(self.a, pins={"1": Pin(None, "unresolved")}))
        self.assertEqual(compare(old, old)["status"], "UNKNOWN")

    def test_empty_matched_pin_map_is_incomplete_evidence(self):
        empty = replace(self.a, pins={})
        incomplete = self.update(empty, self.b)
        for old, new in ((incomplete, incomplete), (incomplete, self.old), (self.old, incomplete)):
            with self.subTest(old=old, new=new):
                result = compare(old, new)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(len(result["mappings"]), 2)

        known = replace(self.b, pins=self.b.pins | {"01": Pin("n2")})
        result = compare(incomplete, self.update(empty, known))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual([x["pin"] for x in result["endpoint_changes"]], ["01"])
        self.assertEqual(compare(incomplete, self.update(replace(empty, package="LGA"), self.b))["status"],
                         "FAIL")

    def test_shared_historical_alias_and_package_change(self):
        old = self.update(replace(self.a, aliases=("origin",)))
        new = self.update(replace(self.a, native_id="next", aliases=("origin",), package="LGA"))
        result = compare(old, new)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["mappings"][0]["claims"], ["origin"])
        self.assertEqual(result["package_changes"][0]["after"], "LGA")
        self.assertFalse(result["endpoint_changes"])

    def test_unknown_is_not_a_proven_swap_or_match(self):
        unknown = replace(self.a, pins=self.a.pins | {"01": Pin(None, "unresolved")})
        result = compare(self.old, self.update(unknown, self.b))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["endpoint_changes"][0]["pin"], "01")
        for pins in ({}, {"1": Pin(None, "unconnected")}, unknown.pins):
            a = replace(self.a, pins=pins)
            result = compare(self.update(a), self.update(replace(a, native_id="new")))
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertFalse(result["mappings"])

    def test_bad_facts_refused(self):
        for other in (replace(self.old, project_id="other"), self.update(),
                      self.update(replace(self.a, pins={1: Pin("n1")})),
                      self.update(replace(self.a, page_id="unknown")),
                      self.update(replace(self.a, pins={"1": Pin("absent")})),
                      self.update(replace(self.a, pins={"1": Pin("n1", "unconnected")}))):
            with self.subTest(other=other), self.assertRaises(ValueError):
                compare(self.old, other)
