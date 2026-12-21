"""Per-cut bounded terminal intent evidence through the retained A28 originals."""

from collections import Counter
import json
from unittest import TestCase

from forgepcb import native_files

import test_a28_saved_residual_cli as a28


HARD = "RESIDUAL_TERMINAL_NET_MEMBERSHIP_MISMATCH"
COVERAGE = "RESIDUAL_TERMINAL_SAVED_COVERAGE_UNVERIFIED"
UNKNOWN = "RESIDUAL_TERMINAL_DECLARED_PRESENCE_UNVERIFIED"
ABSENT = "RESIDUAL_TERMINAL_DECLARED_BUT_NOT_SAVED"
PAIRS = ("saved-copper-path", "saved-residual")
DECLARED = dict(uid="uid-01", pin="01", owner_id="local:uid-01", local_pad_id="e6")
EXPECTED = "residual_intent/held-intent.json"


class A130ResidualIssuePreviewTests(TestCase):
    def setUp(self):
        self.case = a28.A28SavedResidualCliTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def observe(self, counts, *, partial=False, diff=False, prefix="aa", reverse=False, extra_line=False):
        def authored(raw):
            if diff:
                raw["current"]["terminals"][0]["pcb_pad_net"] = "DIFF"
            for cut, n in counts.items():
                rows = raw[cut]["terminals"]
                rows.extend(dict(rows[0], uid=f"new-{i}", owner_id=f"{prefix}-{i}", pin="02", local_pad_id="test")
                            for i in range(n))
                if reverse:
                    rows.reverse()
            if extra_line:
                lines = raw["current"]["line_intents"]
                lines.append(dict(next(r for r in lines if r["object_id"] == "track:0")))

        c = self.case
        c.setup_cuts(restore_pad=partial, modify=authored)
        record = native_files.inspect_retained(
            c.current.files, identity_path=c.pin, evidence_path=c.scope, saved_copper_path=True,
            saved_residual=True, parent_files=c.parent.files, parent_identity_path=c.historical_pin,
            residual_relation_path=c.relation, residual_intent_path=c.intent, copper_terminals_path=c.anchors,
        ).record()
        self.assertEqual((record["state"], record["identity_state"]), ("OBSERVED", "MATCH"))
        consumers = record["consumers"]
        self.assertEqual(consumers["saved_copper_path"]["copper_path"]["state"], "CONNECTED")
        return consumers["saved_residual"]

    def assert_count(self, row, *, mismatch, unknown):
        items = row["issues"]
        expected = dict(MISMATCH=mismatch, UNVERIFIED=unknown)
        visible = Counter(item["state"] for item in items)
        tail = {key: wanted - visible[key] for key, wanted in expected.items()}
        total = mismatch + unknown
        self.assertEqual(len(items), min(32, total))
        self.assertEqual(row.get("omitted_issues", 0), max(0, total - 32))
        if total <= 32:
            self.assertNotIn("omitted_by_state", row)
        else:
            self.assertEqual(row["omitted_by_state"], tail)
            self.assertTrue(all(type(v) is int and v >= 0 for v in row["omitted_by_state"].values()))
            self.assertEqual(sum(row["omitted_by_state"].values()), row["omitted_issues"])

    def assert_located_hard(self, issue, index):
        self.assertEqual((issue["state"], issue["code"], issue["cut"], issue["related"]),
                         ("MISMATCH", HARD, "current", DECLARED))
        self.assertEqual((issue["location"]["path"], issue["location"]["line"], issue["location"]["object_id"]),
                         ("pcb/generated.epcb2", 31, '["PAD_NET","local:uid-01","01","e6"]'))
        self.assertEqual(issue["expected_location"], dict(path=EXPECTED, json_pointer=f"/current/terminals/{index}"))

    def test_current_mixed_boundary_keeps_the_real_hard_item_and_full_cut_counts(self):
        for n in (30, 31, 32, 33, 40):
            with self.subTest(n=n):
                intent = self.observe({"current":n}, partial=True, diff=True)["terminal_intent"]
                self.assertEqual((intent["state"], intent["current"]["state"]), ("MISMATCH", "MISMATCH"))
                self.assert_count(intent["parent"], mismatch=0, unknown=0)
                current = intent["current"]
                self.assert_count(current, mismatch=1, unknown=n+1)
                self.assert_located_hard(current["issues"][-1 if n == 30 else 0], 0)
                if n == 30:
                    self.assertEqual(current["issues"][0]["code"], COVERAGE)
                else:
                    self.assertEqual(current["issues"][1]["code"], COVERAGE)
                owners = [row["related"]["owner_id"] for row in current["issues"] if row["code"] == UNKNOWN]
                self.assertEqual(owners, sorted(f"aa-{i}" for i in range(n))[:30])

    def test_true_cold_cli_keeps_hard_original_in_each_requested_order(self):
        self.observe({"current":31}, partial=True, diff=True)
        first = []
        for required in (PAIRS, PAIRS[::-1], PAIRS[1:]):
            with self.subTest(required=required):
                code, output, scopes = self.case.cold(required)
                lane = scopes["saved-residual"]
                self.assertEqual((code, output["strict"]["state"], lane["state"]), (1, "MISMATCH", "MISMATCH"))
                row = lane["issues"][0]
                self.assertEqual((row["reason"], row["line"], row["cut"], row["related"], row["expected_location"]),
                                 (HARD, 31, "current", [DECLARED],
                                  dict(path=EXPECTED, json_pointer="/current/terminals/0")))
                if "saved-copper-path" in scopes:
                    self.assertEqual(scopes["saved-copper-path"]["state"], "MATCH")
                first.append(output["strict"]["summary"]["first"])
        if first:
            self.assertEqual(first, [first[0]]*3)

    def test_count_each_complete_cut_without_borrowing_a_saved_locator(self):
        for cut in ("parent","current"):
            for n in (30,31,32,33,40):
                with self.subTest(cut=cut,n=n):
                    members = self.observe({cut:n})["terminal_intent"]
                    row = members[cut]
                    self.assert_count(row, mismatch=n, unknown=0)
                    expected_owners = sorted(f"aa-{i}" for i in range(n))[:32]
                    self.assertEqual([item["related"]["owner_id"] for item in row["issues"]],expected_owners)
                    self.assertTrue(all(item["code"]==ABSENT and item["location"]["line"] is None for item in row["issues"]))
        for parent, current in ((33,40),(40,33)):
            with self.subTest(parent=parent,current=current):
                intent=self.observe({"parent":parent,"current":current})["terminal_intent"]
                self.assert_count(intent["parent"],mismatch=parent,unknown=0)
                self.assert_count(intent["current"],mismatch=current,unknown=0)

    def test_order_sources_no_new_hard_evidence_and_line_issue_independence(self):
        for prefix, reverse in (("zz",False),("aa",True)):
            with self.subTest(prefix=prefix,reverse=reverse):
                current=self.observe({"current":31},partial=True,diff=True,prefix=prefix,reverse=reverse)["terminal_intent"]["current"]
                self.assert_count(current,mismatch=1,unknown=32)
                declarations=json.loads(self.case.intent.read_bytes())["current"]["terminals"]
                self.assert_located_hard(current["issues"][0],len(declarations)-1 if reverse else 0)
                owner_slots={row["owner_id"]:i for i,row in enumerate(declarations)}
                for item in current["issues"][2:]:
                    self.assertEqual(item["expected_location"]["json_pointer"],
                                     f"/current/terminals/{owner_slots[item['related']['owner_id']]}")
                    self.assertIsNone(item["location"]["line"])
        current=self.observe({"current":40},partial=True)["terminal_intent"]["current"]
        self.assertEqual(current["state"],"UNVERIFIED")
        self.assert_count(current,mismatch=0,unknown=41)
        plain=self.observe({"current":31},partial=True,diff=True)["terminal_intent"]["current"]
        report=self.observe({"current":31},partial=True,diff=True,extra_line=True)
        current=report["terminal_intent"]["current"]
        self.assertEqual(current["issues"],plain["issues"])
        self.assert_count(current,mismatch=1,unknown=32)
        line,=current["line_issues"]
        self.assertEqual(line["code"],"RESIDUAL_LINE_INTENT_AMBIGUOUS")
        self.assertIn(line,report["issues"])
        recovered=self.observe({})["terminal_intent"]
        self.assertEqual(recovered["state"],"BOUND")
        self.assert_count(recovered["current"],mismatch=0,unknown=0)
