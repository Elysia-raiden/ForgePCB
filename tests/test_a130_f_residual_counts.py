"""Bounded residual reporting, using actual retained public A28 originals."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase

from forgepcb import native_file_strict as strict, native_files
import test_a28_saved_residual_cli as public


R, C = "saved-residual", "saved-copper-path"


def retained(f):
    return native_files.inspect_retained(
        f.current.files, identity_path=f.pin, evidence_path=f.scope,
        saved_copper_path=True, copper_terminals_path=f.anchors,
        saved_residual=True, parent_files=f.parent.files,
        parent_identity_path=f.historical_pin, residual_relation_path=f.relation,
        residual_intent_path=f.intent,
    )


def lane(j):
    return next(x for x in j["strict"]["domains"] if x["domain"] == R)


class A130FResidualCountsTests(TestCase):
    def fixture(self, parent=0, current=0, *, partial=False, line=False):
        f = public.A28SavedResidualCliTests()
        f.setUp()
        self.addCleanup(f.doCleanups)

        def edit(raw):
            if partial:
                raw["current"]["terminals"][0]["pcb_pad_net"] = "DIFF"
            for side, count in (("parent", parent), ("current", current)):
                clone = raw[side]["terminals"][0].copy()
                raw[side]["terminals"].extend(clone | dict(
                    uid=f"new-{i}", owner_id=f"aa-{i}", pin="02", local_pad_id="test",
                ) for i in range(count))
            if line:
                raw["current"]["line_intents"].append({})

        f.setup_cuts(restore_pad=partial, modify=edit)
        return f

    @staticmethod
    def replay_with_metadata(original, **data):
        # Unit boundary only: no producer reply or physical evidence is minted.
        consumers = deepcopy(original.consumers)
        cuts = consumers[R.replace("-", "_")]["terminal_intent"]
        for side in ("parent", "current"):
            cuts[side].pop("omitted_by_state", None)
            if side in data:
                cuts[side]["omitted_by_state"] = data[side]
        return strict.record(replace(original, consumers=consumers), required=(R, C))

    def test_complete_total_keeps_two_independent_cuts_and_copper_note(self):
        f = self.fixture(33, 40)
        original = retained(f)
        j = self.replay_with_metadata(original,
            parent={"MISMATCH": 1, "UNVERIFIED": 0}, current={"MISMATCH": 8, "UNVERIFIED": 0})
        d = lane(j)
        self.assertEqual((d["total"], len(d["issues"]), d["omitted"], d["by_state"]["MISMATCH"]), (73, 4, 69, 73))
        self.assertTrue(all(x.get("line") is None for x in d["issues"]))
        self.assertEqual((j["strict"]["summary"]["total"], j["strict"]["summary"]["omitted"]), (74, 69))
        has = "omitted_by_state" in original.consumers["saved_residual"]["terminal_intent"]["current"]
        for seq in ((R, C), (C, R), (R,)):
            code, cold, d = f.cold(seq)
            self.assertEqual((code, d[R]["total"], d[R]["by_state"]["MISMATCH"]), (1, 73, 73) if has else (1, 64, 64))
            self.assertEqual(cold["strict"]["summary"]["total"], d[R]["total"] + int(C in seq))

    def test_line_issue_counts_once_and_counts_alone_do_not_change_state_or_details(self):
        f = self.fixture(current=31, partial=True, line=True)
        original = retained(f)
        cut = original.consumers["saved_residual"]["terminal_intent"]["current"]
        self.assertEqual([r["reason"] for r in cut["line_issues"]], ["RESIDUAL_LINE_INTENT_FORMAT_UNVERIFIED"])
        no = self.replay_with_metadata(original)
        # Orthogonal consumer control; use the complement of the real visible 32.
        visible_hard = sum(r["state"] == "MISMATCH" for r in cut["issues"])
        with_count = self.replay_with_metadata(original,
            current={"MISMATCH": 1 - visible_hard, "UNVERIFIED": visible_hard})
        self.assertEqual(lane(with_count)["state"], lane(no)["state"])
        self.assertEqual(lane(with_count)["issues"], lane(no)["issues"])
        self.assertEqual(lane(with_count)["by_state"], {"MATCH": 0, "MISMATCH": 1, "UNVERIFIED": 33})
        self.assertEqual((lane(with_count)["total"], lane(with_count)["omitted"]), (34, 30))
        self.assertEqual((with_count["strict"]["summary"]["total"], with_count["strict"]["summary"]["omitted"]), (36, 30))

    def test_invalid_or_absent_metadata_does_not_infer_distribution(self):
        original = retained(self.fixture(33, 40))
        absent = self.replay_with_metadata(original)
        self.assertEqual(lane(absent)["total"], 64)
        for values in ({"MISMATCH": True, "UNVERIFIED": 0}, {"MISMATCH": 2, "UNVERIFIED": -1},
                       {"MISMATCH": 0, "UNVERIFIED": 0}, {"MISMATCH": 1},
                       {"MISMATCH": 1, "UNVERIFIED": 0, "MATCH": 0}):
            with self.subTest(values=values):
                self.assertEqual(self.replay_with_metadata(original, parent=values), absent)
