"""Review qualification stays separate from the legacy status and its authority."""

from copy import deepcopy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import circuit_full_check as full
from forgepcb.circuit_cli import exit_code


PIN = "a" * 64
CHECKPOINT = "b" * 64


def setup_projections(*, failures=True):
    cut = dict(workspace_pin=PIN, ledger_checkpoint=CHECKPOINT, control_epoch=2)
    frame = dict(workspace_pin=PIN, generation=5, sequence=2, revision="r5", domain="logical", event_id="e")
    original = dict(coverage="COMPLETE",verdict="PASS",input_hash="e"*64,record_id="a"*64,result_sha256="b"*64)
    item = dict(coverage_state="VERIFIED_PASS", verified_margin=0, unit="mV", input_hash="e"*64,
                originals=[original])
    side = [dict(**frame, items=[item | {"scope": "left"}, item | {"scope": "right"}], worst_margin_by_unit={"mV":0})]
    current_side = [side[0] | dict(source="WORKSPACE_STAGE_FULL")]
    retained_side = [side[0] | dict(source="SEALED_COMMITTED_REPLAY", original_sha256="c"*64)]
    baseline = [dict(reason="baseline_without_predecessor", full={"items":[item | {"scope":"left"}],
                                                                 "worst_margin_by_unit":{"mV":-1}})]
    failure = dict(record_id="historic-original", finding_id="same-label", job_id="original-job")
    closure = dict(state="VERIFIED", occurrences=[{"occurrence_id": "exact-one"}] if failures else [],
                   closed=[{"occurrence_id": "exact-one"}] if failures else [], unresolved=[])
    parts = dict(
        frontier=dict(status="HOLD" if failures else "VERIFIED_HISTORY", first_evidence_gap=None,
                      history_evidence_status="COMPLETE_WITH_FAILURES" if failures else "COMPLETE",
                      verified_failures=[failure] if failures else [],
                      verified_through=frame, frontier_provenance="INDEPENDENT_ISSUER_SEAL",
                      issuer_head={"sha256": "authority-head"}, ledger_checkpoint=CHECKPOINT,
                      _timing_store_identity=(1,2),
                      review_inventory=dict(state="VERIFIED", cut=frame, full=deepcopy(current_side),
                                            incremental=deepcopy(retained_side), first_difference=None,
                                            not_compared=baseline, worst_margin_by_unit={"mV":-1})),
        finding=dict(state="VERIFIED_HISTORY", trusted_cut=cut, open_findings=[]),
        timing=dict(receipt={"record": "current-manual"}, _review_timing_admission=("typed",),
                    _review_timing_boundary=("store", "clock", "head", 6, (1,2))),
    )
    current = dict(state="VERIFIED", gate="READY", externally_verified_cut=cut,
                   manual_admission={"exact": 1}, _review_rc_originals=("current-scope-originals",))
    state = dict(pin=PIN,task=SimpleNamespace(generation=5),events=(1,2))
    args = SimpleNamespace(pin=PIN, frontier_timing_input="provided", ledger="ledger",local="local")
    return args, state, parts, current, closure


class ReviewQualificationTests(TestCase):
    def test_closed_history_can_be_reviewable_without_changing_exit_code(self):
        args, state, parts, current, close = setup_projections()
        with (patch.object(full, "_finding", return_value=parts["finding"] | {"_review_proof": "p"}),
              patch.object(full, "_review_closure", return_value=close)):
            result = full._review_candidate(args, object(), state, "origin", parts, current)
        self.assertEqual((result["state"], result["read_only"]), ("ELIGIBLE", True))
        for name in ("authorizes_dispatch", "authorizes_release", "authorizes_freeze", "authorizes_hardware"):
            self.assertIs(result[name], False)
        self.assertEqual(exit_code(SimpleNamespace(circuit_action="full-check"),
                                   {"state": "HOLD", "review_eligibility":result}),1)

    def test_history_gaps_and_both_empty_inventory_never_call_closure(self):
        for invalid, why in (({"first_evidence_gap":{"generation":3}}, "review_history_incomplete"),
                             ({"verified_through":{"generation":4}}, "review_historical_tail_unverified"),
                             ({"review_inventory":{"state":"VERIFIED","first_difference":None,
                                                   "full":[],"incremental":[]}},
                              "review_full_and_incremental_inventory_unverified")):
            with self.subTest(invalid=invalid):
                args,state,parts,current,_ = setup_projections()
                parts["frontier"].update(invalid)
                with patch.object(full,"_review_closure") as closure:
                    got = full._review_candidate(args, object(), state, "origin", parts, current)
                closure.assert_not_called()
                self.assertEqual((got["state"],got["reason"]),("HOLD",why))

    def test_comparison_requires_real_seed_and_latest_cut_with_comparable_margins(self):
        args,state,parts,current,_ = setup_projections()
        baseline=parts["frontier"]["review_inventory"]
        self.assertTrue(full._review_inventory_complete(baseline,parts["frontier"]["verified_through"]))
        for kind in ("missing_margin", "skipped_design", "wrong_cut", "name_the_same_route_twice",
                     "missing_actual_receipt_but_equal_lists", "pass_labels_but_no_original"):
            data=deepcopy(baseline)
            if kind=="missing_margin":
                data["worst_margin_by_unit"]=None
            elif kind=="skipped_design":
                data["not_compared"].append({"reason":"engineering_revision_without_receipts"})
            elif kind=="wrong_cut":
                data["cut"]["workspace_pin"]="d"*64
            elif kind == "missing_actual_receipt_but_equal_lists":
                for panel in (data["full"][0],data["incremental"][0]):
                    panel["items"][0].update(coverage_state="UNVERIFIED",reason="missing_receipt")
            elif kind == "pass_labels_but_no_original":
                for panel in (data["full"][0], data["incremental"][0]):
                    panel["items"][0]["originals"] = []
            else:
                data["incremental"]=deepcopy(data["full"])
            self.assertFalse(full._review_inventory_complete(data,parts["frontier"]["verified_through"]),kind)

    def test_failed_incremental_projection_exposes_only_matched_prefix_and_bounded_difference(self):
        matched = dict(workspace_pin=PIN, generation=5, sequence=2, event_id="e", items=[])
        unmatched = dict(workspace_pin="d"*64, generation=7, sequence=3, event_id="f",
                         items=[{"object_id":"unverified-candidate-only"}])
        result=dict(_timing_store_identity=(1,2), review_inventory=dict(state="HOLD", cut=matched.copy(),
                    first_difference={"reason":"review_scope_extra","object_id_sha256":"e"*64},
                    incremental=[matched,unmatched]))
        public = full._public_frontier(result)
        self.assertEqual(public["review_inventory"]["incremental"], [matched])
        self.assertTrue(public["review_inventory"]["unmatched_incremental_withheld"])
        self.assertNotIn("unverified-candidate-only",str(public))
        self.assertNotIn("_timing_store_identity",public)
        self.assertEqual(len(result["review_inventory"]["incremental"]),2)
        no_verified_cut = result["review_inventory"] | {"cut": None}
        nested = full._public_frontier({"history_at_seal":{"review_inventory":no_verified_cut}})
        self.assertEqual(nested["history_at_seal"]["review_inventory"]["incremental"], [])
        valid = result["review_inventory"] | {"state":"VERIFIED"}
        self.assertEqual(full._public_frontier({"review_inventory":valid})["review_inventory"],valid)

    def test_empty_open_does_not_authorize_missing_or_unresolved_closures(self):
        args,state,parts,current,_ = setup_projections()
        with (patch.object(full,"_finding",return_value=parts["finding"]),
              patch.object(full,"_review_closure",return_value=dict(state="HOLD",reason="no_exact_link",unresolved=[1]))):
            got=full._review_candidate(args,object(),state,"origin",parts,current)
        self.assertEqual((got["state"],got["reason"]),("HOLD","no_exact_link"))

    def test_fabricated_verified_summary_cannot_omit_or_double_cover_any_occurrence(self):
        args,state,parts,current,close = setup_projections()
        cases = (close | {"closed":[]}, close | {"closed":[{"occurrence_id":"other"}]},
                 close | {"occurrences":[], "closed":[]})
        for unbacked in cases:
            with (patch.object(full,"_finding",return_value=parts["finding"]),
                  patch.object(full,"_review_closure",return_value=unbacked)):
                answer = full._review_candidate(args,object(),state,"origin",parts,current)
            self.assertEqual((answer["state"],answer["reason"]),
                             ("HOLD","review_failure_occurrences_not_exactly_covered"))

    def test_second_read_recomputes_inventory_current_originals_and_closure(self):
        args,state,parts,current,proof = setup_projections()
        for change, reason in (("none",None),("inventory","review_same_cut_evidence_changed"),
                                ("current","review_current_originals_changed"),
                                ("closure","review_closure_changed"),
                                ("late_controller","review_authority_changed_after_composition"),
                                ("changed_timing_head","review_same_cut_evidence_changed"),
                                ("changed_timing_tick","review_authority_changed_after_composition")):
            with self.subTest(change=change):
                changed_frontier=deepcopy(parts["frontier"])
                changed_current=deepcopy(current)
                changed_proof=deepcopy(proof)
                if change == "inventory":
                    changed_frontier["review_inventory"]["incremental"][0]["items"].reverse()
                if change == "current":
                    changed_current["_review_rc_originals"]=("not-original",)
                if change == "closure":
                    changed_proof["closed"]=[]
                ledger=SimpleNamespace(audit=lambda:{"checkpoint":CHECKPOINT})
                finding_proof = parts["finding"] | {"_review_proof":"p"}
                next_proof = (finding_proof | {"_review_proof":"moved"} if change=="late_controller" else finding_proof)
                timing, checked_timing = parts["timing"], parts["timing"]
                if change=="changed_timing_head":
                    timing = timing | {"_review_timing_boundary":("store","clock","new-head",6,(1,2))}
                if change=="changed_timing_tick":
                    checked_timing = timing | {"_review_timing_boundary":("store","clock","head",7,(1,2))}
                with (patch("forgepcb.circuit_session._open_ledger",return_value=(ledger,None)),
                      patch("forgepcb.circuit_session.load_local",return_value=SimpleNamespace(budget=None)),
                      patch.object(full,"_finding", side_effect=[finding_proof,next_proof]),
                      patch.object(full,"_frontier", return_value=changed_frontier),
                      patch.object(full,"_timing", side_effect=[timing,checked_timing]),
                      patch.object(full,"_manual_admission",return_value=current["manual_admission"]),
                      patch.object(full,"_combined",return_value=changed_current),
                      patch.object(full,"_review_closure",return_value=changed_proof)):
                    why=full._composed_cut(args,SimpleNamespace(recover=lambda **_:state),"origin",parts,current,
                                           review={"closure":proof})
                self.assertEqual(why,reason)
