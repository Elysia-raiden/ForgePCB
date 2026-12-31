"""Pure projection controls; no solver, publication, mutation or current source issuance."""
from dataclasses import replace
from unittest import TestCase

from forgepcb import circuit_full_check as full
from forgepcb.circuit_current_receipts import ObservedReceipt, ReceiptCut, ReceiptTarget
from forgepcb.receipts import CheckResult, Finding


def hash_of(ch):
    return ch * 64


def fixture():
    target = ReceiptTarget("logical", "circuit.early_sim", "r09a:1", "rules:case-a", "run", 2,
                           hash_of("a"), ("case/test/a",))
    cut = ReceiptCut(hash_of("b"), hash_of("c"), 1, hash_of("d"), hash_of("e"))
    result = CheckResult("r2", target.check_id, target.scope, "COMPLETED", "FAIL",
        evidence=("synthetic-observed-only",), input_hash=target.input_hash,
        findings=(Finding("synthetic-rule", target.roots, target.mode, "below", "important"),))
    item = ObservedReceipt(hash_of("1"), hash_of("2"), 1, result, target, cut, 2,
                           hash_of("3"), hash_of("4"), hash_of("5"), hash_of("6"),
                           hash_of("7"), hash_of("8"), hash_of("9"))
    return target, cut, item


def readback(cut, observations, *, state="VERIFIED_CURRENT", validity="ASSERTED", reason=None):
    return dict(state=state, validity=validity, reason=reason, observed=observations, cut=cut,
                current_receipts=observations if state == "VERIFIED_CURRENT" else (),
                verdict="UNKNOWN", authorizes_dispatch=False, authorizes_engineering_release=False)


class RcSoftwareProjectionTests(TestCase):
    def setUp(self):
        self.target, self.cut, self.item = fixture()

    def show(self, read, jobs=()):
        mark = full._rc_mark(self.target, read)
        before = mark.copy()
        row, = full._public_rc([mark], {self.target.scope: jobs} if jobs else {})
        self.assertEqual(mark, before)
        self.assertNotIn("_software_observations", row)
        self.assertEqual(row["execution"], "NOT_RUN")
        self.assertEqual(row["software_result"]["actual_measurement"]["state"], "UNKNOWN")
        self.assertEqual(row["software_result"]["kind"], "SOFTWARE_SIMULATION")
        return row

    def test_exact_current_software_fail_is_not_physical_or_reexecution(self):
        read = readback(self.cut, (self.item,))
        row = self.show(read, (self.item.job_id,))
        self.assertEqual(row["current_reference"], dict(state="DIRECT_REFERENCE", source_job_ids=(self.item.job_id,)))
        self.assertEqual(row["software_result"]["state"], "CURRENT_REFERENCE")
        self.assertEqual(row["software_result"]["observed_verdict"], "FAIL")
        self.assertEqual(row["software_result"]["current_verdict"], "FAIL")
        self.assertEqual(read["verdict"], "UNKNOWN")
        self.assertFalse(read["authorizes_dispatch"] or read["authorizes_engineering_release"])

    def test_unasserted_and_expired_only_expose_observed_software(self):
        for reason, valid in (("rc_validity_unasserted", "UNASSERTED"), ("rc_validity_expired", "REJECTED")):
            with self.subTest(reason=reason):
                row = self.show(readback(self.cut, (self.item,), state="HOLD", validity=valid, reason=reason))
                self.assertEqual(row["software_result"]["state"], "OBSERVED_ONLY")
                self.assertEqual(row["software_result"]["observed_verdict"], "FAIL")
                self.assertEqual(row["software_result"]["current_verdict"], "UNKNOWN")
                self.assertEqual(row["reason"], reason)
                self.assertEqual(row["current_reference"]["source_job_ids"], ())
                self.assertNotIn(self.item.job_id, str(row))

    def test_missing_or_wrong_binding_never_gets_failure_from_other_scope(self):
        for reason in ("rc_target_mismatch", "rc_history_authority_unavailable", "rc_current_original_unavailable"):
            with self.subTest(reason=reason):
                row = self.show(readback(None, (), state="HOLD", validity="UNASSERTED", reason=reason))
                self.assertEqual(row["software_result"]["state"], "UNKNOWN")
                self.assertEqual(row["software_result"]["reported_verdicts"], ())
                self.assertEqual(row["software_result"]["observed_verdict"], "UNKNOWN")

    def test_wrong_typed_target_cut_or_receipt_key_is_withheld(self):
        alternatives = (replace(self.item, target=replace(self.target, input_hash=hash_of("f"))),
                        replace(self.item, cut=replace(self.cut, workspace_pin=hash_of("f"))),
                        replace(self.item, result=replace(self.item.result, input_hash=hash_of("f"))),
                        replace(self.item, result=replace(self.item.result, scope="other")))
        for item in alternatives:
            with self.subTest(item=item):
                row = self.show(readback(self.cut, (item,), state="HOLD", validity="REJECTED"))
                self.assertEqual(row["software_result"]["state"], "UNKNOWN")
                self.assertEqual(row["software_result"]["reported_verdicts"], ())

    def test_terminal_loss_withholds_current_and_provisional_observation(self):
        row = self.show(readback(self.cut, (self.item,)))
        self.assertEqual((row["state"], row["reason"], row["observed_count"]),
                         ("HOLD", "rc_reference_publication_unverified", 0))
        self.assertEqual(row["software_result"]["state"], "UNKNOWN")
        self.assertEqual(row["software_result"]["reported_verdicts"], ())
        self.assertNotIn(self.item.job_id, str(row))

    def test_inconsistent_terminal_ids_withhold_new_projection(self):
        row = self.show(readback(self.cut, (self.item,)), (hash_of("f"),))
        self.assertEqual(row["software_result"]["state"], "UNKNOWN")
        self.assertEqual(row["software_result"]["current_verdict"], "UNKNOWN")
        # Publication selection is governed by unchanged existing terminal code.
        self.assertEqual(row["current_reference"]["source_job_ids"], (hash_of("f"),))

    def test_duplicates_and_mixed_software_results_not_collapsed_to_pass(self):
        passed = replace(self.item.result, verdict="PASS", findings=())
        other = replace(self.item, record_id=hash_of("f"), job_id=hash_of("a"), result=passed)
        obs = (self.item, other, self.item)
        row = self.show(readback(self.cut, obs), tuple(x.job_id for x in obs))
        s = row["software_result"]
        self.assertEqual(s["state"], "CURRENT_REFERENCE")
        self.assertEqual(s["reported_verdicts"], ("FAIL", "PASS", "FAIL"))
        self.assertEqual(s["effective_verdicts"], ("FAIL", "PASS", "FAIL"))
        self.assertEqual((s["observed_verdict"], s["current_verdict"]), ("UNKNOWN", "UNKNOWN"))

    def test_incompatible_current_binding_never_becomes_observed_pass(self):
        read = readback(self.cut, (self.item,)) | {"current_receipts": (), "validity": "UNASSERTED"}
        row = self.show(read, (self.item.job_id,))
        self.assertEqual(row["software_result"]["state"], "UNKNOWN")

    def test_old_execution_error_filter_and_peer_scope_preserve(self):
        result = replace(self.item.result, execution="ERROR", verdict="UNKNOWN", findings=(), gap="failed")
        error_item = replace(self.item, result=result, waveform_sha256=None)
        mark = full._rc_mark(self.target, readback(self.cut, (error_item,)))
        error = dict(job_id=self.item.job_id, reason="failed", waveform="MISSING")
        row, = full._public_rc([mark | {"execution_errors": [error]}], {self.target.scope: (self.item.job_id,)})
        self.assertEqual(row["execution_errors"], [error])
        self.assertEqual(row["software_result"]["current_verdict"], "UNKNOWN")
        withheld, = full._public_rc([mark | {"execution_errors": [error]}], {})
        self.assertNotIn("execution_errors", withheld)
        self.assertEqual(withheld["software_result"]["state"], "UNKNOWN")

    def test_legacy_row_has_no_new_assumed_receipt(self):
        mark = dict(scope=self.target.scope, state="HOLD", validity="UNASSERTED", reason="missing", observed_count=0)
        row, = full._public_rc([mark], {})
        self.assertEqual(row["software_result"]["state"], "UNKNOWN")
        self.assertEqual(row["software_result"]["actual_measurement"]["state"], "UNKNOWN")

    def test_one_terminal_loss_does_not_hide_peer_software_reference(self):
        first = full._rc_mark(self.target, readback(self.cut, (self.item,)))
        peer_target = replace(self.target, scope="rules:case-b", roots=("case/test/b",))
        peer_result = replace(self.item.result, scope=peer_target.scope)
        peer = replace(self.item, target=peer_target, result=peer_result, job_id=hash_of("a"))
        second = full._rc_mark(peer_target, readback(self.cut, (peer,)))
        left, right = full._public_rc([first, second], {peer_target.scope: (peer.job_id,)})
        self.assertEqual(left["software_result"]["state"], "UNKNOWN")
        self.assertEqual(left["current_reference"]["source_job_ids"], ())
        self.assertEqual(right["software_result"]["state"], "CURRENT_REFERENCE")
        self.assertEqual(right["software_result"]["current_verdict"], "FAIL")
        self.assertEqual(right["current_reference"]["source_job_ids"], (peer.job_id,))
        self.assertEqual(right["software_result"]["actual_measurement"]["state"], "UNKNOWN")
