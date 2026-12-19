"""A04 source-verified handoff, not a history publisher or shared CLI."""

from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
import sqlite3
from unittest import TestCase

from forgepcb import check_plan, rule_inputs, timing_obligation as manual
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult
import test_a03_timing_link as registered


class CurrentTimingInputTests(TestCase):
    def setUp(self):
        self.owned = registered.TimingLinkTests()
        self.addCleanup(self.owned.doCleanups)
        self.owned._build()
        _, self.db_file, self.origin, self.pin, self.source, self.catalog, self.evidence = self.owned.scenario

    def _current(self, pin, source, evidence):
        root = self.owned.root
        def files():
            return {p.relative_to(root): (sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
                    for p in root.rglob("*") if p.is_file()}
        stable = files(), self.owned.ledger.audit()
        presented = manual.decode_evidence(canonical(registered._document(evidence)).encode("utf-8"))
        with closing(sqlite3.connect(self.db_file.as_uri() + "?mode=ro", uri=True)) as db:
            workspace = self.owned._workspace(db)
            result = manual.current_stage_input(workspace, expected_pin=pin, anchor_source=source, **presented)
        self.assertEqual((files(), self.owned.ledger.audit()), stable)
        self.assertFalse(result["authorizes_dispatch"] or result["authorizes_engineering_release"])
        return result

    def _match_gate(self, pin, result, verdict, reason=None):
        cut, activation, scope, receipt = (result[key] for key in ("cut", "activation", "scope", "receipt"))
        self.assertEqual((result["state"], result["verdict"], result["reason"]),
                         ("VERIFIED_CURRENT_INPUT", verdict, None))
        self.assertIs(type(activation), check_plan.ActivationKey)
        self.assertIs(type(receipt), CheckResult)
        self.assertEqual(receipt.rechecked, ())
        self.assertEqual((cut["origin"], cut["workspace_pin"]), (self.origin, pin))
        self.assertEqual((activation.check_id, activation.scope, receipt.input_hash),
                         (scope["check_id"], scope["scope"], scope["input_hash"]))
        self.assertEqual((activation.snapshot_hash, activation.catalog_hash, activation.mode, activation.generation),
                         (cut["snapshot_sha256"], cut["catalog_sha256"], cut["mode"], cut["generation"]))
        with closing(sqlite3.connect(self.db_file.as_uri() + "?mode=ro", uri=True)) as db:
            state = self.owned._workspace(db).recover(expected=pin)
        self.assertEqual(state["checkpoint"], cut["event_checkpoint"])
        current = state["inputs"]["logical"]
        whole = rule_inputs.stage_full(current, self.catalog, receipts=(receipt,))
        self.assertEqual((whole["gate"], tuple(whole["gaps"])),
                         (result["timing_only_gate"], result["timing_only_gaps"]))
        row, = whole["activations"]
        self.assertEqual(check_plan.activation_key(whole, row, generation=state["task"].generation), activation)
        self.assertEqual(whole["gate"], "READY" if verdict == "PASS" else "BLOCKED")
        self.assertEqual([gap["reason"] for gap in whole["gaps"]], [] if reason is None else [reason])

    def test_500_300_and_missing_case_keep_scope_current_gate_and_case_coverage(self):
        proven = self._current(self.pin, self.source, self.evidence)
        self._match_gate(self.pin, proven, "PASS")
        self.assertEqual(proven, self._current(self.pin, self.source, self.evidence))
        pin, source, evidence = self.owned._publish(self.pin, profile="300")
        counter = self._current(pin, source, evidence)
        self._match_gate(pin, counter, "FAIL", "receipt_fail")
        finding, = counter["receipt"].findings
        self.assertEqual(finding.margin, -200)
        pin, source, evidence = self.owned._publish(pin, profile="missing")
        missing = self._current(pin, source, evidence)
        self._match_gate(pin, missing, "UNKNOWN", "receipt_coverage_incomplete")
        self.assertIn(("run", "corner", None, "missing_trace"), missing["cases"])
        self.assertEqual(asdict(missing["activation"])["generation"], 6)

    def test_unregistered_withdrawn_wrong_age_and_payload_substitution_export_no_receipt(self):
        shortened = self.evidence | dict(traces=self.evidence["traces"][:-1])
        forged = self._current(self.pin, self.source, shortened)
        self.assertEqual((forged["reason"], forged["timing_only_gate"]),
                         ("review_originals_mismatch", "BLOCKED"))
        pin, _, _ = self.owned._publish(self.pin)
        withdrawn = self._current(pin, self.source, self.evidence)
        self.assertEqual((withdrawn["reason"], withdrawn["timing_only_gate"]),
                         ("timing_anchor_not_uniquely_registered", "BLOCKED"))
        old = self._current(self.pin, self.source, self.evidence)
        self.assertEqual(old["reason"], "timing_workspace_binding_unverified")
        pin, wrong, evidence = self.owned._publish(pin, profile="500", wrong_generation=True)
        aged = self._current(pin, wrong, evidence)
        self.assertEqual((aged["reason"], aged["timing_only_gate"]), ("timing_anchor_scope_mismatch", "BLOCKED"))
        for report in (forged, withdrawn, old, aged):
            self.assertEqual((report["state"], report["verdict"], report["cut"], report["activation"],
                              report["scope"], report["receipt"]), ("UNVERIFIED", "UNKNOWN", None, None, None, None))
