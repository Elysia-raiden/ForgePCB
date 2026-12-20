"""Genuine staged RC and independent D3 observations; no CI result is fabricated."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from unittest import TestCase, skipUnless

from forgepcb import circuit_current_receipts as rc, circuit_finding_issuer as d2, circuit_frontier_audit as d1
from forgepcb.circuit_recheck_gate import review_closure
from forgepcb.circuit_evidence import VERSION as RC_VERSION
from forgepcb.project import canonical, digest
from a04_mixed_workspace_fixture import CASE, SECOND_CASE, scope
import test_circuit_frontier_manual as existing


@skipUnless(os.getenv("FORGEPCB_NGSPICE"), "native ngspice is not configured")
class ReviewClosureTests(TestCase):
    def real_fixture(self, dual=True):
        name = ("test_real_two_case_scope_inventory_after_one_receipt_is_missing" if dual else
                "test_true_historical_failures_and_later_independent_scopes_with_optional_exact_d2_recheck")
        work = existing.MixedIssuedFrontierTests(name)
        self.addCleanup(work.doCleanups)
        work.setUp()
        return work

    def stages(self, fixture, *, dual=True, old_manual="500", repeated=False):
        f = fixture.fixture
        if dual:
            prior, _, original = f.fx.edit_dual(f.head, "a07-old-two-hard-fails", 100, old_manual,
                                               case_overrides={SECOND_CASE: None})
        else:
            prior, _, original = f.fx.edit_with_timing(f.head, "a07-old-manual-fail", 100, old_manual)
        scopes = (scope(CASE), scope(SECOND_CASE)) if dual else (None,)
        head = fixture.open(prior, fixture.initial, 1)
        for selected in scopes:
            head = fixture.native(prior, head, "FAIL", scope_hint=selected)
        fixture.issue(prior, original, "a07-manual-before", 2, 3)
        accepted = fixture.capture_manual(prior, head, "a07-manual-before", 3)
        before = fixture.seal(prior, accepted["head"], 4)
        self.assertEqual(before["state"], "SEALED", before)

        bump = 0
        edit = f.fx.edit_dual if dual else f.fx.edit_with_timing
        if repeated:
            prior, _, original = edit(prior, "a07-same-finding-new-failure", 101, "500")
            head = fixture.open(prior, before["seal"].head, 5)
            for selected in scopes:
                head = fixture.native(prior, head, "FAIL", scope_hint=selected)
            fixture.issue(prior, original, "a07-repeated-before", 6, 7)
            accepted = fixture.capture_manual(prior, head, "a07-repeated-before", 7)
            before = fixture.seal(prior, accepted["head"], 8)
            self.assertEqual(before["state"], "SEALED", before)
            bump = 4
        with fixture.workspace() as ws:
            self.assertEqual(f.controller.publish(ws, expected_pin=prior["pin"])["state"], "PUBLISHED")
            old = self.history(f, ws, prior["pin"])
        self.assertEqual(len(old["_review_rc_failures"]), len(scopes) * (2 if repeated else 1))

        final, _, files = edit(prior, "a07-approved-repair", 1, "500")
        head = fixture.open(final, before["seal"].head, 5 + bump)
        for selected in scopes:
            head = fixture.native(final, head, "PASS", scope_hint=selected)
        grant = fixture.issue(final, files, "a07-manual-current", 6 + bump, 7 + bump)
        accepted = fixture.capture_manual(final, head, "a07-manual-current", 7 + bump)
        sealed = fixture.seal(final, accepted["head"], 8 + bump)
        self.assertEqual(sealed["state"], "SEALED", sealed)
        return final, files, sealed["seal"], grant, old["_review_rc_failures"]

    def next_dual(self, fixture, current, prior_seal, label, tick, *, resistance, case_overrides, verdicts):
        f = fixture.fixture
        final, _, files = f.fx.edit_dual(current, label, resistance, "500", case_overrides=case_overrides)
        head = fixture.open(final, prior_seal.head, tick)
        for case, verdict in zip((CASE, SECOND_CASE), verdicts, strict=True):
            head = fixture.native(final, head, verdict, scope_hint=scope(case))
        grant = fixture.issue(final, files, label + "-manual", tick + 1, tick + 2)
        accepted = fixture.capture_manual(final, head, label + "-manual", tick + 2)
        sealed = fixture.seal(final, accepted["head"], tick + 3)
        self.assertEqual(sealed["state"], "SEALED", sealed)
        return final, files, sealed["seal"], grant

    def history(self, f, ws, pin):
        return d2.read_issued_history(ws, f.ledger, f.fx.artifacts, f.indexes, control_path=f.control,
                                      expected_origin=f.origin, expected_pin=pin,
                                      include_cut=True, include_recheck_proof=True)

    def close(self, fixture, pin, failure):
        f = fixture.fixture
        old = failure.original
        _, job = fixture.native_jobs[(pin, old.scope)]
        with fixture.workspace() as ws:
            event = ws.recover(expected=pin)["events"][-1]
            grant = d2.RecheckGrant("a07-explicit-" + old.job_id, f.origin, pin, old.domain, old.check_id, old.scope,
                                     old.roots, old.job_id, failure.finding_id, event.event_id, job)
            self.assertEqual(f.controller.authorize_recheck(ws, grant), {"state": "RECORDED"})

    def rc_original(self, f, ws, pin, target, *, prefix):
        options = dict(control_path=f.control, expected_origin=f.origin, expected_pin=pin, target=target)
        raw = rc.read_current_rc(ws, f.ledger, f.fx.artifacts, f.indexes, **options)
        item, = raw["observed"]
        cut = item.cut
        clock = rc.VerifierClock("a07-file-owned-verifier", 12)
        wire = canonical(dict(format=rc.VALIDITY_FORMAT, origin=cut.origin, workspace_pin=cut.workspace_pin,
            control_epoch=cut.control_epoch, index_sha256=cut.index_sha256, clock_domain=clock.domain,
            records=[dict(record_id=item.record_id, accepted_at=8, valid_from=9, expires_at=20,
                          no_expiry=False)])).encode()
        window = f.fx.controls / (prefix + "-" + cut.index_sha256 + "-validity.json")
        window.write_bytes(wire)
        out = rc.read_current_rc(ws, f.ledger, f.fx.artifacts, f.indexes, **options, validity_file=window,
                                 expected_validity_sha256=sha256(wire).hexdigest(), clock=clock)
        self.assertEqual(out["state"], "VERIFIED_CURRENT", out)
        verified, = out["current_receipts"]
        return verified

    def snapshot(self, fixture, final, files, seal, grant, *, tick=8):
        f, pin = fixture.fixture, final["pin"]
        packet = files.packet if hasattr(files, "packet") else files[1]
        with fixture.workspace() as ws:
            self.assertEqual(f.controller.publish(ws, expected_pin=pin)["state"], "PUBLISHED")
            history = self.history(f, ws, pin)
            self.assertEqual(history["state"], "VERIFIED_HISTORY", history)
            cut = history["trusted_cut"]
            issued = fixture.frontier.read_evidence(ws, f.ledger, seal=seal, timing=fixture.timing(tick))
            self.assertEqual(issued["state"], "VERIFIED_INPUT", issued)
            d1_cut = d1.RecheckAuthority(f.ledger, f.fx.artifacts, f.indexes, f.control, cut)
            frontier = d1.audit_workspace(ws, expected_pin=pin, evidence=issued["evidence"], recheck_authority=d1_cut)
            # The fixed A05 D1 implementation lacked two A07 report fields.
            # In this isolated test adapter only, extract both from the already
            # independently verified D1 sealed bytes (never from D2 proof or current raw input).
            sealed = json.loads(issued["evidence"].payload)["cuts"]
            hashes = {row["record_id"]: digest(row["result"]) for frame in sealed for row in frame["receipts"]}
            failures = [row | {"result_sha256": hashes[row["record_id"]]} for row in frontier["verified_failures"]]
            later = [row | {"result_sha256": hashes[row["record_id"]]} for row in frontier["later_observations"]]
            if "review_inventory" not in frontier:  # compatibility for testing D2 on its fixed A05 parent alone
                event = ws.recover(expected=pin)["versions"][-1]["event"]
                location = frontier["verified_through"] | dict(domain="logical", event_id=event.event_id)
                panel = location | dict(items=[])
                frontier |= dict(verified_failures=failures, later_observations=later,
                                 review_inventory=dict(state="VERIFIED", cut=location, full=[panel],
                                     incremental=[panel], not_compared=[
                                     dict(reason="baseline_without_predecessor",
                                          full=dict(items=[dict(verified_failures=failures)]))]))
            frontier |= dict(frontier_provenance="INDEPENDENT_ISSUER_SEAL", ledger_checkpoint=seal.ledger_checkpoint,
                             manual_admissions=issued["manual_admissions"], manual_required=True)
            checked = fixture.hot.verify_current_admission(ws, authority=fixture.authority,
                expected_head=fixture.timing_head, expected_pin=pin,
                clock=fixture.hot.TimingClock(fixture.authority.clock_domain, tick), anchor_source=grant.anchor_source,
                edge_source=grant.edge_source, edge_bytes=packet.read_bytes())
            self.assertEqual(checked["state"], "VERIFIED_CURRENT", checked)
            observed = checked["observation"]
            timing = dict(_review_timing_admission=observed, receipt=checked["receipt"],
                          independent_observation=observed.record_id, independent_edge_source=observed.edge_source)
            receipts = tuple(self.rc_original(f, ws, pin, rc.ReceiptTarget(
                "logical", "circuit.early_sim", RC_VERSION, candidate["scope"],
                "run", final["generation"], candidate["input_hash"], tuple(candidate["roots"])), prefix=str(index))
                for index, candidate in enumerate(final["verification_plan"]["auto_candidates"]))
            manual, = frontier["manual_admissions"]
            current = dict(state="VERIFIED", externally_verified_cut=asdict(cut),
                           _review_rc_originals=receipts, manual_admission=manual)
        return frontier, history, current, timing

    def review(self, fixture, pin, snap):
        with fixture.workspace() as ws:
            frontier, history, current, timing = snap
            return review_closure(ws, expected_pin=pin, frontier=frontier, history=history, current=current,
                                  timing=timing)

    def test_two_real_failures_need_two_exact_links_and_read_only_current_originals(self):
        fixture = self.real_fixture()
        final, files, seal, grant, originals = self.stages(fixture)
        pin = final["pin"]
        before = self.review(fixture, pin, self.snapshot(fixture, final, files, seal, grant))
        self.assertEqual((before["state"], len(before["occurrences"]), len(before["unresolved"])),
                         ("HOLD", 2, 2), before)
        self.close(fixture, pin, originals[0])
        earlier = self.snapshot(fixture, final, files, seal, grant)
        part = self.review(fixture, pin, earlier)
        self.assertEqual((part["state"], len(part["closed"]), len(part["unresolved"])), ("HOLD", 1, 1), part)
        self.assertEqual(part["unresolved"][0]["job_id"], originals[1].original.job_id)
        step1_pin = pin
        final, files, seal, grant = self.next_dual(fixture, final, seal, "a07-approved-second-repair", 9,
                                                   resistance=1, case_overrides={SECOND_CASE: 2},
                                                   verdicts=("PASS", "PASS"))
        pin = final["pin"]
        self.close(fixture, pin, originals[1])
        snap = self.snapshot(fixture, final, files, seal, grant, tick=12)
        f = fixture.fixture
        files = (f.fx.db, f.fx.ledger, f.control, fixture.control, fixture.authority.store_path, *f.indexes.iterdir())
        original_bytes = {file: file.read_bytes() for file in files}
        complete = self.review(fixture, pin, snap)
        self.assertEqual((complete["state"], len(complete["closed"]), complete["unresolved"]),
                         ("VERIFIED", 2, []), complete)
        self.assertEqual(len({row["occurrence_id"] for row in complete["closed"]}), 2)
        first, = [item for item in complete["closed"] if item["original_job_id"] == originals[0].original.job_id]
        self.assertEqual((first["recheck_pin"], first["current_pin"]), (step1_pin, pin))
        self.assertNotEqual(first["recheck_job_id"], first["current_job_id"])
        frontier, history, current, timing = snap
        self.assertEqual(frontier["history_evidence_status"], "COMPLETE_WITH_FAILURES")
        self.assertEqual(len(frontier["verified_failures"]), 2)

        for label, changed in (
            ("missing current RC", (frontier, history, current | {"_review_rc_originals": ()}, timing)),
            ("duplicate current original", (frontier, history,
                current | {"_review_rc_originals": current["_review_rc_originals"] * 2}, timing)),
            ("wrong timing generation", (frontier, history, current, timing | {"_review_timing_admission":
                replace(timing["_review_timing_admission"], cut=replace(timing["_review_timing_admission"].cut,
                                                                      task_generation=final["generation"] - 1))})),
            ("missing independent timing", (frontier, history, current, {})),
            ("bare close associations", (frontier, history | {"_review_rc_closures": ()}, current, timing)),
            ("wrong approved repair", (frontier, history | {"_review_rc_closures": tuple(
                replace(proof, repair_event_id="0" * 64) for proof in history["_review_rc_closures"])},
                current, timing)),
            ("hidden failure in denominator", (frontier | {"verified_failures": frontier["verified_failures"][1:]},
                                               history, current, timing)),
            ("same queue label but wrong input", (frontier, history, current | {"_review_rc_originals": tuple(
                replace(item, target=replace(item.target, input_hash="0" * 64))
                for item in current["_review_rc_originals"])}, timing)),
        ):
            with self.subTest(label=label):
                self.assertEqual(self.review(fixture, pin, changed)["state"], "HOLD")
        inventory = frontier["review_inventory"]
        actual_cut = inventory["cut"]
        stale_inventory = earlier[0]["review_inventory"]
        for label, changed_inventory in (
            ("old genuine sealed inventory cut", inventory | {"cut": stale_inventory["cut"]}),
            ("missing cut", {key: value for key, value in inventory.items() if key != "cut"}),
            ("same sequence different generation", inventory | {"cut":
                actual_cut | {"generation": actual_cut["generation"] - 1}}),
            ("same generation and sequence wrong pin", inventory | {"cut":
                actual_cut | {"workspace_pin": stale_inventory["cut"]["workspace_pin"]}}),
            ("numerically equal but float sequence", inventory | {"cut":
                actual_cut | {"sequence": float(actual_cut["sequence"])}}),
            ("masked old full panel", inventory | {"full": [*inventory["full"][:-1], stale_inventory["full"][-1]]}),
            ("masked old incremental panel", inventory | {"incremental":
                [*inventory["incremental"][:-1], stale_inventory["incremental"][-1]]}),
        ):
            with self.subTest(label=label):
                blocked = self.review(fixture, pin, (frontier | {"review_inventory": changed_inventory},
                                                     history, current, timing))
                self.assertEqual((blocked["state"], blocked["reason"], blocked["closed"]),
                                 ("HOLD", "review_frontier_inventory_cut_mismatch", []), blocked)
        self.assertEqual({file: file.read_bytes() for file in files}, original_bytes)

        # The first scope genuinely fails again. The sealed older authorized
        # closure remains in history, but cannot dispose of this new occurrence.
        recurrence, files, seal, grant = self.next_dual(fixture, final, seal, "a07-recurrent-hard-fail", 13,
                                                        resistance=100, case_overrides=None,
                                                        verdicts=("FAIL", "PASS"))
        cold = self.snapshot(fixture, recurrence, files, seal, grant, tick=16)
        reopened = self.review(fixture, recurrence["pin"], cold)
        new_fail, = [row for row in reopened["occurrences"] if row["workspace_pin"] == recurrence["pin"]]
        self.assertEqual((reopened["state"], new_fail["finding_id"]), ("HOLD", originals[0].finding_id), reopened)
        self.assertNotEqual(new_fail["job_id"], originals[0].original.job_id)
        self.assertIn(new_fail["occurrence_id"], {row["occurrence_id"] for row in reopened["unresolved"]})
        self.assertEqual(len(cold[1]["_review_rc_closures"]), 2)

    def test_independent_current_manual_pass_cannot_clear_real_historical_manual_fail(self):
        fixture = self.real_fixture(dual=False)
        final, files, seal, grant, old = self.stages(fixture, dual=False, old_manual="300")
        self.close(fixture, final["pin"], old[0])
        result = self.review(fixture, final["pin"], self.snapshot(fixture, final, files, seal, grant))
        self.assertEqual((result["state"], len(result["closed"]), len(result["unresolved"])),
                         ("HOLD", 1, 1), result)
        self.assertEqual(result["unresolved"][0]["reason"], "review_historical_manual_closure_unsupported")


    def test_exact_recheck_cannot_discharge_a_second_actual_failure_with_the_same_finding(self):
        fixture = self.real_fixture(dual=False)
        final, files, seal, grant, old = self.stages(fixture, dual=False, repeated=True)
        self.assertEqual(old[0].finding_id, old[1].finding_id)
        self.assertNotEqual(old[0].original.job_id, old[1].original.job_id)
        self.assertNotEqual(old[0].original.result_sha256, old[1].original.result_sha256)
        self.close(fixture, final["pin"], old[0])
        snap = self.snapshot(fixture, final, files, seal, grant, tick=12)
        self.assertEqual(snap[1]["open_findings"], [])  # legacy UI coalesces the same Finding
        result = self.review(fixture, final["pin"], snap)
        self.assertEqual((result["state"], len(result["closed"]), len(result["unresolved"])),
                         ("HOLD", 1, 1), result)
        self.assertEqual((result["unresolved"][0]["job_id"], result["unresolved"][0]["reason"]),
                         (old[1].original.job_id, "review_exact_recheck_not_authorized"))
