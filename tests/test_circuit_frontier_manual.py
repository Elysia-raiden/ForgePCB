"""Real D2 plus separately frozen D3 manual history, in one synthetic Workspace."""
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless

from forgepcb import check_plan, circuit_finding_issuer as d2, circuit_frontier_audit as d1
from forgepcb import circuit_frontier_issuer as issuer, circuit_frontier_manual as manual_boundary
from forgepcb import circuit_session, rule_inputs, timing_admission
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.configuration_verification import dispatch_inputs
from forgepcb.context_ledger import Ledger
from forgepcb.project import digest
from forgepcb.source_checks import Source
from forgepcb.transactions import Workspace
from a04_mixed_workspace_fixture import CASE, SECOND_CASE, VALIDATOR, MixedFixture, scope


class RetainedTimingMarginCompatibilityTests(TestCase):
    def test_same_original_legacy_addition_is_cold_only_and_new_margin_stays_strict(self):
        old = dict(record_id="retained", edge_source={"sha256": "a" * 64}, result_sha256="b" * 64)
        margin = dict(unit="us", method="complete_reviewed_case_min_us", minimum=0)
        newer = old | dict(margin_evidence=margin)
        self.assertTrue(manual_boundary.same_retained_original(old, newer))
        self.assertNotIn("margin_evidence", old)
        self.assertFalse(manual_boundary.same_retained_original(old, newer | {"result_sha256": "c" * 64}))
        self.assertFalse(manual_boundary.same_retained_original(old, newer | {"edge_source": {"sha256": "c" * 64}}))
        self.assertTrue(manual_boundary.same_retained_original(newer, newer.copy()))
        self.assertFalse(manual_boundary.same_retained_original(newer, old))
        self.assertFalse(manual_boundary.same_retained_original(newer, newer | {"margin_evidence": margin | {"minimum": 1}}))
        self.assertTrue(manual_boundary.same_sealed_margin(old, old))
        self.assertFalse(manual_boundary.same_sealed_margin(old, newer))
        self.assertFalse(manual_boundary.same_sealed_margin(newer, old | {"margin_evidence": None}))


@skipUnless(os.getenv("FORGEPCB_NGSPICE"), "native ngspice is not configured (FORGEPCB_NGSPICE)")
class MixedIssuedFrontierTests(TestCase):
    def setUp(self):
        self.assertTrue(os.getenv("FORGEPCB_NGSPICE_SHA256"), "configured ngspice also requires its independent SHA-256")
        self.hot = timing_admission
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        if self._testMethodName == "test_real_two_case_scope_inventory_after_one_receipt_is_missing":
            from a05_dual_scope_timing_fixture import A05DualScopeFixture
            fx = A05DualScopeFixture(self, Path(scratch.name))
            first = fx.bootstrap(initial_case_overrides={SECOND_CASE: 2})
        else:
            fx = MixedFixture(self, Path(scratch.name))
            first = fx.bootstrap()
        fx.trusted_local()
        local = circuit_session.load_local(fx.local)
        ledger = Ledger.create(fx.ledger, local.budget)
        origin = fx.origin.read_text(encoding="ascii").strip()
        control = fx.controls / "independent-rc.sqlite"
        indexes = fx.root / "independent-finding-replicas"
        indexes.mkdir()
        controller = d2.CircuitFindingController.create(control, fx.artifacts, indexes, origin=origin, ledger=ledger)
        self.fixture = f = SimpleNamespace(fx=fx, head=first, local=local, ledger=ledger, origin=origin,
                                          control=control, indexes=indexes, controller=controller)
        self.control = f.fx.controls / "d1-issued-frontier.sqlite"
        self.authority, self.timing_head = self.hot.create(
            f.fx.controls / "d3-manual-originals.sqlite", issuer_id="independent-timing-operator",
            origin=f.origin, project_id=f.ledger.budget.project, clock_domain="test-independent-clock")
        a = self.authority
        self.timing_binding = issuer.TimingBinding(a.issuer_id, a.store_id, str(a.store_path), a.clock_domain)
        owner = issuer.Owner(digest("independent-frontier-control"), f.origin, f.ledger.budget.project,
                             f.ledger._uri.removesuffix("?mode=rw"), digest(asdict(f.ledger.budget)),
                             str(f.controller.control), None, timing=self.timing_binding)
        self.frontier = issuer.FrontierIssuer.create(self.control, owner=owner)
        self.initial = issuer.Head(0, "0" * 64)
        self.native_jobs = {}

    def timing(self, tick, head=None):
        return issuer.TimingInput(self.authority, self.timing_head if head is None else head, tick)

    def workspace(self):
        fx = self.fixture.fx
        return circuit_session.open_circuit_audit_workspace(fx.db, fx.origin)

    def boundary(self):
        f = self.fixture
        pressed = self.frontier.read_source_cut(f.ledger, f.controller,
                                               expected_ledger_checkpoint=f.ledger.audit()["checkpoint"])
        self.assertEqual(pressed["state"], "VERIFIED_SOURCE", pressed)
        return pressed["source"]

    def open(self, cut, head, tick):
        f = self.fixture
        with self.workspace() as workspace:
            answer = self.frontier.capture_commit(workspace, expected_pin=cut["pin"], expected_head=head,
                ledger=f.ledger, controller=f.controller, boundary=self.boundary(), timing=self.timing(tick))
        self.assertEqual(answer["state"], "CAPTURED", answer)
        return answer["head"]

    def seal(self, cut, head, tick):
        f = self.fixture
        with self.workspace() as workspace:
            return self.frontier.seal_cut(workspace, f.ledger, expected_pin=cut["pin"], expected_head=head,
                controller=f.controller, boundary=self.boundary(), timing=self.timing(tick))

    def native(self, cut, head, verdict, *, scope_hint=None):
        f = self.fixture
        pin = cut["pin"]
        candidate, = [row for row in cut["verification_plan"]["auto_candidates"]
                      if scope_hint is None or row["scope"] == scope_hint]
        actual_scope = candidate["scope"]
        local = f.local
        if scope_hint is not None:
            case, = (case for case in (CASE, SECOND_CASE) if scope(case) == scope_hint)
            local = circuit_session.load_local(f.fx.scoped_local(case))
        operation = digest([f.origin, pin, actual_scope])
        with (circuit_session.open_session(f.fx.db, f.fx.origin, pin, local, f.fx.ledger, write=True) as dispatch,
              self.workspace() as workspace):
            controller = d2.CircuitFindingController(f.control, f.fx.artifacts, f.indexes,
                                                     origin=f.origin, ledger=dispatch.ledger)
            runner = CircuitExecution(dispatch.workspace, dispatch.ledger, dispatch.observe_scene,
                                      runtime=dispatch.runtime, solver=dispatch.solver, artifacts=f.fx.artifacts,
                                      expected=pin)
            actual = controller.run_once(runner, operation=operation, expected_pin=pin, scope=actual_scope,
                                         audit_workspace=workspace, include_run=True)
        self.assertEqual((actual["state"], actual["issue_state"]), ("ACCEPTED", "COMPLETE"), actual)
        job = actual["job_id"]
        evidence = json.loads((f.fx.artifacts / (digest(job) + ".json")).read_bytes())
        self.assertEqual(evidence["queue_receipt"]["verdict"], verdict)
        self.native_jobs[pin] = (operation, job)
        self.native_jobs[(pin, actual_scope)] = (operation, job)
        source = self.boundary()
        with self.workspace() as workspace:
            captured = self.frontier.capture_admission(workspace, f.ledger, f.controller, expected_pin=pin,
                expected_head=head, admission=issuer.Admission(source.d2_epoch, source.ledger_checkpoint, operation, job))
        self.assertEqual(captured["state"], "CAPTURED", captured)
        return captured["head"]

    def grant(self, cut, files, operation, expiry=100):
        if hasattr(files, "edge_source"):
            originals = files.packet.read_bytes()
            anchor = Source(**json.loads(files.anchor.read_bytes()))
            edge = Source(**json.loads(files.edge_source.read_bytes()))
            self.assertEqual(edge.sha256, sha256(originals).hexdigest())
        else:
            originals = files[1].read_bytes()
            anchor = Source(**json.loads(files[0].read_bytes()))
            edge = Source("independent-edge:" + operation, "1", sha256(originals).hexdigest())
        with self.workspace() as workspace:
            state = workspace.recover(expected=cut["pin"])
        report, catalog, _ = dispatch_inputs(state)
        binding = report["binding"]
        key = self.hot.TimingCut(state["origin"], state["pin"], state["checkpoint"], len(state["events"]),
              state["task"].generation, binding["project_id"], binding["revision"], binding["domain"],
              binding["mode"], binding["snapshot_sha256"], binding["catalog_sha256"])
        compiled = rule_inputs.precheck(state["inputs"]["logical"], catalog)
        row, = [a for a in compiled["activations"] if a["check_id"] == "power.timing" and a["hard"]]
        activation = check_plan.activation_key(compiled, row, generation=key.task_generation)
        return self.hot.ObservationGrant(operation, key, activation, anchor, edge, 1, 50, expiry), originals

    def hot_call(self, function, tick, **kwargs):
        with closing(sqlite3.connect(self.fixture.fx.db)) as db:
            result = function(Workspace(db, self.fixture.origin), authority=self.authority, expected_head=self.timing_head,
                              clock=self.hot.TimingClock(self.authority.clock_domain, tick), **kwargs)
        if result["head"] is not None:
            self.timing_head = result["head"]
        return result

    def issue(self, current, files, operation, register_tick, observe_tick):
        grant, original = self.grant(current, files, operation)
        registered = self.hot_call(self.hot.register, register_tick, grant=grant, edge_bytes=original)
        self.assertEqual(registered["state"], "REGISTERED", registered)
        accepted = self.hot_call(self.hot.observe, observe_tick, expected_pin=current["pin"], operation=operation)
        self.assertEqual(accepted["state"], "ACCEPTED", accepted)
        return grant

    def capture_manual(self, current, head, operation, tick):
        with self.workspace() as workspace:
            return self.frontier.capture_manual_timing(workspace, expected_pin=current["pin"], expected_head=head,
                 timing=self.timing(tick), operation=operation)

    def test_two_real_admitted_scopes_per_cut_close_mixed_history_and_current_revocation_is_not_retroactive(self):
        f = self.fixture
        one, _, one_sources = f.fx.edit_with_timing(f.head, "a04-positive-first", 1, "500")
        head = self.open(one, self.initial, 1)
        head = self.native(one, head, "PASS")
        self.issue(one, one_sources, "manual-first", 2, 3)
        manual = self.capture_manual(one, head, "manual-first", 3)
        self.assertEqual(manual["state"], "CAPTURED", manual)
        first = self.seal(one, manual["head"], 4)
        self.assertEqual(first["state"], "SEALED", first)

        two, _, two_sources = f.fx.edit_with_timing(one, "a04-positive-second", 2, "500")
        head = self.open(two, first["seal"].head, 5)
        head = self.native(two, head, "PASS")
        granted = self.issue(two, two_sources, "manual-second", 6, 7)
        ahead_of_capture = self.seal(two, head, 7)
        self.assertEqual((ahead_of_capture["state"], ahead_of_capture["reason"]),
                         ("HOLD", "frontier_manual_inventory_unreconciled"))
        manual = self.capture_manual(two, head, "manual-second", 7)
        self.assertEqual(manual["state"], "CAPTURED", manual)
        closed = self.seal(two, manual["head"], 8)
        self.assertEqual(closed["state"], "SEALED", closed)
        seal = closed["seal"]
        frozen = self.control.read_bytes()
        native_cut = self.boundary()
        with self.workspace() as workspace:
            reviewed = self.frontier.read_evidence(workspace, f.ledger, seal=seal, timing=self.timing(8))
            self.assertEqual(reviewed["state"], "VERIFIED_INPUT", reviewed)
            admission, = reviewed["manual_admissions"]
            self.assertEqual((admission["anchor_source"], admission["edge_source"], admission["activation"],
                              admission["workspace_pin"], admission["accepted_at"]),
                             (asdict(granted.anchor_source), asdict(granted.edge_source), asdict(granted.activation),
                              two["pin"], 7))
            history = d1.audit_workspace(workspace, expected_pin=two["pin"], evidence=reviewed["evidence"])
            self.assertEqual((history["status"], history["first_stop"], history["verdict"]),
                             ("VERIFIED_HISTORY", None, "UNKNOWN"), history)
            all_current = self.frontier.read_current_receipts(workspace, f.ledger, f.controller, seal=seal,
                expected_d2_epoch=native_cut.d2_epoch, timing=self.timing(8))
            self.assertEqual({(item.check_id, item.verdict) for item in all_current["receipts"]},
                             {("power.timing", "PASS"), ("circuit.early_sim", "PASS")})
        revoked = self.hot_call(self.hot.revoke, 9, expected_cut=granted.cut, operation=granted.operation)
        self.assertEqual(revoked["state"], "REVOKED", revoked)
        with self.workspace() as workspace:
            no_current = self.frontier.read_evidence(workspace, f.ledger, seal=seal, timing=self.timing(9))
            self.assertEqual((no_current["state"], no_current["reason"], no_current["manual_admissions"]),
                             ("HOLD", "timing_admission_revoked", []))
            self.assertEqual(no_current["historical_evidence"], reviewed["evidence"])
            native_only = self.frontier.read_current_receipts(workspace, f.ledger, f.controller, seal=seal,
                expected_d2_epoch=native_cut.d2_epoch, timing=self.timing(9))
            self.assertEqual(native_only["manual_state"], "HOLD")
            self.assertEqual([(item.check_id, item.verdict) for item in native_only["receipts"]],
                             [("circuit.early_sim", "PASS")])
        self.assertEqual(self.control.read_bytes(), frozen)

    def test_unobserved_manual_scope_and_real_rc_failure_stay_negative(self):
        f = self.fixture
        current, _, _ = f.fx.edit_with_timing(f.head, "a04-missing-manual-with-real-rc-fail", 100, "500")
        head = self.open(current, self.initial, 1)
        head = self.native(current, head, "FAIL")
        closed = self.seal(current, head, 2)
        self.assertEqual(closed["state"], "SEALED", closed)
        with self.workspace() as workspace:
            result = self.frontier.read_evidence(workspace, f.ledger, seal=closed["seal"], timing=self.timing(2))
            self.assertEqual((result["state"], result["reason"]), ("HOLD", "frontier_manual_required_receipt_missing"))
            historical = d1.audit_workspace(workspace, expected_pin=current["pin"], evidence=result["historical_evidence"])
            self.assertEqual(historical["status"], "HOLD")
            self.assertEqual({(row["check_id"], row["reason"]) for row in historical["cuts"][-1]["gaps"]},
                             {("circuit.early_sim", "receipt_fail"), ("power.timing", "missing_receipt")})
            live = self.frontier.read_current_receipts(workspace, f.ledger, f.controller, seal=closed["seal"],
                expected_d2_epoch=self.boundary().d2_epoch, timing=self.timing(2))
            self.assertEqual([(item.check_id, item.verdict) for item in live["receipts"]],
                             [("circuit.early_sim", "FAIL")])
            self.assertEqual(live["manual_state"], "HOLD")

    def test_real_same_pin_d3_observation_before_d1_open_is_not_backdated(self):
        f = self.fixture
        current, _, files = f.fx.edit_with_timing(f.head, "a04-manual-complete-before-open", 1, "500")
        self.issue(current, files, "before-open", 1, 2)
        head = self.open(current, self.initial, 3)
        before = self.control.read_bytes()
        attempt = self.capture_manual(current, head, "before-open", 3)
        self.assertEqual((attempt["state"], attempt["reason"]), ("HOLD", "frontier_manual_admission_predates_open"))
        denied = self.seal(current, head, 4)
        self.assertEqual((denied["state"], denied["reason"]), ("HOLD", "frontier_manual_admission_predates_open"))
        self.assertEqual(self.control.read_bytes(), before)

    def test_two_independent_acceptances_of_exact_activation_are_archive_only_for_current(self):
        f = self.fixture
        current, _, files = f.fx.edit_with_timing(f.head, "a04-duplicate-manual-with-rc-fail", 100, "500")
        head = self.open(current, self.initial, 1)
        head = self.native(current, head, "FAIL")
        a = self.issue(current, files, "independent-manual-alpha", 2, 3)
        alpha = self.capture_manual(current, head, a.operation, 3)
        self.assertEqual(alpha["state"], "CAPTURED", alpha)
        b = self.issue(current, files, "independent-manual-beta", 4, 5)
        self.assertEqual(a.activation, b.activation)
        self.assertNotEqual(a.edge_source, b.edge_source)
        beta = self.capture_manual(current, alpha["head"], b.operation, 5)
        self.assertEqual(beta["state"], "CAPTURED", beta)
        completed = self.seal(current, beta["head"], 6)
        self.assertEqual(completed["state"], "SEALED", completed)
        seal = completed["seal"]
        before = self.control.read_bytes(), f.ledger.audit()
        with self.workspace() as workspace:
            timing_sources = self.hot.read_inventory(workspace, authority=self.authority,
                expected_head=self.timing_head, expected_pin=current["pin"]).observations
            self.assertEqual([item.operation for item in timing_sources], [a.operation, b.operation])
            self.assertEqual({item.result.verdict for item in timing_sources}, {"PASS"})
            source_ids = sorted(item.record_id for item in timing_sources)
            self.assertEqual(len(set(source_ids)), 2)
            public = self.frontier.read_evidence(workspace, f.ledger, seal=seal, timing=self.timing(6))
            self.assertEqual((public["state"], public["reason"], public["manual_admissions"]),
                             ("HOLD", "frontier_manual_current_activation_ambiguous", []))
            conflict, = public["manual_gaps"]
            self.assertEqual((conflict["activation"], conflict["source_record_ids"]),
                             (asdict(a.activation), source_ids))
            archive = json.loads(public["historical_evidence"].payload)
            original_manual = [row for row in archive["cuts"][-1]["receipts"]
                               if row["result"]["check_id"] == "power.timing"]
            self.assertEqual(len(original_manual), 2)
            self.assertEqual(sorted(row["record_id"] for row in original_manual), sorted(conflict["record_ids"]))
            historical = d1.audit_workspace(workspace, expected_pin=current["pin"],
                                             evidence=public["historical_evidence"])
            self.assertEqual(historical["status"], "HOLD", historical)
            self.assertEqual({(row["check_id"], row["reason"]) for row in historical["cuts"][-1]["gaps"]},
                             {("circuit.early_sim", "receipt_fail"), ("power.timing", "ambiguous_receipt")})
            live = self.frontier.read_current_receipts(workspace, f.ledger, f.controller, seal=seal,
                   expected_d2_epoch=self.boundary().d2_epoch, timing=self.timing(6))
            self.assertEqual(live["manual_state"], "HOLD")
            self.assertEqual([(item.check_id, item.verdict) for item in live["receipts"]],
                             [("circuit.early_sim", "FAIL")])
            self.assertEqual([(item.check_id, item.verdict) for item in live["originals"]],
                             [("circuit.early_sim", "FAIL")])
            self.assertIn(conflict, live["rejected"])
        self.assertEqual((self.control.read_bytes(), f.ledger.audit()), before)

    def test_true_historical_failures_and_later_independent_scopes_with_optional_exact_d2_recheck(self):
        f = self.fixture
        old, _, original_files = f.fx.edit_with_timing(f.head, "a05-old-rc-and-timing-fail", 100, "300")
        head = self.open(old, self.initial, 1)
        head = self.native(old, head, "FAIL")
        self.issue(old, original_files, "a05-measured-negative-timing", 2, 3)
        accepted = self.capture_manual(old, head, "a05-measured-negative-timing", 3)
        self.assertEqual(accepted["state"], "CAPTURED", accepted)
        old_sealed = self.seal(old, accepted["head"], 4)
        self.assertEqual(old_sealed["state"], "SEALED", old_sealed)
        with self.workspace() as ws:
            self.assertEqual(f.controller.publish(ws, expected_pin=old["pin"])["state"], "PUBLISHED")
            issue, = d2.read_issued_history(ws, f.ledger, f.fx.artifacts, f.indexes,
                control_path=f.control, expected_origin=f.origin, expected_pin=old["pin"])["open_findings"]

        repair, _, new_files = f.fx.edit_with_timing(old, "a05-actual-approved-joint-repair", 1, "500")
        head = self.open(repair, old_sealed["seal"].head, 5)
        head = self.native(repair, head, "PASS")
        self.issue(repair, new_files, "a05-measured-positive-timing", 6, 7)
        accepted = self.capture_manual(repair, head, "a05-measured-positive-timing", 7)
        self.assertEqual(accepted["state"], "CAPTURED", accepted)
        final = self.seal(repair, accepted["head"], 8)
        self.assertEqual(final["state"], "SEALED", final)
        seal = final["seal"]
        with self.workspace() as ws:
            evidence = self.frontier.read_evidence(ws, f.ledger, seal=seal, timing=self.timing(8))["evidence"]
            independent = d1.audit_workspace(ws, expected_pin=repair["pin"], evidence=evidence)
            self.assertEqual((independent["status"], independent["history_evidence_status"],
                              independent["first_evidence_gap"], independent["verified_through"]["workspace_pin"]),
                             ("HOLD", "COMPLETE_WITH_FAILURES", None, repair["pin"]), independent)
            self.assertEqual(independent["first_stop"]["generation"], old["generation"])
            self.assertEqual(independent["verified_margins_by_unit"]["us"], -200)
            self.assertLess(independent["verified_margins_by_unit"]["mV"], 0)
            if hasattr(self.hot, "TimingMarginEvidence"):
                self.assertEqual(independent["worst_margin_by_unit"], independent["verified_margins_by_unit"])
            else:
                self.assertIsNone(independent["worst_margin_by_unit"])  # Old timing positive has no recorded margin.
            self.assertEqual({row["check_id"] for row in independent["verified_failures"]},
                             {"circuit.early_sim", "power.timing"})
            comparison = independent["review_inventory"]
            self.assertEqual(comparison["state"], "VERIFIED", comparison)
            baseline, = (row["full"] for row in comparison["not_compared"]
                         if row["reason"] == "baseline_without_predecessor")
            actual_old = [row for item in baseline["items"] for row in item["verified_failures"]]
            self.assertEqual({(row["finding_id"], row["record_id"], row["result_sha256"]) for row in actual_old},
                             {(row["finding_id"], row["record_id"], row["result_sha256"])
                              for row in independent["verified_failures"]})
            self.assertEqual({(row["check_id"], row["closure_verified"]) for row in independent["later_observations"]},
                             {("circuit.early_sim", False), ("power.timing", False)})

            operation, new_job = self.native_jobs[repair["pin"]]
            original = d2.read_complete_admission(ws, f.ledger, f.fx.artifacts, f.indexes, control_path=f.control,
                expected_origin=f.origin, expected_pin=repair["pin"], operation=operation, job_id=new_job)
            self.assertEqual(original["state"], "CURRENT_ADMISSION", original)
            repair_event = ws.recover(expected=repair["pin"])["events"][-1]
            grant = d2.RecheckGrant("a05-actual-repair-link", f.origin, repair["pin"], "logical",
                original["check_id"], original["scope"], original["roots"], issue["source_job_id"],
                issue["finding_id"], repair_event.event_id, new_job)
            self.assertEqual(f.controller.authorize_recheck(ws, grant)["state"], "RECORDED")
            self.assertEqual(f.controller.publish(ws, expected_pin=repair["pin"])["state"], "PUBLISHED")
            external = d2.read_issued_history(ws, f.ledger, f.fx.artifacts, f.indexes, control_path=f.control,
                expected_origin=f.origin, expected_pin=repair["pin"], include_cut=True)["trusted_cut"]
            binding = d1.RecheckAuthority(f.ledger, f.fx.artifacts, f.indexes, f.control, external)
            verified = d1.audit_workspace(ws, expected_pin=repair["pin"], evidence=evidence,
                                          recheck_authority=binding)
            self.assertEqual(verified["recheck_evidence_status"], "VERIFIED", verified)
            closure, = verified["verified_rechecks"]
            self.assertEqual((closure["source_job_id"], closure["job_id"], closure["repair_event_id"]),
                             (issue["source_job_id"], new_job, repair_event.event_id))
            self.assertEqual({(row["check_id"], row["closure_verified"]) for row in verified["later_observations"]},
                             {("circuit.early_sim", True), ("power.timing", False)})
            self.assertEqual(verified["verified_failures"], independent["verified_failures"])
            self.assertEqual((verified["status"], verified["verdict"]), ("HOLD", "UNKNOWN"))

    def test_real_two_case_scope_inventory_after_one_receipt_is_missing(self):
        f = self.fixture
        first, _, originals = f.fx.edit_dual(f.head, "a05-full-two-case-portfolio", 1, "500")
        head = self.open(first, self.initial, 1)
        one, two = scope(CASE), scope(SECOND_CASE)
        head = self.native(first, head, "PASS", scope_hint=one)
        head = self.native(first, head, "PASS", scope_hint=two)
        observed = []
        for key in (one, two):
            _, job = self.native_jobs[(first["pin"], key)]
            raw = json.loads((f.fx.artifacts / (digest(job) + ".json")).read_bytes())["evidence"]
            observed.append((raw["case_object"], raw["case"]["overrides"],
                             digest(raw["solver"]["artifact"]["raw"]["voltage_v"])))
        self.assertEqual([(row[0], row[1]) for row in observed], [(CASE, []), (SECOND_CASE, [["load", 2, "ohm"]])])
        self.assertNotEqual(observed[0][2], observed[1][2])  # each real waveform reflects its exact case
        self.issue(first, originals, "a05-portfolio-timing-first", 2, 3)
        timed = self.capture_manual(first, head, "a05-portfolio-timing-first", 3)
        baseline = self.seal(first, timed["head"], 4)
        self.assertEqual(baseline["state"], "SEALED", baseline)

        tail, _, originals = f.fx.edit_dual(first, "a05-later-one-case-unobserved", 2, "500")
        head = self.open(tail, baseline["seal"].head, 5)
        head = self.native(tail, head, "PASS", scope_hint=one)
        self.issue(tail, originals, "a05-portfolio-timing-later", 6, 7)
        timed = self.capture_manual(tail, head, "a05-portfolio-timing-later", 7)
        final = self.seal(tail, timed["head"], 8)
        self.assertEqual(final["state"], "SEALED", final)
        before = f.ledger.audit()
        with self.workspace() as ws:
            retained = self.frontier.read_evidence(ws, f.ledger, seal=final["seal"], timing=self.timing(8))
            audited = d1.audit_workspace(ws, expected_pin=tail["pin"], evidence=retained["evidence"])
            self.assertEqual((audited["status"], audited["history_evidence_status"],
                              audited["verified_through"]["generation"], audited["first_evidence_gap"]["generation"]),
                             ("HOLD", "INCOMPLETE", first["generation"], tail["generation"]), audited)
            old, _, new = audited["cuts"]
            self.assertEqual({(row["scope"], row["object_id"]) for row in old["required"]
                              if row["check_id"] == VALIDATOR}, {(one, CASE), (two, SECOND_CASE)})
            self.assertEqual({row["scope"] for row in old["covered"] if row["check_id"] == VALIDATOR}, {one, two})
            self.assertGreaterEqual(old["verified_margins_by_unit"]["mV"], 0)
            if hasattr(self.hot, "TimingMarginEvidence"):
                self.assertEqual(old["worst_margin_by_unit"]["us"], 0)
            self.assertEqual([(gap["reason"], gap["scope"], gap["object_id"]) for gap in new["gaps"]],
                             [("missing_receipt", two, SECOND_CASE)])
            self.assertIsNone(audited["worst_margin_by_unit"])
            inventory = audited["review_inventory"]
            self.assertEqual((inventory["state"], inventory["cut"]["workspace_pin"]),
                             ("VERIFIED", tail["pin"]), inventory)
            self.assertEqual(len(inventory["full"]), len(inventory["incremental"]))
            full = inventory["full"][-1]
            incremental = inventory["incremental"][-1]
            self.assertEqual(full["items"], incremental["items"])
            rc_items = {row["scope"]: row for row in full["items"] if row["check_id"] == VALIDATOR}
            self.assertEqual((rc_items[one]["case"], rc_items[one]["coverage_state"]), (CASE, "VERIFIED_PASS"))
            self.assertIsInstance(rc_items[one]["verified_margin"], int)
            self.assertEqual((rc_items[two]["case"], rc_items[two]["reason"], rc_items[two]["originals"]),
                             (SECOND_CASE, "missing_receipt", []))
            self.assertIsNone(full["worst_margin_by_unit"])
            timing_row, = (row for row in full["items"] if row["check_id"] == "power.timing")
            self.assertEqual((timing_row["unit"], timing_row["verified_margin"]), ("us", 0))
        self.assertEqual(f.ledger.audit(), before)
        self.assertEqual(before["calls"], 3)
