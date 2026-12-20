"""A13 same-Workspace initial display, independent navigation and true refusals."""
from dataclasses import asdict, replace
import os
import unittest
from unittest.mock import patch

from forgepcb import circuit_session, logical_continuation as p04, logical_direction_review as p05
from forgepcb import logical_direction_anomaly as native, workbench_anomaly as presentation
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_finding_issuer import CircuitFindingController
from forgepcb.project import digest
from forgepcb.transaction_inputs import encode

from a04_mixed_workspace_fixture import CASE
from circuit_cli_fixture import read_json, write_input
import test_a12_logical_direction_anomaly as real
import test_circuit_recheck_gate as replay


@unittest.skipUnless(os.getenv("FORGEPCB_NGSPICE"), "independently pinned native ngspice not supplied")
class A13WorkbenchAnomalyTests(unittest.TestCase):
    def setup_project(self, *, case="repeated", close_one=False):
        host = real.A12FailureAnomalyTests("test_recurrence_uses_two_complete_actual_failures_and_never_reconciles_or_dispatches")
        self.addCleanup(host.doCleanups)
        if case in ("one", "changed_roots"):
            rail = replay.ReviewClosureTests("test_exact_recheck_cannot_discharge_a_second_actual_failure_with_the_same_finding")
            self.addCleanup(rail.doCleanups)
            fixture = rail.real_fixture(dual=False)
            f = fixture.fixture
            if case == "changed_roots":
                prior, originals = self.real_required_input_change(rail, fixture, f)
            else:
                prior, _, _, _, originals = rail.stages(fixture, dual=False, repeated=False)
                self.assertEqual(len(originals), 1)
                _, later = fixture.native_jobs[(prior["pin"], originals[0].original.scope)]
                receipt = read_json(f.fx.artifacts / (digest(later) + ".json"))["queue_receipt"]
                self.assertEqual(receipt["verdict"], "PASS")  # Genuine later PASS, not a second FAIL.
        else:
            rail, fixture, f, prior, originals = host.project(rule_split=case == "different_scopes")
        if close_one:
            rail.close(fixture, prior["pin"], originals[0])
        with fixture.workspace() as workspace:
            self.assertEqual(f.controller.publish(workspace, expected_pin=prior["pin"])["state"], "PUBLISHED")
            old = rail.history(f, workspace, prior["pin"])
        self.assertEqual(old["state"], "VERIFIED_HISTORY", old)
        host.service, host.current, host.basis, _ = host.current_direction(fixture, f, prior)
        host.f, host.originals = f, originals
        args = (f.control, f.fx.ledger, f.ledger.budget, f.fx.artifacts, f.indexes)
        self.old_archive = native.ArchiveAccess(old["trusted_cut"], *args)
        with fixture.workspace() as workspace:
            self.assertEqual(f.controller.publish(workspace, expected_pin=host.current["pin"])["state"], "PUBLISHED")
            actual = rail.history(f, workspace, host.current["pin"])
            self.assertEqual(actual["state"], "VERIFIED_HISTORY", actual)
            self.assertEqual(actual["_review_rc_failures"], originals)
            host.disclosure = p04._scope(host.access(workspace), workspace.origin)
        self.assertEqual(len(actual["_review_rc_closures"]), int(close_one))
        host.archive = native.ArchiveAccess(actual["trusted_cut"], *args)
        host.budget = f.ledger.audit()
        selected = originals[1 if case == "changed_roots" else 0]
        row = asdict(selected.original)
        keys = ("domain", "mode", "check_id", "checker_version", "scope", "rule_id", "object_id", "roots")
        host.target = {key: row[key] for key in keys} | {"finding_id": selected.finding_id}
        self.host, self.rail, self.fixture = host, rail, fixture

    def real_required_input_change(self, rail, fixture, f):
        # Source owners explicitly extend this synthetic check's dependencies
        # to stackup before the next two registrations. Same stable check,
        # case, rule ID and displayed scope; distinct exact input roots.
        declare = f.fx.declare

        def with_stackup(package, target, *, plan, selected, profile):
            for rule in plan["rules"]:
                if rule["validator"] == "circuit.early_sim":
                    rule["required_inputs"] = ["stackup"]
            return declare(package, target, plan=plan, selected=selected, profile=profile)

        def run(head):
            candidate, = head["verification_plan"]["auto_candidates"]
            pin, scope = head["pin"], candidate["scope"]
            with (circuit_session.open_session(f.fx.db, f.fx.origin, pin, f.local, f.fx.ledger, write=True) as session,
                  fixture.workspace() as observer):
                runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                          runtime=session.runtime, solver=session.solver,
                                          artifacts=f.fx.artifacts, expected=pin)
                control = CircuitFindingController(f.control, f.fx.artifacts, f.indexes, origin=f.origin,
                                                  ledger=session.ledger)
                admitted = control.run_once(runner, operation=digest([f.origin, pin, scope]), expected_pin=pin,
                                             scope=scope, audit_workspace=observer, include_run=True)
            self.assertEqual((admitted["state"], admitted["issue_state"]), ("ACCEPTED", "COMPLETE"), admitted)
            original = read_json(f.fx.artifacts / (digest(admitted["job_id"]) + ".json"))
            self.assertEqual(original["queue_receipt"]["verdict"], "FAIL")

        first, _, _ = f.fx.edit_with_timing(f.head, "a13-ordinary-first-root", 100, "500")
        run(first)
        with patch.object(f.fx, "declare", side_effect=with_stackup):
            second, _, _ = f.fx.edit_with_timing(first, "a13-ordinary-expanded-roots", 101, "500")
            run(second)
            third, _, _ = f.fx.edit_with_timing(second, "a13-ordinary-repeated-roots", 102, "500")
            run(third)
        with fixture.workspace() as workspace:
            published = f.controller.publish(workspace, expected_pin=third["pin"])
            self.assertEqual(published["state"], "PUBLISHED", published)
            admitted = rail.history(f, workspace, third["pin"])
        self.assertEqual(admitted["state"], "VERIFIED_HISTORY", admitted)
        self.assertEqual(f.ledger.audit()["calls"], 3)
        return third, admitted["_review_rc_failures"]

    def locator(self, i=0):
        failure = self.host.originals[i]
        original = failure.original
        return presentation.ResultLocator(original.check_id, original.scope, original.mode,
            original.object_id, failure.finding_id, original.job_id)

    def authorize(self, store, *, locator=None, allow_direction=True, result=True, tick=21,
                  direction_archive=None, result_archive=None):
        direction = self.host.grant(store, tick=tick, archive=direction_archive) if allow_direction else None
        locator_grant = None
        if locator is not None and result:
            locator_grant = presentation.ResultLocatorAccess(store, locator,
                self.host.archive if result_archive is None else result_archive)
        return presentation.PresentationAccess(direction, locator_grant)

    def read(self, *, locator=None, provider=None, **permissions):
        return presentation.read_anomaly_presentation(self.host.service, expected_pin=self.host.current["pin"],
            authorize=provider or (lambda ws: self.authorize(ws, locator=locator, **permissions)),
            locator=locator)

    def unknown(self, view):
        self.assertEqual(view.state, "UNKNOWN", view)
        self.assertIsNone(view.cut)
        self.assertIsNone(view.advice)
        self.assertIsNone(view.recurrence)
        self.assertIsNone(view.subject)
        self.assertIsNone(view.result_locator)
        self.assertIsNone(view.historical_recheck)
        rendered = presentation.describe(view)
        self.assertIn("未核", rendered)
        self.assertNotIn("0 次", rendered)
        self.assertNotIn(CASE, rendered)
        self.assertEqual(view.processing_state, "UNVERIFIED")
        self.assertFalse(view.authorizes_processing or view.authorizes_adoption or view.authorizes_dispatch
                         or view.authorizes_release)

    def test_direct_and_selected_result_have_separate_authority_and_closure_is_historical(self):
        self.setup_project(close_one=True)
        before = self.host.snapshot()
        direct = presentation.hosted_anomaly_reader(authorize=lambda ws: self.authorize(ws))
        visible = direct(self.host.service, expected_pin=self.host.current["pin"])
        self.assertEqual((visible.state, visible.subject.object_id, visible.recurrence, visible.advice.state),
            ("VERIFIED", CASE, native.VerifiedRecurrence(2, 2), "RECONSIDER"))
        self.assertIsNone(visible.result_locator)
        self.assertIsNone(visible.historical_recheck)
        self.assertEqual(visible.current_resolution, "UNVERIFIED")
        self.assertFalse(visible.authorizes_processing or visible.authorizes_adoption
                         or visible.authorizes_dispatch or visible.authorizes_release)

        first, second = self.locator(), self.locator(1)
        located = self.read(locator=first)
        self.assertEqual((located.advice, located.recurrence, located.result_locator),
                         (visible.advice, visible.recurrence, first))
        self.assertIsNotNone(located.historical_recheck)
        self.assertEqual(located.current_resolution, "UNVERIFIED")
        self.assertIn("历史核验 2 次", presentation.describe(located))
        self.assertIn("当前问题是否未解决：未核", presentation.describe(located))
        second_view = self.read(locator=second)
        self.assertEqual(second_view.state, "VERIFIED")
        self.assertIsNone(second_view.historical_recheck)  # Same Finding ID cannot borrow first job's closure.
        self.unknown(self.read(locator=first, result=False))
        self.unknown(self.read(locator=first, allow_direction=False))
        self.unknown(self.read(locator=replace(first, source_job_id="a" * 64)))
        self.unknown(self.read(locator=first, result_archive=self.old_archive))
        self.unknown(self.read(locator=first, direction_archive=self.old_archive))
        self.unknown(self.read(tick=30))  # Exclusive independent clock boundary.
        self.assertEqual(self.read(locator=first), located)  # exact rerender, no consumption
        self.assertEqual(self.host.snapshot(), before)

    def test_revoke_only_result_or_only_advisory_after_true_review_clears_the_join(self):
        self.setup_project()
        before = self.host.snapshot()
        locator = self.locator()
        for denied in ("result", "direction", "history_only"):
            with self.subTest(denied=denied):
                live = True
                actual = p05.read
                def revoke_after_review(*args, **kwargs):
                    nonlocal live
                    returned = actual(*args, **kwargs)
                    self.assertEqual(returned.state, "RECONSIDER")
                    live = False
                    return returned
                def observed(ws):
                    grant = self.authorize(ws, locator=locator, allow_direction=live or denied != "direction",
                                               result=live or denied != "result")
                    return (replace(grant, direction=replace(grant.direction, archive=None))
                            if not live and denied == "history_only" else grant)
                with patch.object(p05, "read", side_effect=revoke_after_review):
                    self.unknown(self.read(locator=locator, provider=observed))
        # Result navigation adds one real archive read after the underlying
        # advisory comparison. A moved independent anchor during that read
        # cannot be masked by unchanged path identity or a stale host snapshot.
        anchor = self.host.f.fx.origin
        saved = anchor.read_bytes()
        after_comparison = False
        run_p05, read_archive = p05.read, presentation.read_issued_history

        def compared(*args, **kwargs):
            nonlocal after_comparison
            answered = run_p05(*args, **kwargs)
            self.assertEqual(answered.state, "RECONSIDER")
            after_comparison = True
            return answered

        def moved(*args, **kwargs):
            result = read_archive(*args, **kwargs)
            if after_comparison:
                anchor.write_bytes(b"f" * 64 + b"\n")
            return result

        try:
            with (patch.object(p05, "read", side_effect=compared),
                  patch.object(presentation, "read_issued_history", side_effect=moved)):
                self.unknown(self.read(locator=locator))
        finally:
            anchor.write_bytes(saved)
        self.assertEqual(self.read().state, "VERIFIED")
        self.assertEqual(self.host.snapshot(), before)

    def test_one_native_failure_then_native_pass_never_presents_a_count(self):
        self.setup_project(case="one")
        before = self.host.snapshot()
        self.unknown(self.read())
        self.unknown(self.read(locator=self.locator()))
        self.assertEqual(self.host.snapshot(), before)

    def test_same_current_case_name_but_distinct_real_scopes_never_presents_a_count(self):
        self.setup_project(case="different_scopes")
        a, b = self.host.originals
        self.assertEqual(a.original.object_id, b.original.object_id)
        self.assertNotEqual(a.original.scope, b.original.scope)
        before = self.host.snapshot()
        self.unknown(self.read())
        self.unknown(self.read(locator=self.locator()))
        self.unknown(self.read(locator=self.locator(1)))
        self.assertEqual(self.host.snapshot(), before)

    def test_locator_must_belong_to_the_actual_required_input_target(self):
        self.setup_project(case="changed_roots")
        one, two, three = self.host.originals
        row = [item.original for item in (one, two, three)]
        self.assertEqual({item.scope for item in row}, {row[0].scope})
        self.assertEqual({item.finding_id for item in (one, two, three)}, {one.finding_id})
        self.assertEqual((row[0].roots, row[1].roots, row[2].roots),
                         ((CASE,), (CASE, "stackup"), (CASE, "stackup")))
        self.assertEqual(len({item.job_id for item in row}), 3)
        before = self.host.snapshot()
        direct = self.read()
        matching = self.read(locator=self.locator(1))
        self.assertEqual((direct.state, direct.recurrence), ("VERIFIED", native.VerifiedRecurrence(2, 2)))
        self.assertEqual((matching.state, matching.advice), ("VERIFIED", direct.advice))
        self.unknown(self.read(locator=self.locator()))
        self.assertEqual(self.host.snapshot(), before)

    def test_new_real_task_delists_objective_even_when_current_history_is_reissued(self):
        self.setup_project()
        f, host = self.host.f, self.host
        self.assertEqual(self.read().state, "VERIFIED")
        previous = host.current
        with self.fixture.workspace() as ws:
            task = ws.recover(expected=previous["pin"])["task"]
        changed = replace(task, generation=task.generation + 1,
            sources=tuple((source, raw) for source, raw in task.sources if source != host.basis.objective_source))
        path = f.fx.root / "a13-remove-objective.json"
        write_input(path, encode(changed))
        f.fx.config("replace-task", "--pin", previous["pin"], "--task", path)
        host.current = host.service.show()
        host.basis = replace(host.basis, pin=host.current["pin"], generation=host.current["generation"])
        self.assertNotEqual(host.current["pin"], previous["pin"])
        with self.fixture.workspace() as ws:
            result = f.controller.publish(ws, expected_pin=host.current["pin"])
            self.assertEqual(result["state"], "PUBLISHED", result)
            history = self.rail.history(f, ws, host.current["pin"])
        self.assertEqual(history["state"], "VERIFIED_HISTORY", history)
        self.assertEqual(history["_review_rc_failures"], host.originals)
        host.archive = replace(host.archive, cut=history["trusted_cut"])
        before = host.snapshot()
        self.unknown(self.read())
        self.unknown(self.read(locator=self.locator()))
        self.assertEqual(host.snapshot(), before)
