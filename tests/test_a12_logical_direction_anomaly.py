"""A12 real independently accepted RC recurrence with genuine current P05."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
import unittest
from unittest.mock import patch

from forgepcb import boundary, circuit_session, circuit_spice, configuration_compare as cc, logical_continuation as p04
from forgepcb import rule_inputs, rules
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_finding_issuer import CircuitFindingController
from forgepcb import logical_direction_anomaly as anomaly, logical_direction_review as p05
from forgepcb.circuit_current_receipts import VerifierClock
from forgepcb.boundary_questions import ActionRequest
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical, digest
from forgepcb.resource_conflicts import PortLock
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import decode, encode

from a04_mixed_workspace_fixture import CASE
from circuit_cli_fixture import read_json, write_input
import test_circuit_recheck_gate as existing


PORTS = ("port/console", "port/debug", "port/sensor")


@unittest.skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "independently pinned native ngspice not supplied")
class A12FailureAnomalyTests(unittest.TestCase):
    def project(self, *, rule_split=False):
        rail = existing.ReviewClosureTests("test_exact_recheck_cannot_discharge_a_second_actual_failure_with_the_same_finding")
        self.addCleanup(rail.doCleanups)
        fixture = rail.real_fixture(dual=False)
        f = fixture.fixture
        if rule_split:
            prior, originals = self.same_case_two_rule_scopes(rail, fixture, f)
        else:
            prior, _, _, _, originals = rail.stages(fixture, dual=False, repeated=True)
        self.assertEqual(len(originals), 2)
        first, last = (item.original for item in originals)
        self.assertEqual((first.object_id, last.object_id), (CASE, CASE))
        self.assertEqual((first.domain, first.check_id, first.mode), (last.domain, last.check_id, last.mode))
        self.assertNotEqual(first.job_id, last.job_id)
        self.assertLess(first.acceptance_order, last.acceptance_order)
        self.assertLess(first.generation, last.generation)
        self.assertNotEqual(first.result_sha256, last.result_sha256)
        if rule_split:
            self.assertNotEqual(first.scope, last.scope)
            self.assertNotEqual(first.rule_id, last.rule_id)
        else:
            self.assertEqual((originals[0].finding_id, first.scope, first.roots),
                             (originals[1].finding_id, last.scope, last.roots))
        return rail, fixture, f, prior, originals

    def same_case_two_rule_scopes(self, rail, fixture, f):
        def run(head):
            candidate, = head["verification_plan"]["auto_candidates"]
            pin, scope = head["pin"], candidate["scope"]
            # A separate explicit synthetic local capability is supplied for
            # this already declared rule scope, not a wildcard or an alias.
            capability = replace(f.local.capability, scope=replace(f.local.capability.scope, scope=scope))
            local = replace(f.local, capability=capability)
            with (circuit_session.open_session(f.fx.db, f.fx.origin, pin, local, f.fx.ledger, write=True) as session,
                  fixture.workspace() as observer):
                runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                          runtime=session.runtime, solver=session.solver,
                                          artifacts=f.fx.artifacts, expected=pin)
                controller = CircuitFindingController(f.control, f.fx.artifacts, f.indexes,
                    origin=f.origin, ledger=session.ledger)
                admitted = controller.run_once(runner, operation=digest([f.origin, pin, scope]),
                    expected_pin=pin, scope=scope, audit_workspace=observer, include_run=True)
            self.assertEqual((admitted["state"], admitted["issue_state"]), ("ACCEPTED", "COMPLETE"), admitted)
            job_path = f.fx.artifacts / (digest(admitted["job_id"]) + ".json")
            self.assertEqual(read_json(job_path)["queue_receipt"]["verdict"], "FAIL")

        slow, _, _ = f.fx.edit_with_timing(f.head, "a12-same-case-first-scope", 100, "500")
        run(slow)
        with fixture.workspace() as store:
            state = store.recover(expected=slow["pin"])
        # A second independently authored catalog changes the rule identity,
        # not the case name, physical inputs, or the prior issued records.
        task = state["task"]
        plan_source, text = next(pair for pair in task.sources if pair[0].reference == "forgepcb.configuration-plan")
        plan = json.loads(text)
        for rule in plan["rules"]:
            if rule["validator"] == "circuit.early_sim":
                rule["rule_id"] = "a12-independent-second-hard-rule"
        catalog = tuple(sorted((decode(rules.Rule, row) for row in plan["rules"]), key=lambda r: r.rule_id))
        plan.update(generation=task.generation + 1, rules=list(map(asdict, catalog)),
                    catalog_sha256=rule_inputs.precheck(state["inputs"]["logical"], catalog)["catalog_hash"])
        wire = canonical(plan)
        source = Source(plan_source.reference, "a12-distinct-rule-scope", sha256(wire.encode()).hexdigest())
        package = replace(task, generation=task.generation+1,
            sources=tuple((key, raw) for key, raw in task.sources if key != plan_source) + ((source, wire),))
        path = f.fx.root / "a12-second-independent-plan.json"
        write_input(path, encode(package))
        f.fx.config("replace-task", "--pin", slow["pin"], "--task", path)
        head = f.fx.config("show")
        self.assertEqual(head["revision"], slow["revision"])
        self.assertEqual(head["events"], slow["events"])
        self.assertNotEqual(head["verification_plan"]["auto_candidates"][0]["scope"],
                            slow["verification_plan"]["auto_candidates"][0]["scope"])
        run(head)
        with fixture.workspace() as store:
            self.assertEqual(f.controller.publish(store, expected_pin=head["pin"])["state"], "PUBLISHED")
            history = rail.history(f, store, head["pin"])
        self.assertEqual(history["state"], "VERIFIED_HISTORY", history)
        self.assertEqual(f.ledger.audit()["calls"], 2)
        return head, history["_review_rc_failures"]

    def current_direction(self, fixture, f, prior, *, option="I2C2"):
        # Author direction material and a genuine additional lock/configuration
        # before any P05 read, in the same Workspace as the two native failures.
        draft = read_json(f.fx.inputs / "ready.json")
        draft["requirements"]["ports"]["console"]["instances"] = ["USART2"]
        draft["checks"] = {"circuit.early_sim": "AUTO", "power.timing": "MANUAL"}
        draft["locks"] = {"debug": "SWD"}
        base = draft["requirements"]
        alternative = deepcopy(base)
        alternative["ports"]["sensor"]["instances"] = [option]
        raw = canonical(dict(format=p05.OBJECTIVE_FORMAT, goal_id="configuration",
                             port="sensor", pads=["1", "20"], alternative_sha256=digest(alternative)))
        objective = Source(p05.OBJECTIVE_REFERENCE, "independent-a12-r1", sha256(raw.encode()).hexdigest())
        with fixture.workspace() as store:
            task = store.recover(expected=prior["pin"])["task"]
        registered = replace(task, generation=task.generation + 1,
            requirements=(("configuration", "review the independent sensor pad reserve"),),
            sources=(*task.sources, (objective, raw)), rules=(("logical", "configuration"),))
        package = f.fx.root / "register-real-current-objective.json"
        write_input(package, encode(registered))
        f.fx.config("replace-task", "--pin", prior["pin"], "--task", package)
        provisional = f.fx.config("show")
        service = ConfigurationService.open(f.fx.db, f.fx.origin, expected_pin=provisional["pin"])
        preview = service.preview(draft, expected_pin=provisional["pin"])
        self.assertTrue(preview["can_confirm"], preview)
        accepted = service.confirm(draft, expected_pin=provisional["pin"], preview_digest=preview["preview_digest"],
                                   actor="a12-independent-configuration", operation_id="a12-confirm-for-direction")
        self.assertEqual(accepted["state"], "COMMITTED")
        current = service.show()
        self.assertEqual(current["configuration_status"], "CONFIRMED_CURRENT")

        rules = dict(registered.sources)
        policy, = [source for source in rules if source.reference == "forgepcb.configuration-policy"]
        lock_intent = Source("forgepcb.configuration-lock-intent", provisional["revision"], digest(draft))
        original_locks = (PortLock("console", "USART2", digest(base), policy, "/locks/console"),
                          PortLock("debug", "SWD", digest(base), lock_intent, "/locks/debug"))
        selected_library = Source(**draft["library"])
        native_library = json.loads(rules[selected_library])
        registry = native_library["source"]
        verified_library_source = Source(registry["url"], registry["revision"], registry["sha256"])
        actions = tuple(ActionRequest("read-sensor-" + mode,
            boundary.ReviewInterface(boundary.ActionScope(current["project_id"], current["revision"], mode), "sensor"))
                        for mode in ("reset", "run"))
        cases = (cc.CaseEvidence(digest(alternative), tuple(
            replace(lock, requirements_sha256=digest(alternative)) for lock in original_locks)),)
        authority = cc.ComparisonAuthority(current["project_id"], current["revision"], digest(native_library),
            verified_library_source, base, digest(base), original_locks, actions, cases)
        bounds = boundary.Boundary(current["project_id"], current["revision"], (boundary.Fact(
            "protection", "exposure:sensor", "internal", "confirmed", "a12:independent-logical-boundary",
            "a12-independent-owner", ("reset", "run"), "interface-selection", "before-advice"),))
        basis = p05.Basis(current["pin"], current["generation"], objective, authority, bounds,
                          cc.Candidate("registered-alternative", "MODEL", alternative))
        return service, current, basis, accepted


    def setup_joint(self, *, rule_split=False):
        rail, fixture, self.f, prior, self.originals = self.project(rule_split=rule_split)
        self.service, self.current, self.basis, _ = self.current_direction(fixture, self.f, prior)
        with fixture.workspace() as store:
            self.assertEqual(self.f.controller.publish(store, expected_pin=self.current["pin"])["state"], "PUBLISHED")
            history = rail.history(self.f, store, self.current["pin"])
            self.assertEqual(history["state"], "VERIFIED_HISTORY", history)
            self.assertEqual(history["_review_rc_failures"], self.originals)
            self.archive = anomaly.ArchiveAccess(history["trusted_cut"], self.f.control,
                  self.f.fx.ledger, self.f.ledger.budget, self.f.fx.artifacts, self.f.indexes)
            self.disclosure = p04._scope(self.access(store), store.origin)
        old = next(item for item in self.originals if item.original.object_id == CASE)
        record = asdict(old.original)
        self.target = {key: record[key] for key in ("domain", "mode", "check_id", "checker_version",
                                                    "scope", "rule_id", "object_id", "roots")}
        self.target["finding_id"] = old.finding_id
        self.budget = self.f.ledger.audit()

    def access(self, store):
        return p04.Access(store, self.current["project_id"], self.current["pin"], ("configuration",), (*PORTS, CASE))

    def grant(self, store, *, policy=None, tick=21, clock="independent-rc-host", archive=None):
        policy = policy or {}
        raw = canonical(dict(format=anomaly.POLICY_FORMAT, origin=self.f.origin,
            project_id=self.current["project_id"], disclosure_sha256=self.disclosure, target=self.target,
            objective_source=asdict(self.basis.objective_source),
            threshold=2, clock_domain="independent-rc-host", valid_from=20, expires_at=30) | policy)
        source = Source(anomaly.POLICY_REFERENCE, "a12-independent-threshold-1", sha256(raw.encode()).hexdigest())
        return anomaly.AnomalyAccess(self.access(store), self.basis, source, raw,
                      VerifierClock(clock, tick), self.archive if archive is None else archive)

    def read(self, **kwargs):
        return anomaly.read_anomaly(self.service, authorize=lambda store: self.grant(store, **kwargs))

    def assert_unverified(self, actual, reason):
        self.assertEqual((actual.state, actual.reason, actual.recurrence), ("HOLD", reason, None), actual)
        self.assertEqual((actual.review.cut, actual.review.causes, actual.review.options), (None, (), ()), actual)

    def snapshot(self):
        f = self.f
        paths = (f.fx.db, f.fx.ledger, f.control, *f.fx.artifacts.iterdir(), *f.indexes.iterdir())
        return {path: path.read_bytes() for path in paths}, f.ledger.audit(), f.controller.notices()

    def test_recurrence_uses_two_complete_actual_failures_and_never_reconciles_or_dispatches(self):
        self.setup_joint()
        before = self.snapshot()
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("advisory solved")) as solve:
            receipt = self.read()
        solve.assert_not_called()
        self.assertEqual((receipt.state, receipt.review.state, receipt.recurrence),
                         ("CURRENT", "RECONSIDER", anomaly.VerifiedRecurrence(2, 2)), receipt)
        self.assertEqual(receipt.review.cut.pin, self.current["pin"])
        self.assertEqual([cause.kinds for cause in receipt.review.causes], [("ANOMALY",)])
        self.assertFalse(receipt.review.authorizes_adoption or receipt.review.authorizes_dispatch
                         or receipt.review.authorizes_release)
        # Reopening the actual service/read handle and replaying do not add
        # occurrences, persist a prompt, or promote any historical verdict.
        self.service = ConfigurationService.open(self.f.fx.db, self.f.fx.origin, expected_pin=self.current["pin"])
        self.assertEqual(self.read(), receipt)
        self.assert_unverified(self.read(policy={"threshold": 3}), "repeat_failure_threshold_not_proved")
        self.assert_unverified(self.read(policy={"threshold": True}), "repeat_failure_policy_unverified")
        self.assert_unverified(self.read(policy={"target": self.target | {"domain": "native"}}),
                               "repeat_failure_scope_unverified")
        self.assert_unverified(self.read(policy={"target": self.target | {"mode": "reset"}}),
                               "repeat_failure_scope_unverified")
        self.assert_unverified(self.read(policy={"objective_source": asdict(replace(
            self.basis.objective_source, revision="other-authorized-objective"))}), "repeat_failure_scope_unverified")
        self.assert_unverified(self.read(tick=30), "repeat_failure_policy_not_current")
        self.assert_unverified(self.read(clock="another-independent-clock"), "repeat_failure_policy_not_current")
        self.assert_unverified(self.read(archive=replace(self.archive, cut=replace(self.archive.cut,
                                        index_sha256="0" * 64))), "repeat_failure_archive_unverified")
        self.assert_unverified(anomaly.read_anomaly(self.service, authorize=lambda _: None),
                               "repeat_failure_authority_unavailable")

        def ambiguous(store):
            allowed = self.grant(store)
            raw = '{"threshold":3,' + allowed.policy_text[1:]
            return replace(allowed, policy_text=raw,
                           policy_source=replace(allowed.policy_source, sha256=sha256(raw.encode()).hexdigest()))

        self.assert_unverified(anomaly.read_anomaly(self.service, authorize=ambiguous),
                               "repeat_failure_policy_unverified")
        self.assertEqual(self.snapshot(), before)

    def test_same_cut_authority_revoked_or_expired_after_actual_p05_withholds_everything(self):
        self.setup_joint()
        before = self.snapshot()
        for terminal in ("revoke", "revoke-history-only", "expire", "backward"):
            calls = []
            def auth(store):
                calls.append(store)
                if len(calls) != 3:
                    return self.grant(store)
                if terminal == "revoke":
                    return None
                if terminal == "revoke-history-only":
                    return replace(self.grant(store), archive=None)  # Still current P04/P05.
                return self.grant(store, tick=30 if terminal == "expire" else 20)
            actual = anomaly.read_anomaly(self.service, authorize=auth)
            self.assertEqual(len(calls), 3)
            self.assertIs(calls[0], calls[2])
            self.assert_unverified(actual, "repeat_failure_authority_unavailable" if terminal.startswith("revoke")
                                   else "repeat_failure_policy_not_current")
        # Real P05 succeeded before an authorized original goes missing. The
        # last archive verification must not deliver that now-unproved view.
        old = self.originals[0].original
        original = self.f.fx.artifacts / (digest(old.job_id) + ".json")
        saved, actual_read = original.read_bytes(), p05.read
        def drop_after_p05(*args, **kwargs):
            current = actual_read(*args, **kwargs)
            self.assertEqual(current.state, "RECONSIDER")
            original.unlink()
            return current
        try:
            with patch.object(p05, "read", side_effect=drop_after_p05):
                self.assert_unverified(self.read(), "repeat_failure_archive_unverified")
        finally:
            if not original.exists():
                original.write_bytes(saved)
        self.assertEqual(self.snapshot(), before)

    def test_two_real_other_scopes_are_not_a_repeated_failure_of_one_object(self):
        self.setup_joint(rule_split=True)
        before = self.snapshot()
        self.assertEqual(tuple(item.original.object_id for item in self.originals), (CASE, CASE))
        self.assertNotEqual(self.originals[0].original.scope, self.originals[1].original.scope)
        self.assert_unverified(self.read(), "repeat_failure_threshold_not_proved")
        self.assert_unverified(self.read(), "repeat_failure_threshold_not_proved")
        self.assertEqual(self.snapshot(), before)
