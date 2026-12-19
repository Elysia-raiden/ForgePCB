"""Q66-B11: actual mode, pinmux and admission checks over independently fixed inputs."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, configuration_admission as admission, configuration_compare as comparison
from forgepcb import mode_lock_matrix as matrix, resource_conflicts as conflicts, resources, rules
from forgepcb.check_plan_delta import PlanInput
from forgepcb.events import Fact, Snapshot
from forgepcb.project import digest
from forgepcb.receipts import CheckResult
from forgepcb.source_checks import Source
from forgepcb.verification_queue import VerificationQueue
import test_configuration_compare as cfg
from test_resource_conflicts import inputs, reverse_keys


SUBJECT = matrix.Subject(cfg._PROJECT, cfg._REVISION, "operator-fixed-board", "pinmux")
WINDOW_SOURCE = Source("synthetic:independent-state-chart", "r1", digest("authorized transition chart"))
TARGET_NAMES = ("console", "sensor")


class Fixture:
    def __init__(self, *, sensor="I2C1"):
        self.spec, self.library = inputs()
        del self.spec["ports"]["debug"]
        self.spec["ports"]["sensor"]["instances"] = [sensor]
        self.spec["modes"] = {"run": ["console"], "reset": ["sensor"]}
        self.locks = tuple(
            conflicts.PortLock(port, instance, digest(self.spec),
                               Source(origin, "r1", digest((origin, instance, "confirmed by owner"))), locator)
            for port, instance, origin, locator in (
                ("console", "UART1", "synthetic:operator-serial-board", "controller/console"),
                ("sensor", sensor, "synthetic:operator-peripheral-module", "module/sensor"),
            )
        )
        self.authority = replace(cfg.authority(self.spec, self.library), user_locks=self.locks)
        self.baseline = comparison.Candidate("fixed", "USER", self.spec)
        alt = deepcopy(self.spec)
        alt["ports"]["console"]["instances"] = ["UART2"]
        self.alternative = comparison.Candidate("reassign-console", "MODEL", alt)
        # The proposed input is defined before any solver is invoked. Giving a
        # resource hypothetical and independently registering the plan do not
        # give a replacement for these original, independently held two locks.
        self.fixed_rules = (self.locks[0].instance, self.locks[1].instance)

    def window(self, name, phase, modes, relation="COEXIST"):
        return matrix.Declaration(SUBJECT, matrix.Window(name, phase, modes), relation, WINDOW_SOURCE)

    def windows(self, declarations, *, budget, granted_locks=None, subject=SUBJECT):
        offered = self.locks if granted_locks is None else granted_locks
        authority = matrix.Authority(
            SUBJECT, digest(self.spec), digest(self.library),
            tuple(matrix.WindowGrant(d.window, d.fingerprint) for d in declarations),
            tuple(matrix.LockGrant(lock.port, matrix.lock_fingerprint(SUBJECT, lock)) for lock in offered),
            budget,
        )
        return matrix.analyze(subject, self.spec, self.library, locks=self.locks,
                              declarations=declarations, authority=authority)

    def hypothetical(self, *, budget):
        options = (conflicts.AllowedChange(self.locks[0], "UART2"),
                   conflicts.AllowedChange(self.locks[1], "I2C2"))
        return conflicts.analyze(self.spec, self.library, locks=self.locks, allowed=options, budget=budget)

    def observations(self, cases):
        bindings, observed, trackers = [], [], []
        for candidate in cases:
            for mode in ("run", "reset"):
                # Independent fixture controller records an actual scope and
                # one synthetic geometry observation before giving any copies
                # to admission. These measurements are not mux assignments.
                sensor = candidate.candidate_id, mode, 140
                scope = Snapshot(cfg._PROJECT, cfg._REVISION, "native",
                                 (Fact("observed-trace", digest(sensor), ()),))
                view = rules.View(scope, mode, (rules.Subject("observed-trace", "signal", (),
                                                (rules.Fragment("whole", "inner", "top"),)),))
                catalog = (rules.Rule("trace-min", "1", "synthetic:independent-workmanship-policy",
                                      rules.Selector(roles=("signal",)), ("run", "reset"), "native",
                                      "width", "nm", rules.Interval(120, None), "actual-check", "1"),)
                compiled = rules.precheck(view, catalog)
                active, = compiled["activations"]
                grant = check_plan.ExecutionPreference(check_plan.activation_key(compiled, active, generation=7),
                            "AUTO", owner="trusted checker", priority=1, budget_micros=0, estimate_micros=0)
                source = PlanInput(view, catalog, compiled["catalog_hash"], 7, (grant,),
                                   budget=check_plan.DispatchBudget(1, 0), receipts=())
                proposal = check_plan.project(view, catalog, expected_catalog_hash=compiled["catalog_hash"],
                                             generation=7, preferences=(grant,), budget=source.budget,
                                             receipts=())
                request, = proposal["auto_candidates"]
                q = VerificationQueue(scope, mode, generation=7, namespace=candidate.candidate_id)
                item = q.request(request)
                running = q.claim()
                assert running.job_id == item.job_id
                measurement = CheckResult(scope.revision, *request.key, "COMPLETED",
                                          "PASS" if sensor[2] >= 120 else "FAIL",
                                          ("public-fixture observation: 140 nm",), input_hash=request.input_hash)
                assert q.finish(running.job_id, measurement) == "ACCEPTED"
                source = replace(source, receipts=(measurement,))
                slot = admission.Slot(candidate.candidate_id, mode, "native")
                bindings.append(admission.RuleBinding(slot, scope.project_id, scope.revision, 7,
                          digest(candidate.requirements), compiled["catalog_hash"], admission.plan_fingerprint(source),
                          (admission.receipt_fingerprint(measurement),)))
                observed.append(admission.Observation(slot, source))
                trackers.append((q, item.job_id))
        return tuple(bindings), tuple(observed), tuple(trackers)

    def review(self, cases, evidence, *, budget, authority=None, library=None):
        bindings, observed, _ = evidence
        return admission.review(cfg.limits(), self.library if library is None else library, cases, observed,
                                authority=self.authority if authority is None else authority,
                                rule_bindings=bindings, resource_budget=budget)


class AlternativeLockFlowTests(TestCase):
    def assert_read_only(self, review):
        self.assertTrue(all(review[k] is False for k in ("authorizes_execution", "authorizes_lock_change",
                                                        "authorizes_confirmation", "authorizes_dispatch")))

    def assert_plans_ready(self, row):
        self.assertEqual({r["mode"]: (r["state"], r["plan"]["upstream_gate"])
                          for r in row["verification_by_mode"]}, {"run": ("OBSERVED", "READY"),
                                                                "reset": ("OBSERVED", "READY")})

    def test_tight_budget_preserves_actual_collision_and_never_relabels_alternatives(self):
        fixture = Fixture()
        before = deepcopy((fixture.spec, fixture.library, fixture.locks, fixture.authority))
        overlap = fixture.window("a-overlap", "TRANSITION", ("run", "reset"))
        residual = fixture.window("b-steady", "STEADY", ("run",))
        modes = fixture.windows((residual, overlap), budget=2)
        conflict, unset = modes["rows"]
        self.assertEqual((modes["status"], modes["authorizes_write"], modes["firmware"]),
                         ("CONFLICT", False, "UNKNOWN"))
        self.assertEqual(conflict["window_id"], overlap.window.window_id)
        self.assertEqual(conflict["conflicts"], (dict(resource="pad", pad="20", ports=TARGET_NAMES),))
        self.assertEqual((unset["status"], unset["reason"]), ("UNKNOWN", "not_evaluated_budget"))
        self.assertEqual(modes["budget"], dict(limit=2, completed_attempts=2, accounted_attempt_budget=2,
                                              exhausted=True))

        with patch.object(resources, "solve", wraps=resources.solve) as solve:
            hypothesis = fixture.hypothetical(budget=3)
        self.assertEqual([call.kwargs["budget"] for call in solve.call_args_list], [3, 1])
        self.assertEqual(hypothesis["status"], "FAIL")
        verified, = hypothesis["conflicts"]
        self.assertEqual(verified["pad"], "20")
        self.assertEqual([side["port"] for side in verified["sides"]], list(TARGET_NAMES))
        self.assertNotEqual(verified["sides"][0]["lock_evidence"], verified["sides"][1]["lock_evidence"])
        self.assertEqual(hypothesis["budget"], dict(limit=3, completed_attempts=2,
                         accounted_attempt_budget=3, exhausted=True))
        self.assertEqual([(a["status"], a["reason"]) for a in hypothesis["alternatives"]],
                         [("UNKNOWN", "search_budget"), ("UNKNOWN", "not_evaluated_budget")])
        self.assertEqual(hypothesis["alternatives_status"], "UNKNOWN")

        fixed = (fixture.baseline,)
        evidence = fixture.observations(fixed)
        before_queue = tuple((q.get(j), q.snapshot, q.generation, q.notifications, q.archive)
                             for q, j in evidence[2])
        with patch.object(conflicts, "analyze", wraps=conflicts.analyze) as analyze:
            compared = fixture.review(fixed, evidence, budget=2)
        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(analyze.call_args.kwargs, {"locks": fixture.locks, "budget": 2})
        fixed_row, = compared["candidates"]
        self.assertEqual(fixed_row["resource"]["analysis"]["conflicts"], hypothesis["conflicts"])
        self.assertEqual((fixed_row["status"], fixed_row["review_state"]), ("BLOCKED", "BLOCKED"))
        self.assert_plans_ready(fixed_row)
        self.assert_read_only(compared)
        # If the authorized allowance cannot finish even the first witness,
        # neither a distinct call's result nor READY software checks prove it.
        too_soon = fixture.windows((overlap,), budget=1)
        self.assertEqual((too_soon["status"], too_soon["rows"][0]["reason"]), ("UNKNOWN", "search_budget"))
        self.assertEqual(too_soon["rows"][0]["conflicts"], ())
        unmeasured, = fixture.review(fixed, evidence, budget=1)["candidates"]
        self.assertEqual((unmeasured["review_state"], unmeasured["resource"]["reason"]),
                         ("UNKNOWN", "search_budget"))
        self.assert_plans_ready(unmeasured)
        self.assertEqual(tuple((q.get(j), q.snapshot, q.generation, q.notifications, q.archive)
                               for q, j in evidence[2]), before_queue)
        self.assertEqual((fixture.spec, fixture.library, fixture.locks, fixture.authority), before)

    def test_true_alternative_pass_and_fully_ready_scopes_do_not_override_operator_lock(self):
        fixture = Fixture()
        fixed, alt = fixture.baseline, fixture.alternative
        # The verified candidate is still only a hypothetical. Compare its
        # exact hash with the independent inputs before consuming either draft.
        result = fixture.hypothetical(budget=6)
        self.assertEqual((result["status"], result["alternatives_status"]), ("FAIL", "COMPLETE"))
        first, second = result["alternatives"]
        self.assertEqual((first["status"], second["status"], first["requirements"]),
                         ("PASS", "PASS", digest(alt.requirements)))
        self.assertEqual(first["report"]["assignments"]["console"]["instance"], "UART2")
        self.assertEqual(first["report"]["assignments"]["sensor"]["instance"], "I2C1")
        # Register plan evidence and keep the two original lock sources; no
        # new grant changes either port. The production admission must not
        # reach the solver on the changed user-locked proposal.
        evidence = fixture.observations((fixed, alt))
        auth = replace(fixture.authority, cases=(cfg.register(alt.requirements, fixture.authority),))
        with patch.object(resources, "solve", wraps=resources.solve) as solver:
            reviewed = fixture.review((alt, fixed), evidence, authority=auth, budget=2)
        changed, original = reviewed["candidates"]
        self.assertEqual(solver.call_count, 1)
        self.assertEqual(solver.call_args.args[0], fixed.requirements)
        self.assertEqual(changed["resource"], dict(status="REJECT", reason="user_lock_violation",
            lock_changes=(dict(reason="locked_instance_changed", port="console"),), analysis=None))
        self.assertEqual((changed["review_state"], original["review_state"]), ("BLOCKED", "BLOCKED"))
        self.assertEqual(original["resource"]["reason"], "locked_pad_contention")
        self.assert_plans_ready(changed)
        self.assert_plans_ready(original)
        self.assertNotEqual(changed["requirements_sha256"], original["requirements_sha256"])
        self.assert_read_only(reviewed)
        self.assertEqual(fixture.fixed_rules, ("UART1", "I2C1"))
        self.assertEqual([fixture.spec["ports"][p]["instances"][0] for p in TARGET_NAMES], list(fixture.fixed_rules))

    def test_normal_disjoint_lock_configuration_and_exact_evidence_boundaries(self):
        fixture = Fixture(sensor="I2C2")
        fixed = (fixture.baseline,)
        evidence = fixture.observations(fixed)
        overlap = fixture.window("transition", "TRANSITION", ("run", "reset"))
        matrix_normal = fixture.windows((overlap,), budget=2)
        self.assertEqual((matrix_normal["status"], matrix_normal["rows"][0]["conflicts"]),
                         ("FEASIBLE_IN_SCOPE", ()))
        self.assertEqual(conflicts.analyze(fixture.spec, fixture.library, locks=fixture.locks, budget=2)["status"], "PASS")
        approved = fixture.review(fixed, evidence, budget=2)
        candidate, = approved["candidates"]
        self.assertEqual((candidate["resource"]["status"], candidate["review_state"]),
                         ("PASS", "REVIEWABLE_IN_SCOPE"))
        self.assert_plans_ready(candidate)
        self.assert_read_only(approved)
        reshuffled = (comparison.Candidate("fixed", "USER", reverse_keys(fixture.spec)),)
        self.assertEqual(fixture.review(reshuffled, (evidence[0][::-1], evidence[1][::-1], evidence[2]),
                                        budget=2, library=reverse_keys(fixture.library)), approved)

        no_window = fixture.windows((overlap,), budget=2, subject=replace(SUBJECT, revision="wrong"))
        self.assertEqual((no_window["status"], no_window["rows"]), ("UNKNOWN", ()))
        no_authorized_peer = fixture.windows((overlap,), budget=2, granted_locks=fixture.locks[:1])
        self.assertEqual(no_authorized_peer["status"], "UNKNOWN")
        self.assertEqual(no_authorized_peer["rows"][0]["conflicts"], ())
        self.assertEqual(conflicts.analyze(fixture.spec, fixture.library, locks=fixture.locks[:1],
                                           budget=2)["reason"], "missing_lock_evidence")
        mismatched = ((replace(evidence[0][0], revision="wrong"), evidence[0][1]), *evidence[1:])
        wrong, = fixture.review(fixed, mismatched, budget=2)["candidates"]
        self.assertEqual(wrong["review_state"], "UNKNOWN")
        self.assertIn("registry_boundary_mismatch", {r["reason"] for r in wrong["verification_by_mode"]})

        # Reusing the display identity and real prior receipt cannot authorize
        # new bytes for a proposal that still otherwise respects the user locks.
        reconfigured = deepcopy(fixture.spec)
        reconfigured["port_priority"] = ["sensor", "console"]
        other = replace(fixture.baseline, requirements=reconfigured)
        approved_locks = replace(fixture.authority, cases=(cfg.register(reconfigured, fixture.authority),))
        borrowed, = fixture.review((other,), evidence, budget=2, authority=approved_locks)["candidates"]
        self.assertEqual((borrowed["resource"]["status"], borrowed["review_state"]), ("PASS", "UNKNOWN"))
        self.assertEqual({r["reason"] for r in borrowed["verification_by_mode"]}, {"candidate_binding_mismatch"})
        swapped = (evidence[0], (replace(evidence[1][0], source=evidence[1][1].source), evidence[1][1]),
                   evidence[2])
        out_of_mode, = fixture.review(fixed, swapped, budget=2)["candidates"]
        self.assertEqual({r["mode"]: r["reason"] for r in out_of_mode["verification_by_mode"]},
                         {"run": "plan_scope_mismatch", "reset": None})
        self.assertEqual(out_of_mode["review_state"], "UNKNOWN")

    def test_verified_exclusion_is_not_a_write_grant_or_a_firmware_handover(self):
        fixture = Fixture()
        alone = fixture.window("run-alone", "STEADY", ("run",))
        exclusive = fixture.window("steady-exclusion", "STEADY", ("run", "reset"), "EXCLUSIVE")
        observed = fixture.windows((exclusive, alone), budget=1)
        states = {row["window_id"]: row["status"] for row in observed["rows"]}
        self.assertEqual(states, {"run-alone": "FEASIBLE_IN_SCOPE", "steady-exclusion": "NOT_COEXISTING"})
        self.assertEqual(observed["budget"]["completed_attempts"], 1)
        self.assertFalse(observed["authorizes_write"])
        self.assertEqual(observed["firmware"], "UNKNOWN")
        # The configuration gate has no scheduler proof parameter. Its single
        # locked pin assignment remains rejected; this is not a proof of a
        # reachable overlap for the exclusive steady window.
        fixed = (fixture.baseline,)
        admission_row, = fixture.review(fixed, fixture.observations(fixed), budget=2)["candidates"]
        self.assertEqual(admission_row["resource"]["reason"], "locked_pad_contention")
        self.assertEqual(admission_row["review_state"], "BLOCKED")
