"""P01/Z02 real compare, planner and scoped receipts; public synthetic inputs only."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary, check_plan, configuration_admission as admission
from forgepcb import configuration_compare as comparison, context_ledger, resources, rules, verification_queue as queue
from forgepcb.check_plan_delta import PlanInput
from forgepcb.events import Fact, Snapshot
from forgepcb.project import digest
from test_check_plan import receipt
import test_configuration_compare as cfg
from test_resource_conflicts import inputs, reverse_keys


def source(mode, *, domain="native", generation=7, hard="AUTO", optional="DISABLED"):
    facts = Snapshot(cfg._PROJECT, cfg._REVISION, domain, (Fact("stable-measure-point", "observed-value", ()),))
    view = rules.View(facts, mode, (rules.Subject(
        "stable-measure-point", "signal", (), (rules.Fragment("whole", "interior", "top"),)),))
    required = rules.Rule("width", "r1", "trusted:rules", rules.Selector(roles=("signal",)),
                          ("run", "reset"), domain, "width", "nm", rules.Interval(120, None),
                          "native-measure", "1")
    optional_rule = replace(required, rule_id="advisory", validator="measure-advisory", hard=False)
    catalog = (required, optional_rule)
    compiled = rules.precheck(view, catalog)
    prefs = tuple(check_plan.ExecutionPreference(
        check_plan.activation_key(compiled, row, generation=generation),
        hard if row["hard"] else optional, owner="explicit-checker", priority=5,
        budget_micros=11, estimate_micros=7) for row in compiled["activations"])
    return PlanInput(view, catalog, compiled["catalog_hash"], generation, prefs,
                     budget=check_plan.DispatchBudget(1, 11), receipts=())


def independently_register(case, data):
    """Synthetic trusted issuer; not used by the implementation under test."""
    facts = data.view.facts
    slot = admission.Slot(case.candidate_id, data.view.mode, facts.snapshot_kind)
    sealed = None if data.receipts is None else tuple(admission.receipt_fingerprint(r) for r in data.receipts)
    return (admission.RuleBinding(slot, facts.project_id, facts.revision, data.generation,
                                  digest(case.requirements), data.expected_catalog_hash,
                                  admission.plan_fingerprint(data), sealed),
            admission.Observation(slot, data))


def measured(data, *, verdict="PASS", origin="independent:measurement"):
    act, = [row for row in rules.precheck(data.view, data.catalog)["activations"] if row["hard"]]
    return replace(receipt(act, revision=data.view.facts.revision, verdict=verdict), evidence=(origin,))


def scope(row, mode="run", domain="native"):
    matched, = [entry for entry in row["verification_by_mode"] if (entry["mode"], entry["domain"]) == (mode, domain)]
    return matched


class ConfigurationAdmissionTests(TestCase):
    def setUp(self):
        self.spec, self.library = inputs()
        self.spec["ports"]["sensor"]["instances"] = ["I2C2"]
        self.auth = cfg.authority(self.spec, self.library)
        self.case = comparison.Candidate("operator-draft", "USER", self.spec)
        self.run = source("run")
        self.reset = source("reset")

    def review(self, pairs, *, candidates=None, authority=None, policy=None, budget=100):
        bindings, observations = zip(*pairs) if pairs else ((), ())
        return admission.review(cfg.limits() if policy is None else policy, self.library,
                                (self.case,) if candidates is None else candidates, observations,
                                authority=self.auth if authority is None else authority,
                                rule_bindings=bindings, resource_budget=budget)

    def test_user_model_mixed_get_identical_facts_without_selection_or_dispatch(self):
        candidates = (self.case, comparison.Candidate("generated", "MODEL", reverse_keys(self.spec)),
                      comparison.Candidate("mixed", "MIXED", deepcopy(self.spec)))
        initial = deepcopy(self.spec), deepcopy(self.library)
        pairs = tuple(independently_register(case, data) for case in candidates for data in (self.run, self.reset))
        with (patch.object(comparison, "compare", wraps=comparison.compare) as compare,
              patch.object(resources, "solve", wraps=resources.solve) as solve,
              patch.object(check_plan, "project", wraps=check_plan.project) as project,
              patch.object(rules, "stage_full", wraps=rules.stage_full) as stage,
              patch.object(queue.VerificationQueue, "request", side_effect=AssertionError("read only")),
              patch.object(queue.VerificationQueue, "claim", side_effect=AssertionError("read only")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("read only"))):
            result = self.review(pairs[::-1], candidates=candidates)
        self.assertEqual((compare.call_count, solve.call_count, project.call_count, stage.call_count), (1, 3, 6, 6))
        self.assertEqual(initial, (self.spec, self.library))
        rows = result["candidates"]
        describe = lambda row: {k: v for k, v in row.items() if k not in ("candidate_id", "author")}
        self.assertEqual([describe(row) for row in rows], [describe(rows[0])] * 3)
        self.assertEqual([row["candidate_id"] for row in rows], [item.candidate_id for item in candidates])
        self.assertEqual(rows[0]["resource"]["status"], "PASS")
        self.assertEqual(rows[0]["review_state"], "PENDING")
        self.assertEqual(rows[0]["status"], "FEASIBLE_IN_SCOPE")
        self.assertFalse(result["authorizes_execution"] or result["authorizes_confirmation"] or result["authorizes_dispatch"])
        for mode in ("run", "reset"):
            plan = scope(rows[0], mode)["plan"]
            self.assertEqual(plan["upstream_gate"], "BLOCKED")
            self.assertEqual([g["reason"] for g in plan["coverage_gaps"]], ["missing_receipt"])
            req, = plan["auto_candidates"]
            self.assertEqual((req.binding.snapshot, req.binding.generation), (self.run.view.facts, 7))
            self.assertEqual(plan["budget"]["candidate_estimate_micros"], 7)

    def test_receipt_must_be_independently_bound_to_exact_candidate_and_generation(self):
        variant = deepcopy(self.spec)
        variant["port_priority"] = ["debug", "console", "sensor"]
        second = comparison.Candidate("second-draft", "MODEL", variant)
        authorized = replace(self.auth, cases=(cfg.register(variant, self.auth),))

        # Take A's actual checker result through actual claim/finish. The same
        # raw result also matches B's rule scope/hash/revision; only the binding
        # to the actual draft and generation stops B from laundering that PASS.
        local = queue.VerificationQueue(self.run.view.facts, "run", generation=self.run.generation)
        preview = check_plan.project(self.run.view, self.run.catalog,
                                     expected_catalog_hash=self.run.expected_catalog_hash,
                                     generation=self.run.generation, preferences=self.run.preferences,
                                     budget=self.run.budget, receipts=())
        req, = preview["auto_candidates"]
        local.request(req)
        running = local.claim()
        result_a = measured(self.run, origin="a-exact-private-anchor")
        self.assertEqual(local.finish(running.job_id, result_a), "ACCEPTED")
        # The raw CheckResult does not independently prove whose run it was.
        proofless = check_plan.project(self.run.view, self.run.catalog,
                                        expected_catalog_hash=self.run.expected_catalog_hash,
                                        generation=self.run.generation + 1, receipts=(result_a,))
        self.assertEqual(proofless["upstream_gate"], "READY")
        fresh_b = source("run", generation=self.run.generation + 1)
        bind_b, b_view = independently_register(second, fresh_b)
        a, b = self.review((
            independently_register(self.case, replace(self.run, receipts=(result_a,))),
            independently_register(self.case, replace(self.reset, receipts=(measured(self.reset),))),
            (bind_b, replace(b_view, source=replace(fresh_b, receipts=(result_a,)))),
            independently_register(second, replace(self.reset, receipts=(measured(self.reset),))),
        ), candidates=(self.case, second), authority=authorized)["candidates"]
        self.assertEqual(a["review_state"], "REVIEWABLE_IN_SCOPE")
        self.assertEqual(scope(a)["plan"]["upstream_gate"], "READY")
        self.assertEqual(scope(b)["reason"], "receipt_scope_unverified")
        self.assertEqual(scope(b)["plan"]["upstream_gate"], "BLOCKED")
        self.assertEqual([g["reason"] for g in scope(b)["plan"]["coverage_gaps"]], ["missing_receipt"])
        self.assertEqual(b["review_state"], "UNKNOWN")
        self.assertNotIn(result_a.evidence[0], repr(b))
        authorized_b = replace(fresh_b, receipts=(measured(fresh_b, origin="actual B after claim"),))
        good_b, = self.review((independently_register(second, authorized_b),
                               independently_register(second, replace(self.reset, receipts=(measured(self.reset),)))),
                              candidates=(second,), authority=authorized)["candidates"]
        self.assertEqual(good_b["review_state"], "REVIEWABLE_IN_SCOPE")

    def test_scope_and_catalog_tampering_do_not_enter_the_real_planner(self):
        pinned, observed = independently_register(self.case, self.run)
        other = independently_register(self.case, self.reset)
        wrong_facts = lambda **changes: replace(self.run, view=replace(
            self.run.view, facts=replace(self.run.view.facts, **changes)))
        changed_pieces = replace(self.run.view, subjects=(replace(
            self.run.view.subjects[0], fragments=(rules.Fragment("whole", "interior", "bottom"),)),))
        self.assertEqual(changed_pieces.facts.fingerprint, self.run.view.facts.fingerprint)
        another_rule = replace(self.run.catalog[0], interval=rules.Interval(131, None))
        for item, expected in (
            (replace(self.run, generation=6), "plan_generation_mismatch"),
            (wrong_facts(project_id="another engineering project"), "plan_scope_mismatch"),
            (wrong_facts(revision="old-version"), "plan_scope_mismatch"),
            (wrong_facts(snapshot_kind="logical"), "plan_scope_mismatch"),
            (replace(self.run, view=replace(self.run.view, mode="reset")), "plan_scope_mismatch"),
            (replace(self.run, expected_catalog_hash="0" * 64), "catalog_binding_mismatch"),
            (replace(self.run, catalog=(another_rule, self.run.catalog[1])), "plan_fingerprint_mismatch"),
            (replace(self.run, view=changed_pieces), "plan_fingerprint_mismatch"),
            (replace(self.run, budget=check_plan.DispatchBudget(9, 99)), "plan_fingerprint_mismatch"),
        ):
            with self.subTest(expected=expected):
                with patch.object(check_plan, "project", wraps=check_plan.project) as project:
                    row, = self.review(((pinned, replace(observed, source=item)), other))["candidates"]
                self.assertEqual(project.call_count, 1)
                self.assertEqual(scope(row)["reason"], expected)
                self.assertIsNone(scope(row)["plan"])
                self.assertIsNotNone(scope(row, "reset")["plan"])
                self.assertEqual(row["review_state"], "UNKNOWN")

        # Even a caller-pinned View may carry the wrong catalog; the actual
        # planner must compare the real compiled hash, not just two labels.
        wrong = replace(self.run, catalog=(another_rule, self.run.catalog[1]))
        row, = self.review((independently_register(self.case, wrong), other))["candidates"]
        self.assertEqual(scope(row)["reason"], "plan_projection_unverified")

    def test_old_exact_preferences_and_manual_trigger_are_not_current_settings(self):
        prior = source("run", generation=6, hard="MANUAL")
        trigger, = [p.target for p in prior.preferences if p.execution == "MANUAL"]
        now = replace(self.run, preferences=prior.preferences, triggered=(trigger,),
                      receipts=(measured(self.run),))
        row, = self.review((independently_register(self.case, now),
                            independently_register(self.case, replace(
                                self.reset, receipts=(measured(self.reset),)))))["candidates"]
        scope_now = scope(row)
        self.assertEqual(scope_now["reason"], "execution_scope_unverified")
        self.assertEqual(scope_now["plan"]["unused_triggers"], (trigger,))
        self.assertEqual(scope_now["plan"]["upstream_gate"], "READY")  # independently verified current evidence
        self.assertEqual(scope_now["plan"]["manual_candidates"], ())
        self.assertEqual(row["review_state"], "UNKNOWN")

    def test_candidate_requirements_are_not_matched_by_label(self):
        bound, observed = independently_register(self.case, self.run)
        changed = deepcopy(self.spec)
        changed["port_priority"] = ["debug", "console", "sensor"]
        same_id = replace(self.case, requirements=changed)
        auth = replace(self.auth, cases=(cfg.register(changed, self.auth),))
        row, = self.review(((bound, observed),), candidates=(same_id,), authority=auth)["candidates"]
        self.assertEqual(row["resource"]["status"], "PASS")
        self.assertEqual(scope(row)["reason"], "candidate_binding_mismatch")
        self.assertEqual(row["review_state"], "UNKNOWN")

    def test_missing_mode_missing_registration_and_ambiguous_observation_are_visible(self):
        bound, observed = independently_register(self.case, self.run)
        row, = self.review(((bound, observed),))["candidates"]
        reset, = [entry for entry in row["verification_by_mode"] if entry["mode"] == "reset"]
        self.assertEqual(reset["reason"], "rule_scope_not_registered")

        result = admission.review(cfg.limits(), self.library, (self.case,), (observed, observed),
                                  authority=self.auth, rule_bindings=(bound,))
        self.assertEqual(scope(result["candidates"][0])["reason"], "ambiguous_plan_observation")
        with self.assertRaises(ValueError):
            admission.review(cfg.limits(), self.library, (self.case,), (),
                             authority=self.auth, rule_bindings=(bound, bound))

        only_run = deepcopy(self.spec)
        del only_run["modes"]["reset"]
        edited = replace(self.case, requirements=only_run)
        auth = replace(self.auth, cases=(cfg.register(only_run, self.auth),))
        pairs = tuple(independently_register(edited, data) for data in (self.run, self.reset))
        with patch.object(check_plan, "project", wraps=check_plan.project) as project:
            row, = self.review(pairs, candidates=(edited,), authority=auth)["candidates"]
        self.assertEqual(project.call_count, 1)
        self.assertEqual(row["resource"]["status"], "PASS")
        reset, = [entry for entry in row["verification_by_mode"] if entry["mode"] == "reset"]
        self.assertEqual(reset["reason"], "required_mode_not_in_candidate")
        self.assertIsNone(reset["plan"])
        self.assertEqual(row["review_state"], "UNKNOWN")

    def test_lock_failure_and_boundary_hold_are_not_hidden_by_ready_software_checks(self):
        run = replace(self.run, receipts=(measured(self.run),))
        reset = replace(self.reset, receipts=(measured(self.reset),))
        changed = deepcopy(self.spec)
        changed["ports"]["console"]["instances"] = ["UART2"]
        locked = comparison.Candidate("ignore-serial-lock", "USER", changed)
        auth = replace(self.auth, cases=(cfg.register(changed, self.auth),))
        pairs = tuple(independently_register(locked, data) for data in (run, reset))
        row, = self.review(pairs, candidates=(locked,), authority=auth)["candidates"]
        self.assertEqual(scope(row)["plan"]["upstream_gate"], "READY")
        self.assertEqual(row["resource"]["reason"], "user_lock_violation")
        self.assertEqual(row["review_state"], "BLOCKED")

        policy = boundary.Boundary(cfg._PROJECT, cfg._REVISION, (
            cfg.fact("protection", "exposure:J1", "internal", modes=("run",)),
            cfg.fact("protection", "exposure:J1", "external", modes=("reset",)),
            cfg.fact("mechanical", "envelope:place-X", "confirmed fit"),
        ))
        pairs = tuple(independently_register(self.case, data) for data in (run, reset))
        held, = self.review(pairs, policy=policy)["candidates"]
        self.assertEqual(held["resource"]["status"], "PASS")
        self.assertEqual(cfg.modes(held)["reset"]["status"], "HOLD")
        self.assertEqual(scope(held, "reset")["plan"]["upstream_gate"], "READY")
        self.assertEqual(held["review_state"], "PENDING")
        unverified, = self.review(pairs, budget=0)["candidates"]
        self.assertEqual(unverified["resource"]["reason"], "search_budget")
        self.assertEqual(scope(unverified, "run")["plan"]["upstream_gate"], "READY")
        self.assertEqual(unverified["review_state"], "UNKNOWN")

    def test_disabled_optional_costs_zero_and_running_work_is_untouched(self):
        ready = check_plan.project(self.run.view, self.run.catalog,
                                   expected_catalog_hash=self.run.expected_catalog_hash,
                                   generation=self.run.generation, preferences=self.run.preferences,
                                   budget=self.run.budget, receipts=())
        req, = ready["auto_candidates"]
        active = queue.VerificationQueue(self.run.view.facts, "run", generation=self.run.generation)
        active.request(req)
        running = active.claim()
        off = source("run", hard="DISABLED", optional="DISABLED")
        with (patch.object(queue.VerificationQueue, "request", side_effect=AssertionError("not a dispatch")),
              patch.object(queue.VerificationQueue, "finish", side_effect=AssertionError("no completion")),
              patch.object(queue, "from_activation", wraps=queue.from_activation) as describe):
            row, = self.review((independently_register(self.case, off),
                                independently_register(self.case, replace(
                                    self.reset, receipts=(measured(self.reset),)))))["candidates"]
        describe.assert_not_called()
        plan = scope(row)["plan"]
        self.assertEqual((plan["auto_candidates"], plan["manual_candidates"]), ((), ()))
        self.assertEqual((plan["budget"]["candidate_calls"], plan["budget"]["candidate_estimate_micros"]),
                         (0, 0))
        self.assertEqual([gap["rule_id"] for gap in plan["coverage_gaps"]], ["width"])
        self.assertEqual(plan["upstream_gate"], "BLOCKED")
        self.assertEqual(active.latest(req.key), running)
        self.assertEqual(running.state, "RUNNING")

    def test_registered_adverse_receipt_is_not_suppressed_by_unbound_extra_result(self):
        legitimate = measured(self.run, verdict="FAIL", origin="approved negative measurement")
        plan = replace(self.run, receipts=(legitimate,))
        binding, seen = independently_register(self.case, plan)
        extra = measured(self.run, verdict="PASS", origin="not approved for this candidate")
        inserted = replace(seen, source=replace(plan, receipts=(extra, legitimate)))
        candidate, = self.review(((binding, inserted), independently_register(
            self.case, replace(self.reset, receipts=(measured(self.reset),)))))["candidates"]
        verification = scope(candidate)
        self.assertEqual(verification["reason"], "receipt_scope_unverified")
        self.assertEqual([gap["reason"] for gap in verification["plan"]["coverage_gaps"]], ["receipt_fail"])
        self.assertEqual(candidate["review_state"], "BLOCKED")
        self.assertNotIn(extra.evidence[0], repr(candidate))
        itself_duplicate = replace(seen, source=replace(plan, receipts=(legitimate, legitimate)))
        duplicate, = self.review(((binding, itself_duplicate),))["candidates"]
        self.assertEqual([gap["reason"] for gap in scope(duplicate)["plan"]["coverage_gaps"]],
                         ["ambiguous_receipt"])

    def test_each_mode_can_have_independent_domains_without_claiming_complete_engineering(self):
        logic = source("run", domain="logical", generation=3)
        sources = (self.run, self.reset, logic)
        approved = [replace(data, receipts=(measured(data),)) for data in sources]
        pairs = tuple(independently_register(self.case, data) for data in approved)
        row, = self.review(pairs)["candidates"]
        self.assertEqual(scope(row, domain="logical")["generation"], 3)
        self.assertEqual(scope(row, domain="native")["generation"], 7)
        self.assertEqual(row["review_state"], "REVIEWABLE_IN_SCOPE")
        bindings, observations = zip(*pairs)
        result = admission.review(cfg.limits(), self.library, (self.case,), observations[:-1],
                                  authority=self.auth, rule_bindings=bindings)
        row, = result["candidates"]
        self.assertEqual(scope(row, domain="logical")["reason"], "plan_observation_missing")
        self.assertEqual(scope(row)["plan"]["upstream_gate"], "READY")
        self.assertEqual(row["review_state"], "UNKNOWN")
