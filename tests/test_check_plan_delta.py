"""真实已发布 CHECK-PLAN 投影与实际队列的公开合成对照。"""
from dataclasses import replace
from json import dumps
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, check_plan_delta as delta, context_ledger, rules, verification_queue as queue
from forgepcb.events import EngineeringEvent, Fact
from test_check_plan import keys, preference, receipt, rule, view


def source(board, catalog, *, modes, generation=1, budget=check_plan.DispatchBudget(4, 40),
           receipts=(), triggers=()):
    approved = rules.precheck(board, catalog)
    targets = keys(approved, generation=generation)
    config = tuple(preference(targets[item], execution, **specific)
                   for item, execution, specific in modes)
    return delta.PlanInput(board, catalog, approved["catalog_hash"], generation, config,
                           tuple(targets[item] for item in triggers), budget, receipts=receipts)


def project(inp):
    return check_plan.project(inp.view, inp.catalog, expected_catalog_hash=inp.expected_catalog_hash,
                              generation=inp.generation, preferences=inp.preferences,
                              triggered=inp.triggered, budget=inp.budget, receipts=inp.receipts)


def key_of(inp, name, object_id):
    target = keys(rules.precheck(inp.view, inp.catalog), generation=inp.generation)[name, object_id]
    return target.check_id, target.scope


def queue_for(inp):
    return queue.VerificationQueue(inp.view.facts, "independent:runtime-scene", generation=inp.generation)


class CheckPlanDeltaTests(TestCase):
    def setUp(self):
        self.board = view()
        self.hard = rule()
        self.soft = rule("advisory", hard=False, selector=rules.Selector(objects=("b",)))
        self.catalog = (self.hard, self.soft)

    def test_disabled_optional_and_hard_new_due_pending_and_cost_use_actual_previews(self):
        before = source(self.board, self.catalog, modes=(
            (("width", "a"), "AUTO", {"estimate_micros": 10}),
            (("width", "b"), "MANUAL", {}),
            (("advisory", "b"), "AUTO", {"estimate_micros": 8})))
        added = rule("return-check", selector=rules.Selector(objects=("b",)))
        after = source(self.board, (*self.catalog, added), budget=check_plan.DispatchBudget(2, 12), modes=(
            (("width", "a"), "DISABLED", {}), (("width", "b"), "MANUAL", {}),
            (("advisory", "b"), "DISABLED", {}), (("return-check", "b"), "AUTO", {"estimate_micros": 5})))
        running_queue = queue_for(before)
        qstate = (running_queue.snapshot, running_queue.generation, running_queue.notifications, running_queue.archive)
        with (patch.object(check_plan, "project", wraps=check_plan.project) as underlying,
              patch.object(queue.VerificationQueue, "request", autospec=True) as request,
              patch.object(queue.VerificationQueue, "claim", autospec=True) as claim,
              patch.object(queue.VerificationQueue, "cancel", autospec=True) as cancel,
              patch.object(context_ledger.Ledger, "_reserve", autospec=True) as reserve):
            result = delta.preview(before, after, observed_queue=running_queue)
            self.assertEqual(underlying.call_count, 2)
            request.assert_not_called()
            claim.assert_not_called()
            cancel.assert_not_called()
            reserve.assert_not_called()
        self.assertEqual(qstate, (running_queue.snapshot, running_queue.generation,
                                  running_queue.notifications, running_queue.archive))
        a = key_of(before, "width", "a")
        b = key_of(before, "width", "b")
        advisory = key_of(before, "advisory", "b")
        current = key_of(after, "return-check", "b")
        self.assertEqual({(row["check"], row["reason"], row["policy_stopped"], row["was_candidate"])
                          for row in result["stopped_automatic"]},
                         {(a, "disabled", True, True), (advisory, "disabled", True, True)})
        self.assertEqual([row["check"] for row in result["new_obligations"]], [current])
        self.assertEqual(result["withdrawn_obligations"], ())
        self.assertEqual({row["check"] for row in result["still_missing_required"]}, {a, b})
        self.assertEqual({row["after"]["reason"] for row in result["still_missing_required"]}, {"missing_receipt"})
        self.assertEqual([row["check"] for row in result["new_missing_required"]], [current])
        self.assertEqual([(p["check"], p["previously_pending"], p["reason"]) for p in result["manual_pending"]],
                         [(b, True, "manual_trigger_required")])
        self.assertEqual({row["check"]: row["change"] for row in result["candidate_changes"]},
                         {a: "removed", advisory: "removed", current: "added"})
        self.assertEqual(result["budget"]["delta"], dict(max_calls=-2, max_cost_micros=-28,
                                                        candidate_calls=-1, candidate_estimate_micros=-13))
        self.assertTrue(result["budget"]["estimate_only"])
        self.assertEqual((result["before"]["gate"], result["after"]["gate"]), ("BLOCKED", "BLOCKED"))
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["authorizes_write"])
        self.assertFalse(result["runtime_action_performed"])

    def test_actual_running_old_generation_is_observed_not_cancelled_or_carried_over(self):
        modes = ((("width", "a"), "AUTO", {}),)
        before = source(self.board, self.catalog, modes=modes)
        after = source(self.board, self.catalog, modes=modes, generation=2)
        q = queue_for(before)
        req, = project(before)["auto_candidates"]
        q.request(req)
        running = q.claim()
        result = delta.preview(before, after, observed_queue=q)
        self.assertEqual(result["queue_observation"], "OBSERVED_BASE")
        self.assertEqual(result["running_observations"], (dict(
            check=req.key, job_id=running.job_id, observed_state="RUNNING",
            generation=1, requires_runtime_reconciliation=True),))
        candidate, = result["candidate_changes"]
        self.assertEqual(candidate["change"], "rebound")
        self.assertEqual((candidate["before"]["generation"], candidate["after"]["generation"]), (1, 2))
        self.assertEqual(candidate["before"]["input_hash"], candidate["after"]["input_hash"])
        self.assertEqual((result["new_obligations"], result["stopped_automatic"]), ((), ()))
        self.assertFalse(result["runtime_action_performed"])
        self.assertEqual(q.get(running.job_id), running)
        self.assertEqual(q.generation, 1)

        disabled = source(self.board, self.catalog, generation=2, modes=((("width", "a"), "DISABLED", {}),))
        stopped = delta.preview(before, disabled, observed_queue=q)
        self.assertEqual(stopped["stopped_automatic"][0]["reason"], "disabled")
        self.assertEqual(stopped["running_observations"], result["running_observations"])
        self.assertEqual(q.get(running.job_id).state, "RUNNING")
        # Only the actual caller's operation changes the queue generation; an older projection can't observe it.
        q.refresh_generation(2)
        unverified = delta.preview(before, after, observed_queue=q)
        self.assertEqual((unverified["queue_observation"], unverified["running_observations"]),
                         ("UNVERIFIED_BASE_BINDING", ()))
        unobserved = delta.preview(before, after)
        self.assertEqual((unobserved["queue_observation"], unobserved["running_observations"]),
                         ("NOT_OBSERVED", ()))

    def test_consumed_manual_trigger_preserves_real_live_request_without_synthetic_dispatch(self):
        mode = ((("width", "a"), "MANUAL", {"estimate_micros": 9}),)
        triggered = source(self.board, self.catalog, modes=mode, triggers=(("width", "a"),))
        request, = project(triggered)["manual_candidates"]
        before = replace(triggered, triggered=())
        self.assertEqual(project(before)["manual_candidates"], ())
        self.assertEqual(project(before)["manual_pending"][0]["reason"], "manual_trigger_required")
        runtime = queue_for(before)
        queued = runtime.request(request)
        self.assertEqual(runtime.claim().job_id, queued.job_id)
        stopped = source(self.board, self.catalog, generation=2, modes=((("width", "a"), "DISABLED", {}),))
        frozen = (runtime.get(queued.job_id), runtime.archive, runtime.notifications, runtime.generation)
        with (patch.object(check_plan, "project", wraps=check_plan.project) as plan,
              patch.object(queue.VerificationQueue, "request", side_effect=AssertionError("no re-dispatch")),
              patch.object(queue.VerificationQueue, "claim", side_effect=AssertionError("no claim")),
              patch.object(queue.VerificationQueue, "finish", side_effect=AssertionError("no finish")),
              patch.object(queue.VerificationQueue, "cancel", side_effect=AssertionError("no cancel")),
              patch.object(queue.VerificationQueue, "refresh_generation", side_effect=AssertionError("no reset")),
              patch.object(queue.VerificationQueue, "budget_available", side_effect=AssertionError("no budget mutation"))):
            outcome = delta.preview(before, stopped, observed_queue=runtime)
            self.assertEqual(plan.call_count, 2)
            self.assertTrue(all(not call.kwargs["triggered"] for call in plan.call_args_list))
        self.assertEqual(outcome["queue_observation"], "OBSERVED_BASE")
        self.assertEqual(outcome["running_observations"], (dict(check=request.key, job_id=queued.job_id,
                         generation=1, observed_state="RUNNING", requires_runtime_reconciliation=True),))
        self.assertEqual(outcome["candidate_changes"], ())  # 状态观察不是新增可发候选。
        self.assertEqual(outcome["budget"]["delta"]["candidate_calls"], 0)
        self.assertEqual(outcome["budget"]["delta"]["candidate_estimate_micros"], 0)
        self.assertEqual(delta.preview(before, before, observed_queue=runtime)["running_observations"],
                         (outcome["running_observations"][0] | {"requires_runtime_reconciliation": False},))
        self.assertEqual((runtime.get(queued.job_id), runtime.archive, runtime.notifications, runtime.generation), frozen)

    def test_runtime_epoch_is_independently_bound_to_complete_original_request(self):
        before = source(self.board, self.catalog, modes=((("width", "a"), "MANUAL", {}),),
                        triggers=(("width", "a"),))
        request, = project(before)["manual_candidates"]
        before = replace(before, triggered=())
        after = replace(before, budget=check_plan.DispatchBudget(0, 0))
        runtime = queue_for(before)
        actual = replace(request, runtime_epoch=7)
        original = actual  # 模拟从可信发送端独立保留的同一描述符，不从 Queue.get 回填。
        job = runtime.request(actual)
        self.assertEqual(runtime.claim().job_id, job.job_id)
        for evidence in ((), (request,), (replace(original, runtime_epoch=8),),
                         (replace(original, owner="unrelated requester"),),
                         (replace(original, priority=3),),
                         (replace(original, rule_input_hash="e" * 64),),
                         (replace(original, binding=replace(original.binding, generation=2)),),
                         (replace(original, binding=replace(original.binding, scope="same visible name:wrong scope")),),
                         (original, replace(original, runtime_epoch=8))):
            with self.subTest(evidence=evidence):
                report = delta.preview(before, after, observed_queue=runtime, issued_requests=evidence)
                self.assertEqual((report["queue_observation"], report["running_observations"]),
                                 ("PARTIALLY_OBSERVED_BASE", ()))
        confirmed = delta.preview(before, after, observed_queue=runtime, issued_requests=(original,))
        self.assertEqual(confirmed["queue_observation"], "OBSERVED_BASE")
        live, = confirmed["running_observations"]
        self.assertEqual(live["job_id"], job.job_id)
        self.assertEqual(runtime.get(job.job_id).state, "RUNNING")
        # 即使两个实际输入自洽地改成同一个外部 requester，也不能用来证明本计划请求。
        remote = queue_for(before)
        wrong_owner = replace(original, owner="outside scheduler")
        remote.request(wrong_owner)
        remote.claim()
        different = delta.preview(before, after, observed_queue=remote, issued_requests=(wrong_owner,))
        self.assertEqual(different["queue_observation"], "PARTIALLY_OBSERVED_BASE")
        self.assertEqual(different["running_observations"], ())

    def test_partial_observation_keeps_proven_live_jobs_and_rejects_gapped_queue(self):
        both = ((("width", "a"), "MANUAL", {}), (("width", "b"), "AUTO", {}))
        triggered = source(self.board, self.catalog, modes=both, triggers=(("width", "a"),))
        genuine = project(triggered)
        manual, = genuine["manual_candidates"]
        automatic, = genuine["auto_candidates"]
        before = replace(triggered, triggered=())
        active = queue_for(before)
        ids = {req.key: active.request(req).job_id for req in (manual, replace(automatic, runtime_epoch=4))}
        self.assertIsNotNone(active.claim())
        self.assertIsNotNone(active.claim())
        partly = delta.preview(before, before, observed_queue=active)
        self.assertEqual(partly["queue_observation"], "PARTIALLY_OBSERVED_BASE")
        self.assertEqual([r["job_id"] for r in partly["running_observations"]], [ids[manual.key]])
        base_snap = before.view.facts
        other_snap = replace(base_snap, revision="future-revision", facts=(*base_snap.facts, Fact("metadata", "old", ())))
        with self.assertRaises(ValueError):
            active.committed(EngineeringEvent("next-event", "revision", 2, "trusted-source", base_snap,
                                              other_snap, "missing-first"))
        self.assertEqual((active.snapshot, active.generation), (base_snap, before.generation))
        unknown = delta.preview(before, before, observed_queue=active)
        self.assertEqual((unknown["queue_observation"], unknown["running_observations"]),
                         ("PARTIALLY_OBSERVED_BASE", ()))
        self.assertEqual(active.get(ids[manual.key]).state, "RUNNING")

    def test_display_only_changes_preserve_obligation_identity_but_old_preferences_do_not_inherit(self):
        modes = ((("width", "a"), "AUTO", {}), (("width", "b"), "MANUAL", {}))
        before_facts = replace(self.board.facts, facts=(*self.board.facts.facts, Fact("sheet-title", "first", ())))
        before_view = replace(self.board, facts=before_facts)
        after_facts = replace(before_facts, revision="rev-2", facts=(
            *self.board.facts.facts, Fact("sheet-title", "second", ())))
        after_view = replace(self.board, facts=after_facts)
        before = source(before_view, self.catalog, modes=modes, triggers=(("width", "b"),))
        stated = source(after_view, self.catalog, modes=modes, generation=2)
        # An explicitly re-bound preference is current, the old manual trigger is not.
        fresh = delta.preview(before, replace(stated, triggered=before.triggered))
        self.assertEqual(fresh["new_obligations"], ())
        self.assertEqual(fresh["changed_obligations"], ())
        self.assertEqual(fresh["withdrawn_obligations"], ())
        self.assertEqual(len(fresh["after"]["unused_triggers"]), 1)
        self.assertEqual(fresh["manual_pending"][0]["check"], key_of(stated, "width", "b"))
        self.assertEqual({row["change"] for row in fresh["candidate_changes"]}, {"rebound", "removed"})
        stale = delta.preview(before, replace(stated, preferences=before.preferences, triggered=before.triggered))
        self.assertEqual(len(stale["after"]["unmatched_preferences"]), 2)
        self.assertEqual(len(stale["after"]["unused_triggers"]), 1)
        self.assertEqual(stale["stopped_automatic"][0]["reason"], "no_execution_preference")
        self.assertEqual(stale["new_obligations"], ())
        dumps(stale)

    def test_coverage_can_remove_candidate_without_waiving_hard_rule_or_disabling_auto(self):
        catalog = (replace(self.hard, selector=rules.Selector(objects=("a",))),)
        before = source(self.board, catalog, modes=((("width", "a"), "AUTO", {}),))
        runtime = queue_for(before)
        req, = project(before)["auto_candidates"]
        runtime.request(req)
        job = runtime.claim()
        row, = rules.precheck(self.board, catalog)["activations"]
        measured = receipt(row)
        self.assertEqual(runtime.finish(job.job_id, measured), "ACCEPTED")
        after = replace(before, receipts=(measured,))
        changed = delta.preview(before, after, observed_queue=runtime)
        self.assertEqual(changed["withdrawn_obligations"], ())
        self.assertEqual(changed["still_missing_required"], ())
        self.assertEqual(changed["policy_changes"], ())
        (removed,) = changed["stopped_automatic"]
        self.assertEqual((removed["reason"], removed["policy_stopped"], removed["was_candidate"]),
                         ("already_covered", False, True))
        self.assertEqual((changed["before"]["gate"], changed["after"]["gate"]), ("BLOCKED", "READY"))
        self.assertEqual(runtime.get(job.job_id).state, "DONE")

    def test_budget_uses_released_hard_slot_policy_and_keeps_nonadmitted_auto_change_visible(self):
        budget = check_plan.DispatchBudget(1, 10)
        policies = ((("advisory", "b"), "AUTO", {"priority": 100}),
                    (("width", "a"), "AUTO", {"priority": 1}))
        before = source(self.board, self.catalog, budget=budget, modes=policies)
        after = source(self.board, self.catalog, budget=budget, modes=(
            (("advisory", "b"), "DISABLED", {}),
            (("width", "a"), "AUTO", {"priority": 1, "estimate_micros": 7})))
        result = delta.preview(before, after)
        self.assertEqual(len(result["candidate_changes"]), 1)
        self.assertEqual(result["candidate_changes"][0]["check"], key_of(after, "width", "a"))
        self.assertEqual(result["candidate_changes"][0]["change"], "settings_changed")
        self.assertEqual(result["budget"]["delta"]["candidate_estimate_micros"], -3)
        self.assertEqual(result["budget"]["delta"]["candidate_calls"], 0)
        (stopped,) = result["stopped_automatic"]
        self.assertEqual((stopped["check"], stopped["reason"], stopped["was_candidate"], stopped["policy_stopped"]),
                         (key_of(after, "advisory", "b"), "disabled", False, True))
        self.assertEqual((stopped["target"]["rule_id"], stopped["target"]["object_id"]), ("advisory", "b"))
        self.assertEqual({x["check"] for x in result["still_missing_required"]},
                         {key_of(after, "width", "a"), key_of(after, "width", "b")})

    def test_comparability_and_queue_observations_use_explicit_bindings(self):
        modes = ((("width", "a"), "AUTO", {}),)
        before = source(self.board, self.catalog, modes=modes)
        different_project = replace(self.board, facts=replace(self.board.facts, project_id="another-board"))
        bad_domain = replace(self.board, facts=replace(self.board.facts, snapshot_kind="logical"))
        for remote in (different_project, bad_domain, view(scenario="sleep"), view(revision="new")):
            with self.subTest(boundary=remote), patch.object(check_plan, "project") as upstream:
                with self.assertRaisesRegex(ValueError, "同工程同域"):
                    delta.preview(before, replace(before, view=remote))
                upstream.assert_not_called()
        with self.assertRaises(ValueError):
            delta.preview(replace(before, generation=2), before)
        with self.assertRaisesRegex(ValueError, "独立固定"):
            delta.preview(before, replace(before, expected_catalog_hash="0" * 64))
        with self.assertRaisesRegex(ValueError, "实际验证队列"):
            delta.preview(before, before, observed_queue={"state": "RUNNING"})

        q = queue_for(before)
        base, = project(before)["auto_candidates"]
        wrong = replace(base, owner="other-workflow")
        q.request(wrong)
        running = q.claim()
        newer_mode = view(scenario="sleep")
        next_plan = source(newer_mode, self.catalog, modes=modes, generation=2)
        compared = delta.preview(before, next_plan, observed_queue=q)
        self.assertEqual(compared["running_observations"], ())  # actual same-scope job differs from base request
        self.assertEqual(q.get(running.job_id), running)
        self.assertEqual(len(compared["new_obligations"]), 2)
        self.assertEqual(len(compared["withdrawn_obligations"]), 2)
        self.assertNotEqual(key_of(before, "width", "a"), key_of(next_plan, "width", "a"))
