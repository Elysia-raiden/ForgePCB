"""Public synthetic acceptance history with real rule gates and queue receipts."""
from dataclasses import asdict, replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, context_ledger, coverage_replay as replay, rule_inputs, rules
from forgepcb.check_plan_delta import PlanInput
from forgepcb.events import EngineeringEvent, EventLog, Fact
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import VerificationQueue, from_activation
from test_check_plan import rule, view
from test_rule_inputs import capture, deliver, policy


def plan(board, catalog, *, generation=1, settings=None, triggers=(), budget=check_plan.DispatchBudget(1, 12)):
    compiled = rules.precheck(board, catalog)
    targets = {(row["rule_id"], row["object_id"]): check_plan.activation_key(compiled, row, generation=generation)
               for row in compiled["activations"]}
    prefs = tuple(check_plan.ExecutionPreference(targets[key], mode, "observed worker", priority,
                                                 budget_micros=10, estimate_micros=estimate)
                  for key, (mode, priority, estimate) in (settings or {}).items())
    return PlanInput(board, catalog, compiled["catalog_hash"], generation, prefs,
                     tuple(targets[key] for key in triggers), budget)


def accepted(source, target, tick, token, *, expires=None, verdict="PASS", gap=""):
    compiled = rules.precheck(source.view, source.catalog, exceptions=source.exceptions)
    row, = [r for r in compiled["activations"] if (r["rule_id"], r["object_id"]) == target]
    snapshot = source.view.facts
    request = from_activation(snapshot, source.generation, compiled, row, owner="real fixture worker",
                              priority=0, budget_micros=10, estimate_micros=4)
    q = VerificationQueue(snapshot, "synthetic verified scene", generation=source.generation, namespace=token)
    q.request(request)
    job = q.claim()
    findings = ((Finding(row["rule_id"], (row["object_id"],), row["mode"], "measurement", "blocking"),)
                if verdict == "FAIL" else ())
    result = CheckResult(snapshot.revision, *job.request.key, "COMPLETED", verdict, ("local-only receipt evidence",),
                         findings, gap=gap, input_hash=job.request.input_hash)
    assert q.finish(job.job_id, result) == "ACCEPTED"
    return replay.SignedReceipt(token, tick, check_plan.activation_key(compiled, row, generation=source.generation),
                                result, expires)


def authority(log, points, history):
    snap = points[0].source.view.facts
    return replay.Authority(snap.project_id, snap.snapshot_kind, log.checkpoint,
                            replay.timeline_fingerprint(points), replay.receipt_history_fingerprint(history))


def at(step, obj, rule_id="width"):
    located, = [row for row in step["hard_checks"] if (row["object_id"], row["rule_id"]) == (obj, rule_id)]
    return located


class CoverageReplayTests(TestCase):
    def setUp(self):
        self.board = view()
        self.catalog = (rule(), rule("advisory", hard=False, selector=rules.Selector(objects=("b",))))
        self.settings = {("width", "a"): ("AUTO", 5, 7), ("width", "b"): ("AUTO", 1, 5),
                         ("advisory", "b"): ("DISABLED", 30, 1)}
        self.source = plan(self.board, self.catalog, settings=self.settings)
        self.log = EventLog(self.board.facts)

    def run_history(self, points, history):
        return replay.replay(self.log, points, history, authority=authority(self.log, points, history))

    def test_real_shared_slot_moves_by_current_coverage_and_duplicate_acceptances_remain_ambiguous(self):
        points = tuple(replay.Point(t, 0, self.source) for t in range(5))
        a = accepted(self.source, ("width", "a"), 1, "first a checked")
        duplicate = accepted(self.source, ("width", "a"), 2, "second a independently accepted", expires=3)
        b = accepted(self.source, ("width", "b"), 4, "b subsequently checked")
        self.assertEqual(a.result, duplicate.result)
        original = self.log.dumps()
        with (patch.object(check_plan, "project", wraps=check_plan.project) as planner,
              patch.object(rules, "stage_full", wraps=rules.stage_full) as gate,
              patch.object(VerificationQueue, "request", side_effect=AssertionError("no dispatch")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("no claim")),
              patch.object(VerificationQueue, "finish", side_effect=AssertionError("no finish")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("no money"))):
            result = self.run_history(points, (a, duplicate, b))
        self.assertEqual(planner.call_count, 5)
        self.assertEqual(gate.call_count, 10)
        self.assertEqual(self.log.dumps(), original)
        self.assertFalse(result["authorizes_dispatch"] or result["authorizes_release"] or result["settlement_performed"])
        actual = result["steps"]
        checks = (a.result.key, b.result.key, a.result.key, b.result.key)
        for point, one in zip(actual, checks):
            self.assertEqual(point["state"], "REPLAYED")
            self.assertEqual(point["upstream_gate"], "BLOCKED")
            self.assertEqual(point["budget"]["candidate_calls"], 1)
            self.assertEqual([r["check"] for r in point["next_candidates"]["auto"]], [one])
            self.assertEqual(point["next_candidates"]["manual"], ())
        self.assertFalse(at(actual[0], "a")["covered"])
        self.assertTrue(at(actual[1], "a")["covered"])
        self.assertFalse(at(actual[2], "a")["covered"])
        self.assertEqual(at(actual[2], "a")["coverage_reason"], "ambiguous_receipt")
        self.assertEqual(actual[2]["history_observation"]["submitted_to_gates"], 2)
        self.assertEqual(actual[3]["history_observation"]["expired"], 1)
        self.assertTrue(at(actual[3], "a")["covered"])
        self.assertEqual(actual[-1]["upstream_gate"], "READY")
        self.assertEqual(actual[-1]["coverage_state"], "COVERED_IN_SCOPE")
        self.assertEqual(actual[-1]["candidate_availability"], "NONE_IN_PROJECTION")
        self.assertEqual(actual[-1]["budget"]["candidate_estimate_micros"], 0)
        self.assertEqual(actual[-1]["next_candidates"], {"auto": (), "manual": ()})
        self.assertNotIn("local-only receipt evidence", repr(result))

    def test_expired_fail_does_not_remain_current_and_is_not_turned_into_pass(self):
        k = ("width", "a")
        source = plan(self.board, self.catalog, settings={k: ("AUTO", 1, 8)})
        negative = accepted(source, k, 1, "observed adverse disposition", verdict="FAIL", gap="partial", expires=3)
        positive = accepted(source, k, 2, "another real current result")
        steps = self.run_history(tuple(replay.Point(t, 0, source) for t in range(4)), (negative, positive))["steps"]
        failed = at(steps[1], "a")
        self.assertFalse(failed["covered"])
        self.assertTrue(failed["current_confirmed_failure"])
        self.assertEqual(steps[1]["coverage_state"], "CURRENT_FAILURE")
        self.assertEqual(failed["coverage_reason"], "receipt_fail")
        ambiguous = at(steps[2], "a")
        self.assertEqual(ambiguous["coverage_reason"], "ambiguous_receipt")
        self.assertTrue(ambiguous["current_confirmed_failure"])
        self.assertFalse(ambiguous["covered"])
        self.assertTrue(at(steps[3], "a")["covered"])
        self.assertFalse(at(steps[3], "a")["current_confirmed_failure"])
        self.assertIsNone(at(steps[3], "a")["coverage_reason"])
        just_expired = self.run_history(tuple(replay.Point(t, 0, source) for t in (0, 1, 3)), (negative,))["steps"][-1]
        self.assertEqual(at(just_expired, "a")["coverage_reason"], "missing_receipt")
        self.assertFalse(at(just_expired, "a")["current_confirmed_failure"])
        self.assertFalse(at(just_expired, "a")["covered"])
        self.assertEqual(just_expired["history_observation"]["expired"], 1)
        self.assertEqual([r["check"] for r in just_expired["next_candidates"]["auto"]], [negative.result.key])

    def test_untriggered_manual_unknown_estimate_and_known_budget_exclusion_are_distinct(self):
        a, b = ("width", "a"), ("width", "b")
        settings = {a: ("MANUAL", 3, 7), b: ("AUTO", 5, None)}
        first = plan(self.board, self.catalog, settings=settings)
        manual = plan(self.board, self.catalog, settings=settings, triggers=(a,))
        denied = plan(self.board, self.catalog, settings=settings, triggers=(a,),
                      budget=check_plan.DispatchBudget(1, 6))
        o, m, d = self.run_history(tuple(replay.Point(t, 0, p) for t, p in enumerate((first, manual, denied))),
                                    ())["steps"]
        self.assertEqual(o["candidate_availability"], "NONE_IN_PROJECTION")
        self.assertEqual(o["next_candidates"], {"auto": (), "manual": ()})
        self.assertEqual(o["manual_pending"][0]["reason"], "manual_trigger_required")
        self.assertEqual(next(x["reason"] for x in o["exclusions"] if x["object_id"] == "b"
                              and x["rule_id"] == "width"), "missing_estimate")
        self.assertEqual((o["budget"]["candidate_estimate_micros"], o["budget"]["estimate_only"]), (0, True))
        self.assertEqual(o["upstream_status"], "COMPILED")  # not a physical constraint conflict
        self.assertEqual(o["coverage_state"], "PENDING")
        self.assertEqual(o["budget"]["unestimated_checks"], (at(o, "b")["check"],))
        self.assertEqual(m["candidate_availability"], "AVAILABLE_IN_PROJECTION")
        candidate, = m["next_candidates"]["manual"]
        self.assertEqual(candidate["check"], at(o, "a")["check"])
        self.assertEqual(candidate["estimate_micros"], 7)
        self.assertEqual(d["next_candidates"], {"auto": (), "manual": ()})
        by_object = {x["object_id"]: x["reason"] for x in d["exclusions"] if x["rule_id"] == "width"}
        self.assertEqual(by_object, {"a": "over_cost_budget", "b": "missing_estimate"})
        self.assertEqual(d["upstream_gate"], "BLOCKED")

        conflict = replace(self.catalog[0], rule_id="requires_impossible_bound", interval=rules.Interval(None, 9))
        bad = plan(self.board, (*self.catalog, conflict))
        known, = self.run_history((replay.Point(0, 0, bad),), ())["steps"]
        self.assertEqual(known["upstream_status"], "FAIL")
        self.assertEqual(known["coverage_state"], "KNOWN_RULE_BLOCKER")
        self.assertTrue(any(row["reason"] == "empty_intersection" for row in known["issues"]))
        self.assertEqual(known["candidate_availability"], "NONE_IN_PROJECTION")

    def test_known_no_active_hard_scope_is_not_an_unknown_required_input(self):
        no_match = replace(self.catalog[0], selector=rules.Selector(roles=("independently outside scope",)),
                           require_match=False)
        context = plan(self.board, (no_match,))
        actual, = self.run_history((replay.Point(0, 0, context),), ())["steps"]
        self.assertEqual((actual["upstream_gate"], actual["coverage_state"]), ("NOT_REQUESTED", "NO_ACTIVE_HARD_CHECK"))
        self.assertEqual(actual["hard_checks"], ())
        self.assertEqual(actual["next_candidates"], {"auto": (), "manual": ()})
        self.assertEqual(actual["budget"]["unestimated_checks"], ())

    def test_committed_parent_and_acceptance_epoch_anchor_same_scope_across_revision(self):
        a = capture()
        b = capture(a, title="display title only")
        history = EventLog(a.snapshot())
        event = deliver(history, a, b)
        first = plan(rule_inputs.project(a, mode="run"), policy, generation=10)
        second = plan(rule_inputs.project(b, mode="run"), policy, generation=11)
        key = ("line", "copper/line")
        past = accepted(first, key, 1, "old actual receipt")
        premature = accepted(second, key, 2, "new context but before its actual activation")
        late_old = replace(past, record_id="old-context at new epoch boundary", accepted_at=3)
        signed_new = accepted(second, key, 5, "actual new scope")
        self.assertEqual(past.result.key, signed_new.result.key)
        # A title-only commit preserves input hash but exact revision/epoch still matter.
        self.assertEqual(past.result.input_hash, signed_new.result.input_hash)
        order = (past, premature, late_old, signed_new)
        frames = (replay.Point(0, 0, first), replay.Point(1, 0, first), replay.Point(3, event.sequence, second),
                  replay.Point(4, event.sequence, second), replay.Point(5, event.sequence, second))
        trusted = authority(history, frames, order)
        actual = replay.replay(history, frames, order, authority=trusted)["steps"]
        self.assertTrue(at(actual[1], "copper/line", "line")["covered"])
        for step in actual[2:4]:
            self.assertFalse(at(step, "copper/line", "line")["covered"])
        self.assertEqual(actual[2]["history_observation"]["unverified_at_acceptance"], 2)
        self.assertEqual(actual[3]["history_observation"]["unverified_at_acceptance"], 2)
        self.assertEqual(actual[4]["history_observation"]["other_context"], 1)
        self.assertTrue(at(actual[4], "copper/line", "line")["covered"])
        falsely_anchored = (replace(frames[2], event_sequence=0),)
        with self.assertRaisesRegex(ValueError, "父版"):
            replay.replay(history, falsely_anchored, (), authority=authority(history, falsely_anchored, ()))

    def test_signed_archive_does_not_make_wrong_scope_inputs_or_insufficient_pass_effective(self):
        a = accepted(self.source, ("width", "a"), 1, "source a")
        b = accepted(self.source, ("width", "b"), 1, "source b")
        wrong_scope = replace(a, record_id="wrong-scope-auth-record", result=b.result)
        wrong_hash = replace(a, record_id="wrong-input-auth-record", result=replace(a.result, input_hash="f" * 64))
        wrong_shape = replace(a, record_id="other-activation-auth-record",
                              activation=replace(a.activation, activation_hash="a" * 64))
        incomplete = replace(b, result=replace(b.result, gap="not independently measured"))
        points = (replay.Point(0, 0, self.source), replay.Point(1, 0, self.source))
        archival = (wrong_scope, wrong_hash, wrong_shape, incomplete)
        checked = self.run_history(points, archival)["steps"][-1]
        self.assertEqual(checked["history_observation"]["unverified_at_acceptance"], 3)
        self.assertEqual(at(checked, "a")["coverage_reason"], "missing_receipt")
        self.assertEqual(at(checked, "b")["coverage_reason"], "receipt_coverage_incomplete")
        self.assertEqual(checked["upstream_gate"], "BLOCKED")
        altered = (*archival[:-1], b)
        with patch.object(check_plan, "project", side_effect=AssertionError("unauthenticated history")):
            with self.assertRaisesRegex(ValueError, "未匹配"):
                replay.replay(self.log, points, altered, authority=authority(self.log, points, archival))
        duplicates = (a, a)
        with self.assertRaisesRegex(ValueError, "标识重复"):
            self.run_history(points, duplicates)
        with self.assertRaises(ValueError):
            replay.Point(0, 0, replace(self.source, receipts=(a.result,)))

    def test_same_generation_scope_and_parent_gaps_cannot_be_silently_replayed(self):
        original = replay.Point(0, 0, self.source)
        sleep = plan(replace(self.board, mode="sleep"), self.catalog, settings=self.settings)
        with self.assertRaisesRegex(ValueError, "同代"):
            self.run_history((original, replay.Point(1, 0, sleep)), ())
        newer = plan(sleep.view, self.catalog, settings=self.settings, generation=2)
        previous = accepted(self.source, ("width", "a"), 0, "awake only")
        later = self.run_history((original, replay.Point(1, 0, newer)), (previous,))["steps"][1]
        self.assertFalse(at(later, "a")["covered"])
        self.assertEqual(later["history_observation"]["other_context"], 1)
        before = self.board.facts
        mid = replace(before, revision="mid", facts=(*before.facts, Fact("new input", "width data", ())))
        end = replace(mid, revision="end", facts=(*mid.facts, Fact("extra input", "depth data", ())))
        e1 = EngineeringEvent("e1", "edit1", 1, "source", before, mid)
        e2 = EngineeringEvent("e2", "edit2", 2, "source", mid, end, parent_event_id=e1.event_id)
        self.log.append(e1)
        self.log.append(e2)
        last = plan(replace(self.board, facts=end), self.catalog, settings=self.settings, generation=3)
        with self.assertRaisesRegex(ValueError, "跳过"):
            self.run_history((original, replay.Point(2, 2, last)), ())
        middle = plan(replace(self.board, facts=mid), self.catalog, settings=self.settings, generation=2)
        contiguous = self.run_history((original, replay.Point(1, 1, middle), replay.Point(2, 2, last)), ())
        self.assertEqual([s["revision"] for s in contiguous["steps"]], [before.revision, "mid", "end"])

    def test_foreign_same_labels_never_affect_bytes_counts_or_real_gate_inputs(self):
        k = ("width", "a")
        own = accepted(self.source, k, 1, "scope-local duplicate name")
        foreign_board = replace(self.board, facts=replace(self.board.facts, project_id="private-other-project"))
        foreign = plan(foreign_board, self.catalog, settings={k: ("MANUAL", 99, 0)}, triggers=(k,))
        archived = accepted(foreign, k, 0, own.record_id, verdict="FAIL")
        self.assertEqual((archived.activation.check_id, archived.activation.scope),
                         (own.activation.check_id, own.activation.scope))
        self.assertNotEqual(archived.activation.snapshot_hash, own.activation.snapshot_hash)
        # The archive can contain duplicates across scopes and interleaved time.
        # None of those facts may become a visible error, count or latent candidate.
        hidden = (own, archived, replace(archived, accepted_at=35), archived)
        foreign_inputs = replace(self.source, preferences=(*self.source.preferences, *foreign.preferences*2),
                                 triggered=foreign.triggered*2)
        points = tuple(replay.Point(t, 0, self.source) for t in (0, 1, 2))
        with_foreign = tuple(replay.Point(t, 0, foreign_inputs) for t in (0, 1, 2))
        baseline = self.run_history(points, (own,))
        before = self.log.dumps()
        with (patch.object(check_plan, "project", wraps=check_plan.project) as actual,
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("not a dispatcher")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("not a reservation"))):
            result = self.run_history(with_foreign, hidden)
        self.assertEqual(self.log.dumps(), before)
        self.assertEqual(json.dumps(result, default=asdict, sort_keys=True, separators=(",", ":")),
                         json.dumps(baseline, default=asdict, sort_keys=True, separators=(",", ":")))
        for call in actual.call_args_list:
            self.assertEqual(call.kwargs["preferences"], self.source.preferences)
            self.assertEqual(call.kwargs["triggered"], ())
            self.assertNotIn(archived.result, call.kwargs["receipts"])

    def test_never_admitted_target_at_real_snapshot_cannot_claim_visibility(self):
        own = accepted(self.source, ("width", "a"), 0, "admitted target")
        hidden_key = replace(own.activation, check_id="never-admitted-private-check",
                             scope="never-admitted-private-target")
        receipt = replace(own, record_id="trusted-envelope-is-not-read-grant", activation=hidden_key)
        injected = check_plan.ExecutionPreference(hidden_key, "MANUAL", "private other owner", 9, 10, 0)
        source = replace(self.source, preferences=(*self.source.preferences, injected), triggered=(hidden_key,))
        baseline = self.run_history((replay.Point(0, 0, self.source),), ())
        result = self.run_history((replay.Point(0, 0, source),), (receipt,))
        self.assertEqual(result, baseline)
        self.assertNotIn("private", repr(result))

    def test_authorized_stale_and_wrong_tickets_preserve_neutral_coverage_without_raw_stamps(self):
        k = ("width", "a")
        initial = plan(self.board, self.catalog, settings={k: ("MANUAL", 3, 7)})
        newer = plan(self.board, self.catalog, generation=2, settings={k: ("MANUAL", 3, 7)})
        old = accepted(initial, k, 1, "valid old receipt")
        current = accepted(newer, k, 3, "valid current receipt")
        wrong_stamp = replace(current.activation, catalog_hash="should never show raw wrong catalogue",
                              activation_hash="should never show raw wrong activation", generation=77)
        wrong_ticket = replace(current, accepted_at=2, activation=wrong_stamp, record_id="wrong local ticket")
        wrong_revision = replace(current, accepted_at=2,
                                 result=replace(current.result, revision="wrong-result-revision"),
                                 record_id="wrong local result version")
        scoped = replace(newer,
                         preferences=(*newer.preferences, initial.preferences[0],
                                      replace(newer.preferences[0], target=wrong_stamp)),
                         triggered=(initial.preferences[0].target, wrong_stamp))
        points = (replay.Point(1, 0, initial), replay.Point(2, 0, scoped), replay.Point(3, 0, scoped))
        output = self.run_history(points, (old, wrong_ticket, wrong_revision, current))
        latest = output["steps"][1]
        self.assertEqual(latest["history_observation"],
                         dict(unverified_at_acceptance=2, other_context=1, expired=0, submitted_to_gates=0))
        key = current.result.key
        self.assertEqual(latest["unmatched_preferences"], (dict(check=key, reason="preference_not_current"),))
        self.assertEqual(latest["unused_triggers"], (dict(check=key, reason="trigger_not_used"),))
        self.assertEqual(latest["manual_pending"][0]["reason"], "manual_trigger_required")
        self.assertNotIn("should never show", repr(output))
        self.assertNotIn("wrong-result-revision", repr(output))
        self.assertTrue(at(output["steps"][-1], "a")["covered"])

    def test_reconciliation_rejects_wrong_planner_scope_even_with_same_gap_count(self):
        real = check_plan.project
        def wrong_scope(*args, **kwargs):
            projection = real(*args, **kwargs)
            a, *b = projection["coverage_gaps"]
            return projection | {"coverage_gaps": (a | {"input_hash": "f" * 64}, *b)}
        one = replay.Point(0, 0, self.source)
        with patch.object(check_plan, "project", side_effect=wrong_scope):
            result, = self.run_history((one,), ())["steps"]
        self.assertEqual((result["state"], result["reason"], result["upstream_gate"]),
                         ("UNKNOWN", "planner_stage_mismatch", "BLOCKED"))
        self.assertIsNone(result["budget"])
        self.assertIsNone(result["next_candidates"])
        self.assertEqual({r["object_id"] for r in result["hard_checks"]}, {"a", "b"})

    def test_future_archive_order_and_reused_ids_cannot_change_a_sparse_historical_view(self):
        points = tuple(replay.Point(t, 0, self.source) for t in (0, 2))
        # A receipt between sampled points is visible at the later point; the
        # receipt exactly on the authorized final tick is included as well.
        a = accepted(self.source, ("width", "a"), 1, "local first result")
        b = accepted(self.source, ("width", "b"), 2, "local result at cutoff")
        late = accepted(self.source, ("width", "a"), 8, "later negative", verdict="FAIL")
        earlier_future = accepted(self.source, ("width", "b"), 7, "earlier negative", verdict="FAIL")
        self.assertEqual(late.activation, a.activation)
        self.assertEqual(earlier_future.activation, b.activation)
        baseline = self.run_history(points, (a, b))
        self.assertEqual(baseline["steps"][-1]["coverage_state"], "COVERED_IN_SCOPE")
        self.assertEqual(baseline["steps"][-1]["history_observation"],
                         dict(unverified_at_acceptance=0, other_context=0, expired=0, submitted_to_gates=2))

        def wire(value):
            return json.dumps(value, default=asdict, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

        history = self.log.dumps()
        for archived in ((late, a, b), (a, b, replace(late, record_id=a.record_id)),
                         (a, late, earlier_future, b), (late, a, earlier_future, b, late)):
            with self.subTest(archive_shape=tuple(row.accepted_at for row in archived)):
                with (patch.object(rules, "stage_full", wraps=rules.stage_full) as gate,
                      patch.object(check_plan, "project", wraps=check_plan.project) as planner,
                      patch.object(VerificationQueue, "request", side_effect=AssertionError("no dispatch")),
                      patch.object(VerificationQueue, "claim", side_effect=AssertionError("no claim")),
                      patch.object(VerificationQueue, "finish", side_effect=AssertionError("no finish")),
                      patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("no fee")),
                      patch.object(context_ledger.Ledger, "_finish", side_effect=AssertionError("no settlement"))):
                    result = self.run_history(points, archived)
                self.assertEqual(wire(result), wire(baseline))
                self.assertEqual(self.log.dumps(), history)
                for boundary in (gate, planner):
                    self.assertEqual({call.kwargs["receipts"] for call in boundary.call_args_list},
                                     {(), (a.result, b.result)})

    def test_duplicate_ids_and_wrong_order_remain_errors_inside_the_inclusive_window(self):
        a = accepted(self.source, ("width", "a"), 1, "genuine earlier receipt")
        b = accepted(self.source, ("width", "b"), 2, "genuine receipt at last tick")
        archive = (a, b, replace(b, accepted_at=3, record_id=a.record_id))
        short = tuple(replay.Point(t, 0, self.source) for t in (0, 2))
        self.assertEqual(self.run_history(short, archive)["steps"][-1]["coverage_state"], "COVERED_IN_SCOPE")
        longer = (*short, replay.Point(3, 0, self.source))
        with self.assertRaisesRegex(ValueError, "标识重复"):
            self.run_history(longer, archive)
        with self.assertRaisesRegex(ValueError, "标识重复"):
            self.run_history(short, (a, replace(b, record_id=a.record_id)))
        with self.assertRaisesRegex(ValueError, "时间倒退"):
            self.run_history(short, (b, a))

        distinct = accepted(self.source, ("width", "a"), 2, "independently accepted at end")
        ambiguous = self.run_history(short, (a, b, distinct))["steps"][-1]
        self.assertEqual(at(ambiguous, "a")["coverage_reason"], "ambiguous_receipt")
        self.assertEqual(ambiguous["history_observation"]["submitted_to_gates"], 3)
        # Being before the first sampled plan is not proof of applicability.
        later_start = tuple(replay.Point(t, 0, self.source) for t in (2, 4))
        not_yet_proven = self.run_history(later_start, (a,))["steps"][0]
        self.assertEqual(not_yet_proven["history_observation"]["unverified_at_acceptance"], 1)
        self.assertFalse(at(not_yet_proven, "a")["covered"])

    def test_future_archive_rows_are_still_verified_by_the_independent_whole_digest(self):
        a = accepted(self.source, ("width", "a"), 1, "signed visible")
        future = accepted(self.source, ("width", "a"), 7, "signed outside the query")
        points = (replay.Point(0, 0, self.source), replay.Point(2, 0, self.source))
        pinned = authority(self.log, points, (a, future))
        with patch.object(rules, "precheck", side_effect=AssertionError("do not use an unbound archive")):
            for history in ((a,), (a, replace(future, accepted_at=8)),
                            (a, replace(future, record_id="not independently pinned"))):
                with self.subTest(history=history):
                    with self.assertRaisesRegex(ValueError, "未匹配"):
                        replay.replay(self.log, points, history, authority=pinned)
        self.assertTrue(at(replay.replay(self.log, points, (a, future), authority=pinned)["steps"][-1], "a")["covered"])
