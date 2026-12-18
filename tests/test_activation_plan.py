"""Y06/Y07 actual normalized history, plan projection, and synthetic acceptance."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import activation_plan as joined, activation_timeline, check_plan, context_ledger, rule_inputs, rules
from forgepcb.event_inputs import NativeReadback, record_commit
from forgepcb.event_native import PhysicalReadback, Placed
from forgepcb.events import EventLog
from forgepcb.identity import Component, Pin, Snapshot as DesignSnapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import VerificationQueue
from test_activation_timeline import active, approvals, capture_frame, connector_frame, expected_report, new_event, stage
from test_rule_inputs import capture, channel, deliver, line, port, source, stack


def settings(frame, generation, *, preferences=(), budget=check_plan.DispatchBudget(2, 20)):
    compiled = stage(frame)
    targets = {row["rule_id"]: check_plan.activation_key(compiled, row, generation=generation)
               for row in compiled["activations"] if row["applicability"] != "NOT_APPLICABLE"}
    values = tuple(check_plan.ExecutionPreference(targets[name], execution, "scoped checker",
                                                  priority=1, budget_micros=11, estimate_micros=5)
                   for name, execution in preferences)
    return joined.Settings(generation, compiled["catalog_hash"], values, budget=budget)


def law(log, frames, scopes, setup, records=(), *, gate=False, visible=(), activations=None):
    life = approvals(log, frames, scopes, visible=visible)
    return joined.Authority(life, joined.settings_fingerprint(setup),
                            joined.plan_records_fingerprint(records) if records else None, gate,
                            joined.activation_records_fingerprint(activations) if activations is not None else None)


def activation_record(event, before, after, scopes, *, report=None):
    output = expected_report(event, before, after) if report is None else report
    return joined.ActivationRecord(event.event_id, output, tuple(scopes), joined.plan_origin(after, event=event))


def compute(frame, setup):
    return check_plan.project(frame.view, frame.catalog,
                              expected_catalog_hash=setup.catalog_sha256, generation=setup.generation,
                              exceptions=frame.exceptions, receipts=frame.receipts, preferences=setup.preferences,
                              budget=setup.budget, triggered=setup.triggered)


def signed_receipt(frame, setup, rule_id, *, verdict='PASS'):
    engine = compute(frame, setup)
    row = active(frame, rule_id)
    requested, = [r for r in engine["auto_candidates"] if r.key == (row["check_id"], row["scope"])]
    q = VerificationQueue(frame.view.facts, "permitted scene", generation=setup.generation)
    q.request(requested)
    job = q.claim()
    findings = ((Finding(row["rule_id"], (row["object_id"],), row["mode"], "test", "blocking"),)
                if verdict == "FAIL" else ())
    result = CheckResult(frame.view.facts.revision, *requested.key, "COMPLETED", verdict,
                         ("nonpublic-evidence-ref",), findings, input_hash=requested.input_hash)
    assert q.finish(job.job_id, result) == "ACCEPTED"
    return result


def record(event, frame, setup, scopes, *, candidates=()):
    return joined.PlanRecord(None if event is None else event.event_id, frame.view.facts.fingerprint,
                             setup.catalog_sha256, frame.view.mode, setup.generation, tuple(scopes),
                             tuple(candidates), input_sha256=joined.plan_input_fingerprint(frame, setup),
                             origin=joined.plan_origin(frame, event=event))


def saved_port(project, previous=None):
    generation = previous.expected.generation + 1 if previous else 1
    raw = DesignSnapshot(project, {"p": "sheet " + str(generation)}, {"link": "identical label"}, (
        Component(("i",), "raw", "p", "X1", "A", {"1": Pin("link")}),))
    revision = Revision(str(generation), generation, previous.expected if previous else None, raw)
    if previous is None:
        history = History.bootstrap(revision)
    else:
        history, audit = previous.history.advance(revision)
        assert audit["recorded"]
    uid = history.bindings(history.head)[0]["persistent_id"]
    physics = PhysicalReadback(history.head, source("capture", str(generation)),
                               previous.expected_physical_sha256 if previous else None, stack,
                               (Placed(uid, Pose(0, 0, 0, "front")),), ())
    return NativeReadback(history, history.head, physics, physics.fingerprint())


def row(step, scope):
    found, = (entry for entry in step["rows"] if entry["scope"] == scope)
    return found


class ActivationPlanTests(TestCase):
    def test_real_delete_reentry_wait_and_first_observed_omission_are_separate_from_policy_gap(self):
        a = capture(port=False, layers=None, fill=None)
        b = capture(a, layers=None, wired=False, fill=None)
        c = capture(b, wired=False, fill=None)
        d = capture(c, port=False, fill=None)
        e = capture(d, wired=False, fill=None, title="returned stable scope")
        history = (a, b, c, d, e)
        log = EventLog(a.snapshot())
        events = tuple(deliver(log, l, r) for l, r in zip(history, history[1:]))
        frames = tuple(capture_frame(datum, catalog=(port,)) for datum in history)
        scope = active(frames[1], "port")["scope"]
        self.assertEqual(active(frames[4], "port")["scope"], scope)
        configs = (
            settings(frames[0], 10), settings(frames[1], 11, preferences=(("port", "AUTO"),)),
            settings(frames[2], 12, preferences=(("port", "AUTO"),)), settings(frames[3], 13),
            settings(frames[4], 14),
        )
        configs = (*configs[:4], replace(configs[4], preferences=configs[2].preferences))
        ahead, = compute(frames[2], configs[2])["auto_candidates"]
        records = (record(events[1], frames[2], configs[2], (scope,)),
                   record(events[2], frames[3], configs[3], (scope,), candidates=(joined.Candidate("AUTO", ahead),)))
        authority = law(log, frames, (scope,), configs, records, gate=True)
        stable = log.dumps()
        with (patch.object(activation_timeline, "replay", wraps=activation_timeline.replay) as timeline,
              patch.object(check_plan, "project", wraps=check_plan.project) as project,
              patch.object(VerificationQueue, "request", side_effect=AssertionError("not a delivery")),
              patch.object(VerificationQueue, "cancel", side_effect=AssertionError("not a cancellation")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("not a claim")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("not a reservation"))):
            result = joined.replay(log, frames, configs, authority=authority, observed_plans=records)
        self.assertEqual((timeline.call_count, project.call_count), (1, len(frames)))
        self.assertEqual(result["status"], "REPLAYED")
        steps = result["steps"]
        cells = [row(step, scope) for step in steps]
        self.assertEqual([r["plan_state"] for r in cells],
                         ["WAITING_FOR_INPUTS", "SCHEDULABLE", "WITHDRAWN", "NOT_SELECTED"])
        self.assertEqual([r["transition"] for r in cells], ["REGISTERED", "REFINED", "WITHDRAWN", "REGISTERED"])
        self.assertEqual([r["plan_observation"] for r in cells],
                         ["UNOBSERVED", "CANDIDATE_MISSING", "UNEXPECTED_CANDIDATE", "UNOBSERVED"])
        first = result["first_observed_omission"]
        self.assertEqual((first["sequence"], first["scope"], first["event_id"]),
                         (2, scope, events[1].event_id))
        self.assertEqual(first["reason"], "CANDIDATE_MISSING")
        gap = result["first_required_gap"]
        self.assertEqual((gap["sequence"], gap["reason"]), (4, "no_current_execution_preference"))
        self.assertEqual(steps[1]["stage_gate"], "BLOCKED")
        self.assertFalse(result["authorizes_dispatch"] or result["authorizes_cancellation"]
                         or result["authorizes_release"])
        self.assertEqual(log.dumps(), stable)

    def test_actual_receipt_coverage_is_not_omission_and_wrong_request_generation_cannot_match(self):
        a = capture(wired=False)
        b = capture(a, wired=False, title="version 2 with same rule input")
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        old, new = tuple(capture_frame(d, catalog=(port,)) for d in (a, b))
        first = settings(old, 7, preferences=(("port", "AUTO"),))
        next_setup = settings(new, 8, preferences=(("port", "AUTO"),))
        valid = signed_receipt(old, first, "port")
        self.assertEqual(active(old, "port")["input_hash"], active(new, "port")["input_hash"])
        scope = active(new, "port")["scope"]
        earlier_candidate, = compute(old, first)["auto_candidates"]
        old, new = replace(old, receipts=(valid,)), replace(new, receipts=(valid,))
        frames, setup = (old, new), (first, next_setup)
        first_record = record(None, old, first, (scope,))
        stale = record(event, new, next_setup, (scope,), candidates=(joined.Candidate("AUTO", earlier_candidate),))
        records = (first_record, stale)
        outcome = joined.replay(log, frames, setup, authority=law(log, frames, (scope,), setup, records, gate=True),
                                observed_plans=records)
        caught, = outcome["steps"]
        self.assertEqual(row(outcome["initial"], scope)["coverage"], "COVERED")
        self.assertEqual(row(outcome["initial"], scope)["plan_reason"], "already_covered")
        self.assertEqual(outcome["initial"]["stage_gate"], "READY")
        self.assertEqual(row(caught, scope)["coverage_gap"], "stale_receipt")
        self.assertEqual(row(caught, scope)["plan_state"], "SCHEDULABLE")
        self.assertEqual(row(caught, scope)["plan_observation"], "CANDIDATE_BINDING_MISMATCH")
        self.assertIsNone(outcome["first_observed_omission"])
        self.assertNotIn("nonpublic-evidence-ref", repr(outcome))

        # The producer's exact new descriptor matches; an old envelope proves nothing.
        current, = compute(new, next_setup)["auto_candidates"]
        for offered, evidence in ((replace(stale, candidates=(joined.Candidate("AUTO", current),)), "MATCH"),
                                  (replace(stale, generation=7), "WRONG_FRAME_BINDING"),
                                  (replace(stale, scopes=(), candidates=()), "UNOBSERVED")):
            with self.subTest(evidence=evidence):
                signed = (first_record, offered)
                replay = joined.replay(log, frames, setup, authority=law(log, frames, (scope,), setup, signed),
                                       observed_plans=signed)
                self.assertEqual(row(replay["steps"][0], scope)["plan_observation"], evidence)
                self.assertIsNone(replay["first_observed_omission"])

    def test_confirmed_failure_is_neither_cover_nor_a_claim_of_missed_delivery(self):
        data = capture(wired=False)
        frame = capture_frame(data, catalog=(port,))
        scoped = active(frame, "port")["scope"]
        plan = settings(frame, 1, preferences=(("port", "AUTO"),))
        real = signed_receipt(frame, plan, "port", verdict="FAIL")
        frames, cfg = (replace(frame, receipts=(real,)),), (plan,)
        log = EventLog(data.snapshot())
        result = joined.replay(log, frames, cfg, authority=law(log, frames, (scoped,), cfg, gate=True))
        item = row(result["initial"], scoped)
        self.assertEqual((item["coverage"], item["coverage_gap"]), ("FAILED", "receipt_fail"))
        self.assertEqual((item["plan_state"], item["plan_observation"]), ("SCHEDULABLE", "UNOBSERVED"))
        self.assertEqual(result["initial"]["stage_gate"], "BLOCKED")
        self.assertIsNone(result["first_observed_omission"])
        self.assertNotIn("nonpublic-evidence-ref", repr(result))

    def test_unaccounted_scoped_required_activation_is_detected_without_assuming_delivery(self):
        data = capture(wired=False)
        frame = capture_frame(data, catalog=(port,))
        scope = active(frame, "port")["scope"]
        setup = settings(frame, 1, preferences=(("port", "AUTO"),))
        log = EventLog(data.snapshot())
        authority = law(log, (frame,), (scope,), (setup,))
        actual = check_plan.project

        def drop(*args, **kw):
            return actual(*args, **kw) | {"auto_candidates": ()}

        with patch.object(check_plan, "project", side_effect=drop):
            value = joined.replay(log, (frame,), (setup,), authority=authority)
        item = row(value["initial"], scope)
        self.assertEqual(item["plan_state"], "UNACCOUNTED")
        self.assertEqual(value["first_required_gap"]["reason"], "planner_decision_missing")
        self.assertIsNone(value["first_observed_omission"])

    def test_partial_scope_during_catalog_change_is_not_withdrawn_until_actual_proof(self):
        known = rules.Fragment("known connector", "connector-zone", "top", 130)
        unresolved = rules.Fragment("unresolved connector", None, None, 130)
        distinct = rules.Fragment("verified bottom", "connector-zone", "bottom", 130)
        a = connector_frame("saved-native-a", (known,))
        revised = replace(a.catalog[0], version="2", source="new recorded policy catalog")
        b = connector_frame("saved-native-b", (unresolved,), catalog=(revised,))
        c = connector_frame("saved-native-c", (distinct,), catalog=(revised,))
        frames = (a, b, c)
        log = EventLog(a.view.facts)
        first = new_event(log, a.view.facts, b.view.facts, "new catalog but view partial")
        new_event(log, b.view.facts, c.view.facts, "complete disjoint evidence")
        scope = active(a, "connector")["scope"]
        pending = active(b, "connector")["scope"]
        setup = tuple(settings(frame, i, preferences=(("connector", "AUTO"),) if i != 3 else ())
                      for i, frame in enumerate(frames, 1))
        old, = compute(a, setup[0])["auto_candidates"]
        raw = rules.committed(first, a.view, b.view, b.catalog, previous_rules=a.catalog)
        self.assertIn(scope, {r["scope"] for r in raw["withdrawn"]})
        observed = (record(first, b, setup[1], (scope,), candidates=(joined.Candidate("AUTO", old),)),)
        got = joined.replay(log, frames, setup, authority=law(log, frames, (scope, pending), setup, observed),
                            observed_plans=observed)
        before, known_after = got["steps"]
        self.assertEqual((row(before, scope)["plan_state"], row(before, scope)["coverage"],
                          row(before, scope)["plan_observation"]),
                         ("UNKNOWN_SCOPE", "NOT_OBSERVED", "UNEXPECTED_CANDIDATE"))
        self.assertEqual((row(before, pending)["plan_state"], row(before, pending)["coverage_gap"]),
                         ("WAITING_FOR_INPUTS", "waiting_for_inputs"))
        self.assertEqual(row(known_after, scope)["plan_state"], "WITHDRAWN")
        self.assertIsNone(got["first_observed_omission"])
        self.assertFalse(got["authorizes_cancellation"])

    def test_manual_budget_optional_disabled_and_hard_disabled_are_distinct(self):
        a = capture()
        b = capture(a, title="same scope after label change")
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        soft = replace(line, hard=False, rule_id="advisory", validator="advice")
        frames = tuple(capture_frame(d, catalog=(port, line, soft)) for d in (a, b))
        prefs = (("port", "MANUAL"), ("line", "AUTO"), ("advisory", "DISABLED"))
        before = settings(frames[0], 1, preferences=prefs, budget=check_plan.DispatchBudget(0, 20))
        after = settings(frames[1], 2, preferences=(("port", "DISABLED"), ("line", "MANUAL"),
                                                   ("advisory", "DISABLED")))
        manual = next(p.target for p in after.preferences if p.execution == "MANUAL")
        after = replace(after, triggered=(manual,))
        setup = (before, after)
        scopes = {name: active(frames[0], name)["scope"] for name in ("port", "line", "advisory")}
        result = joined.replay(log, frames, setup, authority=law(log, frames, scopes.values(), setup))
        old = result["initial"]
        self.assertEqual(row(old, scopes["port"])["plan_state"], "MANUAL_PENDING")
        self.assertEqual(row(old, scopes["line"])["plan_reason"], "over_call_budget")
        self.assertEqual(row(old, scopes["advisory"])["coverage"], "NOT_REQUIRED")
        self.assertEqual(row(old, scopes["advisory"])["plan_reason"], "disabled")
        self.assertEqual(old["required_plan_gaps"], ())
        new, = result["steps"]
        self.assertEqual(row(new, scopes["line"])["plan_reason"], "MANUAL")
        self.assertEqual(row(new, scopes["line"])["plan_state"], "SCHEDULABLE")
        gap = result["first_required_gap"]
        self.assertEqual((gap["scope"], gap["reason"], gap["event_id"]), (scopes["port"], "disabled", event.event_id))
        self.assertIsNone(result["first_observed_omission"])
        self.assertIsNone(new["stage_gate"])

    def test_ungranted_scope_has_no_raw_descriptors_or_budget_total_in_output(self):
        original = capture()
        soft = replace(line, rule_id="private advisory", source="private path", validator="private checker")
        frame = capture_frame(original, catalog=(port, soft))
        chosen = settings(frame, 1, preferences=(("port", "AUTO"), ("private advisory", "AUTO")))
        log = EventLog(original.snapshot())
        scope = active(frame, "port")["scope"]
        hidden = active(frame, "private advisory")["scope"]
        compiled = compute(frame, chosen)
        raw = [joined.Candidate("AUTO", r) for r in compiled["auto_candidates"] if r.key[1] == hidden]
        self.assertEqual(len(raw), 1)
        observation = record(None, frame, chosen, (scope, hidden), candidates=tuple(raw))
        auth = law(log, (frame,), (scope,), (chosen,), (observation,))
        result = joined.replay(log, (frame,), (chosen,), authority=auth, observed_plans=(observation,))
        self.assertEqual(result["first_observed_omission"]["scope"], scope)
        for secret in ("private advisory", "private path", "private checker", "candidate_estimate", hidden):
            self.assertNotIn(secret, repr(result))
        private_grant = law(log, (frame,), (), (chosen,), (observation,))
        blank = joined.replay(log, (frame,), (chosen,), authority=private_grant, observed_plans=(observation,))
        self.assertEqual(blank["initial"]["rows"], ())
        self.assertIsNone(blank["first_observed_omission"])

    def test_wrong_chain_settings_and_unpinned_observation_cannot_create_first_omission(self):
        original = capture(wired=False)
        frame = capture_frame(original, catalog=(port,))
        log = EventLog(original.snapshot())
        setup = settings(frame, 1, preferences=(("port", "AUTO"),))
        scope = active(frame, "port")["scope"]
        req, = compute(frame, setup)["auto_candidates"]
        observed = (record(None, frame, setup, (scope,), candidates=(joined.Candidate("AUTO", req),)),)
        auth = law(log, (frame,), (scope,), (setup,), observed)
        u = replace(observed[0], candidates=())
        with patch.object(check_plan, "project", side_effect=AssertionError("bad binding")):
            failed = joined.replay(log, (frame,), (setup,), authority=auth, observed_plans=(u,))
            self.assertEqual(failed["reason"], "record_binding_mismatch")
            failed = joined.replay(log, (frame,), (replace(setup, generation=2),),
                                   authority=auth, observed_plans=observed)
            self.assertEqual(failed["reason"], "settings_binding_mismatch")
            forged = replace(frame, view=replace(frame.view, missing_collections=("private extra value",)))
            failed = joined.replay(log, (forged,), (setup,), authority=auth, observed_plans=observed)
            self.assertEqual(failed["reason"], "frame_binding_mismatch")
            fake_log = replace(auth.timeline, log_checkpoint="a" * 64)
            failed = joined.replay(log, (frame,), (setup,), authority=replace(auth, timeline=fake_log),
                                   observed_plans=observed)
            self.assertEqual(failed["reason"], "event_chain_unverified")
        self.assertIsNone(failed["first_observed_omission"])

        wrong_catalog = replace(setup, catalog_sha256="0" * 64)
        trust_wrong = law(log, (frame,), (scope,), (wrong_catalog,))
        report = joined.replay(log, (frame,), (wrong_catalog,), authority=trust_wrong)
        self.assertEqual((report["status"], report["reason"]), ("UNKNOWN", "plan_replay_unavailable"))

    def test_duplicate_records_never_appear_verified_or_definitely_absent(self):
        original = capture(wired=False)
        frame = capture_frame(original, catalog=(port,))
        log = EventLog(original.snapshot())
        setup = settings(frame, 4, preferences=(("port", "AUTO"),))
        scope = active(frame, "port")["scope"]
        req, = compute(frame, setup)["auto_candidates"]
        c = joined.Candidate("AUTO", req)
        records = (record(None, frame, setup, (scope,), candidates=(c, c)),)
        result = joined.replay(log, (frame,), (setup,), authority=law(log, (frame,), (scope,), (setup,), records),
                               observed_plans=records)
        self.assertEqual(row(result["initial"], scope)["plan_observation"], "AMBIGUOUS_RECORD")
        self.assertIsNone(result["first_observed_omission"])

    def test_same_generation_history_must_match_settings_and_actual_signed_receipts(self):
        data = capture(wired=False)
        frame = capture_frame(data, catalog=(port,))
        log = EventLog(data.snapshot())
        scope = active(frame, "port")["scope"]
        auto = settings(frame, 7, preferences=(("port", "AUTO"),))
        disabled = settings(frame, 7, preferences=(("port", "DISABLED"),))
        covered = replace(frame, receipts=(signed_receipt(frame, auto, "port"),))
        candidate, = compute(frame, auto)["auto_candidates"]

        def audit(f, cfg, witness):
            records = (witness,)
            result = joined.replay(log, (f,), (cfg,), authority=law(log, (f,), (scope,), (cfg,), records, gate=True),
                                   observed_plans=records)
            return result, row(result["initial"], scope)

        for old_frame, old_setup, old_gate, old_reason in (
                (frame, disabled, "BLOCKED", "disabled"), (covered, auto, "READY", "already_covered")):
            with self.subTest(old_reason=old_reason):
                raw = compute(old_frame, old_setup)
                self.assertEqual((raw["upstream_gate"], raw["auto_candidates"], raw["manual_candidates"]),
                                 (old_gate, (), ()))
                archived = record(None, old_frame, old_setup, (scope,))
                now, cell = audit(frame, auto, archived)
                self.assertEqual((cell["plan_state"], cell["plan_observation"]),
                                 ("SCHEDULABLE", "WRONG_FRAME_BINDING"))
                self.assertIsNone(now["first_observed_omission"])
                then, cell = audit(old_frame, old_setup, archived)
                self.assertEqual((cell["plan_reason"], cell["plan_observation"]),
                                 (old_reason, "NO_CANDIDATE_RECORDED"))
                self.assertIsNone(then["first_observed_omission"])

        faithful = record(None, frame, auto, (scope,), candidates=(joined.Candidate("AUTO", candidate),))
        # Keep the actual complete matching input anchor and only omit the one
        # real emitted descriptor. Distinguish unavailable proof and a true omission.
        for observed, expected in ((faithful, "MATCH"),
                                   (replace(faithful, candidates=()), "CANDIDATE_MISSING"),
                                   (replace(faithful, candidates=(), input_sha256=None), "UNVERIFIED_HISTORICAL_INPUTS")):
            with self.subTest(expected=expected):
                got, cell = audit(frame, auto, observed)
                self.assertEqual(cell["plan_observation"], expected)
                if expected == "CANDIDATE_MISSING":
                    self.assertEqual((got["first_observed_omission"]["scope"],
                                      got["first_observed_omission"]["reason"]), (scope, expected))
                else:
                    self.assertIsNone(got["first_observed_omission"])
                self.assertNotIn("nonpublic-evidence-ref", repr(got))
                if observed.input_sha256 is not None:
                    self.assertNotIn(observed.input_sha256, repr(got))

    def test_complete_inputs_include_manual_trigger_shared_budget_and_other_competitors(self):
        data = capture()
        private = replace(line, rule_id="confidential competing rule", source="confidential origin")
        frame = capture_frame(data, catalog=(port, private))
        log = EventLog(data.snapshot())
        scope = active(frame, "port")["scope"]
        private_scope = active(frame, private.rule_id)["scope"]
        base = settings(frame, 9, preferences=(("port", "MANUAL"),),
                        budget=check_plan.DispatchBudget(1, 6))
        pending = base.preferences[0].target
        current = replace(base, triggered=(pending,))
        compete = settings(frame, 9, preferences=(("port", "MANUAL"), (private.rule_id, "AUTO")),
                           budget=base.budget)
        other = replace(compete.preferences[1], priority=2, owner="confidential owner")
        compete = replace(current, preferences=(current.preferences[0], other))
        current_req, = compute(frame, current)["manual_candidates"]
        self.assertEqual(current_req.key[1], scope)
        for historic, cause in ((base, "manual_trigger_required"),
                                (replace(current, budget=check_plan.DispatchBudget(1, 4)), "over_cost_budget"),
                                (compete, "over_call_budget")):
            with self.subTest(cause=cause):
                has = compute(frame, historic)
                why, = [r["reason"] for r in (*has["manual_pending"], *has["exclusions"])
                        if r["target"].scope == scope]
                self.assertEqual(why, cause)
                historical_candidates = tuple(joined.Candidate("AUTO", r) for r in has["auto_candidates"])
                archives = (record(None, frame, historic, (scope, private_scope), candidates=historical_candidates),)
                observed = joined.replay(log, (frame,), (current,),
                                         authority=law(log, (frame,), (scope,), (current,), archives),
                                         observed_plans=archives)
                self.assertEqual(row(observed["initial"], scope)["plan_observation"], "WRONG_FRAME_BINDING")
                self.assertIsNone(observed["first_observed_omission"])
                self.assertEqual(observed["initial"]["records_without_activation"], ())
                for hidden in (private_scope, private.rule_id, private.source, other.owner, "candidate_estimate"):
                    self.assertNotIn(hidden, repr(observed))
                self.assertIsNone(observed["initial"]["stage_gate"])

        # A wrong or ungranted descriptor copied under a trusted current
        # envelope does not prove this historical candidate is the same work.
        wrong_owner = replace(current_req, owner=other.owner)
        archives = (record(None, frame, current, (scope,), candidates=(joined.Candidate("MANUAL", wrong_owner),)),)
        result = joined.replay(log, (frame,), (current,), authority=law(log, (frame,), (scope,), (current,), archives),
                               observed_plans=archives)
        self.assertEqual(row(result["initial"], scope)["plan_observation"], "CANDIDATE_BINDING_MISMATCH")
        self.assertIsNone(result["first_observed_omission"])
        self.assertNotIn(other.owner, repr(result))

    def test_rule_change_and_archive_outside_reader_scope_are_not_comparable(self):
        a = capture()
        b = capture(a, title="later save")
        log = EventLog(a.snapshot())
        committed = deliver(log, a, b)
        older = capture_frame(a, catalog=(port, line))
        same_save_earlier_rules = capture_frame(b, catalog=(port, line))
        newer = capture_frame(b, catalog=(replace(port, version="2", source="new rule source"), line))
        early = settings(older, 1, preferences=(("port", "AUTO"),))
        old_rules = settings(same_save_earlier_rules, 2, preferences=(("port", "DISABLED"),))
        actual = settings(newer, 2, preferences=(("port", "AUTO"),))
        self.assertFalse(compute(same_save_earlier_rules, old_rules)["auto_candidates"])
        req, = compute(newer, actual)["auto_candidates"]
        scope, other_scope = req.key[1], active(newer, "line")["scope"]
        self.assertEqual(active(older, "port")["scope"], scope)
        frames, configs = (older, newer), (early, actual)
        earlier = record(committed, same_save_earlier_rules, old_rules, (scope,))
        faithful = record(committed, newer, actual, (scope,), candidates=(joined.Candidate("AUTO", req),))
        for archive, allowed, expected in ((earlier, (other_scope, scope), "WRONG_FRAME_BINDING"),
                                          (faithful, (other_scope, scope), "MATCH"),
                                          (faithful, (other_scope,), None)):
            with self.subTest(expected=expected):
                records = (archive,)
                out = joined.replay(log, frames, configs, authority=law(log, frames, allowed, configs, records),
                                    observed_plans=records)
                if scope in allowed:
                    self.assertEqual(row(out["steps"][0], scope)["plan_observation"], expected)
                else:
                    self.assertNotIn(scope, repr(out))
                self.assertIsNone(out["first_observed_omission"])

    def test_same_save_with_unknown_fragment_is_not_a_complete_historical_plan(self):
        known = rules.Fragment("same fragment", "connector-zone", "top", 130)
        complete = connector_frame("one saved version", (known,))
        subjects = complete.view.subjects
        partial_subjects = tuple(replace(s, fragments=(replace(known, layer=None),))
                                 if s.fragments == (known,) else s for s in subjects)
        partial = replace(complete, view=replace(complete.view, subjects=partial_subjects))
        cfg = settings(complete, 3, preferences=(("connector", "AUTO"),))
        scope = active(complete, "connector")["scope"]
        self.assertEqual(active(partial, "connector")["scope"], scope)
        self.assertEqual(active(partial, "connector")["execution"], "WAITING")
        self.assertEqual(complete.view.facts.fingerprint, partial.view.facts.fingerprint)
        self.assertEqual(compute(partial, cfg)["auto_candidates"], ())
        self.assertEqual(len(compute(complete, cfg)["auto_candidates"]), 1)
        witness = (record(None, partial, cfg, (scope,)),)
        log = EventLog(complete.view.facts)
        for frame, state, observation in (
                (partial, "WAITING_FOR_INPUTS", "NO_CANDIDATE_RECORDED"),
                (complete, "SCHEDULABLE", "WRONG_FRAME_BINDING")):
            with self.subTest(state=state):
                got = joined.replay(log, (frame,), (cfg,), authority=law(log, (frame,), (scope,), (cfg,), witness),
                                    observed_plans=witness)
                cell = row(got["initial"], scope)
                self.assertEqual((cell["plan_state"], cell["plan_observation"]), (state, observation))
                self.assertIsNone(got["first_observed_omission"])

    def test_authenticated_ungranted_shards_cannot_change_the_visible_history(self):
        first = capture()
        later = capture(first, title="separate saved point")
        log = EventLog(first.snapshot())
        event = deliver(log, first, later)
        secret_rule = replace(line, rule_id="ungranted rule", validator="ungranted check", source="ungranted source")
        frames = tuple(capture_frame(data, catalog=(port, secret_rule)) for data in (first, later))
        configs = tuple(settings(frame, gen, preferences=(("port", "AUTO"), (secret_rule.rule_id, "AUTO")))
                        for gen, frame in enumerate(frames, 7))
        public, hidden = (active(frames[0], name)["scope"] for name in ("port", secret_rule.rule_id))
        produced = [{r.key[1]: joined.Candidate("AUTO", r) for r in compute(f, c)["auto_candidates"]}
                    for f, c in zip(frames, configs)]
        self.assertEqual(set(produced[0]), {public, hidden})
        actual = record(None, frames[0], configs[0], (public,))
        secret = record(None, frames[0], configs[0], (hidden,), candidates=(produced[0][hidden],))
        another = record(event, frames[1], configs[1], (hidden,), candidates=(produced[1][hidden],))
        detached = replace(secret, event_id="ungranted detached event")
        combined = record(None, frames[0], configs[0], (public, hidden), candidates=(produced[0][hidden],))
        plain = (actual,)

        def observed(records):
            auth = law(log, frames, (public,), configs, records)
            return joined.replay(log, frames, configs, authority=auth, observed_plans=records)

        baseline = observed(plain)
        self.assertEqual(baseline["first_observed_omission"]["scope"], public)
        for values in ((secret, actual), (actual, secret), (actual, another), (actual, detached),
                       (secret, combined, detached, another, secret), (actual, replace(secret, input_sha256=None))):
            with self.subTest(size=len(values), order=values[0].scopes == (public,)):
                out = observed(values)
                self.assertEqual(out, baseline)
                for hidden_value in (hidden, secret_rule.rule_id, secret_rule.validator, secret_rule.source,
                                     "ungranted detached event"):
                    self.assertNotIn(hidden_value, repr(out))
        # Filtering is *after* the independently supplied whole-archive pin.
        forged = joined.replay(log, frames, configs, authority=law(log, frames, (public,), configs, plain),
                               observed_plans=(actual, secret))
        self.assertEqual((forged["status"], forged["reason"]), ("UNKNOWN", "record_binding_mismatch"))

    def test_real_overlapping_shards_cannot_supply_authorized_missing_or_matched_evidence(self):
        data = capture()
        third = replace(line, rule_id="independent path", validator="path checker")
        frame = capture_frame(data, catalog=(port, line, third))
        log = EventLog(data.snapshot())
        setup = settings(frame, 2, preferences=(("port", "AUTO"), ("line", "AUTO"), (third.rule_id, "AUTO")),
                         budget=check_plan.DispatchBudget(3, 20))
        a, b, c = (active(frame, name)["scope"] for name in ("port", "line", third.rule_id))
        produced = {r.key[1]: joined.Candidate("AUTO", r) for r in compute(frame, setup)["auto_candidates"]}
        self.assertEqual(set(produced), {a, b, c})
        shard_ab = record(None, frame, setup, (a, b), candidates=(produced[a],))
        shard_bc = record(None, frame, setup, (b, c))
        single_b = record(None, frame, setup, (b,))
        for records in ((shard_ab, shard_bc), (shard_bc, shard_ab), (shard_ab, shard_bc, single_b)):
            auth = law(log, (frame,), (a, b, c), (setup,), records)
            result = joined.replay(log, (frame,), (setup,), authority=auth, observed_plans=records)
            self.assertEqual(result["status"], "REPLAYED")
            self.assertEqual([row(result["initial"], scope)["plan_observation"] for scope in (a, b, c)],
                             ["MATCH", "AMBIGUOUS_RECORD", "CANDIDATE_MISSING"])
            self.assertEqual(result["first_observed_omission"]["scope"], c)

        # A same-stable-scope overlap must not be hidden just because one
        # fragment has a bad input anchor, or because the observer sees only B.
        incompatible = replace(shard_bc, input_sha256="0" * 64)
        for allowed in ((b,), (a, b, c)):
            records = shard_ab, incompatible
            auth = law(log, (frame,), allowed, (setup,), records)
            result = joined.replay(log, (frame,), (setup,), authority=auth, observed_plans=records)
            self.assertEqual(row(result["initial"], b)["plan_observation"], "AMBIGUOUS_RECORD")
            if c in allowed:
                self.assertEqual(row(result["initial"], c)["plan_observation"], "WRONG_FRAME_BINDING")
            self.assertIsNone(result["first_observed_omission"])

    def test_authorized_off_chain_record_does_not_corroborate_or_obscure_other_scope(self):
        data = capture()
        frame = capture_frame(data, catalog=(port, line))
        log = EventLog(data.snapshot())
        setup = settings(frame, 1, preferences=(("port", "AUTO"), ("line", "AUTO")))
        a, b = (active(frame, name)["scope"] for name in ("port", "line"))
        self.assertEqual({r.key[1] for r in compute(frame, setup)["auto_candidates"]}, {a, b})
        a_record = record(None, frame, setup, (a,))
        b_wrong = replace(record(None, frame, setup, (b,)), event_id="noncurrent chain identifier")
        records = a_record, b_wrong
        auth = law(log, (frame,), (a, b), (setup,), records)
        result = joined.replay(log, (frame,), (setup,), authority=auth, observed_plans=records)
        self.assertEqual(result["status"], "REPLAYED")
        self.assertEqual(row(result["initial"], b)["plan_observation"], "UNOBSERVED")
        self.assertEqual(result["plan_history_diagnostics"],
                         (dict(scope=b, status="RECORD_NOT_ON_AUTHORIZED_CHAIN"),))
        self.assertEqual(row(result["initial"], a)["plan_observation"], "CANDIDATE_MISSING")
        self.assertEqual(result["first_observed_omission"]["scope"], a)
        self.assertNotIn(b_wrong.event_id, repr(result))

    def test_same_native_scope_in_two_real_projects_never_shares_history_including_empty_export(self):
        def observed_project(name):
            left = saved_port(name)
            right = saved_port(name, left)
            log = EventLog(left.snapshot())
            event = deliver(log, left, right)
            frames = tuple(capture_frame(d, catalog=(port,)) for d in (left, right))
            cfg = tuple(settings(f, i, preferences=(("port", "AUTO"),)) for i, f in enumerate(frames, 1))
            scope = active(frames[0], "port")["scope"]
            candidates = [joined.Candidate("AUTO", compute(f, s)["auto_candidates"][0]) for f, s in zip(frames, cfg)]
            recs = tuple(record(e, f, s, (scope,), candidates=(candidate,))
                         for e, f, s, candidate in zip((None, event), frames, cfg, candidates))
            return log, frames, cfg, scope, recs

        local, frames, cfg, scope, faithful = observed_project("permitted project")
        foreign, other_frames, other_cfg, shared, unrelated = observed_project("ungranted project")
        self.assertEqual(scope, shared)  # The real rule scope identity excludes the project.
        self.assertNotEqual(faithful[1].event_id, unrelated[1].event_id)
        actual_b = joined.replay(foreign, other_frames, other_cfg,
                                 authority=law(foreign, other_frames, (shared,), other_cfg, unrelated),
                                 observed_plans=unrelated)
        self.assertEqual(row(actual_b["steps"][0], shared)["plan_observation"], "MATCH")
        prior, later = faithful
        missing = replace(later, candidates=())
        authentic = prior, missing

        def audit(records, auth=None):
            return joined.replay(local, frames, cfg, authority=auth or law(local, frames, (scope,), cfg, records),
                                 observed_plans=records)

        baseline = audit(authentic)
        self.assertEqual((row(baseline["initial"], scope)["plan_observation"],
                          row(baseline["steps"][0], scope)["plan_observation"]), ("MATCH", "CANDIDATE_MISSING"))
        self.assertEqual(baseline["first_observed_omission"]["event_id"], missing.event_id)
        foreign_zero, foreign_event = unrelated
        for added in ((foreign_zero,), (foreign_event,), unrelated,
                      (replace(foreign_zero, candidates=()), replace(foreign_event, candidates=())),
                      (replace(foreign_event, event_id=missing.event_id, candidates=()),),
                      (replace(missing, origin=None),)):
            for records in (authentic + added, added[::-1] + authentic[::-1]):
                with self.subTest(added=len(added), reverse=records[0] != prior):
                    result = audit(records)
                    self.assertEqual(result, baseline)
                    self.assertNotIn("ungranted project", repr(result))
        self.assertIsNone(audit((replace(missing, origin=None),))["first_observed_omission"])
        wrong_anchor = audit(authentic + unrelated, law(local, frames, (scope,), cfg, authentic))
        self.assertEqual((wrong_anchor["status"], wrong_anchor["reason"]), ("UNKNOWN", "record_binding_mismatch"))
        same_project_repeat = audit((prior, missing, missing))
        self.assertEqual(row(same_project_repeat["steps"][0], scope)["plan_observation"], "AMBIGUOUS_RECORD")
        self.assertIsNone(same_project_repeat["first_observed_omission"])

    def test_same_project_real_other_domain_is_not_native_history_even_for_empty_export(self):
        native_a = capture(wired=False)
        native_b = capture(native_a, wired=False, title="native readback")
        logical_a, logical_b = channel("1"), replace(channel("2"), title="logic title changed")
        log = EventLog(native_a.snapshot(), logical_a.snapshot())
        ev_logical = deliver(log, logical_a, logical_b)
        ev_native = deliver(log, native_a, native_b)
        local_frames = tuple(capture_frame(n, catalog=(port,)) for n in (native_a, native_b))
        local_cfg = tuple(settings(f, n, preferences=(("port", "AUTO"),)) for n, f in enumerate(local_frames, 1))
        policy = replace(port, selector=rules.Selector(roles=("channel",)), domain="logical")
        logic_frames = tuple(activation_timeline.Frame(rule_inputs.project(x), (policy,)) for x in (logical_a, logical_b))
        logic_cfg = tuple(settings(f, n, preferences=(("port", "AUTO"),)) for n, f in enumerate(logic_frames, 1))
        scope = active(local_frames[1], "port")["scope"]
        other_scope = active(logic_frames[1], "port")["scope"]
        self.assertNotEqual(scope, other_scope)
        native = record(ev_native, local_frames[1], local_cfg[1], (scope,))
        logic = record(ev_logical, logic_frames[1], logic_cfg[1], (other_scope,))
        truth = joined.replay(log, logic_frames, logic_cfg,
                              authority=joined.Authority(approvals(log, logic_frames, (other_scope,), domain="logical"),
                                                         joined.settings_fingerprint(logic_cfg),
                                                         joined.plan_records_fingerprint((logic,))),
                              observed_plans=(logic,))
        self.assertEqual(truth["first_observed_omission"]["event_id"], ev_logical.event_id)

        def audit(records):
            return joined.replay(log, local_frames, local_cfg,
                                 authority=law(log, local_frames, (scope,), local_cfg, records), observed_plans=records)
        original = audit((native,))
        self.assertEqual(original["first_observed_omission"]["event_id"], ev_native.event_id)
        # A coverage label and even the local event label do not supersede
        # independently captured provenance from another domain.
        for added in (logic, replace(logic, scopes=(scope,)),
                      replace(logic, scopes=(scope,), event_id=ev_native.event_id)):
            result = audit((added, native))
            self.assertEqual(result, original)
            self.assertNotIn(ev_logical.event_id, repr(result))

        # Check the optional activation route against the same mixed-domain
        # EventLog and an independently captured logical committed report.
        logical_observation = activation_record(ev_logical, *logic_frames, (scope,))
        for supplied in ((logical_observation,), (replace(logical_observation, report={}),),
                         (replace(logical_observation, event_id=ev_native.event_id),)):
            authority = law(log, local_frames, (scope,), local_cfg, (native,), activations=supplied)
            result = joined.replay(log, local_frames, local_cfg, authority=authority, observed_plans=(native,),
                                   observed_activations=supplied)
            self.assertEqual(result, original)

    def test_actual_event_content_not_only_its_label_authenticates_the_archived_point(self):
        a = capture(wired=False)
        b = capture(a, wired=False, title="one committed change")
        log = EventLog(a.snapshot())
        local = deliver(log, a, b)
        external_branch = EventLog(a.snapshot())
        fork, _ = record_commit(external_branch, a, b, kind="native_readback",
                                operation_id="another trusted operation", cause_id="different provenance",
                                sequence=1, parent_event_id=None)
        frames = tuple(capture_frame(x, catalog=(port,)) for x in (a, b))
        setup = tuple(settings(f, n, preferences=(("port", "AUTO"),)) for n, f in enumerate(frames, 1))
        scope = active(frames[1], "port")["scope"]
        local_record = record(local, frames[1], setup[1], (scope,))
        other_point = record(fork, frames[1], setup[1], (scope,))
        self.assertNotEqual(other_point.origin, local_record.origin)
        self.assertEqual(other_point.snapshot_sha256, local_record.snapshot_sha256)
        self.assertEqual(other_point.input_sha256, local_record.input_sha256)
        with self.assertRaises(ValueError):
            joined.plan_origin(frames[0], event=local)

        for archive, expected in (
                ((local_record,), "CANDIDATE_MISSING"),
                ((replace(other_point, event_id=local.event_id),), "UNOBSERVED"),
                ((replace(local_record, origin=joined.plan_origin(frames[1])),), "UNOBSERVED"),
                ((replace(local_record, input_sha256=None),), "UNVERIFIED_HISTORICAL_INPUTS"),
                ((replace(local_record, snapshot_sha256="a" * 64),), "WRONG_FRAME_BINDING")):
            result = joined.replay(log, frames, setup, authority=law(log, frames, (scope,), setup, archive),
                                   observed_plans=archive)
            self.assertEqual(row(result["steps"][0], scope)["plan_observation"], expected)
            self.assertEqual(result["first_observed_omission"] is not None, expected == "CANDIDATE_MISSING")
            if expected == "UNOBSERVED":
                self.assertEqual(result["plan_history_diagnostics"],
                                 (dict(scope=scope, status="RECORD_NOT_ON_AUTHORIZED_CHAIN"),))
            else:
                self.assertNotIn("plan_history_diagnostics", result)
            self.assertNotIn(fork.event_id, repr(result))

    def test_independently_archived_same_scope_from_other_project_has_no_effect_on_either_route(self):
        def producer(name):
            a = saved_port(name)
            b = saved_port(name, a)
            log = EventLog(a.snapshot())
            event = deliver(log, a, b)
            frames = tuple(capture_frame(x, catalog=(port,)) for x in (a, b))
            cfg = tuple(settings(f, n, preferences=(("port", "AUTO"),)) for n, f in enumerate(frames, 1))
            scope = active(frames[1], "port")["scope"]
            self.assertEqual(len(compute(frames[1], cfg[1])["auto_candidates"]), 1)
            return log, event, frames, cfg, scope, (record(event, frames[1], cfg[1], (scope,)),)

        log, e, local, setup, selected, plans = producer("permitted project")
        foreign, f, remote, remote_setup, collision, remote_plans = producer("not permitted project")
        self.assertEqual(selected, collision)
        a = activation_record(e, *local, (selected,))
        b = activation_record(f, *remote, (collision,))
        real_b = joined.replay(foreign, remote, remote_setup,
                               authority=law(foreign, remote, (collision,), remote_setup, remote_plans,
                                             activations=(b,)), observed_plans=remote_plans, observed_activations=(b,))
        self.assertEqual(real_b["steps"][0]["observation"], "COMPARED")
        self.assertEqual(real_b["first_observed_omission"]["event_id"], f.event_id)

        def audit(observations, plan_records, *, verified=True):
            authority = law(log, local, (selected,), setup, plan_records,
                            activations=observations if verified else None)
            return joined.replay(log, local, setup, authority=authority, observed_plans=plan_records,
                                 observed_activations=observations)

        baseline = audit((), plans)
        compared = audit((a,), plans)
        self.assertEqual((compared["steps"][0]["observation"], compared["first_observed_omission"]),
                         ("COMPARED", baseline["first_observed_omission"]))
        self.assertIsNotNone(baseline["first_observed_omission"])
        empty_remote = replace(b, report={})
        for foreign_records in ((b,), (empty_remote,), (replace(empty_remote, event_id=e.event_id),), (b, b)):
            for imported in (foreign_records + (a,), (a,) + foreign_records):
                self.assertEqual(audit(imported, plans + remote_plans), compared)
            self.assertEqual(audit(foreign_records, plans + remote_plans), baseline)
        self.assertNotIn(f.event_id, repr(compared))
        for proofless in ((activation_timeline.Observation(e.event_id, a.report),),
                          (activation_timeline.Observation(f.event_id, b.report),),
                          (a, b)):
            self.assertEqual(audit(proofless, plans, verified=False), baseline)
        self.assertEqual(audit((activation_timeline.Observation(e.event_id, a.report),), plans), baseline)

    def test_authorized_activation_fragments_preserve_local_errors_without_affecting_plan(self):
        a = capture()
        b = capture(a, title="second save")
        c = capture(b, title="third save")
        log = EventLog(a.snapshot())
        first, later = deliver(log, a, b), deliver(log, b, c)
        frames = tuple(capture_frame(d) for d in (a, b, c))
        cfg = tuple(settings(f, n, preferences=(("port", "AUTO"), ("line", "AUTO")))
                    for n, f in enumerate(frames, 1))
        scope, other = (active(frames[1], name)["scope"] for name in ("port", "line"))
        expected = {r.key[1] for r in compute(frames[1], cfg[1])["auto_candidates"]}
        self.assertEqual(expected, {scope, other})
        plans = (record(first, frames[1], cfg[1], (scope,)),)
        a1 = activation_record(first, frames[0], frames[1], (scope,))
        a2 = activation_record(later, frames[1], frames[2], (scope,))
        b1 = activation_record(first, frames[0], frames[1], (other,))
        no_for_b = replace(b1, report=b1.report | {"mode": "out-of-scope archive"})
        wrong_a = replace(a1, report=a1.report | {"catalog_hash": "0" * 64})
        detached_b = replace(b1, event_id="unrelated B")
        off_a = replace(a1, event_id="known permitted scope but wrong event")
        noise = {"scope": other, "bad data": "hidden stuff outside authorized slice"}
        augmented = replace(a1, scopes=(scope, other),
                            report=a1.report | {"activations": a1.report["activations"] + [None, noise],
                                                "generic operator note": "never sent to the reader"})

        def audit(observations, granted=(scope,), *, pinned=None):
            grant = law(log, frames, granted, cfg, plans,
                        activations=observations if pinned is None else pinned)
            return joined.replay(log, frames, cfg, authority=grant, observed_plans=plans,
                                 observed_activations=observations)

        orig = audit((a1, a2))
        self.assertEqual([s["observation"] for s in orig["steps"]], ["COMPARED", "COMPARED"])
        self.assertEqual(audit((detached_b, augmented, no_for_b, a2)), orig)
        self.assertEqual(audit((a2, augmented, b1)), orig)
        omission = orig["first_observed_omission"]
        self.assertEqual(omission["event_id"], first.event_id)
        duplicate = audit((a1, a1, a2, b1), (scope, other))
        self.assertEqual(duplicate["steps"][0]["observation"], "PARTIAL")
        self.assertEqual({r["scope"]: r["status"] for r in duplicate["steps"][0]["activation_observations"]},
                         {scope: "AMBIGUOUS_RECORD", other: "COMPARED"})
        self.assertEqual(duplicate["steps"][1]["activation_observations"],
                         (dict(scope=scope, status="COMPARED"),))
        self.assertEqual(duplicate["first_observed_omission"], omission)

        wrong = audit((wrong_a, a2))
        self.assertEqual(wrong["steps"][0]["observation"], "WRONG_EVENT_BINDING")
        self.assertIn(dict(reason="recorded_binding_mismatch", field="binding"),
                      wrong["steps"][0]["deviations"][0]["reasons"])
        self.assertEqual(wrong["first_observed_omission"], omission)
        # An empty history body cannot compare just because the origin was genuine.
        empty = audit((replace(a1, report={}), a2))
        self.assertEqual(empty["steps"][0]["observation"], "WRONG_EVENT_BINDING")
        self.assertEqual(empty["first_observed_omission"], omission)

        off = audit((off_a, a1, a2))
        self.assertEqual(off["activation_history_diagnostics"],
                         (dict(scope=scope, status="RECORD_NOT_ON_AUTHORIZED_CHAIN"),))
        self.assertEqual(off["steps"], orig["steps"])
        self.assertEqual(off["first_observed_omission"], omission)
        self.assertNotIn(off_a.event_id, repr(off))

        tampered = audit((a1, a2, no_for_b), pinned=(a1, a2))
        self.assertEqual(tampered["activation_history_status"], "UNVERIFIED_ARCHIVE")
        self.assertEqual([s["observation"] for s in tampered["steps"]], ["UNOBSERVED", "UNOBSERVED"])
        self.assertEqual(tampered["first_observed_omission"], omission)

    def test_actually_missing_scoped_activation_rows_are_a_separate_verified_deviation(self):
        a = capture(wired=False)
        b = capture(a, wired=False, title="new caption")
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        frames = tuple(capture_frame(x, catalog=(port,)) for x in (a, b))
        cfg = tuple(settings(f, i, preferences=(("port", "AUTO"),)) for i, f in enumerate(frames, 1))
        scope = active(frames[1], "port")["scope"]
        planned = record(event, frames[1], cfg[1], (scope,))
        accepted = activation_record(event, *frames, (scope,))
        self.assertTrue(accepted.report["activations"])
        raw = accepted.report | {"activations": [], "other": "confidential historic diagnostic"}
        archived = (replace(accepted, report=raw),)
        result = joined.replay(log, frames, cfg, authority=law(log, frames, (scope,), cfg, (planned,), activations=archived),
                               observed_plans=(planned,), observed_activations=archived)
        self.assertEqual(result["steps"][0]["observation"], "COMPARED")
        self.assertEqual(row(result["steps"][0], scope)["plan_observation"], "CANDIDATE_MISSING")
        self.assertEqual(result["first_observed_omission"]["event_id"], event.event_id)
        self.assertEqual(result["first_deviations"][0]["reasons"],
                         (dict(reason="recorded_scope_missing", field="activations"),))
        self.assertNotIn("confidential historic diagnostic", repr(result))

    def test_genuine_same_project_sibling_reports_diagnostics_without_obscuring_selected_points(self):
        initial = capture(wired=False)
        chosen = capture(initial, wired=False, title="selected change")
        sibling = capture(initial, wired=False, title="separate sibling change")
        local, other = EventLog(initial.snapshot()), EventLog(initial.snapshot())
        selected_event, branch_event = deliver(local, initial, chosen), deliver(other, initial, sibling)
        local_frames = tuple(capture_frame(x, catalog=(port,)) for x in (initial, chosen))
        branch_frames = local_frames[0], capture_frame(sibling, catalog=(port,))
        scopes = tuple(active(f, "port")["scope"] for f in (*local_frames, branch_frames[1]))
        public, = set(scopes)
        self.assertEqual(selected_event.before, branch_event.before)
        self.assertEqual(selected_event.after.revision, branch_event.after.revision)
        self.assertNotEqual(selected_event.after.fingerprint, branch_event.after.fingerprint)
        self.assertNotEqual(selected_event.event_id, branch_event.event_id)
        local_setup = tuple(settings(f, n, preferences=(("port", "AUTO"),)) for n, f in enumerate(local_frames, 8))
        branch_setup = local_setup[0], settings(branch_frames[1], 9, preferences=(("port", "AUTO"),))
        first_req, = compute(local_frames[0], local_setup[0])["auto_candidates"]
        later_req, = compute(branch_frames[1], branch_setup[1])["auto_candidates"]
        initial_match = record(None, local_frames[0], local_setup[0], (public,),
                               candidates=(joined.Candidate("AUTO", first_req),))
        confirmed_omission = record(selected_event, local_frames[1], local_setup[1], (public,))
        branch_witness = record(branch_event, branch_frames[1], branch_setup[1], (public,),
                                candidates=(joined.Candidate("AUTO", later_req),))
        branch_archive = initial_match, branch_witness
        correct_branch = joined.replay(other, branch_frames, branch_setup,
                                       authority=law(other, branch_frames, (public,), branch_setup, branch_archive),
                                       observed_plans=branch_archive)
        self.assertEqual(row(correct_branch["steps"][0], public)["plan_observation"], "MATCH")

        def audit(plans, activations=()):
            return joined.replay(local, local_frames, local_setup,
                                 authority=law(local, local_frames, (public,), local_setup, plans,
                                               activations=activations),
                                 observed_plans=plans, observed_activations=activations)

        authentic = initial_match, confirmed_omission
        base = audit(authentic)
        expected_diag = (dict(scope=public, status="RECORD_NOT_ON_AUTHORIZED_CHAIN"),)
        self.assertEqual((row(base["initial"], public)["plan_observation"],
                          row(base["steps"][0], public)["plan_observation"]), ("MATCH", "CANDIDATE_MISSING"))
        self.assertEqual(base["first_observed_omission"]["event_id"], selected_event.event_id)
        for branch in (branch_witness, replace(branch_witness, candidates=()),
                       replace(branch_witness, event_id=selected_event.event_id, candidates=())):
            for combined in ((branch, *authentic), (*authentic, branch),
                             (*authentic, branch, branch)):
                outcome = audit(combined)
                self.assertEqual(outcome, base | {"plan_history_diagnostics": expected_diag})
                for hidden in (branch_event.event_id, branch.origin.point_sha256, branch.snapshot_sha256):
                    self.assertNotIn(hidden, repr(outcome))
            wrong_only = audit((branch,))
            self.assertEqual(wrong_only, audit(()) | {"plan_history_diagnostics": expected_diag})
            self.assertIsNone(wrong_only["first_observed_omission"])
        duplicate = audit((*authentic, branch_witness, confirmed_omission))
        self.assertEqual(row(duplicate["steps"][0], public)["plan_observation"], "AMBIGUOUS_RECORD")
        self.assertIsNone(duplicate["first_observed_omission"])
        self.assertEqual(duplicate["plan_history_diagnostics"], expected_diag)
        # The optional diagnostic channel keeps the same point isolation.
        local_act = activation_record(selected_event, *local_frames, (public,))
        branch_act = activation_record(branch_event, *branch_frames, (public,))
        both = audit((*authentic, branch_witness), (local_act, branch_act))
        self.assertEqual(both, audit(authentic, (local_act,)) |
                         {"plan_history_diagnostics": expected_diag, "activation_history_diagnostics": expected_diag})
