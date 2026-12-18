"""Y06: actual committed/complete rule calls over trusted public synthetic history."""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import activation_timeline as timeline, rule_inputs, rules
from forgepcb.events import EngineeringEvent, EventLog, Fact, Snapshot
from forgepcb.receipts import CheckResult, Finding
from test_rule_inputs import capture, deliver, line, port


def capture_frame(data, mode="run", receipts=(), catalog=(port, line)):
    return timeline.Frame(rule_inputs.project(data, mode=mode), catalog, receipts=receipts)


def approvals(log, frames, scopes, *, visible=(), domain="native"):
    head = log.head(domain)
    return timeline.Authority(head.project_id, domain, head.revision, log.checkpoint,
                              tuple(f.fingerprint for f in frames), tuple(scopes), visible)


def stage(frame):
    return rules.stage_full(frame.view, frame.catalog, exceptions=frame.exceptions,
                            receipts=frame.receipts)


def active(frame, rule_id):
    row, = (r for r in stage(frame)["activations"]
            if r["rule_id"] == rule_id and r["applicability"] != "NOT_APPLICABLE")
    return row


def expected_report(event, first, second):
    # Use the actual committed engine, not a fixture pretending to be its output.
    return json.loads(json.dumps(rules.committed(
        event, first.view, second.view, second.catalog, exceptions=second.exceptions,
        previous_rules=first.catalog, previous_exceptions=first.exceptions)))


def scoped(block, scope):
    row, = (r for r in block["rows"] if r["scope"] == scope)
    return row


def new_event(log, before, after, event_id):
    history = log.events
    event = EngineeringEvent(event_id, "op-" + event_id, len(history) + 1, "confirmed",
                             before, after, history[-1].event_id if history else None)
    log.append(event)
    return event


def verify(frame, row, *, fails=False):
    findings = (Finding("independent-rule", (row["object_id"],), row["mode"], "actual", "blocking",
                        observed="receipt-private-text"),) if fails else ()
    return CheckResult(frame.view.facts.revision, row["check_id"], row["scope"], "COMPLETED",
                       "FAIL" if fails else "PASS", ("receipt-private-evidence",), findings,
                       input_hash=row["input_hash"])


class ActivationTimelineTests(TestCase):
    def history(self):
        a = capture(port=False, layers=None, fill=None)
        b = capture(a, layers=None, wired=False, fill=None)
        c = capture(b, wired=False, fill=None)
        d = capture(c, wired=False, fill=None, title="schedule sleep")
        e = capture(d, wired=False, fill=None, title="schedule run")
        f = capture(e, port=False, fill=None)
        states = a, b, c, d, e, f
        log = EventLog(a.snapshot())
        events = tuple(deliver(log, left, right) for left, right in zip(states, states[1:]))
        frames = tuple(capture_frame(state, mode) for state, mode in zip(
            states, ("run", "run", "run", "sleep", "run", "run")))
        return log, events, frames

    def test_canonical_event_history_register_wait_refine_mode_delete_and_reenter(self):
        log, events, frames = self.history()
        scope = active(frames[1], "port")["scope"]
        authority = approvals(log, frames, (scope,), visible=("stackup",))
        original = log.dumps()
        records = tuple(timeline.Observation(ev.event_id, expected_report(ev, left, right))
                        for ev, left, right in zip(events, frames, frames[1:]))
        with (patch.object(rules, "committed", wraps=rules.committed) as incremental,
              patch.object(rules, "stage_full", wraps=rules.stage_full) as whole,
              patch.object(EventLog, "receive", side_effect=AssertionError("must be read only"))):
            report = timeline.replay(log, frames, authority=authority, observed=records)
        self.assertEqual(incremental.call_count, 5)
        self.assertEqual(whole.call_count, 6)
        self.assertEqual(report["status"], "REPLAYED")
        self.assertEqual(report["initial"]["rows"], ())
        self.assertEqual(report["first_deviations"], ())
        self.assertEqual([step["sequence"] for step in report["steps"]], [1, 2, 3, 4, 5])
        self.assertEqual([step["observation"] for step in report["steps"]], ["COMPARED"] * 5)
        rows = [scoped(step, scope) for step in report["steps"]]
        self.assertEqual([(r["transition"], r["state"], r["reason"]) for r in rows], [
            ("REGISTERED", "WAITING", "scope_registered"),
            ("REFINED", "READY", "inputs_resolved"),
            ("WITHDRAWN", "INACTIVE", "mode_changed"),
            ("REGISTERED", "READY", "scope_reentered"),
            ("WITHDRAWN", "INACTIVE", "object_removed"),
        ])
        self.assertEqual(rows[0]["missing"], ("input:stackup",))
        self.assertEqual(rows[0]["coverage_gap"], "waiting_for_inputs")
        self.assertEqual(rows[1]["coverage_gap"], "missing_receipt")
        self.assertEqual(rows[1]["source"], "policy:port")
        self.assertEqual(log.dumps(), original)
        # Exact event redelivery does not add an operation or reset a seen scope.
        self.assertIsNone(log.append(events[-1]))
        self.assertEqual(timeline.replay(log, frames, authority=authority, observed=records), report)

    def test_observed_missing_delta_is_detected_even_when_stage_full_same_and_pass_current(self):
        log, events, plain = self.history()
        scope = active(plain[1], "port")["scope"]
        use = active(plain[2], "port")
        frames = (*plain[:2], replace(plain[2], receipts=(verify(plain[2], use),)), *plain[3:])
        authority = approvals(log, frames, (scope,))
        records = [expected_report(ev, left, right) for ev, left, right in zip(events, frames, frames[1:])]
        records[1]["reconsider"] = []  # Underlying stage_full only checks compiled plan/activations.
        records[2]["withdrawn"] = []
        records[4]["withdrawn"] += deepcopy(records[4]["withdrawn"])
        full = rules.stage_full(frames[2].view, frames[2].catalog, receipts=frames[2].receipts,
                                incremental=records[1])
        self.assertEqual((full["gate"], full["drift"]), ("READY", []))
        raw = tuple(timeline.Observation(ev.event_id, r) for ev, r in zip(events, records))
        report = timeline.replay(log, frames, authority=authority, observed=tuple(reversed(raw)))
        first, = report["first_deviations"]
        self.assertEqual((first["sequence"], first["scope"], first["reasons"]), (
            2, scope, ({"reason": "recorded_scope_missing", "field": "reconsider"},)))
        self.assertIsNone(scoped(report["steps"][1], scope)["coverage_gap"])
        self.assertEqual(report["steps"][2]["deviations"][0]["reasons"],
                         ({"reason": "recorded_scope_missing", "field": "withdrawn"},))
        self.assertEqual(report["steps"][4]["deviations"][0]["reasons"],
                         ({"reason": "recorded_scope_duplicated", "field": "withdrawn"},))
        self.assertEqual(scoped(report["steps"][2], scope)["state"], "INACTIVE")
        self.assertEqual(records[1]["reconsider"], [])  # no repair, mutation or queueing
        self.assertNotIn("receipt-private", json.dumps(report))

    def test_stale_false_and_absent_observations_never_define_authoritative_state(self):
        log, events, frames = self.history()
        scope = active(frames[1], "port")["scope"]
        authority = approvals(log, frames, (scope,))
        wrong = expected_report(events[1], frames[1], frames[2])
        changed = expected_report(events[1], frames[1], frames[2])
        changed["activations"][next(i for i, r in enumerate(changed["activations"])
                                    if r["scope"] == scope)]["execution"] = "FREE-PASS-redact"
        fixed = timeline.replay(log, frames, authority=authority, observed=(
            timeline.Observation(events[0].event_id, wrong),
            timeline.Observation(events[1].event_id, changed)))
        self.assertEqual([r["observation"] for r in fixed["steps"]],
                         ["WRONG_EVENT_BINDING", "COMPARED", "UNOBSERVED", "UNOBSERVED", "UNOBSERVED"])
        self.assertEqual(fixed["first_deviations"][0]["reasons"],
                         ({"reason": "recorded_binding_mismatch", "field": "binding"},))
        self.assertEqual(fixed["steps"][1]["deviations"][0]["reasons"],
                         ({"reason": "recorded_scope_changed", "field": "activations"},))
        self.assertEqual(scoped(fixed["steps"][0], scope)["missing"], ("input_missing",))
        self.assertEqual(scoped(fixed["steps"][1], scope)["coverage_gap"], "missing_receipt")
        self.assertNotIn("FREE-PASS", json.dumps(fixed))
        ordinary = timeline.replay(log, frames, authority=authority)
        self.assertEqual(ordinary["first_deviations"], ())
        self.assertTrue(all(step["observation"] == "UNOBSERVED" for step in ordinary["steps"]))

    def test_late_old_pass_keeps_stage_waiting_and_fresh_fail_is_not_hidden(self):
        log, _, baseline = self.history()
        valid = active(baseline[2], "port")
        later = active(baseline[4], "port")
        self.assertEqual(later["input_hash"], valid["input_hash"], "test exact same inputs, old revision only")
        old = verify(baseline[2], valid)
        fresh_failure = verify(baseline[4], later, fails=True)
        for receipts, why in (((old,), "stale_receipt"), ((old, fresh_failure), "receipt_fail"),
                              ((verify(baseline[4], later),), None)):
            with self.subTest(why=why):
                frames = (*baseline[:4], replace(baseline[4], receipts=receipts), baseline[5])
                authority = approvals(log, frames, (valid["scope"],))
                output = timeline.replay(log, frames, authority=authority)
                row = scoped(output["steps"][3], valid["scope"])
                self.assertEqual((row["transition"], row["state"], row["coverage_gap"]),
                                 ("REGISTERED", "READY", why))
                self.assertNotIn("receipt-private", json.dumps(output))

    def test_unknown_collection_does_not_prove_removal_or_permanent_inapplicability(self):
        a = capture()
        def incomplete(data):
            physical = replace(data.physical, traces=None)
            return replace(data, physical=physical, expected_physical_sha256=physical.fingerprint())

        b = incomplete(capture(a, fill=12))
        c = incomplete(capture(b, fill=13, title="partial capture next"))
        d = capture(c, fill=14, port=False)
        states = a, b, c, d
        log = EventLog(a.snapshot())
        events = tuple(deliver(log, left, right) for left, right in zip(states, states[1:]))
        frames = tuple(capture_frame(data) for data in states)
        self.assertEqual(frames[1].view.missing_collections, ("trace-coverage",))
        scope = active(frames[0], "line")["scope"]
        other = active(frames[1], "line")["scope"]
        self.assertNotEqual(scope, other)
        first_change = expected_report(events[0], frames[0], frames[1])
        self.assertIn(scope, {r["scope"] for r in first_change["withdrawn"]})
        result = timeline.replay(log, frames, authority=approvals(log, frames, (scope, other)))
        physical = [scoped(step, scope) for step in result["steps"]]
        self.assertEqual([(r["state"], r["transition"], r["reason"]) for r in physical], [
            ("UNKNOWN", "WAITING", "scope_coverage_unknown"),
            ("UNKNOWN", "UNCHANGED", "scope_coverage_unknown"),
            ("INACTIVE", "WITHDRAWN", "object_removed"),
        ])
        direct = scoped(result["steps"][0], other)
        self.assertEqual((direct["state"], direct["coverage_gap"], direct["missing"]),
                         ("WAITING", "waiting_for_inputs", ("collection_unverified",)))
        self.assertNotIn("net/link", json.dumps(result))  # another rule remains private

    def test_revision_binding_gap_and_interleaved_domain(self):
        a = capture()
        b = capture(a, fill=11)
        c = capture(b, fill=12)
        logic = Snapshot(a.snapshot().project_id, "logic-1", "logical", (Fact("secret", "from-doc", ()),))
        next_logic = replace(logic, revision="logic-2", facts=(Fact("secret", "new-doc", ()),))
        log = EventLog(a.snapshot(), logic)
        deliver(log, a, b)
        new_event(log, logic, next_logic, "logic-commit")
        late = deliver(log, b, c)
        frames = tuple(capture_frame(d) for d in (a, b, c))
        scope = active(frames[0], "line")["scope"]
        authority = approvals(log, frames, (scope,))
        result = timeline.replay(log, frames, authority=authority)
        self.assertEqual([step["sequence"] for step in result["steps"]], [1, 3])
        self.assertNotIn("logic-commit", json.dumps(result))
        for arg, policy, why in (
                (frames[1:], authority, "frame_coverage_incomplete"),
                ((frames[0], frames[2], frames[1]), authority, "frame_binding_mismatch"),
                ((frames[0], replace(frames[1], view=replace(frames[1].view, mode="sleep")), frames[2]),
                 authority, "frame_binding_mismatch"),
                (frames, replace(authority, head_revision="2"), "head_outside_authority"),
                (frames, replace(authority, log_checkpoint="0" * 64), "event_chain_unverified")):
            with self.subTest(why=why):
                failed = timeline.replay(log, arg, authority=policy)
                self.assertEqual((failed["status"], failed["reason"], failed["steps"]), ("UNKNOWN", why, ()))
        # A real append of a skipped sequence poisons this log. No scanning of anchored old frames.
        d = capture(c, fill=13)
        with self.assertRaises(ValueError):
            log.append(EngineeringEvent("gap", "future-op", 5, "next", c.snapshot(), d.snapshot(),
                                        late.event_id))
        with patch.object(rules, "stage_full", side_effect=AssertionError("no partial replay")):
            failed = timeline.replay(log, frames, authority=authority)
        self.assertEqual((failed["status"], failed["reason"], failed["steps"]),
                         ("UNKNOWN", "event_chain_unverified", ()))

    def test_missing_historical_frame_and_forged_catalog_do_not_reach_engine(self):
        log, events, frames = self.history()
        scopes = (active(frames[1], "port")["scope"],)
        authority = approvals(log, frames, scopes)
        changed = replace(frames[2], catalog=(replace(port, source="secret-catalog"), line))
        with patch.object(rules, "committed", side_effect=AssertionError("must reject upfront")):
            for altered in ((frames[0], *frames[2:]), (*frames[:2], changed, *frames[3:])):
                result = timeline.replay(log, altered, authority=authority)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["steps"], ())
                self.assertNotIn("secret-catalog", json.dumps(result))
        duplicate = timeline.Observation(events[0].event_id, {})
        for bad in ((duplicate, duplicate), (timeline.Observation("different-event", {}),)):
            self.assertEqual(timeline.replay(log, frames, authority=authority, observed=bad)["reason"],
                             "observation_not_on_authorized_chain")

    def test_ungranted_scope_neither_reported_nor_influences_deviations(self):
        a = capture()
        b = capture(a, fill=17)
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        secret = replace(line, rule_id="secret-rule", source="file:///private/license", validator="secret-check")
        frames = tuple(capture_frame(d, catalog=(port, line, secret)) for d in (a, b))
        first = active(frames[1], "port")
        visible = first["scope"]
        raw = expected_report(event, *frames)
        observation = timeline.Observation(event.event_id, raw)
        authority = approvals(log, frames, (visible,))
        correct = timeline.replay(log, frames, authority=authority, observed=(observation,))
        redacted = deepcopy(raw)
        redacted["activations"] = [r for r in raw["activations"] if r["scope"] == visible]
        redacted["reconsider"] += [{"scope": active(frames[1], "secret-rule")["scope"],
                                    "object_id": "PRIVATE-UNRELATED-SHAPE"}]
        result = timeline.replay(log, frames, authority=authority,
                                 observed=(timeline.Observation(event.event_id, redacted),))
        self.assertEqual(correct, result)
        for private in ("file:///private", "secret-rule", "copper/line", "PRIVATE-UNRELATED"):
            self.assertNotIn(private, json.dumps(result))
        none = timeline.replay(log, frames, authority=replace(authority, scopes=()),
                               observed=(observation,))
        self.assertTrue(all(not s["rows"] for s in (none["initial"], *none["steps"])))

    def test_initial_only_and_order_of_catalog_not_trusted_as_rule_meaning(self):
        data = capture()
        log = EventLog(data.snapshot())
        initial = capture_frame(data)
        scope = active(initial, "line")["scope"]
        authority = approvals(log, (initial,), (scope,))
        direct = timeline.replay(log, (initial,), authority=authority)
        other = timeline.replay(log, (replace(initial, catalog=(line, port)),), authority=authority)
        self.assertEqual(direct, other)
        self.assertEqual(direct["steps"], ())
        self.assertEqual(scoped(direct["initial"], scope)["coverage_gap"], "missing_receipt")

    def test_unresolved_same_object_fragment_holds_old_scope_until_proven(self):
        exact = rules.Fragment("original-fragment", "connector-zone", "top", 130)
        provisional = rules.Fragment("private-provisional-fragment", None, None, 130)
        proven_bottom = rules.Fragment("known-bottom-fragment", "connector-zone", "bottom", 130)
        for final, transition, state, reason in (
                (proven_bottom, "WITHDRAWN", "INACTIVE", "scope_no_longer_active"),
                (exact, "REFINED", "READY", "scope_coverage_restored")):
            with self.subTest(final=final.fragment_id):
                frames = tuple(connector_frame(revision, (piece,)) for revision, piece in (
                    ("initial", exact), ("part", provisional), ("part-again", provisional), ("final", final)))
                log = EventLog(frames[0].view.facts)
                events = tuple(new_event(log, left.view.facts, right.view.facts, f"observed-{n}")
                               for n, (left, right) in enumerate(zip(frames, frames[1:])))
                old = active(frames[0], "connector")["scope"]
                uncertain = active(frames[1], "connector")
                self.assertEqual(uncertain["applicability"], "UNDETERMINED")
                self.assertEqual(uncertain["missing"], ["layer", "region"])
                self.assertNotEqual(uncertain["scope"], old)
                self.assertEqual(frames[1].view.missing_collections, ())
                self.assertEqual(frames[0].view.facts.index()["local-connector"],
                                 frames[1].view.facts.index()["local-connector"])
                reports = tuple(expected_report(ev, left, right)
                                for ev, left, right in zip(events, frames, frames[1:]))
                self.assertIn(old, {r["scope"] for r in reports[0]["withdrawn"]})
                report = timeline.replay(
                    log, frames, authority=approvals(log, frames, (old,)),
                    observed=tuple(timeline.Observation(ev.event_id, rec) for ev, rec in zip(events, reports)))
                shown = [scoped(step, old) for step in report["steps"]]
                self.assertEqual([(r["transition"], r["state"], r["reason"]) for r in shown], [
                    ("WAITING", "UNKNOWN", "scope_coverage_unknown"),
                    ("UNCHANGED", "UNKNOWN", "scope_coverage_unknown"),
                    (transition, state, reason),
                ])
                self.assertEqual(report["first_deviations"], ())
                self.assertNotIn(provisional.fragment_id, json.dumps(report))
                self.assertNotIn(uncertain["scope"], json.dumps(report))

    def test_unrelated_or_disjoint_partial_fragment_does_not_prevent_proven_withdrawal(self):
        exact = rules.Fragment("original-fragment", "connector-zone", "top", 130)
        known_bottom = rules.Fragment("known-bottom-fragment", "connector-zone", "bottom", 130)
        unknown = rules.Fragment("unknown-fragment", None, None, 130)
        unrelated = rules.Subject("other-connector", "connector", (), (unknown,), 130)
        alt = replace(CONNECTOR, rule_id="other-rule", source="separate authority",
                      selector=replace(CONNECTOR.selector, regions=("different-zone",)))
        broad = replace(CONNECTOR, selector=replace(CONNECTOR.selector,
                                                    regions=("connector-zone", "different-zone")))
        disjoint = replace(unknown, region="different-zone")
        concrete_old = replace(exact, layer="bottom", length_nm=80)
        cases = (
            # Same rule, different object.
            ((known_bottom,), (unrelated,), (CONNECTOR,), "connector", "other-connector"),
            # Same object, different rule.
            ((disjoint,), (), (CONNECTOR, alt), "other-rule", "local-connector"),
            # Same object and rule, but a distinct observed region.
            ((disjoint,), (), (broad,), "connector", "local-connector"),
            # Exact old fragment remains and is demonstrably outside the rule.
            ((concrete_old, replace(unknown, length_nm=50)), (), (CONNECTOR,),
             "connector", "local-connector"),
        )
        for pieces, extra, catalog, uncertain_rule, uncertain_object in cases:
            with self.subTest(pieces=pieces, extra=extra, catalog=catalog):
                first = connector_frame("first", (exact,), catalog=catalog)
                second = connector_frame("second", pieces, extra=extra, catalog=catalog)
                log = EventLog(first.view.facts)
                new_event(log, first.view.facts, second.view.facts, "same-scoped-project-edit")
                old = active(first, "connector")["scope"]
                fresh, = [row for row in stage(second)["activations"]
                          if (row["rule_id"], row["object_id"], row["applicability"]) ==
                          (uncertain_rule, uncertain_object, "UNDETERMINED")]
                self.assertNotEqual(fresh["scope"], old)
                report = timeline.replay(log, (first, second),
                                         authority=approvals(log, (first, second), (old,)))
                row = scoped(report["steps"][0], old)
                self.assertEqual((row["state"], row["transition"]), ("INACTIVE", "WITHDRAWN"))
                self.assertNotIn(fresh["scope"], json.dumps(report))


CONNECTOR = replace(line, rule_id="connector", source="synthetic connector policy",
                    selector=rules.Selector(roles=("connector",), layers=("top",),
                                            regions=("connector-zone",)))


def connector_frame(revision, fragments, *, extra=(), catalog=(CONNECTOR,)):
    connector = rules.Subject("local-connector", "connector", (), fragments, 130)
    subjects = (connector, *extra)
    facts = (Fact("capture-observation", revision, ()), *
             (Fact(subject.object_id, "persisted-connector", ()) for subject in subjects))
    return timeline.Frame(rules.View(Snapshot("demo", revision, "native", facts), "run", subjects), catalog)
