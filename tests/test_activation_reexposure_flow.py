"""Y01/Y06: public finite interface decisions, committed rules and actual queue evidence.

The trusted fixture supplies a verified normalized View at each commit and an
independent software measurement; neither is reconstructed from the preflight
or replay report. No native board, routing, authorization or physical claim.
"""
from dataclasses import replace
import unittest

from forgepcb import activation_timeline as timeline, boundary, boundary_questions, rules
from forgepcb.events import EngineeringEvent, EventLog, Fact, Snapshot
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding, assess_evidence
from forgepcb.verification_queue import VerificationQueue, from_activation


PROJECT, MODE, DOMAIN = "synthetic interface review", "normal", "logical"
INTERFACE, OTHER = "interface/front-service", "interface/sensor"
EXPOSED, LOCAL, BACKGROUND = "external-protection", "internal-reference", "sensor-range"
EXPOSURE_KEY = "protection", "exposure:" + INTERFACE
REGIONS = {"internal": "enclosure-interior", "external": "outside-enclosure"}
SCENE = "independently declared fixture scene"
CATALOG = (
    rules.Rule(LOCAL, "internal-r1", "independent internal range requirement",
               rules.Selector(objects=(INTERFACE,), regions=(REGIONS["internal"],)),
               (MODE,), DOMAIN, "sample", "mV", rules.Interval(10, None),
               "fixture-meter", "r1", require_match=False),
    rules.Rule(EXPOSED, "external-r2", "independent exterior protection requirement",
               rules.Selector(objects=(INTERFACE,), regions=(REGIONS["external"],)),
               (MODE,), DOMAIN, "sample", "mV", rules.Interval(20, None),
               "fixture-meter", "r1", require_match=False),
    rules.Rule(BACKGROUND, "sensor-r1", "independent sensor range requirement",
               rules.Selector(objects=(OTHER,)), (MODE,), DOMAIN, "sample", "mV",
               rules.Interval(30, None), "fixture-meter", "r1"),
)
EXTERNAL_DEPS = {
    ("protection", f"responsibility:{INTERFACE}:external"),
    ("electrical", f"grounding:{INTERFACE}:external"),
    ("electrical", f"signal:{INTERFACE}:external"),
}


def confirmed_fact(key, value, *, state="confirmed"):
    return boundary.Fact(*key, value, state, "public scope decision", "fixture policy reviewer",
                         (MODE,), "committed interface change", "comparison")


def approved_source(revision, *, confirmed_exposure, observed_region, title="unchanged caption"):
    # Two trusted independent fixture inputs about the same stable interface.
    # The region is not taken from the action assessment; unobserved is None.
    limits = boundary.Boundary(PROJECT, revision, (
        confirmed_fact(EXPOSURE_KEY, confirmed_exposure, state="pending" if observed_region is None
                       else "confirmed"),
        confirmed_fact(("protection", "exposure:" + OTHER), "internal"),
        *tuple(confirmed_fact(("electrical", f"{kind}:{INTERFACE}:internal"), "reviewed")
               for kind in ("signal", "grounding")),
    ))
    subject = rules.Subject(INTERFACE, "connector", ("port:1",),
                            (rules.Fragment("observed-connector", observed_region),))
    sensor = rules.Subject(OTHER, "connector", ("sensor:1",),
                           (rules.Fragment("observed-sensor", "sensor-zone"),))
    snapshot = Snapshot(PROJECT, revision, DOMAIN, (
        Fact(INTERFACE, digest(["approved fixture region", observed_region]), ()),
        Fact(OTHER, "stable independent sensor facts", ()),
        Fact("drawing/caption", digest(title), ()),
    ))
    return timeline.Frame(rules.View(snapshot, MODE, (subject, sensor)), CATALOG), limits


def commit(log, before, after):
    sequence = len(log.events) + 1
    event = EngineeringEvent(f"fixture-event-{sequence}", f"fixture-op-{sequence}", sequence,
                             "actual synthetic boundary edit", before.view.facts, after.view.facts,
                             log.events[-1].event_id if log.events else None)
    delta = log.append(event)
    return event, delta


def active(preflight):
    return {r["rule_id"]: r for r in preflight["activations"] if r["applicability"] != "NOT_APPLICABLE"}


def for_rule(block, identifier):
    row, = (r for r in block["rows"] if r["rule_id"] == identifier)
    return row


def preflight(frame):
    return rules.precheck(frame.view, frame.catalog)


def approved_replay(log, frames, scopes):
    original = log.dumps()
    authority = timeline.Authority(PROJECT, DOMAIN, frames[-1].view.facts.revision, log.checkpoint,
                                   tuple(f.fingerprint for f in frames), tuple(scopes))
    return EventLog.loads(original, expected=authority.log_checkpoint), authority


def action_questions(limits):
    scope = boundary.ActionScope(PROJECT, limits.revision, MODE)
    actions = tuple(boundary_questions.ActionRequest(name, boundary.ReviewInterface(scope, target))
                    for name, target in (("affected-interface", INTERFACE), ("unrelated-sensor", OTHER)))
    return boundary_questions.project(limits, scope, actions)


class ActivationReexposureFlowTests(unittest.TestCase):
    def execute_software_check(self, worker, frame, identifier, *, measurement):
        # The independent local measurement is not a predicted verdict. This
        # checker records the actual mV comparison only for the claimed job.
        observed_object, mv, source = measurement
        compiled = preflight(frame)
        row = active(compiled)[identifier]
        self.assertEqual(row["object_id"], observed_object)
        req = from_activation(frame.view.facts, worker.generation, compiled, row,
                              owner="approved fixture reviewer", priority=1,
                              budget_micros=0, estimate_micros=0)
        posted = worker.request(req)
        ticket = worker.claim()
        self.assertEqual((ticket.job_id, ticket.request, ticket.state), (posted.job_id, req, "RUNNING"))
        interval = next(rule.interval for rule in frame.catalog if rule.rule_id == identifier)
        passed = (interval.lower is None or interval.lower <= mv) and (
            interval.upper is None or mv <= interval.upper)
        observed = canonical({"sample_mV": mv, "source": source})
        issues = () if passed else (Finding(identifier, (observed_object,), MODE, "outside_fixture_limit",
                                            "blocking", expected_ref=row["source"], observed=observed),)
        receipt = CheckResult(frame.view.facts.revision, *ticket.request.key, "COMPLETED",
                              "PASS" if passed else "FAIL", (source,), issues,
                              input_hash=ticket.request.input_hash, output_hash=digest(observed))
        self.assertEqual(worker.finish(ticket.job_id, receipt), "ACCEPTED")
        self.assertEqual(worker.get(ticket.job_id).state, "DONE")
        return receipt

    def assert_same_gate(self, frame, worker, verdict, reasons, *, current_reasons=None):
        full = rules.stage_full(frame.view, frame.catalog, receipts=frame.receipts)
        gate = worker.barrier(frame.view, frame.catalog, observed_scene_ref=SCENE)
        self.assertEqual((full["gate"], gate["rule_gate"]), (verdict, verdict))
        self.assertEqual({g["rule_id"]: g["reason"] for g in full["gaps"]}, reasons)
        self.assertEqual({g["rule_id"]: g["reason"] for g in gate["gaps"]},
                         reasons if current_reasons is None else current_reasons)

    def chain(self):
        samples = (("r1", "internal"), ("r2", "external"), ("r3", "internal"))
        return tuple(approved_source(rev, confirmed_exposure=state, observed_region=REGIONS[state])
                     for rev, state in samples)

    def test_exposure_return_preserves_history_and_does_not_borrow_execution(self):
        (inside, first_limits), (outside, mid_limits), (returned, last_limits) = self.chain()
        pre = tuple(active(preflight(frame)) for frame in (inside, outside, returned))
        self.assertEqual(tuple(map(set, pre)),
                         ({LOCAL, BACKGROUND}, {EXPOSED, BACKGROUND}, {LOCAL, BACKGROUND}))
        sensor_scope = pre[0][BACKGROUND]["scope"]
        outer_scope = pre[1][EXPOSED]["scope"]
        self.assertEqual([r[BACKGROUND]["scope"] for r in pre], [sensor_scope] * 3)
        self.assertEqual(len({r[BACKGROUND]["input_hash"] for r in pre}), 1)
        self.assertEqual(pre[0][LOCAL]["scope"], pre[2][LOCAL]["scope"])
        self.assertNotEqual(pre[0][LOCAL]["scope"], outer_scope)
        self.assertEqual(len({r[LOCAL]["input_hash"] for r in (pre[0], pre[2])}), 1)
        self.assertNotEqual(pre[0][LOCAL]["input_hash"], pre[1][EXPOSED]["input_hash"])

        log = EventLog(inside.view.facts)
        worker = VerificationQueue(inside.view.facts, SCENE, namespace="normal local function")
        meter_inside = self.execute_software_check(worker, inside, LOCAL, measurement=(
            INTERFACE, 12, "fixture sample inside at r1"))
        meter_sensor = self.execute_software_check(worker, inside, BACKGROUND, measurement=(
            OTHER, 32, "fixture sensor sample at r1"))
        inside = replace(inside, receipts=(meter_inside, meter_sensor))
        self.assert_same_gate(inside, worker, "READY", {})

        out_event, change = commit(log, inside, outside)
        self.assertEqual((change.changed_ids, change.observe_ids), ((INTERFACE,), (INTERFACE,)))
        worker.committed(out_event)
        current_sensor = self.execute_software_check(worker, outside, BACKGROUND, measurement=(
            OTHER, 32, "fixture sensor sample at r2"))
        outside = replace(outside, receipts=(meter_inside, current_sensor))
        exterior = pre[1][EXPOSED]
        external_key = exterior["check_id"], outer_scope
        self.assertIsNone(worker.latest(external_key))  # activation and READY input ≠ dispatch
        self.assertEqual(assess_evidence(meter_inside, revision="r2", key=external_key,
                                         input_hash=exterior["input_hash"]).effective_verdict, "UNKNOWN")
        self.assert_same_gate(outside, worker, "BLOCKED", {EXPOSED: "missing_receipt"})
        out_program = rules.committed(out_event, inside.view, outside.view, CATALOG)
        self.assertEqual({r["rule_id"] for r in out_program["reconsider"]}, {EXPOSED})
        self.assertEqual({r["rule_id"] for r in out_program["withdrawn"]}, {LOCAL})
        self.assertEqual({r["rule_id"] for r in out_program["invalidated"]}, {LOCAL})

        # A separate view of this same current frame after an actual fresh
        # software check. The earlier recorded frame is not retroactively filled.
        rejected = self.execute_software_check(worker, outside, EXPOSED, measurement=(
            INTERFACE, 19, "independent negative fixture exterior sample at r2"))
        self.assertEqual(rejected.verdict, "FAIL")
        observed_after_execution = replace(outside, receipts=(current_sensor, rejected))
        self.assert_same_gate(observed_after_execution, worker, "BLOCKED", {EXPOSED: "receipt_fail"})

        in_event, change = commit(log, outside, returned)
        self.assertEqual((change.changed_ids, change.observe_ids), ((INTERFACE,), (INTERFACE,)))
        worker.committed(in_event)
        in_program = rules.committed(in_event, outside.view, returned.view, CATALOG)
        self.assertEqual({r["rule_id"] for r in in_program["reconsider"]}, {LOCAL})
        self.assertEqual({r["rule_id"] for r in in_program["withdrawn"]}, {EXPOSED})
        self.assertEqual({r["rule_id"] for r in in_program["invalidated"]}, {EXPOSED})
        final_sensor = self.execute_software_check(worker, returned, BACKGROUND, measurement=(
            OTHER, 32, "fixture sensor sample at r3"))
        returned = replace(returned, receipts=(meter_inside, final_sensor))
        # Full review explicitly saw the old receipt, while the live barrier
        # only considers current-generation receipts. Neither allows reuse.
        self.assert_same_gate(returned, worker, "BLOCKED", {LOCAL: "stale_receipt"},
                              current_reasons={LOCAL: "missing_receipt"})

        actions = tuple(action_questions(limits) for limits in (first_limits, mid_limits, last_limits))
        self.assertEqual([row["can_continue"] for row in actions], [
            ("affected-interface", "unrelated-sensor"), ("unrelated-sensor",),
            ("affected-interface", "unrelated-sensor")])
        self.assertEqual({q["dependency"] for q in actions[1]["questions"]}, EXTERNAL_DEPS)
        self.assertTrue(all(not report["authorizes_execution"] for report in actions))

        frames = inside, outside, returned
        records = (timeline.Observation(out_event.event_id, out_program),
                   timeline.Observation(in_event.event_id, in_program))
        history, authority = approved_replay(log, frames, (outer_scope, sensor_scope, pre[0][LOCAL]["scope"]))
        witness = timeline.replay(history, frames, authority=authority, observed=records)
        self.assertEqual((witness["status"], witness["first_deviations"]), ("REPLAYED", ()))
        self.assertNotIn(EXPOSED, {r["rule_id"] for r in witness["initial"]["rows"]})
        self.assertEqual([(for_rule(step, EXPOSED)["transition"], for_rule(step, EXPOSED)["state"],
                           for_rule(step, EXPOSED)["coverage_gap"]) for step in witness["steps"]], [
            ("REGISTERED", "READY", "missing_receipt"), ("WITHDRAWN", "INACTIVE", None)])
        self.assertEqual([for_rule(step, BACKGROUND)["transition"] for step in witness["steps"]],
                         ["UNCHANGED", "UNCHANGED"])
        self.assertEqual((for_rule(witness["steps"][1], LOCAL)["reason"],
                          for_rule(witness["steps"][1], LOCAL)["coverage_gap"]),
                         ("scope_reentered", "stale_receipt"))
        self.assertEqual(for_rule(witness["initial"], LOCAL)["coverage_gap"], None)
        self.assertEqual(history.dumps(), log.dumps())
        # Re-observe the historical r2 frame using only the separately
        # accepted current r2 original, not an invented execution marker.
        updated = (inside, observed_after_execution, returned)
        history, authority = approved_replay(log, updated, (outer_scope,))
        later_observation = timeline.replay(history, updated, authority=authority)
        self.assertEqual(for_rule(later_observation["steps"][0], EXPOSED)["coverage_gap"], "receipt_fail")

    def test_current_external_check_can_finish_without_authorizing_comparison(self):
        exterior, limits = self.chain()[1]
        worker = VerificationQueue(exterior.view.facts, SCENE, namespace="fresh exterior fixture")
        sensor = self.execute_software_check(worker, exterior, BACKGROUND, measurement=(
            OTHER, 32, "separately measured sensor"))
        self.assert_same_gate(replace(exterior, receipts=(sensor,)), worker, "BLOCKED",
                              {EXPOSED: "missing_receipt"})
        outer = self.execute_software_check(worker, exterior, EXPOSED, measurement=(
            INTERFACE, 20, "authorized current exterior edge measurement"))
        self.assertEqual(outer.verdict, "PASS")  # independently measured exact lower limit
        self.assert_same_gate(replace(exterior, receipts=(sensor, outer)), worker, "READY", {})
        self.assertEqual(worker.barrier(exterior.view, CATALOG, observed_scene_ref=SCENE)["state"],
                         "READY_FOR_REVIEW")
        pending = action_questions(limits)
        self.assertEqual(pending["can_continue"], ("unrelated-sensor",))
        self.assertFalse(pending["authorizes_execution"])

    def test_unconfirmed_exposure_blocks_the_dependent_action_but_not_sensor(self):
        uncertain, limits = approved_source("r1", confirmed_exposure="external", observed_region=None)
        projected = action_questions(limits)
        self.assertEqual(projected["can_continue"], ("unrelated-sensor",))
        self.assertEqual([row["dependency"] for row in projected["questions"]], [EXPOSURE_KEY])
        dependent, = [a for a in projected["actions"] if a["action_id"] == "affected-interface"]
        self.assertEqual(dependent["status"], "HOLD")
        self.assertEqual({p["dependency"] for p in dependent["pending_boundaries"] if p["conditional"]},
                         EXTERNAL_DEPS)
        self.assertFalse(projected["authorizes_execution"])

        observed = active(preflight(uncertain))
        self.assertEqual({key: row["applicability"] for key, row in observed.items()},
                         {LOCAL: "UNDETERMINED", EXPOSED: "UNDETERMINED", BACKGROUND: "APPLICABLE"})
        worker = VerificationQueue(uncertain.view.facts, SCENE, namespace="uncertain local function")
        checked = self.execute_software_check(worker, uncertain, BACKGROUND, measurement=(
            OTHER, 31, "independent sensor sample while exposure is pending"))
        uncertain = replace(uncertain, receipts=(checked,))
        self.assert_same_gate(uncertain, worker, "BLOCKED",
                              {LOCAL: "waiting_for_inputs", EXPOSED: "waiting_for_inputs"})
        history, authority = approved_replay(EventLog(uncertain.view.facts), (uncertain,),
                                             tuple(row["scope"] for row in observed.values()))
        report = timeline.replay(history, (uncertain,), authority=authority)
        outside = for_rule(report["initial"], EXPOSED)
        self.assertEqual((outside["state"], outside["coverage_gap"], outside["missing"]),
                         ("WAITING", "waiting_for_inputs", ("region",)))
        self.assertIsNone(for_rule(report["initial"], BACKGROUND)["coverage_gap"])

    def test_final_state_only_observation_detectably_loses_middle_exposure(self):
        inside, outside, returned = (frame for frame, _ in self.chain())
        log = EventLog(inside.view.facts)
        out_event, _ = commit(log, inside, outside)
        in_event, _ = commit(log, outside, returned)
        observations = tuple(rules.committed(e, left.view, right.view, CATALOG)
                             for e, left, right in ((out_event, inside, outside), (in_event, outside, returned)))
        external_scope = active(preflight(outside))[EXPOSED]["scope"]
        sensor_scope = active(preflight(outside))[BACKGROUND]["scope"]
        frames = inside, outside, returned
        history, authority = approved_replay(log, frames, (external_scope, sensor_scope))
        records = tuple(timeline.Observation(event.event_id, report)
                        for event, report in zip(log.events, observations))
        good = timeline.replay(history, frames, authority=authority, observed=records)

        def assert_precise_lifecycle(report):
            self.assertEqual(report["first_deviations"], (), "final-state-only projection lost a real activation")
            self.assertEqual([for_rule(s, EXPOSED)["transition"] for s in report["steps"]],
                             ["REGISTERED", "WITHDRAWN"])

        assert_precise_lifecycle(good)
        final_keys = {r["scope"] for r in active(preflight(returned)).values()}
        # Only the already approved historical display record is altered.
        # Keep the event chain, independent approvals and both checker
        # contracts intact. Applying final-state selection to the earlier
        # reconsideration channel must not hide the registration.
        first = observations[0]
        faulty = first | {"reconsider": [r for r in first["reconsider"] if r["scope"] in final_keys]}
        other = timeline.replay(history, frames, authority=authority, observed=(
            timeline.Observation(out_event.event_id, faulty), records[1]))
        self.assertEqual(other["steps"][1], good["steps"][1])
        self.assertEqual(other["steps"][0]["rows"], good["steps"][0]["rows"])
        dev, = other["first_deviations"]
        self.assertEqual((dev["sequence"], dev["scope"], dev["reasons"]), (
            1, external_scope, ({"reason": "recorded_scope_missing", "field": "reconsider"},)))
        with self.assertRaisesRegex(AssertionError, "final-state-only projection"):
            assert_precise_lifecycle(other)

        incomplete = timeline.replay(history, (inside, returned), authority=authority)
        self.assertEqual((incomplete["status"], incomplete["reason"], incomplete["steps"]),
                         ("UNKNOWN", "frame_coverage_incomplete", ()))

    def test_unrelated_caption_change_never_registers_a_protection_obligation(self):
        earlier, _ = approved_source("r1", confirmed_exposure="internal", observed_region=REGIONS["internal"])
        later, _ = approved_source("r2", confirmed_exposure="internal", observed_region=REGIONS["internal"],
                                   title="unrelated caption only")
        log = EventLog(earlier.view.facts)
        event, change = commit(log, earlier, later)
        self.assertEqual((change.changed_ids, change.observe_ids), (("drawing/caption",), ("drawing/caption",)))
        actual = rules.committed(event, earlier.view, later.view, CATALOG)
        self.assertEqual((actual["reconsider"], actual["withdrawn"], actual["invalidated"]), ([], [], []))
        self.assertNotIn(EXPOSED, active(preflight(later)))
        current = active(preflight(earlier))
        frames = earlier, later
        history, authority = approved_replay(log, frames, tuple(r["scope"] for r in current.values()))
        replayed = timeline.replay(history, frames, authority=authority,
                                   observed=(timeline.Observation(event.event_id, actual),))
        self.assertEqual(replayed["first_deviations"], ())
        self.assertTrue(all(r["transition"] == "UNCHANGED" for r in replayed["steps"][0]["rows"]))
