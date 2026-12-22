"""Opt-in placement checks through native capture, planning and queue boundaries."""
from dataclasses import replace
import unittest

from forgepcb import rule_inputs
from forgepcb.events import EventLog
from forgepcb.rules import Rule, Interval, Selector
from forgepcb.verification_queue import VerificationQueue, from_activation
from test_rule_inputs import capture, deliver, passes


POSE = Rule("placed", "1", "fixture-position", Selector(roles=("placement",)), ("run",),
            "native", "x", "nm", Interval(0, 200), "fixture.x", "1")


def project(data, *rules):
    return rule_inputs.precheck(data, rules, mode="run")


def request(queue, plan):
    row, = plan["activations"]
    spec = from_activation(queue.snapshot, queue.generation, plan, row, owner="test",
                           priority=1, budget_micros=10, estimate_micros=1)
    return queue.request(spec)


def changed(data, **fields):
    physical = replace(data.physical, **fields)
    return replace(data, physical=physical, expected_physical_sha256=physical.fingerprint())


class PlacementRules(unittest.TestCase):
    def test_explicit_role_does_not_extend_legacy_wildcards(self):
        data = capture()
        key = "placement/" + data.physical.placements[0].component_id
        wildcard = replace(POSE, rule_id="all", selector=Selector())
        old = project(data, wildcard)
        mixed = project(data, wildcard, POSE)
        self.assertEqual([r for r in mixed["activations"] if r["rule_id"] == "all"], old["activations"])
        self.assertFalse(any(s.role == "placement" for s in rule_inputs.project(data, mode="run").subjects))
        self.assertFalse(any(s.role == "placement" for s in
                             rule_inputs.project(data, mode="sleep", rules=(POSE,)).subjects))
        pose, = [r for r in mixed["activations"] if r["rule_id"] == "placed"]
        self.assertEqual((pose["object_id"], pose["execution"]), (key, "READY"))
        self.assertEqual(pose["fragment"]["layer"], None)
        other = replace(POSE, selector=Selector(roles=("placement",), objects=("placement/X1",)))
        self.assertEqual(project(data, other)["status"], "FAIL")

    def test_no_wiring_still_has_a_placement_and_missing_never_dispatches(self):
        data = capture(wired=False, fill=0)
        key = "placement/" + data.physical.placements[0].component_id
        for fields in ({"placements": ()}, {"stack": None}, {"traces": None}):
            with self.subTest(fields=fields):
                item = changed(data, **fields)
                plan = project(item, POSE)
                row, = plan["activations"]
                self.assertEqual((row["object_id"], row["execution"], row["input_hash"]),
                                 (key, "WAITING", None))
                queue = VerificationQueue(item.snapshot(), "test")
                self.assertEqual(request(queue, plan).state, "WAITING")
                self.assertIsNone(queue.claim())
                self.assertEqual(rule_inputs.stage_full(item, (POSE,), mode="run")["gate"], "BLOCKED")

    def test_no_inferred_layer_region_net_or_endpoint(self):
        data = capture()
        for name in ("layers", "regions", "nets", "endpoints"):
            with self.subTest(name=name):
                selector = Selector(roles=("placement",), **{name: ("top",)})
                row, = project(data, replace(POSE, selector=selector))["activations"]
                self.assertEqual((row["applicability"], row["execution"]), ("UNDETERMINED", "WAITING"))

    def test_move_invalidates_inflight_and_full_gate_recomputes(self):
        a = capture(wired=False, fill=0)
        raw = capture(a, wired=False, fill=0)
        one, = raw.physical.placements
        b = changed(raw, placements=(replace(one, pose=replace(one.pose, x_nm=80)),))
        queue = VerificationQueue(a.snapshot(), "test")
        first = project(a, POSE)
        job = request(queue, first)
        self.assertEqual(queue.claim().job_id, job.job_id)
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        queue.committed(event)
        inc = rule_inputs.committed(log, event, a, b, (POSE,), mode="run")
        self.assertEqual(inc["invalidated"], first["activations"])
        self.assertEqual(inc["reconsider"], inc["activations"])
        self.assertNotEqual(first["activations"][0]["input_hash"], inc["activations"][0]["input_hash"])
        self.assertEqual(queue.finish(job.job_id, passes(first)[0]), "stale_binding")
        self.assertEqual(request(queue, inc).state, "QUEUED")
        full = rule_inputs.stage_full(b, (POSE,), mode="run", incremental=inc, receipts=passes(first))
        self.assertEqual((full["drift"], full["gate"]), ([], "BLOCKED"))
        c = capture(b, wired=False, fill=0, title="cosmetic")
        c = changed(c, placements=b.physical.placements)
        delta = rule_inputs.committed(log, deliver(log, b, c), b, c, (POSE,), mode="run")
        self.assertEqual((delta["invalidated"], delta["reconsider"]), ([], []))
