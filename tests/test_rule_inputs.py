"""T04 / Y06 / Y07：仅合成小片段。参考铜用一条独立 Trace 表示，不验证面铜。"""
from dataclasses import replace
import json
import unittest

from forgepcb import rule_inputs
from forgepcb.circuit_evidence import Circuit, Model, Part
from forgepcb.event_inputs import LogicalDesign, NativeReadback, record_commit
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.events import EventLog
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Finding
from forgepcb.rules import ExceptionGrant, Interval, Rule, Selector
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.verification_queue import VerificationQueue, from_activation


def source(ref, rev="1"):
    return Source(ref, rev, digest([ref, rev]))


top = Layer("top", "copper", Interval(1, 2), source("metal"))
core = Layer("core", "dielectric", Interval(4, 6), source("dielectric"), Interval(3, 5))
stack = PhysicalStack((top, core, replace(top, layer_id="ref")), Mask(source("mask"), False))


def channel(rev, mode="run"):
    scope = Scope("test", rev, "port", "inner", mode, "top", ("ref",), "single", 100)
    part = Part("r", "load", 20, "ohm", (("p", "in"), ("n", "gnd")))
    circuit = Circuit("c", "gnd", (part,), source("logic"), "1", True)
    model = Model("load", "resistor", ("p", "n"), 1, 50, ("run", "sleep"), source("load"), "1")
    library = PinTable(source("lib"), "load", "1", "A", ("extract",), "load", "S",
                       (("1", "p"), ("2", "n")), True)
    return LogicalDesign("test", rev, "test", (circuit,), (model,), (), (library,),
                         Stackup(scope, source("stack"), stack.layers, stack.mask))


def capture(previous=None, *, port=True, layers=stack, wired=True, fill=10, title="sheet",
            terminals=True, width=4):
    # 只改变规范工程输入，不构造 Fact、View 或自报变化。
    gen = previous.expected.generation + 1 if previous else 1
    rev = str(gen)
    nets = {"ground": "GND"}
    if port:
        nets["link"] = "anonymous"
    pin = Pin("link") if port else Pin(None, "intentional_nc")
    obj = Component(("i",), "x", "p", "X1", "A", {"1": pin, "2": Pin("ground")})
    data = Snapshot("test", {"p": title}, nets, (obj,))
    revision = Revision(rev, gen, previous.expected if previous else None, data)
    if previous:
        history, report = previous.history.advance(revision)
        if not report["recorded"]:
            raise AssertionError(report)
    else:
        history = History.bootstrap(revision)
    uid = history.bindings(history.head)[0]["persistent_id"]
    traces = []
    if port and wired:
        traces.append(Trace("line", "link", "top", width, ((0, 0), (10, 0)),
                            (PadEnd(uid, "1"),) if terminals else None, ("ref",)))
    if fill:
        traces.append(Trace("return", "ground", "ref", 9, ((0, 1), (fill, 1)),
                            (PadEnd(uid, "2"),), ()))
    readback = PhysicalReadback(history.head, source("capture", rev),
                                previous.expected_physical_sha256 if previous else None, layers,
                                (Placed(uid, Pose(0, 0, 0, "front")),), tuple(traces))
    return NativeReadback(history, history.head, readback, readback.fingerprint())


def deliver(log, before, after):
    n = len(log.events)
    return record_commit(log, before, after, sequence=n + 1, operation_id=f"op:{n}", cause_id="edit",
                         kind="native_readback" if type(after) is NativeReadback else "logic_committed",
                         parent_event_id=log.events[-1].event_id if n else None)[0]


port = Rule("port", "1", "policy:port", Selector(roles=("net",), nets=("link",)), ("run",),
            "native", "depth", "count", Interval(2, 4), "depth", "1", ("stackup",), require_match=False)
line = Rule("line", "1", "policy:line", Selector(roles=("trace",), nets=("link",)), ("run",),
            "native", "width", "nm", Interval(3, 6), "width", "1", require_match=False)
path = replace(line, rule_id="path", source="policy:path", metric="return", validator="return",
               required_inputs=("rule-input/return",))
policy = (port, line, path)


def required(plan):
    return {r["rule_id"]: r for r in plan["activations"]
            if r["applicability"] != "NOT_APPLICABLE" and r["hard"]}


def passes(plan):
    return tuple(CheckResult(plan["revision"], row["check_id"], row["scope"], "COMPLETED",
                             "PASS", ("synthetic",), input_hash=row["input_hash"])
                 for row in required(plan).values() if row["execution"] == "READY")


def oracle(data):
    # 独立枚举此三条规则的范围与就绪条件；不调用投影、编译器或增量影响函数。
    expected = {}
    if "link" in data.observation()["snapshot"]["nets"]:
        expected["port"] = ("net/link", "WAITING" if data.physical.stack is None else "READY")
    traces = {t.copper_id: t for t in data.physical.traces}
    for trace in traces.values():
        if trace.net_id == "link":
            key = "copper/" + trace.copper_id
            expected["line"] = (key, "READY")
            expected["path"] = (key, "READY" if "return" in traces else "WAITING")
    return expected


class RuleInputTests(unittest.TestCase):
    def test_y06_activation_and_refinement_against_independent_scan(self):
        before = capture(port=False, layers=None, fill=None)
        log = EventLog(before.snapshot())
        self.assertEqual(required(rule_inputs.precheck(before, policy, mode="run")), {})
        steps = [
            (dict(layers=None, wired=False, fill=None), {"port"}, set()),
            (dict(wired=False, fill=None), {"port"}, set()),
            (dict(fill=None), {"line", "path"}, set()),
            (dict(fill=10), {"path"}, set()),
            (dict(fill=12), {"path"}, {"path"}),
            (dict(fill=12, title="renamed"), set(), set()),
            (dict(port=False, fill=12), set(), {"port", "line", "path"}),
        ]
        for i, (changes, reconsider, invalidated) in enumerate(steps):
            with self.subTest(step=i):
                after = capture(before, **changes)
                pre = rule_inputs.precheck(after, policy, mode="run")
                event = deliver(log, before, after)
                inc = rule_inputs.committed(log, event, before, after, policy, mode="run")
                full = rule_inputs.stage_full(after, policy, mode="run", receipts=passes(inc),
                                              incremental=json.loads(json.dumps(inc)))
                self.assertEqual(full["drift"], [])
                self.assertEqual(full["activations"], pre["activations"])
                self.assertEqual({k: (a["object_id"], a["execution"]) for k, a in required(full).items()},
                                 oracle(after))
                self.assertEqual({r["rule_id"] for r in inc["reconsider"]}, reconsider)
                self.assertEqual({r["rule_id"] for r in inc["invalidated"]}, invalidated)
                self.assertEqual({r["rule_id"] for r in inc["withdrawn"]}, invalidated if i == 6 else set())
                self.assertEqual(full["gate"], ("BLOCKED", "READY", "BLOCKED", "READY",
                                                "READY", "READY", "NOT_REQUESTED")[i])
                for key, row in required(full).items():
                    self.assertEqual(row["source"], "policy:" + key)
                if i == 0:
                    self.assertEqual(required(full)["port"]["missing"], ["input:stackup"])
                if i == 2:
                    self.assertEqual(required(full)["path"]["missing"], ["input:rule-input/return"])
                    self.assertEqual(required(full)["line"]["fragment"]["layer"], "top")
                if i == 4:
                    self.assertIn("copper/return", inc["changed_ids"])
                    self.assertNotIn("copper/line", inc["observe_ids"])
                    self.assertIn("rule-input/return", inc["observe_ids"])
                before = after

    def test_mode_comes_from_logical_scope_not_prompt(self):
        a, b = channel("a"), channel("b", "sleep")
        rule = replace(port, domain="logical", selector=Selector(roles=("channel",)))
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        inc = rule_inputs.committed(log, event, a, b, (rule,))
        self.assertEqual(inc["withdrawn"][0]["object_id"], "channel/port")
        self.assertEqual(inc["activations"][0]["reason"], "outside_mode")
        self.assertEqual(rule_inputs.stage_full(b, (rule,))["gate"], "NOT_REQUESTED")
        with self.assertRaises(ValueError):
            rule_inputs.precheck(b, (rule,), mode="run")

    def test_y07_skipped_delivery_and_removed_scope_detected_even_with_current_passes(self):
        a = capture()
        b = capture(a, fill=11)
        log = EventLog(a.snapshot())
        inc = rule_inputs.committed(log, deliver(log, a, b), a, b, policy, mode="run")
        c = capture(b, fill=12)
        deliver(log, b, c)  # 故意不向规则入口交付此事件
        old = tuple(replace(r, revision="3") for r in passes(inc))
        cold = rule_inputs.stage_full(c, policy, mode="run", receipts=old)
        self.assertEqual([(g["rule_id"], g["reason"]) for g in cold["gaps"]], [("path", "stale_receipt")])
        self.assertEqual(cold["gate"], "BLOCKED")
        fresh = passes(cold)
        drift = rule_inputs.stage_full(c, policy, mode="run", receipts=fresh, incremental=inc)
        self.assertEqual(drift["gate"], "BLOCKED")
        self.assertEqual([r["rule_id"] for r in drift["drift"] if "rule_id" in r], ["path"])
        deleted = capture(c, port=False)
        result = rule_inputs.stage_full(deleted, policy, mode="run", incremental=inc)
        self.assertEqual({r["rule_id"] for r in result["drift"] if r["reason"] == "extra_activation"},
                         {"line", "port", "path"})
        with self.assertRaises(ValueError):
            rule_inputs.committed(log, log.events[0], a, b, policy, mode="run")

    def test_queue_is_not_evidence_and_unrelated_work_does_not_block(self):
        data = capture()
        plan = rule_inputs.precheck(data, policy, mode="run")
        queue = VerificationQueue(data.snapshot(), "local")
        row = required(plan)["path"]
        job = queue.request(from_activation(queue.snapshot, queue.generation, plan, row, owner="local",
                                            priority=1, budget_micros=10, estimate_micros=1))
        self.assertEqual(job.state, "QUEUED")
        barrier = queue.barrier(rule_inputs.project(data, mode="run"), policy, observed_scene_ref="local")
        self.assertEqual(barrier["state"], "BLOCKED")
        self.assertEqual([g["job_state"] for g in barrier["gaps"] if g["rule_id"] == "path"], ["QUEUED"])
        rest = tuple(r for r in passes(plan) if r.scope != row["scope"])
        item, = (r for r in passes(plan) if r.scope == row["scope"])
        finding = Finding("path", ("copper/line",), "run", "return", "blocking")
        samples = [
            ((), "missing_receipt"),
            ((replace(item, gap="coverage"),), "receipt_coverage_incomplete"),
            ((replace(item, verdict="STALE"),), "receipt_stale"),
            ((replace(item, verdict="FAIL", findings=(finding,)),), "receipt_fail"),
            ((replace(item, execution="ERROR", verdict="UNKNOWN"),), "receipt_unknown"),
            ((replace(item, execution="NOT_REQUESTED", verdict="NOT_REQUESTED"),), "receipt_not_requested"),
            ((item, item), "ambiguous_receipt"),
        ]
        for entries, reason in samples:
            with self.subTest(reason=reason):
                result = rule_inputs.stage_full(data, policy, mode="run", receipts=rest + entries)
                self.assertEqual(result["gate"], "BLOCKED")
                self.assertEqual([g["reason"] for g in result["gaps"]], [reason])
        outside = replace(item, scope="unrelated")
        full = rule_inputs.stage_full(data, policy, mode="run", receipts=rest + (item, outside))
        self.assertEqual(full["gate"], "READY")

    def test_catalog_diff_grant_expiry_and_same_revision_edits(self):
        a = capture()
        b = capture(a, title="second")
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        grant = ExceptionGrant("waive", "approved:1", "line", "1", "1", "run",
                               "copper/line", "whole-trace", "top", 10, Interval(2, 6))
        changed = replace(port, version="2", validator_version="3", source="policy:2")
        plan = rule_inputs.committed(log, event, a, b, (changed, line, path), mode="run",
                                     previous_rules=policy, previous_exceptions=(grant,))
        self.assertEqual(plan["exception_changes"][0]["before"]["source"], "approved:1")
        self.assertIsNone(plan["exception_changes"][0]["after"])
        self.assertEqual(plan["rule_changes"][0]["after"]["validator_version"], "3")
        self.assertEqual({r["rule_id"] for r in plan["invalidated"]}, {"port", "line"})
        self.assertEqual({r["rule_id"] for r in plan["reconsider"]}, {"port", "line"})
        expired = rule_inputs.stage_full(b, policy, mode="run", exceptions=(grant,))
        self.assertEqual(expired["exceptions"][0]["reason"], "stale_or_outside_mode")
        self.assertEqual(required(expired)["line"]["interval"]["lower"], 3)
        active = rule_inputs.precheck(a, policy, mode="run", exceptions=(grant,))
        self.assertEqual(required(active)["line"]["interval"]["lower"], 2)
        for updated, grants in [
                (line, (replace(grant, source="approved:2"),)),
                (line, (replace(grant, interval=Interval(1, 5)),)),
                (replace(line, validator_version="2"), (grant,)),
                (replace(line, source="policy:revised"), (grant,)),
                (replace(line, version="2"), ())]:
            report = rule_inputs.stage_full(a, (port, updated, path), mode="run",
                                            exceptions=grants, receipts=passes(active))
            self.assertEqual(report["gate"], "BLOCKED")
            self.assertEqual([(r["rule_id"], r["reason"]) for r in report["gaps"]],
                             [("line", "stale_receipt")])

    def test_conflict_and_zero_hits_are_located(self):
        data = capture()
        limit = replace(line, rule_id="max", source="maximum", interval=Interval(None, 2))
        absent = replace(line, rule_id="legacy", selector=Selector(objects=("copper/missing",)),
                         source="legacy-net", require_match=True)
        full = rule_inputs.stage_full(data, (line, limit, absent), mode="run")
        self.assertEqual(full["gate"], "BLOCKED")
        self.assertEqual({(r["reason"], r["source"], r["object_id"]) for r in full["issues"]},
                         {("no_match", "legacy-net", "copper/missing"),
                          ("empty_intersection", "maximum", "copper/line"),
                          ("empty_intersection", "policy:line", "copper/line")})
        self.assertEqual(full["intersections"][0]["lower_sources"][0]["source"], "policy:line")
        self.assertEqual(full["intersections"][0]["upper_sources"][0]["source"], "maximum")

    def test_unknown_trace_inventory_and_dependency_are_not_negative_matches(self):
        known = capture()
        phys = replace(known.physical, traces=None)
        unknown = replace(known, physical=phys, expected_physical_sha256=phys.fingerprint())
        result = rule_inputs.stage_full(unknown, (line,), mode="run")
        self.assertEqual(result["gate"], "BLOCKED")
        self.assertEqual(result["gaps"][0]["missing"], ["trace-coverage"])
        self.assertEqual(required(result)["line"]["applicability"], "UNDETERMINED")
        # 未知端点，不用之前已验证的线铜回执代替。
        data = capture(terminals=False)
        ref = rule_inputs.precheck(known, policy, mode="run")
        stale = rule_inputs.stage_full(data, policy, mode="run", receipts=passes(ref))
        self.assertEqual(stale["gate"], "BLOCKED")
        self.assertIn("dependency_graph", required(stale)["path"]["missing"])

    def test_reject_wrong_anchor_wrong_projection_and_unrecorded_event(self):
        a = capture()
        b = capture(a, width=5)
        log = EventLog(a.snapshot())
        event = deliver(log, a, b)
        with self.assertRaises(ValueError):
            rule_inputs.committed(EventLog(a.snapshot()), event, a, b, policy, mode="run")
        with self.assertRaises(ValueError):
            rule_inputs.committed(log, event, a, capture(a, width=6), policy, mode="run")
        with self.assertRaises(ValueError):
            rule_inputs.stage_full(replace(b, expected_physical_sha256="0" * 64), policy, mode="run")
        with self.assertRaises(ValueError):
            rule_inputs.precheck(b, policy)
        with self.assertRaises(ValueError):
            rule_inputs.stage_full(b.snapshot(), policy, mode="run")
