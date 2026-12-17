"""T14/Y04：仅合成软件事实；重放子进程只收到规范文本及单独固定的摘要。"""
from dataclasses import replace
from hashlib import sha256
import json
import subprocess
import sys
import unittest

from forgepcb.circuit_evidence import Case, Circuit, Model, Part, prepare
from forgepcb.event_inputs import LogicalDesign, NativeReadback, record_commit
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.events import Binding, EngineeringEvent, EventLog, impact
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult
from forgepcb.rules import Fragment, Interval, Rule, Selector, Subject, View, committed, precheck
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.verification_queue import VerificationQueue


def source(name):
    return Source(name, "1", sha256(name.encode()).hexdigest())


def design(rev="1", *, value=50, title="A", library="1", model=100, thickness=5,
           remove=False):
    pins = (("p", "in"), ("n", "gnd"))
    parts = (Part("src", "v", 30, "mV", pins), Part("load", "r", value, "ohm", pins))
    if remove:
        parts = parts[:1]
    circuit = Circuit("test", "gnd", parts, source("logic"), "1", True)
    models = (Model("v", "source", ("p", "n"), 1, 500, ("run",), source("v"), "1"),
              Model("r", "resistor", ("p", "n"), 1, model, ("run",), source("r"), "1"))
    libraries = tuple(PinTable(source("lib"), m.id, library if m.id == "r" else "1",
                               "A", ("extract",), m.id, "S", (("1", "p"), ("2", "n")), True)
                      for m in models)
    case = Case("dc", "test", "run", "nominal",
                tuple((p.id, pin, net) for p in parts for pin, net in p.pins), (), "src", "in",
                (("gnd", 0), ("in", 0)), 100, 50, 5, 10, 1, 20, source("expect"), "A")
    scope = Scope("demo", rev, "link", "zone", "run", "top", ("ref",), "single", 1000)
    copper = Layer("top", "copper", Interval(1, 2), source("copper"))
    core = Layer("core", "dielectric", Interval(4, thickness), source("core"), Interval(2, 3))
    stack = Stackup(scope, source("stack"), (copper, core, replace(copper, layer_id="ref")),
                    Mask(source("mask"), False))
    return LogicalDesign("demo", rev, title, (circuit,), models, (case,), libraries, stack)


def bound(history, physical):
    # Simulated independent verifier pins the exact canonical capture before delivery.
    return NativeReadback(history, history.head, physical, physical.fingerprint())


def native_root():
    a = Component(("i",), "orig", "p", "R1", "S", {"1": Pin("n")}, ("alias",))
    b = Component(("i",), "fixed", "p", "R2", "S", {"1": Pin("m")})
    data = Snapshot("demo", {"p": "图一"}, {"n": "target", "m": "unrelated"}, (a, b))
    history = History.bootstrap(Revision("1", 1, None, data))
    ids = {x["native_id"]: x["persistent_id"] for x in history.bindings(history.head)}
    copper = Layer("top", "copper", Interval(1, 2), source("copper"))
    core = Layer("upper", "dielectric", Interval(4, 5), source("core"), Interval(2, 3))
    stack = PhysicalStack((copper, core, replace(copper, layer_id="mid"),
                           replace(core, layer_id="lower"), replace(copper, layer_id="bottom")),
                          Mask(source("mask"), False))
    physical = PhysicalReadback(history.head, source("capture-1"), None, stack,
                                (Placed(ids["orig"], Pose(0, 0, 0, "front")),
                                 Placed(ids["fixed"], Pose(0, 100, 0, "back"))),
                                (Trace("route-a", "n", "top", 4, ((0, 0), (10, 0)),
                                       (PadEnd(ids["orig"], "1"),), ("mid",)),
                                 Trace("route-b", "m", "bottom", 4, ((0, 100), (10, 100)),
                                       (PadEnd(ids["fixed"], "1"),), ("mid",))))
    return data, bound(history, physical), ids


def native_child(previous, data, **changes):
    revision = str(previous.expected.generation + 1)
    h, report = previous.history.advance(Revision(revision, previous.expected.generation + 1,
                                                 previous.expected, data))
    assert report["recorded"]
    capture = Source(f"capture-{revision}", revision, sha256(revision.encode()).hexdigest())
    options = dict(identity=h.head, source=capture, parent_sha256=previous.expected_physical_sha256)
    return bound(h, replace(previous.physical, **(options | changes)))


def native():
    data, first, _ = native_root()
    a, b = data.components
    a = replace(a, ref="R17", native_id="alias", aliases=())
    return first, native_child(first, replace(data, components=(a, b)))

def commit(log, a, b, **changes):
    kwargs = dict(kind="logic_committed", sequence=1, parent_event_id=None,
                  operation_id="op1", cause_id="tune")
    return record_commit(log, a, b, **(kwargs | changes))


def full(snapshot):
    """独立全量对照：逐根展开全部上游的规范事实，不用 impact、Binding 或反向索引。"""
    table = snapshot.index()
    result = {}
    for root in table:
        rows = {}
        pending = [root]
        while pending:
            node = pending.pop()
            if node not in rows:
                fact = table[node]
                rows[node] = fact.value_ref, fact.depends_on
                pending.extend(fact.depends_on)
        result[root] = rows
    return result


def verify(text):
    return sha256(text.encode()).hexdigest()


class CommitTests(unittest.TestCase):
    def test_normalized_deltas_vs_full_and_whitelist(self):
        a = design()
        sim = {"part/test/load", "circuit/test", "case/test/dc"}
        for changes, expected in [
                (dict(value=60), sim | {"drawing"}),
                (dict(title="新图签"), {"title", "drawing"}),
                (dict(model=150), sim | {"model/r"}),
                (dict(library="2"), {"library/r", "package/test/load"}),
                (dict(thickness=6), {"stackup", "channel/link"}),
                (dict(remove=True), sim | {"drawing", "package/test/load"})]:
            with self.subTest(changes=changes):
                b = design("2", **changes)
                log = EventLog(a.snapshot())
                event, delta = commit(log, a, b, whitelist=("drawing",))
                left, right = full(a.snapshot()), full(b.snapshot())
                self.assertEqual({i for i in left.keys() | right.keys()
                                  if left.get(i) != right.get(i)}, expected)
                self.assertEqual(set(delta.observe_ids), expected)
                self.assertFalse(delta.full_recheck)
                self.assertEqual(set(delta.outside_whitelist), set(delta.changed_ids) - {"drawing"})
                self.assertEqual(impact(event.before, event.after).observe_ids, delta.observe_ids)
                self.assertIsNone(commit(log, a, b)[1])
                self.assertEqual(log.events, (event,))
                row = event.record()
                self.assertEqual(row["changed_ids"], delta.changed_ids)
                for side, snap in (("before", a.snapshot()), ("after", b.snapshot())):
                    self.assertEqual(row[side + "_refs"],
                                     tuple(f.ref for f in snap.facts if f.object_id in delta.changed_ids))

    def test_missing_or_incomplete_fails_closed(self):
        a, b = design(), design("2")
        for incomplete in (replace(b, libraries=b.libraries[:1]), replace(b, models=b.models[:1]),
                           replace(b, stackup=replace(b.stackup, mask=None)),
                           replace(b, stackup=replace(b.stackup, layers=())),
                           replace(b, models=(b.models[0], replace(b.models[1], state="withdrawn"))),
                           replace(b, libraries=(b.libraries[0], replace(b.libraries[1], complete=False)))):
            log = EventLog(a.snapshot())
            event, delta = commit(log, a, incomplete)
            self.assertTrue(delta.full_recheck)
            self.assertEqual(set(delta.observe_ids), set(a.snapshot().index()))
            self.assertIsNone(Binding(event.after, "id", "scope", "v", ("drawing",), 2).dependency_digest)
            resumed = EventLog.loads(log.dumps(), expected=log.checkpoint)
            self.assertFalse(resumed.head("logical").complete)

    def test_only_committed_facts_advance(self):
        a, b = design(), design("2", value=52)
        log = EventLog(a.snapshot())
        for other, options in [(design("2"), {}), (b, dict(kind="save")),
                               (b, dict(kind="native_readback")), (b, dict(sequence=True)),
                               (replace(b, stackup=a.stackup), {}), (native()[1], {}),
                               (b, dict(whitelist=["drawing"]))]:
            with self.assertRaises(ValueError):
                commit(log, a, other, **options)
        with self.assertRaises(ValueError):
            log.append({"revision": "2", "files": {"a": "hash"}})
        self.assertEqual(log.events, ())
        first, _ = commit(log, a, b)
        opts = dict(sequence=2, parent_event_id=first.event_id, operation_id="op2")
        for wrong in (a, design("2", value=51)):
            with self.assertRaises(ValueError):
                commit(log, wrong, design("3", value=53), **opts)
        self.assertEqual(log.head("logical"), b.snapshot())
        with self.assertRaises(ValueError):
            commit(log, b, design("3", value=53), **(opts | dict(sequence=3)))
        with self.assertRaises(ValueError):
            log.dumps()

    def test_circuit_prepare_queue_and_late_result(self):
        a, b = design(), design("2", title="新标题")
        log = EventLog(a.snapshot())
        queue = VerificationQueue(a.snapshot(), "scene")
        request = prepare(a.snapshot(), a.circuits[0], a.models, a.cases[0],
                          generation=1, solver_version="synthetic", max_points=1000,
                          owner="test", needed_by="review").request
        self.assertFalse(request.wait_reason)
        sent = request.binding
        result = CheckResult("1", sent.check_id, sent.scope, "COMPLETED", "PASS",
                             ("synthetic",), input_hash=sent.dependency_digest)
        event, delta = commit(log, a, b)
        self.assertEqual(queue.committed(event), delta)
        self.assertIsNone(queue.committed(event))
        current = replace(sent, snapshot=queue.snapshot, generation=queue.generation)
        self.assertEqual(sent.dependency_digest, current.dependency_digest)
        flags = dict(applicable=True, cancelled=False)
        late = log.receive(sent, current, result, **flags)
        self.assertEqual(late.state, "STALE")
        self.assertEqual(log.reference(late, current, **flags).state, "STALE")
        self.assertEqual(log.head("logical"), b.snapshot())

    def test_native_persistence_and_independent_replay_with_tail(self):
        a, b = design(), design("2", value=58)
        x, y = native()
        log = EventLog(x.snapshot(), a.snapshot())
        first, _ = commit(log, a, b)
        self.assertEqual(log.head("native"), x.snapshot())
        tailargs = dict(kind="native_readback", sequence=2, parent_event_id=first.event_id,
                        operation_id="op2")
        with self.assertRaises(ValueError):
            commit(log, x, replace(y, expected=x.expected), **tailargs)
        prefix, anchor = log.dumps(), log.checkpoint
        second, delta = commit(log, x, y, **tailargs)
        stable = next(x["persistent_id"] for x in y.history.bindings(y.expected) if x["native_id"] == "alias")
        self.assertIn("component/" + stable, y.snapshot().index())
        self.assertIn("placement/" + stable, y.snapshot().index())
        self.assertEqual(set(delta.observe_ids), {"identity-head", "physical-readback", "symbol/" + stable})
        self.assertEqual(log.head("logical"), b.snapshot())
        code = """
import json, sys
from forgepcb.events import EngineeringEvent, EventLog
prefix, tail = json.load(sys.stdin)
log = EventLog.loads(prefix, expected=sys.argv[1])
event = EngineeringEvent.loads(tail, expected=sys.argv[2])
delta = log.append(event)
assert log.append(event) is None
print(json.dumps([log.checkpoint, delta.observe_ids, log.head("logical").fingerprint,
                  log.head("native").fingerprint]))
"""
        out = subprocess.check_output([sys.executable, "-c", code, anchor, verify(second.dumps())],
                                      text=True, input=json.dumps([prefix, second.dumps()]))
        self.assertEqual(json.loads(out), [log.checkpoint, list(delta.observe_ids),
                                           b.snapshot().fingerprint, y.snapshot().fingerprint])

    def test_native_ledger_only_save_and_wrong_parent(self):
        data, x, _ = native_root()
        log = EventLog(x.snapshot())
        options = dict(kind="native_readback")
        with self.assertRaisesRegex(ValueError, "不是工程变化"):
            commit(log, x, native_child(x, data), **options)
        poses = tuple(replace(p, pose=replace(p.pose, x_nm=10)) for p in x.physical.placements)
        other = bound(x.history, replace(x.physical, placements=poses))
        y = native_child(other, data, placements=x.physical.placements)
        # Exactly the same identity head; only the physical provenance differs.
        self.assertEqual(x.expected, other.expected)
        with self.assertRaisesRegex(ValueError, "相邻物理"):
            commit(log, x, y, **options)
        with self.assertRaisesRegex(ValueError, "父快照"):
            commit(log, other, y, **options)
        self.assertEqual(log.events, ())
        self.assertEqual(log.head("native"), x.snapshot())

    def test_physical_only_changes_target_existing_copper_and_rule_inputs(self):
        data, x, ids = native_root()
        stack = x.physical.stack
        upper = replace(stack.layers[1], thickness_nm=Interval(4, 8))
        before = x.snapshot()
        targets = {"copper/route-a", "rule-input/route-a"}
        audit = {"identity-head", "physical-readback"}
        subjects = tuple(Subject("copper/" + t.copper_id, "trace", (),
                                 (Fragment("segment", "local", t.layer_id),)) for t in x.physical.traces)
        rules = (Rule("width-a", "1", "synthetic", Selector(objects=("copper/route-a",)), ("test",),
                      "native", "width", "nm", Interval(1, 10), "width", "1", ("rule-input/route-a",)),
                 Rule("width-b", "1", "synthetic", Selector(objects=("copper/route-b",)), ("test",),
                      "native", "width", "nm", Interval(1, 10), "width", "1", ("rule-input/route-b",)))
        before_view = View(before, "test", subjects)
        prev = precheck(before_view, rules)
        poses = tuple(replace(row, pose=replace(row.pose, x_nm=8, angle_mdeg=90000))
                      if row.component_id == ids["orig"] else row for row in x.physical.placements)
        revised_traces = (replace(x.physical.traces[0], width_nm=6), x.physical.traces[1])
        variants = [
            ({"stack": replace(stack, layers=(stack.layers[0], upper, *stack.layers[2:]))},
             {"layer/upper"}, {"stackup"}),
            ({"placements": poses}, {"placement/" + ids["orig"]}, set()),
            ({"traces": revised_traces}, {"copper/route-a"}, set())]
        for changes, actual, extra_observe in variants:
            with self.subTest(change=next(iter(changes))):
                y = native_child(x, data, **changes)
                log = EventLog(before)
                event, delta = commit(log, x, y, kind="native_readback", whitelist=tuple(actual))
                self.assertEqual(event.record()["kind"], "native_readback")
                self.assertEqual(event.record()["parent_revision"], "1")
                self.assertEqual(event.record()["revision"], "2")
                self.assertEqual(set(delta.changed_ids), audit | actual)
                self.assertEqual(set(delta.observe_ids), audit | actual | targets | extra_observe)
                self.assertEqual(set(delta.outside_whitelist), audit)
                self.assertFalse(delta.full_recheck)
                self.assertIsNone(commit(log, x, y, kind="native_readback")[1])
                self.assertEqual(len(log.events), 1)
                left, right = full(before), full(y.snapshot())
                self.assertEqual(set(delta.observe_ids), {k for k in left if left[k] != right[k]})
                after_view = View(y.snapshot(), "test", subjects)
                cold = precheck(after_view, rules)
                prior = {a["rule_id"]: a["input_hash"] for a in prev["activations"]}
                after = {a["rule_id"]: a["input_hash"] for a in cold["activations"]}
                self.assertTrue(all(prior.values()) and all(after.values()))
                self.assertEqual({k for k in prior if prior[k] != after[k]}, {"width-a"})
                result = committed(event, before_view, after_view, rules)
                self.assertEqual([a["rule_id"] for a in result["reconsider"]], ["width-a"])
                self.assertEqual(EventLog.loads(log.dumps(), expected=log.checkpoint).dumps(), log.dumps())

    def test_physical_commit_history_replays_in_an_independent_process(self):
        data, root, _ = native_root()
        stack = root.physical.stack
        first = native_child(root, data, stack=replace(stack, layers=(
            stack.layers[0], replace(stack.layers[1], thickness_nm=Interval(5, 6)), *stack.layers[2:])))
        second = native_child(first, data, placements=tuple(
            replace(p, pose=replace(p.pose, y_nm=p.pose.y_nm + 8)) for p in first.physical.placements))
        route, other = second.physical.traces
        third = native_child(second, data, traces=(replace(route, vertices_nm=((8, 8), (20, 8))), other))
        log = EventLog(root.snapshot())
        parent, deltas, events = None, [], []
        for seq, (a, b) in enumerate(zip((root, first, second), (first, second, third)), 1):
            event, delta = commit(log, a, b, sequence=seq, operation_id=f"op{seq}",
                                  parent_event_id=parent, kind="native_readback")
            deltas.append(list(delta.observe_ids))
            self.assertEqual(event.after.index()["physical-readback"].value_ref, b.expected_physical_sha256)
            parent = event.event_id
            events.append(event)
        script = """
import json, sys
from forgepcb.events import EventLog, impact
log = EventLog.loads(sys.stdin.read(), expected=sys.argv[1])
print(json.dumps([log.head("native").fingerprint, [e.event_id for e in log.events],
                  [impact(e.before, e.after).observe_ids for e in log.events]]))
"""
        out = subprocess.check_output([sys.executable, "-c", script, log.checkpoint],
                                      text=True, input=log.dumps())
        self.assertEqual(json.loads(out), [third.snapshot().fingerprint,
                                           [e.event_id for e in events], deltas])
        sent = Binding(root.snapshot(), "width", "b", "1", ("copper/route-b",), 1)
        result = CheckResult("1", "width", "b", "COMPLETED", "PASS",
                             ("synthetic",), input_hash=sent.dependency_digest)
        current = replace(sent, snapshot=first.snapshot(), generation=2)
        self.assertEqual(sent.dependency_digest, current.dependency_digest)
        old = EventLog(first.snapshot())
        late = old.receive(sent, current, result, applicable=True, cancelled=False)
        self.assertEqual(late.state, "STALE")

    def test_native_trace_deletion_removes_dependent_rule_input(self):
        data, root, _ = native_root()
        child = native_child(root, data, traces=root.physical.traces[1:])
        log = EventLog(root.snapshot())
        event, delta = commit(log, root, child, kind="native_readback")
        removed = {"copper/route-a", "rule-input/route-a"}
        self.assertFalse(delta.full_recheck)
        self.assertTrue(removed <= set(delta.changed_ids))
        self.assertFalse(removed.intersection(event.after.index()))
        self.assertNotIn("copper/route-b", delta.observe_ids)
        left, right = full(event.before), full(event.after)
        self.assertEqual(set(delta.observe_ids), {k for k in left.keys() | right.keys()
                                                 if left.get(k) != right.get(k)})

    def test_native_incomplete_and_wrongly_bound_captures(self):
        data, x, ids = native_root()
        y = native_child(x, data)
        a, b = y.physical.traces
        z = x.snapshot()
        options = dict(kind="native_readback")
        for bad in (
            replace(y, physical=x.physical, expected_physical_sha256=x.expected_physical_sha256),
            replace(y, expected_physical_sha256="f" * 64),
            bound(y.history, replace(y.physical, identity=replace(y.expected, project_id="other"))),
            bound(y.history, replace(y.physical, identity=replace(y.expected, digest="c" * 64))),
            bound(y.history, replace(y.physical, placements=(Placed("R1", Pose(0, 0, 0, "front")),))),
            bound(y.history, replace(y.physical, traces=(replace(a, layer_id="not-in-stack"), b))),
            bound(y.history, replace(y.physical, traces=(replace(a, net_id="not-in-ledger"), b))),
            bound(y.history, replace(y.physical, traces=(replace(a, terminals=(PadEnd(ids["fixed"], "1"),)), b))),
        ):
            log = EventLog(z)
            with self.assertRaises(ValueError):
                commit(log, x, bad, **options)
            self.assertEqual(log.events, ())
        for incomplete in (
            replace(y.physical, stack=None), replace(y.physical, placements=()),
            replace(y.physical, traces=None),
            replace(y.physical, traces=(replace(a, terminals=None), b)),
            replace(y.physical, traces=(replace(a, reference_layers=None), b)),
            replace(y.physical, stack=replace(y.physical.stack, mask=None)),
        ):
            log = EventLog(z)
            event, delta = commit(log, x, bound(y.history, incomplete), **options)
            self.assertTrue(delta.full_recheck)
            self.assertEqual(set(delta.observe_ids), set(event.before.index()) | set(event.after.index()))
            current = Binding(event.after, "width", "native-test", "1", ("copper/route-b",), 2)
            self.assertIsNone(current.dependency_digest)

    def test_strict_schema_recomputed_records_and_anchor(self):
        a, b = design(), design("2", value=52)
        log = EventLog(a.snapshot())
        first, _ = commit(log, a, b)
        prefix = log.dumps()
        commit(log, b, design("3", value=51), sequence=2, operation_id="op2",
               parent_event_id=first.event_id)
        with self.assertRaises(ValueError):
            EventLog.loads(prefix, expected=log.checkpoint)
        history = json.loads(log.dumps())
        one, two = history["events"]
        for rows in ([two], [two, one], [one, one, two],
                     [one, two | {"record": two["record"] | {"parent_event_id": "fork"}}]):
            payload = canonical(history | {"events": rows})
            with self.assertRaises(ValueError):
                EventLog.loads(payload, expected=verify(payload))
        for cls, text in [(EventLog, log.dumps()), (EngineeringEvent, first.dumps())]:
            self.assertEqual(cls.loads(text, expected=verify(text)).dumps(), text)
            for key, value in (("parent_hash", "bogus"), ("snapshot_hash", "bogus"),
                               ("changed_ids", []), ("before_refs", []), ("after_refs", []),
                               ("kind", "save"), ("sequence", True), ("sequence", 1.0),
                               ("snapshot_kind", "native"), ("project_id", "other")):
                doc = json.loads(text)
                row = doc if cls is EngineeringEvent else doc["events"][0]
                row["record"][key] = value
                broken = canonical(doc)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    cls.loads(broken, expected=verify(broken))
            for broken in ('{"format":1,' + text[1:], '{"extra":null,' + text[1:],
                           text.replace('"depends_on":[]', '"depends_on":""', 1),
                           text.replace('"format":', '"unsupported":'), "[]", "{}"):
                with self.assertRaises(ValueError):
                    cls.loads(broken, expected=verify(broken))


if __name__ == "__main__":
    unittest.main()
