"""R05a 的 R04a 入口：完整对象 → 规则投影，不接收变化清单或模型提示。

支持逻辑域单一 channel（含其明确工况、区域、信号层），原生域全部网络与
单层线铜。原生读回无工况，必须另给可信工况；接口由规则的稳定网络 ID
显式指定，不能从名称、位号推断。跨线检查在 Rule.required_inputs 列出额外
的 rule-input/<id> 根；线段仅支持整段例外，不推断分区、面铜或导通。
"""
from collections import defaultdict
from dataclasses import asdict
from math import isqrt

from . import rules as engine
from .event_inputs import LogicalDesign, NativeReadback
from .events import EngineeringEvent, EventLog
from .project import canonical, digest
from .rules import Fragment, Subject, View


def _length(vertices):
    total = 0
    for (x, y), (u, v) in zip(vertices, vertices[1:]):
        squared = (u - x) ** 2 + (v - y) ** 2
        distance = isqrt(squared)
        if distance ** 2 != squared:
            return None  # 例外限长不可向下取整
        total += distance
    return total


def _native_subjects(data):
    ids = {(tuple(row["instance"]), row["native_id"]): row["persistent_id"]
           for row in data.history.bindings(data.expected)}
    design = data.observation()["snapshot"]
    pins = defaultdict(list)
    for part in design["components"]:
        stable = ids[tuple(part["instance"]), part["native_id"]]
        for pin, state in part["pins"].items():
            if state["state"] == "connected":
                pins[state["net_id"]].append((stable, pin))
    for net in design["nets"]:
        endpoints = tuple(canonical(pair) for pair in pins[net])
        roots = tuple(sorted({"component/" + key for key, _ in pins[net]}))
        yield Subject("net/" + net, "net", endpoints, (Fragment("network"),),
                      net=net, dependencies=roots)

    for trace in data.physical.traces or ():
        ends = None if trace.terminals is None else tuple(
            canonical((end.component_id, end.pin)) for end in trace.terminals)
        length = _length(trace.vertices_nm)
        piece = Fragment("whole", "whole-trace", trace.layer_id, length)
        yield Subject("copper/" + trace.copper_id, "trace", ends, (piece,), length, trace.net_id,
                      ("net/" + trace.net_id, "rule-input/" + trace.copper_id))


def project(data, *, mode=None):
    """每次从原始工程输入重新核验锚点、派生事实及规则对象，不读取上次结果。"""
    if type(data) is LogicalDesign and mode is None:
        facts = data.snapshot()
        scope = data.stackup.scope
        piece = Fragment("channel", scope.region, scope.signal_layer)
        channel = Subject("channel/" + scope.object_id, "channel", None, (piece,),
                          dependencies=("stackup",))
        return View(facts, scope.mode, (channel,))
    if type(data) is NativeReadback and mode is not None:
        facts = data.snapshot()
        missing = ("trace-coverage",) if data.physical.traces is None else ()
        return View(facts, mode, tuple(_native_subjects(data)), missing)
    raise ValueError("需要规范逻辑输入（自带工况）或原生读回（另需工况）")


def precheck(candidate, rules, *, mode=None, exceptions=()):
    return engine.precheck(project(candidate, mode=mode), rules, exceptions=exceptions)


def committed(log, event, before, after, rules, *, mode=None, previous_mode=None,
              exceptions=(), previous_rules=None, previous_exceptions=None):
    """只消费已进入可信日志的当前规范提交，不写日志、发任务或推进代次。"""
    if (type(log) is not EventLog or type(event) is not EngineeringEvent
            or type(before) is not type(after) or not log.events or log.events[-1] != event):
        raise ValueError("需要日志中的当前同域提交")
    log.checkpoint  # 断号日志不可用于增量
    prior = project(before, mode=mode if previous_mode is None else previous_mode)
    current = project(after, mode=mode)
    native = type(after) is NativeReadback
    kind = "native_readback" if native else "logic_committed"
    expected = digest(["commit:1", kind, event.operation_id, event.cause_id,
                       event.sequence, event.parent_event_id, prior.facts.fingerprint,
                       current.facts.fingerprint])
    if event.event_id != expected:
        raise ValueError("规范提交标识不匹配")
    if native:
        audit = {"identity-head", "physical-readback"}
        if (after.observation()["parent"] != asdict(before.expected)
                or after.physical.parent_sha256 != before.expected_physical_sha256
                or not (set(event.record()["changed_ids"]) - audit)):
            raise ValueError("需要相邻且具有工程变化的原生读回")
    return engine.committed(event, prior, current, rules, exceptions=exceptions,
                            previous_rules=previous_rules, previous_exceptions=previous_exceptions)


def stage_full(data, rules, *, mode=None, exceptions=(), receipts=(), incremental=None):
    return engine.stage_full(project(data, mode=mode), rules, exceptions=exceptions,
                             receipts=receipts, incremental=incremental)
