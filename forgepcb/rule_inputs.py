"""R05a 的 R04a 入口：完整对象 → 规则投影，不接收变化清单或模型提示。

支持逻辑域单一 channel（含其明确工况、区域、信号层）及专用验证器显式启用的
当前工况电路场景，原生域全部网络与单层线铜。原生读回无工况，必须另给可信工况；
显式选择 placement 角色时按持久器件键展开位姿。
接口由规则的稳定网络 ID 显式指定，不能从名称、位号推断。跨线检查在 Rule.required_inputs 列出额外
的 rule-input/<id> 根；线段仅支持整段例外，不推断分区、面铜或导通。
"""
from collections import defaultdict
from dataclasses import asdict
from math import isqrt

from . import rules as engine
from .circuit_evidence import CHECK_ID as CIRCUIT_CHECK_ID
from .event_inputs import LogicalDesign, NativeReadback
from .events import EngineeringEvent, EventLog
from .project import canonical, digest
from .rules import CircuitCaseSubject, Fragment, Subject, View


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


def _circuit_subjects(data, mode):
    circuits = {circuit.id: circuit for circuit in data.circuits}
    models = {model.id: model for model in data.models}
    for case in data.cases:
        if case.mode != mode:
            continue
        gaps = set()
        for part in circuits[case.circuit].parts:
            model = models.get(part.model)
            if model is None or model.state != "reviewed":
                gaps.add("input:model/" + part.model)
            elif case.mode not in model.modes:
                gaps.add("model_outside_mode:" + part.model)
        # case → circuit → part → model 已由快照事实绑定，不增加平行依赖根。
        yield CircuitCaseSubject("case/" + case.scope, "circuit_case", (), (Fragment("case"),),
                                 input_gaps=tuple(sorted(gaps)))


def project(data, *, mode=None, rules=()):
    """重建规则投影。目录显式启用电路验证器时，才展开同工况的场景对象。"""
    if type(rules) is not tuple or any(type(rule) is not engine.Rule for rule in rules):
        raise ValueError("需要 Rule 元组")
    if type(data) is LogicalDesign and mode is None:
        facts = data.snapshot()
        scope = data.stackup.scope
        piece = Fragment("channel", scope.region, scope.signal_layer)
        channel = Subject("channel/" + scope.object_id, "channel", None, (piece,),
                          dependencies=("stackup",))
        cases = (tuple(_circuit_subjects(data, scope.mode)) if any(
            rule.validator == CIRCUIT_CHECK_ID and rule.domain == "logical" for rule in rules) else ())
        return View(facts, scope.mode, (channel, *cases))
    if type(data) is NativeReadback and mode is not None:
        facts = data.snapshot()
        missing = ("trace-coverage",) if data.physical.traces is None else ()
        subjects = tuple(_native_subjects(data))
        if any(rule.domain == "native" and mode in rule.modes and "placement" in rule.selector.roles
               for rule in rules):
            # 依据完整身份投影而非仅遍历已读到的位姿；缺位姿也须有待核对象。
            subjects += tuple(Subject(fact.object_id, "placement", None, (Fragment("pose"),))
                              for fact in facts.facts if fact.object_id.startswith("placement/"))
        return View(facts, mode, subjects, missing)
    raise ValueError("需要规范逻辑输入（自带工况）或原生读回（另需工况）")


def precheck(candidate, rules, *, mode=None, exceptions=()):
    return engine.precheck(project(candidate, mode=mode, rules=rules), rules, exceptions=exceptions)


def committed(log, event, before, after, rules, *, mode=None, previous_mode=None,
              exceptions=(), previous_rules=None, previous_exceptions=None):
    """只消费已进入可信日志的当前规范提交，不写日志、发任务或推进代次。"""
    if (type(log) is not EventLog or type(event) is not EngineeringEvent
            or type(before) is not type(after) or not log.events or log.events[-1] != event):
        raise ValueError("需要日志中的当前同域提交")
    log.checkpoint  # 断号日志不可用于增量
    prior = project(before, mode=mode if previous_mode is None else previous_mode,
                    rules=rules if previous_rules is None else previous_rules)
    current = project(after, mode=mode, rules=rules)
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
    return engine.stage_full(project(data, mode=mode, rules=rules), rules, exceptions=exceptions,
                             receipts=receipts, incremental=incremental)
