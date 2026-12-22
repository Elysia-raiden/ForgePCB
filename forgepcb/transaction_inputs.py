"""R04b 本地合成工程的版本任务包和封闭格式。只接受 R04a 的两种完整输入。

上游独立提供原件、决策及其依据；这里只核对原件内容及声明的精确改版范围，
不认证发布者、不验证资料的语义，也不代替接口、工艺或工程放行检查。
"""
from dataclasses import asdict, dataclass, fields, is_dataclass
from hashlib import sha256
import json
from types import UnionType
from typing import get_args, get_origin, get_type_hints

from .event_inputs import LogicalDesign, NativeReadback
from .event_native import PhysicalReadback
from .identity_history import Head, History
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source


@dataclass(frozen=True)
class TaskPackage:
    """合成原件限 UTF-8 文本；要求、锁定对象及理由、工况、改版规则均为实值。

    sources 包含各版有效输入所需的全部原件，以及批准依据等补充材料。
    locks 按域锁定事实及其上游依赖。rules 是各域容许修改的精确对象集合；
    原生的 identity-head、physical-readback 两个审计行由系统自动维护。
    """
    project_id: str
    generation: int
    requirements: tuple[tuple[str, str], ...]
    locks: tuple[tuple[str, str, str], ...]
    sources: tuple[tuple[Source, str], ...]
    tool_version: str
    mode: str
    rules: tuple[tuple[str, str], ...]
    blockers: tuple[str, ...] = ()

    def check(self, inputs):
        if self.generation < 1 or not self.requirements or not self.sources:
            raise ValueError("缺少任务历史、需求或来源")
        if (len(dict(self.requirements)) != len(self.requirements)
                or len({(d, k) for d, k, _ in self.locks}) != len(self.locks)
                or len(set(self.rules)) != len(self.rules)):
            raise ValueError("需求、锁或规则身份重复")
        versions = set()
        for source, text in self.sources:
            key = source.reference, source.revision
            if key in versions or sha256(text.encode()).hexdigest() != source.sha256:
                raise ValueError("原件内容不符或版本重复")
            versions.add(key)
        missing = set()
        for value in inputs.values():
            if value.snapshot().project_id != self.project_id:
                raise ValueError("任务与输入工程不符")
            if type(value) is LogicalDesign and value.stackup.scope.mode != self.mode:
                raise ValueError("任务工况与逻辑输入不符")
            missing.update(_sources(value) - dict(self.sources).keys())
        if missing:
            raise ValueError("有效输入缺原件")
        for domain, key, _ in self.locks:
            if domain not in inputs or key not in inputs[domain].snapshot().index():
                raise ValueError("锁对象缺失")
        if any(domain not in inputs for domain, key in self.rules):
            raise ValueError("改版规则域不存在")


@dataclass(frozen=True)
class Approval:
    """仅由可信调用方在新提交时提供。pin 绑定工程、任务/代次、现场父版和事件链。
    target 为 input_digest()，包含事件事实之外的完整版本输入；evidence 指包内原件。
    """
    pin: str
    target: str
    operation_id: str
    requirement_id: str
    rationale: str
    evidence: Source
    whitelist: tuple[str, ...]


def _sources(item):
    if type(item) is Source:
        return {item}
    if type(item) is NativeReadback:
        return _sources(item.physical)
    if is_dataclass(item):
        return _sources(tuple(vars(item).values()))
    if type(item) is tuple:
        return set().union(*map(_sources, item))
    return set()


def _decode(cls, doc):
    """类型只取自本模块指定的本地 dataclass 注解，记录中无类名或可执行字段。"""
    args = get_args(cls)
    if get_origin(cls) is UnionType and args[1:] == (type(None),):
        return None if doc is None else _decode(args[0], doc)
    if get_origin(cls) is tuple and type(doc) is list:
        if args[-1] is Ellipsis:
            return tuple(_decode(args[0], row) for row in doc)
        return tuple(_decode(t, row) for t, row in zip(args, doc, strict=True))
    if is_dataclass(cls) and type(doc) is dict:
        hints = get_type_hints(cls)
        return cls(**{f.name: _decode(hints[f.name], doc[f.name]) for f in fields(cls)
                      if cls is not LogicalDesign or f.name != "configuration" or f.name in doc})
    if cls is str and type(doc) is str and doc.strip():
        return doc
    if cls in (bool, int) and type(doc) is cls:
        return doc
    raise ValueError("版本包字段类型错误或内容为空")


def encode(value):
    if type(value) is NativeReadback:
        return dict(history=value.history.dumps(), expected=asdict(value.expected),
                    physical=asdict(value.physical), expected_physical_sha256=value.expected_physical_sha256)
    doc = asdict(value)
    if type(value) is LogicalDesign and value.configuration is None:
        del doc["configuration"]  # 旧版的编码、输入摘要及独立 Approval 不变。
    return doc


class IncompleteLogicalInput(ValueError):
    """Diagnostic for the input being decoded, not an event or a runtime result."""

    def __init__(self, logical, snapshot):
        super().__init__("有效输入不完整")
        self.input_revision = logical.revision
        states = {"model/" + model.id: model.state for model in logical.models}
        self.model_gaps = tuple(
            dict(object_id=fact.object_id, state=states.get(fact.object_id, "missing"))
            for fact in snapshot.facts
            if fact.object_id.startswith("model/") and fact.depends_on is None
        )


def _diagnostic_key(value):
    # Only expose short, simple keys. Never echo a path or a partial raw prefix.
    if len(value) <= 64 and value.isascii() and all(c.isalnum() or c in "_-" for c in value):
        return value
    return "sha256:" + sha256(value.encode("utf-8")).hexdigest()


class IncompleteNativeInput(ValueError):
    """被拒版本的事实缺口；仅作定位，不代替原件、写许可或当前工程状态。"""

    def __init__(self, snapshot):
        super().__init__("有效输入不完整")
        self.input_revision = _diagnostic_key(snapshot.revision)
        objects = snapshot.index()
        gaps = {}
        # Snapshot 按对象 ID 排序；先分组再限样，避免大量铜段遮住叠层等单项。
        for fact in snapshot.facts:
            if fact.depends_on is not None and all(k in objects for k in fact.depends_on):
                continue
            kind, sep, key = fact.object_id.partition("/")
            group = gaps.setdefault(kind, dict(kind=kind, count=0, sample=()))
            group["count"] += 1
            if len(group["sample"]) < 4:
                group["sample"] += (kind + sep + _diagnostic_key(key),)
        self.native_gaps = tuple(gaps.values())


def decode(cls, doc):
    try:
        if cls is NativeReadback:
            head = _decode(Head, doc["expected"])
            value = NativeReadback(History.loads(doc["history"], expected=head), head,
                                   _decode(PhysicalReadback, doc["physical"]),
                                   doc["expected_physical_sha256"])
        else:
            value = _decode(cls, doc)
        if canonical(encode(value)) != canonical(doc):
            raise ValueError("版本内容非规范")
        if cls in (LogicalDesign, NativeReadback):
            snapshot = value.snapshot()
            if not snapshot.complete:
                if cls is LogicalDesign:
                    raise IncompleteLogicalInput(value, snapshot)
                raise IncompleteNativeInput(snapshot)
        return value
    except (KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
        raise ValueError("无法还原完整版本包") from exc


def parse(text):
    value = json.loads(text, object_pairs_hook=unique_object)
    if canonical(value) != text:
        raise ValueError("需要规范文本")
    return value


def input_digest(value):
    if type(value) not in (LogicalDesign, NativeReadback):
        raise ValueError("需要 R04a 完整输入")
    return digest(encode(value))


def review_text(task, before, target, *, operation_id, requirement_id, rationale, whitelist):
    """预先独立审阅的合成决策原件格式。绑定完整父/目标输入及规则，不自证签名。

    不嵌入包自身摘要；决策原件需先由可信上游随任务包固定，提交时另验最新尾针。
    """
    return canonical(dict(format="forgepcb.review/1", project=task.project_id,
                          generation=task.generation, operation=operation_id,
                          requirement=[requirement_id, dict(task.requirements)[requirement_id]],
                          mode=task.mode, tool=task.tool_version, locks=task.locks, rules=task.rules,
                          before=input_digest(before), target=input_digest(target),
                          rationale=rationale, whitelist=whitelist))
