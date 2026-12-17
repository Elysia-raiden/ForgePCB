"""P01 声明：工程值、来源、调度策略的严格共享格式。"""
from dataclasses import asdict, dataclass
import json
from math import prod
from itertools import product

from . import boundary, resources
from .project import canonical, digest
from .receipts import RoleCoverage

NATURES = {"USER_BOUNDARY", "VERIFIED_FACT", "DESIGN_CHOICE", "EXPERIENCE"}
STATES = {"confirmed", "derived", "proposed", "pending"}
EXECUTIONS = {"AUTO", "MANUAL", "DISABLED"}
KEY_SIZES = {"fact": 2, "boundary": 3, "resource": 2, "lock": 2, "policy": 2}
RESOURCE_LIMIT = 4096


def names(*values):
    if any(type(v) is not str or not v.strip() or "\0" in v for v in values):
        raise ValueError("工程标识、定位或来源不能为空")


def key_id(key):
    if type(key) is not tuple or not key:
        raise ValueError("需要带类别的配置对象键")
    names(*key)
    if KEY_SIZES.get(key[0]) != len(key):
        raise ValueError("未知对象类别或键格式")
    return canonical(key)


def json_value(value):
    """有限 JSON 类型。使用规范化整数单位，不默许浮点/NaN/非字符串键。"""
    if value is None or type(value) in (str, int, bool):
        return value
    if type(value) in (list, tuple):
        return [json_value(x) for x in value]
    if type(value) is dict and all(type(k) is str for k in value):
        return {k: json_value(value[k]) for k in sorted(value)}
    raise ValueError("配置值不是规范化 JSON")


def unique_names(values, *, nonempty=False):
    if type(values) is not tuple or (nonempty and not values):
        raise ValueError("应显式传入字符串元组")
    names(*values)
    if len(values) != len(set(values)):
        raise ValueError("重复标识")
    return tuple(sorted(values))


@dataclass(frozen=True)
class Actor:
    id: str
    role: str                         # USER / AGENT / VERIFIER；由可信宿主识别
    def __post_init__(self):
        names(self.id, self.role)
        if self.role not in ("USER", "AGENT", "VERIFIER"):
            raise ValueError("未知操作者类别")


@dataclass(frozen=True)
class Provenance:
    nature: str
    state: str
    source_ref: str
    modes: tuple[str, ...]
    recheck_on: str
    confirm_by: str

    def __post_init__(self):
        names(self.nature, self.state, self.source_ref, self.recheck_on, self.confirm_by)
        if self.nature not in NATURES or self.state not in STATES:
            raise ValueError("未知事实性质或确认状态")
        object.__setattr__(self, "modes", unique_names(self.modes, nonempty=True))


@dataclass(frozen=True)
class Edit:
    key: tuple[str, ...]
    value: object
    provenance: Provenance | None      # None: 显式删除，value 必须为空

    def __post_init__(self):
        key_id(self.key)
        if self.provenance is not None and type(self.provenance) is not Provenance:
            raise ValueError("事实需要明确来源")
        if self.provenance is None and self.value is not None:
            raise ValueError("删除不允许提供新值")


@dataclass(frozen=True)
class Draft:
    parent: str                       # Configuration.recover()["pin"]
    operation: str                    # 可信调用端生成，一次明确提交一个 ID
    actor: Actor
    edits: tuple[Edit, ...]

    def __post_init__(self):
        names(self.parent, self.operation)
        if (type(self.actor) is not Actor or type(self.edits) is not tuple or not self.edits
                or any(type(e) is not Edit for e in self.edits)
                or len({e.key for e in self.edits}) != len(self.edits)):
            raise ValueError("需要来源明确且无重复的配置变更")


@dataclass(frozen=True)
class CheckDefinition:
    """可信规则集导出的一项检查，不由草稿自行定义或降低最低义务。

    when 是事实键/期望值的合取。capability 是当前可信能力声明键，
    值为 True 才可交付作业。coverage 是消费证据时需要的完整观察集合。
    """
    id: str
    mode: str
    validator: str
    source: str
    mandatory: bool
    inputs: tuple[tuple[str, ...], ...]
    coverage: tuple[str, ...]
    capability: tuple[str, ...]
    when: tuple[tuple[tuple[str, ...], object], ...] = ()
    budget_micros: int = 0
    estimate_micros: int | None = None
    priority: int = 0
    evidence_roles: tuple[tuple[str, str], ...] | None = None
    evidence_requirements_hash: str | None = None

    def document(self):
        names(self.id, self.mode, self.validator, self.source)
        if type(self.mandatory) is not bool or any(
                type(n) is not int or n < 0 for n in (self.budget_micros, self.priority)):
            raise ValueError("检查义务和预算口径无效")
        if self.estimate_micros is not None and (type(self.estimate_micros) is not int
                                                  or self.estimate_micros < 0):
            raise ValueError("可信费用上界无效")
        if type(self.inputs) is not tuple or type(self.when) is not tuple or not self.inputs:
            raise ValueError("检查需要输入对象和显式适用条件")
        selection = [key_id(k) for k in self.inputs]
        clauses = [(key_id(k), json_value(v)) for k, v in self.when]
        key_id(self.capability)
        if any(key[0] == "policy" for key in (*self.inputs, self.capability, *(k for k, _ in self.when))):
            raise ValueError("执行开关不能作为工程观察输入")
        if len(selection) != len(set(selection)) or len(dict(clauses)) != len(clauses):
            raise ValueError("检查输入或适用条件重复")
        coverage = unique_names(self.coverage, nonempty=True)
        if self.evidence_requirements_hash is not None:
            names(self.evidence_requirements_hash)
            if self.evidence_roles is None:
                raise ValueError("独立需求摘要须同时声明预期角色")
        roles = (tuple((self.id, key) for key in coverage)
                 if self.evidence_roles is None else self.evidence_roles)
        # 复用 R10a 的角色覆盖形状验证；这里只固定预期，不声称有观察。
        expected = RoleCoverage("configuration-definition", "configuration-definition", roles, None)
        return json_value(asdict(self)) | dict(inputs=sorted(self.inputs),
                       when=sorted(self.when, key=lambda clause: clause[0]),
                       coverage=coverage, evidence_roles=expected.required)


def edit_rows(edits, actor, root):
    modes = set(root["resource_spec"]["modes"]) | {root["mode"], *(c["mode"] for c in root["checks"])}
    ports = root["resource_spec"]["ports"]
    checks = {c["id"] for c in root["checks"]}
    rows = {}
    for e in edits:
        kind, name, *_ = e.key
        pos = key_id(e.key)
        if ((kind in ("lock", "resource") and name not in ports)
                or (kind == "policy" and name not in checks)
                or (kind == "boundary" and name not in (*boundary.DIMENSIONS, "permissions"))):
            raise ValueError("编辑对象未在工程配置声明")
        if e.provenance is None:
            rows[pos] = None
            continue
        p = e.provenance
        value = json_value(e.value)
        if not set(p.modes) <= modes:
            raise ValueError("不能使用未声明工况")
        if kind in ("lock", "resource") and set(p.modes) != set(root["resource_spec"]["modes"]):
            raise ValueError("物理资源与锁不能按软件工况拆成不同物理绑定")
        if kind == "lock":
            if p.nature != "USER_BOUNDARY":
                raise ValueError("引脚资源锁只能是用户边界")
            if value is not None and value not in ports[name]["instances"]:
                raise ValueError("正在锁定库/项目未声明的替代资源")
        elif kind == "resource" and value is not None:
            if (type(value) is not list or not value or any(type(x) is not str for x in value)
                    or len(set(value)) != len(value) or not set(value) <= set(ports[name]["instances"])):
                raise ValueError("资源选择必须是非空的项目已声明候选子序列")
        elif kind == "policy" and value is not None:
            if p.nature == "EXPERIENCE":
                raise ValueError("经验偏好不能声明执行策略或工程义务")
            resources.exact(value, "execution required")
            if type(value["execution"]) is not str or value["execution"] not in EXECUTIONS or type(value["required"]) is not bool:
                raise ValueError("执行开关不能代替明确的工程义务")
            if set(p.modes) != {next(c["mode"] for c in root["checks"] if c["id"] == name)}:
                raise ValueError("检查策略必须绑定检查的工况")
        elif kind == "boundary":
            if value is not None and type(value) not in (str, bool, int):
                raise ValueError("R00 边界只接受规范化的标量")
            if p.nature == "EXPERIENCE" and p.state == "confirmed":
                raise ValueError("经验偏好不能变成已确认的工程边界")
        if value is None and p.state != "pending":
            raise ValueError("缺值应标记 pending；删除使用独立语义")
        rows[pos] = dict(value=value, provenance=asdict(p), actor=asdict(actor))
    return json_value(rows)


def semantic(row):
    """操作者独立审计，不改变相同事实/资源/锁的求解输入。"""
    return None if row is None else dict(value=row["value"], provenance=row["provenance"])


def _permission_key(key):
    # 与既有 R00 判定同源；包括独立权限表和 manufacturing/process:*。
    return key[0] == "boundary" and boundary._permission(key[1], key[2])


def _confirmed_permission(row):
    return (row is not None and row["provenance"]["state"] == "confirmed"
            and row["provenance"]["nature"] == "USER_BOUNDARY" and row["actor"]["role"] == "USER")


def authority(before, changes, actor):
    issues = []
    for pos, new in sorted(changes.items()):
        old = before.get(pos)
        if semantic(old) == semantic(new):
            continue
        roles = {r["provenance"]["nature"] for r in (old, new) if r is not None}
        key = json.loads(pos)
        kind = key[0]
        reason = None
        if _permission_key(key):
            old_confirmed = old is not None and old["provenance"]["state"] == "confirmed"
            new_confirmed = new is not None and new["provenance"]["state"] == "confirmed"
            if (actor.role != "USER" and (old_confirmed or new_confirmed or "USER_BOUNDARY" in roles)
                    or new_confirmed and not _confirmed_permission(new)):
                reason = "permission_owner"
            elif "VERIFIED_FACT" in roles and actor.role == "AGENT":
                reason = "verified_fact"
        elif (kind == "lock" or "USER_BOUNDARY" in roles) and actor.role != "USER":
            reason = "user_boundary"
        elif "VERIFIED_FACT" in roles and actor.role != "VERIFIER":
            reason = "verified_fact"
        elif (kind == "policy" and old and old["provenance"]["state"] == "confirmed"
              and (old["value"] or {}).get("required") is True
              and (new is not None and new["provenance"]["state"] != "confirmed" or
                   actor.role != "USER" and (new is None or not (new["value"] or {}).get("required")))):
            reason = "cannot_remove_confirmed_obligation"
        if reason:
            issues.append(dict(key=json.loads(pos), reason=reason, before=old, proposed=new))
    return issues


def apply_edits(before, changes):
    table = dict(before)
    for pos, new in changes.items():
        if semantic(table.get(pos)) == semantic(new):
            continue
        if new is None:
            table.pop(pos, None)
        else:
            table[pos] = new
    return table


def r00(table, root, revision):
    facts = []
    for pos, row in sorted(table.items()):
        kind, group, *rest = json.loads(pos)
        if kind != "boundary":
            continue
        p = row["provenance"]
        state = p["state"]
        if (_permission_key((kind, group, rest[0])) and state == "confirmed"
                and not _confirmed_permission(row)):
            # 即使从较早记录读到格式合法但未获有权者确认的内容，也不向 R00 放行。
            state = "proposed"
        facts.append(boundary.Fact(group, rest[0], row["value"], state, p["source_ref"],
                                   row["actor"]["id"], tuple(p["modes"]), p["recheck_on"], p["confirm_by"]))
    limits = boundary.Boundary(root["project"], revision, tuple(facts))
    scope = boundary.ActionScope(root["project"], revision, root["mode"])
    return limits, boundary.preflight(limits, boundary.CheckPermission(scope, boundary.Operation.WRITE))


def candidates(root, table):
    """用公开求解器枚举有限候选组合；不自写/放宽可行性判断。"""
    spec = json_value(root["resource_spec"])
    lib = root["resource_library"]
    locks, choices, unconfirmed, conflicts, sources = {}, {}, [], [], {}
    for port, row in sorted(spec["ports"].items()):
        choice, lock = (table.get(key_id((k, port))) for k in ("resource", "lock"))
        for name, obj in (("resource", choice), ("lock", lock)):
            if obj is not None:
                sources.setdefault(port, {})[name] = semantic(obj)
                if obj["provenance"]["state"] != "confirmed":
                    unconfirmed.append([name, port])
        if choice is not None and choice["value"] is not None:
            row["instances"] = choices[port] = list(choice["value"])
        if lock is not None and lock["provenance"]["state"] == "confirmed":
            pin = locks[port] = lock["value"]
            if pin not in row["instances"]:
                conflicts.append(dict(code="locked_resource_excluded", port=port, resource=pin,
                                      lock=semantic(lock), choice=semantic(choice)))
            row["instances"] = [pin]
    priority = spec.get("port_priority", sorted(spec["ports"]))
    size = prod(len(spec["ports"][port]["instances"]) for port in priority)
    report = dict(status="HOLD", preferred=None, feasible=[], conflicts=conflicts, locks=locks,
                  choices=choices, pending=unconfirmed, exhaustive=False, constraint_sources=sources,
                  library_source=lib["source"], library_digest=digest(lib),
                  resolution_options={port: [i for i in root["resource_spec"]["ports"][port]["instances"]
                                              if i != instance] for port, instance in locks.items()})
    if conflicts:
        return report | dict(status="REJECT")
    if size > RESOURCE_LIMIT or len(priority) > 64:
        return report | dict(reason="candidate_budget")
    preference = resources.solve(spec, lib, budget=RESOURCE_LIMIT * max(1, len(priority)))
    report["preferred"] = preference.get("assignments")
    rejected = {canonical({k: v for k, v in row.items() if k != "count"}):
                {k: v for k, v in row.items() if k != "count"} for row in preference["rejected"]}
    for instances in product(*(spec["ports"][p]["instances"] for p in priority)):
        single = spec | dict(ports={p: spec["ports"][p] | dict(instances=[i])
                                    for p, i in zip(priority, instances, strict=True)})
        result = resources.solve(single, lib, budget=len(priority))
        if result["status"] == "PASS":
            report["feasible"].append(dict(zip(priority, instances, strict=True)))
        for row in result["rejected"]:
            finding = {k: v for k, v in row.items() if k != "count"}
            rejected[canonical(finding)] = finding
    report["conflicts"] = [rejected[k] for k in sorted(rejected)]
    report["status"] = "REJECT" if not report["feasible"] else "HOLD" if unconfirmed else "COMPARABLE"
    report["exhaustive"] = True
    return report
