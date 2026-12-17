"""P04 的本地只读任务卡。输入由可信启动方绑定当前观察、合同、读权与检查器。

只列 Skill 引用（不安装/执行），不调模型、不改工作区、不签发 R02 写许可。
几何入口限双层矩形 SMD 局部预留；R02 改版预检为独立动作，不由预留结果替代。
"""
from dataclasses import asdict, dataclass

from . import boundary, clearance, escape, grid, interface_locks as locks, knowledge, task_context
from .cli_context_views import frame_for, represent
from .event_inputs import NativeReadback
from .event_native import Trace
from .knowledge_store import Archive, Current
from .project import canonical, digest
from .receipts import CheckResult, assess_evidence
from .source_checks import Source
from .task_context_access import Version, bounded, integer, keys, labels, sha


CONTRACT = "forgepcb.workflow/1"
CLASSES = ("behavior", "stage", "domain", "specialist", "global")
STAGES = ("project-planning", "component-selection", "schematic-design", "pcb-placement",
          "pcb-routing", "engineering-change", "manufacturing", "bring-up")


@dataclass(frozen=True)
class Skill:
    kind: str
    name: str
    version: str
    sha256: str

    def __post_init__(self):
        labels(self.name, self.version)
        sha(self.sha256)
        if self.kind not in CLASSES:
            raise ValueError("未知 Skill 类")


@dataclass(frozen=True)
class Need:
    """已确认的必检项；经验、偏好或 Skill 内容不能构造此合同。"""
    check: str
    scope: str
    source: Source
    role: str = "local-check"

    def __post_init__(self):
        labels(self.check, self.scope, self.role)
        if type(self.source) is not Source:
            raise ValueError("必检项须有可信出处")

    @property
    def key(self):
        return self.check, self.scope


@dataclass(frozen=True)
class Task:
    """可信的有界任务合同。allowed 指允许提出方案，不是写权限。"""
    id: str
    version: Version
    stage: str
    domain: str
    goal: str
    action: str
    allowed: tuple[str, ...]
    protected: tuple[str, ...]
    proposal: str
    needs: tuple[Need, ...]
    basis: Source
    budget_bytes: int
    specialists: tuple[str, ...] = ()
    global_tags: tuple[str, ...] = ()
    knowledge_required: bool = False
    context_required: bool = False
    anchor: str | None = None  # 接入连续任务时，独立当前观察检查点（含共享输入与序号）
    generation: int = 1

    def __post_init__(self):
        labels(self.id, self.goal, self.domain)
        sha(self.proposal)
        if self.anchor is not None:
            sha(self.anchor)
        if (not integer(self.generation, 1) or type(self.version) is not Version or self.stage not in STAGES
                or self.action not in ("review", "reserve", "change")
                or type(self.basis) is not Source or not integer(self.budget_bytes, 1)
                or type(self.knowledge_required) is not bool or type(self.context_required) is not bool
                or self.action == "reserve" and self.stage not in ("pcb-placement", "pcb-routing")):
            raise ValueError("缺少明确任务合同")
        for attr in ("allowed", "protected", "specialists", "global_tags"):
            values = keys(getattr(self, attr), empty=attr != "allowed")
            if len(values) > (4 if attr in ("specialists", "global_tags") else 24):
                raise ValueError("任务范围太大")
            object.__setattr__(self, attr, values)
        if (type(self.needs) is not tuple or len(self.needs) > 12
                or any(type(n) is not Need for n in self.needs)
                or len({n.key for n in self.needs}) != len(self.needs)):
            raise ValueError("必检项重复或无明确范围")
        object.__setattr__(self, "needs", tuple(sorted(self.needs, key=lambda n: n.key)))

    @property
    def selector(self):
        return digest([CONTRACT, self.id, self.version.project, self.version.mode,
                       self.stage, self.domain, self.goal, self.action, self.allowed,
                       self.protected, self.context_required, self.knowledge_required])

    def check_input(self, need):
        # 不取 Skill 列表：不加载 Skill 不能改变程序判据。proposal 独立绑定候选字节。
        return digest([CONTRACT, asdict(self.version), self.selector, self.proposal,
                       self.anchor, self.generation, asdict(need)])


@dataclass(frozen=True)
class SkillAccess:
    """受信本地清单的当前版本和单项读取许可。不可由模型选择或任务自报。"""
    version: Version
    refs: tuple[Skill, ...]
    available: tuple[Skill, ...]
    starts: int
    expires: int
    withdrawn: bool = False

    def __post_init__(self):
        if (type(self.version) is not Version or not integer(self.starts)
                or not integer(self.expires, self.starts + 1) or type(self.withdrawn) is not bool):
            raise ValueError("Skill 权限须绑定版本和有效期")
        for rows in (self.refs, self.available):
            if (type(rows) is not tuple or any(type(r) is not Skill for r in rows)
                    or len({(r.kind, r.name) for r in rows}) != len(rows)):
                raise ValueError("同类 Skill 存在重复或歧义")


def _skills(task, access, now):
    wanted = [("behavior", "engineering"), ("stage", task.stage), ("domain", task.domain)]
    wanted += [("specialist", tag) for tag in task.specialists]
    wanted += [("global", tag) for tag in task.global_tags]
    if (type(access) is not SkillAccess or access.version != task.version or access.withdrawn
            or not access.starts <= now < access.expires):
        return (), (dict(reason="skill_access"),)
    pinned = {(s.kind, s.name): s for s in access.refs}
    live = set(access.available)
    refs, issues = [], []
    for key in wanted:
        if key not in pinned:
            # 不显示未授权的版本/出处，不查其他目录。
            issues.append(dict(kind=key[0], reason="skill_not_granted"))
        elif pinned[key] not in live:
            issues.append(dict(kind=key[0], reason="skill_version_unavailable"))
        else:
            refs.append(asdict(pinned[key]))
    return tuple(refs), tuple(issues)


@dataclass(frozen=True, repr=False)
class Read:
    task: task_context.Task
    capture: task_context.Capture
    stamp: str
    access: object
    frame: dict | None = None


def read_context(read, version, *, now, cursor=None):
    """复用 P02 的授权/同版选数与 P03 的同页规范表示，不读源文件或运行 CLI。"""
    if type(read) is not Read or type(read.task) is not task_context.Task:
        raise ValueError("需要受信 P02 查询")
    result = task_context.select(read.task, capture=read.capture, current=version,
                                 expected_capture=read.stamp, access=read.access, now=now, cursor=cursor)
    if result["status"] == "DENIED":
        return dict(status="DENIED", reason=result["reason"])
    frame = frame_for(read.frame, read.capture)
    view = represent(result["entries"], "structured", read.capture, frame, {})
    report = dict(status=result["status"], selector=read.task.selector,
                  selection_digest=digest(["forgepcb.context-selection/1", result["dependency_digest"], frame]),
                  counts=result["counts"], cursor=result["next_cursor"], representation=view)
    return report if bounded(report, read.access.grant) else dict(status="DENIED", reason="view_budget")


@dataclass(frozen=True, repr=False)
class Knowledge:
    archive: Archive
    context: knowledge.Context
    subjects: tuple[str, ...]
    current: Current


@dataclass(frozen=True, repr=False)
class Reservation:
    observed: Version
    board: dict
    footprints: tuple[dict, ...]
    widths: dict
    rules: grid.Rules
    plan: escape.EscapePlan
    source: Source
    two_sided_smd: bool = False

    @property
    def object_id(self):
        # 不用可重名的显示位号，也不允许提案自行替换这一键。
        return "escape/" + digest([self.plan.instance, self.plan.native_id])

    @property
    def fingerprint(self):
        return digest(["P04.local_reservation/1", asdict(self)])


def _reservation(row):
    if (type(row.plan) is not escape.EscapePlan or type(row.rules) is not grid.Rules
            or type(row.source) is not Source or type(row.footprints) is not tuple
            or type(row.board.get("layers")) is not int or row.board["layers"] != 2
            or not integer(row.rules.step, 1) or len(row.footprints) > 24
            or sum(len(p.get("pads", ())) for p in row.footprints) > 96
            or any(type(ep.steps) is not int or ep.steps > 128 for ep in row.plan.endpoints)):
        raise ValueError("只支持有界逐脚预留，禁止从旧双列输入推定孔位")
    # 上游的旧顶面兼容入口不严格约束形状；此适配器只接受已声明的矩形。
    if any(type(p) is not dict or p.get("shape") not in ("rect", "RECT")
           for part in row.footprints for p in part["pads"]):
        raise ValueError("需要轴对齐的矩形焊盘声明")
    parts, plans = escape.bind(row.board, row.footprints, row.widths, row.rules,
                               (row.plan,), two_sided_smd=row.two_sided_smd)
    pads = [clearance.Pad(p["net"], *p["boardAt"], p["width"], p["height"], p["layer"])
            for part, _ in parts for p in part["pads"]]
    corridors, vias = [], []
    escape.add_reservations(plans, pads, corridors, vias, row.widths, row.rules, row.board)
    return dict(verdict="PASS", corridors=len(corridors), required_via_locations=len(vias),
                scope="local_pad_and_reservation_clearance", actual_copper="UNKNOWN",
                source=asdict(row.source), rules=asdict(row.rules))


@dataclass(frozen=True, repr=False)
class Change:
    observed: Version
    before: locks.InterfaceView
    after: locks.InterfaceView
    lockset: locks.LockSet
    limits: boundary.Boundary
    history: object
    candidate: object
    readback: NativeReadback
    permit: locks.WritePermit | None = None
    migrations: tuple = ()

    @property
    def fingerprint(self):
        return self.lockset.scope_hash(self.after, trusted_migrations=self.migrations)


def trace_lock(trace, *, region):
    """明确桥接 R04a 的单层线铜与 R02 的签名，不把 R04a 当孔铜或任意区证据。"""
    labels(region)
    if type(trace) is not Trace or trace.terminals is None:
        raise ValueError("原生线铜端点未知或类型不支持")
    return locks.Copper(trace.net_id, region, trace.layer_id,
                        digest([trace.width_nm, trace.vertices_nm]), "none",
                        digest([asdict(end) for end in trace.terminals]))


def _native_lock_basis(row, current, changes):
    native = row.readback
    if (type(native) is not NativeReadback or native.expected != row.lockset.parent
            or native.snapshot().fingerprint != current.fingerprint):
        return ("native_baseline_binding",)
    captured = native.observation()
    prior = captured["parent"]
    parent = (prior["version"], prior["digest"]) if prior is not None else (None, None)
    if parent != (current.parent_revision, current.parent_identity_sha256):
        return ("native_parent_binding",)
    ids = {(tuple(x["instance"]), x["native_id"]): x["persistent_id"]
           for x in native.history.bindings(native.expected)}
    captured_parts = {(tuple(c["instance"]), c["native_id"]): c
                      for c in captured["snapshot"]["components"]}
    positions = {p.component_id: p.pose for p in native.physical.placements}
    traces = {t.copper_id: t for t in native.physical.traces or ()}
    issues = []
    for key, part in (((p.instance, p.native_id), p) for p in row.before.logical.components):
        sampled = captured_parts.get(key)
        if sampled is None or sampled["pins"] != {n: asdict(p) for n, p in part.pins.items()}:
            issues.append("native_terminal_mismatch")
        device = row.before.devices.get(key)
        if sampled is None or device is None or device.package != sampled["package"] or part.package != sampled["package"]:
            issues.append("native_package_mismatch")
        pose = positions.get(ids.get(key))
        if pose is not None and row.before.poses.get(key) != pose:
            issues.append("native_pose_mismatch")
    for key in row.before.copper.keys() & traces.keys():
        value = row.before.copper[key]
        try:
            if value != trace_lock(traces[key], region=value.region):
                issues.append("native_copper_mismatch")
        except ValueError:
            issues.append("native_copper_unverified")
    for change in changes:
        key, kind = change["object_id"], change["kind"]
        if kind in ("pose", "device", "ref", "binding") and key not in positions:
            issues.append("native_pose_missing")
        if kind == "device":
            # R04a 原生流没有实际装配或订货型号，不能以同名封装填充这些字段。
            issues.append("native_device_coverage")
        if kind == "copper" and key not in traces:
            issues.append("native_copper_missing")
    return tuple(sorted(set(issues)))

def _change(row, version, now):
    if row.observed != version or (row.lockset.parent.version, row.lockset.parent.project_id, row.lockset.intent.mode) != (
            version.revision, version.project, version.mode):
        raise ValueError("锁不在当前任务范围")
    result = locks.preflight(row.before, row.after, row.lockset, row.limits,
                             history=row.history, candidate=row.candidate, now=now,
                             permit=row.permit, trusted_migrations=row.migrations)
    changed = tuple({"kind": x["kind"], "instance": x["instance"], "object_id": x["object_id"],
                     "whitelisted": x["whitelisted"]} for x in result["changes"])
    pins = tuple(dict(instance=x["instance"], object_id=x["persistent_id"], pin=x["pin"])
                 for x in result["pins"] if x["status"] != "PASS")
    issues = _native_lock_basis(row, version, changed)
    return dict(verdict="STALE" if issues else result["status"], blockers=tuple(result["blockers"]) + issues,
                changes=changed, pins=pins, source=result.get("interface_source"),
                native_source=asdict(row.readback.physical.source) if type(row.readback) is NativeReadback else None,
                scope_hash=result.get("scope_hash"),
                permission=result.get("permission"), permit_status=result["permit_status"])


def _verification(task, receipts):
    """把实际不可变 R10a 回执和预期 (检查、作用域、角色、输入、代次) 绑定。"""
    if type(receipts) is not tuple or any(type(r) is not CheckResult for r in receipts):
        raise ValueError("只接受可信调用方的 R10a 回执")
    checks = []
    for need in task.needs:
        rows = [r for r in receipts if r.key == need.key]
        binding = task.check_input(need)
        assessment = assess_evidence(rows[0], revision=task.version.revision,
                                     key=need.key, input_hash=binding) if len(rows) == 1 else None
        valid = assessment is not None and assessment.validity == "VALID"
        checks.append(dict(check=need.check, scope=need.scope, role=need.role,
                           input_hash=binding, verdict=assessment.effective_verdict if assessment else "UNKNOWN",
                           reason=assessment.reason if assessment else "missing_or_ambiguous_receipt",
                           source=asdict(need.source), receipt_hash=digest(asdict(rows[0])) if assessment else None,
                           evidence=tuple(rows[0].evidence[:3]) if valid else ()))
    return tuple(checks)


def _task_binding(task):
    return dict(task_id=task.id, contract_version=CONTRACT, project=task.version.project,
                mode=task.version.mode, base_revision=task.version.revision,
                observed_fingerprint=task.version.fingerprint, selector=task.selector,
                generation=task.generation, anchor=task.anchor, proposal=task.proposal)

def card(task, *, current, now, actor, skills=None, read=None, advice=None, reservation=None,
         change=None, receipts=()):
    """可进入下一步提案/只读核验才为 READY。始终 write_authorized=False。

    受信启动方给出独立声明的当前版本、R02 观察、候选、R10a 回执和 R03b 授权；
    模型提交的文本/偏好不是硬判据或许可。不保留整份 R02/P02/R03b 投影。
    """
    labels(actor)
    if type(task) is not Task or type(current) is not Version or not integer(now):
        raise ValueError("缺少可信任务与检查时刻")
    def stop(reason):
        output = _task_binding(task) | dict(status="HOLD",
                    goal=task.goal, domain=task.domain, protected=task.protected,
                    required_checks=(), differences=(),
                    blockers=(dict(reason=reason),), next_action="refresh_task", write_authorized=False)
        if len(canonical(output).encode("utf-8")) > task.budget_bytes:
            # 无空间表达拒绝时，不交付超预算载荷，也不裁掉必检项。
            raise ValueError("预算不足，不能交付任务卡")
        return output
    if current != task.version:
        return stop("current_version")
    selected, skill_issues = _skills(task, skills, now)
    report = _task_binding(task) | dict(goal=task.goal, stage=task.stage,
                  domain=task.domain, allowed=task.allowed,
                  protected=task.protected, specialists=task.specialists, global_tags=task.global_tags,
                  skill_refs=selected, skill_issues=skill_issues, budget_bytes=task.budget_bytes,
                  write_authorized=False, hard_limit_source=asdict(task.basis))
    blocked, diffs, refs = [], [], []
    def hold(check, reason, action="obtain_check"):
        blocked.append(dict(check=check, reason=reason, next_action=action))

    checks = _verification(task, receipts)
    for check in checks:
        if check["verdict"] != "PASS":
            hold(check["check"], check["reason"],
                 "revise_proposal" if check["verdict"] == "FAIL" else "obtain_check")
            blocked[-1]["scope"] = check["scope"]

    if task.action == "reserve":
        try:
            if (type(reservation) is not Reservation or reservation.observed != current
                    or reservation.object_id not in task.allowed or reservation.object_id in task.protected
                    or reservation.fingerprint != task.proposal):
                raise ValueError("预留声明与任务不符")
        except (ValueError, TypeError, AttributeError):
            hold("reservation", "reservation_binding")
        else:
            try:
                result = _reservation(reservation)
            except (ValueError, KeyError, TypeError):
                result = dict(verdict="FAIL", scope="local_pad_and_reservation_clearance",
                              source=asdict(reservation.source), actual_copper="UNKNOWN")
                hold("reservation", "invalid_or_blocked_geometry", "revise_proposal")
            diffs.append(dict(check="reservation", **result))
    if task.action == "change":
        try:
            if (type(change) is not Change or change.fingerprint != task.proposal
                    or read is not None and (
                        read.capture.readback.expected != change.lockset.parent or
                        read.capture.readback.expected_physical_sha256 != change.readback.expected_physical_sha256)):
                raise ValueError("候选未绑定")
            result = _change(change, current, now)
        except (ValueError, KeyError, TypeError, AttributeError):
            hold("r02", "lock_binding")
        else:
            diffs.append(dict(check="r02", **result))
            problems = set(result["blockers"])
            if ("pinout" in problems or "external_net_signal" in problems
                    or any(x["object_id"] in task.protected for x in result["changes"])):
                hold("r02", "external_lock_change", "ask_user")
            elif result["verdict"] != "PASS":
                hold("r02", "lock_preflight_not_passed")
            if any(x["object_id"] not in task.allowed for x in result["changes"]):
                hold("r02", "outside_task_scope")

    if read is not None:
        try:
            if (type(read) is not Read or read.access.grant.target.actor != actor
                    or not read.task.objects or not set(read.task.objects) <= set(task.allowed + task.protected)
                    or read.task.action == "propose" and task.action == "review"):
                raise ValueError("查询未绑定任务")
            p = read_context(read, current, now=now)
        except (ValueError, KeyError, TypeError, AttributeError):
            p = dict(status="DENIED", reason="context_binding")
        if p["status"] == "CONTEXT" or p["status"] == "UNKNOWN":
            # 只交第一页的证据引用，不把原件位置或整份结构化表达附进任务卡。
            refs.append(dict(check="p02/p03", status=p["status"], selector=p["selector"],
                             selection_digest=p["selection_digest"], counts=p["counts"], cursor=p["cursor"]))
        if p["status"] != "CONTEXT":
            hold("p02/p03", p.get("reason", "context_gap"))
    elif task.context_required:
        hold("p02/p03", "context_missing")

    if advice is not None:
        try:
            if (type(advice) is not Knowledge or type(advice.archive) is not Archive
                    or type(advice.current) is not Current or type(advice.context) is not knowledge.Context
                    or advice.current.now != now or advice.current.principal != actor
                    or (advice.context.project, advice.context.revision, advice.context.scenario) != (
                        current.project, current.revision, current.mode)
                    or advice.current.log.head(advice.current.domain).fingerprint != current.fingerprint
                    or not set(advice.subjects) <= set(task.allowed + task.protected)):
                raise ValueError("知识未绑定")
            result = advice.archive.lookup(advice.context, advice.subjects, current=advice.current)
        except (ValueError, KeyError, TypeError):
            result = {"items": (), "reminders": (), "filtered": ()}
        names = ("record_id", "fingerprint", "source", "locator", "reason", "retain_if",
                 "reconsider_if", "action", "trigger")
        for row in (*result["reminders"], *result["items"])[:5]:
            refs.append({key: row[key] for key in names if key in row}
                        | dict(check="r03b", authority="advisory"))
        if task.knowledge_required and not any(
                r["kind"] in ("fact", "original", "measurement") for r in result["items"]):
            hold("r03b", "verified_source_missing")
    elif task.knowledge_required:
        hold("r03b", "knowledge_missing")

    present = {item["check"] for item in diffs}
    if task.action in ("reserve", "change"):
        gate = "reservation" if task.action == "reserve" else "r02"
        if gate not in present:
            diffs.append(dict(check=gate, verdict="UNKNOWN"))
    result = report | dict(status="HOLD" if blocked else "READY", required_checks=tuple(checks),
                           differences=tuple(diffs), evidence_refs=tuple(refs), blockers=tuple(blocked),
                           next_action=("ask_user" if any(b["next_action"] == "ask_user" for b in blocked)
                                        else blocked[0]["next_action"] if blocked else "continue_readonly"))
    return result if len(canonical(result).encode("utf-8")) <= task.budget_bytes else stop("task_card_budget")
