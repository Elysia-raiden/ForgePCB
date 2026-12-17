"""P05 方向审查。仅限可读回的合成局部正交旋转；不实施、不关闭违规、不放行。

外部可信调用方从工程控制面获取独立尾针与读回摘要。P05 不认证来源签名，
不推断足迹、工艺、权限或真实铜连续性。采用另走 R08b/R04b，提交后重新验证。
"""
from dataclasses import asdict, dataclass

from . import placement_review as geometry
from .cli_context_inputs import document
from .design_review_triggers import Current, current
from .events import Binding, impact
from .event_inputs import NativeReadback
from .project import canonical, digest
from .receipts import CheckResult, EvidenceAssessment, assess_evidence
from .source_checks import Source
from .task_context_access import integer, keys, labels, sha
from .transaction_inputs import input_digest
from .transactions import Readback


@dataclass(frozen=True)
class Premise:
    """独立资料对某一历史否决前提的适用结论，不是操作许可。"""

    key: str
    source: Source
    status: str  # ALLOWED / FORBIDDEN / UNKNOWN / WITHDRAWN

    def __post_init__(self):
        labels(self.key)
        if type(self.source) is not Source or self.status not in ("ALLOWED", "FORBIDDEN",
                                                                 "UNKNOWN", "WITHDRAWN"):
            raise ValueError("前提须有版本来源和明确状态")


@dataclass(frozen=True)
class Rejected:
    choice: str
    prior: Premise
    now: Premise

    def __post_init__(self):
        labels(self.choice)
        if (type(self.prior) is not Premise or type(self.now) is not Premise
                or self.prior.status != "FORBIDDEN" or self.prior.key != self.now.key):
            raise ValueError("重评必须找到同一历史否决前提")

    @property
    def eligible(self):
        a, b = self.prior.source, self.now.source
        return (self.now.status == "ALLOWED" and a.sha256 != b.sha256
                and (a.reference, a.revision) != (b.reference, b.revision))


@dataclass(frozen=True)
class Need:
    check: str
    scope: str
    checker: str
    roots: tuple[str, ...]

    def __post_init__(self):
        labels(self.check, self.scope, self.checker)
        object.__setattr__(self, "roots", keys(self.roots, empty=False))

    def digest_for(self, snap):
        # 当前比较用原始同版证据，不能重裹异版结论。
        return Binding(snap, self.check, self.scope, self.checker, self.roots, 1).dependency_digest


@dataclass(frozen=True)
class Policy:
    """独立固定的同范围几何、封装、目标与上限。局部范围不等于整板已验。

    corridor 是同一场景中明确声明的平面障碍物，作为目标而不是豁免。
    固定余量 nm；费用均为同一约定币种微单位。没有观测/上限不发布修改建议。
    """

    version_pin: str
    goal: str
    scene: geometry.Scene
    coordinate_ref: str
    corridor: str
    packages: tuple[tuple[str, str], ...]
    rotatable: tuple[str, ...]
    max_cost_micros: int
    rechecks: tuple[str, ...]
    reconsider: tuple[Rejected, ...] = ()
    required_unit: str = "nm"
    needs: tuple[Need, ...] = ()

    def __post_init__(self):
        sha(self.version_pin)
        labels(self.goal, self.coordinate_ref, self.corridor)
        if (type(self.scene) is not geometry.Scene or type(self.packages) is not tuple
                or not 1 <= len(self.packages) <= 32
                or any(type(p) is not tuple or len(p) != 2 for p in self.packages)
                or not integer(self.max_cost_micros) or self.required_unit != "nm"):
            raise ValueError("需要有界整数 nm 几何及明确统一成本上限")
        keys(tuple(key for key, _ in self.packages))
        labels(*(ref for _, ref in self.packages))
        object.__setattr__(self, "packages", tuple(sorted(self.packages)))
        object.__setattr__(self, "rotatable", keys(self.rotatable))
        object.__setattr__(self, "rechecks", keys(self.rechecks, empty=False))
        if (type(self.reconsider) is not tuple or any(type(x) is not Rejected for x in self.reconsider)):
            raise ValueError("需要规范历史决定清单")
        keys(tuple(x.choice for x in self.reconsider))
        if (type(self.needs) is not tuple or len(self.needs) > 64
                or any(type(n) is not Need for n in self.needs)
                or len({(n.check, n.scope) for n in self.needs}) != len(self.needs)):
            raise ValueError("需要独立明确的必检范围")
        object.__setattr__(self, "needs", tuple(sorted(self.needs, key=lambda n: (n.check, n.scope))))
        object.__setattr__(self, "reconsider", tuple(sorted(self.reconsider, key=lambda x: x.choice)))
        if {x.object_id for x in self.scene.parts} != set(dict(self.packages)):
            raise ValueError("足迹和布局对象范围不同")
        if not set(self.rotatable) <= set(dict(self.packages)):
            raise ValueError("仅比较明确范围中的旋转")
        spec = next((x for x in self.scene.obstacles if x.obstacle_id == self.corridor), None)
        if spec is None or not spec.planar or spec.gap_nm is None:
            raise ValueError("缺有明确要求的平面通道")

    @property
    def checkpoint(self):
        return digest(["P05.policy/1", asdict(self)])


@dataclass(frozen=True)
class Branch:
    """隔离候选的版本和独立完成读回。成本若未知须明示；不接受主工作树。"""

    choice: str
    capture: NativeReadback
    audit: Readback
    cost_micros: int | None
    cost_source: Source
    receipts: tuple[CheckResult, ...] = ()

    def __post_init__(self):
        labels(self.choice)
        if (type(self.capture) is not NativeReadback or type(self.audit) is not Readback
                or self.audit.copy_id == "base"
                or type(self.cost_source) is not Source
                or self.cost_micros is not None and not integer(self.cost_micros)
                or type(self.receipts) is not tuple or len(self.receipts) > 128
                or any(type(r) is not CheckResult for r in self.receipts)):
            raise ValueError("候选需要规范读回、独立检查和可定位成本")

    @property
    def checkpoint(self):
        return digest(["P05.branch/1", self.choice, input_digest(self.capture), asdict(self.audit),
                       self.cost_micros, asdict(self.cost_source), [asdict(r) for r in self.receipts]])


@dataclass(frozen=True)
class Report:
    branch: str
    snapshot: str | None
    readback_ref: str
    verifier_ref: str
    readback_verdict: str
    engineering: str
    action_blockers: tuple[str, ...]
    changed: tuple[str, ...]
    affected: tuple[str, ...]
    checks: tuple[str, ...]  # 所有必检原始回执及可采信性，保留当前失败与覆盖缺口
    measurements: tuple[str, ...]  # 规范 JSON，保留逐项来源、对象、实际值和违反内容
    cost_micros: int | None
    cost_source: Source


@dataclass(frozen=True)
class Decision:
    project: str
    goal: str
    parent: str
    policy: str
    baseline_pin: str
    candidate_pin: str
    action: str
    reason: str
    baseline: Report
    candidate: Report
    protection: tuple[str, ...]
    lock_proof: tuple[tuple[str, str, str], ...]
    retained: tuple[str, ...]
    recheck: tuple[str, ...]
    history: Rejected | None
    workspace_blockers: tuple[str, ...]
    continuation: str = "DENIED"
    writes: int = 0

    @property
    def checkpoint(self):
        return digest(["P05.decision/1", asdict(self)])


def _layout(capture, mode):
    return geometry.Layout(capture.expected.project_id, capture.expected.version, mode, capture.physical.source,
                           tuple(geometry.Positioned(x.component_id, x.pose) for x in capture.physical.placements))


def _physical_packages(capture):
    ids = {(tuple(x["instance"]), x["native_id"]): x["persistent_id"]
           for x in capture.history.bindings(capture.expected)}
    return {ids[tuple(x["instance"]), x["native_id"]]: x["package"]
            for x in capture.observation()["snapshot"]["components"]}


def _evidence(snap, needs, receipts):
    rows, present = [], snap.index()
    for need in needs:
        key, expected = (need.check, need.scope), need.digest_for(snap)
        reported = [r for r in receipts if r.key == key]
        if expected is None:
            # assess_evidence(..., input_hash=None) 会跳过输入绑定比对。
            # 依赖闭包未证实不是通配；保留原始声明，但不采纳其结论。
            assessments = [EvidenceAssessment(r.execution, r.verdict, r.scope, "UNKNOWN",
                                              "INSUFFICIENT", "UNKNOWN", "dependency_unproven")
                           for r in reported]
            state, reason = "UNKNOWN", "dependency_unproven"
        else:
            assessments = [assess_evidence(r, revision=snap.revision, key=key, input_hash=expected)
                           for r in reported]
            valid = [e.effective_verdict for e in assessments if e.validity != "STALE"]
            state = "FAIL" if "FAIL" in valid else "PASS" if valid == ["PASS"] else "UNKNOWN"
            reason = {"FAIL": "confirmed_violation", "PASS": "verified", "UNKNOWN": "not_verified"}[state]
        rows.append(dict(check=need.check, scope=need.scope, evidence=tuple(map(asdict, reported)),
                         assessments=tuple(map(asdict, assessments)), status=state, input_hash=expected,
                         reason=reason, roots=need.roots,
                         missing_roots=tuple(root for root in need.roots if root not in present)))
    return rows


def _branch(parent, policy, branch, pin, *, protected, allowed, baseline):
    capture, audit = branch.capture, branch.audit
    blockers, measurements, changed, affected = [], [], set(), set()
    verdict, snapshot, checks = "UNKNOWN", None, []
    if branch.checkpoint != pin:
        blockers.append("branch_checkpoint")
    elif (audit.independent_verdict != "PASS" or not audit.quiescent
          or audit.evidence_ref == audit.independent_check_ref or audit.snapshot is None):
        blockers.append("independent_readback")
    else:
        try:
            snap = capture.snapshot()
        except ValueError:
            blockers.append("capture_mismatch")
        else:
            snapshot = snap.fingerprint
            if snap != audit.snapshot:
                blockers.append("audit_scope")
            elif (capture.observation()["parent"] != asdict(parent.expected)
                  or capture.physical.parent_sha256 != parent.expected_physical_sha256
                  or capture.history.dumps() == parent.history.dumps()
                  or capture.expected.generation != parent.expected.generation + 1):
                blockers.append("different_parent")
            elif (not snap.complete or not parent.snapshot().complete
                  or dict(policy.packages) != _physical_packages(capture)):
                blockers.append("incomplete_or_changed_footprint")
            else:
                delta = impact(parent.snapshot(), snap)
                audit_keys = {"identity-head", "physical-readback"}
                changed = set(delta.changed_ids) - audit_keys
                affected = set(delta.observe_ids) - audit_keys
                if baseline and changed:
                    blockers.append("baseline_not_parent")
                if protected & (affected | changed):
                    blockers.append("locked_dependency")
                if changed - allowed:
                    blockers.append("outside_review_scope")
                left, right = _layout(parent, policy.scene.mode), _layout(capture, policy.scene.mode)
                poses = {x.object_id: x.pose for x in left.placements}
                moves = []
                for row in right.placements:
                    key, pose = row.object_id, row.pose
                    prior = poses.get(key)
                    if prior is None or prior == pose:
                        continue
                    if ((pose.x_nm, pose.y_nm, pose.face) != (prior.x_nm, prior.y_nm, prior.face)
                            or "placement/" + key not in allowed):
                        blockers.append("not_allowed_rotation")
                        continue
                    moves.append(geometry.Move(key, left.project_id, left.revision,
                                               left.mode, prior, pose, policy.scene.source))
                result = geometry.evaluate(policy.scene, left, right, grants=tuple(moves))
                verdict, measurements = result["status"], result["checks"]
                checks = _evidence(snap, policy.needs, branch.receipts)
                if any(x["status"] == "FAIL" for x in checks):
                    verdict = "FAIL"
                elif verdict == "PASS" and any(x["status"] != "PASS" for x in checks):
                    verdict = "UNKNOWN"
    if branch.cost_micros is None:
        blockers.append("cost_unknown")
    elif branch.cost_micros > policy.max_cost_micros:
        blockers.append("cost_limit")
    return Report(branch.choice, snapshot, audit.evidence_ref, audit.independent_check_ref,
                  audit.independent_verdict, verdict, tuple(sorted(set(blockers))),
                  tuple(sorted(changed)), tuple(sorted(affected)), tuple(map(canonical, checks)),
                  tuple(map(canonical, measurements)), branch.cost_micros, branch.cost_source)


def compare(*, workspace, workspace_pin, observation, observation_pin, policy, policy_pin,
            baseline, baseline_pin, candidate, candidate_pin):
    """同父两份隔离读回的只读对照。必须重新读取当前工程，不信任缓存的锁或原始对象。"""
    observed = current(workspace, workspace_pin=workspace_pin, observation=observation,
                       observation_pin=observation_pin)
    return _compare(observed, policy, policy_pin=policy_pin, baseline=baseline,
                    baseline_pin=baseline_pin, candidate=candidate, candidate_pin=candidate_pin)


def _compare(observed, policy, *, policy_pin, baseline, baseline_pin, candidate, candidate_pin):
    for pin in (policy_pin, baseline_pin, candidate_pin):
        sha(pin)
    if (type(observed) is not Current or type(policy) is not Policy
            or type(baseline) is not Branch or type(candidate) is not Branch):
        raise ValueError("缺当前独立工程、策略或隔离候选")
    parent = observed.parent
    scene = policy.scene
    if (policy.checkpoint != policy_pin or policy.version_pin != observed.version.workspace
            or (scene.project_id, scene.parent_revision, scene.mode) != (
                observed.version.project, parent.expected.version, observed.version.mode)
            or dict(policy.packages) != _physical_packages(parent)
            or policy.goal not in dict(observed.requirements)):
        raise ValueError("策略、锁、目标、封装或父版不符可信当前输入")
    protected = {key for domain, key, _ in observed.locks if domain == "native"}
    protected |= {"placement/" + p.object_id for p in scene.parts if p.locked is not None}
    allowed = {"placement/" + p for p in policy.rotatable} & {
        key for domain, key in observed.editable if domain == "native"}
    if (baseline.choice == candidate.choice or baseline.audit.copy_id == candidate.audit.copy_id
            or baseline.audit.operation_id == candidate.audit.operation_id
            or baseline.capture.expected.version == candidate.capture.expected.version
            or len({baseline.audit.evidence_ref, candidate.audit.evidence_ref,
                    baseline.audit.independent_check_ref, candidate.audit.independent_check_ref}) != 4):
        raise ValueError("需要各自独立标识和读回来源的隔离副本")
    a = _branch(parent, policy, baseline, baseline_pin, protected=protected, allowed=set(), baseline=True)
    b = _branch(parent, policy, candidate, candidate_pin, protected=protected, allowed=allowed, baseline=False)
    before, after = ([document(x) for x in row.measurements] for row in (a, b))
    changed_objects = {k.removeprefix("placement/") for k in b.changed}
    # 仅复用几何检查在同场景中显式相同、且不读取移动器件的 PASS。状态、原始引用仍保留。
    retained = tuple(sorted(digest(row) for row in before
                            if row["status"] == "PASS" and row in after
                            and not changed_objects.intersection(row["objects"])))
    previous = next((x for x in policy.reconsider if x.choice == candidate.choice), None)

    def corridor(rows):
        samples = [row for row in rows if policy.corridor in row["objects"] and row["group"] == "planar"]
        if not samples or any(row["status"] not in ("PASS", "FAIL") for row in samples):
            return None
        return all(row["status"] == "PASS" for row in samples)

    action, reason = "AWAIT_DECISION", "unverified_parent_or_candidate"
    if observed.blockers:
        reason = "workspace_blocked"
    elif previous is not None and not previous.eligible:
        action, reason = "RETAIN", "prior_rejection_unresolved"
    elif (a.action_blockers or a.engineering in ("UNKNOWN", "STALE") or corridor(before) is None
          or any(document(x)["status"] != "PASS" for x in a.checks)):
        pass
    elif b.action_blockers or b.engineering != "PASS" or corridor(after) is None:
        unknown = b.engineering in ("UNKNOWN", "STALE") or "cost_unknown" in b.action_blockers
        action = "AWAIT_DECISION" if unknown and "locked_dependency" not in b.action_blockers else "RETAIN"
        reason = "candidate_not_eligible"
    elif previous is not None:
        action, reason = "COMPARE_AGAIN", "material_premise_changed"
    elif (corridor(before) is False and corridor(after) is True and b.changed
          and all(row["status"] == "PASS" or policy.corridor in row["objects"] for row in before)):
        action, reason = "UPSTREAM_CANDIDATE", "rotation_opens_corridor"
    else:
        action, reason = "RETAIN", "no_material_advantage"
    repeat = set(policy.rechecks)
    if b.changed:
        repeat.update(("post-transaction-independent-readback", "pose-and-mechanical-clearance",
                       "protected-pins-and-changed-corridor"))
        repeat.update("affected:" + object_id for object_id in b.affected)
        repeat.update("check:" + need.check + ":" + need.scope for need in policy.needs)
    return Decision(observed.version.project, policy.goal, parent.snapshot().fingerprint, policy_pin,
                    baseline_pin, candidate_pin, action, reason, a, b, tuple(sorted(protected)),
                    tuple(sorted(observed.locks)), retained, tuple(sorted(repeat)), previous, observed.blockers)


@dataclass(frozen=True)
class Recheck:
    state: str
    reason: str
    prior_decision: str
    current_decision: str | None
    required: tuple[str, ...]
    write_authorized: bool = False


def recheck(prior, *, expected, workspace, workspace_pin, observation, observation_pin,
            policy, policy_pin, baseline, baseline_pin, candidate, candidate_pin):
    """交接前重新读真实工作区并核当前锁／候选。即使相同，也只能送 R08b 审批。"""
    sha(expected)
    if type(prior) is not Decision or prior.checkpoint != expected:
        raise ValueError("需独立固定的 P05 原决定")
    try:
        decision = compare(workspace=workspace, workspace_pin=workspace_pin, observation=observation,
                           observation_pin=observation_pin, policy=policy, policy_pin=policy_pin,
                           baseline=baseline, baseline_pin=baseline_pin, candidate=candidate,
                           candidate_pin=candidate_pin)
    except ValueError:
        return Recheck("DENIED", "stale_scope_or_proof", expected, None, prior.recheck)
    if (decision.checkpoint != expected or decision.action != "UPSTREAM_CANDIDATE"
            or decision.baseline.action_blockers or decision.candidate.action_blockers):
        return Recheck("DENIED", "changed_or_ineligible", expected, decision.checkpoint, prior.recheck)
    return Recheck("REFER_TO_R08B", "fresh_comparison_only", expected, decision.checkpoint, prior.recheck)
