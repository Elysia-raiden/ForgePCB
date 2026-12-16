"""R09c：只读同工况复验和合成调试准备。无写入、硬件测试或放行入口。"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from . import cross_domain as xd
from .eco_review import Plan
from .manufacturing_review import REQUIRED_DOMAINS, VERSION as MANUFACTURING_VERSION
from .project import digest
from .route_review import Edit, Native
from .source_checks import Source


VERSION = "r09c:1"


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("需明确的标识或证据定位")


def _hash(value):
    if type(value) is not str or not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("需要 SHA-256 指纹")


def _source(value):
    if type(value) is not Source:
        raise ValueError("需明确来源、版本与摘要")


def _table(rows, cls, key):
    if type(rows) is not tuple or len(rows) > 4096 or any(type(r) is not cls for r in rows):
        raise ValueError("输入记录类型或覆盖无效")
    result = {key(r): r for r in rows}
    if len(result) != len(rows):
        raise ValueError("记录存在重复身份")
    return {k: result[k] for k in sorted(result)}


def _site(value):
    if type(value) is not tuple or len(value) != 2:
        raise ValueError("需工况和限值/通道 ID")
    _text(*value)


@dataclass(frozen=True)
class Goal:
    site: tuple[str, str]
    kind: str
    source: Source

    def __post_init__(self):
        _site(self.site)
        _source(self.source)
        if self.kind not in ("numeric", "topology", "reference"):
            raise ValueError("只比对已有模型的数值、连通或参考连续性目标")


@dataclass(frozen=True)
class Probe:
    probe_id: str
    site: tuple[str, str]
    component_id: str
    point_id: str
    reference_id: str
    source: Source
    caveat: str
    hypothesis: str

    def __post_init__(self):
        _site(self.site)
        _source(self.source)
        _text(self.probe_id, self.component_id, self.point_id, self.reference_id, self.caveat, self.hypothesis)
        if self.point_id == self.reference_id:
            raise ValueError("量测点和参考点不可相同")


@dataclass(frozen=True)
class Policy:
    parent_frame: xd.Frame
    parent_model_hash: str
    source: Source
    firmware: Source
    generation: int
    editable_ids: tuple[str, ...]
    protected_ids: tuple[str, ...]
    scenes: tuple[xd.Scene, ...]
    limits: tuple[xd.Limit, ...]
    channels: tuple[xd.Channel, ...]
    goals: tuple[Goal, ...]
    probes: tuple[Probe, ...]
    coverage_complete: bool
    objective: str = "correction"

    def __post_init__(self):
        _source(self.source)
        _source(self.firmware)
        _hash(self.parent_model_hash)
        if (type(self.parent_frame) is not xd.Frame or self.parent_frame.origin != "synthetic"
                or type(self.generation) is not int or self.generation < 1
                or type(self.coverage_complete) is not bool
                or self.objective not in ("correction", "manufacturing_recheck")):
            raise ValueError("本入口只受理明确代次的合成工况")
        for name in ("editable_ids", "protected_ids"):
            table = _table(getattr(self, name), str, lambda v: v)
            _text(*table)
            object.__setattr__(self, name, tuple(table))
        for name, typ, key in (
                ("scenes", xd.Scene, lambda s: s.id), ("limits", xd.Limit, lambda r: r.key),
                ("channels", xd.Channel, lambda c: c.key),
                ("goals", Goal, lambda g: (g.kind, g.site)), ("probes", Probe, lambda p: p.probe_id)):
            table = _table(getattr(self, name), typ, key)
            object.__setattr__(self, name, tuple(table.values()))

    @property
    def fingerprint(self):
        return digest([VERSION, asdict(self)])


@dataclass(frozen=True)
class Receipt:
    """外部已复核的规范封包原字节；不把临时重算的摘要当作审核批准。"""
    source: Source
    packet: str

    def __post_init__(self):
        _source(self.source)
        if type(self.packet) is not str or not 0 < len(self.packet) <= 2_000_000:
            raise ValueError("只支持有界规范记录")


@dataclass(frozen=True)
class ProbeAccess:
    """只复用已独立核对的测点可达性声明，不测量电气量。"""
    probe_id: str
    context_hash: str
    point_id: str
    reference_id: str
    accessible: bool | None
    source: Source

    def __post_init__(self):
        _text(self.probe_id, self.point_id, self.reference_id)
        _hash(self.context_hash)
        _source(self.source)
        if self.accessible is not None and type(self.accessible) is not bool:
            raise ValueError("可达性应为三态")

    @property
    def fingerprint(self):
        """规范可达性记录的摘要；Source 来自审核记录，不能在消费时重签。"""
        return digest(["probe_access", self.probe_id, self.context_hash,
                       self.point_id, self.reference_id, self.accessible])


@dataclass(frozen=True)
class Option:
    plan: Plan
    native: Native
    physical: xd.View | None
    receipts: tuple[Receipt, ...]
    access: tuple[ProbeAccess, ...]

    def __post_init__(self):
        if (type(self.plan) is not Plan or type(self.native) is not Native
                or self.physical is not None and type(self.physical) is not xd.View):
            raise ValueError("需精确 ECO 计划、规范候选和物理解读")
        object.__setattr__(self, "receipts", tuple(_table(
            self.receipts, Receipt, lambda r: (r.source.reference, r.source.revision, r.source.sha256)).values()))
        object.__setattr__(self, "access", tuple(_table(self.access, ProbeAccess, lambda a: a.probe_id).values()))


def model_digest(view: xd.View) -> str:
    """把视图及所有规范观测纳入输入键，不依赖记录排列。"""
    return digest([view.frame.fingerprint, view.route_length_nm, [
        sorted(digest(asdict(r)) for r in rows)
        for rows in (view.numeric, view.channels, view.risks, view.measurements)]])


def context_hash(policy: Policy, option: Option) -> str:
    """供上游复核封包绑定；只计算输入键，不签发证据。"""
    return digest([policy.fingerprint, option.plan.fingerprint, option.native.fingerprint,
                   model_digest(option.physical) if option.physical is not None else None])


def _pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("封包含重复键")
    return result


def _bad_number(value):
    raise ValueError("不接受非有限值：" + value)


def _packet(receipt):
    if sha256(receipt.packet.encode()).hexdigest() != receipt.source.sha256:
        raise ValueError("封包原字节与已审核来源摘要不符")
    value = json.loads(receipt.packet, object_pairs_hook=_pairs, parse_constant=_bad_number)
    if (type(value) is not dict or value.keys() != {"domain", "scene", "context_hash", "report"}
            or value["domain"] not in ("eco", "manufacturing") or type(value["report"]) is not dict
            or (value["domain"] == "eco") != (value["scene"] is None)):
        raise ValueError("未知复验封包")
    _hash(value["context_hash"])
    if value["scene"] is not None:
        _text(value["scene"])
    return value


def _evidence(option, policy, binding, trusted, issue):
    packets = {}
    expected = {("eco", None), *(("manufacturing", s.id) for s in policy.scenes)}
    for receipt in option.receipts:
        if receipt.source not in trusted:
            issue("unreviewed_receipt_source", source=receipt.source)
            continue
        try:
            p = _packet(receipt)
        except (ValueError, UnicodeError, RecursionError):
            issue("invalid_or_unverifiable_receipt", source=receipt.source)
            continue
        key = p["domain"], p["scene"]
        if key not in expected or key in packets:
            issue("unexpected_or_ambiguous_receipt", key, source=receipt.source)
            continue
        packets[key] = p, receipt.source
        if p["context_hash"] != binding:
            issue("receipt_binding_stale", key, state="STALE", source=receipt.source)
    for key in sorted(expected - packets.keys()):
        issue("missing_prerequisite_receipt", key)
    return packets


def _eco(report, parent, option):
    if report.get("state") in ("REJECTED", "ROLLED_BACK"):
        return "eco_rejected_or_rolled_back", "REJECTED"
    if ((report.get("base_hash"), report.get("active_hash"), report.get("candidate_hash"))
            != (parent.fingerprint, parent.fingerprint, option.native.fingerprint)):
        return "eco_parent_or_candidate_stale", "STALE"
    inner = report.get("route_report")
    trials = inner.get("trials") if type(inner) is dict else None
    if (report.get("state") != "VERIFIED_DRY_RUN" or report.get("reasons") != []
            or report.get("write_authorized") is not False or report.get("release_authorized") is not False
            or type(trials) is not list or len(trials) != 1 or type(trials[0]) is not dict):
        return "eco_verification_incomplete", "UNKNOWN"
    trial = trials[0]
    if (inner.get("parent_hash") != parent.fingerprint or
            (trial.get("candidate_id"), trial.get("revision")) != (
                option.plan.route.candidate_id, option.native.revision)):
        return "eco_exact_trial_stale", "STALE"
    if (trial.get("state") != "READY_FOR_REVIEW" or trial.get("issues") != []
            or not trial.get("channels") or not trial.get("guards")):
        return "eco_readback_not_reviewable", "UNKNOWN"
    return None


def _manufacturing(report, parent, option, policy, scene):
    required_scope = dict(project_id=parent.project_id, revision=option.native.revision,
                          variant=policy.parent_frame.assembly, mode=scene.mode)
    if report.get("scope") != required_scope or report.get("parent_revision") != parent.revision:
        return "manufacturing_mixed_revision_or_scene", "STALE"
    if report.get("status") == "FAIL":
        return "manufacturing_candidate_rejected", "REJECTED"
    if report.get("status") == "STALE":
        return "manufacturing_prerequisite_stale", "STALE"
    domains = report.get("domains")
    if (report.get("version") != MANUFACTURING_VERSION or report.get("status") != "COMPARED"
            or report.get("candidate") != "NEW_CANDIDATE"
            or report.get("blockers") != [] or type(domains) is not dict or set(domains) != set(REQUIRED_DOMAINS)
            or any(type(r) is not dict or r.get("status") != "MATCH" for r in domains.values())
            or report.get("manufacturing_release") != "NOT_AUTHORIZED"
            or report.get("physical_verification") != "NOT_REQUESTED"
            or type(report.get("rechecks")) is not list or "electrical_original_modes" not in report["rechecks"]):
        return "manufacturing_prerequisite_incomplete", "UNKNOWN"
    return None


def _goals(policy, comparison, issue):
    numeric = {row["key"]: row for row in comparison["numeric"]}
    channels = {row["key"]: row for row in comparison["channels"]}
    records = []
    for need in policy.goals:
        table = numeric if need.kind == "numeric" else channels
        row = table.get(need.site)
        old = new = None
        if row is not None:
            if need.kind == "numeric":
                old, new = (row[side]["margin"] if row[side] is not None else None
                            for side in ("before", "after"))
            else:
                old, new = (row[side][need.kind] for side in ("before", "after"))
        if old in (None, "UNKNOWN") or new in (None, "UNKNOWN"):
            issue("original_goal_not_comparable", need.site, source=need.source)
        else:
            corrected = ((old < 0 <= new) if need.kind == "numeric" else (old, new) == (
                ("DISCONNECTED", "CONNECTED") if need.kind == "topology" else ("GAP", "COVERED")))
            if not corrected:
                issue("original_goal_not_demonstrably_corrected", need.site, state="REJECTED", source=need.source)
        records.append(dict(site=need.site, kind=need.kind, before=old, after=new, source=asdict(need.source)))
    return records


def _checklist(policy, option, binding, scenes, comparison, trusted, issue):
    limits = {p.key: p for p in policy.limits}
    access = {p.probe_id: p for p in option.access}
    given = {p.probe_id for p in policy.probes}
    for unexpected in sorted(access.keys() - given):
        issue("unscoped_probe_access", (unexpected,))
    numeric = {r["key"]: r["after"] for r in comparison["numeric"]} if comparison else {}
    entries = []
    for p in policy.probes:
        limit, s = limits.get(p.site), scenes.get(p.site[0])
        point = access.get(p.probe_id)
        if not limit or not s or limit.lower is None or limit.upper is None or not numeric.get(p.site):
            issue("probe_expectation_or_model_missing", p.site, source=p.source)
            continue
        if point is None or point.source not in trusted:
            issue("probe_access_unreviewed", (p.probe_id,), source=p.source)
        elif (point.context_hash, point.point_id, point.reference_id) != (binding, p.point_id, p.reference_id):
            issue("probe_access_stale", (p.probe_id,), state="STALE", source=point.source)
        elif point.source.sha256 != point.fingerprint:
            issue("probe_access_source_payload_mismatch", (p.probe_id,), source=point.source)
        elif point.source.sha256 == p.source.sha256 or point.source.reference == p.source.reference:
            issue("probe_access_not_independent", (p.probe_id,), source=point.source)
        elif point.accessible is not True:
            issue("probe_access_blocked_or_unknown", (p.probe_id,),
                  state="REJECTED" if point.accessible is False else "UNKNOWN", source=point.source)
        else:
            entries.append(dict(probe_id=p.probe_id, component_id=p.component_id, point_id=p.point_id,
                                reference_id=p.reference_id, subject=limit.subject, scene=asdict(s),
                                expected_range=dict(lower=limit.lower, upper=limit.upper, unit=xd.UNITS[limit.metric]),
                                expectation_source=asdict(limit.source), model_prediction=numeric[p.site],
                                point_source=asdict(p.source), access_source=asdict(point.source),
                                caveat=p.caveat, fallback_hypothesis=p.hypothesis, measurement=None,
                                physical_status="NOT_MEASURED"))
    return entries


def _option(policy, parent, base, option, trusted):
    candidate = option.native
    plan = option.plan
    scopes = {s.id: s for s in policy.scenes}
    issues = []
    binding = context_hash(policy, option)
    result = dict(candidate_id=plan.route.candidate_id, revision=candidate.revision,
                  parent_revision=parent.revision, parent_hash=parent.fingerprint, candidate_hash=candidate.fingerprint,
                  plan_hash=plan.fingerprint, context_hash=binding, goal=policy.objective, generation=policy.generation,
                  rationale=plan.route.route_reason, proposed_side_effects=plan.route.side_effects, issues=issues,
                  varied_objects=[], declared_goals=[], evidence=[], cross_domain=None, debug_checklist=[],
                  status="UNKNOWN", physical_verification="NOT_MEASURED", release_authorized=False,
                  write_authorized=False)

    def issue(code, key=(), *, state="UNKNOWN", source=None):
        issues.append(dict(code=code, key=key, state=state, source=asdict(source) if source else None))

    def finish():
        states = {r["state"] for r in issues}
        result["status"] = next((s for s in ("REJECTED", "STALE", "UNKNOWN") if s in states),
                                "SYNTHETIC_REVIEWABLE")
        return result

    if ((parent.project_id, parent.revision, parent.fingerprint, parent.stackup_ref)
            != (policy.parent_frame.project, policy.parent_frame.revision,
                policy.parent_frame.native_hash, policy.parent_frame.stack) or base.frame != policy.parent_frame
            or model_digest(base) != policy.parent_model_hash or plan.route.parent_hash != parent.fingerprint):
        issue("parent_binding_stale", state="STALE", source=policy.source)
        return finish()
    if ((candidate.project_id, candidate.coordinate_ref, candidate.stackup_ref)
            != (parent.project_id, parent.coordinate_ref, parent.stackup_ref)
            or candidate.revision != plan.candidate_revision or candidate.revision == parent.revision):
        issue("candidate_scope_or_revision_invalid", state="REJECTED", source=policy.source)
        return finish()
    if not parent.complete or not candidate.complete:
        issue("native_inventory_incomplete", source=policy.source)
        return finish()
    left, right = ({s.object_id: s for s in f.shapes} for f in (parent, candidate))
    edits = {key: Edit(key, left.get(key), right.get(key)) for key in sorted(left.keys() | right.keys())
             if left.get(key) != right.get(key)}
    result["varied_objects"] = sorted(edits)
    for key in sorted(edits.keys() & set(policy.protected_ids)):
        issue("protected_object_changed", (key,), state="REJECTED", source=policy.source)
    for key in sorted(edits.keys() - set(policy.editable_ids)):
        issue("object_not_editable", (key,), state="REJECTED", source=policy.source)
    if not edits or edits != {e.object_id: e for e in plan.route.edits} or (
            edits.keys() != {s.object_id for s in plan.slices}):
        issue("candidate_delta_not_the_reviewed_eco", state="REJECTED", source=policy.source)
    if issues:
        return finish()
    if (not policy.coverage_complete or not scopes or not policy.probes
            or scopes.keys() - {p.site[0] for p in policy.probes}
            or policy.objective == "correction" and not policy.goals):
        issue("scenario_goal_or_debug_manifest_incomplete", source=policy.source)
    for s in scopes.values():
        if dict(s.conditions).get("firmware_sha256") != policy.firmware.sha256:
            issue("firmware_scene_binding_stale", (s.id,), state="STALE", source=s.source)

    packets = _evidence(option, policy, binding, trusted, issue)
    for (domain, scene), (packet, source) in sorted(packets.items()):
        result["evidence"].append(dict(domain=domain, scene=scene, source=asdict(source)))
        if packet["context_hash"] != binding:
            continue
        r = packet["report"]
        gap = _eco(r, parent, option) if domain == "eco" else _manufacturing(
            r, parent, option, policy, scopes[scene])
        if gap:
            issue(gap[0], (domain, scene), state=gap[1], source=source)

    latest, comp = option.physical, None
    if latest is None:
        issue("cross_domain_inputs_missing")
    elif latest.frame.origin != "synthetic" or base.measurements or latest.measurements:
        issue("physical_inputs_outside_synthetic_scope")
    elif ((latest.frame.project, latest.frame.revision, latest.frame.native_hash)
          != (candidate.project_id, candidate.revision, candidate.fingerprint)
          or latest.frame.stack != policy.parent_frame.stack or latest.frame.assembly != policy.parent_frame.assembly):
        issue("cross_domain_candidate_or_assembly_stale", state="STALE")
    elif any(r["code"] == "firmware_scene_binding_stale" for r in issues):
        # 不把旧固件解释成当前工况，即使数值碰巧一致。
        pass
    else:
        try:
            for group in ("numeric", "channels", "risks"):
                prior = {r.site: r.proof.source for r in getattr(base, group)}
                for label, view in (("parent", base), ("candidate", latest)):
                    for r in getattr(view, group):
                        src = r.proof.source
                        if src not in trusted:
                            issue("unreviewed_model_source", (group, label, *r.site), source=src)
                        if label == "candidate" and r.site in prior and (
                                prior[r.site].sha256 == src.sha256 or prior[r.site].reference == src.reference):
                            issue("candidate_model_source_not_fresh", (group, *r.site), state="STALE", source=src)
            comp = xd.compare(base, latest, scenes=policy.scenes, limits=policy.limits, channels=policy.channels,
                              complete=policy.coverage_complete)
        except (ValueError, AttributeError, TypeError):
            issue("invalid_cross_domain_evidence")
        if comp is not None:
            result["cross_domain"] = comp
            for problem in comp["issues"]:
                issue(problem["code"], problem["key"],
                      state="REJECTED" if problem["state"] == "FAIL" else (
                          "STALE" if problem["code"] == "binding_mismatch" else "UNKNOWN"))
            result["declared_goals"] = _goals(policy, comp, issue)
            if comp["status"] not in ("SYNTHETIC_ONLY", "REJECT", "UNKNOWN"):
                issue("cross_domain_not_synthetic")
    entries = _checklist(policy, option, binding, scopes, comp, trusted, issue)
    if not issues and len(entries) == len(policy.probes):
        result["debug_checklist"] = entries
    return finish()


def compare(policy: Policy, parent: Native, base: xd.View, options: tuple[Option, ...], *,
            reviewed_sources: tuple[Source, ...]):
    """并列核对模型方案，既不替模型选方案也不执行试验。证据来源清单由调用方独立固定。"""
    if type(policy) is not Policy or type(parent) is not Native or type(base) is not xd.View:
        raise ValueError("需要场景策略和父版事实")
    if type(options) is not tuple or len(options) > 32:
        raise ValueError("一次只接受至多 32 个合成候选")
    indexed = _table(options, Option, lambda o: o.plan.route.candidate_id)
    trusted = set(_table(reviewed_sources, Source, lambda s: (s.reference, s.revision, s.sha256)).values())
    outcomes = [_option(policy, parent, base, option, trusted) for option in indexed.values()]
    return dict(version=VERSION, policy_hash=policy.fingerprint, options=outcomes, selected=None,
                parent_preserved=parent.revision, firmware=asdict(policy.firmware),
                hardware_verdict="UNKNOWN", release_authorized=False, write_authorized=False)
