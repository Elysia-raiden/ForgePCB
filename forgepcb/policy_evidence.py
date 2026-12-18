"""Z03/Y04 将策略预测与同一真实提交的证据并列，不执行策略或撤销回执。

可信调用方独立固定提交检查点、两端的目录、工况、代次和签收集合；策略
预览的回执只是假设输入。只在独立授权的实际运行和场景内核对已有原票，不写队列。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass, field

from . import check_plan_delta, evidence_delta, rule_inputs, rules
from .event_inputs import LogicalDesign, NativeReadback
from .events import Binding, EngineeringEvent, EventLog
from .project import canonical, digest
from .receipts import CheckResult
from .verification_queue import Request, VerificationQueue


def _text(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


@dataclass(frozen=True)
class Epoch:
    revision: str
    mode: str
    generation: int
    snapshot_sha256: str
    catalog_sha256: str
    receipts_sha256: str

    def __post_init__(self):
        if (not _text(self.revision) or not _text(self.mode) or type(self.generation) is not int
                or self.generation < 1 or not all(map(_sha, (self.snapshot_sha256, self.catalog_sha256,
                                                           self.receipts_sha256)))):
            raise ValueError("需要版本、工况、任务代次及独立目录与签收锚点")


@dataclass(frozen=True)
class LiveRun:
    """Independently reviewed live runtime, kept by the trusted controller.

    scene_ref is the current scene from the controller, not inferred from
    the queue under test. A run ID, scene label, or namespace alone cannot
    replace this exact in-process queue. This is not a restart credential.
    """
    run_id: str
    scene_ref: str
    queue: VerificationQueue = field(repr=False)

    def __post_init__(self):
        if (not _text(self.run_id) or not _text(self.scene_ref)
                or type(self.queue) is not VerificationQueue):
            raise ValueError("需要独立审定的运行、现行场景和实际队列")


@dataclass(frozen=True)
class IssuedTicket:
    """从可信派发记录取运行、作业号和原始完整请求，不从观察结果回填。"""
    job_id: str
    request: Request
    run: LiveRun | None = None

    def __post_init__(self):
        if (not _sha(self.job_id) or type(self.request) is not Request
                or type(self.request.binding) is not Binding
                or (self.run is not None and type(self.run) is not LiveRun)):
            raise ValueError("需要实际作业标识与原请求")


@dataclass(frozen=True)
class Authority:
    project_id: str
    domain: str
    event_id: str
    checkpoint: str
    before: Epoch
    after: Epoch
    issued: tuple[IssuedTicket, ...] = ()
    run: LiveRun | None = None

    def __post_init__(self):
        if (not _text(self.project_id) or not _text(self.domain) or self.domain not in rules.DOMAINS
                or not _text(self.event_id) or not _sha(self.checkpoint)
                or type(self.before) is not Epoch or type(self.after) is not Epoch
                or self.before.generation >= self.after.generation
                or type(self.issued) is not tuple or any(type(row) is not IssuedTicket for row in self.issued)
                or len({row.job_id for row in self.issued}) != len(self.issued)
                or (self.run is not None and type(self.run) is not LiveRun)):
            raise ValueError("需要独立的提交、前后代次和可选的同票观察依据")


def receipt_set_fingerprint(receipts):
    """签收集合摘要保留重数；摘要本身不是签发、来源认证或队列回执。"""
    if type(receipts) is not tuple or any(type(row) is not CheckResult for row in receipts):
        raise ValueError("需要规范原回执元组")
    return digest(["policy-evidence/receipts:1", sorted((asdict(row) for row in receipts), key=canonical)])


def _native_mode(data, epoch):
    return epoch.mode if type(data) is NativeReadback else None


def _verify_epoch(data, snapshot, source, epoch, receipts, authority):
    if type(source) is not check_plan_delta.PlanInput:
        raise ValueError("需要检查计划原输入")
    if ((snapshot.project_id, snapshot.snapshot_kind) != (authority.project_id, authority.domain)
            or (snapshot.revision, snapshot.fingerprint) != (epoch.revision, epoch.snapshot_sha256)
            or (source.generation, source.expected_catalog_hash) != (epoch.generation, epoch.catalog_sha256)
            or receipt_set_fingerprint(receipts) != epoch.receipts_sha256):
        raise ValueError("计划代次、目录、提交事实或实际签收未匹配锚点")
    actual = rule_inputs.project(data, mode=_native_mode(data, epoch))
    # Same normalized fact hash does not attest the full rule projection
    # (subjects/fragments/missing collections) or the authoritative scene.
    if actual.facts != snapshot or actual.mode != epoch.mode or source.view != actual:
        raise ValueError("计划与真实提交的完整规则投影不一致")


def _observed_run(queue, authority, prior):
    run = authority.run
    if run is None or queue is not run.queue:
        return None, ()
    tickets = tuple(row for row in authority.issued if row.run == run)
    if (not tickets or queue._scene_ref != run.scene_ref or queue._gap
            or (queue.snapshot, queue.generation) != (prior.view.facts, prior.generation)):
        return None, ()
    return queue, tickets


def _runtime(forecast, observed_queue, authority, prior):
    if observed_queue is None:
        return forecast
    queue, issued = _observed_run(observed_queue, authority, prior)
    if queue is None:
        # The untrusted queue was never passed to the preview. An empty
        # result here cannot imply that the foreign runtime has no work.
        return forecast | dict(queue_observation="PARTIALLY_OBSERVED_BASE", running_observations=())
    tickets = {row.job_id: row.request for row in issued}
    verified = []
    for item in forecast["running_observations"]:
        spec = tickets.get(item["job_id"])
        if spec is None or spec.key != item["check"]:
            continue
        try:
            job = queue.get(item["job_id"])
        except KeyError:
            continue
        if (job.job_id, job.request, job.state) == (item["job_id"], spec, "RUNNING"):
            verified.append(item)
    live, _ = _observed_run(queue, authority, prior)
    if live is None:
        verified = []
    if (len(verified) != len(forecast["running_observations"]) or len(verified) != len(authority.issued)
            or live is None):
        return forecast | dict(queue_observation="PARTIALLY_OBSERVED_BASE",
                               running_observations=tuple(verified))
    return forecast


# Explicitly associate policy output with the side to which it refers; a
# validator change can reuse a scope ID but creates a different check key.
_EFFECTS = (
    ("new_obligations", ("after",)), ("withdrawn_obligations", ("before",)),
    ("changed_obligations", ("before", "after")),
    ("new_missing_required", ("after",)), ("still_missing_required", ("before", "after")),
    ("manual_pending", ("after",)), ("policy_changes", ("before", "after")),
    ("stopped_automatic", ("before",)), ("candidate_changes", ("before", "after")),
    ("running_observations", ("before",)),
)


def _scope_join(forecast, explanation):
    sides = ("before", "after")
    joined = {}
    scoped_effects = defaultdict(list)
    for item in explanation["scopes"]:
        for side, part in zip(sides, (item["prior"], item["current"])):
            if part is not None:
                joined[side, (part["check_id"], part["scope"])] = item["scope"]

    unmatched = []
    for name, applicable in _EFFECTS:
        for effect in forecast[name]:
            target = defaultdict(list)
            for side in applicable:
                if name in ("policy_changes", "candidate_changes") and effect[side] is None:
                    continue
                scope = joined.get((side, effect["check"]))
                if scope is not None:
                    target[scope].append(side)
            link = dict(kind=name, item=effect)
            if not target:
                unmatched.append(link)
            for scope, matches in target.items():
                scoped_effects[scope].append(link | dict(sides=tuple(matches)))

    return (tuple(item | dict(policy_effects=tuple(scoped_effects[item["scope"]]))
                  for item in explanation["scopes"]), tuple(unmatched))


def _basis(plan, epoch):
    if plan.receipts is None:
        return "PRECHECK_ONLY"
    return ("ALIGNED" if receipt_set_fingerprint(plan.receipts) == epoch.receipts_sha256
            else "DIFFERENT_FROM_ACTUAL")


def review(log, event, before, after, prior_plan, current_plan, *, authority,
           prior_receipts=(), current_receipts=(), delivered_incremental=None, observed_queue=None):
    """观察同一对实际提交及策略计划，保持原门禁、送达状态和在途观察独立。

    真实提交缺失时不合成事件；纯策略变更可单独使用 check_plan_delta。
    预测中的假设回执不进入 evidence_delta，也不会被标成实际签收。
    可信调用方独立给出当前实际运行及运行所属原票。同票只证明该次观察，
    不证明全局停机；缺运行锚的旧票不用于读取候选队列。
    """
    if (type(authority) is not Authority or type(log) is not EventLog or type(event) is not EngineeringEvent
            or type(before) not in (NativeReadback, LogicalDesign) or type(before) is not type(after)
            or not log.events or log.events[-1] != event or event.event_id != authority.event_id
            or log.checkpoint != authority.checkpoint):
        raise ValueError("需要同一已提交事件和可信检查点")
    _verify_epoch(before, event.before, prior_plan, authority.before, prior_receipts, authority)
    _verify_epoch(after, event.after, current_plan, authority.after, current_receipts, authority)
    if any((item.request.binding.snapshot, item.request.binding.generation) !=
           (event.before, authority.before.generation) for item in authority.issued):
        raise ValueError("在途观察凭据不属于同一旧代")

    queue, tickets = _observed_run(observed_queue, authority, prior_plan)
    forecast = check_plan_delta.preview(prior_plan, current_plan, observed_queue=queue,
                                        issued_requests=tuple(row.request for row in tickets))
    explanation = evidence_delta.explain(
        log, event, before, after, current_plan.catalog, expected_checkpoint=authority.checkpoint,
        previous_catalog_hash=authority.before.catalog_sha256, current_catalog_hash=authority.after.catalog_sha256,
        mode=_native_mode(after, authority.after), previous_mode=_native_mode(before, authority.before),
        exceptions=current_plan.exceptions, previous_catalog=prior_plan.catalog,
        previous_exceptions=prior_plan.exceptions, prior_receipts=prior_receipts,
        current_receipts=current_receipts, delivered_incremental=delivered_incremental)
    forecast = _runtime(forecast, observed_queue, authority, prior_plan)
    scopes, unmatched = _scope_join(forecast, explanation)
    return explanation | dict(
        scopes=scopes, previous_mode=authority.before.mode, previous_generation=authority.before.generation,
        generation=authority.after.generation, previous_snapshot_hash=authority.before.snapshot_sha256,
        policy_preview=forecast, policy_without_active_evidence=unmatched,
        policy_receipt_basis=dict(before=_basis(prior_plan, authority.before), after=_basis(current_plan, authority.after)),
        runtime_action_performed=False, authorizes_dispatch=False, authorizes_action=False,
    )
