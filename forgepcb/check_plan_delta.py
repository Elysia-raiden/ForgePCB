"""Z01/Z03：可信控制端的检查计划变更预览，不是执行或取消操作。

比较两次真正的 check_plan 投影，不接受回包中的自报状态。候选费用是
同工程预算微单位的估计，不是预留、结算或实测费用。工程父链、队列的
实际推进及记录的权限仍由各自已有入口负责。回执须由可信上游按实际当前
代次/签收筛选；裸 CheckResult 自身不绑定任务代次或授予运行权限。
"""
from dataclasses import asdict, dataclass, replace

from . import check_plan, rules
from .events import Binding
from .receipts import CheckResult
from .verification_queue import Request, VerificationQueue, from_activation


@dataclass(frozen=True)
class PlanInput:
    view: rules.View
    catalog: tuple[rules.Rule, ...]
    expected_catalog_hash: str
    generation: int
    preferences: tuple[check_plan.ExecutionPreference, ...] = ()
    triggered: tuple[check_plan.ActivationKey, ...] = ()
    budget: check_plan.DispatchBudget = check_plan.DispatchBudget()
    exceptions: tuple[rules.ExceptionGrant, ...] = ()
    receipts: tuple[CheckResult, ...] | None = None  # 可信控制端已按实际当代签收筛选。

    def __post_init__(self):
        if type(self.view) is not rules.View or type(self.generation) is not int or self.generation < 1:
            raise ValueError("需要真实规则投影与明确的正整数代次")


def _project(source):
    return check_plan.project(source.view, source.catalog, expected_catalog_hash=source.expected_catalog_hash,
                              generation=source.generation, preferences=source.preferences,
                              triggered=source.triggered, budget=source.budget, exceptions=source.exceptions,
                              receipts=source.receipts)


def _key(row):
    target = row["target"]
    return target.check_id, target.scope


def _location(row):
    return dict(check=_key(row), **{k: row[k] for k in (
        "rule_id", "rule_version", "source", "object_id", "fragment_id", "domain", "needed_by",
        "hard", "applicability", "input_hash", "missing")})


def _gap(row):
    return _location(row) | dict(reason=row["reason"], input_gap=row["input_gap"])


def _candidate(plan):
    return {request.key: (mode, request) for mode, field in (("AUTO", "auto_candidates"),
                                                           ("MANUAL", "manual_candidates"))
            for request in plan[field]}


def _describe(spec):
    if spec is None:
        return None
    mode, request = spec
    binding = request.binding
    return dict(execution=mode, project_id=binding.snapshot.project_id, domain=binding.snapshot.snapshot_kind,
                revision=binding.snapshot.revision, snapshot_hash=binding.snapshot.fingerprint,
                generation=binding.generation, check=request.key, roots=binding.roots,
                checker_version=binding.checker_version, input_hash=request.input_hash,
                needed_by=request.needed_by, owner=request.owner, priority=request.priority,
                budget_micros=request.budget_micros,
                estimate_micros=request.estimate_micros)


def _policies(plan, candidates):
    # 只读投影已采用的设置。未匹配的偏好/触发不会伪装成有效设置。
    result = {_key(row): row["execution"] for field in ("manual_pending", "exclusions") for row in plan[field]}
    result.update({key: mode for key, (mode, _) in candidates.items()})
    return result


def _candidate_kind(old, new):
    if old is None:
        return "added"
    if new is None:
        return "removed"
    mode, req = old
    new_mode, new_req = new
    if mode != new_mode:
        return "execution_changed"
    if (req.binding, req.input_hash, req.runtime_epoch) != (
            new_req.binding, new_req.input_hash, new_req.runtime_epoch):
        return "rebound"
    return "settings_changed"


def _targets(plan):
    # 候选之外也有真实激活，例如触发已消费的手动项和预算未入选项。
    return {_key(row): row["target"] for field in ("obligations", "manual_pending", "exclusions")
            for row in plan[field]}


def _historical_descriptors(base, targets, keys):
    """重核旧代激活、精确偏好和原描述符；不创设或重放手动触发。"""
    if not keys:
        return {}
    compiled = rules.precheck(base.view, base.catalog, exceptions=base.exceptions)
    if compiled["status"] != "COMPILED" or compiled["catalog_hash"] != base.expected_catalog_hash:
        return {}
    preferences = {pref.target: pref for pref in base.preferences}
    found = {}
    for row in compiled["activations"]:
        key = row["check_id"], row["scope"]
        if key not in keys:
            continue
        target = check_plan.activation_key(compiled, row, generation=base.generation)
        pref = preferences.get(target)
        if (targets.get(key) != target or pref is None or pref.execution not in ("AUTO", "MANUAL")
                or row["execution"] != "READY"):
            continue
        try:
            spec = from_activation(base.view.facts, base.generation, compiled, row, owner=pref.owner,
                                   priority=pref.priority, budget_micros=pref.budget_micros,
                                   estimate_micros=pref.estimate_micros)
        except ValueError:
            continue  # 激活若不足以重建可运行描述符，只能记为未获核对。
        if not spec.wait_reason:
            found[key] = spec
    return found


def _running_observations(queue, base, base_plan, old, changed, issued):
    if queue is None:
        return "NOT_OBSERVED", ()
    if type(queue) is not VerificationQueue:
        raise ValueError("运行观察必须来自实际验证队列")
    if queue.snapshot != base.view.facts or queue.generation != base.generation:
        return "UNVERIFIED_BASE_BINDING", ()
    # 队列的缺序状态没有独立公开 getter。只读原状态，不以表面的同版头消除缺口。
    if queue._gap or base_plan["upstream_status"] != "COMPILED":
        return "PARTIALLY_OBSERVED_BASE", ()
    targets = _targets(base_plan)
    relevant = old.keys() | targets.keys()
    observed = {key: queue.latest(key) for key in sorted(relevant)}
    running = {key: job for key, job in observed.items() if job is not None and job.state == "RUNNING"}
    if (queue.snapshot, queue.generation, queue._gap) != (base.view.facts, base.generation, False):
        return "PARTIALLY_OBSERVED_BASE", ()

    # 只有影子队列观察不能证明实际请求的 epoch。确切的已发描述符须由可信
    # 调用端独立给出，且仍要满足重算的激活、输入、范围、请求者和其他设置。
    authority = {}
    for req in issued:
        if req.key in relevant:
            if req.key in authority and authority[req.key] != req:
                authority[req.key] = None
            else:
                authority[req.key] = req
    expected = {key: old[key][1] for key in running.keys() & old.keys()}
    expected.update(_historical_descriptors(base, targets, running.keys() - expected.keys()))
    partial = any(observed[key] is None for key in authority)
    results = []
    for key, job in running.items():
        if type(job.request) is not Request or type(job.request.binding) is not Binding:
            partial = True
            continue
        canonical = expected.get(key)
        if key in authority:
            req = authority[key]
            matched = (canonical is not None and req is not None
                       and replace(req, runtime_epoch=None) == canonical and job.request == req)
        else:
            matched = canonical is not None and job.request == canonical
        if not matched:
            partial = True
            continue
        results.append(dict(check=key, job_id=job.job_id, observed_state="RUNNING",
                            generation=job.request.binding.generation,
                            requires_runtime_reconciliation=key in changed))
    return ("PARTIALLY_OBSERVED_BASE" if partial else "OBSERVED_BASE"), tuple(results)


def _summary(source, plan):
    return dict(project_id=source.view.facts.project_id, domain=source.view.facts.snapshot_kind,
                revision=source.view.facts.revision, snapshot_hash=source.view.facts.fingerprint,
                mode=source.view.mode, generation=source.generation,
                catalog_hash=source.expected_catalog_hash, entry=plan["upstream_entry"],
                status=plan["upstream_status"], gate=plan["upstream_gate"],
                unmatched_preferences=tuple(asdict(key) for key in plan["unmatched_preferences"]),
                unused_triggers=tuple(asdict(key) for key in plan["unused_triggers"]))


def preview(before, after, *, observed_queue=None, issued_requests=()):
    """对照同工程同域的计划；同一代次只能预览同一事实快照和工况。

    稳定 (check_id, scope) 用来对照项目义务。真正候选仍保留自身完整
    绑定；同范围换代不能继承旧请求或触发。observed_queue 由可信调用方选定，
    仅观察旧投影相关激活的真实队列，不证明全局无运行件。若请求有独立运行
    epoch，issued_requests 须来自可信上游原先登记的完整描述符，不能由待验
    队列或裸回执回填。缺序、缺可信匹配或混合观察标为部分，不推断任务停止。
    """
    if type(before) is not PlanInput or type(after) is not PlanInput:
        raise ValueError("需要两份可独立核对的检查计划输入")
    if (type(issued_requests) is not tuple
            or any(type(req) is not Request or type(req.binding) is not Binding for req in issued_requests)):
        raise ValueError("已发观察依据必须为可信原请求的元组")
    old_snapshot, new_snapshot = before.view.facts, after.view.facts
    if ((old_snapshot.project_id, old_snapshot.snapshot_kind) !=
            (new_snapshot.project_id, new_snapshot.snapshot_kind) or after.generation < before.generation
            or (after.generation == before.generation
                and (old_snapshot != new_snapshot or before.view.mode != after.view.mode))):
        raise ValueError("需同工程同域；同代次不能改变快照或工况")

    old_plan, new_plan = _project(before), _project(after)
    old_due, new_due = ({_key(row): _location(row) for row in plan["obligations"]}
                        for plan in (old_plan, new_plan))
    old_gaps, new_gaps = ({_key(row): _gap(row) for row in plan["coverage_gaps"] if row["hard"]}
                          for plan in (old_plan, new_plan))
    old_pending, new_pending = ({_key(row): _location(row) | dict(reason=row["reason"])
                                 for row in plan["manual_pending"]} for plan in (old_plan, new_plan))
    old, new = _candidate(old_plan), _candidate(new_plan)
    old_policy, new_policy = _policies(old_plan, old), _policies(new_plan, new)
    excluded = {_key(row): row for row in new_plan["exclusions"]}
    changed = {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
    candidate_changes = tuple(dict(check=key, change=_candidate_kind(old.get(key), new.get(key)),
                                   before=_describe(old.get(key)), after=_describe(new.get(key)))
                              for key in sorted(changed))
    policy_changes = tuple(dict(check=key, before=old_policy.get(key), after=new_policy.get(key))
                           for key in sorted(old_policy.keys() | new_policy.keys())
                           if old_policy.get(key) != new_policy.get(key))
    stopped = []
    for key in sorted(old_policy):
        if old_policy[key] != "AUTO":
            continue
        was_candidate = key in old
        is_candidate = key in new and new[key][0] == "AUTO"
        policy_stopped = new_policy.get(key) != "AUTO"
        if policy_stopped or (was_candidate and not is_candidate):
            reason = (excluded[key]["reason"] if key in excluded else
                      "manual_trigger_required" if key in new_pending else
                      "manual_candidate" if key in new else "no_current_activation")
            location = _location(excluded[key]) if key in excluded else new_pending.get(key) or old_due.get(key)
            stopped.append(dict(check=key, reason=reason, was_candidate=was_candidate,
                                policy_stopped=policy_stopped, target=location))

    old_targets, new_targets = _targets(old_plan), _targets(new_plan)
    affected_runtime = (changed | {key for key in old_policy.keys() | old_targets.keys()
                                  if old_policy.get(key) != new_policy.get(key)
                                  or old_targets.get(key) != new_targets.get(key)})
    if before.generation != after.generation:
        affected_runtime.update(old.keys() | old_targets.keys())
    status, running = _running_observations(observed_queue, before, old_plan, old, affected_runtime,
                                            issued_requests)
    old_budget, new_budget = old_plan["budget"], new_plan["budget"]
    return dict(before=_summary(before, old_plan), after=_summary(after, new_plan),
                new_obligations=tuple(new_due[k] for k in sorted(new_due.keys() - old_due.keys())),
                withdrawn_obligations=tuple(old_due[k] for k in sorted(old_due.keys() - new_due.keys())),
                changed_obligations=tuple(dict(check=k, before=old_due[k], after=new_due[k])
                                          for k in sorted(old_due.keys() & new_due.keys()) if old_due[k] != new_due[k]),
                new_missing_required=tuple(new_gaps[k] for k in sorted(new_gaps.keys() - old_gaps.keys())),
                still_missing_required=tuple(dict(check=k, before=old_gaps[k], after=new_gaps[k])
                                              for k in sorted(new_gaps.keys() & old_gaps.keys())),
                manual_pending=tuple(row | dict(previously_pending=k in old_pending)
                                     for k, row in sorted(new_pending.items())),
                policy_changes=policy_changes, stopped_automatic=tuple(stopped), candidate_changes=candidate_changes,
                budget=dict(before=old_budget, after=new_budget, estimate_only=True,
                            delta={k: new_budget[k] - old_budget[k] for k in old_budget}),
                queue_observation=status, running_observations=running,
                runtime_action_performed=False, authorizes_dispatch=False, authorizes_write=False)
