"""P01 对现有 R04c VerificationQueue 和 R10c Ledger 的配置侧桥接。

可信宿主通过当前 Runtime 管理 worker；重新打开 Runtime 会登记新控制围栏。
作业只交付确定性本地检查描述符，外部执行、授权及取消执行端均由宿主负责。
配置库与预算库间不承诺原子提交：先预留再持久登记票据，失败只保留上界、不交付。
"""
from dataclasses import asdict, dataclass, replace
import json
from secrets import token_hex
from threading import RLock

from .configuration import Configuration, _append
from .configuration_models import key_id, names, semantic, unique_names
from .context_ledger import Ledger
from .events import Binding, Fact, Snapshot
from .project import canonical, digest
from .receipts import CheckResult, Finding, RoleCoverage, Usage, assess_evidence
from .verification_queue import Request, VerificationQueue


def _fact(table, key, mode):
    row = table.get(key_id(tuple(key)))
    if row is None or mode not in row["provenance"]["modes"]:
        return None
    return row


def _confirmed(row):
    return (row is not None and row["provenance"]["state"] == "confirmed"
            and row["provenance"]["nature"] != "EXPERIENCE")


def _frame(table, definition):
    check, mode = definition["id"], definition["mode"]
    inputs = [(key, _fact(table, key, mode)) for key in definition["inputs"]]
    missing = [key for key, row in inputs if not _confirmed(row)]
    cond = [(key, value, _fact(table, key, mode)) for key, value in definition["when"]]
    excludes = [key for key, expected, row in cond
                if _confirmed(row) and canonical(row["value"]) != canonical(expected)]
    unknown = [key for key, _, row in cond if not _confirmed(row)]
    applies = "NOT_APPLICABLE" if excludes else "UNDETERMINED" if unknown else "APPLICABLE"
    policy = _fact(table, ("policy", check), mode)
    setting = policy["value"] if _confirmed(policy) else None
    execution = setting["execution"] if setting else "DISABLED"
    required = definition["mandatory"] or bool(setting and setting["required"])
    capability = _fact(table, definition["capability"], mode)
    available = bool(_confirmed(capability) and capability["value"] is True
                     and capability["provenance"]["nature"] == "VERIFIED_FACT")
    # 是否允许执行与是否存在有效外部证据分开；但实际能力来源撤回/替换视为证据绑定变化。
    dependency = digest([definition, [(key, semantic(row)) for key, row in inputs],
                         [(key, expected, semantic(row)) for key, expected, row in cond],
                         semantic(capability)])
    return dict(check=check, mode=mode, required=required, applicability=applies,
                applicability_basis=dict(excludes=excludes, unknown=unknown,
                                         source=definition["source"]),
                execution=execution, policy=policy, capability=capability, available=available,
                dependency=dependency, missing=missing, definition=definition,
                inputs=[dict(key=key, value=semantic(row)) for key, row in inputs])


def _frames(state):
    stages = {}
    for version in state["versions"]:
        for d in state["root"]["checks"]:
            row = _frame(version["values"], d)
            previous = stages.get(d["id"])
            # 运行代次不因显示/操作者或无关范围换代。证据代次不因调度开关换代。
            token = digest([row[k] for k in ("dependency", "required", "execution")])
            row["token"] = token
            row["input_generation"] = (
                version["generation"] if previous is None or row["dependency"] != previous["dependency"]
                else previous["input_generation"])
            row["generation"] = (
                version["generation"] if previous is None or token != previous["token"]
                else previous["generation"])
            row["revision"] = version["pin"] if previous is None or token != previous["token"] else previous["revision"]
            stages[d["id"]] = row
    return stages


def _revision(frame):
    return frame["revision"]


def _bindings(frame, project):
    root = Fact("inputs", digest([frame["dependency"], frame["input_generation"]]), ())
    snap = Snapshot(project, _revision(frame), "logical", (root,))
    return Binding(snap, frame["check"], frame["mode"], frame["definition"]["validator"],
                   ("inputs",), frame["generation"])


def _dispatchable(frame):
    return (frame["execution"] != "DISABLED" and frame["applicability"] == "APPLICABLE"
            and frame["available"] and not frame["missing"])


def _runtime_rows(state):
    epoch, bind, dispatched, finished = None, None, {}, {}
    for row in state["runtime"]:
        if row["kind"] == "runtime_open":
            if bind not in (None, row["ledger"]):
                raise ValueError("不能变更工程预算真源")
            epoch, bind = row["epoch"], row["ledger"]
        elif row["kind"] == "dispatch":
            if row["epoch"] != epoch or row["ticket"] in dispatched:
                raise ValueError("派工围栏或票据损坏")
            dispatched[row["ticket"]] = row
        elif row["kind"] == "finish":
            ticket = row["ticket"]
            if ticket in finished or ticket not in dispatched:
                raise ValueError("结果票据孤立或重复")
            finished[ticket] = row
    return epoch, bind, dispatched, finished


def _time(now):
    if type(now) is not int or now < 0:
        raise ValueError("须明确提供可信非负时刻")


@dataclass(frozen=True)
class Observation:
    """外层 coverage 是附加审计信息，不能代替真实回执的结构化角色覆盖。"""
    result: CheckResult
    coverage: tuple[str, ...]
    source: str
    valid_until: int

    def __post_init__(self):
        if type(self.result) is not CheckResult:
            raise ValueError("需要原始检查回执")
        names(self.source)
        _time(self.valid_until)
        object.__setattr__(self, "coverage", unique_names(self.coverage))


@dataclass(frozen=True)
class Ticket:
    id: str
    payload: str


def _requirements(frame):
    definition = frame["definition"]
    roles = definition["evidence_roles"]
    expected = definition["evidence_requirements_hash"] or digest(
        ["forgepcb.configuration-evidence/1", frame["dependency"], frame["input_generation"], roles])
    return dict(expected_requirements_hash=expected, required_roles=roles)


def _assess(dispatch, result):
    """真实观察取自 CheckResult；独立预期取自可信规则和一次冻结的派工。"""
    expected = dispatch["requirements"]["expected_requirements_hash"]
    required = tuple(tuple(pair) for pair in dispatch["requirements"]["required_roles"])
    actual = result.role_coverage
    observed = None
    reported = expected
    mismatched_expected = False
    if actual is not None:
        reported = actual.reported_requirements_hash
        mismatched_expected = (actual.expected_requirements_hash not in (None, expected)
                               or actual.required not in (None, required))
        if not mismatched_expected and actual.expected_requirements_hash == expected and actual.required == required:
            observed = actual.observed
    assessment = assess_evidence(
        replace(result, role_coverage=RoleCoverage(reported, expected, required, observed)),
        revision=dispatch["revision"], key=(dispatch["check"], dispatch["mode"]),
        input_hash=dispatch["input_hash"])
    if mismatched_expected and assessment.validity != "STALE":
        return replace(assessment, validity="STALE", effective_verdict="UNKNOWN", reason="requirements_mismatch")
    return assessment


def _read_result(data):
    return CheckResult(**(data | {
        "usage": Usage(**data["usage"]),
        "findings": tuple(Finding(**row) for row in data["findings"]),
        "role_coverage": RoleCoverage(**data["role_coverage"]) if data["role_coverage"] else None,
    }))


def _latest_observation(frame, context):
    _, _, dispatched, finished = context
    for ticket, row in reversed(tuple(finished.items())):
        payload = dispatched[ticket]
        if (row["status"] != "ACCEPTED" or payload["check"] != frame["check"]
                or payload["dependency"] != frame["dependency"]
                or payload["input_generation"] != frame["input_generation"]
                or canonical(payload.get("requirements")) != canonical(_requirements(frame))):
            continue
        assessment = _assess(payload, _read_result(row["observation"]["result"]))
        if assessment.validity == "VALID" and assessment.effective_verdict in ("PASS", "FAIL"):
            # 不因最新有效观察到期而退回更旧的同域结论。
            return payload, row, assessment
    return None


def _expired(row, verdict, now):
    # 只凭有效 PASS 放行；已证实的设计错误需改变输入，不因时钟推进而重跑。
    return (verdict == "PASS"
            and row["observation"]["valid_until"] <= now)


def _policy_report(frame, context, now, prior):
    if prior and _expired(prior[1], prior[2].effective_verdict, now):
        prior = None
    active = frame["applicability"] == "APPLICABLE" and (frame["execution"] != "DISABLED" or frame["required"])
    result = prior[2] if prior and active else None
    state = result.effective_verdict if result else "UNKNOWN" if active else "NOT_REQUESTED"
    blocker = (frame["required"] and frame["applicability"] != "NOT_APPLICABLE"
               and (frame["applicability"] != "APPLICABLE" or state != "PASS"))
    evidence = None
    if prior:
        payload, accepted, assessment = prior
        raw_roles = accepted["observation"]["result"]["role_coverage"]
        if not result:
            assessment = replace(assessment, effective_verdict="NOT_REQUESTED", reason="retained_not_in_use")
        evidence = dict(ticket=payload["ticket"], revision=payload["revision"],
                        generation=payload["generation"], binding=payload["input_hash"],
                        coverage=None if raw_roles is None else raw_roles["observed"],
                        source=accepted["observation"]["source"],
                        valid_until=accepted["observation"]["valid_until"],
                        used=bool(result), reason=(
                            "confirmed_violation_requires_changed_inputs"
                            if result and result.effective_verdict == "FAIL"
                            else "same_scope_source_inputs_and_coverage"),
                        assessment=asdict(assessment))
    recent = next((row for ticket, row in reversed(tuple(context[3].items()))
                   if context[2][ticket]["check"] == frame["check"]
                   and context[2][ticket]["generation"] == frame["generation"]), None)
    latest_report = None
    if recent is not None:
        assessed = recent["assessment"]
        if recent["status"] == "ACCEPTED" and _expired(recent, assessed["effective_verdict"], now):
            assessed = assessed | dict(validity="STALE", effective_verdict="UNKNOWN", reason="expired")
        latest_report = dict(disposition=recent["status"], assessment=assessed)
    return {k: v for k, v in frame.items() if k not in ("definition", "token", "inputs")} | dict(
        verdict=state, blocked=blocker, evidence=evidence, latest_report=latest_report,
        runtime=("NOT_SCHEDULED" if not _dispatchable(frame) else "ELIGIBLE"))


# 每一检查、模式和工程输入代次允许一次自动时效刷新。刷新不是错误重试；
# 执行开关、显示变更和宿主重启不重置额度。时间单位与调用者的 now 一致。
_REFRESH_BACKOFF = 1


def _refresh_scope(frame):
    return digest(["forgepcb.configuration-expiry/1", frame["check"], frame["mode"],
                   frame["input_generation"], frame["dependency"]])


def _refresh_status(frame, sent, attempt, finished, prior, now):
    scope = _refresh_scope(frame)
    used = any(entry.get("refresh_scope") == scope for entry in sent.values())
    source = prior[0]["ticket"] if prior else None
    expired = prior and _expired(prior[1], prior[2].effective_verdict, now)
    eligible_at = prior[1]["observation"]["valid_until"] + _REFRESH_BACKOFF if expired else None
    if frame["execution"] != "AUTO":
        reason = "manual_only" if frame["execution"] == "MANUAL" else "execution_disabled"
    elif frame["applicability"] != "APPLICABLE":
        reason = frame["applicability"].lower()
    elif not frame["available"]:
        reason = "unverified_capability"
    elif frame["missing"]:
        reason = "missing_inputs"
    elif prior and prior[2].effective_verdict == "FAIL":
        reason = "confirmed_violation"
    elif attempt and attempt["ticket"] not in finished:
        reason = "in_flight"
    elif attempt and finished[attempt["ticket"]]["status"] != "ACCEPTED":
        reason = "previous_attempt_not_accepted"
    elif not expired:
        reason = "evidence_current" if prior else "no_accepted_evidence"
    elif not frame["required"]:
        reason = "optional_check"
    elif used:
        reason = "limit_reached"
    elif now < eligible_at:
        reason = "backoff"
    else:
        reason = "eligible"
    return dict(scope=scope, limit=1, used=int(used), eligible_at=eligible_at, of=source, reason=reason)


def _refresh_budget_stop(audit, row, limits):
    existing = next((r for r in audit["rows"] if r["operation"] == row["operation"]), None)
    if existing and (existing["state"] != "RESERVED"
                     or any(existing[k] != value for k, value in row.items())):
        return "refresh_reservation_conflict"
    if (audit["overrun"] or audit["calls"] + (0 if existing else 1) > limits.max_calls
            or audit["bytes"] + (0 if existing else row["wire_bytes"]) > limits.max_bytes
            or audit["input_tokens"] > limits.max_input_tokens  # 作业没有模型输入配额
            or audit["held_micros"] + (0 if existing else row["upper_bound"]) > limits.max_cost_micros):
        return "budget_reservation_denied"
    return ""


class Runtime:
    """实际的只读作业交付。调用端可显式取消外部执行；晚到票据可结算但不能晋升。"""

    def __init__(self, configuration: Configuration, ledger: Ledger):
        if type(configuration) is not Configuration or type(ledger) is not Ledger:
            raise ValueError("需要当前配置和已固定预算池")
        self._config, self._ledger = configuration, ledger
        self._epoch = token_hex(32)
        self._lock = RLock()
        self._queues, self._jobs, self._admissions = {}, {}, {}
        self._ledger_binding = digest([asdict(ledger.budget), ledger._uri])
        with configuration._transaction(write=True) as (db, state):
            self._project = state["root"]["project"]
            if ledger.budget.project != self._project:
                raise ValueError("预算池工程不符")
            _, bind, _, _ = _runtime_rows(state)
            if bind not in (None, self._ledger_binding):
                raise ValueError("预算池已绑定，不能从空库重新开始")
            _append(db, state["sequence"], state["checkpoint"],
                    dict(kind="runtime_open", epoch=self._epoch, ledger=self._ledger_binding))

    def _queue(self, frame):
        check = frame["check"]
        seen = self._queues.get(check)
        if seen and seen[0] != frame["generation"]:
            # 不修改旧的 Queue/作业记录历史；向运行宿主显式提供被取消票据。
            _, q = self._queues.pop(check)
            old = q.latest((check, frame["mode"]))
            if old is not None:
                q.cancel(old.job_id)
            seen = None
        if not seen:
            binding = _bindings(frame, self._project)
            q = VerificationQueue(binding.snapshot, self._config.origin, generation=frame["generation"],
                                  namespace=self._epoch)
            self._queues[check] = (frame["generation"], q)
        return self._queues[check][1]

    @staticmethod
    def _in_flight(frame, context):
        _, _, sent, finished = context
        return [ticket for ticket, row in sent.items()
                if row["check"] == frame["check"] and ticket not in finished]

    def _claim_documents(self, frame, req, refresh=None):
        # 只对本卡的续发使用确定性槽位。预算先落盘但派工未落盘时，匹配槽位
        # 可继续写派工，不重复占账；已落盘但未签收的派工永不按此路径重发。
        token = (digest([self._config.origin, refresh["scope"]])
                 if refresh is not None else token_hex(32))
        linkage = (dict(refresh_of=refresh["of"], refresh_scope=refresh["scope"])
                   if refresh is not None else {})
        requirements = _requirements(frame)
        payload = canonical(dict(ticket=token, project=self._project, check=frame["check"],
                                 mode=frame["mode"], revision=_revision(frame), generation=frame["generation"],
                                 validator=req.binding.checker_version, input_hash=req.input_hash,
                                 required_coverage=frame["definition"]["coverage"],
                                 evidence_requirements=requirements, inputs=frame["inputs"]) | linkage)
        record = dict(kind="dispatch", ticket=token, epoch=self._epoch, check=frame["check"],
                      generation=frame["generation"], revision=_revision(frame),
                      dependency=frame["dependency"], input_generation=frame["input_generation"],
                      input_hash=req.input_hash, estimate=req.estimate_micros, payload_hash=digest(payload),
                      mode=frame["mode"], requirements=requirements) | linkage
        row = dict(operation=token, role="verification", target_hash=digest(
                       [self._project, frame["check"], req.binding.checker_version]),
                   policy_hash=digest([frame["generation"], frame["token"]]),
                   input_hash=req.input_hash, page_hash=digest(payload),
                   wire_bytes=len(payload.encode()), input_tokens=None, upper_bound=req.estimate_micros)
        return Ticket(token, payload), record, row

    def _sync(self, state, now, *, manual=None):
        frames, context = _frames(state), _runtime_rows(state)
        epoch, _, sent, finished = context
        rows, active, cancel = {}, {}, []
        for key, frame in frames.items():
            prior = _latest_observation(frame, context)
            rows[key] = report = _policy_report(frame, context, now, prior)
            attempt = next((s for s in reversed(tuple(sent.values()))
                            if s["check"] == key and s["generation"] == frame["generation"]), None)
            refresh = _refresh_status(frame, sent, attempt, finished, prior, now)
            report["refresh"] = refresh
            # 已交票据始终可结算；配置/运行代次过期时明确指示宿主尽力终止。
            for ticket in self._in_flight(frame, context):
                original = sent[ticket]
                if original["epoch"] != epoch or original["generation"] != frame["generation"]:
                    cancel.append(ticket)
            if epoch != self._epoch:
                report["runtime"] = "FENCED"
                refresh["reason"] = "runtime_fenced"
                continue
            if key in self._queues:  # 清除相关旧请求；无作用域变动的现行作业不取消。
                self._queue(frame)
            if not _dispatchable(frame):
                continue
            if report["evidence"] is not None and report["evidence"]["used"]:
                report["runtime"] = "EVIDENCE"
                continue
            manual_retry = (attempt is not None and attempt["ticket"] in finished
                            and frame["execution"] == "MANUAL" and key == manual)
            auto_retry = refresh["reason"] == "eligible"
            if not (manual_retry or auto_retry):
                if attempt is not None:
                    if attempt["ticket"] in finished:
                        completed = finished[attempt["ticket"]]
                        report["runtime"] = ("EXPIRED" if completed["status"] == "ACCEPTED"
                                             and _expired(completed, completed["assessment"]["effective_verdict"], now)
                                             else completed["status"])
                    elif attempt["epoch"] != epoch:
                        report["runtime"] = "UNRESOLVED_DISPATCH"
                    else:
                        report["runtime"] = "RUNNING"
                    continue
                if frame["execution"] == "MANUAL" and key != manual:
                    report["runtime"] = "MANUAL"
                    continue
                # 同一工程输入的旧策略有过期证据，不因开关切换绕过刷新上限和退避。
                if (frame["execution"] == "AUTO" and frame["required"] and prior
                        and _expired(prior[1], prior[2].effective_verdict, now)):
                    report["runtime"] = "EXPIRED"
                    continue

            d = frame["definition"]
            req = Request(_bindings(frame, self._project), d["priority"], d["budget_micros"],
                          d["estimate_micros"], d["source"], "before_dependent_decision")
            if auto_retry:
                _, _, row = self._claim_documents(frame, req, refresh)
                stop = req.wait_reason or _refresh_budget_stop(self._ledger.audit(), row, self._ledger.budget)
                if stop:
                    report.update(runtime="WAITING", wait_reason=stop)
                    refresh["reason"] = stop
                    continue
            q = self._queue(frame)
            job = q.latest(req.key)
            if auto_retry and job is not None and job.state == "RUNNING":
                # 配置落盘失败且未发票，恢复内存队列；已登记的票据在上方停止。
                job = q.cancel(job.job_id)
            if job is None:
                job = q.request(req)
            elif (manual_retry or auto_retry) and job.state in ("DONE", "CANCELLED", "REFERENCED"):
                job = q.request(req, retry=True)
            elif job.state == "WAITING" and job.reason == "budget_reservation_denied":
                q.budget_available(job.job_id, True)  # 实际领取仍在账本重验
                job = q.get(job.job_id)
            report["runtime"], report["wait_reason"] = job.state, job.reason
            active[key] = q, refresh if auto_retry else None
        return frames, context, rows, active, tuple(sorted(cancel))

    def status(self, *, now):
        """只读配置、票据、证据和预算；可同步队列描述符，不产生派工/账本记录。"""
        _time(now)
        with self._lock, self._config._transaction() as (_, state):
            _, _, reports, _, cancel = self._sync(state, now)
            return dict(pin=state["current"]["pin"], generation=state["current"]["generation"],
                        checks=reports, blockers=tuple(k for k, row in reports.items() if row["blocked"]),
                        cancel_requested=cancel, budget=self._ledger.audit())

    def claim(self, *, now, manual=None):
        """仅当前已启用的作业可交付；显式 manual 只领取该已配置手动检查。"""
        _time(now)
        if manual is not None:
            names(manual)
        with self._lock, self._config._transaction(write=True) as (db, state):
            frames, context, _, active, _ = self._sync(state, now, manual=manual)
            if context[0] != self._epoch:
                raise ValueError("运行端已被新围栏取代")
            if manual is not None:
                if manual not in frames or frames[manual]["execution"] != "MANUAL":
                    raise ValueError("只能显式请求已配置的手动检查")
                active = {k: v for k, v in active.items() if k == manual}
            jobs = [(k, q, q.candidate(), refresh) for k, (q, refresh) in active.items()]
            jobs = sorted((row for row in jobs if row[2] is not None),
                          key=lambda row: (-row[2].request.priority, row[0]))
            for check, q, job, refresh in jobs:
                ticket, record, row = self._claim_documents(frames[check], job.request, refresh)
                reserve = True
                if refresh is not None:
                    audit = self._ledger.audit()
                    if _refresh_budget_stop(audit, row, self._ledger.budget):
                        q.budget_available(job.job_id, False)
                        continue
                    reserve = not any(r["operation"] == ticket.id for r in audit["rows"])
                if reserve:
                    try:
                        self._ledger._reserve([row])
                    except (ValueError, OverflowError):
                        q.budget_available(job.job_id, False)
                        continue
                # config 写锁同时串行化策略提交、围栏与票据写入。跨预算库故障保留上界。
                _append(db, state["sequence"], state["checkpoint"], record)
                if q.claim() != q.get(job.job_id) or q.get(job.job_id).state != "RUNNING":
                    raise RuntimeError("作业未领取；外部派工必须停止")
                self._jobs[ticket.id] = (q, job.job_id)
                return ticket
            return None

    def finish(self, ticket, observation: Observation, *, now):
        """精确票据只结算一次；过期/关闭/旧围栏回执只归档，绝不覆盖当前证据。"""
        _time(now)
        names(ticket)
        if type(observation) is not Observation:
            raise ValueError("需要独立观察和实际覆盖")
        proof = asdict(observation)
        proof_hash = digest(proof)
        with self._lock, self._config._transaction(write=True) as (db, state):
            frames, context, _, _, _ = self._sync(state, now)
            epoch, _, sent, finished = context
            if ticket not in sent:
                return "UNKNOWN_TICKET"
            if ticket in finished:
                return (finished[ticket]["status"] if digest(finished[ticket]["observation"]) == proof_hash
                        else "CONFLICTING_DUPLICATE")
            entry = sent[ticket]
            frame, result = frames[entry["check"]], observation.result
            assessment = _assess(entry, result)
            settled = next((r for r in self._ledger.audit()["rows"] if r["operation"] == ticket), None)
            if settled is None or settled["upper_bound"] != entry["estimate"] or settled["input_hash"] != entry["input_hash"]:
                raise ValueError("派工无匹配预算预留；须对账")
            if settled["state"] == "RESERVED":
                self._ledger._finish(ticket, result.usage.cost_micros, proof_hash)
            elif settled["state"] != "RETURNED" or settled["response_hash"] != proof_hash:
                raise ValueError("预算已为不同结果结算；须对账")
            reason = "STALE_POLICY"
            if entry["epoch"] != epoch or self._epoch != epoch:
                reason = "STALE_RUNTIME"
            elif entry["generation"] == frame["generation"] and _dispatchable(frame):
                current = self._jobs.get(ticket)
                if current is None:
                    reason = "UNKNOWN_LIVE_CLAIM"
                elif (result.usage.calls != 1 or result.usage.cost_micros is not None
                        and result.usage.cost_micros > entry["estimate"]):
                    reason = "BUDGET_EXCEEDED"
                elif observation.valid_until <= now:
                    reason = "EXPIRED"
                elif assessment.validity == "STALE":
                    reason = "STALE_EVIDENCE"
                elif assessment.validity != "VALID" or assessment.effective_verdict not in ("PASS", "FAIL"):
                    reason = ("INSUFFICIENT_COVERAGE" if assessment.reason in
                              ("coverage_incomplete", "coverage_unverified") else "UNVERIFIED_EVIDENCE")
                elif self._admissions.get(ticket) == proof_hash:
                    # 上次队列签收成功但 SQLite 未落盘；仅精确重试且仍为同一有效代次。
                    reason = "ACCEPTED"
                else:
                    q, jid = current
                    reason = q.finish(jid, result)
                    if reason == "ACCEPTED":
                        self._admissions[ticket] = proof_hash
            if reason != "ACCEPTED" and ticket in self._jobs:
                q, jid = self._jobs[ticket]
                q.cancel(jid)
            if reason != "ACCEPTED" and assessment.validity == "VALID":
                # 诊断页保留原声称，但不能把晚到/超限等报告显示成当前有效结论。
                validity = "STALE" if reason.startswith("STALE") or reason == "EXPIRED" else "UNAVAILABLE"
                assessment = replace(assessment, validity=validity, effective_verdict="UNKNOWN", reason=reason)
            _append(db, state["sequence"], state["checkpoint"],
                    dict(kind="finish", ticket=ticket, status=reason, observation=proof,
                         assessment=asdict(assessment), settled_at=now))
            return reason
