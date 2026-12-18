"""Read-only replay of externally accepted check evidence, not a dispatcher.

A trusted controller independently pins the engineering checkpoint, effective
plan points and signed-receipt history. Hashes enforce equality with that
trust input; hashing untrusted records here does not authenticate them.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass

from . import check_plan, rules
from .check_plan_delta import PlanInput
from .events import EventLog
from .project import digest
from .receipts import CheckResult, assess_evidence
from .verification_queue import Request


def _nat(value):
    return type(value) is int and value >= 0


def _sha(value):
    return type(value) is str and len(value) == 64 and all(x in "0123456789abcdef" for x in value)


def _typed(rows, kind):
    return type(rows) is tuple and all(type(row) is kind for row in rows)


@dataclass(frozen=True)
class Point:
    """The given plan becomes the recorded active context at tick (inclusive).

    Checkpoints must cover changes to snapshot, scope and generation during the
    replayed history. event_sequence counts committed engineering events.
    """
    tick: int
    event_sequence: int
    source: PlanInput

    def __post_init__(self):
        if (not _nat(self.tick) or not _nat(self.event_sequence) or type(self.source) is not PlanInput
                or self.source.receipts is not None):
            raise ValueError("需要可信历史时点、提交序号和不夹带回执的计划输入")


@dataclass(frozen=True)
class SignedReceipt:
    """An external acceptance record. Its validity window is [accepted_at, expires_at).

    IDs identify acceptance records, not result bodies. Distinct accepted
    records with identical result bodies still reach the actual ambiguity gate.
    """
    record_id: str
    accepted_at: int
    activation: check_plan.ActivationKey
    result: CheckResult
    expires_at: int | None = None

    def __post_init__(self):
        if (type(self.record_id) is not str or not self.record_id.strip() or not _nat(self.accepted_at)
                or type(self.activation) is not check_plan.ActivationKey or type(self.result) is not CheckResult
                or (self.expires_at is not None and (not _nat(self.expires_at)
                                                      or self.expires_at <= self.accepted_at))):
            raise ValueError("签收记录、精确激活或有效时间无效")


@dataclass(frozen=True)
class Authority:
    project_id: str
    domain: str
    checkpoint: str
    timeline_sha256: str
    receipts_sha256: str

    def __post_init__(self):
        if (type(self.project_id) is not str or not self.project_id.strip() or type(self.domain) is not str
                or self.domain not in rules.DOMAINS
                or not all(map(_sha, (self.checkpoint, self.timeline_sha256, self.receipts_sha256)))):
            raise ValueError("需要工程、域和独立固定的检查点、时点及签收清单")


def timeline_fingerprint(points):
    if not _typed(points, Point) or not points:
        raise ValueError("需要非空有序历史计划")
    return digest(["coverage-replay/timeline:1", [asdict(point) for point in points]])


def receipt_history_fingerprint(history):
    if not _typed(history, SignedReceipt):
        raise ValueError("需要规范的签收记录元组")
    return digest(["coverage-replay/accepted-receipts:1", [asdict(row) for row in history]])


def _verify(log, points, history, authority):
    if type(log) is not EventLog or type(authority) is not Authority:
        raise ValueError("需要真实工程日志及独立回放授权")
    if (log.checkpoint != authority.checkpoint or timeline_fingerprint(points) != authority.timeline_sha256
            or receipt_history_fingerprint(history) != authority.receipts_sha256):
        raise ValueError("历史计划、签收清单或工程检查点未匹配独立锚点")
    events = log.events
    try:
        head = log.head(authority.domain)
    except KeyError as exc:
        raise ValueError("日志没有授权的工程域") from exc
    snapshot = next((e.before for e in events if e.after.snapshot_kind == authority.domain), head)
    if snapshot.project_id != authority.project_id:
        raise ValueError("日志不属于授权工程")
    sequence = 0
    previous = None
    for point in points:
        source = point.source
        if not sequence <= point.event_sequence <= len(events):
            raise ValueError("时点提交序号倒退或超出已核实历史")
        commits = [event for event in events[sequence:point.event_sequence]
                   if event.after.snapshot_kind == authority.domain]
        # A historical interval may start after genesis, but once replaying
        # it cannot guess which context was effective across omitted commits.
        if previous is not None and len(commits) > 1:
            raise ValueError("时点之间跳过了本域提交，无法核实签收时的真实上下文")
        if commits:
            snapshot = commits[-1].after
        sequence = point.event_sequence
        if source.view.facts != snapshot:
            raise ValueError("时点计划未绑定指定序号的真实工程父版/当前版")
        if previous is not None:
            last = previous.source
            if (point.tick <= previous.tick or source.generation < last.generation
                    or (source.generation == last.generation and
                        (source.view, source.expected_catalog_hash) != (last.view, last.expected_catalog_hash))):
                raise ValueError("时点或任务代次倒退，同代不得混用规则域、目录或工程观察")
        previous = point


def _activations(source):
    compiled = rules.precheck(source.view, source.catalog, exceptions=source.exceptions)
    if compiled["catalog_hash"] != source.expected_catalog_hash:
        raise ValueError("时点实际规则/例外与已授权目录不符")
    return {check_plan.activation_key(compiled, row, generation=source.generation): row
            for row in compiled["activations"]}


def _scope_key(target):
    # Snapshot hashes come from the actual precheck of an independently
    # admitted point, and bind project, domain, revision and facts. Check/scope
    # labels alone can coincide across projects. The catalogue, generation
    # and activation stamp must still match for use, but a wrong stamp on a
    # proven scope may be reported as a neutral diagnostic.
    return target.snapshot_hash, target.check_id, target.scope


def _history_in_scope(history, permitted, through_tick):
    # The complete archive has already been independently bound. Its order
    # and record IDs matter only for receipts visible in the replay: later
    # acceptances do not exist yet at the last authorized point.
    visible = tuple(row for row in history
                    if row.accepted_at <= through_tick and _scope_key(row.activation) in permitted)
    if (any(a.accepted_at > b.accepted_at for a, b in zip(visible, visible[1:]))
            or len({r.record_id for r in visible}) != len(visible)):
        raise ValueError("签收时间倒退或签收标识重复")
    return visible


def _settings_in_scope(source, permitted):
    if (not _typed(source.preferences, check_plan.ExecutionPreference)
            or not _typed(source.triggered, check_plan.ActivationKey)):
        raise ValueError("需要显式的执行偏好和手动触发元组")
    return (tuple(pref for pref in source.preferences if _scope_key(pref.target) in permitted),
            tuple(key for key in source.triggered if _scope_key(key) in permitted))


def _diagnostics(targets, reason, permitted):
    # The planner's raw ActivationKey may carry a caller's rejected stamp.
    # Return only already authorized check/scope identities and a stable reason.
    return tuple(dict(check=key, reason=reason)
                 for key in sorted({(target.check_id, target.scope) for target in targets
                                    if _scope_key(target) in permitted}))


def _accepted_keys(history, ticks, activations, points):
    """Validate against the context actually in effect when a record arrived."""
    matched = []
    for row in history:
        pos = bisect_right(ticks, row.accepted_at) - 1
        activation = activations[pos].get(row.activation) if pos >= 0 else None
        exact = (activation is not None and activation["execution"] == "READY"
                 and activation["input_hash"] is not None
                 and row.result.revision == points[pos].source.view.facts.revision
                 and row.result.key == (row.activation.check_id, row.activation.scope)
                 and row.result.input_hash == activation["input_hash"])
        matched.append((row, exact))
    return matched


def _visible(point, current, accepted):
    receipts, counts = [], Counter()
    for item, exact in accepted:
        if item.accepted_at > point.tick:
            break
        if not exact:
            counts["unverified_at_acceptance"] += 1
        elif item.activation not in current:
            counts["other_context"] += 1
        elif item.expires_at is not None and item.expires_at <= point.tick:
            counts["expired"] += 1
        else:
            receipts.append(item.result)
            counts["submitted_to_gates"] += 1
    return tuple(receipts), {kind: counts[kind] for kind in
                             ("unverified_at_acceptance", "other_context", "expired", "submitted_to_gates")}


def _key(row):
    return row["check_id"], row["scope"]


def _align(source, full, plan):
    """Reconcile independent hard-scope identity, input and coverage, not totals."""
    if (plan["upstream_entry"], plan["upstream_status"], plan["upstream_gate"]) != (
            full["entry"], full["status"], full["gate"]):
        return False
    expected = {check_plan.activation_key(full, row, generation=source.generation):
                (row["input_hash"], tuple(row["missing"])) for row in full["activations"]
                if row["hard"] and row["applicability"] != "NOT_APPLICABLE"}
    observed = {row["target"]: (row["input_hash"], row["missing"]) for row in plan["obligations"]}
    if expected != observed or len(observed) != len(plan["obligations"]):
        return False
    gaps = {(_key(row), row["rule_id"], row["version"], row["object_id"],
             row["expected_input_hash"], tuple(row["missing"]), row["reason"]) for row in full["gaps"]}
    actual = {((r["target"].check_id, r["target"].scope), r["rule_id"], r["rule_version"],
               r["object_id"], r["input_hash"], r["missing"], r["reason"]) for r in plan["coverage_gaps"] if r["hard"]}
    if gaps != actual or len(actual) != sum(r["hard"] for r in plan["coverage_gaps"]):
        return False
    scopes = {_key(row): row for row in full["activations"]}
    candidates = (*plan["auto_candidates"], *plan["manual_candidates"])
    for req in candidates:
        if type(req) is not Request or req.wait_reason:
            return False
        row = scopes.get(req.key)
        if (row is None or row["execution"] != "READY" or req.input_hash != row["input_hash"]
                or req.binding.snapshot != source.view.facts or req.binding.generation != source.generation):
            return False
    budget = plan["budget"]
    estimates = sum(req.estimate_micros for req in candidates)
    return (len({req.key for req in candidates}) == len(candidates)
            and budget["candidate_calls"] == len(candidates) <= source.budget.max_calls == budget["max_calls"]
            and budget["candidate_estimate_micros"] == estimates <=
            source.budget.max_cost_micros == budget["max_cost_micros"])


def _hard_checks(full, receipts):
    gaps = {_key(row): row for row in full["gaps"]}
    by_key = defaultdict(list)
    for r in receipts:
        by_key[r.key].append(r)
    checked = []
    for row in full["activations"]:
        if not row["hard"] or row["applicability"] == "NOT_APPLICABLE":
            continue
        key = _key(row)
        missing = gaps.get(key)
        # Even if duplicate current observations make coverage ambiguous,
        # preserve a genuinely bound negative result as a separate signal.
        adverse = row["input_hash"] is not None and any(
            assess_evidence(r, revision=full["revision"], key=key,
                            input_hash=row["input_hash"]).effective_verdict == "FAIL"
            for r in by_key[key])
        checked.append(dict(check=key, rule_id=row["rule_id"], version=row["version"],
                            object_id=row["object_id"], applicability=row["applicability"],
                            input_hash=row["input_hash"], covered=missing is None,
                            coverage_reason=missing["reason"] if missing else None,
                            current_confirmed_failure=adverse))
    return tuple(checked)


def _candidate(request):
    # Report actual planner descriptors without returning runnable Request objects.
    return dict(check=request.key, input_hash=request.input_hash, generation=request.binding.generation,
                owner=request.owner, priority=request.priority, estimate_micros=request.estimate_micros,
                budget_micros=request.budget_micros)


def _step(point, receipts, seen, permitted):
    source = point.source
    preferences, triggered = _settings_in_scope(source, permitted)
    full = rules.stage_full(source.view, source.catalog, exceptions=source.exceptions, receipts=receipts)
    plan = check_plan.project(source.view, source.catalog, expected_catalog_hash=source.expected_catalog_hash,
                              generation=source.generation, preferences=preferences, triggered=triggered,
                              budget=source.budget, exceptions=source.exceptions, receipts=receipts)
    hard_checks = _hard_checks(full, receipts)
    coverage_state = ("KNOWN_RULE_BLOCKER" if full["status"] == "FAIL" else
                      "CURRENT_FAILURE" if any(row["current_confirmed_failure"] for row in hard_checks) else
                      "COVERED_IN_SCOPE" if full["gate"] == "READY" else
                      "NO_ACTIVE_HARD_CHECK" if full["gate"] == "NOT_REQUESTED" else "PENDING")
    result = dict(tick=point.tick, event_sequence=point.event_sequence, generation=source.generation,
                  revision=full["revision"], mode=full["mode"], snapshot_hash=full["snapshot_hash"],
                  catalog_hash=full["catalog_hash"], upstream_gate=full["gate"],
                  upstream_status=full["status"], issues=tuple(full["issues"]), history_observation=seen,
                  hard_checks=hard_checks, coverage_state=coverage_state)
    if not _align(source, full, plan):
        return result | dict(state="UNKNOWN", reason="planner_stage_mismatch", next_candidates=None, budget=None)
    return result | dict(
        state="REPLAYED", reason=None,
        next_candidates={k: tuple(_candidate(r) for r in plan[f"{k}_candidates"]) for k in ("auto", "manual")},
        manual_pending=plan["manual_pending"], exclusions=plan["exclusions"],
        unmatched_preferences=_diagnostics(plan["unmatched_preferences"], "preference_not_current", permitted),
        unused_triggers=_diagnostics(plan["unused_triggers"], "trigger_not_used", permitted),
        budget=plan["budget"] | dict(
            estimate_only=True, unestimated_checks=tuple(
                (row["target"].check_id, row["target"].scope)
                for row in plan["exclusions"] if row["reason"] == "missing_estimate")),
        candidate_availability="AVAILABLE_IN_PROJECTION" if plan["budget"]["candidate_calls"]
        else "NONE_IN_PROJECTION",
    )


def replay(log, points, history, *, authority):
    """Rebuild each observed stage and compare its real plan; never schedule.

    Visibility ends at the last independently admitted point, and real
    activations bound its scopes, not the archive or arbitrary locators.
    Receipt applicability and expiry are still evaluated at each recorded time.
    Unknown estimates are not zero actual cost or a statement of impossibility.
    """
    _verify(log, points, history, authority)
    maps = tuple(_activations(point.source) for point in points)
    permitted = frozenset(_scope_key(target) for current in maps for target in current)
    ticks = tuple(point.tick for point in points)
    observed = _history_in_scope(history, permitted, ticks[-1])
    accepted = _accepted_keys(observed, ticks, maps, points)
    return dict(project_id=authority.project_id, domain=authority.domain, checkpoint=authority.checkpoint,
                steps=tuple(_step(point, *_visible(point, current, accepted), permitted)
                            for point, current in zip(points, maps)),
                authorizes_dispatch=False, authorizes_release=False, settlement_performed=False)
