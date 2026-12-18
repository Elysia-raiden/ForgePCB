"""Y06/Y07: audit activation-to-plan gaps without posting or cancelling work.

A trusted controller independently pins the replay frames, execution settings
and any observed plan records. The scope grant for activation_timeline remains
the output boundary. Recomputed candidates are drafts, not queue observations.
"""
from collections import defaultdict
from dataclasses import asdict, dataclass
import json

from . import activation_timeline, check_plan, rules
from .events import EngineeringEvent, EventLog
from .project import canonical, digest
from .verification_queue import Request


def _typed(rows, cls):
    return type(rows) is tuple and all(type(row) is cls for row in rows)


def _text(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and len(value) == 64 and all(x in "0123456789abcdef" for x in value)


@dataclass(frozen=True)
class Settings:
    generation: int
    catalog_sha256: str
    preferences: tuple[check_plan.ExecutionPreference, ...] = ()
    triggered: tuple[check_plan.ActivationKey, ...] = ()
    budget: check_plan.DispatchBudget = check_plan.DispatchBudget()

    def __post_init__(self):
        if (type(self.generation) is not int or self.generation < 1 or not _sha(self.catalog_sha256)
                or not _typed(self.preferences, check_plan.ExecutionPreference)
                or not _typed(self.triggered, check_plan.ActivationKey)
                or type(self.budget) is not check_plan.DispatchBudget):
            raise ValueError("需要逐帧的目录、任务代次和执行设置")


@dataclass(frozen=True)
class Candidate:
    mode: str
    request: Request

    def __post_init__(self):
        if self.mode not in ("AUTO", "MANUAL") or type(self.request) is not Request:
            raise ValueError("需要原始自动或手动候选描述符")


@dataclass(frozen=True)
class PlanOrigin:
    """Project/domain and point captured by the trusted historical producer.

    The point is an initial snapshot or a complete committed event, not a
    scope identifier, candidate or user-provided event label.
    """
    project_id: str
    domain: str
    point_sha256: str

    def __post_init__(self):
        if (not _text(self.project_id) or not _text(self.domain) or self.domain not in rules.DOMAINS
                or not _sha(self.point_sha256)):
            raise ValueError("需要归档时的工程、域及真实历史检查点")


def _origin(snapshot, event):
    point = ("initial", snapshot.fingerprint) if event is None else ("committed", event.dumps())
    return PlanOrigin(snapshot.project_id, snapshot.snapshot_kind, digest(["activation-plan/point:1", *point]))


def plan_origin(frame, *, event=None):
    """Capture from the real planning frame and its actual associated event.

    This does not authorize the event; the audit compares it against the
    independently pinned EventLog before using the archive fragment.
    """
    if type(frame) is not activation_timeline.Frame:
        raise ValueError("需要归档时的真实规划帧")
    snapshot = frame.view.facts
    if event is not None and (type(event) is not EngineeringEvent or event.after != snapshot):
        raise ValueError("需在保存的同一提交事件上捕获规划帧")
    return _origin(snapshot, event)


@dataclass(frozen=True)
class PlanRecord:
    """Trusted historical export complete only for its listed scopes.

    event_id=None designates the initial frame. The historical producer
    captures input_sha256 from the actual Frame and Settings at that time,
    independently of the candidate list, and captures origin from the
    actual engineering history. Legacy records lacking origin cannot join
    any scope; those lacking the input anchor cannot establish an omission.
    This records a plan, not delivery or execution.
    """
    event_id: str | None
    snapshot_sha256: str
    catalog_sha256: str
    mode: str
    generation: int
    scopes: tuple[str, ...]
    candidates: tuple[Candidate, ...] = ()
    input_sha256: str | None = None
    origin: PlanOrigin | None = None

    def __post_init__(self):
        if ((self.event_id is not None and not _text(self.event_id)) or not _sha(self.snapshot_sha256)
                or not _sha(self.catalog_sha256) or not _text(self.mode) or type(self.generation) is not int
                or self.generation < 1 or type(self.scopes) is not tuple
                or not all(_text(s) for s in self.scopes) or len(set(self.scopes)) != len(self.scopes)
                or not _typed(self.candidates, Candidate)
                or (self.input_sha256 is not None and not _sha(self.input_sha256))
                or (self.origin is not None and type(self.origin) is not PlanOrigin)
                or any(item.request.key[1] not in self.scopes for item in self.candidates)):
            raise ValueError("需要明确覆盖范围并绑定同一帧的历史计划")


@dataclass(frozen=True)
class ActivationRecord:
    """COMMITTED output captured independently of this audit, for named scopes.

    An empty output still needs an authenticated origin and explicit scope.
    The report is never a rule input or the source of its own authorization.
    """
    event_id: str
    report: dict
    scopes: tuple[str, ...]
    origin: PlanOrigin

    def __post_init__(self):
        if (not _text(self.event_id) or type(self.report) is not dict or type(self.scopes) is not tuple
                or not all(_text(s) for s in self.scopes) or len(set(self.scopes)) != len(self.scopes)
                or type(self.origin) is not PlanOrigin):
            raise ValueError("需要绑定真实提交及明确范围的历史激活记录")


@dataclass(frozen=True)
class Authority:
    """Trusted frame/receipt anchors and matching generation settings, held
    independently of plan records. Full-stage gate disclosure is separate.
    """
    timeline: activation_timeline.Authority
    settings_sha256: str
    plan_records_sha256: str | None = None
    disclose_full_gate: bool = False
    activation_records_sha256: str | None = None

    def __post_init__(self):
        if (type(self.timeline) is not activation_timeline.Authority or not _sha(self.settings_sha256)
                or (self.plan_records_sha256 is not None and not _sha(self.plan_records_sha256))
                or (self.activation_records_sha256 is not None and not _sha(self.activation_records_sha256))
                or type(self.disclose_full_gate) is not bool):
            raise ValueError("需要独立的激活回放与执行计划锚点")


def settings_fingerprint(settings):
    if not _typed(settings, Settings):
        raise ValueError("需要有序逐帧设置")
    return digest(["activation-plan/settings:1", [asdict(row) for row in settings]])


def plan_input_fingerprint(frame, settings):
    """For the trusted producer to capture at the planning boundary.

    Bind the complete verified View, catalog, exceptions and receipts, and
    the settings that the planner actually consumed (including all requests
    competing for the shared budget). A digest neither authenticates an
    archive nor proves that a plan ran. Never reconstruct an old anchor
    from the inputs supplied for a subsequent audit.
    """
    if type(frame) is not activation_timeline.Frame or type(settings) is not Settings:
        raise ValueError("需要历史编制当时的完整帧和执行设置")
    return digest(["activation-plan/observation-input:1", frame.fingerprint,
                   settings_fingerprint((settings,))])


def plan_records_fingerprint(records):
    if not _typed(records, PlanRecord):
        raise ValueError("需要原始历史计划记录元组")
    return digest(["activation-plan/observations:3", [asdict(row) for row in records]])


def _activation_payload(records):
    if type(records) is not tuple or any(type(r) not in (ActivationRecord, activation_timeline.Observation)
                                         for r in records):
        raise ValueError("需要有序的历史激活记录")
    # Include even legacy/out-of-scope entries in an independently pinned
    # archive. Their contents do not establish scope or origin.
    return [asdict(r) for r in records]


def activation_records_fingerprint(records):
    return digest(["activation-plan/activation-observations:1", _activation_payload(records)])


def _activation_archive(records, expected):
    if expected is None:
        return (), False
    try:
        # Compare only a detached canonical read, not mutable caller-owned
        # report dictionaries after checking the archive.
        payload = json.loads(canonical(_activation_payload(records)))
        if digest(["activation-plan/activation-observations:1", payload]) == expected:
            return tuple(ActivationRecord(row["event_id"], row["report"], tuple(row["scopes"]),
                                          PlanOrigin(**row["origin"]))
                         for row in payload if "origin" in row), False
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    return (), True


def _unknown(reason):
    return dict(status="UNKNOWN", reason=reason, initial=None, steps=(), first_required_gap=None,
                first_observed_omission=None, authorizes_dispatch=False)


def _project(frame, settings):
    full = rules.stage_full(frame.view, frame.catalog, exceptions=frame.exceptions, receipts=frame.receipts)
    if full["catalog_hash"] != settings.catalog_sha256:
        raise ValueError("时点目录与独立锚点不符")
    plan = check_plan.project(frame.view, frame.catalog, exceptions=frame.exceptions, receipts=frame.receipts,
                              expected_catalog_hash=settings.catalog_sha256, generation=settings.generation,
                              preferences=settings.preferences, triggered=settings.triggered, budget=settings.budget)
    actual = {check_plan.activation_key(full, row, generation=settings.generation)
              for row in full["activations"] if row["hard"] and row["applicability"] != "NOT_APPLICABLE"}
    actual_gaps = {((g["check_id"], g["scope"]), g["expected_input_hash"], g["reason"]) for g in full["gaps"]}
    gaps = {((g["target"].check_id, g["target"].scope), g["input_hash"], g["reason"])
            for g in plan["coverage_gaps"] if g["hard"]}
    if ((plan["upstream_status"], plan["upstream_gate"], plan["upstream_entry"]) !=
            (full["status"], full["gate"], full["entry"])
            or actual != {r["target"] for r in plan["obligations"]}
            or len(actual) != len(plan["obligations"]) or actual_gaps != gaps):
        raise ValueError("全量必检范围/证据与计划投影不一致")
    return full, plan


def _scope_records(records, events, authority):
    """Shared namespace projection for independently authenticated archives.

    Filter by origin and explicit scope before checking chain/overlap; keep
    archived fragments separate. A row/candidate never declares its scope.
    """
    indexed, outside = defaultdict(lambda: defaultdict(list)), set()
    allowed = set(authority.scopes)
    for record in records:
        origin = record.origin
        if origin is None or (origin.project_id, origin.domain) != (authority.project_id, authority.domain):
            continue
        visible = allowed.intersection(record.scopes)
        if not visible:
            continue
        if origin != events.get(record.event_id):
            outside.update(visible)
            continue
        for scope in visible:
            indexed[record.event_id][scope].append(record)
    return indexed, outside


def _activation_slice(report, scope):
    scoped = {field: report[field] for field in activation_timeline._BINDING if field in report}
    for field in activation_timeline._CHANNELS:
        values = report.get(field)
        if type(values) is list:
            # An unrelated or unassignable row cannot poison the selected
            # scope's comparison. If an expected scoped row is absent, the
            # real comparator still reports that absence.
            scoped[field] = [r for r in values if type(r) is dict and r.get("scope") == scope]
    return scoped


def _activation_step(step, event, before, after, scoped, allowed):
    if not scoped:
        return step
    states, deviations = {}, {d["scope"]: list(d["reasons"]) for d in step["deviations"]}
    actual = None
    for scope, records in sorted(scoped.items()):
        if len(records) != 1:
            states[scope] = "AMBIGUOUS_RECORD"
            continue
        if actual is None:
            actual = rules.committed(event, before.view, after.view, after.catalog,
                                     exceptions=after.exceptions, previous_rules=before.catalog,
                                     previous_exceptions=before.exceptions)
        scopes = {scope}
        expected = {field: activation_timeline._rows(actual, field, scopes)
                    for field in activation_timeline._CHANNELS}
        differences, states[scope] = activation_timeline._compare_record(
            _activation_slice(records[0].report, scope), actual, expected, scopes)
        if scope in differences:
            deviations.setdefault(scope, []).extend(differences[scope])
        if states[scope] == "WRONG_EVENT_BINDING":
            deviations.setdefault(scope, []).append(dict(reason="recorded_binding_mismatch", field="binding"))
    kinds = set(states.values())
    aggregate = next(iter(kinds)) if len(kinds) == 1 and states.keys() == allowed else "PARTIAL"
    return step | dict(observation=aggregate,
                       activation_observations=tuple(dict(scope=s, status=status) for s, status in states.items()),
                       deviations=tuple(dict(scope=s, reasons=tuple(r)) for s, r in sorted(deviations.items())))


def _history_diagnostics(outside):
    return tuple(dict(scope=s, status="RECORD_NOT_ON_AUTHORIZED_CHAIN") for s in sorted(outside))


def _activation_review(lifecycle, events, frames, scoped, outside, bad_archive, allowed):
    # The actual timeline and plan proof do not depend on the optional archive.
    if outside:
        lifecycle |= dict(activation_history_diagnostics=_history_diagnostics(outside))
    if bad_archive:
        return lifecycle | dict(activation_history_status="UNVERIFIED_ARCHIVE")
    if not scoped:
        return lifecycle
    steps, first = [], {}
    for step, event, before, after in zip(lifecycle["steps"], events, frames, frames[1:]):
        fragments = scoped.get(event.event_id, {})
        try:
            verified = _activation_step(step, event, before, after, fragments, allowed)
        except (KeyError, ValueError, TypeError, RecursionError):
            verified = step | dict(observation="UNVERIFIED_HISTORICAL_OBSERVATION",
                                   activation_observations=tuple(
                                       dict(scope=s, status="UNVERIFIED_HISTORICAL_OBSERVATION")
                                       for s in sorted(fragments)))
        steps.append(verified)
        for row in verified["deviations"]:
            first.setdefault(row["scope"], dict(sequence=step["sequence"], event_id=step["event_id"],
                                                revision=step["revision"], **row))
    return lifecycle | dict(steps=tuple(steps), first_deviations=tuple(first[k] for k in sorted(first)))


def _observation(scoped_records, frame, settings):
    evidence = {}
    current = (frame.view.facts.fingerprint, settings.catalog_sha256, frame.view.mode, settings.generation)
    input_sha256 = None
    for scope, fragments in scoped_records.items():
        if len(fragments) != 1:
            evidence[scope] = "AMBIGUOUS_RECORD", ()
            continue
        record = fragments[0]
        captured = record.snapshot_sha256, record.catalog_sha256, record.mode, record.generation
        if current != captured:
            evidence[scope] = "WRONG_FRAME_BINDING", ()
        elif record.input_sha256 is None:
            evidence[scope] = "UNVERIFIED_HISTORICAL_INPUTS", ()
        else:
            if input_sha256 is None:
                input_sha256 = plan_input_fingerprint(frame, settings)
            candidates = tuple(c for c in record.candidates if c.request.key[1] == scope)
            evidence[scope] = ((None, candidates) if record.input_sha256 == input_sha256
                               else ("WRONG_FRAME_BINDING", ()))
    return evidence


def _planned(row, expected, pending, excluded, stale):
    if row["state"] == "INACTIVE" and row["transition"] == "WITHDRAWN":
        return "WITHDRAWN", row["reason"]
    if row["state"] == "UNKNOWN":
        return "UNKNOWN_SCOPE", row["reason"]
    if row["state"] == "NOT_APPLICABLE":
        return "NOT_APPLICABLE", row["reason"]
    if expected is not None:
        return "SCHEDULABLE", expected.mode
    if row["state"] == "WAITING":
        return "WAITING_FOR_INPUTS", excluded or "waiting_for_inputs"
    if pending:
        return "MANUAL_PENDING", "manual_trigger_required"
    if excluded == "no_execution_preference":
        return "NOT_SELECTED", "no_current_execution_preference" if stale else excluded
    if excluded is None:
        return "UNACCOUNTED", "planner_decision_missing"
    return "NOT_SELECTED", excluded


def _observed(scope, expected, evidence):
    if scope not in evidence:
        return "UNOBSERVED"
    binding_error, found = evidence[scope]
    if binding_error is not None:
        return binding_error
    if not found:
        return "CANDIDATE_MISSING" if expected is not None else "NO_CANDIDATE_RECORDED"
    if len(found) != 1:
        return "AMBIGUOUS_RECORD"
    if expected is None:
        return "UNEXPECTED_CANDIDATE"
    return "MATCH" if found[0] == expected else "CANDIDATE_BINDING_MISMATCH"


def _point(step, frame, settings, records, authority, hard_seen):
    full, plan = _project(frame, settings)
    allowed = set(authority.timeline.scopes)
    scope_rows = {a["scope"]: a for a in full["activations"] if a["scope"] in allowed}
    stage_gaps = {g["scope"]: g["reason"] for g in full["gaps"] if g["scope"] in allowed}
    expected = {r.key[1]: Candidate(mode, r) for mode, field in (
        ("AUTO", "auto_candidates"), ("MANUAL", "manual_candidates")) for r in plan[field] if r.key[1] in allowed}
    pending = {r["target"].scope for r in plan["manual_pending"]}
    excludes = {r["target"].scope: r["reason"] for r in plan["exclusions"]}
    stale = {(key.check_id, key.scope) for key in plan["unmatched_preferences"]}
    evidence = _observation(records, frame, settings)

    rows, policy, missed = [], [], []
    for row in step["rows"]:
        scope = row["scope"]
        actual = scope_rows.get(scope)
        active = actual is not None and actual["applicability"] != "NOT_APPLICABLE"
        if active:
            hard_seen[scope] = actual["hard"]
        hard = hard_seen.get(scope)
        gap = stage_gaps.get(scope) if active and hard else None
        if active and (row["state"], row["check_id"], row["coverage_gap"]) != (
                actual["execution"], actual["check_id"], gap):
            raise ValueError("规则时序和当前检查计划不一致")
        coverage = (("COVERED" if gap is None else "FAILED" if gap == "receipt_fail" else "PENDING")
                    if active and hard else "NOT_REQUIRED" if active else "NOT_OBSERVED")
        choice = expected.get(scope)
        state, reason = _planned(row, choice, scope in pending, excludes.get(scope),
                                 (row["check_id"], scope) in stale)
        observation = _observed(scope, choice, evidence)
        if active and hard and coverage != "COVERED":
            finding = dict(scope=scope, check_id=row["check_id"])
            if state == "UNACCOUNTED" or (state == "NOT_SELECTED" and reason in (
                    "disabled", "no_execution_preference", "no_current_execution_preference")):
                policy.append(finding | dict(reason=reason))
            if choice is not None and observation == "CANDIDATE_MISSING":
                missed.append(finding | dict(reason=observation))
        rows.append(row | dict(hard=hard, coverage=coverage, plan_state=state, plan_reason=reason,
                               plan_observation=observation))

    # A record may name an authorized scope never observed in the timeline.
    # Keep it separate from a withdrawal conclusion or a required omission.
    shown = {r["scope"] for r in rows}
    without_activation = tuple(dict(scope=s, observation=error or "UNALIGNED_RECORDED_SCOPE")
                               for s, (error, candidates) in sorted(evidence.items())
                               if s not in shown and (error or candidates))
    return step | dict(rows=tuple(rows), generation=settings.generation,
                       stage_gate=full["gate"] if authority.disclose_full_gate else None,
                       required_plan_gaps=tuple(policy), observed_required_omissions=tuple(missed),
                       records_without_activation=without_activation)


def replay(log, frames, settings, *, authority, observed_activations=(), observed_plans=()):
    """Bind both projections to the same chain without acting on either.

    first_required_gap is a configuration gap in the recomputed projection;
    first_observed_omission requires an empty slot in a trusted plan export
    complete for that scope, bound to the independently verified exact inputs.
    A different request in that slot is a binding conflict, not a proven
    omission. Authenticate the whole archive, then judge each authorized
    event/scope export independently. Overlapping duplicates at an actual
    point are ambiguous. Off-chain records are reported separately by
    authorized scope: they belong to no selected point and neither corroborate
    nor invalidate its observation. Neither result proves actual queue delivery.
    Activation observations
    require their own independently pinned archive; bare legacy observations
    cannot corroborate or suppress either projection.
    """
    if type(authority) is not Authority or type(log) is not EventLog or not _typed(observed_plans, PlanRecord):
        raise ValueError("需要可信授权及可选历史计划记录")
    try:
        if settings_fingerprint(settings) != authority.settings_sha256:
            return _unknown("settings_binding_mismatch")
        if (observed_plans or authority.plan_records_sha256 is not None) and (
                plan_records_fingerprint(observed_plans) != authority.plan_records_sha256):
            return _unknown("record_binding_mismatch")
    except (ValueError, TypeError, RecursionError):
        return _unknown("invalid_plan_inputs")
    if (len(settings) != len(authority.timeline.frame_sha256)
            or any(a.generation >= b.generation for a, b in zip(settings, settings[1:]))):
        return _unknown("frame_settings_incomplete_or_generation_invalid")

    # Use one immutable readback for both replay and the archived event
    # origins. Never take origin digests from the incoming PlanRecord.
    try:
        history = EventLog.loads(log.dumps(), expected=authority.timeline.log_checkpoint)
    except (KeyError, ValueError, TypeError, RecursionError):
        return _unknown("event_chain_unverified")
    lifecycle = activation_timeline.replay(history, frames, authority=authority.timeline)
    if lifecycle["status"] != "REPLAYED":
        return _unknown(lifecycle["reason"])
    events = tuple(e for e in history.events if e.after.snapshot_kind == authority.timeline.domain)
    origins = {None: plan_origin(frames[0])}
    origins.update((event.event_id, _origin(event.after, event)) for event in events)
    records, outside = _scope_records(observed_plans, origins, authority.timeline)
    if outside:
        lifecycle |= dict(plan_history_diagnostics=_history_diagnostics(outside))
    activation, bad_archive = _activation_archive(observed_activations, authority.activation_records_sha256)
    scoped, unseen = _scope_records(activation, origins, authority.timeline)
    lifecycle = _activation_review(lifecycle, events, frames, scoped, unseen, bad_archive,
                                   set(authority.timeline.scopes))
    initial = lifecycle["initial"] | dict(event_id=None, sequence=0)
    points = (initial, *lifecycle["steps"])
    if len(points) != len(settings):
        return _unknown("plan_frame_count_mismatch")
    prior_hard, first_policy, first_missed, reports = {}, None, None, []
    try:
        for point, frame, setup in zip(points, frames, settings):
            result = _point(point, frame, setup, records.get(point["event_id"], {}), authority, prior_hard)
            reports.append(result)
            anchor = dict(sequence=point["sequence"], event_id=point["event_id"], revision=point["revision"])
            if first_policy is None and result["required_plan_gaps"]:
                first_policy = anchor | result["required_plan_gaps"][0]
            if first_missed is None and result["observed_required_omissions"]:
                first_missed = anchor | result["observed_required_omissions"][0]
    except (ValueError, TypeError, RecursionError):
        return _unknown("plan_replay_unavailable")
    return lifecycle | dict(initial=reports[0], steps=tuple(reports[1:]),
                            first_required_gap=first_policy, first_observed_omission=first_missed,
                            authorizes_dispatch=False, authorizes_cancellation=False, authorizes_release=False)
