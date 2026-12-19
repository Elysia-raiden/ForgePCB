"""Y04/Y07: explain an original receipt against an authorized committed path.

The trusted local caller pins the event chain, each observed frame and the
actual owning queue and visible job IDs. As with VerificationQueue, the
caller serializes access. No receipt is issued, copied into a newer revision,
or submitted to a queue. A compatible basis is not current verification.
"""
from dataclasses import asdict, dataclass
import json
import re

from . import evidence_delta, rule_inputs, rules
from .event_inputs import LogicalDesign, NativeReadback
from .events import EventLog
from .project import canonical, digest
from .receipts import CheckResult, assess_evidence
from .verification_queue import Request, VerificationQueue, from_activation


def _text(value):
    return type(value) is str and bool(value) and value == value.strip()


def _hex(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


@dataclass(frozen=True, repr=False)
class Frame:
    """A fixed observation at one committed point.

    runtime_epoch=None is reserved for a check without an epoch binding;
    a missing required observation must not be recorded as that value.
    """

    sequence: int
    data: LogicalDesign | NativeReadback
    catalog: tuple[rules.Rule, ...]
    catalog_sha256: str
    generation: int
    scene_ref: str
    mode: str | None = None
    exceptions: tuple[rules.ExceptionGrant, ...] = ()
    runtime_epoch: int | None = None

    def __post_init__(self):
        if (type(self.sequence) is not int or self.sequence < 0
                or type(self.generation) is not int or self.generation < 1 or not _text(self.scene_ref)
                or (self.runtime_epoch is not None
                    and (type(self.runtime_epoch) is not int or self.runtime_epoch < 1))
                or type(self.data) not in (LogicalDesign, NativeReadback)
                or (self.mode is not None if type(self.data) is LogicalDesign else not _text(self.mode))
                or type(self.catalog) is not tuple or any(type(r) is not rules.Rule for r in self.catalog)
                or type(self.exceptions) is not tuple or any(type(g) is not rules.ExceptionGrant for g in self.exceptions)
                or not _hex(self.catalog_sha256)):
            raise ValueError("需要规范化的已观察帧与独立目录摘要")

    def _fingerprint(self, view):
        return digest(["receipt-reuse-frame:1", self.sequence, asdict(view), self.generation,
                       self.scene_ref, self.runtime_epoch, self.catalog_sha256,
                       sorted(map(asdict, self.catalog), key=canonical),
                       sorted(map(asdict, self.exceptions), key=canonical)])

    @property
    def fingerprint(self):
        """For independently registered frame originals, not an acceptance API."""
        return self._fingerprint(rule_inputs.project(self.data, mode=self.mode))


@dataclass(frozen=True)
class Scope:
    rule_id: str
    scope: str
    object_id: str
    fragment_id: str

    def __post_init__(self):
        if not all(_text(v) for v in (self.rule_id, self.scope, self.object_id, self.fragment_id)):
            raise ValueError("需要确定的规则、作用域、对象与片段")


@dataclass(frozen=True, repr=False)
class Authority:
    project: str
    domain: str
    mode: str
    scope: Scope
    checker: str
    worker: VerificationQueue
    checkpoint: str
    frames: tuple[tuple[int, str], ...]
    visible_jobs: tuple[str, ...] = ()

    def __post_init__(self):
        if (not all(_text(v) for v in (self.project, self.mode, self.checker))
                or self.domain not in ("logical", "native") or type(self.scope) is not Scope
                or type(self.worker) is not VerificationQueue or not _hex(self.checkpoint)
                or type(self.frames) is not tuple or not self.frames
                or any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not int or row[0] < 0
                       or not _hex(row[1]) for row in self.frames)
                or tuple(sorted(set(seq for seq, _ in self.frames))) != tuple(seq for seq, _ in self.frames)
                or type(self.visible_jobs) is not tuple or any(not _hex(job) for job in self.visible_jobs)
                or len(self.visible_jobs) != len(set(self.visible_jobs))):
            raise ValueError("需要拥有队列的可信调用方及明确的帧和作业读取授权")


@dataclass(frozen=True)
class _Observed:
    frame: Frame
    view: rules.View
    request: Request | None


def _scoped(frame, auth):
    if type(frame.data) is LogicalDesign:
        return (frame.data.project_id, "logical", frame.data.stackup.scope.mode) == (
            auth.project, auth.domain, auth.mode)
    return (frame.data.expected.project_id, "native", frame.mode) == (auth.project, auth.domain, auth.mode)


def _frame(frames, sequence, auth):
    pin = dict(auth.frames).get(sequence)
    if pin is None:
        return None
    matches = []
    for frame in frames:
        if frame.sequence != sequence:
            continue
        try:
            if not _scoped(frame, auth):
                continue
            view = rule_inputs.project(frame.data, mode=frame.mode)
            if frame._fingerprint(view) != pin:
                continue
            compiled = rules.precheck(view, frame.catalog, exceptions=frame.exceptions)
            if compiled["catalog_hash"] != frame.catalog_sha256:
                continue
            target = auth.scope
            selected = [r for r in compiled["activations"] if
                        (r["rule_id"], r["scope"], r["object_id"], r["fragment_id"]) ==
                        (target.rule_id, target.scope, target.object_id, target.fragment_id)
                        and r["hard"] and r["applicability"] == "APPLICABLE" and r["execution"] == "READY"]
            request = (from_activation(view.facts, frame.generation, compiled, selected[0],
                                       owner=auth.checker, priority=0, budget_micros=0, estimate_micros=None)
                       if len(selected) == 1 else None)
            matches.append(_Observed(frame, view, request))
        except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
            continue
    return matches[0] if len(matches) == 1 else None


def _receipt(auth, observed, job_id, *, current=False):
    """Read the original from the real, exact owning job; no queue writes."""
    if job_id not in auth.visible_jobs or observed is None or observed.request is None:
        return None, None, "receipt_unverified"
    worker = auth.worker
    try:
        job = worker.get(job_id)
    except KeyError:
        return None, None, "receipt_unverified"
    actual, expected = job.request, observed.request
    if (actual.binding != expected.binding or actual.input_hash != expected.input_hash
            or actual.owner != auth.checker or actual.runtime_epoch != observed.frame.runtime_epoch
            or actual.applicability != "APPLICABLE" or actual.missing or actual.runtime_gaps):
        return None, None, "receipt_unverified"
    if current and worker.latest(actual.key) != job:
        return None, None, "receipt_unverified"
    if job.state != "DONE":
        # An explicitly permitted archived attempt is not an accepted origin.
        if any(item[0] == job_id for item in worker.archive):
            return None, None, "late_or_unaccepted"
        return None, None, "receipt_unverified"
    # Queue offers no public raw-original accessor. Read only the approved
    # exact job, never its receipt timeline, unrelated findings or counts.
    receipt = worker._receipts.get(job_id)
    if type(receipt) is not CheckResult:
        return None, None, "receipt_unverified"
    checked = assess_evidence(receipt, revision=observed.view.facts.revision,
                              key=expected.key, input_hash=expected.input_hash)
    if checked.effective_verdict not in ("PASS", "FAIL"):
        return None, None, "receipt_unverified"
    return receipt, dict(verdict=checked.effective_verdict, coverage=checked.coverage), None


def _current(auth, last, job_id):
    if job_id not in auth.visible_jobs:
        return None, None
    worker = auth.worker
    try:
        if (last is None or worker._events.checkpoint != auth.checkpoint
                or len(worker._events.events) != last.frame.sequence
                or worker.snapshot != last.view.facts or worker.generation != last.frame.generation
                or worker._scene_ref != last.frame.scene_ref):
            return None, None
    except (KeyError, ValueError, TypeError, RecursionError):
        return None, None
    result, display, _ = _receipt(auth, last, job_id, current=True)
    return result, display


def _previous_report(doc, event, old, new, receipt, current):
    prefix = doc | {"events": doc["events"][:event.sequence]}
    log = EventLog.loads(canonical(prefix), expected=digest(prefix))
    a, b = old.frame, new.frame
    return evidence_delta.explain(log, event, a.data, b.data, b.catalog,
                                  expected_checkpoint=log.checkpoint, previous_catalog_hash=a.catalog_sha256,
                                  current_catalog_hash=b.catalog_sha256, mode=b.mode, previous_mode=a.mode,
                                  exceptions=b.exceptions, previous_catalog=a.catalog,
                                  previous_exceptions=a.exceptions,
                                  prior_receipts=(receipt,) if receipt is not None else (),
                                  current_receipts=(current,) if current is not None else ())


def _transition(delta, old, new, scope):
    row = next((r for r in delta["scopes"] if r["scope"] == scope), None)
    if new.frame.generation <= old.frame.generation:
        return "UNKNOWN", "frame_generation_unverified"
    if new.frame.scene_ref != old.frame.scene_ref:
        return "RECHECK", "observation_scene_changed"
    if new.frame.generation > old.frame.generation + 1:
        return "RECHECK", "generation_fenced"
    if new.frame.runtime_epoch != old.frame.runtime_epoch:
        return "RECHECK", "runtime_epoch_changed"
    if row is None:
        return "UNKNOWN", "scope_unverified"
    reasons = row["reasons"]
    if "scope_observation_unknown" in reasons or "dependency_coverage_unknown" in reasons:
        return "UNKNOWN", "scope_observation_unknown"
    if row["disposition"] == "WITHDRAWN":
        return "RECHECK", "scope_withdrawn"
    if new.request is None:
        return "UNKNOWN", "scope_not_ready"
    for reason in ("rule_catalog_changed", "applied_exception_changed"):
        if reason in reasons:
            return "RECHECK", reason
    if not row["unchanged_input"] or new.request.key != old.request.key:
        return "RECHECK", "rule_input_changed"
    if "scope_reconsidered" in reasons or "observed_dependency_changed" in reasons:
        return "RECHECK", "dependency_reconsidered"
    return "BASIS_UNCHANGED", "same_observed_rule_input"


def explain(log, frames, *, authority: Authority, source_job: str, current_job: str | None = None):
    """Locate the first unsupported use of the specified original.

    A current exact FAIL/PASS is independently shown even when the historical
    path is incomplete. No upstream global gate, receipt count, raw receipt,
    digest, or hidden dependency is part of this projection.
    """
    if (type(log) is not EventLog or type(authority) is not Authority or not _hex(source_job)
            or (current_job is not None and not _hex(current_job))
            or type(frames) is not tuple or any(type(f) is not Frame for f in frames)):
        raise ValueError("需要真实提交及已授权的固定帧与目标作业")
    empty = dict(status="UNKNOWN", reason="receipt_unverified", first_recheck=None, first_gap=None,
                 steps=(), original=None, current=None, authorizes_action=False)
    if source_job not in authority.visible_jobs and current_job not in authority.visible_jobs:
        return empty
    first, last = authority.frames[0][0], authority.frames[-1][0]
    final_frame = _frame(frames, last, authority)
    current, visible_current = _current(authority, final_frame, current_job)
    empty |= dict(current=visible_current)
    if source_job not in authority.visible_jobs:
        return empty
    try:
        payload = log.dumps()
    except ValueError:
        # EventLog refuses to serialize after an observed sequence gap.
        return empty | dict(reason="history_gap")
    try:
        verified = EventLog.loads(payload, expected=authority.checkpoint)
        doc = json.loads(payload)
        if last != len(verified.events):
            return empty | dict(reason="history_unverified")
        start = _frame(frames, first, authority)
        initial = (EventLog.loads(canonical(doc | {"events": []}),
                                  expected=digest(doc | {"events": []})).head(authority.domain) if first == 0
                   else verified.events[first - 1].after)
        if start is None or start.view.facts != initial:
            return empty | dict(reason="frame_unverified", first_gap=first)
        receipt, display, issue = _receipt(authority, start, source_job)
        if receipt is None:
            return empty | dict(reason=issue)
        result = empty | dict(original=display)
        steps, recheck, gap = [], None, None
        old = start
        for event in verified.events[first:last]:
            if event.after.snapshot_kind != authority.domain:
                gap = "history_outside_domain"
                break
            new = final_frame if event.sequence == last else _frame(frames, event.sequence, authority)
            if new is None or (old.view.facts, new.view.facts) != (event.before, event.after):
                gap = "frame_unverified"
                break
            try:
                delta = _previous_report(doc, event, old, new, receipt if old is start else None,
                                         current if new is final_frame else None)
                state, reason = _transition(delta, old, new, authority.scope.scope)
            except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
                gap = "rule_transition_unverified"
                break
            # This pair may have no new change without repairing the
            # original's earlier invalidation. Keep the two axes separate.
            steps.append(dict(sequence=event.sequence, state=state, reason=reason,
                              original_basis="RECHECK" if recheck is not None else state))
            if state == "UNKNOWN":
                gap = reason
                break
            if state == "RECHECK" and recheck is None:
                recheck = dict(sequence=event.sequence, reason=reason)
            old = new
        result |= dict(steps=tuple(steps), first_recheck=recheck)
        if gap is not None:
            # Do not disclose the identity of an event in another axis.
            result |= dict(first_gap=None if gap == "history_outside_domain" else event.sequence, reason=gap)
        if recheck is not None:
            return result | dict(status="RECHECK", reason=recheck["reason"])
        if gap is not None:
            return result
        if first == last:
            return result | dict(status="ORIGINAL_FRAME", reason="no_requested_transition")
        queue = authority.worker
        original = queue._admitted.get(source_job)
        if (original is None or final_frame is None or final_frame.request is None
                or queue._events.checkpoint != authority.checkpoint
                or queue.generation != final_frame.frame.generation
                or queue._scene_ref != final_frame.frame.scene_ref):
            return result | dict(reason="reference_unverified")
        # EventLog.reference checks its *existing* accepted decision and
        # full dependency history without creating or recording a reference.
        checked = queue._events.reference(original, final_frame.request.binding,
                                          applicable=True, cancelled=False)
        if checked.state != "REFERENCE":
            return result | dict(reason="reference_unverified")
        return result | dict(status="REUSABLE_BASIS", reason="unchanged_verified_dependencies")
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        return empty | dict(reason="history_unverified")
