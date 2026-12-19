"""Verify the earliest cut of disagreement on an independently admitted chain.

This is a read-only single-domain proof, not a recovery action or acceptance.
The controller must already be permitted to read the exact log, rule timeline,
original observations and signed-receipt archive it pins. No files are opened,
no receipts are signed, and a new recomputation does not fill a missing report.
"""
from dataclasses import dataclass, replace
import json
import re

from . import coverage_replay as coverage, rule_inputs, rules
from .event_inputs import LogicalDesign, NativeReadback
from .events import EventLog
from .project import canonical, digest
from .transaction_inputs import input_digest


def _number(value):
    return type(value) is int and value >= 0


def _sha(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value) is not None


def _typed(rows, kind):
    return type(rows) is tuple and all(type(row) is kind for row in rows)


@dataclass(frozen=True)
class Cut:
    """An independently retained evidence cut for one committed version.

    Point.tick is when the context began to apply; through_tick is when this
    version was actually checked. A later arrival cannot rewrite this cut.
    """
    sequence: int
    through_tick: int
    input_sha256: str
    incremental_sha256: str | None = None

    def __post_init__(self):
        if (not _number(self.sequence) or not _number(self.through_tick) or not _sha(self.input_sha256)
                or (self.incremental_sha256 is not None and not _sha(self.incremental_sha256))
                or (self.sequence == 0 and self.incremental_sha256 is not None)):
            raise ValueError("需要独立固定的提交、验证时点以及原始输入和增量摘要")


@dataclass(frozen=True, repr=False)
class Authority:
    """Present full read scope for this exact single-domain proof package."""
    replay: coverage.Authority
    cuts: tuple[Cut, ...]

    def __post_init__(self):
        if (type(self.replay) is not coverage.Authority or not _typed(self.cuts, Cut) or not self.cuts
                or any(c.sequence != seq for seq, c in enumerate(self.cuts))):
            raise ValueError("需要真实授权的完整提交清单与逐版时点")


@dataclass(frozen=True, repr=False)
class Observed:
    sequence: int
    original: LogicalDesign | NativeReadback
    incremental: dict | None = None

    def __post_init__(self):
        if not _number(self.sequence) or type(self.original) not in (LogicalDesign, NativeReadback):
            raise ValueError("需要原生或逻辑完整原始输入")


def incremental_fingerprint(report):
    """Pin original incremental evidence at the trusted control side."""
    if type(report) is not dict:
        raise ValueError("需要实际增量原件")
    return digest(["verification-frontier/incremental:1", report])


def _stage_location(row):
    if row is None:
        return {}
    return {field: row[field] for field in ("object_id", "check_id", "scope")
            if type(row.get(field)) is str and row[field]}


def _detail(reason, *, row=None, field=None):
    result = dict(reason=reason) | _stage_location(row)
    return result if field is None else result | dict(field=field)


def _rule_gaps(full, receipts):
    known = tuple(_detail(issue["reason"], row=issue) for issue in full["issues"]
                  if issue["blocking"]) + tuple(
        _detail(gap["reason"], row=gap) for gap in full["gaps"])
    # Preserve a separately proved valid FAIL when another current original
    # also makes this check ambiguous. Reuse the actual receipt assessment.
    supplement = tuple(_detail("receipt_fail", row=row | dict(check_id=row["check"][0], scope=row["check"][1]))
                       for row in coverage._hard_checks(full, receipts)
                       if row["current_confirmed_failure"] and row["coverage_reason"] != "receipt_fail")
    return known + supplement


def _incremental_binding(expected, actual):
    # A pin proves which original was retained, not that it belongs to this cut.
    # COMMITTED has no separate domain field: its snapshot hash covers project,
    # domain and revision, and the event ID binds both snapshots and the parent.
    # Bind the current rule context as well before attributing any omission.
    notes = []
    for field in ("entry", "project_id", "revision", "snapshot_hash", "event_id",
                  "mode", "compiler_version", "catalog_hash"):
        supplied = actual.get(field)
        valid = (_sha(supplied) if field in ("snapshot_hash", "event_id", "catalog_hash")
                 else type(supplied) is str and bool(supplied.strip()))
        if not valid:
            notes.append(_detail("incremental_binding_unverified", field=field))
        elif supplied != expected[field]:
            notes.append(_detail("incremental_binding_mismatch", field=field))
    return tuple(notes)


def _inc_gaps(full, before, expected, actual, event):
    # Full verification already reconciles compiled activations. The
    # independently rerun COMMITTED producer additionally establishes
    # reconsider/withdrawal/invalidation and the event effect metadata.
    locations = {row["scope"]: row for row in (*before["activations"], *expected["activations"])}
    notes = tuple(_detail(row["reason"], row=locations.get(row.get("scope")), field=row.get("field"))
                  for row in full["drift"])
    if expected.keys() != actual.keys():
        notes += (_detail("incremental_fields_mismatch"),)
    for field in ("reconsider", "withdrawn", "invalidated"):
        want = {row["scope"]: row for row in expected[field]}
        supplied = actual.get(field)
        if not isinstance(supplied, (list, tuple)) or any(
                type(row) is not dict or type(row.get("scope")) is not str for row in supplied):
            notes += (_detail("incremental_members_unreadable", field=field),)
            continue
        have = {row["scope"]: row for row in supplied}
        if len(have) != len(supplied):
            notes += (_detail("incremental_duplicate_members", field=field),)
        for key in sorted(want.keys() | have.keys()):
            if canonical(want.get(key)) != canonical(have.get(key)):
                notes += (_detail("incremental_member_mismatch", row=locations.get(key), field=field),)
    for field in ("observe_ids", "changed_ids", "full_recheck", "rule_changes", "exception_changes"):
        wanted, supplied = expected[field], actual.get(field)
        if canonical(wanted) == canonical(supplied):
            continue
        notes += (_detail("incremental_effect_mismatch", field=field),)
        if field not in ("observe_ids", "changed_ids") or type(supplied) is not list or any(
                type(key) is not str or not key.strip() for key in supplied):
            continue
        supplied_ids = set(supplied)
        if len(supplied_ids) != len(supplied):
            continue  # Not a canonical membership list: only the field can be diagnosed.
        # The independently admitted event spans both snapshots, including
        # retired objects. The genuine COMMITTED producer establishes required
        # membership; for observe_ids that can mean a conservative full
        # recheck, not a proven dependency edge. Never return archive labels.
        facts = event.before.index().keys() | event.after.index().keys()
        notes += tuple(_detail("incremental_effect_object_missing", row={"object_id": key}, field=field)
                       for key in wanted if key in facts and key not in supplied_ids)
    return notes


def _mode(point):
    return point.source.view.mode if point.source.view.facts.snapshot_kind == "native" else None


def _checked_full(data, point, receipts, incremental=None):
    s = point.source
    return rule_inputs.stage_full(data, s.catalog, mode=_mode(point), exceptions=s.exceptions,
                                  receipts=receipts, incremental=incremental)


def _version(point):
    return dict(sequence=point.event_sequence, revision=point.source.view.facts.revision)


def _first(point, state, reason, *, notes=(), full=None, receipts=()):
    return dict(state=state, reason=reason, **_version(point), diagnostics=notes,
                full_gate=None if full is None else full["gate"],
                full_diagnostics=() if full is None else _rule_gaps(full, receipts))


_INVALID = (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError, TypeError, ValueError)


def _chain(log, points, history, authority):
    # Never hash/replay a mixed-domain bundle under a single-domain read.
    if type(log) is not EventLog or not _typed(points, coverage.Point):
        return False
    domain = authority.replay.domain
    for other in rules.DOMAINS:
        if other == domain:
            continue
        try:
            log.head(other)
        except KeyError:
            continue
        return False
    if any(event.after.snapshot_kind != domain for event in log.events):
        return False
    if (len(points) != len(authority.cuts) or len(points) != len(log.events)+1
            or any(point.event_sequence != i for i, point in enumerate(points))):
        return False
    if any(cut.through_tick < point.tick or
           (i+1 < len(points) and cut.through_tick >= points[i+1].tick)
           for i, (point, cut) in enumerate(zip(points, authority.cuts))):
        return False
    coverage._verify(log, points, history, authority.replay)
    return True


def audit(log, points, observations, history, *, authority: Authority | None):
    """Return a contiguous proven frontier and the first stop, not a latest summary.

    Baseline full evidence is shown separately; only an actual commit can be
    proved both ways. Completeness requires both rules say the same thing and
    actual staged gates ready (or explicitly no applicable hard checks).
    """
    initial = dict(status="UNKNOWN", reason="scope_unverified", baseline=None, frontier=None, first_stop=None,
                   authorizes_dispatch=False, authorizes_release=False)
    if type(authority) is not Authority:
        return initial
    try:
        if not _typed(observations, Observed) or not _chain(log, points, history, authority):
            return initial | dict(reason="history_unverified")
        observed = {}
        for record in observations:
            if record.sequence >= len(points):
                continue  # not an authorized read cut
            observed.setdefault(record.sequence, []).append(record)
        genesis = points[0].source.view.facts
        prefix = EventLog(genesis)
        events = log.events
    except _INVALID:
        return initial | dict(reason="history_unverified")

    baseline = frontier = stop = previous = None
    maps, ticks, allowed = [], [], set()
    for point, cut in zip(points, authority.cuts):
        rows = observed.get(cut.sequence, ())
        if len(rows) != 1:
            stop = _first(point, "UNKNOWN", "observation_missing" if not rows else "observation_ambiguous")
            break
        row, = rows
        try:
            # Like full and incremental verification, reconstruct the view
            # from the rule catalog pinned for this cut (case subjects are opt-in).
            if (input_digest(row.original) != cut.input_sha256
                    or rule_inputs.project(row.original, mode=_mode(point), rules=point.source.catalog)
                    != point.source.view):
                raise ValueError("unverified current input")
            current = coverage._activations(point.source)
            maps.append(current)
            ticks.append(point.tick)
            allowed.update(coverage._scope_key(target) for target in current)
            admitted_history = coverage._history_in_scope(history, allowed, cut.through_tick)
            accepted = coverage._accepted_keys(admitted_history, ticks, maps, points)
            receipts, _ = coverage._visible(replace(point, tick=cut.through_tick), current, accepted)
            full = _checked_full(row.original, point, receipts)
        except _INVALID:
            stop = _first(point, "UNKNOWN", "stage_evidence_unverified")
            break

        if cut.sequence == 0:
            baseline = _version(point) | dict(full_gate=full["gate"])
        else:
            # Even a correct recomputation never stands in for an actual
            # admitted historical incremental report for this version.
            if row.incremental is None or cut.incremental_sha256 is None:
                stop = _first(point, "UNKNOWN", "incremental_evidence_missing", full=full, receipts=receipts)
                break
            try:
                frozen = json.loads(canonical(row.incremental))
                if incremental_fingerprint(frozen) != cut.incremental_sha256:
                    raise ValueError("unverified incremental")
                event = events[cut.sequence - 1]
                prefix.append(event)
                old = points[cut.sequence - 1]
                expected = rule_inputs.committed(
                    prefix, event, previous, row.original, point.source.catalog, mode=_mode(point),
                    previous_mode=_mode(old), exceptions=point.source.exceptions,
                    previous_rules=old.source.catalog, previous_exceptions=old.source.exceptions)
                binding = _incremental_binding(expected, frozen)
                if binding:
                    mismatch = any(note["reason"] == "incremental_binding_mismatch" for note in binding)
                    stop = _first(point, "DIFFERENT" if mismatch else "UNKNOWN",
                                  "incremental_binding_mismatch" if mismatch else "incremental_binding_unverified",
                                  notes=binding, full=full, receipts=receipts)
                    break
                exact = _checked_full(row.original, point, receipts, incremental=frozen)
                before = rule_inputs.precheck(previous, old.source.catalog, mode=_mode(old),
                                              exceptions=old.source.exceptions)
                diffs = _inc_gaps(exact, before, expected, frozen, event)
                if diffs:
                    stop = _first(point, "DIFFERENT", "full_incremental_disagree", notes=diffs, full=full, receipts=receipts)
                    break
            except _INVALID:
                stop = _first(point, "UNKNOWN", "incremental_evidence_unverified", full=full, receipts=receipts)
                break

        if full["gate"] not in ("READY", "NOT_REQUESTED"):
            state = ("BLOCKED" if full["status"] == "FAIL"
                     or any(row["reason"] == "receipt_fail" for row in _rule_gaps(full, receipts)) else "UNKNOWN")
            stop = _first(point, state, "full_gate_not_ready", full=full, receipts=receipts)
            break
        if cut.sequence:
            frontier = _version(point) | dict(full_gate=full["gate"])
        previous = row.original

    try:
        if log.checkpoint != authority.replay.checkpoint:
            return initial | dict(reason="history_unverified")
    except _INVALID:
        return initial | dict(reason="history_unverified")
    status = "HOLD" if stop is not None else "VERIFIED" if frontier is not None else "BASELINE_ONLY"
    return initial | dict(status=status, reason=None, baseline=baseline, frontier=frontier, first_stop=stop)
