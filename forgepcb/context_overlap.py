"""Read-only audit of actual R10c preflights, not dispatch or accounting.

A trusted controller supplies an independently pinned archive and the *current*
permission to audit each occurrence, including the historical request's selected
facts and policy metadata (even where pagination concealed them). A permit to
inspect today's fact is not by itself permission to inspect an old page. The
provider must only open the authorized capture, never hand this API a whole
archive to filter. Digests seal data but do not authenticate the controller.

Wire bytes mean the exact UTF-8 JSON produced by R10c. Repeated row bytes are
an overlap of those wire representations, not a prediction of how small a new
valid request would be. This module neither measures model tokens nor proves a
send, reservation, charge, or saving. The controller serializes policy/archive
publication when an atomic read is required; the final check is not a lock.
"""
from dataclasses import asdict, dataclass
from typing import Callable
import json

from . import context_budget as budget
from .context_calls import manifest
from .project import canonical, digest
from .source_checks import Source


@dataclass(frozen=True)
class Meter:
    """Attested historical model meter identity, implementation and wrapper basis."""
    identity: str
    revision: str
    basis: str


@dataclass(frozen=True)
class Capture:
    """A single archived evaluation, including its original cursor (not next_cursor)."""
    key: str
    request: budget.Request
    grant: budget.Grant
    fragments: tuple[budget.Fragment, ...]
    assessment: budget.Assessment
    purpose: str
    limit: int = 5
    cursor: tuple[str, int] | None = None
    meter: Meter | None = None

    def fingerprint(self):
        """Control-side pin, to be taken from authorized archive at ingestion."""
        return digest([self.key, asdict(self.request), asdict(self.grant), manifest(self.fragments),
                       asdict(self.assessment), self.purpose, self.limit, self.cursor,
                       asdict(self.meter) if self.meter is not None else None])


@dataclass(frozen=True)
class Origin:
    fact: str
    artifact: str  # Independent stable artifact identity, not Source.reference or a path guess.
    source: Source


@dataclass(frozen=True)
class Selection:
    """Independent archive index: full archived R10c policy and selected IDs."""
    selected_facts: tuple[str, ...]
    policy_objects: tuple[str, ...]
    policy_facts: tuple[str, ...]
    policy_classifications: tuple[str, ...]


@dataclass(frozen=True)
class Permit:
    """Present right to audit one pinned occurrence and its audit metadata.

    `order` is the independently observed evaluation order, not user input
    order. `epoch` distinguishes grants including revocation/re-issuance.
    `origins` pins each selected fact; `facts/objects/classifications` bound the
    full policy and data that may be examined in the capture. `selection` is
    independently pinned from the archive, NOT narrowed with current rights.
    An old page is not opened if any of its required rights were withdrawn.
    """
    key: str
    pin: str
    order: int
    epoch: str
    scope: budget.Scope
    target: budget.Target
    purpose: str
    objects: tuple[str, ...]
    facts: tuple[str, ...]
    classifications: tuple[str, ...]
    origins: tuple[Origin, ...]
    selection: Selection


@dataclass(frozen=True)
class Authority:
    project: str
    reader: str
    permits: tuple[Permit, ...]


@dataclass(frozen=True)
class Query:
    project: str
    reader: str
    evaluations: tuple[str, ...]


@dataclass(frozen=True)
class Page:
    evaluation: str
    preflight_wire_bytes: int


@dataclass(frozen=True)
class Fact:
    evaluation: str
    fact: str
    disposition: str  # FIRST_OBSERVED / REPEATED / REREAD / UNKNOWN
    wire_row_bytes: int
    prior: str | None = None
    reasons: tuple[str, ...] = ()
    comparable_row_delta: int | None = None  # Current minus prior JSON row bytes, not saved bytes.
    repeated_row_bytes: int | None = None


@dataclass(frozen=True)
class Report:
    status: str  # OBSERVED / INCOMPLETE / UNAVAILABLE
    pages: tuple[Page, ...] = ()
    facts: tuple[Fact, ...] = ()
    transfer_and_charge: str = "NOT_VERIFIED"


def _set(values, empty=False):
    return budget._set(values, empty=empty)


def _valid_permit(p, project):
    try:
        if (type(p) is not Permit or not budget._hex(p.pin) or not budget._number(p.order, 1)
                or type(p.scope) is not budget.Scope or p.scope.project != project
                or type(p.target) is not budget.Target or type(p.origins) is not tuple
                or type(p.selection) is not Selection):
            return False
        budget._label(p.key, p.epoch, p.purpose)
        selection = p.selection
        asked = _set(selection.selected_facts)
        if (not asked <= _set(selection.policy_facts) <= _set(p.facts)
                or not _set(selection.policy_objects) <= _set(p.objects)
                or not _set(selection.policy_classifications) <= _set(p.classifications)
                <= set(budget.SENSITIVITY)):
            return False
        seen = set()
        for origin in p.origins:
            if type(origin) is not Origin or type(origin.source) is not Source:
                return False
            budget._label(origin.fact, origin.artifact)
            if origin.fact not in asked or origin.fact in seen:
                return False
            seen.add(origin.fact)
        return seen == asked
    except (TypeError, ValueError):
        return False


def _authority(query, current):
    try:
        state = current()
        if (type(state) is not Authority or state.project != query.project
                or state.reader != query.reader or type(state.permits) is not tuple
                or type(state.project) is not str or type(state.reader) is not str):
            return {}
        keys = set(query.evaluations)
        selected, collisions = {}, set()
        for p in state.permits:
            if (type(p) is Permit and type(p.key) is str and p.key in keys
                    and _valid_permit(p, query.project)):
                if p.key in selected:
                    collisions.add(p.key)
                selected[p.key] = p
        return {key: p for key, p in selected.items() if key not in collisions}
    except Exception:
        return {}


def _scope(p, capture):
    """Require the exact archival metadata that the controller allowed us to load.

    This guard intentionally precedes hashing contents, parsing the payload,
    and the replay. Do not fall back to reduced facts within an old page; even
    a page header or old cursor may describe the then-requested selection.
    """
    if (type(capture) is not Capture or type(capture.key) is not str or capture.key != p.key
            or type(capture.purpose) is not str or capture.purpose != p.purpose
            or type(capture.request) is not budget.Request or type(capture.grant) is not budget.Grant
            or type(capture.fragments) is not tuple or type(capture.assessment) is not budget.Assessment):
        return None
    req, grant = capture.request, capture.grant
    if (type(req.scope) is not budget.Scope or type(grant.scope) is not budget.Scope
            or type(req.target) is not budget.Target or type(grant.target) is not budget.Target
            or req.scope != p.scope or grant.scope != p.scope or req.target != p.target or grant.target != p.target
            or capture.assessment.admitted is not True):
        return None
    selected = p.selection
    asked, objects = _set(req.facts), _set(req.objects)
    classes = _set(grant.classifications)
    if (asked != _set(selected.selected_facts) or _set(grant.facts) != _set(selected.policy_facts)
            or not objects <= _set(grant.objects) == _set(selected.policy_objects)
            or classes != _set(selected.policy_classifications)
            or not _set(req.required, empty=True) <= asked):
        return None
    origins = {o.fact: o for o in p.origins if o.fact in asked}
    if origins.keys() != asked:
        return None
    indexed = {}
    for f in capture.fragments:
        if (type(f) is not budget.Fragment or type(f.fact_id) is not str
                or f.fact_id not in asked or f.fact_id in indexed
                or type(f.scope) is not budget.Scope or f.scope != p.scope
                or not _set(f.objects) <= objects or type(f.classification) is not str
                or f.classification not in classes or type(f.source) is not Source
                or f.source != origins[f.fact_id].source):
            return None
        indexed[f.fact_id] = f
    return (origins, indexed) if indexed.keys() == asked else None


@dataclass(frozen=True)
class _Row:
    permit: Permit
    origin: Origin
    locator: str
    audience: frozenset[str]
    subjects: frozenset[str]
    evidence: tuple
    meter: Meter | None
    metered: bool
    wire: bytes

    @property
    def meter_known(self):
        return not self.metered or self.meter is not None


def _verified(p, capture):
    bound = _scope(p, capture)
    if bound is None:
        return None
    origins, indexed = bound
    req, recorded = capture.request, capture.assessment
    metered = p.target.channel in budget.MODEL
    if metered:
        if not budget._number(recorded.input_tokens, 1):
            return None
        if capture.meter is not None:
            if type(capture.meter) is not Meter:
                return None
            budget._label(capture.meter.identity, capture.meter.revision, capture.meter.basis)
    elif capture.meter is not None or recorded.input_tokens is not None:
        return None
    if capture.fingerprint() != p.pin:
        return None
    # Historical meter result is pinned with the byte-identical page. Reuse
    # it only for deterministic preflight replay, never as a new measurement.
    replay = budget.assess(req, capture.grant, capture.fragments,
                           limit=capture.limit, cursor=capture.cursor,
                           token_count=(lambda _, wire: recorded.input_tokens
                                        if wire == recorded.payload else None) if metered else None)
    if (not replay.admitted or replay != recorded
            or canonical(asdict(replay)) != canonical(asdict(recorded))):
        return None
    body = json.loads(replay.payload)
    selected = body["fragments"]
    if p.target.role == "api":
        # R10c external queries strip per-row identity. A multi-fact page
        # cannot be safely mapped by text (identical text may be different facts).
        if len(indexed) != 1 or len(selected) != 1:
            return None
        keys = tuple(indexed)
    else:
        keys = tuple(row["id"] for row in selected)
    if len(set(keys)) != len(keys) or not set(keys) <= indexed.keys():
        return None
    audience = frozenset(req.objects)
    def row_fact(key, wire):
        f = indexed[key]
        return _Row(p, origins[key], f.locator, audience, frozenset(f.objects),
                    (f.kind, f.coverage, f.verdict, f.severity, f.margin, f.unit, f.classification),
                    capture.meter, metered, canonical(wire).encode("utf-8"))

    rows = tuple(row_fact(k, row) for k, row in zip(keys, selected))
    return Page(p.key, len(replay.payload.encode("utf-8"))), rows


def _reasons(old, row):
    reasons = []
    a, b = old.permit, row.permit
    if (a.scope.revision, a.scope.fingerprint, a.scope.binding_hash) != (
            b.scope.revision, b.scope.fingerprint, b.scope.binding_hash):
        reasons.append("version_changed")
    if (a.scope.selector != b.scope.selector or old.audience != row.audience
            or old.subjects != row.subjects):
        reasons.append("scope_changed")
    if a.purpose != b.purpose:
        reasons.append("purpose_changed")
    if a.target != b.target:
        reasons.append("target_changed")
    if old.origin != row.origin or old.locator != row.locator:
        reasons.append("source_changed")
    if old.wire != row.wire or old.evidence != row.evidence:
        reasons.append("row_changed")
    if not (old.meter_known and row.meter_known):
        reasons.append("meter_unknown")
    elif (old.metered, old.meter) != (row.metered, row.meter):
        reasons.append("meter_changed")
    return tuple(reasons)


def _findings(pages):
    history = {}
    for _, rows in pages:
        for row in rows:
            ident, size = row.origin.fact, len(row.wire)
            prior_rows = history.setdefault(ident, [])
            if not prior_rows:
                yield Fact(row.permit.key, ident, "FIRST_OBSERVED", size)
            else:
                # Prefer an exact earlier occurrence over a more recent
                # incompatible reading. Neither result is a reuse license.
                old = next((v for v in reversed(prior_rows) if not _reasons(v, row)), prior_rows[-1])
                reasons = _reasons(old, row)
                meter_alike = not ({"meter_unknown", "meter_changed"} & set(reasons))
                compatible = not reasons
                definite = any(r not in ("meter_unknown", "meter_changed") for r in reasons)
                yield Fact(row.permit.key, ident,
                           "REPEATED" if compatible else "REREAD" if definite else "UNKNOWN",
                           size, old.permit.key, reasons, size - len(old.wire) if meter_alike else None,
                           size if compatible else None)
            prior_rows.append(row)


def compare(query: Query, *, current: Callable[[], Authority | None],
            load: Callable[[Permit], Capture | None]) -> Report:
    """Inspect explicit evaluation handles under one independent current audience.

    Denial, withdrawal, and missing evidence have the same public shape. A
    known page remains distinguishable from a merely proposed / denied one.
    Output carries only authorized handle and fact IDs, dispositions and byte
    measurements. No stored payload, source locator, hash, policy, cursor,
    token count, or historical reason is returned.
    """
    unavailable = Report("UNAVAILABLE")
    try:
        if type(query) is not Query:
            return unavailable
        budget._label(query.project, query.reader)
        _set(query.evaluations)
    except (TypeError, ValueError):
        return unavailable
    live = _authority(query, current)

    def fence():
        latest = _authority(query, current)
        for key in tuple(live):
            if latest.get(key) != live[key]:
                del live[key]

    verified = {}
    for key in query.evaluations:
        if key not in live:
            continue
        fence()
        if key not in live:
            continue
        p = live[key]
        try:
            capture = load(p)
            fence()
            if key not in live:
                continue
            found = _verified(p, capture)
            if found is not None:
                verified[key] = found
        except Exception:
            # Sources can be unavailable or stale; don't forward errors or
            # derive counts from a source that never became auditable.
            continue
    fence()
    ordered = sorted(((live[k].order, k, page) for k, page in verified.items() if k in live))
    # Two contradictory stamps don't establish temporal precedence. Do not
    # let unauthorized or unverified captures affect the surviving order.
    duplicate = {right[0] for left, right in zip(ordered, ordered[1:]) if left[0] == right[0]}
    pages = tuple(page for order, _, page in ordered if order not in duplicate)
    if not pages:
        return unavailable
    return Report("OBSERVED" if len(pages) == len(query.evaluations) else "INCOMPLETE",
                  tuple(page for page, _ in pages), tuple(_findings(pages)))
