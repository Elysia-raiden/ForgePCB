"""Z05/R10c: preflight one packet of exactly authorized original fragments.

The trusted caller serializes the scope and authoritative grant view and
supplies the target's local, side-effect-free meter. Nothing here sends,
reserves, learns from original instructions, or grants future permission.
"""
from dataclasses import dataclass, field, fields, replace
import json

from . import context_budget as budget, fragment_delivery as delivery, original_index as index
from .adapters import Artifact
from .source_checks import Source


@dataclass(frozen=True, repr=False)
class Item:
    fact_id: str
    location: index.OriginalLocation


@dataclass(frozen=True, repr=False)
class CurrentBatch:
    """One trusted contemporaneous decision, not a form for self-issuance.

    Binds the exact task request (including the independently supplied
    single-packet cost upper bound), an independent packet budget, and the
    applicable exact permissions for its items. Re-read as one decision,
    not as independent per-item authorization polls. The caller supplies a
    new one after a task change or revocation; an old grant is not current.
    """

    request: budget.Request
    outbound: budget.Grant
    permissions: tuple[delivery.CurrentPermission, ...]
    allow_payload: bool = False


@dataclass(frozen=True)
class Quantity:
    fragments: int
    wire_bytes: int
    input_tokens: int | None
    cost_upper_micros: int


@dataclass(frozen=True)
class Report:
    admitted: bool
    reason: str
    quantity: Quantity | None = None
    payload: str | None = field(default=None, repr=False)


def _exact(location):
    return (type(location) is index.OriginalLocation
            and type(location.binding) is index.OriginalBinding
            and all(type(n) is int for n in (location.first_line, location.last_line, location.offset,
                                            location.length))
            and 1 <= location.first_line <= location.last_line
            and location.offset >= 0 and location.length >= 1 and budget._hex(location.fragment_sha256))


_SEALED = frozenset((CurrentBatch, budget.Request, budget.Grant, budget.Scope, budget.Target,
                     delivery.CurrentPermission, index.OriginalLocation, index.OriginalBinding,
                     index.OriginalGrant))


def _seal(value):
    """Private, exact value snapshot; freeze types as well as values."""
    kind = type(value)
    if kind in (str, int, bool, type(None)):
        return kind, value
    if kind is tuple:
        return kind, tuple(_seal(part) for part in value)
    if kind in _SEALED:
        return kind, tuple(_seal(getattr(value, member.name)) for member in fields(kind))
    raise ValueError("noncanonical batch policy")


def _policy(request, grant):
    """R10c's material-independent bounds, before any original is indexed."""
    if (type(grant) is not budget.Grant or grant.scope != request.scope or grant.target != request.target
            or request.available is not True or not budget._number(request.cost_upper_micros)
            or not budget._number(grant.max_cost_micros) or request.cost_upper_micros > grant.max_cost_micros
            or not budget._number(grant.max_bytes, 1)
            or (request.target.channel in budget.MODEL and not budget._number(grant.max_input_tokens, 1))
            or (grant.max_input_tokens is not None and not budget._number(grant.max_input_tokens))):
        return None
    objects, ids = budget._set(request.objects), budget._set(request.facts)
    required, classes = budget._set(request.required, empty=True), budget._set(grant.classifications)
    if (not objects <= budget._set(grant.objects) or not ids <= budget._set(grant.facts)
            or not required <= ids or not classes <= set(budget.SENSITIVITY)
            or (request.target.role in budget.REVIEWS and required != ids)):
        return None
    return objects, ids, classes


def _original_right(grant, location):
    if (type(grant) is not index.OriginalGrant or grant.allow_bytes is not True
            or _seal(grant.binding) != _seal(location.binding)
            or not all(budget._number(value, 1) for value in
                       (grant.first_line, grant.last_line, grant.max_lines, grant.max_bytes))):
        return False
    return (grant.first_line <= location.first_line <= location.last_line <= grant.last_line
            and location.last_line - location.first_line + 1 <= grant.max_lines
            and location.length <= grant.max_bytes)


def _packet(request, items, current, include_payload, requested):
    if (type(current) is not CurrentBatch or type(current.request) is not budget.Request
            or _seal(current.request) != requested or type(current.allow_payload) is not bool
            or (include_payload and current.allow_payload is not True)
            or type(current.permissions) is not tuple):
        return None
    policy = _policy(request, current.outbound)
    if policy is None:
        return None
    objects, ids, classes = policy
    if (ids != budget._set(tuple(item.fact_id for item in items))
            or any(type(p) is not delivery.CurrentPermission for p in current.permissions)
            or ids != budget._set(tuple(p.fact_id for p in current.permissions))):
        return None
    permits = {p.fact_id: p for p in current.permissions}
    entries = []
    for item in sorted(items, key=lambda i: i.fact_id):
        permitted = permits[item.fact_id]
        if (not _exact(permitted.location) or _seal(permitted.location) != _seal(item.location)
                or not budget._set(permitted.objects) <= objects):
            return None
        single = replace(request, objects=permitted.objects, facts=(item.fact_id,), required=(item.fact_id,))
        # Validate cheap bounds for *all* the approved original and
        # destination grants before using the locator. The original-byte
        # check and actual single and joint R10c assessments still run.
        if (not delivery._compatible(permitted, single, item.location)
                or permitted.classification not in classes
                or not _original_right(permitted.original, item.location)
                or _policy(single, permitted.outbound) is None):
            return None
        entries.append((item, permitted, single))
    return entries


def _whole_source(checked):
    # A packet must not defeat the existing whole-source bar by splitting an
    # artifact into legal sub-ranges. Group by identical *complete bytes*
    # only for this bar, not to infer identity or deduplicate the packet.
    intervals = {}
    for item, _, _, artifact in checked:
        location = item.location
        spans = intervals.setdefault(location.binding.sha256, [])
        spans.append((location.offset, location.offset + location.length,
                      location.first_line, len(artifact.raw)))
    for spans in intervals.values():
        spans.sort()
        if spans[0][2] != 1:  # use real indexed line one, not offset zero (BOM)
            continue
        end = spans[0][0]
        for start, stop, _, source_size in spans:
            if start > end:
                break
            end = max(end, stop)
            if end == source_size:
                return True
    return False


def _verified_fragment(admission, item, permission, single):
    """Convert the real single-packet projection to the existing R10c type.

    No original is decoded here. The closed projection carries the exact
    text, location and source from fragment_delivery, not from the request.
    """
    if (type(admission) is not budget.Assessment or admission.admitted is not True
            or admission.scope != single.scope or admission.target != single.target
            or admission.next_cursor is not None
            or admission.source_hashes != (item.location.binding.sha256,)):
        return None
    body = json.loads(admission.payload)
    rows = body["fragments"]
    if body["role"] != single.target.role or len(rows) != 1:
        return None
    row = rows[0]
    if (row["id"] != item.fact_id or row["objects"] != sorted(permission.objects)
            or row["kind"] != permission.kind or row["coverage"] != "complete"):
        return None
    return budget.Fragment(item.fact_id, single.scope, permission.objects, permission.kind,
                           permission.classification, Source(**row["source"]), row["locator"],
                           row["text"], current=True, coverage=row["coverage"])


def prepare(items: tuple[Item, ...], artifacts: dict[index.OriginalBinding, Artifact],
            request: budget.Request, *, current_authorization, token_count=None,
            include_payload: bool = False, limits: index.IndexLimits = index.IndexLimits()) -> Report:
    """Prepare one inseparable batch; failed or withdrawn batches give no quantity.

    Current authority is queried via trusted current_authorization(scope,
    target) as one synchronized snapshot. Both the original line authority
    and destination/budget authority must still hold at every transition,
    including the local meter boundary. The caller must serialize a real
    send separately; this is not a lock, receipt or budget reservation.

    Overlap is not merged: each separately approved fragment remains exact,
    and any repeated bytes are counted in the real joint packet. The same
    text in distinct originals is not deduplicated. The model meter remains
    the real local meter both in required single-fragment checks and in a
    final fresh assessment of the entire packet (never a sum of estimates).
    """
    unavailable = Report(False, "batch_unavailable")
    if (type(items) is not tuple or not items or not all(type(i) is Item and _exact(i.location) for i in items)
            or type(artifacts) is not dict or type(request) is not budget.Request
            or type(request.scope) is not budget.Scope or not budget._hex(request.scope.binding_hash)
            or type(request.target) is not budget.Target or not callable(current_authorization)
            or (request.target.channel in budget.MODEL and not callable(token_count))
            or type(include_payload) is not bool or type(limits) is not index.IndexLimits):
        return unavailable

    def current():
        try:
            return current_authorization(request.scope, request.target)
        except Exception:
            return None

    try:
        requested = _seal(request)
        scan_limits = index.IndexLimits(limits.max_source_bytes, limits.max_source_lines)
    except (AttributeError, TypeError, ValueError, RecursionError):
        return unavailable
    expected = current()
    revoked = False

    def still_current():
        nonlocal revoked
        if not revoked:
            observed = current()
            # Match the same complete typed authority and actual request,
            # not just a value-equal dataclass. The stored seals are immutable
            # even if a caller presents the very same objects on readback.
            try:
                revoked = (_seal(observed) != stamp or _seal(request) != requested
                           or (observed is not expected and _seal(expected) != stamp))
            except (AttributeError, TypeError, ValueError, OverflowError, RecursionError):
                revoked = True
        return not revoked

    def measure(target, payload):
        if not still_current():
            raise ValueError("batch authority no longer current")
        try:
            return token_count(target, payload)
        finally:
            still_current()

    try:
        if _seal(request) != requested:
            return unavailable
        plan = _packet(request, items, expected, include_payload, requested)
        if not plan:
            return unavailable
        stamp = _seal(expected)
        candidates = []
        # A missing or wrong-encoding item is already known unavailable:
        # decline the whole batch without opening an earlier original.
        for item, permit, single in plan:
            if not still_current():
                return unavailable
            artifact = artifacts.get(item.location.binding)
            if (type(artifact) is not Artifact or type(artifact.encoding) is not str
                    or artifact.encoding != permit.encoding):
                return unavailable
            candidates.append((item, permit, single, artifact))
        checked = []
        for item, permit, single, artifact in candidates:
            if not still_current():
                return unavailable
            located = index.locate_original(artifact, binding=item.location.binding,
                                            first_line=item.location.first_line, last_line=item.location.last_line,
                                            authorization=permit.original, include_bytes=False, limits=scan_limits)
            if (not still_current() or located.gap is not None or located.location != item.location
                    or located.content is not None):
                return unavailable
            checked.append((item, permit, single, artifact))
        if _whole_source(checked):
            return unavailable

        fragments = []
        for item, permit, single, artifact in checked:
            def single_current(scope, target, location):
                return permit if (still_current() and (scope, target, location) == (
                    single.scope, single.target, item.location)) else None

            admitted = delivery.prepare(artifact, item.location, single, current_authorization=single_current,
                                         token_count=measure, limits=scan_limits)
            if not still_current():
                return unavailable
            fragment = _verified_fragment(admitted, item, permit, single)
            if fragment is None:
                return unavailable
            fragments.append(fragment)

        if not still_current():
            return unavailable
        joint = budget.assess(request, expected.outbound, tuple(fragments),
                              token_count=measure, limit=len(fragments))
        if not still_current():
            return unavailable
        if (type(joint) is not budget.Assessment or joint.admitted is not True
                or joint.next_cursor is not None or (joint.scope, joint.target) != (request.scope, request.target)):
            return Report(False, "joint_budget_unavailable")
        quantity = Quantity(len(fragments), len(joint.payload.encode("utf-8")),
                            joint.input_tokens, request.cost_upper_micros)
        answer = Report(True, "batch_preflight", quantity, joint.payload if include_payload else None)
        return answer if still_current() else unavailable
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return unavailable
