"""Y05/Y08: minimal re-evidence for one independently scoped scalar fact.

Only a declared, normalized numeric fragment is supported; this does not
extract facts from arbitrary prose, identify publishers, validate instruments,
or settle which assertion is correct. Current permissions come from one
trusted local controller, never from a catalogue key, text, or old result.
"""
from dataclasses import asdict, dataclass, replace
from itertools import combinations
import json
import re

from . import adapters, context_budget as budget, fragment_delivery, knowledge, original_index
from .nets import unique_object
from .project import canonical
from .source_checks import Source


def _label(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _alias(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", value) is not None


def _labels(values):
    return (type(values) is tuple and bool(values) and all(_label(v) for v in values)
            and len(values) == len(set(values)))


@dataclass(frozen=True, repr=False)
class Query:
    """Exact current fact and condition, with a single explicitly local target."""

    context: knowledge.Context
    principal: str
    subject: str
    fact: str
    dimension: str
    object_id: str
    scope: budget.Scope
    target: budget.Target
    now: int

    def __post_init__(self):
        if (type(self.context) is not knowledge.Context
                or not all(_label(v) for v in (self.principal, self.subject, self.fact, self.object_id))
                or type(self.dimension) is not str or self.dimension not in ("length", "angle")
                or type(self.scope) is not budget.Scope or not budget._hex(self.scope.binding_hash)
                or (self.scope.project, self.scope.revision, self.scope.selector)
                != (self.context.project, self.context.revision, self.context.scope)
                or type(self.target) is not budget.Target
                or (self.target.role, self.target.channel) != ("parser", "local_parser")
                or type(self.now) is not int or self.now < 0):
            raise ValueError("需要当期精确事实、工况、范围和本地解析目标")


@dataclass(frozen=True, repr=False)
class Provenance:
    """Independently checked lineage for the exact complete original.

    A manual series is supplied only for attestations of direct, released
    editions, not for notes or rerenderings. It does not claim independent
    publishers or independently measured results. None denotes missing lineage.
    """

    source: Source
    lineage: tuple[str, ...] | None
    manual_series: str | None = None

    def __post_init__(self):
        if (type(self.source) is not Source or (self.lineage is not None and not _labels(self.lineage))
                or (self.manual_series is not None and not _label(self.manual_series))):
            raise ValueError("需要独立核实且精确归属的来源关系")
        if self.lineage is not None:
            object.__setattr__(self, "lineage", tuple(sorted(self.lineage)))


@dataclass(frozen=True, repr=False)
class Permit:
    """Display-safe alias and controller-pinned catalogue-to-fragment association."""

    alias: str
    record_sha256: str
    private: bool
    provenance: Provenance | None
    fragment: fragment_delivery.CurrentPermission | None


@dataclass(frozen=True, repr=False)
class Access:
    """One current decision: exact comparison allowlist and current catalogue right."""

    query: Query
    permits: tuple[Permit, ...]
    catalogue: knowledge.Access | None = None


@dataclass(frozen=True)
class Pair:
    first: str
    second: str
    relation: str  # independent_sources / manual_revisions


@dataclass(frozen=True)
class Report:
    state: str  # DISAGREEMENT / CONSISTENT / UNKNOWN / UNAVAILABLE
    pair: Pair | None = None
    next_evidence: tuple[str, ...] = ()


_UNAVAILABLE = Report("UNAVAILABLE")
_MAX_RECORDS = 32


def _project(query, controller):
    try:
        access = controller(query)
    except Exception:
        return None
    if (type(access) is not Access or type(access.query) is not Query
            or access.query != query or type(access.permits) is not tuple):
        return None
    grant = access.catalogue
    if not (type(grant) is knowledge.Access and grant.principal == query.principal
            and grant.context == query.context and type(grant.granted_at) is int
            and type(grant.expires_at) is int and grant.granted_at <= query.now < grant.expires_at):
        grant = None
    allowed = set(grant.record_hashes) if grant else set()
    # Ignore entries whose records are not authorized before validating any
    # provenance, metadata, construction errors, or packet size.
    selected = []
    for permit in access.permits:
        if type(permit) is not Permit or type(permit.private) is not bool:
            continue
        if permit.private and (not budget._hex(permit.record_sha256) or permit.record_sha256 not in allowed):
            continue
        if not _alias(permit.alias) or not budget._hex(permit.record_sha256):
            continue
        selected.append(replace(permit,
            provenance=permit.provenance if type(permit.provenance) is Provenance else None,
            fragment=permit.fragment if type(permit.fragment) is fragment_delivery.CurrentPermission else None))
    return tuple(sorted(selected, key=lambda p: p.alias)), grant


def _permit_seal(permit, plan, *, display=True):
    """Compare valid R10c authorization sets, not their tuple presentation."""
    wire = asdict(permit if display else replace(permit, alias=""))
    if plan is not None:
        # R10c validates these three lists as sets, rejecting malformed
        # members and duplicates. All other boundaries remain byte-exact
        # here, and the original permission (not this projection) is used
        # for fragment preparation. This is not a page or resume seal.
        outbound = permit.fragment.outbound
        for field in ("objects", "facts", "classifications"):
            wire["fragment"]["outbound"][field] = sorted(budget._set(getattr(outbound, field)))
    return canonical(wire), plan is not None


def _visible(query, permits, grant, records, evidence, preferred=None):
    actual = {}
    for permit in permits:
        record = records.get(permit.record_sha256)
        if (type(record) is not knowledge.Record or record.private is not permit.private
                or record.subject != query.subject):
            continue
        proof = evidence.get(permit.record_sha256)
        # A revoked private record is not a participant, even when an old
        # hash remains on the current access list. Don't inspect its body.
        if (permit.private and (type(proof) is not knowledge.Evidence or proof.withdrawn
                or not proof.reviewed_at <= query.now < proof.expires_at
                or (proof.source, proof.locator) != (record.source, record.locator))):
            continue
        if type(record.value) is knowledge.Fact and record.fingerprint == permit.record_sha256:
            actual[permit.record_sha256] = record, proof
    observed = knowledge.lookup(query.context, (query.subject,), now=query.now, channel="local",
                               records=tuple(record for record, _ in actual.values()),
                               evidence={p: proof for p, (_, proof) in actual.items()}, access=grant)
    # Neither withdrawn nor inapplicable records shape the output or trigger
    # original access; they are not current admitted candidates.
    rows = {row["fingerprint"]: row for row in observed["items"]}
    if len(rows) > _MAX_RECORDS:
        raise ValueError("authorized comparison scope too large")

    groups, aliases = {}, {}
    for permit in permits:
        key = permit.record_sha256
        if key in rows:
            groups.setdefault(key, []).append(permit)
            aliases.setdefault(permit.alias, set()).add(key)

    visible, ambiguous = [], False
    for key, offered in groups.items():
        record, _ = actual[key]
        # Display aliases do not confer a second right to the same original.
        # Compare the complete typed plan as well as its wire representation
        # so equal-but-invalid numeric types cannot substitute for a grant.
        try:
            rights = {_permit_seal(p, _plan(query, p, record), display=False) for p in offered}
        except (AttributeError, TypeError, ValueError, OverflowError, RecursionError):
            ambiguous = True
            continue
        safe = {p.alias: p for p in offered if aliases[p.alias] == {key}}
        if len(rights) != 1 or not safe:
            # No list order or convenient alternative proves which original
            # was admitted. Preserve the other independently decoded facts.
            ambiguous = True
            continue
        choice = preferred.get(key) if preferred is not None else None
        permit = safe[choice] if choice in safe else safe[min(safe)]
        visible.append((permit, record, rows[key]))
    return tuple(sorted(visible, key=lambda row: row[0].alias)), ambiguous


def _plan(query, permit, record):
    proof, grant = permit.provenance, permit.fragment
    if (type(proof) is not Provenance or proof.source != record.source
            or type(grant) is not fragment_delivery.CurrentPermission):
        return None
    loc, original, outbound = grant.location, grant.original, grant.outbound
    if (type(loc) is not original_index.OriginalLocation or type(loc.binding) is not original_index.OriginalBinding
            or type(original) is not original_index.OriginalGrant or original.binding != loc.binding
            or original.allow_bytes is not True or type(outbound) is not budget.Grant
            or (loc.binding.project_id, loc.binding.revision, loc.binding.sha256)
            != (query.context.project, query.context.revision, record.source.sha256)
            or (outbound.scope, outbound.target) != (query.scope, query.target)
            or not all(budget._number(n, 1) for n in (loc.first_line, loc.last_line, loc.length,
                       original.first_line, original.last_line, original.max_lines, original.max_bytes))
            or not budget._number(loc.offset) or not budget._hex(loc.fragment_sha256)
            or not original.first_line <= loc.first_line <= loc.last_line <= original.last_line
            or loc.last_line - loc.first_line + 1 > original.max_lines or loc.length > original.max_bytes
            or not budget._number(outbound.max_bytes, 1) or not budget._number(outbound.max_cost_micros)
            or (outbound.max_input_tokens is not None and not budget._number(outbound.max_input_tokens))
            or grant.objects != (query.object_id,) or not _label(grant.fact_id)):
        return None
    # The actual preparation still checks the complete R10c contract.
    facts = (grant.fact_id,)
    try:
        if (query.object_id not in budget._set(outbound.objects) or grant.fact_id not in budget._set(outbound.facts)
                or grant.classification not in budget._set(outbound.classifications)
                or not budget._set(outbound.classifications) <= set(budget.SENSITIVITY)):
            return None
    except (TypeError, ValueError):
        return None
    request = budget.Request(query.scope, query.target, grant.objects, facts, facts, True, 0)
    return request if fragment_delivery._compatible(grant, request, loc) else None


def _read_value(query, permit, record, request, artifacts, still_current, limits):
    proof = permit.fragment
    artifact = artifacts.get(proof.location.binding)
    if type(artifact) is not adapters.Artifact:
        return None, "obtain_bound_original"

    def current(scope, target, location):
        return proof if ((scope, target, location) == (query.scope, query.target, proof.location)
                         and still_current()) else None

    result = fragment_delivery.prepare(artifact, proof.location, request, current_authorization=current, limits=limits)
    if (type(result) is not budget.Assessment or result.admitted is not True
            or (result.scope, result.target) != (query.scope, query.target) or result.next_cursor is not None
            or result.source_hashes != (record.source.sha256,)):
        return None, "obtain_bound_original"
    try:
        packet = json.loads(result.payload, object_pairs_hook=unique_object)
        row, = packet["fragments"]
        if (packet["role"] != query.target.role or (row["id"], tuple(row["objects"])) !=
                (proof.fact_id, (query.object_id,)) or row["coverage"] != "complete"):
            return None, "obtain_bound_original"
        reading = json.loads(row["text"], object_pairs_hook=unique_object)
        if (type(reading) is not dict or reading.keys() != {"fact", "value", "unit"}
                or reading["fact"] != query.fact or type(reading["value"]) is not str
                or type(reading["unit"]) is not str):
            return None, "obtain_comparable_quantity"
        return adapters.Quantity(reading["value"], reading["unit"]).exact(query.dimension), None
    except (KeyError, TypeError, ValueError, ArithmeticError, RecursionError):
        return None, "obtain_comparable_quantity"


def _relation(a, b):
    p, q = a.provenance, b.provenance
    if p.lineage is None or q.lineage is None or p.source.sha256 == q.source.sha256:
        return None
    left = {*p.lineage, p.source.sha256, a.record_sha256}
    right = {*q.lineage, q.source.sha256, b.record_sha256}
    if left & right:
        return None
    same_series = p.manual_series is not None and p.manual_series == q.manual_series
    if same_series and p.source.revision != q.source.revision:
        return "manual_revisions"
    if same_series or p.source.reference == q.source.reference:
        return None
    return "independent_sources"


def _result(readings, gaps):
    matches, pairs = False, []
    for (p, p_kind, left), (q, q_kind, right) in combinations(readings, 2):
        if p_kind != q_kind or p_kind == "experience":
            gaps.add("obtain_same_layer_evidence")
            continue
        relation = _relation(p, q)
        if relation is None:
            gaps.add("verify_independent_sources")
        elif left != right:
            pairs.append(Pair(p.alias, q.alias, relation))
        else:
            matches = True
    if pairs:
        # One deterministic witness, not a source ranking, vote or chosen value.
        pair = min(pairs, key=lambda p: (p.relation != "independent_sources", p.first, p.second))
        return Report("DISAGREEMENT", pair, tuple(sorted(gaps)))
    if not matches and not gaps:
        gaps.add("obtain_comparable_evidence")
    return Report("CONSISTENT" if matches and not gaps else "UNKNOWN", next_evidence=tuple(sorted(gaps)))


def read(query: Query, *, current_authorization, records: dict[str, knowledge.Record],
         evidence: dict[str, knowledge.Evidence], artifacts: dict[original_index.OriginalBinding, adapters.Artifact],
         limits: original_index.IndexLimits = original_index.IndexLimits()):
    """Compare finite scalar rows, without publication, token metering or a verdict.

    The caller supplies a current, independently verified normalized catalog
    and artifact store. An authorized fragment must contain exactly one JSON
    object with fact/value/unit; values are decimal strings. Other text, units
    or grains of evidence require separate acquisition. The controller
    serializes policy and evidence changes; repeated reads are not a lock.
    """
    if (type(query) is not Query or type(records) is not dict or type(evidence) is not dict
            or type(artifacts) is not dict or type(limits) is not original_index.IndexLimits):
        return _UNAVAILABLE
    try:
        initial = _project(query, current_authorization)
        if initial is None:
            return _UNAVAILABLE
        selected, grant = initial
        visible, ambiguous = _visible(query, selected, grant, records, evidence)
        current_aliases = {p.record_sha256: p.alias for p, _, _ in visible}
        plans = tuple(_plan(query, permit, record) for permit, record, _ in visible)
        seal = tuple(_permit_seal(p, req) for (p, _, _), req in zip(visible, plans))
        catalogue_view = tuple((record, row) for _, record, row in visible)
        revoked = False

        def still_current():
            nonlocal revoked
            if revoked:
                return False
            current = _project(query, current_authorization)
            if current is None:
                revoked = True
                return False
            checked, checked_ambiguity = _visible(query, *current, records, evidence, preferred=current_aliases)
            # A fresh exact permit and evidence view are required. Changes to
            # unselected private records/grant keys cannot alter the response.
            # Recheck the typed plans too: a JSON number or dataclass match is
            # not evidence of a still-valid budget or line grant.
            checked_plans = tuple(_plan(query, p, r) for p, r, _ in checked)
            revoked = (checked_ambiguity != ambiguous
                       or tuple((record, row) for _, record, row in checked) != catalogue_view
                       or checked_plans != plans
                       or tuple(_permit_seal(p, req) for (p, _, _), req in zip(checked, checked_plans)) != seal)
            return not revoked

        readings, gaps = [], {"verify_unambiguous_permits"} if ambiguous else set()
        for (permit, record, row), request in zip(visible, plans):
            if request is None:
                gaps.add("obtain_bound_original")
                continue
            if not still_current():
                return _UNAVAILABLE
            value, gap = _read_value(query, permit, record, request, artifacts, still_current, limits)
            if gap is not None:
                gaps.add(gap)
            else:
                readings.append((permit, row["kind"], value))
        return _result(readings, gaps) if still_current() else _UNAVAILABLE
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return _UNAVAILABLE
