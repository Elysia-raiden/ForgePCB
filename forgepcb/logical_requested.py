"""Independent host-only REQUESTED /2 originals and current read continuity.

The host, not a selector or this module, obtains authoritative active request
membership and permission. It must observe them together on each call from
independent retained sources, with the complete lineage (including any
competition; never silently pick one branch). No store, issuer, processor or
migration is provided here. The existing /1 reader is separate.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path

from . import configuration_changes as changes, configuration_workflow
from . import logical_continuation as p04, logical_direction_matters as scoped
from . import logical_direction_review as p05, logical_direction_triggers as triggers
from .configuration_service import ConfigurationService
from .project import canonical, digest
from .source_checks import Source
from .transactions import WorkspacePinMismatch


INTENT_REFERENCE = triggers.REQUEST_REFERENCE
INTENT_FORMAT = INTENT_REFERENCE + "/2"
ISSUANCE_REFERENCE = "forgepcb.direction-request-issuance"
ISSUANCE_FORMAT = ISSUANCE_REFERENCE + "/2"
REASON_REFERENCE = "forgepcb.direction-request-reason"
_MAX_ISSUANCES = 64
_INTENT_FIELDS = ("owner", "origin", "project_id", "mode", "scope_sha256", "request_id", "target", "payload",
                  "reason", "initial_cut")


@dataclass(frozen=True, repr=False)
class RequestOwner:
    host_domain: str
    registry_id: str
    subject_id: str
    initiator_id: str
    lineage_id: str


@dataclass(frozen=True, repr=False)
class RequestOriginals:
    """Authoritative, complete registration inventory for one selected intent."""
    head_sha256: str
    intent: triggers.RegisteredTrigger
    reason: triggers.RegisteredTrigger
    issuances: tuple[triggers.RegisteredTrigger, ...]


@dataclass(frozen=True, repr=False)
class RequestPermission:
    """An independent live host decision, not derivable from original bytes."""
    owner: RequestOwner
    head_sha256: str
    intent: Source
    issuance: Source
    expected_pin: str


@dataclass(frozen=True, repr=False)
class RequestedAccess:
    continuation: p04.Access
    basis: p05.Basis
    workspace_database: Path
    originals: RequestOriginals
    permission: RequestPermission


@dataclass(frozen=True)
class RequestedSubject:
    item_sha: str
    cut: p04.Cut
    round_id: str
    state: str  # INITIAL or CONTINUED, never a processing state.
    issued_generations: int


@dataclass(frozen=True)
class RequestedBasisEvidence:
    """Optional scope-closed comparison evidence, not an earlier advice or grant."""
    reason: str
    sha256: str | None = None


@dataclass(frozen=True)
class RequestedRead:
    followup: triggers.TriggerFollowup
    subject: RequestedSubject | None = None
    basis_evidence: RequestedBasisEvidence | None = None


@dataclass(frozen=True)
class RequestedReassessment:
    relation: str  # UNCHANGED, CHANGED, DISTINCT_REQUEST or UNVERIFIED.
    reason: str


def compare_bases(previous: RequestedRead, current: RequestedRead) -> RequestedReassessment:
    """Compare two actually verified reads, without carrying over any state."""
    if not all(type(read) is RequestedRead and type(read.followup) is triggers.TriggerFollowup
               and read.followup.state == "CURRENT" and type(read.subject) is RequestedSubject
               and type(read.subject.cut) is p04.Cut and p05._sha(read.subject.item_sha)
               and type(read.subject.cut.generation) is int and type(read.followup.review) is p05.Review
               and read.followup.review.state in ("RECONSIDER", "RETAIN")
               and read.followup.review.cut == read.subject.cut and read.followup.review.round_id == read.subject.round_id
               for read in (previous, current)):
        return RequestedReassessment("UNVERIFIED", "requested_comparison_reads_unavailable")
    if previous.subject.item_sha != current.subject.item_sha:
        return RequestedReassessment("DISTINCT_REQUEST", "different_registered_request")
    old, new = previous.subject.cut, current.subject.cut
    if ((old.project_id, old.scope_sha256) != (new.project_id, new.scope_sha256)
            or old.generation > new.generation or (old.generation == new.generation and old != new)
            or not all(type(read.basis_evidence) is RequestedBasisEvidence
                       and read.basis_evidence.reason == "related_basis_verified"
                       and p05._sha(read.basis_evidence.sha256) for read in (previous, current))):
        return RequestedReassessment("UNVERIFIED", "requested_related_basis_unavailable")
    if previous.basis_evidence.sha256 == current.basis_evidence.sha256:
        return RequestedReassessment("UNCHANGED", "related_basis_unchanged")
    return RequestedReassessment("CHANGED", "related_basis_changed")


def _hold(reason, *, moved=False):
    state = "REASSESS" if moved else "HOLD"
    return RequestedRead(triggers.TriggerFollowup(state, reason, p05.Review(state, reason)))


def _capture(store, value):
    if (type(value) is not RequestedAccess or type(value.continuation) is not p04.Access
            or value.continuation.store is not store or type(value.basis) is not p05.Basis
            or not isinstance(value.workspace_database, Path) or not value.workspace_database.is_absolute()
            or type(value.originals) is not RequestOriginals or type(value.permission) is not RequestPermission):
        raise triggers._Unverified("requested_current_authority_unavailable")
    permission, originals = value.permission, value.originals
    if (type(permission.owner) is not RequestOwner
            or any(type(field) is not str or not triggers._ID.fullmatch(field) for field in vars(permission.owner).values())
            or not p05._sha(permission.head_sha256) or permission.head_sha256 != originals.head_sha256
            or not p05._sha(permission.expected_pin) or permission.expected_pin != value.continuation.expected_pin
            or type(originals.intent) is not triggers.RegisteredTrigger
            or type(originals.reason) is not triggers.RegisteredTrigger
            or type(originals.issuances) is not tuple or not 1 <= len(originals.issuances) <= _MAX_ISSUANCES
            or any(type(row) is not triggers.RegisteredTrigger for row in originals.issuances)
            or type(permission.intent) is not Source or permission.intent != originals.intent.source
            or type(permission.issuance) is not Source or permission.issuance != originals.issuances[-1].source):
        raise triggers._Unverified("requested_current_authority_unavailable")
    # Bound and verify raw originals in each host observation. Values are
    # frozen strings, not views, paths to a registry, or permission guesses.
    triggers._bytes(originals.intent, INTENT_REFERENCE)
    triggers._bytes(originals.reason, REASON_REFERENCE)
    for issuance in originals.issuances:
        triggers._bytes(issuance, ISSUANCE_REFERENCE)
    basis = deepcopy(value.basis)
    identity = (value.continuation, value.workspace_database, originals, permission, canonical(asdict(basis)))
    return p05.Access(value.continuation, (), basis), identity


def _chain(raw, allowed, state):
    current = triggers._scope_cut(state, allowed)
    originals = raw.originals
    intent = triggers._document(originals.intent, INTENT_REFERENCE, INTENT_FORMAT, _INTENT_FIELDS)
    payload, request_id = intent["payload"], intent["request_id"]
    if (intent["owner"] != asdict(raw.permission.owner)
            or any(intent[key] != current[key] for key in ("origin", "project_id", "mode", "scope_sha256"))
            or type(request_id) is not str or not triggers._ID.fullmatch(request_id)
            or type(payload) is not str or not payload.strip() or len(payload.encode("utf-8")) > 2048
            or intent["reason"] != asdict(originals.reason.source)):
        raise triggers._Unverified("requested_intent_unverified")
    objective = p05._objective(state, allowed.basis.objective_source)
    if (objective is None or intent["target"] != {key: objective[key] for key in ("goal_id", "port")}
            or objective["goal_id"] not in allowed.continuation.requirement_ids
            or "port/" + objective["port"] not in allowed.continuation.targets):
        raise triggers._Unverified("requested_intent_unverified")

    # Workspace.recover already replays and verifies the journal. Use its
    # actual transaction pins, never a display revision or a supplied path.
    pins = changes._transaction_pins(state)
    start = current["generation"] - len(originals.issuances)
    first = intent["initial_cut"]
    if (start < 0 or len(pins) != current["generation"] or type(first) is not dict
            or type(first.get("generation")) is not int or first["generation"] != start + 1):
        raise triggers._Unverified("requested_lineage_unverified")
    versions = {(original.source.reference, original.source.revision) for original in originals.issuances}
    if len(versions) != len(originals.issuances):
        raise triggers._Unverified("requested_lineage_unverified")
    previous = None
    for index, issuance in enumerate(originals.issuances, start):
        row = state["versions"][index]
        task, logical = row["task"], row["inputs"].get("logical")
        if (logical is None or set(row["inputs"]) != {"logical"} or task.blockers
                or task.project_id != current["project_id"] or task.mode != current["mode"]
                or task.generation != index + 1 or objective["goal_id"] not in dict(task.requirements)
                or allowed.basis.objective_source not in dict(task.sources)):
            raise triggers._Unverified("requested_lineage_unverified")
        expected = current | dict(pin=pins[index], generation=task.generation,
                                  revision=logical.revision, event_checkpoint=row["checkpoint"])
        doc = triggers._document(issuance, ISSUANCE_REFERENCE, ISSUANCE_FORMAT, ("intent", "previous", "cut"))
        if ((index == start and first != expected) or doc["intent"] != asdict(originals.intent.source)
                or doc["previous"] != previous or type(doc["cut"]) is not dict or type(doc["cut"].get("generation")) is not int
                or doc["cut"] != expected):
            raise triggers._Unverified("requested_lineage_unverified")
        previous = asdict(issuance.source)
    item = digest(["forgepcb.request-matter/2", asdict(raw.permission.owner), asdict(originals.intent.source)])
    cause = p05.Cause("REQUESTED", "request/" + item, raw.permission.issuance.sha256, current["pin"])
    return item, cause


def _basis_evidence(store, state, allowed, review, subject, reason_source):
    """Snapshot current *substantive* evidence without claiming carried authority."""
    try:
        access, basis = allowed.continuation, allowed.basis
        context = p04.read(store, current_authorization=lambda: access)
        if (context.state != "CONTEXT" or context.cut != subject.cut or context.reasons
                or len(review.options) != 2 or not context.targets
                or any(row.state != "CURRENT" or set(row.gaps) - scoped._OUTSIDE_LOGICAL_REVIEW
                       for row in context.targets)):
            return RequestedBasisEvidence("related_fact_or_lock_unverified")
        related = scoped._related_basis(state, access)
        if related is None:
            return RequestedBasisEvidence("related_fact_or_lock_unverified")
        task, authority = state["task"], basis.authority
        originals = configuration_workflow._source_index(task)
        # This slice does not classify arbitrary new originals as irrelevant.
        # Preserve even sources beyond the closed scope, and decline ambiguous
        # source families rather than inferring a stable relationship.
        roster = sorted((source.reference, source.revision, source.sha256) for source, _ in originals.values())
        if len({name for name, _, _ in roster}) != len(roster):
            return RequestedBasisEvidence("related_source_unverified")
        config = state["configuration"]
        # Do not compare P05 labels, a previously displayed verdict, or a new
        # issuance ID/tail pin. Advice was recomputed above; the result is only
        # comparable if the actual prerequisite facts, locks and options agree.
        value = digest(["forgepcb.request-direction-basis/1", subject.item_sha, subject.cut.scope_sha256,
                        task.mode, asdict(basis.objective_source), asdict(reason_source), scoped._sort_records(context.goals),
                        related, roster, task.tool_version, sorted(task.rules),
                        config["policy"], config["library"], config["assignment"]["assignments"],
                        authority.reference_sha256, authority.library_sha256, asdict(authority.library_source),
                        scoped._sort_records(authority.user_locks), scoped._sort_records(authority.cases),
                        sorted(map(scoped._action_behavior, authority.required_actions), key=canonical),
                        scoped._sort_records(basis.limits.facts), digest(basis.alternate.requirements),
                        review.goal_id, review.objective_pads, review.state, review.reason,
                        [(row.state, row.resource_reason, row.free_requested_pads) for row in review.options]])
        return RequestedBasisEvidence("related_basis_verified", value)
    except scoped._ERRORS:
        return RequestedBasisEvidence("requested_related_evidence_unverified")


def read_requested(service: ConfigurationService, *, observe=None) -> RequestedRead:
    """Read only, with explicit host-authoritative registration and live consent.

    observe(open_workspace) defaults to absent and returns one coherent,
    read-only RequestedAccess snapshot from the same trusted host. The permit
    is separately approved; the host must know its independently retained
    head and re-read the active grant and authoritative originals together.
    The last call is after all other file/Workspace verification. It cannot
    be replaced by a previous result, UI selector, or standalone byte hash.
    """
    if type(service) is not ConfigurationService or not callable(observe):
        return _hold("requested_current_authority_unavailable")
    captured = None

    def provider(store):
        try:
            return observe(store)
        except Exception:
            return None

    def project(store, lookup):
        nonlocal captured
        try:
            raw = lookup()
            allowed, identity = _capture(store, raw)
            if not raw.workspace_database.samefile(service.database_path):
                return _hold("requested_workspace_binding_unverified")
            pin = allowed.continuation.expected_pin
            state = store.recover(expected=pin)
            if state["blockers"] or state["active_operation"] is not None:
                return _hold("requested_workspace_binding_unverified")
            item, cause = _chain(raw, allowed, state)
            cut = p04._current_cut(state, state["inputs"]["logical"], allowed.continuation)

            def current_review_authorization():
                try:
                    current, found = _capture(store, lookup())
                    return p05.Access(current.continuation, (cause,), current.basis) if found == identity else None
                except triggers._READ_ERRORS:
                    return None

            review = p05.read(store, current_authorization=current_review_authorization)
            if review.state == "REASSESS":
                return _hold("review_basis_not_current", moved=True)
            if (review.state not in ("RECONSIDER", "RETAIN") or review.cut != cut or not p05._sha(review.round_id)
                    or review.causes != p05._causes((cause,), pin)):
                return _hold("requested_current_review_unverified")
            count = len(raw.originals.issuances)
            status = "INITIAL" if count == 1 else "CONTINUED"
            subject = RequestedSubject(item, cut, review.round_id, status, count)
            basis = _basis_evidence(store, state, allowed, review, subject, raw.originals.reason.source)
            retained = store.recover(expected=pin)
            if (retained["origin"], retained["checkpoint"], retained["blockers"], retained["active_operation"]) != (
                    state["origin"], state["checkpoint"], state["blockers"], state["active_operation"]):
                return _hold("review_basis_not_current", moved=True)
            captured = identity
            return RequestedRead(triggers.TriggerFollowup("CURRENT", "verified_requested_recomputed", review),
                                 subject, basis)
        except WorkspacePinMismatch:
            return _hold("review_basis_not_current", moved=True)
        except triggers._Unverified as exc:
            return _hold(str(exc))
        except triggers._READ_ERRORS:
            return _hold("requested_inputs_unverified")

    def finalize(store, result):
        if result.subject is None:
            return result
        try:
            _, final = _capture(store, provider(store))
            if final == captured:
                return result
        except triggers._READ_ERRORS:
            pass
        return _hold("requested_current_authority_unavailable")

    return service._operate_with_current_read_authority(
        provider, project, _hold("workspace_binding_unavailable"), finalize=finalize)
