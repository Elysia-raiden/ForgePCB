"""P05 narrow advisory review: one same-parent logical pinmux alternative.

A trusted local host binds the current read authority and independently
registered comparison material. No scheduler, model, persistence, approval,
dispatch, cost model, native/hardware inspection or release decision lives here.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import json
import re
import sqlite3

from . import boundary, configuration_compare as compare, logical_continuation as continuation
from .boundary_questions import ActionRequest
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch


OBJECTIVE_REFERENCE = "forgepcb.logical-direction-objective"
OBJECTIVE_FORMAT = OBJECTIVE_REFERENCE + "/1"
_CAUSES = {"MILESTONE", "ANOMALY", "PERIODIC", "REQUESTED"}
_MAX_CAUSES = 32
_ASSIGNMENT_LIMIT = 128  # In-process finite pin assignment, not a solver job or budget ledger.
_ERROR = (OSError, sqlite3.Error, AttributeError, KeyError, IndexError, TypeError, ValueError,
          RecursionError, OverflowError)


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _id(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value) is not None


@dataclass(frozen=True)
class Cause:
    """Host-verified trigger fact at this exact Workspace pin; no display label."""
    kind: str
    fact_id: str
    evidence_sha256: str
    expected_pin: str


@dataclass(frozen=True, repr=False)
class Basis:
    pin: str
    generation: int
    objective_source: Source
    authority: compare.ComparisonAuthority
    limits: boundary.Boundary
    alternate: compare.Candidate


@dataclass(frozen=True, repr=False)
class Access:
    continuation: continuation.Access
    causes: tuple[Cause, ...]
    basis: Basis


@dataclass(frozen=True)
class Reason:
    fact_id: str
    evidence_sha256: str
    kinds: tuple[str, ...]


@dataclass(frozen=True)
class Option:
    candidate_id: str
    state: str  # B06 scope verdict; never a hardware assertion
    resource_reason: str
    free_requested_pads: tuple[str, ...] | None


@dataclass(frozen=True)
class Review:
    state: str  # RECONSIDER, RETAIN, REASSESS or HOLD; all advisory
    reason: str
    cut: continuation.Cut | None = None
    round_id: str | None = None
    causes: tuple[Reason, ...] = ()
    goal_id: str | None = None
    objective_pads: tuple[str, ...] = ()
    options: tuple[Option, ...] = ()
    authorizes_adoption: bool = False
    authorizes_dispatch: bool = False
    authorizes_release: bool = False


_DENIED = Review("HOLD", "current_review_authority_unavailable")
_UNVERIFIED = Review("HOLD", "review_inputs_unverified")


def _authorized(lookup, store):
    if not callable(lookup):
        return None
    try:
        allowed = lookup()
    except Exception:
        return None
    if (type(allowed) is not Access or type(allowed.continuation) is not continuation.Access
            or allowed.continuation.store is not store or type(allowed.basis) is not Basis):
        return None
    return allowed


def _causes(rows, pin):
    if type(rows) is not tuple or not 1 <= len(rows) <= _MAX_CAUSES:
        return None
    groups = {}
    for row in rows:
        if (type(row) is not Cause or type(row.kind) is not str or row.kind not in _CAUSES
                or not _id(row.fact_id) or not _sha(row.evidence_sha256)
                or not _sha(row.expected_pin) or row.expected_pin != pin):
            return None
        evidence, kinds = groups.setdefault(row.fact_id, (row.evidence_sha256, set()))
        if evidence != row.evidence_sha256:
            return None
        kinds.add(row.kind)
    return tuple(Reason(key, sha, tuple(sorted(kinds))) for key, (sha, kinds) in sorted(groups.items()))


def _objective(state, source):
    if type(source) is not Source or source.reference != OBJECTIVE_REFERENCE:
        return None
    matches = [text for registered, text in state["task"].sources if registered == source]
    if len(matches) != 1 or len(matches[0].encode("utf-8")) > 4096:
        return None
    original = json.loads(matches[0], object_pairs_hook=unique_object)
    if (type(original) is not dict or set(original) != {"format", "goal_id", "port", "pads", "alternative_sha256"}
            or original["format"] != OBJECTIVE_FORMAT or not _id(original["goal_id"]) or not _id(original["port"])
            or not _sha(original["alternative_sha256"]) or type(original["pads"]) is not list
            or not 1 <= len(original["pads"]) <= 8 or not all(map(_id, original["pads"]))
            or len(set(original["pads"])) != len(original["pads"])):
        return None
    return original


def _registered_library(state, configuration):
    row = configuration["library"]
    wanted = Source(*(row[k] for k in ("reference", "revision", "sha256")))
    data, = [text for source, text in state["task"].sources if source == wanted]
    return json.loads(data, object_pairs_hook=unique_object)


def _permitted_draft_shape(reference, option, port):
    # Only change the alternatives for the one named interface; never
    # compare changes to pins, modes, rules, fixed pads or other interfaces.
    trial = deepcopy(reference)
    trial["ports"][port]["instances"] = option["ports"][port]["instances"]
    return canonical(trial) == canonical(option)


def _basis_matches(basis, state, ctx, original, configuration):
    authority = basis.authority
    reference = configuration["effective_requirements"]
    ports = set(reference["ports"])
    if (type(authority) is not compare.ComparisonAuthority or type(basis.limits) is not boundary.Boundary
            or type(basis.alternate) is not compare.Candidate or not _id(basis.alternate.candidate_id)
            or basis.alternate.candidate_id == "current"
            or (authority.project_id, authority.revision) != (ctx.cut.project_id, ctx.cut.revision)
            or (basis.limits.project_id, basis.limits.revision) != (ctx.cut.project_id, ctx.cut.revision)
            or canonical(authority.reference_requirements) != canonical(reference)
            or authority.reference_sha256 != digest(reference)
            or set(port.port for port in ctx.resource_locks) != ports
            or original["port"] not in ports
            or original["goal_id"] not in {goal.requirement_id for goal in ctx.goals}
            or digest(basis.alternate.requirements) != original["alternative_sha256"]
            or not _permitted_draft_shape(reference, basis.alternate.requirements, original["port"])):
        return None
    proven = {(row.port, row.instance, row.source.reference, row.source.revision, row.source.sha256,
               row.source.locator) for row in ctx.resource_locks if row.state == "CURRENT"}
    supplied = {(row.port, row.instance, row.source.reference, row.source.revision, row.source.sha256,
                row.locator) for row in authority.user_locks}
    if len(proven) != 2 or len(authority.user_locks) != 2 or supplied != proven:
        return None

    modes = set(reference["modes"])
    if (not modes or state["task"].mode not in modes or len(authority.cases) > 1
            or len(authority.required_actions) != len(modes)
            or any(case.extra_actions for case in authority.cases)
            or any(type(req) is not ActionRequest or type(req.action) is not boundary.ReviewInterface
                   or type(req.action.scope) is not boundary.ActionScope
                   or req.action.interface != original["port"] or req.action.scope.mode not in modes
                   or req.require for req in authority.required_actions)
            or {req.action.scope.mode for req in authority.required_actions} != modes
            or type(basis.limits.facts) is not tuple or any(
                type(fact) is not boundary.Fact or fact.group != "protection"
                or fact.key != "exposure:" + original["port"] for fact in basis.limits.facts)):
        return None
    return reference


def _free(spec, row, pads):
    analysis = row["resource"]["analysis"]
    if row["status"] != "FEASIBLE_IN_SCOPE" or analysis is None:
        return None
    allocation = analysis["baseline"]["assignments"]
    used = set(spec["fixed"])
    used.update(signal["pad"] for port in allocation.values() for signal in port["signals"].values())
    return tuple(pad for pad in pads if pad not in used)


def _round(cut, basis, reasons):
    # Labels do not create rounds. The independently authorized, normalized
    # trigger facts do: a consumer must not mistake new evidence for a repeat.
    trigger_evidence = tuple((item.fact_id, item.evidence_sha256, item.kinds) for item in reasons)
    authority = basis.authority
    return digest(["forgepcb.logical-direction-round/2", asdict(cut), trigger_evidence,
                   asdict(basis.objective_source),
                   authority.reference_sha256, authority.library_sha256, asdict(authority.library_source),
                   digest(basis.alternate.requirements),
                   sorted((asdict(lock) for lock in authority.user_locks), key=canonical),
                   sorted((asdict(case) for case in authority.cases), key=canonical),
                   sorted((asdict(req.action) for req in authority.required_actions), key=canonical),
                   sorted((asdict(fact) for fact in basis.limits.facts), key=canonical)])


def read(store: Workspace, *, current_authorization) -> Review:
    """Compare against one current cut when a trusted host still permits it.

    The host, not an arbitrary caller or a historical round, supplies access,
    immutable registered source binding, external B06 CaseEvidence and trigger
    observations. Repeated reads use a stable round key; nothing is scheduled.
    """
    if type(store) is not Workspace or (allowed := _authorized(current_authorization, store)) is None:
        return _DENIED
    access = allowed.continuation
    try:
        try:
            state = store.recover(expected=access.expected_pin)
        except WorkspacePinMismatch:
            return Review("REASSESS", "review_basis_not_current")
        task = state["task"]
        if task.project_id != access.project_id or set(state["inputs"]) != {"logical"}:
            return _DENIED
        basis = deepcopy(allowed.basis)
        if (not _sha(basis.pin) or basis.pin != state["pin"] or type(basis.generation) is not int
                or basis.generation != task.generation):
            return Review("REASSESS", "review_basis_not_current")
        grouped = _causes(allowed.causes, state["pin"])
        if grouped is None:
            return Review("HOLD", "trigger_evidence_unverified")
        ctx = continuation.read(store, current_authorization=lambda: access)
        if ctx.state != "CONTEXT" or ctx.cut is None:
            return Review("HOLD", "current_logical_context_unverified")
        if (ctx.cut.pin, ctx.cut.generation, ctx.cut.event_checkpoint) != (
                state["pin"], task.generation, state["checkpoint"]):
            return Review("REASSESS", "review_basis_not_current")

        original = _objective(state, basis.objective_source)
        config = state["configuration"]
        if original is None or config is None:
            return _UNVERIFIED
        reference = _basis_matches(basis, state, ctx, original, config)
        if reference is None:
            return _UNVERIFIED
        library = _registered_library(state, config)
        pads = tuple(sorted(original["pads"]))
        if not set(pads) <= library["pads"].keys():
            return _UNVERIFIED
        baseline, alt = compare.compare(basis.limits, library, (
            compare.Candidate("current", "USER", reference), basis.alternate),
            authority=basis.authority, budget=_ASSIGNMENT_LIMIT)["candidates"]
        base_free = _free(reference, baseline, pads)
        alternative_free = _free(basis.alternate.requirements, alt, pads)
        if base_free is not None and canonical(baseline["resource"]["analysis"]["baseline"]["assignments"]) != (
                canonical(config["assignment"]["assignments"])):
            return _UNVERIFIED

        returned = _authorized(current_authorization, store)
        if (returned is None or returned.continuation != access
                or _causes(returned.causes, state["pin"]) != grouped
                or canonical(asdict(returned.basis)) != canonical(asdict(basis))):
            return _DENIED
        try:
            final = store.recover(expected=state["pin"])
        except WorkspacePinMismatch:
            return Review("REASSESS", "review_basis_not_current")
        if (final["origin"], final["checkpoint"], final["blockers"]) != (
                state["origin"], state["checkpoint"], state["blockers"]):
            return Review("REASSESS", "review_basis_not_current")
        options = (Option("current", baseline["status"], baseline["resource"]["reason"], base_free),
                   Option(basis.alternate.candidate_id, alt["status"], alt["resource"]["reason"], alternative_free))
        if base_free is None:
            verdict, reason = "HOLD", "current_comparison_unverified"
        elif alt["status"] == "BLOCKED":
            verdict, reason = "RETAIN", "alternative_blocked"
        elif alternative_free is None:
            verdict, reason = "HOLD", "alternative_comparison_unverified"
        elif alternative_free == pads and base_free != pads:
            verdict, reason = "RECONSIDER", "alternative_meets_registered_pad_objective"
        elif set(alternative_free) - set(base_free):
            verdict, reason = "HOLD", "partial_pad_objective_improvement_only"
        else:
            verdict, reason = "RETAIN", "no_verified_improvement"
        round_id = _round(ctx.cut, basis, grouped)
        return Review(verdict, reason, ctx.cut, round_id, grouped, original["goal_id"], pads, options)
    except _ERROR:
        return _UNVERIFIED
