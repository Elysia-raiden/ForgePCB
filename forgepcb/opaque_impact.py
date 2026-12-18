"""Read-only impact checklist for independently admitted original observations.

A region is the adapter's literal affected-region label, not a coordinate
window inferred from the native location. A projection is not a new read
capability, a complete inventory, or permission to alter the original.
"""
from dataclasses import dataclass, field
import re

from . import adapters


def _token(value):
    return type(value) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value) is not None


def _label(value):
    return type(value) is str and bool(value.strip())


def _action(action):
    return action in ("generate", "modify")


@dataclass(frozen=True)
class Request:
    """One caller-chosen report token, capture, and region to assess."""

    token: str
    observation: adapters.Observation | None = field(repr=False)
    scope: adapters.Scope
    action: str = "modify"

    def __post_init__(self):
        if not _token(self.token) or type(self.scope) is not adapters.Scope or not _action(self.action):
            raise ValueError("需要明确的片区请求")


@dataclass(frozen=True)
class SourceAccess:
    """A separately authorized diagnostic handle, never an original-line grant.

    Exact descriptor equality, not a matching native ID or a locator prefix,
    binds this token to its observed evidence. Only the token is returned.
    """

    token: str
    evidence: adapters.Gap | adapters.Opaque = field(repr=False)

    def __post_init__(self):
        if not _token(self.token) or type(self.evidence) not in (adapters.Gap, adapters.Opaque):
            raise ValueError("需要已获准的诊断句柄")


@dataclass(frozen=True)
class ReadGrant:
    """Independently held actual read and current region disclosure permission.

    The trusted producer/authorizer keeps the exact immutable observation
    from the admitted adapter read and the reviewed version/domain. The
    reviewed read scope and the requested impact region are separate. This
    in-process boundary does not authenticate a caller-minted grant, extend
    an original-byte grant, or match a substitute capture by equal labels.
    """

    observation: adapters.Observation = field(repr=False)
    project_id: str
    revision: str
    read_scope: adapters.Scope
    region_scope: adapters.Scope
    action: str = "modify"
    sources: tuple[SourceAccess, ...] = field(default=(), repr=False)

    def __post_init__(self):
        if (type(self.observation) is not adapters.Observation or not _label(self.project_id)
                or not _label(self.revision) or type(self.read_scope) is not adapters.Scope
                or type(self.region_scope) is not adapters.Scope or not _action(self.action)
                or type(self.sources) is not tuple or any(type(s) is not SourceAccess for s in self.sources)
                or len({s.token for s in self.sources}) != len(self.sources)
                or len({s.evidence for s in self.sources}) != len(self.sources)):
            raise ValueError("需要独立版本、读取域及当前片区授权")


def _domain(scope):
    return scope.object_kind, scope.mode


def _unavailable(token):
    return dict(token=token, status="UNKNOWN", blockers=("scope_unavailable",), next_evidence=(), sources=())


def _current(request, grants):
    obs = request.observation
    candidates = (g for g in grants if g.observation is obs and g.region_scope == request.scope
                  and g.action == request.action)
    grant = next(candidates, None)
    if grant is None or next(candidates, None) is not None or type(obs) is not adapters.Observation:
        return None
    if (type(obs.scope) is not adapters.Scope
            or (obs.project_id, obs.revision, obs.scope) != (grant.project_id, grant.revision, grant.read_scope)
            or _domain(obs.scope) != _domain(request.scope)
            or obs.status not in ("READ", "UNKNOWN")
            or obs.action not in ("read", "readback") or type(obs.profile) is not adapters.Profile
            or not _label(obs.capability_evidence)
            or obs.capability_evidence != obs.profile.evidence_for(obs.action, obs.scope)):
        return None
    return grant


def _check(request, grants):
    grant = _current(request, grants)
    if grant is None:
        return _unavailable(request.token)
    obs = grant.observation
    target = request.scope
    if (type(obs.gaps) is not tuple or any(type(item) is not adapters.Gap for item in obs.gaps)
            or type(obs.opaque) is not tuple or any(type(item) is not adapters.Opaque for item in obs.opaque)):
        return _unavailable(request.token)
    try:
        native_blockers = set(adapters.mutation_blockers(obs, request.action))
        relevant = tuple(item for item in obs.opaque if item.affects(target))
        read_covers_target = obs.scope == target
        if read_covers_target:
            blockers = native_blockers
        else:
            # Do not promote or re-label the source Observation. For a
            # different region its global incompleteness/counts do not tell
            # us which original is at issue here; this is only a projection.
            blockers = native_blockers & {"read_only_adapter_port"}
            blockers.add("unverified_region_coverage")
            if obs.profile.evidence_for(request.action, target) is None:
                blockers.add("undeclared_capability")
            if obs.profile.evidence_for("readback", target) is None:
                blockers.add("missing_readback_capability")
        next_evidence = []
        if relevant:
            blockers.add("unsupported_influence")
            next_evidence.append("verify_native_influence")
        # Gap has no adapter-certified region field. Even a name or locator
        # matching a regional opaque item cannot narrow this diagnostic.
        if obs.gaps:
            blockers.add("unresolved_native_gap")
            next_evidence.append("confirm_missing_native_evidence")
        if not read_covers_target or (obs.status != "READ" and not (relevant or obs.gaps)):
            next_evidence.append("obtain_independent_region_read")
        status = ("NEEDS_EVIDENCE" if relevant or obs.gaps else "UNKNOWN"
                  if not read_covers_target or obs.status != "READ" else "NO_OBSERVED_INFLUENCE")
        sources = []
        for access in sorted(grant.sources, key=lambda row: row.token):
            kind = "GAP" if type(access.evidence) is adapters.Gap else "OPAQUE"
            rows = obs.gaps if kind == "GAP" else relevant
            if rows.count(access.evidence) == 1:
                sources.append({"token": access.token, "kind": kind,
                                "request": "confirm_missing_native_evidence" if kind == "GAP"
                                else "verify_native_influence"})
        return dict(token=request.token, status=status, blockers=tuple(sorted(blockers)),
                    next_evidence=tuple(next_evidence), sources=tuple(sources))
    except (TypeError, ValueError, AttributeError):
        return _unavailable(request.token)


def review(requests: tuple[Request, ...], *, current_access: tuple[ReadGrant, ...] | None = None) -> dict:
    """Return scoped evidence needs, never whole-board or write clearance.

    Only caller-chosen request tokens and separately granted diagnostic
    handles are public. No native path, record identity, raw bytes or count
    of withheld rows is exposed. Missing, stale or wrong-domain permissions
    have the same outward form as an unavailable observation.
    """
    if (type(requests) is not tuple or any(type(row) is not Request for row in requests)
            or len({row.token for row in requests}) != len(requests)):
        raise ValueError("片区请求须具唯一回执标识")
    grants = (current_access if type(current_access) is tuple
              and all(type(grant) is ReadGrant for grant in current_access) else ())
    return {"scope": "observed_opaque_impact", "authorizes_write": False,
            "items": tuple(_check(row, grants) for row in sorted(requests, key=lambda r: r.token)),
            "unverified": ("unobserved_native_influence", "physical_connectivity",
                           "editor_write_or_manufacturing")}
