"""Host-only P02 read of one declared pinmux alternative in one confirmed mode.

Public target/lock facts and the additional semantic disclosure are separate.
Despite inspecting the registered pinmux internally, this reader grants neither
original bytes, pin allocation, physical validation, nor write permission.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import os
import re
import sqlite3

from . import configuration_query, configuration_workflow as workflow, resources
from .configuration_service import ConfigurationService, _anchor
from .logical_object_facts import FactCut
from .project import digest
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch


_ID = re.compile(r"[a-zA-Z0-9_]{1,128}")
_PIN = re.compile(r"[0-9a-f]{64}")
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError, sqlite3.Error)
_PINMUX_MAX_BYTES = 2 * 1024 * 1024
_MAX_PORTS = 128
_LIMITATIONS = ("configuration_namespace_only", "current_declared_mode_only",
                "no_controller_aliases_across_instance_ids", "physical_endpoints_and_firmware_unverified",
                "board_supply_is_not_bus_level", "bus_level_and_receiver_limits_unverified",
                "no_feasibility_or_engineering_acceptance")


@dataclass(frozen=True, repr=False)
class CandidateScope:
    workspace_origin: str
    cut: FactCut
    target: str
    candidate: str
    library: Source


@dataclass(frozen=True, repr=False)
class CandidateAccess:
    """Independent host decision, neither a source locator nor a byte grant."""
    workspace: Workspace
    scope: CandidateScope
    candidate_semantics: bool = False
    complete_mode_occupancy: bool = False


def _held(reason):
    return dict(state="HOLD", reason=reason, cut=None, target=None, candidate=None,
                dependency=dict(state="UNKNOWN"), read_only=True)


def _partial(base, reason):
    return base | dict(state="PARTIAL", reason=reason)


def _cut(state):
    if set(state["inputs"]) != {"logical"} or state["active_operation"] is not None or state["blockers"]:
        raise ValueError("logical configuration read unavailable")
    task, logical = state["task"], state["inputs"]["logical"]
    if (logical.project_id, logical.stackup.scope.mode) != (task.project_id, task.mode):
        raise ValueError("workspace project or mode mismatched")
    return FactCut(task.project_id, state["pin"], logical.revision, task.generation, task.mode, state["checkpoint"])


def _authorize(callback, workspace, scope):
    if not callable(callback):
        return None
    try:
        grant = callback(workspace, scope)
    except Exception:
        return None
    if (type(grant) is CandidateAccess and grant.workspace is workspace and type(grant.scope) is CandidateScope
            and grant.scope == scope and grant.candidate_semantics is True and grant.complete_mode_occupancy is True):
        return grant
    return None


def _source(pin):
    return workflow._pin({k: pin[k] for k in ("reference", "revision", "sha256")})


def _registered(task, pin, *, unique_ref=False):
    (source, text), = ((r, body) for r, body in task.sources if r.reference == pin.reference
                       and (unique_ref or r.revision == pin.revision))
    if source != pin or len(text) > _PINMUX_MAX_BYTES:
        raise ValueError("unverified source identity or size")
    raw = text.encode("utf-8")
    if len(raw) > _PINMUX_MAX_BYTES or sha256(raw).hexdigest() != pin.sha256:
        raise ValueError("unverified registered source bytes")
    return workflow._strict_object(text)


def _public_target(query, config, target, candidate):
    view = query["rows"][target]
    lock = view.get("lock")
    lock_sources = [s for s in query["sources"] if lock is not None and
                    all(s.get(k) == v for k, v in lock["source"].items())]
    lock_proof = lock_sources[0] if len(lock_sources) == 1 else None
    projected_lock = None if lock_proof is None else dict(instance=lock["instance"], source=lock_proof)
    recorded = target.removeprefix("port/") in config["locks"]
    if recorded and projected_lock is None:
        lock_effect = "UNVERIFIED"
    elif projected_lock is None:
        lock_effect = "NO_RECORDED_LOCK"
    else:
        lock_effect = "EXCLUDED_BY_CURRENT_LOCK" if projected_lock["instance"] != candidate else "MATCHES_CURRENT_LOCK"
    return dict(id=target, declared_candidates=view["requirements"]["instances"],
                effective_candidates=view["effective_requirements"]["instances"],
                assignment=view["assignment"], mode_state=query["rows"].get("mode/"+query["mode"]),
                lock=projected_lock, lock_effect=lock_effect, sources=query["sources"],
                public_query_gaps=query["gaps"],
                pullups_ohm={k[7:]: v for k, v in query["rows"].items() if k.startswith("pullup/")})


def _proof_signals(indexed, instance, roles):
    # Both locators are RFC6901 pointers into the single named library Source.
    return {role: indexed[instance][role] | dict(
        function_locator=workflow._path("functions", instance, role),
        pad_locator=workflow._path("pads", indexed[instance][role]["pad"])) for role in sorted(roles)}


def _active_allocations(mode, data, raw, effective, functions, lib):
    """Check the binding of the actual allocation before reporting any absence."""
    if (len(raw["ports"]) > _MAX_PORTS or len(effective["ports"]) > _MAX_PORTS
            or not workflow._requirements_shape(raw) or not workflow._requirements_shape(effective)):
        raise ValueError("unsupported allocation inventory")
    resources.validate(raw, lib, functions)
    resources.validate(effective, lib, functions)
    if (set(raw["ports"]) != set(effective["ports"]) or
            {k: v for k, v in raw.items() if k != "ports"} != {k: v for k, v in effective.items() if k != "ports"}):
        raise ValueError("effective configuration boundary moved")
    for name, row in raw["ports"].items():
        bound = effective["ports"][name]
        if (not set(bound["instances"]) <= set(row["instances"])
                or bound["signals"] != row["signals"] or bound["peer"] != row["peer"]):
            raise ValueError("effective port is not a narrowing")

    execution = data["execution"]
    if (data["status"] != "FEASIBLE" or data["scope"] != "pin_assignment"
            or data["execution_digest"] != digest(execution)
            or execution["requirements"] != digest(effective) or execution["library"] != digest(lib)):
        raise ValueError("current assignment basis unverified")
    members = set(effective["modes"][mode])
    modes, assignments = data["modes"][mode], data["assignments"]
    if modes.keys() != effective["ports"].keys() or assignments.keys() != modes.keys():
        raise ValueError("mode occupancy coverage incomplete")
    taken = set(effective["fixed"])
    active = {}
    for port, state in sorted(modes.items()):
        if port not in members:
            if state != "high_z_required":
                raise ValueError("inactive endpoint has no confirmed state")
            continue
        allocation, requested = assignments[port], effective["ports"][port]
        instance = allocation["instance"]
        if state != instance or instance not in requested["instances"]:
            raise ValueError("instance outside active mode binding")
        expected = {role: pin | {"net": requested["signals"][role], "peer": requested["peer"][role]}
                    for role, pin in functions[instance].items()}
        if allocation["signals"] != expected:
            raise ValueError("committed role-to-pad binding unverified")
        pads = {p["pad"] for p in expected.values()}
        if pads & taken:
            raise ValueError("committed occupancy not disjoint")
        taken.update(pads)
        active[port] = instance
    return active


def _project(state, fact_cut, scope, cfg):
    task = state["task"]
    policy = _registered(task, _source(cfg["policy"]), unique_ref=True)
    if workflow._policy(policy) != scope.library:
        raise ValueError("policy and library binding mismatch")
    lib = _registered(task, scope.library)
    if not workflow._library_shape(lib):
        raise ValueError("unsupported pinmux original")
    functions = resources.capabilities(lib)
    raw, effective = cfg["requirements"], cfg["effective_requirements"]
    active = _active_allocations(fact_cut.mode, cfg["assignment"], raw, effective, functions, lib)
    selected_port = scope.target.removeprefix("port/")
    if selected_port not in active:
        raise ValueError("target lacks active current assignment")
    expected_roles = raw["ports"][selected_port]["signals"].keys()
    if scope.candidate not in functions or functions[scope.candidate].keys() != expected_roles:
        raise ValueError("alternative role set is unverified")

    signals = _proof_signals(functions, scope.candidate, expected_roles)
    by_pad = {p["pad"]: role for role,p in signals.items()}
    intersections = []
    for port, instance in active.items():
        if port == selected_port:
            continue  # Replacing the selected port does not race with its own allocation.
        matched = {role: by_pad[pad["pad"]] for role, pad in functions[instance].items() if pad["pad"] in by_pad}
        controller = instance == scope.candidate
        if matched or controller:
            endpoints = _proof_signals(functions, instance, matched)
            intersections.append(dict(object_id="port/"+port, instance=instance,
                                      same_controller_id=controller,
                                      instance_locator=workflow._path("functions", instance),
                                      pad_matches=[dict(role=role, candidate_role=matched[role], pin=endpoints[role])
                                                   for role in sorted(matched)]))
    for pad in sorted(effective["fixed"].keys() & by_pad.keys()):
        role = by_pad[pad]
        intersections.append(dict(object_id="fixed-pad/"+pad, pad=pad, candidate_role=role,
                                  declared_net=effective["fixed"][pad],
                                  locator=workflow._path("configuration", "requirements", "fixed", pad)))
    return dict(state="VERIFIED", reason=None, candidate=dict(instance=scope.candidate, device=lib["device"],
                package=lib["package"], source=asdict(scope.library), signals=signals,
                instance_locator=workflow._path("functions",scope.candidate)),
                dependency=dict(state="DIRECT_OVERLAP" if intersections else "NO_DIRECT_OVERLAP_IN_SCOPE",
                                mode=fact_cut.mode, intersections=intersections))


def _valid_selection(target, candidate):
    return (type(target) is str and target.startswith("port/") and bool(_ID.fullmatch(target[5:]))
            and type(candidate) is str and bool(_ID.fullmatch(candidate)))


def _prepare(state, cut, target, candidate):
    """Project public facts and the proposed binding from an already pinned recovery."""
    view = configuration_query.query(state, target=target)
    if view["status"] != "OK":
        return _held(view["gaps"][0] if view["gaps"] else "current_target_unverified"), None
    cfg = state["configuration"]
    base = dict(state="PARTIAL", reason=None, cut=asdict(cut),
                target=_public_target(view, cfg, target, candidate), candidate=None,
                dependency=dict(state="UNKNOWN"), limitations=_LIMITATIONS, read_only=True)
    row = base["target"]
    if candidate not in row["declared_candidates"]:
        return _partial(base, "candidate_not_declared"), None
    if row["assignment"] is not None and candidate == row["assignment"]["instance"]:
        return _partial(base, "candidate_already_assigned"), None
    if row["mode_state"] is None:
        return _partial(base, "target_not_active_in_current_mode"), None
    return base, CandidateScope(state["origin"], cut, target, candidate, _source(cfg["library"]))


def _authorized_projection(state, cut, base, scope):
    """Only callers which verified their independent live grant may use this."""
    try:
        return base | _project(state, cut, scope, state["configuration"])
    except _ERRORS:
        return _partial(base, "candidate_or_mode_coverage_unverified")


def read(service: ConfigurationService, *, expected_pin, target, candidate, authorize=None):
    """Read one same-mode dependency closure; the host can only narrow disclosure.

    ``authorize(workspace, requested_scope)`` supplies the typed live permission
    independently. The scope argument is a proposed binding, not a grant. A
    false or stale result leaves only existing current public target facts.
    """
    if (type(service) is not ConfigurationService or type(expected_pin) is not str or not _PIN.fullmatch(expected_pin)
            or not _valid_selection(target, candidate)):
        return _held("invalid_port_candidate_request")
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=expected_pin)
            cut = _cut(state)
            base, scope = _prepare(state, cut, target, candidate)
            if base["state"] == "HOLD":
                return base
            result = base
            if scope is not None:
                grant = _authorize(authorize, workspace, scope)
                if grant is None:
                    result = _partial(base, "candidate_authority_unavailable")
                else:
                    result = _authorized_projection(state, cut, base, scope)
                    if _authorize(authorize, workspace, scope) != grant:
                        result = _partial(base, "candidate_authority_changed")
            # One common cut for every fact. Recheck after the last external
            # callback so a competing writer cannot leave an old public target.
            terminal = workspace.recover(expected=expected_pin)
            if (_cut(terminal) != cut or not os.path.samestat(opened, service.database_path.stat())
                    or _anchor(service.origin_path) != state["origin"]):
                return _held("workspace_cut_or_identity_changed")
            return result
    except WorkspacePinMismatch:
        return _held("workspace_pin_mismatch")
    except _ERRORS:
        return _held("workspace_or_target_unverified")
