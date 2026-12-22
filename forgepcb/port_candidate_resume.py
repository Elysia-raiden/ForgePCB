"""Host-only first read and continuation of one port and one candidate.

No authority or current pin comes from the request. The embedding host owns
the live callback and a one-way retirement Event; this reader neither issues
grants nor opens public routes. Both projections share one real recovered
head, followed by independent recovery after the terminal authority callback.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import os
from threading import Event
from time import monotonic_ns

from . import configuration_changes, port_candidate_dependencies as dependencies
from .configuration_service import ConfigurationService, _anchor
from .logical_object_facts import FactCut
from .source_checks import Source
from .transactions import WorkspacePinMismatch


@dataclass(frozen=True, repr=False)
class ResumeAccess:
    """Independently held authority for this exact Workspace and mode.

    The issuer approves all listed ports, not merely the selected target. The
    same-process deadline uses ``monotonic_ns()``. Only the owner sets the
    retirement signal, and never clears it or reuses a retired grant.
    """
    candidate: dependencies.CandidateAccess
    permitted_mode_ports: frozenset[str]
    expires_ns: int
    retired: Event


def _hold(reason, *, state="HOLD"):
    return dict(state=state, reason=reason, cursor=None)


def _lifetime(access):
    if access.retired.is_set():
        return "task_authority_retired"
    if monotonic_ns() >= access.expires_ns:
        return "task_authority_expired"
    return None


def _authority(workspace, authorize):
    if not callable(authorize):
        return None, "task_authority_unavailable"
    try:
        access = authorize(workspace)  # The request is deliberately not supplied.
    except Exception:
        return None, "task_authority_unavailable"
    if (type(access) is not ResumeAccess or type(access.candidate) is not dependencies.CandidateAccess
            or type(access.permitted_mode_ports) is not frozenset
            or any(type(port) is not str or not dependencies._ID.fullmatch(port) for port in access.permitted_mode_ports)
            or type(access.expires_ns) is not int or type(access.retired) is not Event):
        return None, "task_authority_unavailable"
    grant, scope = access.candidate, access.candidate.scope
    if (grant.workspace is not workspace or grant.candidate_semantics is not True
            or grant.complete_mode_occupancy is not True or type(scope) is not dependencies.CandidateScope
            or scope.workspace_origin != workspace.origin or type(scope.cut) is not FactCut
            or type(scope.cut.pin) is not str or not dependencies._PIN.fullmatch(scope.cut.pin)
            or type(scope.cut.generation) is not int or type(scope.library) is not Source
            or not dependencies._valid_selection(scope.target, scope.candidate)):
        return None, "task_authority_unavailable"
    return access, _lifetime(access)


def _complete_delta(delta, cut):
    if delta["state"] != "DELTA":
        return _hold(delta["reason"] or "task_delta_unverified", state=delta["state"]), None
    cursor, events = delta["cursor"], delta["changes"]
    if (cursor is None or delta["next_page"] is not None or delta["remaining_changes"] != 0
            or delta["total_changes"] != len(events)):
        return _hold("task_delta_requires_more_verified_pages"), None
    # Only pack a complete native delta whose fields can all be recovered
    # from the envelope. Do not silently erase a future protocol addition.
    reconstruction = dict(state="DELTA", status="OK", reason=None, head=cursor | {"mode": cut.mode},
                          baseline=None, changes=events, total_changes=len(events), remaining_changes=0,
                          next_page=None, cursor=cursor)
    if delta != reconstruction:
        return _hold("task_delta_not_losslessly_representable"), None
    return None, (cursor, events)


def _complete_baseline(result, scope):
    if result["state"] != "BASELINE":
        return _hold(result["reason"] or "task_baseline_unverified", state=result["state"]), None
    cursor, baseline = result["cursor"], result["baseline"]
    cut = scope.cut
    if (type(cursor) is not dict or type(baseline) is not dict or set(baseline) != {scope.target}
            or baseline[scope.target]["state"] != "CONFIRMED"
            or (cursor["scope"], cursor["origin"], cursor["project_id"], cursor["revision"],
                cursor["generation"], cursor["event_checkpoint"], cursor["workspace_pin"])
            != ([scope.target], scope.workspace_origin, cut.project_id, cut.revision,
                cut.generation, cut.event_checkpoint, cut.pin)):
        return _hold("task_current_baseline_unverified"), None
    # Do not give the consumer a cursor if any native first-read fields
    # would be dropped or would have to be inferred across cuts.
    reconstructed = dict(state="BASELINE", status="OK", reason=None, head=cursor | {"mode": cut.mode},
                         baseline=baseline, changes=[], total_changes=0, remaining_changes=0,
                         next_page=None, cursor=cursor)
    if result != reconstructed:
        return _hold("task_baseline_not_losslessly_representable"), None
    return None, (cursor, baseline)


def read_initial(service: ConfigurationService, request: dict, *, authorize=None):
    """Read the current scoped first packet without an old cursor.

    The same independent ResumeAccess as read() is required. No current
    cut, library, or permission can be supplied by the caller.
    """
    return _read(service, request, authorize=authorize, initial=True)


def read(service: ConfigurationService, request: dict, *, authorize=None):
    """Read one task for a trusted in-process host; never acknowledge refusal.

    ``request`` has only ``target``, ``candidate``, and the complete old
    ``since``. ``authorize(workspace)`` is supplied independently by the host
    and returns a live ``ResumeAccess`` for this exact read-only handle.
    """
    return _read(service, request, authorize=authorize, initial=False)


def _read(service, request, *, authorize, initial):
    keys = {"target", "candidate"} if initial else {"target", "candidate", "since"}
    if (type(service) is not ConfigurationService or type(request) is not dict
            or request.keys() != keys or (not initial and type(request["since"]) is not dict)
            or not dependencies._valid_selection(request["target"], request["candidate"])):
        return _hold("task_request_invalid")
    target, candidate = request["target"], request["candidate"]
    try:
        since = None if initial else deepcopy(request["since"])
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            access, stopped = _authority(workspace, authorize)
            if stopped is not None:
                return _hold(stopped)
            scope = access.candidate.scope
            if (target, candidate) != (scope.target, scope.candidate):
                return _hold("task_selection_not_authorized")
            pin = scope.cut.pin
            state = workspace.recover(expected=pin)
            cut = dependencies._cut(state)
            if cut != scope.cut or state["origin"] != scope.workspace_origin:
                return _hold("task_cut_mismatch")

            change = configuration_changes.pull(state, scope=(target,), since=since, page=None, limit=50)
            stopped, position = _complete_baseline(change, scope) if initial else _complete_delta(change, cut)
            if stopped is not None:
                return stopped
            cursor, payload = position
            base, proposed = dependencies._prepare(state, cut, target, candidate)
            if proposed is None:
                return _hold(base["reason"] or "task_candidate_unverified")
            if proposed != scope:
                return _hold("task_library_or_scope_mismatch")
            members = state["configuration"]["effective_requirements"]["modes"].get(cut.mode)
            if (type(members) is not list or not members or len(set(members)) != len(members)
                    or set(members) != access.permitted_mode_ports
                    or target.removeprefix("port/") not in access.permitted_mode_ports):
                return _hold("complete_current_mode_disclosure_not_authorized")
            if stopped := _lifetime(access):
                return _hold(stopped)
            selected = dependencies._authorized_projection(state, cut, base, proposed)
            if selected["state"] != "VERIFIED":
                return _hold(selected["reason"] or "task_candidate_unverified")

            end_access, stopped = _authority(workspace, authorize)
            if stopped is not None or end_access != access:
                return _hold(stopped or "task_authority_changed")
            # The independent terminal recovery follows the last external
            # callback, including writers which run inside that callback.
            terminal = workspace.recover(expected=pin)
            if (dependencies._cut(terminal) != cut or not os.path.samestat(opened, service.database_path.stat())
                    or _anchor(service.origin_path) != scope.workspace_origin):
                return _hold("task_workspace_cut_moved")
            if stopped := _lifetime(end_access):
                return _hold(stopped)

            if initial:
                return dict(state="BASELINE", baseline=payload, selected=selected, cursor=cursor)

            events = payload
            reasons = []
            if events:
                reasons.append("confirmed_target_changes_since_cursor")
            if since["workspace_pin"] != pin:
                reasons.append("candidate_direct_occupancy_rechecked_at_new_cut")
            next_action = ("keep_confirmed_lock_review_direct_occupancy"
                           if selected["target"]["lock_effect"] == "EXCLUDED_BY_CURRENT_LOCK"
                           else "review_direct_occupancy_without_modification"
                           if selected["dependency"]["state"] == "DIRECT_OVERLAP"
                           else "review_unknowns_without_modification")
            return dict(state="CONTEXT", reasons=reasons, next_action=next_action, selected=selected,
                        cursor=cursor, changes=events)
    except WorkspacePinMismatch:
        return _hold("task_workspace_pin_mismatch")
    except dependencies._ERRORS:
        return _hold("task_read_unverified")
