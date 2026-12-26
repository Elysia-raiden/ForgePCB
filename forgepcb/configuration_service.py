"""Shared offline configuration service for the CLI and local workbench.

The Workspace journal remains the single authority. Actor names are supplied
by the caller and recorded, not authenticated here. No method starts a check,
dispatches a model, or writes native design data.
"""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sqlite3
from typing import NotRequired, TypedDict

from .configuration_changes import ChangeCursor, ChangePage, ChangePull, changes_for_service
from .configuration_seed import ConfigurationSeed
from .project import canonical, digest


class ConfigurationSnapshot(TypedDict):
    status: str
    project_id: str
    generation: int
    revision: str
    pin: str
    event_checkpoint: str
    configuration: dict | None
    configuration_status: str
    first_check_binding: NotRequired[dict]
    sources: list | None
    verification: dict | None
    verification_plan: dict
    last_confirmation: dict | None
    events: list[dict]
    workspace_blockers: tuple[str, ...]
    next_action: str
    logical: NotRequired[dict]


class ConfigurationQuery(TypedDict):
    status: str
    target: str
    project_id: str
    revision: str
    generation: int
    mode: str
    pin: str
    event_checkpoint: str
    rows: dict
    sources: list
    comparison: dict | None
    gaps: list[str]
    workspace_blockers: tuple[str, ...]
    scope: str


class ConditionalCandidate(TypedDict):
    state: str
    action: str
    port: str
    requested_instance: str
    witnessed_instance: str
    selected: dict[str, str]
    preserved_locks: dict[str, str]
    pending_lock_source: dict
    can_confirm: bool


class ResourceOptions(TypedDict):
    state: str
    option_domains: dict[str, list[str]]
    selected: dict[str, str] | None
    exhaustive: bool
    conditional_state: str
    conditional_candidates: list[ConditionalCandidate]
    conditional_checked_ports: list[str]
    conditional_unverified_ports: list[str]
    conditional_truncated: bool
    conditional_exhaustive: bool


class ConfigurationCandidate(TypedDict):
    status: str
    preview_digest: str | None
    configuration: dict
    conflicts: list[dict]
    sources: list
    verification: dict
    scope: list
    pin: str
    workspace_blockers: tuple[str, ...]
    confirmation_blockers: list[str]
    can_confirm: bool
    resource_options: ResourceOptions
    project_id: NotRequired[str]
    revision: NotRequired[str]
    generation: NotRequired[int]


class ConfigurationConfirmation(TypedDict):
    state: str
    event: dict
    impact: dict
    configuration: dict
    previous_configuration: dict | None
    confirmation: dict


def _existing(path, mode):
    path = path.resolve(strict=True)
    if not path.is_file():
        raise ValueError("工作区数据库必须是已有的文件")
    # SQLite's default connection could silently create an empty DB if the file disappears.
    return sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)


def _anchor(path):
    if not path.is_file():
        raise ValueError("缺少单独保存的工作区锚点文件")
    value = path.read_text(encoding="ascii").removesuffix("\n")
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("工作区锚点格式不符")
    return value


def _show(state) -> ConfigurationSnapshot:
    from .configuration_verification import read_plan

    task = state["task"]
    logical = state["inputs"].get("logical")
    if logical is None:
        raise ValueError("工作区缺少逻辑工程")
    events = [event.record() for event in state["events"]]
    saved = state["configuration_confirmation"]
    preview = saved["confirmation"]["preview"] if saved is not None else None
    if saved is None:
        configuration_status = "NOT_CONFIGURED"
    elif (saved["event"]["revision"] == logical.revision
          and preview["generation"] + 1 == task.generation):
        configuration_status = "CONFIRMED_CURRENT"
    else:
        configuration_status = "HISTORICAL_CONFIRMATION"
    result: ConfigurationSnapshot = {
        "status": "OK",
        "project_id": task.project_id,
        "generation": task.generation,
        "revision": logical.revision,
        "pin": state["pin"],
        "event_checkpoint": state["checkpoint"],
        "configuration": state["configuration"],
        "configuration_status": configuration_status,
        "sources": preview["sources"] if preview is not None else None,
        "verification": preview["verification"] if preview is not None else None,
        "verification_plan": read_plan(state),
        "last_confirmation": saved,
        "events": events,
        "workspace_blockers": state["blockers"],
        "next_action": state["next_action"],
    }
    # Only a recovered explicit root establishes this scope, never the presence
    # of a plan. This describes confirmation history, not an execution verdict.
    if state.get("first_checks") is not None:
        phase = {"NOT_CONFIGURED": "BOUND", "CONFIRMED_CURRENT": "APPLIED",
                 "HISTORICAL_CONFIRMATION": "HISTORICAL"}[configuration_status]
        result["first_check_binding"] = dict(from_generation=1, to_generation=2, state=phase)
    return result


def _resource_options(preview: dict) -> dict:
    """Project only the existing allocator facts; this is not a second solve."""
    config = preview["configuration"]
    effective = config.get("effective_requirements", {})
    locks = config.get("locks", {})
    option_domains = {}
    for port, fields in sorted(effective.get("ports", {}).items()):
        allowed = fields["instances"]
        if port in locks:
            # Even an early stop must not display a prohibited alternative as
            # eligible; a locked instance excluded by the draft leaves no option.
            bound = locks[port]["instance"]
            allowed = [bound] if bound in allowed else []
        option_domains[port] = list(allowed)
    assignment = config.get("assignment")
    if assignment is None:
        state, selected = "NOT_EVALUATED", None
    elif assignment["status"] == "FEASIBLE":
        state = "FEASIBLE_WITNESS"
        selected = {port: row["instance"] for port, row in sorted(assignment["assignments"].items())}
    else:
        state, selected = "NO_FEASIBLE_ASSIGNMENT", None
    # Per-port domains are not a Cartesian set of legal assignments. The
    # allocator returns one full witness or a proof of no assignment, not an
    # exhaustive explicit list of feasible assignments.
    return dict(state=state, option_domains=option_domains, selected=selected,
                exhaustive=state == "NO_FEASIBLE_ASSIGNMENT")


def _conditional_lock_witnesses(task, logical, draft, preview: dict) -> dict:
    """Suggest only witnessed edits of unconfirmed draft locks, never a receipt."""
    from .configuration_workflow import (
        POLICY_REFERENCE, _path, _policy, _saved_resource_locks, _source_index,
        _strict_copy, _strict_object, evaluate,
    )

    result = dict(conditional_state="NOT_APPLICABLE", conditional_candidates=[],
                  conditional_checked_ports=[], conditional_unverified_ports=[],
                  conditional_truncated=False, conditional_exhaustive=False)
    config = preview["configuration"]
    assignment = config.get("assignment")
    if preview["status"] != "CONFLICT" or not assignment or assignment["status"] != "INFEASIBLE":
        return result

    try:
        candidate = _strict_copy(draft)
        (policy_content,) = (content for source, content in _source_index(task).values()
                             if source.reference == POLICY_REFERENCE)
        policy = _strict_object(policy_content)
        _policy(policy)
        hard_ports = policy["locks"].keys() | _saved_resource_locks(logical).keys()
    except (TypeError, ValueError, KeyError, RecursionError):
        return result | dict(conditional_state="SOURCES_UNVERIFIED")

    locks = config["locks"]
    requested = candidate.get("locks", {})
    eligible = {}
    draft_sha256 = digest(candidate)
    for conflict in preview["conflicts"]:
        for side in conflict["sides"]:
            port = side.get("port")
            if port not in requested or port in hard_ports:
                continue
            source = dict(reference="forgepcb.configuration-lock-intent", revision=logical.revision,
                          sha256=draft_sha256, locator=_path("locks", port))
            if (side.get("instance") == requested[port]
                    and side.get("lock_source") == source
                    and locks.get(port) == dict(instance=requested[port], source=source)):
                eligible[port] = source
    if not eligible:
        return result | dict(conditional_state="NO_AUTHORIZED_PENDING_LOCK")

    # One unlocked search and at most one exact-witness recheck per port. The
    # original verdict and digest are never substituted with diagnostic results.
    all_ports = sorted(eligible)
    checked = all_ports[:4]
    result.update(conditional_state="NO_VERIFIED_CANDIDATE", conditional_checked_ports=checked,
                  conditional_truncated=len(checked) != len(all_ports))
    for port in checked:
        preserved = {p: row["instance"] for p, row in sorted(locks.items()) if p != port}
        trial = _strict_copy(candidate)
        del trial["locks"][port]
        relaxed = evaluate(task, logical, trial)
        if relaxed["status"] == "UNKNOWN":
            result["conditional_unverified_ports"].append(port)
        if relaxed["status"] != "READY":
            continue
        witness = relaxed["configuration"]["assignment"]["assignments"][port]["instance"]
        if witness == requested[port]:
            continue
        trial["locks"][port] = witness
        exact = evaluate(task, logical, trial)
        if exact["status"] != "READY":
            result["conditional_unverified_ports"].append(port)
            continue
        verified = exact["configuration"]
        selected = {p: row["instance"] for p, row in sorted(verified["assignment"]["assignments"].items())}
        verified_locks = {p: row["instance"] for p, row in verified["locks"].items()}
        if (selected.keys() != candidate["requirements"]["ports"].keys()
                or verified_locks != preserved | {port: witness}
                or any(selected.get(p) != instance for p, instance in verified_locks.items())):
            result["conditional_unverified_ports"].append(port)
            continue
        result["conditional_candidates"].append(dict(
            state="ACTION_REQUIRED", action="REPLACE_PENDING_DRAFT_LOCK_AND_PREVIEW",
            port=port, requested_instance=requested[port], witnessed_instance=witness,
            selected=selected, preserved_locks=preserved, pending_lock_source=eligible[port],
            can_confirm=False))
    if result["conditional_candidates"]:
        result["conditional_state"] = "WITNESSED"
    return result


def _preview(state, draft) -> ConfigurationCandidate:
    from .configuration_workflow import evaluate

    task = state["task"]
    logical = state["inputs"].get("logical")
    if logical is None:
        raise ValueError("工作区缺少逻辑工程")
    preview = evaluate(task, logical, draft)
    blockers = list(state["blockers"])
    if ("logical", "configuration") not in task.rules:
        blockers.append("configuration_not_allowed")
    if any((domain, key) == ("logical", "configuration") for domain, key, _ in task.locks):
        blockers.append("configuration_fact_locked")
    if preview["status"] == "READY" and canonical(preview["configuration"]) == logical.configuration:
        blockers.append("configuration_unchanged")
    if preview["status"] == "READY" and state.get("first_checks") is not None:
        from .configuration_transition import first_check_blocker
        issue = first_check_blocker(task, logical, preview["configuration"], state["first_checks"])
        if issue is not None:
            blockers.append(issue["code"])
            preview = preview | dict(status="CONFLICT" if issue["conflicts"] else "UNKNOWN",
                                     conflicts=[issue])
    return preview | {
        "pin": state["pin"],
        "workspace_blockers": state["blockers"],
        "confirmation_blockers": blockers,
        "can_confirm": preview["status"] == "READY" and not blockers,
        "resource_options": (_resource_options(preview)
                             | _conditional_lock_witnesses(task, logical, draft, preview)),
    }


@dataclass(frozen=True, init=False)
class ConfigurationService:
    """A local project locator, not a persistent connection or a write grant.

    Open verifies the supplied independent origin against the actual database.
    An optional expected pin at open validates that read only; the caller keeps
    each trusted current pin and sends it when making a pinned read or write.
    Different frontends must not invent or infer a confirmation authorization.
    """
    database_path: Path
    origin_path: Path
    workspace_origin: str

    def __init__(self):
        raise TypeError("use ConfigurationService.open with an independent origin file")

    @classmethod
    def open(cls, db: Path, origin: Path, *, expected_pin: str | None = None) -> "ConfigurationService":
        service = cls._locate(db, origin)
        service._recover(expected_pin)
        return service

    @classmethod
    def _locate(cls, db: Path, origin: Path) -> "ConfigurationService":
        """Prepare a locator only; never use it as verified Workspace state."""
        origin = Path(origin)
        anchor = _anchor(origin)
        database = Path(db).resolve(strict=True)
        anchor_file = origin.resolve(strict=True)
        if database.samefile(anchor_file):
            raise ValueError("工作区数据库和锚点必须是独立文件")
        service = object.__new__(cls)
        object.__setattr__(service, "database_path", database)
        object.__setattr__(service, "origin_path", anchor_file)
        object.__setattr__(service, "workspace_origin", anchor)
        return service

    @classmethod
    def initialize(cls, db: Path, origin: Path, bundle: dict, *, first_checks=None) -> ConfigurationSnapshot:
        """Explicit creation-time opt-in only. There is no cross-file atomic publication."""
        from .event_inputs import LogicalDesign
        from .transaction_inputs import TaskPackage, decode
        from .transactions import Workspace

        db, origin = Path(db), Path(origin)
        if type(bundle) is not dict or set(bundle) != {"task", "logical"}:
            raise ValueError("初始输入必须只含 task 和 logical")
        task = decode(TaskPackage, bundle["task"])
        logical = decode(LogicalDesign, bundle["logical"])
        task.check({"logical": logical})
        if task.generation != 1:
            raise ValueError("初始任务代次必须为 1")
        if logical.configuration is not None:
            raise ValueError("初始配置只能通过确认事务产生")
        if first_checks is not None:
            from .configuration_transition import FirstChecks
            if type(first_checks) is not FirstChecks:
                raise ValueError("首次配置需要独立的检查约束")
            first_checks.validate(task, logical)
        if db.resolve() == origin.resolve():
            raise ValueError("工作区数据库和锚点必须是独立文件")
        if not origin.parent.is_dir() or origin.exists() or origin.is_symlink():
            raise ValueError("工作区锚点必须是现有目录中的新文件")
        with db.open("xb"):
            pass
        with closing(_existing(db, "rw")) as connection:
            workspace = Workspace.create(connection, task, logical=logical, first_checks=first_checks)
            state = workspace.recover()
        with origin.open("x", encoding="ascii", newline="\n") as stream:
            stream.write(workspace.origin + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return _show(state) | {"status": "INITIALIZED"}

    @contextmanager
    def _workspace(self, *, write=False):
        from .transactions import Workspace

        # Refuse a changed identity instead of adopting a different project
        # simply because the caller retained the same service object.
        if _anchor(self.origin_path) != self.workspace_origin:
            raise ValueError("独立工作区锚点已改变，请重新打开工程")
        with closing(_existing(self.database_path, "rw" if write else "ro")) as connection:
            yield Workspace(connection, self.workspace_origin)

    def continuation(self, *, authorize, prior=None):
        """Read bounded P04 context through the same independently opened project.

        Only a trusted local host supplies authorize. It is called with this
        specific read-only Workspace on both sides of the read, and must use
        independent current scope authority rather than request data or prior.
        This is not a CLI option, a grant authority or a write route.
        """
        from .logical_continuation import Continuation, read

        return self._operate_with_current_read_authority(
            authorize,
            lambda workspace, current: read(workspace, current_authorization=current, prior=prior),
            Continuation("UNAVAILABLE", ("workspace_binding_unavailable",)),
        )

    def direction_review(self, *, authorize):
        """Read a scoped advisory comparison from an independently trusted host.

        The supplied callback must bind current evidence and permissions to the
        exact read-only Workspace. UI selection is not authorization; nothing
        returned by this method authorizes adoption, dispatch or release.
        """
        from .logical_direction_review import Review, read

        return self._operate_with_current_read_authority(
            authorize,
            lambda workspace, current: read(workspace, current_authorization=current),
            Review("HOLD", "workspace_binding_unavailable"),
        )

    def _operate_with_current_read_authority(self, authorize, project, unavailable, *, finalize=None):
        # Optional host-only delivery check on this same open read handle.
        # It runs after the projection's storage reads and final custody check.
        try:
            database_at_open = self.database_path.stat()
            with self._workspace() as workspace:
                def current_authorization():
                    if _anchor(self.origin_path) != self.workspace_origin:
                        return None
                    access = authorize(workspace)
                    if _anchor(self.origin_path) != self.workspace_origin:
                        return None
                    return access

                result = project(workspace, current_authorization)
                # Each projection has one final recovery after the last authority
                # callback; the independent locator must still name this project.
                if (not os.path.samestat(database_at_open, self.database_path.stat())
                        or _anchor(self.origin_path) != self.workspace_origin):
                    return unavailable
                return result if finalize is None else finalize(workspace, result)
        except (OSError, ValueError, sqlite3.Error):
            return unavailable

    def _recover(self, expected_pin):
        with self._workspace() as workspace:
            return workspace.recover(expected=expected_pin)

    def show(self, *, expected_pin: str | None = None, include_logical: bool = False) -> ConfigurationSnapshot:
        if include_logical and not expected_pin:
            raise ValueError("导出完整逻辑输入必须给出可信尾针 --pin")
        state = self._recover(expected_pin)
        result = _show(state)
        if include_logical:
            from .transaction_inputs import encode

            result["logical"] = encode(state["inputs"]["logical"])
        return result

    def query(self, target: str, *, expected_pin: str, since_revision: str | None = None) -> ConfigurationQuery:
        from .configuration_query import query

        if type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin):
            raise ValueError("按对象查询须给出可信工作区尾针")
        return query(self._recover(expected_pin), target=target, since_revision=since_revision)

    def resistor_origin(self, target: str, *, expected_pin: str, binding) -> dict:
        """Locate a value with a caller-trusted current ResistorBinding, not a receipt."""
        from .resistor_origin import locate

        if type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin):
            raise ValueError("核查电阻原件须给出可信工作区尾针")
        return locate(self._recover(expected_pin), target, binding)

    def feedback_topology(self, *, expected_pin: str, binding) -> dict:
        """Trace one independently declared two-resistor feedback network."""
        from .feedback_topology import identify

        if type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin):
            raise ValueError("核查反馈拓扑须给出可信工作区尾针")
        return identify(self._recover(expected_pin), binding)

    def feedback_nominal(self, *, expected_pin: str, binding, review) -> dict:
        """Read a reviewed ideal setpoint; no engineering receipt or solver run."""
        from .feedback_nominal import assess

        if type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin):
            raise ValueError("核查反馈标称值须给出可信工作区尾针")
        return assess(self._recover(expected_pin), binding, review)

    def feedback_roles(self, target: str, *, expected_pin: str, authorize=None) -> dict:
        """Compare an authorized synthetic role use, without issuing a grant."""
        from .feedback_roles import read

        return read(self, target, expected_pin=expected_pin, authorize=authorize)

    def changes(self, *, expected_pin: str, scope: tuple[str, ...], since: ChangeCursor | None = None,
                page: ChangePage | None = None, limit: int = 5) -> ChangePull:
        """Read only committed scoped changes; pagination never acknowledges them."""
        return changes_for_service(self, expected_pin=expected_pin, scope=scope,
                                   since=since, page=page, limit=limit)

    def seed(self, *, expected_pin: str) -> ConfigurationSeed:
        """Read the independently registered draft suggestion at this exact pin."""
        from .configuration_seed import read

        if type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin):
            raise ValueError("从工程开始须给出可信工作区尾针")
        return read(self._recover(expected_pin))

    def preview(self, draft: dict, *, expected_pin: str | None = None) -> ConfigurationCandidate:
        return _preview(self._recover(expected_pin), draft)

    def confirm(self, draft: dict, *, expected_pin: str, preview_digest: str, actor: str,
                operation_id: str) -> ConfigurationConfirmation:
        # Do not precheck the live pin here. Workspace recognizes an exact
        # duplicate by its original operation before rejecting new stale writes.
        with self._workspace(write=True) as workspace:
            return workspace.confirm_configuration(draft, pin=expected_pin, operation_id=operation_id,
                                                   actor=actor, preview_digest=preview_digest)
