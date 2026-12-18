"""X02/Y01: scoped, read-only review of a locked connector and interface boundary.

The lock preflight consumes its original parent boundary and permit. Reviewing
interface exposure on a candidate needs that candidate's own fixed boundary.
The cross-version summary requires coverage on both revisions. Neither local
pin comparisons nor R00's comparison status grants write access.
"""
from dataclasses import asdict, dataclass
import re

from . import boundary, boundary_questions, identity_history, interface_locks, lock_explain
from .project import canonical, digest
from .source_checks import Source


def _name(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Scope:
    project_id: str
    parent_revision: str
    revision: str
    mode: str
    instance: tuple[str, ...]
    persistent_id: str
    interface: str

    def __post_init__(self):
        if (type(self.instance) is not tuple or not all(_name(v) for v in (
                self.project_id, self.parent_revision, self.revision, self.mode,
                *self.instance, self.persistent_id, self.interface))):
            raise ValueError("需要固定工程、父版、候选版、工况和明确的稳定连接器/接口")

    @property
    def connector(self):
        return self.instance, self.persistent_id


@dataclass(frozen=True)
class PortBinding:
    """Independent declaration mapping one stable connector to an R00 interface."""
    scope: Scope
    pins: tuple[str, ...]
    source: Source
    locator: str

    def __post_init__(self):
        if (type(self.scope) is not Scope or type(self.pins) is not tuple or not self.pins
                or not all(_name(p) for p in self.pins) or len(set(self.pins)) != len(self.pins)
                or type(self.source) is not Source or not _name(self.locator)):
            raise ValueError("端口映射需有完整字面物理脚号、独立来源和定位")

    @property
    def fingerprint(self):
        return digest(["interface-port-binding:1", asdict(self.scope), sorted(self.pins),
                       asdict(self.source), self.locator])


def boundary_digest(limits: boundary.Boundary):
    """Independent normalized boundary anchor; no permission is issued here."""
    if type(limits) is not boundary.Boundary:
        raise ValueError("需要独立固定的工程边界")
    return digest(["interface-boundary:1", limits.project_id, limits.revision,
                   sorted((asdict(f) for f in limits.facts), key=canonical)])


@dataclass(frozen=True)
class Authority:
    """Trusted project/connector scope and independently held input anchors."""
    scope: Scope
    binding_sha256: str | None
    before_view_sha256: str | None
    after_view_sha256: str | None
    parent_boundary_sha256: str | None
    current_boundary_sha256: str | None

    def __post_init__(self):
        if (type(self.scope) is not Scope or any(value is not None and not _hex(value) for value in (
                self.binding_sha256, self.before_view_sha256, self.after_view_sha256,
                self.parent_boundary_sha256, self.current_boundary_sha256))):
            raise ValueError("需要明确的工程和获准检查对象；已有锚点须为 SHA-256")


@dataclass(frozen=True)
class LockObservation:
    """Existing gate's original inputs. Supplied permits remain for preflight to judge."""
    before: interface_locks.InterfaceView
    after: interface_locks.InterfaceView
    locks: interface_locks.LockSet
    history: identity_history.History
    candidate: identity_history.Revision
    now: int
    permit: interface_locks.WritePermit | None = None
    trusted_migrations: tuple[identity_history.Migration, ...] = ()
    require: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if (type(self.before) is not interface_locks.InterfaceView or type(self.after) is not interface_locks.InterfaceView
                or type(self.locks) is not interface_locks.LockSet or type(self.history) is not identity_history.History
                or type(self.candidate) is not identity_history.Revision or type(self.now) is not int or self.now < 0
                or (self.permit is not None and type(self.permit) is not interface_locks.WritePermit)
                or type(self.trusted_migrations) is not tuple or type(self.require) is not tuple):
            raise ValueError("需要原始锁预检输入，不接受自报门禁")


def _boundary(limits, expected_sha256, scope, revision):
    if limits is None or expected_sha256 is None:
        return "boundary_source_missing"
    if (limits.project_id, limits.revision) != (scope.project_id, revision):
        return "boundary_scope_mismatch"
    try:
        return None if boundary_digest(limits) == expected_sha256 else "boundary_binding_mismatch"
    except (TypeError, ValueError, RecursionError):
        return "boundary_source_unverified"


def _lock_in_scope(data, scope):
    before, after, intent = data.before, data.after, data.locks.intent
    return ((before.logical.project_id, before.revision, before.mode) ==
            (scope.project_id, scope.parent_revision, scope.mode)
            and (after.logical.project_id, after.revision, after.mode) ==
            (scope.project_id, scope.revision, scope.mode)
            and (intent.project_id, intent.parent_revision, intent.mode) ==
            (scope.project_id, scope.parent_revision, scope.mode)
            and (data.candidate.snapshot.project_id, data.candidate.version) ==
            (scope.project_id, scope.revision)
            and data.locks.parent.project_id == data.history.head.project_id == scope.project_id)


def _local(result):
    if result is None:
        return dict(status="UNKNOWN", issues=(), blockers=(), pins=(), changes=(), categories=None)
    pins, changes = tuple(result["pins"]), tuple(result["changes"])
    blockers = {reason for row in pins for reason in row["blockers"]}
    if ("outside_whitelist" in result["preflight"]["blockers"]
            and any(not r["whitelisted"] for r in changes)):
        blockers.add("outside_whitelist")
    return dict(status=("UNKNOWN" if result["status"] != "EXPLAINED" or not pins else
                        "BLOCKED" if blockers else "NO_LOCAL_BLOCKER_OBSERVED"),
                issues=tuple(result["issues"]), blockers=tuple(sorted(blockers)),
                pins=pins, changes=changes, categories=result["categories"])


def _interface(limits, scope, revision):
    located = boundary.ActionScope(scope.project_id, revision, scope.mode)
    request = boundary_questions.ActionRequest("selected-interface", boundary.ReviewInterface(located, scope.interface))
    return boundary_questions.project(limits, located, (request,))


def _binding(binding, authority, lock_result):
    if binding is None or authority.binding_sha256 is None:
        return "port_mapping_missing"
    try:
        if binding.scope != authority.scope or binding.fingerprint != authority.binding_sha256:
            return "port_mapping_mismatch"
    except (TypeError, ValueError, RecursionError):
        return "port_mapping_unverified"
    if lock_result is None or lock_result["status"] != "EXPLAINED":
        return "port_identity_unverified"
    connector = lock_result["connector"]
    if ((tuple(connector["instance"]), connector["persistent_id"]) != binding.scope.connector
            or tuple(sorted(row["pin"] for row in lock_result["pins"])) != tuple(sorted(binding.pins))):
        return "port_pin_scope_mismatch"
    return None


def review(locks: LockObservation | None, binding: PortBinding | None, *,
           parent_boundary: boundary.Boundary | None, current_boundary: boundary.Boundary | None,
           authority: Authority):
    """Explain independent gates without treating a local result as global release."""
    if (type(authority) is not Authority or locks is not None and type(locks) is not LockObservation
            or binding is not None and type(binding) is not PortBinding
            or parent_boundary is not None and type(parent_boundary) is not boundary.Boundary
            or current_boundary is not None and type(current_boundary) is not boundary.Boundary):
        raise ValueError("需要获准的局部范围及独立锁、映射、边界来源")
    scope = authority.scope
    parent_gap = _boundary(parent_boundary, authority.parent_boundary_sha256, scope, scope.parent_revision)
    current_gap = _boundary(current_boundary, authority.current_boundary_sha256, scope, scope.revision)
    issues = [f"{side}_{why}" for side, why in (("parent", parent_gap), ("current", current_gap)) if why]

    lock_result = None
    if locks is None:
        issues.append("lock_source_missing")
    else:
        try:
            if not _lock_in_scope(locks, scope):
                issues.append("lock_scope_mismatch")
            elif parent_gap is None:
                lock_result = lock_explain.explain(
                    locks.before, locks.after, locks.locks, parent_boundary, connector=scope.connector,
                    history=locks.history, candidate=locks.candidate, now=locks.now,
                    before_fingerprint=authority.before_view_sha256, after_fingerprint=authority.after_view_sha256,
                    permit=locks.permit, trusted_migrations=locks.trusted_migrations, require=locks.require)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            issues.append("lock_source_unverified")
    global_gate = None if lock_result is None else lock_result["preflight"]
    local = _local(lock_result)

    parent, current = None, None
    mapping_gap = _binding(binding, authority, lock_result)
    if mapping_gap:
        issues.append(mapping_gap)
    else:
        for limits, revision, gap, label in ((parent_boundary, scope.parent_revision, parent_gap, "parent"),
                                               (current_boundary, scope.revision, current_gap, "current")):
            if gap is not None:
                continue
            try:
                result = _interface(limits, scope, revision)
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                issues.append(label + "_boundary_review_unverified")
                continue
            if label == "parent":
                parent = result
            else:
                current = result
    parent_status = None if parent is None else parent["actions"][0]["status"]
    current_status = None if current is None else current["actions"][0]["status"]
    gate_status = None if global_gate is None else global_gate["status"]
    if parent_status == "HOLD":
        # A correctly bound parent document can still lack the old boundary
        # facts. Keep both R00 actions as they are; current evidence is not a
        # substitute for an independently reviewed parent.
        issues.append("parent_interface_evidence_incomplete")
    if (gate_status == "FAIL" or local["status"] == "BLOCKED"
            or "REJECT" in (parent_status, current_status)):
        status = "BLOCKED"
    elif (issues or local["status"] == "UNKNOWN" or gate_status != "PASS"
          or parent_status != "COMPARABLE" or current_status not in ("COMPARABLE", "HOLD")):
        status = "UNKNOWN"
    elif current_status == "HOLD":
        status = "HOLD"
    else:
        status = "REVIEWABLE"

    return dict(status=status, project_id=scope.project_id, parent_revision=scope.parent_revision,
                revision=scope.revision, mode=scope.mode,
                connector=None if lock_result is None else lock_result["connector"],
                interface=scope.interface if mapping_gap is None else None,
                whole_lock_gate=global_gate, local_lock=local,
                parent_interface=parent, current_interface=current,
                issues=tuple(issues), write_authorized=False, authorizes_execution=False,
                physical_verification="UNKNOWN")
