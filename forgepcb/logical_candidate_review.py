"""Authorized, read-only two-candidate disclosure for a LogicalHost observation."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from dataclasses import asdict, dataclass
import os
import re
import sqlite3
from threading import RLock, get_ident

from . import configuration_admission as admission, configuration_compare as comparison
from .check_plan import ActivationKey
from .configuration_confirmation_readback import _position
from .configuration_service import _anchor
from .logical_object_facts import FactCut
from .project import digest
from .receipts import Finding
from .verification_queue import Request
from .candidate_admission_projection import review_admission

_ERRORS = (AttributeError, KeyError, IndexError, OSError, ValueError, TypeError, OverflowError,
           RecursionError, sqlite3.Error)
_OP = "candidate-review-pair"


class DisclosureGate:
    """Serialize changes against one synchronous sink handoff.

    A different thread waits for the disclosure through flush. A sink callback
    cannot wait on or mutate its own handoff; reject that call explicitly.
    """

    def __init__(self):
        self._lock = RLock()
        self._discloser = None

    @contextmanager
    def hold(self, *, disclose=False):
        who = get_ident()
        if self._discloser == who:
            raise ValueError("输出回调不能同步改变正在交付的授权或观察")
        with self._lock:
            if disclose:
                self._discloser = who
            try:
                yield
            finally:
                if disclose:
                    self._discloser = None


@dataclass(frozen=True)
class Basis:
    limits: object
    library: dict
    authority: comparison.ComparisonAuthority
    candidates: tuple[comparison.Candidate, ...]
    rule_bindings: tuple[admission.RuleBinding, ...]
    resource_budget: int = 10000


def basis_fingerprint(basis):
    """Canonical digest of existing controller registration, not an issuer."""
    if type(basis) is not Basis:
        raise ValueError("需要独立候选规则登记")
    return digest(["forgepcb.candidate-review-basis/1", asdict(basis)])


@dataclass(frozen=True)
class Permission:
    workspace_origin: str
    cut: FactCut
    observation_id: str
    candidate_ids: tuple[str, str]
    basis_sha256: str


@dataclass(frozen=True)
class Side:
    candidate: comparison.Candidate
    observations: tuple[admission.Observation, ...]


def _label(value):
    return type(value) is str and 0 < len(value) <= 180 and value.strip() == value and value.isprintable()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def selection(msg):
    if (type(msg) is not dict or set(msg) != {"op", "observation_id", "candidate_ids"}
            or msg["op"] != _OP or not _label(msg["observation_id"])):
        raise ValueError("候选复核只允许本次观察和两项候选键")
    chosen = msg["candidate_ids"]
    if (type(chosen) is not list or len(chosen) != 2
            or not all(map(_label, chosen)) or chosen[0] == chosen[1]):
        raise ValueError("需要两项不重复的候选")
    return tuple(chosen)


def _scope(permission, basis):
    if (type(permission) is not Permission or type(permission.cut) is not FactCut
            or not _sha(permission.workspace_origin) or not _label(permission.observation_id)
            or type(permission.candidate_ids) is not tuple or len(permission.candidate_ids) != 2
            or not all(map(_label, permission.candidate_ids)) or len(set(permission.candidate_ids)) != 2
            or not _sha(permission.basis_sha256) or type(basis) is not Basis):
        return False
    cut, authority = permission.cut, basis.authority
    if (not _sha(cut.pin) or not _sha(cut.event_checkpoint)
            or type(cut.generation) is not int or cut.generation < 1
            or type(authority) is not comparison.ComparisonAuthority
            or (authority.project_id, authority.revision) != (cut.project_id, cut.revision)
            or type(basis.candidates) is not tuple or len(basis.candidates) != 2
            or any(type(c) is not comparison.Candidate for c in basis.candidates)
            or {c.candidate_id for c in basis.candidates} != set(permission.candidate_ids)
            or type(basis.rule_bindings) is not tuple or not basis.rule_bindings
            or any(type(b) is not admission.RuleBinding for b in basis.rule_bindings)):
        return False
    registered = {c.candidate_id: digest(c.requirements) for c in basis.candidates}
    return (type(basis.resource_budget) is int and 0 < basis.resource_budget <= 10000
            and len({r.slot for r in basis.rule_bindings}) == len(basis.rule_bindings)
            and all((r.project_id, r.revision, r.generation, r.requirements_sha256)
                    == (cut.project_id, cut.revision, cut.generation, registered.get(r.slot.candidate_id))
                    and r.slot.domain == "logical" for r in basis.rule_bindings)
            and basis_fingerprint(basis) == permission.basis_sha256)


def _project(basis, sides, chosen):
    observations, unavailable = [], set()
    for registered in basis.candidates:
        key = registered.candidate_id
        entries = [row for row in sides if type(row.candidate) is comparison.Candidate
                   and row.candidate.candidate_id == key]
        if len(entries) != 1 or entries[0].candidate != registered:
            unavailable.add(key)
            continue
        supplied = entries[0].observations
        if (type(supplied) is not tuple or any(type(o) is not admission.Observation
                                                or o.slot.candidate_id != key for o in supplied)):
            unavailable.add(key)
            continue
        observations.extend(supplied)
    result = review_admission(
        basis.limits, basis.library, basis.candidates, tuple(observations), authority=basis.authority,
        rule_bindings=basis.rule_bindings, selected_candidate_ids=chosen, resource_budget=basis.resource_budget)
    # The retained registration is not today's candidate original. Do not
    # present that side as reviewable while its candidate is unavailable.
    result["candidates"] = tuple(
        dict(candidate_id=row["candidate_id"], admission_status="UNKNOWN", review_state="UNKNOWN",
             source_state="UNVERIFIED", reason="candidate_original_unverified",
             evidence=(), verification=(), original_gaps=())
        if row["candidate_id"] in unavailable else row for row in result["candidates"])
    return _present(result)


def _present(value):
    """Render plan descriptors without exposing a queue request or its raw snapshot."""
    if type(value) is Request:
        b = value.binding
        return dict(check_id=b.check_id, scope=b.scope, generation=b.generation,
                    estimate_micros=value.estimate_micros, disposition="PLAN_ONLY")
    if type(value) in (ActivationKey, Finding):
        return _present(asdict(value))
    if type(value) is dict and all(type(k) is str for k in value):
        return {k: _present(v) for k, v in value.items()}
    if type(value) in (list, tuple):
        return tuple(_present(v) for v in value)
    if value is None or type(value) in (str, bool, int):
        return value
    raise ValueError("有未核实的候选回包字段")


class CandidateReviewSession:
    """One independently pinned pair, separate from any operation-receipt grant.

    Keep detached originals. Owner updates (including removal/replacement) must
    use publish; external mutable files are not implicitly covered. The epoch
    prevents a changed-and-restored material from reviving an in-flight view.
    """

    def __init__(self, permission, basis, sides=()):
        self._gate = DisclosureGate()
        self._permission = deepcopy(permission)
        self._retired = False
        self._epoch = 0
        self._material = None
        self.publish(basis, sides)

    @property
    def observation_id(self):
        return self._permission.observation_id

    def publish(self, basis, sides):
        with self._gate.hold():
            if self._retired:
                raise ValueError("已撤回的候选许可不得补发")
            self._epoch += 1
            self._material = None
            if type(sides) is not tuple or any(type(row) is not Side for row in sides):
                raise ValueError("需要本机逐侧留存原件")
            self._material = deepcopy((basis, sides))

    def retire(self):
        with self._gate.hold():
            self._retired = True
            self._epoch += 1
            self._material = None

    def deliver(self, service, key, pin, chosen, current, position, stack):
        deny = {"status": "HOLD"}
        p = self._permission
        try:
            if (type(p) is not Permission or p.workspace_origin != service.workspace_origin
                    or p.observation_id != key or type(p.cut) is not FactCut or p.cut.pin != pin
                    or set(p.candidate_ids) != set(chosen)):
                return deny
            with self._gate.hold():
                if self._retired or self._material is None:
                    return deny
                epoch, (basis, sides) = self._epoch, deepcopy(self._material)
            if not _scope(p, basis) or not current():
                return deny
            db_id, origin_id = service.database_path.stat(), service.origin_path.stat()
            with service._workspace() as workspace:
                if _position(workspace.recover(expected=pin)) != p.cut:
                    return deny
            output = _project(basis, sides, chosen)
            # Do not keep host/authority locks during admission calculations.
            # Final lock order: observation -> Workspace -> candidate permission.
            # Transfer successful protection through serialization, write and flush
            # by using the same ExitStack boundary as the existing stdio service.
            with ExitStack() as final:
                final.enter_context(position.hold(disclose=True))
                if not current():
                    return deny
                guard = final.enter_context(service._workspace(write=True))
                # Existing write-intent guard excludes sanctioned Workspace
                # commits but changes no seal row. Refuse contention, do not
                # wait for a competing writer while holding the host position.
                guard._db.execute("PRAGMA busy_timeout=0")
                if _position(guard.recover(expected=pin)) != p.cut:
                    return deny
                final.enter_context(guard._delivery_guard(pin, p.cut.generation,
                                                           fixed_pin=True, require_clear=False))
                final.enter_context(self._gate.hold(disclose=True))
                if (self._retired or epoch != self._epoch or not current()
                        or not os.path.samestat(db_id, service.database_path.stat())
                        or not os.path.samestat(origin_id, service.origin_path.stat())
                        or _anchor(service.origin_path) != p.workspace_origin):
                    return deny
                stack.callback(final.pop_all().close)
                return dict(status="REVIEWED", observation_id=key, comparison=output, read_only=True,
                            authorizes_confirmation=False, authorizes_dispatch=False,
                            authorizes_write=False, authorizes_execution=False)
        except _ERRORS:
            return deny
