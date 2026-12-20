"""Invite a fresh P05 review from independently issued, bounded RC recurrence.

The trusted host supplies three separate facts: current P04/P05 authority,
registered recurrence policy with verifier time, and the exact independent
historical issuance cut. None is inferred from the other two or from a view.
No writes, scheduling, current circuit result or closure are produced here.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import os
from pathlib import Path
import sqlite3

from . import logical_continuation as p04, logical_direction_review as p05
from .circuit_current_receipts import VerifierClock
from .circuit_evidence import CHECK_ID
from .circuit_finding_history import ReviewFailure, ReviewOriginal
from .circuit_finding_issuer import IssuedCut, read_issued_history
from .circuit_session import _open_ledger
from .configuration_service import ConfigurationService
from .context_ledger import Budget
from .project import canonical, digest
from .source_checks import Source
from .transaction_inputs import parse
from .transactions import Workspace, WorkspacePinMismatch


POLICY_REFERENCE = "forgepcb.logical-recurrence-policy"
POLICY_FORMAT = POLICY_REFERENCE + "/1"
_MAX_BYTES = 8192
_ERRORS = (OSError, sqlite3.Error, AttributeError, KeyError, IndexError, TypeError,
           ValueError, RecursionError, RuntimeError, OverflowError)
_TARGET = ("domain", "mode", "check_id", "checker_version", "scope", "rule_id", "object_id", "roots")


@dataclass(frozen=True, repr=False)
class ArchiveAccess:
    """Externally retained issuance cut and disjoint, existing read-only inputs."""

    cut: IssuedCut
    control: Path
    ledger: Path
    budget: Budget
    artifacts: Path
    indexes: Path


@dataclass(frozen=True, repr=False)
class AnomalyAccess:
    continuation: p04.Access
    basis: p05.Basis
    policy_source: Source
    policy_text: str = field(repr=False)
    clock: VerifierClock
    archive: ArchiveAccess


@dataclass(frozen=True)
class VerifiedRecurrence:
    verified_occurrences: int
    threshold: int


@dataclass(frozen=True)
class AnomalyFollowup:
    state: str
    reason: str
    review: p05.Review
    recurrence: VerifiedRecurrence | None = None


class _Hold(ValueError):
    pass


def _document(grant):
    source, text = grant.policy_source, grant.policy_text
    if (type(source) is not Source or source.reference != POLICY_REFERENCE or type(text) is not str
            or not 0 < len(text) <= _MAX_BYTES):
        raise _Hold("repeat_failure_policy_unverified")
    raw = text.encode("utf-8")
    if len(raw) > _MAX_BYTES or sha256(raw).hexdigest() != source.sha256:
        raise _Hold("repeat_failure_policy_unverified")
    try:
        policy = parse(text)
    except (ValueError, TypeError, RecursionError):
        raise _Hold("repeat_failure_policy_unverified") from None
    if (type(policy) is not dict or set(policy) != {"format", "origin", "project_id", "disclosure_sha256",
                "objective_source", "target", "threshold", "clock_domain", "valid_from", "expires_at"}
            or policy["format"] != POLICY_FORMAT or type(policy["threshold"]) is not int
            or not 2 <= policy["threshold"] <= 1000
            or type(policy["valid_from"]) is not int or type(policy["expires_at"]) is not int
            or not 0 <= policy["valid_from"] < policy["expires_at"]):
        raise _Hold("repeat_failure_policy_unverified")
    target = policy["target"]
    if (type(target) is not dict or target.keys() != {*_TARGET, "finding_id"}
            or (target["domain"], target["check_id"]) != ("logical", CHECK_ID)
            or not all(p04._name(target[key]) for key in _TARGET if key != "roots")
            or not target["object_id"].startswith("case/") or not p05._sha(target["finding_id"])
            or type(target["roots"]) is not list or not 1 <= len(target["roots"]) <= 12
            or not all(map(p04._name, target["roots"])) or len(set(target["roots"])) != len(target["roots"])
            or target["object_id"] not in target["roots"]):
        raise _Hold("repeat_failure_scope_unverified")
    if (type(grant.clock) is not VerifierClock or grant.clock.domain != policy["clock_domain"]
            or not policy["valid_from"] <= grant.clock.tick < policy["expires_at"]):
        raise _Hold("repeat_failure_policy_not_current")
    return policy


def _capture(store, grant):
    if (type(grant) is not AnomalyAccess or type(grant.continuation) is not p04.Access
            or grant.continuation.store is not store or type(grant.basis) is not p05.Basis
            or type(grant.archive) is not ArchiveAccess or type(grant.archive.cut) is not IssuedCut):
        raise _Hold("repeat_failure_authority_unavailable")
    policy = _document(grant)
    access, archive = grant.continuation, grant.archive
    cut = archive.cut
    if ((cut.origin, cut.workspace_pin) != (store.origin, access.expected_pin)
            or not all(p05._sha(x) for x in (cut.origin, cut.workspace_pin, cut.index_sha256, cut.ledger_checkpoint))
            or type(cut.control_epoch) is not int or cut.control_epoch < 0
            or type(archive.budget) is not Budget or archive.budget.project != access.project_id
            or not all(isinstance(x, Path) and x.is_absolute()
                       for x in (archive.control, archive.ledger, archive.artifacts, archive.indexes))):
        raise _Hold("repeat_failure_archive_unverified")
    if ((policy["origin"], policy["project_id"], policy["disclosure_sha256"]) != (
            store.origin, access.project_id, p04._scope(access, store.origin))
            or policy["target"]["object_id"] not in access.targets
            or type(grant.basis.objective_source) is not Source
            or policy["objective_source"] != asdict(grant.basis.objective_source)):
        raise _Hold("repeat_failure_scope_unverified")
    basis = deepcopy(grant.basis)
    identity = canonical([(access.project_id, access.expected_pin, access.requirement_ids, access.targets,
                           access.protected_objects), asdict(basis), asdict(grant.policy_source),
                          asdict(cut), asdict(archive.budget), *map(str, (
                              archive.control, archive.ledger, archive.artifacts, archive.indexes))])
    return policy, basis, identity


def _files(service, archive):
    # Authority, workspace, evidence and replica are distinct physical roles;
    # merely quoting paths (including a hardlink) cannot create independence.
    database, anchor = service.database_path, service.origin_path
    control, ledger, originals, replicas = archive.control, archive.ledger, archive.artifacts, archive.indexes
    paths = (database, anchor, control, ledger, originals, replicas)
    if any(path.is_symlink() or path.resolve(strict=True) != path for path in paths):
        raise _Hold("repeat_failure_archive_unverified")
    if (not all(path.is_file() for path in paths[:4]) or not all(path.is_dir() for path in paths[4:])
            or any(path.is_relative_to(folder) for path in paths[:4] for folder in paths[4:])
            or originals.is_relative_to(replicas) or replicas.is_relative_to(originals)):
        raise _Hold("repeat_failure_archive_unverified")
    identity = tuple((s.st_dev, s.st_ino) for s in map(os.stat, paths))
    if len(set(identity)) != len(identity):
        raise _Hold("repeat_failure_archive_unverified")
    return identity


def _live(store, access, basis, policy):
    state = store.recover(expected=access.expected_pin)
    task = state["task"]
    if ((task.project_id, task.mode) != (access.project_id, policy["target"]["mode"])
            or set(state["inputs"]) != {"logical"} or state["blockers"] or state["active_operation"] is not None
            or (basis.pin, basis.generation) != (state["pin"], task.generation)):
        raise _Hold("repeat_failure_scope_unverified")
    objective = p05._objective(state, basis.objective_source)
    if (objective is None or objective["goal_id"] not in access.requirement_ids
            or objective["goal_id"] not in dict(task.requirements)):
        raise _Hold("repeat_failure_current_objective_unverified")
    design = state["inputs"]["logical"]
    matching = [case for case in design.cases if ("case/" + case.scope, case.mode) ==
                (policy["target"]["object_id"], task.mode)]
    if len(matching) != 1:
        raise _Hold("repeat_failure_scope_unverified")
    return p04._current_cut(state, design, access)


def _archive(service, store, archive, target):
    before = _files(service, archive)
    ledger, _ = _open_ledger(archive.ledger, archive.budget, write=False, create=False, allow_missing=False)
    cut = archive.cut
    read = read_issued_history(store, ledger, archive.artifacts, archive.indexes, control_path=archive.control,
                               expected_origin=cut.origin, expected_pin=cut.workspace_pin,
                               include_cut=True, include_recheck_proof=True)
    if (read["state"] != "VERIFIED_HISTORY" or read.get("trusted_cut") != cut
            or type(read.get("_review_rc_failures")) is not tuple or before != _files(service, archive)):
        raise _Hold("repeat_failure_archive_unverified")
    rows = read["_review_rc_failures"]
    matched = []
    for item in rows:
        if type(item) is not ReviewFailure or type(item.original) is not ReviewOriginal:
            raise _Hold("repeat_failure_archive_unverified")
        row = item.original
        if item.finding_id != target["finding_id"] or any(
                getattr(row, key) != (tuple(target[key]) if key == "roots" else target[key]) for key in _TARGET):
            continue
        if row.coverage != "COMPLETE":
            raise _Hold("repeat_failure_archive_unverified")
        matched.append(row)
    # These are occurrences accepted by the source, not displays, indexes
    # synthesized by the caller, unique titles or distinct waveform hashes.
    for name in ("job_id", "acceptance_order"):
        if len({getattr(row, name) for row in matched}) != len(matched):
            raise _Hold("repeat_failure_archive_unverified")
    if any(old.acceptance_order >= new.acceptance_order or old.generation > new.generation
           for old, new in zip(matched, matched[1:])):
        raise _Hold("repeat_failure_archive_unverified")
    return before, tuple(matched)


def _read_hold(reason, *, moved=False):
    state = "REASSESS" if moved else "HOLD"
    return AnomalyFollowup(state, reason, p05.Review(state, reason))


def read_anomaly(service: ConfigurationService, *, authorize) -> AnomalyFollowup:
    """Only a currently permitted, independently proved recurrence may advise."""
    if type(service) is not ConfigurationService or not callable(authorize):
        return _read_hold("repeat_failure_authority_unavailable")
    approved = observed = denial = None
    last_tick = -1

    def get_grant(store):
        nonlocal approved, last_tick
        try:
            grant = authorize(store)
            policy, basis, identity = _capture(store, grant)
        except _Hold:
            raise
        except Exception:
            raise _Hold("repeat_failure_authority_unavailable") from None
        if approved is not None and identity != approved:
            raise _Hold("repeat_failure_authority_changed")
        if grant.clock.tick < last_tick:
            raise _Hold("repeat_failure_policy_not_current")
        approved, last_tick = identity, grant.clock.tick
        return grant, policy, basis

    def current(store):
        nonlocal observed, denial
        try:
            grant, policy, basis = get_grant(store)
            permit = grant.continuation
            cut = _live(store, permit, basis, policy)
            files, rows = _archive(service, store, grant.archive, policy["target"])
            if len(rows) < policy["threshold"]:
                raise _Hold("repeat_failure_threshold_not_proved")
            anchor = [store.origin, permit.project_id, policy["disclosure_sha256"], policy["target"]]
            fact = "anomaly/" + digest(["forgepcb.logical-recurrence/1", anchor])
            proof = digest(["forgepcb.logical-recurrence-evidence/1", anchor, asdict(grant.policy_source),
                            [asdict(row) for row in rows]])
            witness = (grant.archive, policy["target"], files, rows, cut,
                       VerifiedRecurrence(len(rows), policy["threshold"]))
            if observed is not None and witness != observed:
                raise _Hold("repeat_failure_archive_changed")
            observed = witness
            return p05.Access(permit, (p05.Cause("ANOMALY", fact, proof, permit.expected_pin),), basis)
        except WorkspacePinMismatch:
            denial = "repeat_failure_cut_moved"
        except _Hold as error:
            denial = str(error)
        except _ERRORS:
            denial = "repeat_failure_archive_unverified"
        return None

    def project(store, authorize_current):
        nonlocal denial
        review = p05.read(store, current_authorization=authorize_current)
        if denial is None and observed is not None and review.state in ("RETAIN", "RECONSIDER"):
            archive, target, files, rows, cut, _ = observed
            try:
                # Recheck the original issuer/physical roles after the actual
                # P05 comparison. The archive reader itself verifies the real
                # Workspace at that exact external cut during and after replay.
                if review.cut != cut or _archive(service, store, archive, target) != (files, rows):
                    denial = "repeat_failure_archive_changed"
            except WorkspacePinMismatch:
                denial = "repeat_failure_cut_moved"
            except _Hold as error:
                denial = str(error)
            except _ERRORS:
                denial = "repeat_failure_archive_unverified"
        return review

    def finalize(store, review):
        nonlocal denial
        if denial is None and observed is not None and review.state in ("RETAIN", "RECONSIDER"):
            try:
                # Actual workspace recovery and custody checks have completed.
                # This final trusted host snapshot checks both permissions and
                # time; it can only withhold, never grant a cached review.
                get_grant(store)
            except _Hold as error:
                denial = str(error)
        return review

    review = service._operate_with_current_read_authority(
        current, project, p05.Review("HOLD", "workspace_binding_unavailable"), finalize=finalize)
    if review.reason == "workspace_binding_unavailable":
        return _read_hold(review.reason)
    if denial is not None:
        return _read_hold(denial, moved=denial == "repeat_failure_cut_moved")
    if observed is None or review.state not in ("RETAIN", "RECONSIDER"):
        return _read_hold(review.reason, moved=review.state == "REASSESS")
    return AnomalyFollowup("CURRENT", "verified_accepted_recurrence", review, observed[-1])
