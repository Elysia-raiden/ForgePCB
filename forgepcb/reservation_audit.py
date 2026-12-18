"""Z03/Y04: read-only reconciliation of verification jobs and booked usage.

Use the live controller's actual job IDs and budget pool, plus a checkpoint and
disclosure scope independently supplied by its trusted caller. This explains
bookkeeping, not checker acceptance, a provider invoice, or authority to run.
As for ContinuousVerification, the caller serializes access to the live service.
Ledger.audit reads one consistent ledger checkpoint; it is not a future hold.
Live controller evidence can show a discrepancy with that checkpoint. It cannot
detect a cold or coordinated rollback of both controller and ledger.
"""
from dataclasses import asdict, dataclass
import re
import sqlite3

from .context_ledger import Ledger
from .project import digest
from .receipts import CheckResult
from .verification_service import ContinuousVerification
from .verification_queue import Job


def _text(value):
    return type(value) is str and bool(value.strip())


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _ids(values):
    return (type(values) is tuple and all(_hex(v) for v in values)
            and len(values) == len(set(values)))


@dataclass(frozen=True)
class Authority:
    """Trusted caller's read scope, not a grant minted from the data being audited.

    job_ids permit reporting those live or historical jobs and their verified
    reservation. visible_operations separately permits listing exact unattached
    ledger operations, without guessing a job or exposing other pool entries.
    """
    project: str
    pool: str
    ledger_checkpoint: str
    job_ids: tuple[str, ...]
    visible_operations: tuple[str, ...] = ()

    def __post_init__(self):
        if (not _text(self.project) or not _text(self.pool) or not _hex(self.ledger_checkpoint)
                or not _ids(self.job_ids) or not _ids(self.visible_operations)):
            raise ValueError("需要可信预算检查点和明确的作业、操作读取范围")


def _amount(value):
    return type(value) is int and value >= 0


def _booking(row):
    """Project actual audited meters. None is not an invoice for zero."""
    if not {"upper_bound", "actual", "state", "response_hash", "page_hash",
            "wire_bytes", "input_tokens"} <= row.keys():
        return None
    bound, actual = row["upper_bound"], row["actual"]
    state, response = row["state"], row["response_hash"]
    if (not _amount(bound) or (actual is not None and not _amount(actual))
            or not _hex(row["page_hash"]) or not _amount(row["wire_bytes"])
            or row["wire_bytes"] == 0 or row["input_tokens"] is not None):
        return None
    if state == "RESERVED" and response is None and actual is None:
        status = "RESERVED"
    elif state == "RETURNED" and _hex(response):
        status = "UNMETERED" if actual is None else "SETTLED"
    else:
        # The verification service supplies a response digest on finish, even
        # when it reports ERROR. Other Ledger users may use UNCERTAIN.
        return None
    return dict(accounting=status, ledger_state=state, reserved_upper_micros=bound,
                open_hold_micros=bound if actual is None else 0, settled_micros=actual,
                budget_occupied_micros=bound if actual is None else actual,
                overrun=actual is not None and actual > bound)


def _matches(job, row):
    req = job.request
    # This is the controller's recorded identity contract, not a second
    # estimator. The cap is checked only after the exact operation+request join.
    return (row["operation"] == digest(job.job_id) and row.get("role") == "verification"
            and row.get("target_hash") == digest([req.owner, req.binding.check_id,
                                             req.binding.checker_version])
            and row.get("input_hash") == req.input_hash and _hex(req.input_hash)
            and row.get("policy_hash") == digest(asdict(req))
            and _amount(req.estimate_micros) and row.get("upper_bound") == req.estimate_micros)


def _same_return(row, original):
    # The sealed row's actual meter is separate from its response digest.
    # Check both: a valid checkpoint can seal a mismatched pair.
    return (type(original) is CheckResult and row["state"] == "RETURNED"
            and row["response_hash"] == digest(asdict(original))
            and row["actual"] == original.usage.cost_micros)


def _accepted_original(service, job):
    # Queue has no public accessor to the accepted raw CheckResult.
    # Never read a latest-by-scope or REFERENCED receipt: those can come
    # from another attempt or generation without this job being billed.
    if job.state == "DONE":
        original = service._owners[job.job_id]._receipts.get(job.job_id)
        if type(original) is CheckResult:
            return original
    return None


def _controller_conflict(active, original, finished, row):
    # Ledger identity and the full immutable request (including runtime epoch)
    # were checked first. Controller evidence is read only for that exact job.
    if active:
        return row["state"] != "RESERVED"
    if original is not None:
        return not _same_return(row, original)
    if finished is not None:
        # The service archives the actual consumed ticket even when the result
        # cannot count as engineering evidence. A reconciliation error can
        # occur before or after writing, so a matching RETURNED or a genuine
        # outstanding reservation remains possible.
        reason, original = finished
        return (reason != "reconciliation_required" or row["state"] == "RETURNED") and not _same_return(
            row, original)
    return False


def _unknown_fields(reason):
    return dict(accounting="UNKNOWN", reason=reason, ledger_state=None,
                reserved_upper_micros=None, open_hold_micros=None,
                settled_micros=None, budget_occupied_micros=None, overrun=None)


def _no_booking():
    return dict(accounting="NOT_RESERVED", reason="no_booking_at_checkpoint", ledger_state=None,
                reserved_upper_micros=0, open_hold_micros=0, settled_micros=0,
                budget_occupied_micros=0, overrun=False)


def _job_fields(job):
    bind = job.request.binding
    return dict(job_id=job.job_id, domain=bind.snapshot.snapshot_kind,
                revision=bind.snapshot.revision, generation=bind.generation,
                runtime_epoch=job.request.runtime_epoch, check_id=bind.check_id, scope=bind.scope,
                queue_state=job.state, estimate_micros=job.request.estimate_micros)


def _unavailable(reason):
    return dict(status="UNKNOWN", reason=reason, jobs=(), unassigned=(), totals=None)


def _totals(rows):
    # These are sums over verified, selected job rows only. In particular,
    # known_settled_micros doesn't present an incomplete amount as a total bill.
    sums = {f"known_{field}": sum(row[field] for row in rows if row.get(field) is not None)
            for field in ("estimate_micros", "reserved_upper_micros", "open_hold_micros",
                          "settled_micros", "budget_occupied_micros")}
    return sums | dict(unknown_estimate_jobs=sum(r.get("estimate_micros") is None for r in rows),
                       unknown_booking_jobs=sum(r["accounting"] == "UNKNOWN" for r in rows),
                       unknown_settlement_jobs=sum(r["settled_micros"] is None for r in rows))


def audit(service: ContinuousVerification, *, authority: Authority):
    """Reconcile at the pinned checkpoint without sync, claim, cancel or finish.

    Only a selected job with exact controller dispatch evidence can make an
    attributed row. An equal operation and request on the ledger is not proof
    of a claim. Separately authorized unattached operations remain ledger
    facts. Without a booking we report zero only where exact controller
    history does not require one. Cancellation alone says nothing about dispatch.
    """
    if type(service) is not ContinuousVerification or type(authority) is not Authority:
        raise ValueError("需要真实验证服务及可信读取范围")
    # The service has no public ledger accessor. Read its actual configured
    # Ledger, never another database supplied at the audit call site.
    ledger = service._ledger
    if type(ledger) is not Ledger or (ledger.budget.project, ledger.budget.pool) != (
            authority.project, authority.pool):
        return _unavailable("ledger_outside_authority")
    try:
        observed = ledger.audit()
    except (ValueError, sqlite3.Error, OSError):
        return _unavailable("ledger_unverified")
    if observed["checkpoint"] != authority.ledger_checkpoint:
        return _unavailable("checkpoint_mismatch")

    candidates = {digest(j) for j in authority.job_ids} | set(authority.visible_operations)
    entries = {}
    for row in observed["rows"]:
        operation = row.get("operation")
        if not _text(operation):
            return _unavailable("ledger_unverified")
        if operation in candidates:
            entries.setdefault(operation, []).append(row)

    # The service owns immutable requests by controller-namespaced job ID.
    # _running survives queue cancellation or a generation change. A finish
    # that consumed that ticket may be archived; an unsolicited/duplicate
    # reply does not prove dispatch. Neither source uses the ledger contents.
    # Inspect only claims/finishes of jobs this caller is allowed to see.
    selected = set(authority.job_ids)
    archived = service.archive if selected else ()
    finished = {job_id: (reason, result) for job_id, reason, result in archived
                if job_id in selected and reason != "not_dispatched_or_duplicate"
                and type(result) is CheckResult}
    jobs, attached, conflicted = [], set(), set()
    for job_id in sorted(selected):
        try:
            job = service.get(job_id)
        except KeyError:
            job = None
        if (type(job) is not Job or job.job_id != job_id
                or job.request.binding.snapshot.project_id != authority.project):
            jobs.append(dict(job_id=job_id, estimate_micros=None) | _unknown_fields("job_not_verified"))
            continue
        base = _job_fields(job)
        operation = digest(job_id)
        booked = entries.get(operation, ())
        active = job_id in service._running
        completion = finished.get(job_id)
        original = _accepted_original(service, job)
        dispatched = active or completion is not None or original is not None
        if not booked:
            fields = (_no_booking() if not dispatched and
                      job.state in ("WAITING", "QUEUED", "CANCELLED", "STALE", "REFERENCED")
                      else _unknown_fields("expected_booking_missing"))
        elif len(booked) != 1 or not _matches(job, booked[0]):
            fields = _unknown_fields("ledger_binding_mismatch")
        else:
            meters = _booking(booked[0])
            if meters is None:
                fields = _unknown_fields("ledger_booking_unverified")
            elif not dispatched:
                # No independent controller origin: do not attach or count the
                # amount, but don't erase the separately authorized ledger fact.
                fields = _unknown_fields("controller_ticket_origin_unverified")
            elif _controller_conflict(active, original, completion, booked[0]):
                conflicted.add(operation)
                fields = _unknown_fields("controller_booking_conflict")
            else:
                attached.add(operation)
                fields = meters | dict(reason="exact_operation_and_request")
        jobs.append(base | fields)

    unattached = []
    for operation in sorted(set(authority.visible_operations) - attached):
        booked = entries.get(operation, ())
        if operation in conflicted:
            fields = _unknown_fields("controller_booking_conflict")
        elif not booked:
            fields = _unknown_fields("operation_not_observed")
        elif len(booked) != 1 or booked[0].get("role") != "verification":
            fields = _unknown_fields("operation_not_verified")
        else:
            meters = _booking(booked[0])
            fields = (meters | dict(reason="no_verified_job_binding") if meters is not None
                      else _unknown_fields("ledger_booking_unverified"))
        unattached.append(dict(operation=operation) | fields)
    return dict(status="AUDITED", project=authority.project, pool=authority.pool,
                ledger_checkpoint=authority.ledger_checkpoint, jobs=tuple(jobs),
                unassigned=tuple(unattached), totals=_totals(jobs))
