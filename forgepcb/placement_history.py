"""Reconstruct placement issues at an independently witnessed cut, never a release.

The serial controller supplies the exact ordered admissions (including rejected
deliveries) and retains the expected manifest digest outside the archive.
Payment alone cannot prove admission. Only one fixed catalogue and policy for
the full native verification ledger are supported; no live work is restored.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import re
import sqlite3

from . import placement_check, rule_inputs
from .context_ledger import Ledger
from .project import canonical, digest
from .rules import Rule, Selector
from .transaction_inputs import parse
from .transactions import Workspace
from .verification_queue import Job, from_activation
from .verification_service import Policy, _claim_identity, _payload

FORMAT = "forgepcb.placement-history/1"
_ARCHIVED = frozenset(("reconciliation_required", "workspace_blocked", "stale_binding",
                       "not_current_running", "sequence_gap", "runtime_inputs_changed"))
_FIELDS = {"job_id", "workspace_pin", "task_generation", "queue_generation",
           "disposition", "observed_pin", "recheck", "result"}


@dataclass(frozen=True)
class Authority:
    origin: str
    workspace_pin: str
    ledger_checkpoint: str
    manifest_sha256: str


def _sha(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _cuts(state):
    """Separate dispatchable cuts from observed arrivals in the replayed log.

    A committed version's parent_pin can be the armed writer's tail, not
    the earlier version's live claim pin. Do not assign a claim to that tail.
    """
    if set(state["inputs"]) != {"native"} or state["blockers"]:
        raise ValueError("native history unavailable")
    tail, ready, active, index = None, False, False, 0
    versions = state["versions"]
    cuts, arrivals = {}, {}
    for position, entry in enumerate(state["evidence"], 1):
        previous, tail = tail, digest([position, tail, canonical(entry)])
        if position == 1:
            continue
        action, outcome = entry["action"], entry["result"]["state"]
        if action == "initialize":
            ready = True
        elif action == "native":
            active = True
        elif action == "observe":
            active = outcome == "READBACK_REQUIRED"
        elif action not in ("task", "arm_native"):
            raise ValueError("unsupported workspace action")
        if outcome in ("REBOUND", "COMMITTED"):
            index += 1
            if versions[index]["parent_pin"] != previous:
                raise ValueError("wrong version prefix")
        if ready:
            arrivals[tail] = position
            if not active and not versions[index]["task"].blockers:
                cuts[tail] = (position, versions[index])
    if tail != state["pin"] or tail not in cuts or index + 1 != len(versions):
        raise ValueError("incomplete native history")
    return cuts, arrivals


def _verify(record, row, version, plan, policy):
    job = record["job_id"]
    generation = record["queue_generation"]
    if (not _sha(job) or type(generation) is not int or type(record["task_generation"]) is not int
            or generation < record["task_generation"] or record["task_generation"] != version["task"].generation):
        raise ValueError("wrong job or generation")
    activation, = (item for item in plan["activations"] if item["input_hash"] == row["input_hash"]
                   and item["scope"] == record["result"]["scope"])
    placement_check.validate(activation, record["recheck"])
    native = version["inputs"]["native"]
    request = from_activation(native.snapshot(), generation, plan, activation, **asdict(policy))
    if request.wait_reason:
        raise ValueError("undispatchable placement")
    wire = _payload(Job(job, request, "RUNNING"), native, activation=activation)
    # Pure integer replay, not a reservation, dispatch or new admission.
    result = placement_check._measure(wire, activation, record["recheck"])
    actual = asdict(result)
    expected = dict(operation=digest(job), role="verification", **_claim_identity(request),
                    page_hash=digest(wire), wire_bytes=len(wire.encode()), input_tokens=None,
                    upper_bound=request.estimate_micros, state="RETURNED",
                    actual=result.usage.cost_micros, response_hash=digest(actual))
    if canonical(expected) != canonical(row) or canonical(actual) != canonical(record["result"]):
        raise ValueError("wire, receipt or settlement mismatch")
    return result


def _project(state, rows, records, rules, policy):
    if type(records) is not list or len(records) != len(rows) or not records:
        raise ValueError("need a complete verification ledger")
    if not rules or any(type(rule) is not Rule or len(rule.selector.objects) != 1
                        or rule.selector != Selector(roles=("placement",), objects=rule.selector.objects)
                        or rule.validator != placement_check.CHECK_ID or rule.domain != "native"
                        or rule.validator_version != placement_check.VERSION or not rule.hard
                        or not rule.require_match or rule.metric not in ("x", "y") or rule.unit != "nm"
                        for rule in rules):
        raise ValueError("unsupported placement catalogue")
    cuts, arrivals = _cuts(state)
    plans, pending, closed, archived = {}, {}, [], []
    last = 0
    for record, row in zip(records, rows, strict=True):
        if type(record) is not dict or set(record) != _FIELDS:
            raise ValueError("invalid record")
        pin = record["workspace_pin"]
        position, version = cuts[pin]
        arrival = record["observed_pin"]
        observed = arrivals[arrival]
        if arrival not in cuts and record["disposition"] not in ("workspace_blocked", "reconciliation_required"):
            raise ValueError("blocked arrival can only witness a blocked delivery")
        if not last <= position <= observed:
            raise ValueError("history out of order")
        last = observed
        if pin not in plans:
            plans[pin] = rule_inputs.precheck(version["inputs"]["native"], rules, mode=version["task"].mode)
        result = _verify(record, row, version, plans[pin], policy)
        check = record["recheck"]
        if check is not None and (result.key, check) not in pending:
            raise ValueError("recheck without a live issue in this scope")
        job = record["job_id"]
        if record["disposition"] in _ARCHIVED:
            archived.append(dict(job_id=job, reason=record["disposition"]))
            continue
        if record["disposition"] != "ACCEPTED" or observed != position:
            raise ValueError("no matching admission")
        for item in result.findings:
            pending[result.key, item.finding_id] = dict(
                finding_id=item.finding_id, scope=result.scope, job_id=job,
                revision=result.revision, **asdict(item))
        for fid in result.rechecked:
            original = pending.pop((result.key, fid))
            closed.append(dict(original, recheck_job_id=job, recheck_revision=result.revision))
    return dict(open_findings=tuple(pending.values()), closed_findings=tuple(closed), archive=tuple(archived))


def read_history(workspace, ledger, manifest, *, authority, rules, policy):
    """Read canonical UTF-8 bytes. HOLD never means zero outstanding issues."""
    hold = dict(state="HOLD", reason="placement_history_unverified", open_findings=None, closed_findings=None, archive=None,
                authorizes_dispatch=False, authorizes_engineering_release=False)
    try:
        if (type(authority) is not Authority or not all(map(_sha, vars(authority).values()))
                or type(workspace) is not Workspace or workspace.origin != authority.origin
                or type(ledger) is not Ledger or type(policy) is not Policy or type(rules) is not tuple
                or type(manifest) is not bytes or len(manifest) > 4 * 1024 * 1024
                or sha256(manifest).hexdigest() != authority.manifest_sha256):
            return hold
        doc = parse(manifest.decode("utf-8"))
        if type(doc) is not dict or set(doc) != {"format", "records"} or doc["format"] != FORMAT:
            return hold
        state = workspace.recover(expected=authority.workspace_pin)
        audit = ledger.audit()
        if audit["checkpoint"] != authority.ledger_checkpoint or state["task"].project_id != ledger.budget.project:
            return hold
        rows = [r for r in audit["rows"] if r["role"] == "verification"]
        result = _project(state, rows, doc["records"], rules, policy)
        # Re-read both independently pinned sources. Do not take a dispatch
        # guard (which requires write intent) or mint a new authorization.
        if (ledger.audit()["checkpoint"] != authority.ledger_checkpoint
                or workspace.recover(expected=authority.workspace_pin)["blockers"]
                or ledger.audit()["checkpoint"] != authority.ledger_checkpoint):
            return hold
        return hold | result | dict(state="VERIFIED_HISTORY", reason=None)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError,
            sqlite3.Error, ArithmeticError, RecursionError):
        return hold
