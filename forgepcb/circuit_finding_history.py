"""Isolated cold circuit Finding projection; no command, publisher, or execution hook.

The controller independently observes admission and explicitly authorizes any
closure. It must retain a trusted cut separate from this index and the archive.
Checksums bind the exact supplied bytes; they confer no authority by themselves.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import stat

from . import rule_inputs
from .circuit_inspect import (
    _evidence_summary, _MAX_RECORD_BYTES, _settlement_receipt, _sha,
)
from .configuration_verification import dispatch_inputs
from .context_ledger import Ledger
from .project import canonical, digest
from .receipts import assess_evidence
from .transaction_inputs import Approval, encode, input_digest, parse
from .transactions import Workspace
from .verification_service import _closure
from .verification_queue import from_activation

FORMAT = "forgepcb.circuit-finding-history/1"
_MAX_INDEX_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Authority:
    """Independent expected Workspace origin, pin, Ledger cut, and index bytes."""

    origin: str
    workspace_pin: str
    ledger_checkpoint: str
    index_sha256: str

    def __post_init__(self):
        if not all(_sha(value) for value in asdict(self).values()):
            raise ValueError("independent history authority is missing")


@dataclass(frozen=True, repr=False)
class ReviewOriginal:
    """A literal admitted RC original at the independently checked history cut."""

    job_id: str
    workspace_pin: str
    generation: int
    revision: str
    acceptance_order: int
    domain: str
    mode: str
    check_id: str
    checker_version: str
    scope: str
    roots: tuple[str, ...]
    rule_id: str
    object_id: str
    unit: str
    input_hash: str
    result_sha256: str
    coverage: str


@dataclass(frozen=True, repr=False)
class ReviewFailure:
    finding_id: str
    original: ReviewOriginal


@dataclass(frozen=True, repr=False)
class ReviewClosure:
    failure: ReviewFailure
    recheck: ReviewOriginal
    repair_event_id: str


def _review_original(original):
    domain, check_id, scope, roots, mode = original["scope"]
    rule, receipt = original["rule"], original["result"]
    return ReviewOriginal(original["job"], original["summary"]["workspace_pin"],
                          original["summary"]["task_generation"], receipt.revision,
                          original["admission_order"], domain, mode, check_id, rule["validator_version"],
                          scope, roots,
                          rule["rule_id"], rule["object_id"], rule["unit"], receipt.input_hash,
                          digest(asdict(receipt)), original["coverage"])


def _load_bytes(path, expected, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("not a regular evidence file")
    # Same open handle for the exact hash and parser; never follow an index path.
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("evidence file identity changed")
        raw = stream.read(limit + 1)
    if len(raw) > limit or sha256(raw).hexdigest() != expected:
        raise ValueError("evidence bytes do not match the independent index")
    return parse(raw.decode("utf-8"))


def _exact_keys(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ValueError("history fields do not match the format")


@dataclass(frozen=True, repr=False)
class _HistoryPoint:
    index: int
    pin: str
    version: dict
    evidence_end: int
    confirmation: dict | None


def _context_index(state):
    versions = state["versions"]
    # The next version's parent is a proven prior live tail; do not infer
    # intermediate pin aliases from matching revision or snapshot alone.
    pins = [row["parent_pin"] for row in versions[1:]] + [state["pin"]]
    if not versions or len(set(pins)) != len(versions) or not all(map(_sha, pins)):
        raise ValueError("workspace history has ambiguous tails")

    # Workspace already replays and verifies the complete transaction chain.
    # Locate its exact prefix at every recovered version boundary; a later
    # confirmation must never be used by the plan at an earlier claim pin.
    cut_indexes = {pin: index for index, pin in enumerate(pins)}
    contexts, confirmations = {}, set()
    tail = confirmation = None
    for position, entry in enumerate(state["evidence"], 1):
        tail = digest([position, tail, canonical(entry)])
        if entry.get("action") == "configuration":
            confirmation = entry["result"]
            event_id = confirmation["event"]["event_id"]
            if confirmation["state"] != "COMMITTED" or not _sha(event_id) or event_id in confirmations:
                raise ValueError("workspace history has ambiguous confirmations")
            confirmations.add(event_id)
        if tail in cut_indexes:
            index = cut_indexes[tail]
            if index != len(contexts):
                raise ValueError("workspace history prefixes are out of order")
            contexts[tail] = _HistoryPoint(index, tail, versions[index], position, confirmation)
    if (tail != state["pin"] or len(contexts) != len(versions)
            or confirmation != state["configuration_confirmation"]):
        raise ValueError("workspace history prefixes do not bind their confirmed cut")
    return contexts


def _plan(state, context):
    version = context.version
    prefix = state["versions"][:context.index + 1]
    point = dict(task=version["task"], inputs=version["inputs"], pin=context.pin, origin=state["origin"],
                 versions=prefix, checkpoint=version["checkpoint"],
                 blockers=state["blockers"] if context.pin == state["pin"] else version["task"].blockers,
                 evidence=state["evidence"][:context.evidence_end], configuration_confirmation=context.confirmation)
    report, catalog, controls = dispatch_inputs(point)
    if report["status"] != "PLANNED":
        raise ValueError("historical confirmed rule plan unavailable")
    return rule_inputs.precheck(version["inputs"]["logical"], catalog), controls


def _original(state, contexts, plans, rows, folder, record):
    job, disposition = record["job_id"], record["disposition"]
    operation = digest(job)
    row = rows[operation]
    if row["state"] != "RETURNED":
        raise ValueError("unsettled verification row")
    name = operation + ".json"
    original = _load_bytes(folder / name, record["evidence_sha256"], _MAX_RECORD_BYTES)
    settlement = _load_bytes(folder / (operation + ".settlement.json"),
                             record["settlement_sha256"], _MAX_RECORD_BYTES)
    queue = _settlement_receipt(settlement, row, job, name)
    summary, receipt, artifact = _evidence_summary(original, row, job, state["task"].project_id, name)
    if settlement["state"] != disposition or settlement["evidence_file"] != name or queue != receipt:
        raise ValueError("literal observed admission and archived settlement differ")
    basis = original["evidence"]
    claim = basis["claim"]
    pin = claim["workspace_pin"]
    context = contexts[pin]
    generation, version = context.index, context.version
    observed_generation = contexts[record["observed_pin"]].version["task"].generation
    logical = version["inputs"]["logical"]
    solver = basis["solver"]
    # This is an already settled, independently observed execution, not a
    # substitute waveform. The claim, rules and recovered fact closure below
    # are required even on this diagnostic-only branch.
    failed_without_waveform = (artifact is None and solver["verified"] is True
                               and summary["waveform"] is None
                               and (queue.execution, queue.verdict) == ("ERROR", "UNKNOWN")
                               and (solver["receipt"]["execution"], solver["receipt"]["verdict"]) == (
                                   "ERROR", "UNKNOWN")
                               and queue.gap == solver["receipt"]["gap"]
                               and queue.gap in ("solver_worker_failed", "solver_worker_unavailable",
                                                 "solver_timeout")
                               and not queue.evidence and not queue.findings)
    if (logical.revision != queue.revision or version["task"].generation != claim["task_generation"]
            or (not failed_without_waveform if artifact is None
                else artifact["snapshot_sha256"] != logical.snapshot().fingerprint)
            or observed_generation < claim["task_generation"]
            or (disposition == "ACCEPTED" and record["observed_pin"] != pin)):
        raise ValueError("unverified claim, acceptance chronology or original Workspace")
    if generation not in plans:
        plans[generation] = _plan(state, context)
    rule = basis["rule"]
    compiled, controls = plans[generation]
    activation, = (a for a in compiled["activations"] if (a["check_id"], a["scope"], a["input_hash"]) ==
                   (queue.check_id, queue.scope, queue.input_hash))
    roots = from_activation(logical.snapshot(), version["task"].generation, compiled, activation,
                            **controls[queue.check_id]).binding.roots
    if (activation["fragment_id"] != "case" or activation["applicability"] != "APPLICABLE"
            or {key: activation[key] for key in rule} != rule
            or canonical(claim["facts"]) != canonical(_closure(logical.snapshot(), roots))):
        raise ValueError("actual rule, scope or dependency closure does not match recovered context")
    scope = (claim["domain"], queue.check_id, queue.scope, roots, basis["case"]["mode"])
    assessment = assess_evidence(queue)
    return dict(job=job, scope=scope, summary=summary, result=queue, verdict=assessment.effective_verdict,
                complete=assessment.coverage == "COMPLETE", generation=generation,
                observed_generation=observed_generation, admission_order=record["sequence"],
                coverage=assessment.coverage, rule={k: v for k, v in rule.items() if k != "input_hash"},
                snapshot=logical.snapshot(), facts=claim["facts"])


def _close(state, active, original_jobs, record, current):
    link = record["recheck"]
    _exact_keys(link, "source_job_id finding_id repair_event_id")
    original = original_jobs[link["source_job_id"]]
    issue_key = current["scope"] + (link["finding_id"],)
    issue, source = active[issue_key]
    if (source != original or current["job"] == original["job"] or current["rule"] != original["rule"]
            or not current["complete"] or current["verdict"] != "PASS"
            or current["result"].input_hash == original["result"].input_hash):
        raise ValueError("recheck lacks positive coverage of the exact open original")
    sequence, version = next((index, ver) for index, ver in enumerate(state["versions"])
                             if ver["event"] and ver["event"].event_id == link["repair_event_id"])
    event = version["event"]
    approval = state["decisions"].get(event.operation_id)
    changed = event.record()["changed_ids"]
    if (not original["generation"] < sequence <= current["generation"]
            or event.after != current["snapshot"]
            or not any(key in current["facts"] and current["facts"][key] != original["facts"].get(key)
                       for key in changed)
            or type(approval) is not Approval or state["outcomes"].get(event.operation_id) != "COMMITTED"
            or approval.pin != version["parent_pin"] or approval.target != input_digest(version["inputs"]["logical"])
            or event.cause_id != digest(encode(approval))):
        raise ValueError("no authorized intervening repair for this scope")
    del active[issue_key]
    return issue | dict(rechecked_by=current["job"], repair_event_id=event.event_id)


def _project(state, audit, index, folder, *, review=None):
    _exact_keys(index, "format origin workspace_pin ledger_checkpoint records")
    if ((index["format"], index["origin"], index["workspace_pin"], index["ledger_checkpoint"]) !=
            (FORMAT, state["origin"], state["pin"], audit["checkpoint"]) or type(index["records"]) is not list):
        raise ValueError("history index belongs to a different cut")

    contexts, plans = _context_index(state), {}
    records = index["records"]
    rows = {row["operation"]: row for row in audit["rows"] if row["role"] == "verification"}
    seen, active, closed, archive, original_jobs = set(), {}, [], [], {}
    observed_generation = 0
    for sequence, record in enumerate(records, 1):
        _exact_keys(record, "sequence job_id disposition observed_pin evidence_sha256 settlement_sha256 recheck")
        job = record["job_id"]
        if (type(record["sequence"]) is not int or record["sequence"] != sequence or job in seen
                or not all(_sha(record[key]) for key in (
                    "job_id", "observed_pin", "evidence_sha256", "settlement_sha256"))):
            raise ValueError("noncontiguous or duplicated observations")
        current = _original(state, contexts, plans, rows, folder, record)
        if current["observed_generation"] < observed_generation:
            raise ValueError("admission chronology moved backwards")
        observed_generation = current["observed_generation"]
        seen.add(job)
        if record["disposition"] != "ACCEPTED":
            if record["recheck"] is not None:
                raise ValueError("a late or unaccepted record cannot authorize closure")
            archive.append(dict(job_id=job, disposition=record["disposition"]))
            continue
        if record["recheck"] is not None:
            issue = _close(state, active, original_jobs, record, current)
            closed.append(issue)
            source = original_jobs[issue["source_job_id"]]
            if review is not None and source["rule"]["hard"] is True:
                review[1].append(ReviewClosure(ReviewFailure(issue["finding_id"], _review_original(source)),
                                               _review_original(current), issue["repair_event_id"]))
        if current["verdict"] == "FAIL":
            for issue in current["result"].findings:
                if review is not None and current["rule"]["hard"] is True:
                    review[0].append(ReviewFailure(issue.finding_id, _review_original(current)))
                key = current["scope"] + (issue.finding_id,)
                active.setdefault(key, (dict(
                    finding_id=issue.finding_id, rule=issue.rule, objects=list(issue.objects), mode=issue.mode,
                    cause=issue.cause, domain=key[0], check_id=key[1], scope=key[2], roots=list(key[3]),
                    source_job_id=job, source_revision=current["result"].revision,
                    source_pin=current["summary"]["workspace_pin"]), current))
            original_jobs[job] = current
    if {digest(job) for job in seen} != rows.keys():
        raise ValueError("verification index does not cover the pinned Ledger cut")
    return [active[key][0] for key in sorted(active)], closed, archive


def read_history(workspace, ledger, artifacts: Path, index_file: Path, *,
                 authority: Authority, include_recheck_proof=False):
    """Verify a complete externally pinned circuit cut, with zero execution effects.

    HOLD exposes no claim of absence or closure. VERIFIED_HISTORY is only an
    issue projection at the given cut, not a current verdict or a release gate.
    This candidate deliberately handles one known circuit verification ledger.
    """
    result = dict(state="HOLD", verdict="UNKNOWN", open_findings=None, closed_findings=None,
                  archive=None, reason="issue_history_mismatch", authorizes_dispatch=False,
                  authorizes_engineering_release=False)
    try:
        if (type(authority) is not Authority or type(workspace) is not Workspace or type(ledger) is not Ledger
                or workspace.origin != authority.origin):
            return result | dict(reason="issue_history_authority_unavailable")
        state = workspace.recover(expected=authority.workspace_pin)
        audit = ledger.audit()
        if (state["blockers"] or state["configuration_confirmation"] is None
                or ledger.budget.project != state["task"].project_id
                or audit["checkpoint"] != authority.ledger_checkpoint):
            return result | dict(reason="issue_history_cut_unavailable")
        index = _load_bytes(index_file, authority.index_sha256, _MAX_INDEX_BYTES)
        review = ([], []) if include_recheck_proof else None
        opened, closed, archived = _project(state, audit, index, artifacts.resolve(strict=True), review=review)
        if workspace.recover(expected=authority.workspace_pin)["blockers"] or ledger.audit() != audit:
            return result | dict(reason="issue_history_cut_moved")
    except FileNotFoundError:
        return result | dict(reason="issue_history_original_missing")
    except (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError, RuntimeError,
            sqlite3.Error, StopIteration, TypeError, ValueError):
        return result
    verified = result | dict(state="VERIFIED_HISTORY", reason=None, open_findings=opened,
                             closed_findings=closed, archive=archived)
    if review is not None:
        verified |= dict(_review_rc_failures=tuple(review[0]), _review_rc_closures=tuple(review[1]))
    return verified
