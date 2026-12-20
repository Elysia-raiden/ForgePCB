"""Read-only A07 cross-proof for every independently admitted historical hard FAIL.

The caller must provide outputs of the independent frontier, D2 issued-cut, current
original and timing readers, on one rechecked cut. This module issues no authority,
does not alter prior results or notifications, and is not a release decision.
"""
from collections import Counter
from dataclasses import asdict
import sqlite3

from . import rule_inputs
from .circuit_current_receipts import ObservedReceipt, ReceiptCut, ReceiptTarget
from .circuit_evidence import CHECK_ID
from .circuit_finding_history import ReviewClosure, ReviewFailure
from .circuit_finding_issuer import IssuedCut
from .configuration_verification import dispatch_inputs
from .project import digest
from .receipts import CheckResult, assess_evidence
from .timing_admission import TimingAdmission
from .transactions import Workspace
from .verification_queue import from_activation

_SCOPE = ("domain", "mode", "check_id", "scope", "object_id", "rule_id", "unit")
_ORIGINAL = (*_SCOPE, "workspace_pin", "generation", "revision", "input_hash", "result_sha256")
_ERRORS = (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError, RuntimeError,
           StopIteration, TypeError, ValueError, sqlite3.Error)


def _ids(row):
    return row.get("job_id", row.get("source_job_id")), row["finding_id"]


def _failure_key(row):
    return row["record_id"], *_ids(row)


def _matches(row, original):
    return all(row[key] == getattr(original, key) for key in _ORIGINAL)


def _exact_current(proof, covered, cut):
    """Check current revalidation without making a historic closure job reappear."""
    fresh = proof.recheck
    item = covered.get(tuple(getattr(fresh, key) for key in _SCOPE))
    if item is None or (item.target.roots, item.target.version) != (fresh.roots, fresh.checker_version):
        return None
    if fresh.workspace_pin != cut.workspace_pin:
        # A later positive is not a fresh closure. It just proves that a
        # historically closed scope remains positively covered now.
        return item if item.job_id != fresh.job_id and item.acceptance_order > fresh.acceptance_order else None
    return item if (item.job_id, item.acceptance_order, item.target.input_hash, item.response_sha256) == (
        fresh.job_id, fresh.acceptance_order, fresh.input_hash, fresh.result_sha256) else None


def _current_inventory(state, observations, cut):
    """Require nonempty exact current hard plate coverage even if history never failed."""
    report, catalog, controls = dispatch_inputs(state)
    if report["status"] != "PLANNED" or report["uncovered_required_checks"]:
        return None
    task, design = state["task"], state["inputs"]["logical"]
    compiled = rule_inputs.precheck(design, catalog)
    rows = [row for row in compiled["activations"] if row["hard"] and row["applicability"] != "NOT_APPLICABLE"]
    if any(row["check_id"] not in (CHECK_ID, "power.timing") or row["applicability"] != "APPLICABLE"
           or row["missing"] for row in rows):
        return None
    required_rc = [row for row in rows if row["check_id"] == CHECK_ID]
    if not required_rc:
        return None
    covered = {}
    for row in required_rc:
        request = from_activation(design.snapshot(), task.generation, compiled, row, **controls[CHECK_ID])
        target = ReceiptTarget("logical", CHECK_ID, row["validator_version"], row["scope"], task.mode,
                               task.generation, request.input_hash, request.binding.roots)
        matched = [item for item in observations if item.target.scope == target.scope]
        if len(matched) != 1:
            return None
        item, = matched
        if (item.target != target or type(item.cut) is not ReceiptCut or asdict(item.cut) != asdict(cut)
                or type(item.result) is not CheckResult or item.waveform_sha256 is None
                or item.response_sha256 != digest(asdict(item.result))
                or item.operation != digest(item.job_id)):
            return None
        view = assess_evidence(item.result, revision=design.revision, key=(CHECK_ID, target.scope),
                               input_hash=target.input_hash)
        if view.coverage != "COMPLETE" or view.effective_verdict != "PASS":
            return None
        identity = tuple(row[key] for key in _SCOPE)
        if identity in covered:
            return None
        covered[identity] = item
    return report["binding"], [row for row in rows if row["check_id"] == "power.timing"], covered


def _independent_timing(timing, current, frontier, state, binding, required_timing):
    admitted = timing.get("_review_timing_admission")
    manual = current.get("manual_admission")
    if (type(admitted) is not TimingAdmission or type(manual) is not dict or len(required_timing) != 1
            or admitted.result != timing.get("receipt") or admitted.revoked_at is not None):
        return False
    result, cut, task = admitted.result, admitted.cut, state["task"]
    if ((cut.origin, cut.workspace_pin, cut.event_checkpoint, cut.event_sequence, cut.task_generation,
         cut.project_id, cut.revision, cut.domain, cut.mode, cut.snapshot_sha256, cut.catalog_sha256) != (
            state["origin"], state["pin"], state["checkpoint"], len(state["events"]), task.generation,
            task.project_id, state["inputs"]["logical"].revision, "logical", task.mode,
            binding["snapshot_sha256"], binding["catalog_sha256"])
            or (admitted.activation.scope, result.input_hash) != (
                required_timing[0]["scope"], required_timing[0]["input_hash"])
            or (admitted.result_sha256, timing.get("independent_observation"),
                timing.get("independent_edge_source")) != (
                    digest(asdict(result)), admitted.record_id, admitted.edge_source)):
        return False
    expected = dict(source_record_id=admitted.record_id, operation=admitted.operation, workspace_pin=state["pin"],
                    generation=task.generation, scope=admitted.activation.scope,
                    result_sha256=admitted.result_sha256, activation=asdict(admitted.activation),
                    anchor_source=asdict(admitted.anchor_source), edge_source=asdict(admitted.edge_source))
    positives = [entry for entry in frontier.get("manual_admissions", ())
                 if all(entry.get(key) == val for key, val in expected.items())]
    assessment = assess_evidence(result, revision=cut.revision, key=("power.timing", admitted.activation.scope))
    return (len(positives) == 1 and all(manual.get(key) == val for key, val in expected.items())
            and assessment.coverage == "COMPLETE" and assessment.effective_verdict == "PASS")


def _sealed_current_link(row, proof, frontier, state):
    source, fresh = proof.failure.original, proof.recheck
    if (source.acceptance_order >= fresh.acceptance_order or source.generation >= fresh.generation
            or source.workspace_pin == fresh.workspace_pin or source.input_hash == fresh.input_hash
            or any(getattr(source, key) != getattr(fresh, key) for key in _SCOPE)
            or source.roots != fresh.roots or source.checker_version != fresh.checker_version
            or source.coverage != "COMPLETE" or fresh.coverage != "COMPLETE"):
        return None
    events = {event.event_id: event for event in state["events"]}
    event = events.get(proof.repair_event_id)
    if (event is None or event.after.snapshot_kind != source.domain
            or state["outcomes"].get(event.operation_id) != "COMMITTED"):
        return None
    matches = [entry for entry in frontier["later_observations"] if (
        entry.get("closure_verified") is True
        and (entry.get("source_record_id"), entry.get("source_job_id"), entry.get("finding_id"),
             entry.get("source_pin"), entry.get("source_generation"), entry.get("job_id"),
             entry.get("repair_event_id")) ==
            (row["record_id"], source.job_id, row["finding_id"], source.workspace_pin,
             source.generation, fresh.job_id, proof.repair_event_id)
        and _matches(entry, fresh) and row["sequence"] < event.sequence <= entry["sequence"])]
    return matches[0] if len(matches) == 1 else None


def _same_inventory_cut(inventory, state):
    event = state["versions"][-1]["event"]
    expected = dict(workspace_pin=state["pin"], generation=state["task"].generation,
                    sequence=len(state["events"]), revision=state["inputs"]["logical"].revision,
                    domain="logical", event_id=None if event is None else event.event_id)

    def same(value):
        return type(value) is dict and all(
            key in value and type(value[key]) is type(item) and value[key] == item for key, item in expected.items())

    if not same(inventory.get("cut")):
        return False
    return all(type(panels) is list and panels and same(panels[-1])
               for panels in (inventory.get("full"), inventory.get("incremental")))


def review_closure(workspace, *, expected_pin, frontier, history, current, timing=None):
    """Give a one-to-one disposition of original FAIL occurrences, not of Finding labels."""
    held = dict(state="HOLD", reason=None, occurrences=[], closed=[], unresolved=[],
                authorizes_dispatch=False, authorizes_release=False)
    def stop(reason, *, discard_closed=False):
        if discard_closed:
            held["closed"].clear()
            held["unresolved"].clear()
        seen = {row["occurrence_id"] for row in held["closed"] + held["unresolved"]}
        held["unresolved"].extend(row | {"reason": reason} for row in held["occurrences"]
                                  if row["occurrence_id"] not in seen)
        return held | dict(reason=reason)

    try:
        if type(workspace) is not Workspace:
            return stop("review_workspace_unverified")
        state = workspace.recover(expected=expected_pin)
        identity = (state["origin"], state["pin"], state["checkpoint"], state["task"].generation)
        if state["blockers"] or any(set(version["inputs"]) != {"logical"} for version in state["versions"]):
            return stop("review_workspace_or_domain_unsupported")
        inventory = frontier.get("review_inventory")
        if type(inventory) is not dict or inventory.get("state") != "VERIFIED":
            return stop("review_frontier_inventory_unverified")
        if not _same_inventory_cut(inventory, state):
            return stop("review_frontier_inventory_cut_mismatch")
        rows = frontier["verified_failures"]
        full = [*inventory["full"], *(entry["full"] for entry in inventory["not_compared"]
                                      if entry["reason"] == "baseline_without_predecessor")]
        panel_failures = [row for panel in full for item in panel["items"]
                          for row in item["verified_failures"]]
        denominator = Counter(_failure_key(row) for row in rows)
        if (denominator != Counter(_failure_key(row) for row in panel_failures)
                or any(total != 1 for total in denominator.values())):
            return stop("review_failure_inventory_ambiguous")
        for row in rows:
            occurrence = {key: row[key] for key in (*_ORIGINAL, "record_id", "finding_id", "sequence")}
            occurrence["job_id"] = _ids(row)[0]
            occurrence["occurrence_id"] = digest(["forgepcb.hard-fail-occurrence/1", state["origin"],
                *(occurrence[key] for key in ("domain", "mode", "check_id", "scope", "workspace_pin",
                                              "record_id", "job_id", "finding_id"))])
            held["occurrences"].append(occurrence)

        through = frontier["verified_through"]
        if (frontier["frontier_provenance"] != "INDEPENDENT_ISSUER_SEAL" or frontier["first_evidence_gap"] is not None
                or frontier["history_evidence_status"] != ("COMPLETE_WITH_FAILURES" if rows else "COMPLETE")
                or (through["workspace_pin"], through["generation"], through["sequence"], through["revision"]) != (
                    expected_pin, state["task"].generation, len(state["events"]), state["inputs"]["logical"].revision)):
            return stop("review_frontier_cut_unverified")
        cut = history.get("trusted_cut")
        if (history.get("state") != "VERIFIED_HISTORY" or type(cut) is not IssuedCut
                or (cut.origin, cut.workspace_pin, cut.ledger_checkpoint) != (
                    state["origin"], expected_pin, frontier["ledger_checkpoint"])
                or current.get("externally_verified_cut") != asdict(cut)):
            return stop("review_authority_cut_mismatch")
        originals, closures = history["_review_rc_failures"], history["_review_rc_closures"]
        if (type(originals) is not tuple or any(type(item) is not ReviewFailure for item in originals)
                or type(closures) is not tuple or any(type(item) is not ReviewClosure for item in closures)):
            return stop("review_rc_originals_unverified")
        original_keys = Counter((item.original.job_id, item.finding_id) for item in originals)
        if any(count != 1 for count in original_keys.values()):
            return stop("review_rc_originals_ambiguous")
        rc = current.get("_review_rc_originals")
        if (current.get("state") != "VERIFIED" or type(rc) is not tuple
                or any(type(item) is not ObservedReceipt for item in rc)):
            return stop("review_current_originals_unverified")
        compiled = _current_inventory(state, rc, cut)
        if compiled is None:
            return stop("review_current_original_coverage_unverified")
        binding, required_timing, covered = compiled
        if (required_timing or frontier.get("manual_required") is True or current.get("manual_admission") is not None):
            if not _independent_timing(timing or {}, current, frontier, state, binding, required_timing):
                return stop("review_current_manual_unverified")

        # Never combine distinct admissions based on shared Finding text or ID.
        sources = {(item.original.job_id, item.finding_id): item for item in originals}
        by_source = {}
        for item in closures:
            key = (item.failure.original.job_id, item.failure.finding_id)
            by_source.setdefault(key, []).append(item)
        used = set()
        for row in held["occurrences"]:
            key = _ids(row)
            original = sources.get(key)
            reason = "review_rc_original_mismatch"
            if (row["domain"], row["check_id"]) != ("logical", CHECK_ID):
                reason = "review_historical_manual_closure_unsupported" if row["check_id"] == "power.timing" else (
                    "review_historical_closure_unsupported")
            elif original is not None and _matches(row, original.original):
                used.add(key)
                pairs = by_source.get(key, ())
                reason = "review_exact_recheck_not_authorized"
                if len(pairs) == 1 and pairs[0].failure == original:
                    proof, = pairs
                    reason = "review_recheck_not_bound_in_sealed_frontier"
                    link = _sealed_current_link(row, proof, frontier, state)
                    if link is not None:
                        reason = "review_recheck_current_original_unverified"
                        now = _exact_current(proof, covered, cut)
                        if now is not None and proof.recheck.generation <= identity[3]:
                            held["closed"].append(dict(occurrence_id=row["occurrence_id"], finding_id=row["finding_id"],
                                original_job_id=row["job_id"], original_record_id=row["record_id"],
                                repair_event_id=proof.repair_event_id, recheck_job_id=proof.recheck.job_id,
                                recheck_record_id=link["record_id"], recheck_pin=proof.recheck.workspace_pin,
                                recheck_input_hash=proof.recheck.input_hash, current_job_id=now.job_id,
                                current_pin=now.cut.workspace_pin, current_result_sha256=now.response_sha256,
                                identity={key: row[key] for key in _SCOPE}))
                            continue
            held["unresolved"].append(row | {"reason": reason})
        if set(sources) - used:
            return stop("review_hard_rc_failure_missing_from_seal")
        if held["unresolved"]:
            return stop("review_historical_failures_unresolved")
        follow = workspace.recover(expected=expected_pin)
        if (follow["origin"], follow["pin"], follow["checkpoint"], follow["task"].generation) != identity or follow["blockers"]:
            return stop("review_workspace_cut_moved", discard_closed=True)
        return held | dict(state="VERIFIED", reason=None)
    except _ERRORS:
        return stop("review_recheck_proof_unverified", discard_closed=True)
