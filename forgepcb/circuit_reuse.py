"""Separate verified title-lineage references from unresolved prior executions."""
from dataclasses import asdict, replace
from pathlib import Path
import sqlite3

from .circuit_inspect import _read_record, inspect_evidence
from .configuration_verification import read_plan
from .project import canonical, digest
from .transaction_inputs import parse
from .verification_service import RuntimeScope, _payload


_INVALID = (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError,
            TypeError, ValueError, sqlite3.Error)
_WIRE_INPUTS = ("domain", "check_id", "scope", "version", "input_hash", "facts", "parts", "widths_nm")


def _title_only(before, after, event):
    if event.after.snapshot_kind != "logical" or event.record()["changed_ids"] != ("title",):
        return False
    stackup = replace(before.stackup, scope=replace(before.stackup.scope, revision=after.revision))
    return before.title != after.title and replace(
        before, revision=after.revision, title=after.title, stackup=stackup) == after


def _ancestor_groups(state):
    """Read from the live title revision through its contiguous title-only ancestry."""
    versions = state["versions"]
    first, group = True, []
    for index in range(len(versions) - 1, 0, -1):
        version = versions[index]
        logical = version["inputs"]["logical"]
        if index == len(versions) - 1:
            group.append(state)
        else:
            # The next version's independently replayed parent pin is the tail
            # of this historical context. Never infer a pin from an artifact.
            group.append(state | dict(
                task=version["task"], inputs=version["inputs"], versions=versions[:index + 1],
                blockers=version["task"].blockers, pin=versions[index + 1]["parent_pin"]))
        event = version["event"]
        if event is None:
            continue
        title = _title_only(versions[index - 1]["inputs"]["logical"], logical, event)
        if first and not title:
            return
        yield logical.revision, group
        if not title:
            return
        first, group = False, []


def _candidate(plan, check_id, scope):
    if plan["status"] != "PLANNED":
        return None
    matches = [item for item in plan["auto_candidates"]
               if (item["check_id"], item["scope"]) == (check_id, scope)]
    return matches[0] if len(matches) == 1 else None


def _all_prior_groups(state):
    """Read the whole verified logical history, not just an acceptance lineage."""
    versions = state["versions"]
    configurations = {entry["result"]["event"]["event_id"]: entry["result"]
                      for entry in state["evidence"][1:] if entry["action"] == "configuration"}
    confirmed, confirmations = None, []
    for version in versions:
        event = version["event"]
        if event is not None:
            confirmed = configurations.get(event.event_id, confirmed)
        confirmations.append(confirmed)

    live_revision = state["inputs"]["logical"].revision
    prior_revision, group = None, []
    for index in range(len(versions) - 2, 0, -1):
        version = versions[index]
        revision = version["inputs"]["logical"].revision
        if revision == live_revision:
            continue  # The existing current-revision marker is handled by S01.
        if revision != prior_revision and group:
            yield prior_revision, group
            group = []
        prior_revision = revision
        group.append(state | dict(task=version["task"], inputs=version["inputs"],
                                  versions=versions[:index + 1], blockers=version["task"].blockers,
                                  configuration_confirmation=confirmations[index],
                                  pin=versions[index + 1]["parent_pin"]))
    if group:
        yield prior_revision, group


def _eligible_contexts(contexts, key):
    # A later task package may register a valid plan for the same logical revision.
    result = {}
    for context in contexts:
        plan = read_plan(context)
        if plan["status"] == "PLANNED":
            result[context["pin"], context["task"].generation] = (context, _candidate(plan, *key))
    return result


def _same_execution(left, right):
    # Planning cost is not a solver input, and a new revision/policy hash
    # cannot make a matching unresolved reservation safe to repeat.
    fields = ("check_id", "scope", "owner", "input_hash", "roots")
    return left is not None and all(left[key] == right[key] for key in fields)


def _reference(revision, attempt):
    return dict(job_id=None, prior_job_id=attempt["job_id"], prior_revision=revision,
                prior_attempt_file=attempt["attempt_file"], verdict="UNKNOWN")


def _accepted_archive(session, artifacts, eligible, job_id):
    if job_id is None:
        return None
    basis = _read_record(artifacts, digest(job_id) + ".json")["evidence"]
    claim = basis["claim"]
    boundary = claim["workspace_pin"], claim["task_generation"]
    context, older = eligible.get(boundary, (None, None))
    if older is None:
        return None
    audit = inspect_evidence(context, session.ledger, artifacts, job_id)
    if (audit["state"] != "ACCEPTED" or audit["verdict"] not in ("PASS", "FAIL")
            or audit["evidence"]["waveform"] is None
            or audit["evidence"]["queue"]["output_hash"] != digest(basis)
            or any(claim[key] != older[key] for key in ("check_id", "scope", "input_hash"))):
        return None
    (row,) = (row for row in session.ledger.audit()["rows"] if row["operation"] == digest(job_id))
    if (row["target_hash"] != digest([older["owner"], claim["check_id"], claim["version"]])
            or basis["runtime"]["scope"]["owner"] != older["owner"]):
        return None
    return boundary, basis


def unresolved_attempt(session, report, artifacts: Path, attempt_for_revision):
    """Reconcile an unresolved matching input, even beyond a verified plan change."""
    (job,) = report["jobs"]
    key = job.request.key
    current_candidate = _candidate(report["verification_plan"], *key)
    state = session.state
    if (current_candidate is None or report["blockers"]
            or next(_ancestor_groups(state), None) is None):
        return None

    for revision, contexts in _all_prior_groups(state):
        attempt = attempt_for_revision(revision)
        if attempt is None:
            continue
        eligible = _eligible_contexts(contexts, key)
        if eligible and not any(_same_execution(older, current_candidate)
                                for _, older in eligible.values()):
            # Independently registered inputs were different. This does not
            # reconcile, refund, or close that distinct historical attempt.
            continue
        try:
            accepted = _accepted_archive(session, artifacts, eligible, attempt["job_id"])
        except _INVALID:
            accepted = None
        if accepted is None:
            return _reference(revision, attempt) | dict(
                state="INCOMPLETE", reason="reconcile_historical_attempt")
    return None


def _matching_plan_prefix(eligible, current_candidate):
    """Return the matching tail and whether a verified transition cuts it off."""
    matching = set()
    for boundary, (_, candidate) in eligible.items():
        if candidate != current_candidate:
            return matching, True
        matching.add(boundary)
    return matching, False


def historical_attempt(session, report, artifacts: Path, attempt_for_revision):
    """Use historical acceptance only to suppress another execution, not as a verdict."""
    (job,) = report["jobs"]
    request = job.request
    state = session.state
    live_revision = state["inputs"]["logical"].revision
    current_candidate = _candidate(report["verification_plan"], *request.key)
    if current_candidate is None or report["blockers"]:
        return None

    for revision, contexts in _ancestor_groups(state):
        # The plan can be registered after the logical commit in a later task
        # generation of this same revision. Use all replayed contexts, newest
        # first; never treat the initial commit's plan as the only authority.
        eligible = _eligible_contexts(contexts, request.key)
        if eligible and not any(older == current_candidate for _, older in eligible.values()):
            return None
        unchanged, changed = _matching_plan_prefix(eligible, current_candidate)
        # The live-revision marker is already handled by the CLI. Its verified
        # plan contexts still participate in this same continuity scan.
        attempt = None if revision == live_revision else attempt_for_revision(revision)
        if attempt is None:
            # No attempt after a verified transition cannot justify looking
            # through the transition for an older acceptance. A title-only
            # revision with no admitted plan is still transparent.
            if changed:
                return None
            continue
        reference = _reference(revision, attempt)
        incomplete = reference | dict(state="INCOMPLETE", reason="reconcile_historical_attempt")
        try:
            accepted = _accepted_archive(session, artifacts, eligible, attempt["job_id"])
            if accepted is None:
                return incomplete
            boundary, basis = accepted
            if boundary not in unchanged:
                # Only a positively accepted old attempt can be set aside
                # across a verified planning transition. Uncertain attempts
                # took the reconciliation path above, without a repeat call.
                return None
            logical = state["inputs"]["logical"]
            claim = basis["claim"]
            wire = parse(_payload(job, logical, claim_boundary=(state["pin"], state["task"].generation)))
            if any(canonical(claim[key]) != canonical(wire[key]) for key in _WIRE_INPUTS):
                return incomplete
            if ((basis["solver"]["library_sha256"], basis["preparation"]["max_points"])
                    != (session.solver.sha256, session.solver.max_points)):
                return None  # Independently changed solver input is not a title-only execution change.
            if request.runtime_gaps or not session.solver.current():
                return None  # Let the normal runtime/solver check report the actual gap.
            ids = tuple(sorted(key[6:] for key in wire["facts"] if key.startswith("model/")))
            scope = RuntimeScope(state["task"].project_id, "logical", state["task"].mode,
                                 *request.key, request.binding.checker_version, request.owner, ids)
            observed = session.runtime(scope, ids)
            if (observed.scope != scope or observed.state != "available"
                    or any(row.state != "available" for row in observed.models)):
                return incomplete
            if canonical(asdict(observed)) != canonical(basis["runtime"]):
                return None  # A changed independent capability is not historical execution evidence.
        except _INVALID:
            return incomplete

        return reference | dict(state="UNCHANGED_INPUT", reason="historical_acceptance_prevents_repeat")
    return None
