"""Read-only circuit frontier from a pinned Workspace and an independent archive.

These are historical coverage proofs, not a current verdict or execution grant.
The authority must come from the caller's separate trusted retention channel.
"""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import re
import sqlite3

from . import rule_inputs, verification_frontier
from .circuit_evidence import CHECK_ID
from .configuration_verification import PLAN_REFERENCE, dispatch_inputs
from .events import EventLog
from .project import canonical, digest
from .receipts import CheckResult, Finding, RoleCoverage, Usage, assess_evidence
from .transaction_inputs import encode, parse
from .transactions import Workspace, WorkspacePinMismatch
from .verification_service import _history


FORMAT = "forgepcb.circuit-frontier-cut/1"
_LIMIT = 16 * 1024 * 1024
_MAX_VERSIONS = 256
_JOB_REF = re.compile(r"circuit-execution:([0-9a-f]{64}):([0-9a-f]{64})#/(rule_assessment|solver/artifact/raw)")
_ERRORS = (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError,
           RuntimeError, StopIteration, TypeError, ValueError, sqlite3.Error)


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _nat(value):
    return type(value) is int and value >= 0


def _keys(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ValueError("invalid circuit frontier archive fields")


@dataclass(frozen=True, repr=False)
class Authority:
    origin: str
    workspace_pin: str
    archive_sha256: str

    def __post_init__(self):
        if not all(_sha(value) for value in asdict(self).values()):
            raise ValueError("independent circuit frontier authority required")


@dataclass(frozen=True, repr=False)
class Evidence:
    """An externally pinned canonical archive; neither field confers write authority."""
    authority: Authority
    payload: bytes


@dataclass(frozen=True, repr=False)
class RecheckAuthority:
    """Optional independent D2 issued-cut binding; no raw recheck claim is trusted."""
    ledger: object
    artifacts: object
    index_directory: object
    control_path: object
    cut: object


def _receipt(doc):
    result = CheckResult(**(doc | dict(
        findings=tuple(Finding(**row) for row in doc["findings"]),
        usage=Usage(**doc["usage"]),
        role_coverage=None if doc["role_coverage"] is None else RoleCoverage(**doc["role_coverage"]))))
    if canonical(asdict(result)) != canonical(doc):
        raise ValueError("noncanonical circuit frontier receipt")
    return result


class _MixedDomainHistory(ValueError):
    """The replay is real, but this auditor cannot project multiple domains."""


def _contexts(state, log):
    versions = state["versions"]
    if not 1 <= len(versions) <= _MAX_VERSIONS:
        raise ValueError("bounded Workspace history required")
    domains = [set(row["inputs"]) for row in versions]
    if any(not domain or not domain <= {"logical", "native"} for domain in domains):
        raise ValueError("Workspace input domains are unverified")
    if any(domain != {"logical"} for domain in domains):
        raise _MixedDomainHistory("native or mixed Workspace history is unsupported")
    _history(state, (0, digest([])))
    pins = [row["parent_pin"] for row in versions[1:]] + [state["pin"]]
    if not all(_sha(pin) for pin in pins) or len(set(pins)) != len(pins):
        raise ValueError("ambiguous Workspace cut pins")
    entries, offsets, confirmation_at, tail, confirmation = state["evidence"], {}, {}, None, None
    for index, entry in enumerate(entries, 1):
        tail = digest([index, tail, canonical(entry)])
        offsets[tail] = index
        if entry.get("action") == "configuration":
            confirmation = entry["result"]
        confirmation_at[tail] = confirmation
    if tail != state["pin"] or not set(pins) <= offsets.keys():
        raise ValueError("restored Workspace transactions do not bind the cuts")
    sequence, result = 0, []
    for index, (pin, version) in enumerate(zip(pins, versions, strict=True)):
        event = version["event"]
        if event is not None:
            sequence += 1
            if log.events[sequence - 1] != event:
                raise ValueError("restored Workspace event is not on the cut")
        task, logical = version["task"], version["inputs"]["logical"]
        context = dict(
            task=task, inputs=version["inputs"], versions=versions[:index + 1], pin=pin,
            checkpoint=version["checkpoint"], evidence=entries[:offsets[pin]],
            configuration_confirmation=confirmation_at[pin], events=log.events[:sequence],
            blockers=state["blockers"] if pin == state["pin"] else task.blockers)
        result.append(dict(
            generation=task.generation, sequence=sequence, workspace_pin=pin,
            revision=logical.revision, event=event, logical=logical, context=context))
    if sequence != len(log.events):
        raise ValueError("restored Workspace cut chain is incomplete")
    return result


def _adjacent_current_registration(frames, index, plan, catalog):
    """Prove a task-only registration followed by an actual current configuration.

    Both cold readers call this with Workspace replay frames and their own
    fresh compile inputs. Nothing from the issuer's classification is used.
    The archive/caller must separately prove the prior cut and the new seal.
    """
    try:
        if index < 1 or index + 1 >= len(frames) or plan["status"] != "PLANNED":
            return False
        binding = plan["binding"]
        if "plan_registered_generation" in binding:
            return False  # Historical rebind has its existing proof path.
        prior, middle, current = frames[index - 1:index + 2]
        old, registered, subsequent = (frame["context"] for frame in (prior, middle, current))
        before_task, task, after_task = (state["task"] for state in (old, registered, subsequent))
        event = current["event"]
        if (middle["event"] is not None or middle["logical"] != prior["logical"]
                or registered["checkpoint"] != old["checkpoint"] or middle["sequence"] != prior["sequence"]
                or task.generation != before_task.generation + 1
                or after_task != replace(task, generation=task.generation + 1)
                or replace(task, generation=before_task.generation, sources=before_task.sources) != before_task
                or event is None or event.sequence != middle["sequence"] + 1
                or event.before != middle["logical"].snapshot() or event.after != current["logical"].snapshot()):
            return False
        retained = registered["evidence"]
        confirmed = subsequent["evidence"]
        start = old["evidence"]
        if (len(retained) != len(start) + 1 or retained[:-1] != start
                or len(confirmed) != len(retained) + 1 or confirmed[:-1] != retained):
            return False
        task_entry, commit_entry = retained[-1], confirmed[-1]
        expected_task = dict(action="task", payload=dict(pin=prior["workspace_pin"], task=encode(task)),
                             result=dict(state="REBOUND"))
        if canonical(task_entry) != canonical(expected_task) or commit_entry["action"] != "configuration":
            return False
        payload, result = commit_entry["payload"], commit_entry["result"]
        confirmation = result["confirmation"]
        preview = confirmation["preview"]
        if (payload["pin"] != middle["workspace_pin"] or result["state"] != "COMMITTED"
                or result != subsequent["configuration_confirmation"]
                or canonical(result["event"]) != canonical(event.record())
                or tuple(event.record()["changed_ids"]) != ("configuration",)
                or payload["operation_id"] != event.operation_id or digest(confirmation) != event.cause_id
                or any(payload[key] != confirmation[key] for key in ("pin", "actor", "operation_id", "preview_digest"))
                or (preview["status"], preview["project_id"], preview["generation"], preview["revision"],
                    preview["preview_digest"]) != ("READY", task.project_id, task.generation, middle["revision"],
                                                   payload["preview_digest"])
                or preview["configuration"] != result["configuration"]
                or current["logical"].configuration != canonical(result["configuration"])):
            return False

        def other_sources(value):
            # TaskPackage retains source order; a plan-only registration
            # does not reorder any independently registered originals.
            return tuple(row for row in value.sources if row[0].reference != PLAN_REFERENCE)

        if other_sources(before_task) != other_sources(task):
            return False
        (source, text), = (row for row in task.sources if row[0].reference == PLAN_REFERENCE)
        if (any((seen.reference, seen.revision) == (source.reference, source.revision)
                for frame in frames[:index] for seen, _ in frame["context"]["task"].sources)
                or sha256(text.encode("utf-8")).hexdigest() != source.sha256
                or plan["source"] != (asdict(source) | {"locator": ""})):
            return False
        original = parse(text)
        if (type(original["generation"]) is not int
                or (original["project_id"], original["domain"], original["mode"], original["generation"]) != (
                    task.project_id, "logical", task.mode, after_task.generation)):
            return False
        compiled = rule_inputs.precheck(current["logical"], catalog)
        return ((binding["project_id"], binding["domain"], binding["mode"], binding["generation"],
                 binding["revision"], binding["snapshot_sha256"], binding["catalog_sha256"]) == (
                    task.project_id, "logical", task.mode, after_task.generation, current["revision"],
                    compiled["snapshot_hash"], compiled["catalog_hash"])
                and original["catalog_sha256"] == compiled["catalog_hash"])
    except _ERRORS:
        return False


def _loc(point):
    return {key: point[key] for key in ("generation", "sequence", "workspace_pin", "revision")}


def _empty_cut(point):
    return _loc(point) | dict(
        kind="baseline", status="UNVERIFIED", reason=None, required=None, covered=[],
        differences=[], gaps=[], worst_margin_by_unit=None, verified_margins_by_unit={},
        evidence_status="INCOMPLETE", verified_failures=[])


def _admitted_margin(row, receipt):
    proof = row.get("margin_evidence")
    if proof is None:
        if "margin_evidence" in row:
            raise ValueError("an absent archived measurement must omit the field")
        return None
    _keys(proof, "unit minimum method result_sha256 source_sha256")
    expected = {CHECK_ID: ("mV", "sampled_cycle_peak_floor_mV"),
                "power.timing": ("us", "complete_reviewed_case_min_us")}.get(receipt.check_id)
    if ((proof["unit"], proof["method"]) != expected or type(proof["minimum"]) is not int
            or proof["result_sha256"] != digest(asdict(receipt)) or not _sha(proof["source_sha256"])
            or receipt.verdict not in ("PASS", "FAIL")
            or (proof["minimum"] < 0) != (receipt.verdict == "FAIL")):
        raise ValueError("archived margin does not bind the complete original")
    return proof


def _valid_archived(rows, point, cut, required, seen):
    if type(rows) is not list:
        raise ValueError("receipts must be a list of admitted originals")
    proposed = {(row["check_id"], row["scope"], row["input_hash"]) for row in required
                if row["input_hash"] is not None}
    visible = []
    for item in rows:
        fields = "record_id workspace_pin generation accepted_at result"
        _keys(item, fields + " margin_evidence" if isinstance(item, dict) and "margin_evidence" in item else fields)
        label = item["record_id"]
        tick = item["accepted_at"]
        if (not _sha(label) or label in seen or not _nat(tick)
                or not _sha(item["workspace_pin"]) or not _nat(item["generation"])):
            raise ValueError("invalid or duplicate archived admission")
        seen.add(label)
        check = _receipt(item["result"])
        margin = _admitted_margin(item, check)
        if ((item["workspace_pin"], item["generation"], check.revision) ==
                (point["workspace_pin"], point["generation"], point["revision"])
                and cut["tick"] <= tick <= cut["through_tick"]
                and (*check.key, check.input_hash) in proposed):
            visible.append((label, check, margin))
    return tuple(visible)


def _receipt_modes(required, receipts, point):
    # CheckResult has no separate mode field. Its exact Scope/revision/hash and
    # complete Workspace admission pin bind it to this activation and task mode.
    mode = point["context"]["task"].mode
    rows = {(row["check_id"], row["scope"]): row for row in required}
    rejected = {}
    for receipt in receipts:
        row = rows[receipt.key]
        if row["mode"] != mode or any(issue.mode != mode for issue in receipt.findings):
            rejected[receipt.key] = dict(
                reason="receipt_finding_mode_mismatch", check_id=row["check_id"],
                scope=row["scope"], object_id=row["object_id"], expected_mode=mode)
    # A second valid-looking receipt must not conceal the wrong-mode original.
    return tuple(item for item in receipts if item.key not in rejected), rejected


def _coverage(report, receipts, point, source_margins):
    covered, comparable = [], {}
    every_margin = True
    required = sorted(
        (row for row in report["activations"] if row["hard"] and row["applicability"] != "NOT_APPLICABLE"),
        key=lambda row: (row["object_id"] or "", row["check_id"], row["scope"]))
    for row in required:
        key = row["check_id"], row["scope"]
        exact = [item for item in receipts if item.key == key and item.input_hash == row["input_hash"]]
        if len(exact) != 1 or row["missing"]:
            every_margin = False
            continue
        item, = exact
        view = assess_evidence(item, revision=point["revision"], key=key, input_hash=row["input_hash"])
        if view.coverage != "COMPLETE" or view.effective_verdict not in ("PASS", "FAIL"):
            every_margin = False
            continue
        covered.append(dict(check_id=key[0], scope=key[1], verdict=view.effective_verdict))
        aliases = (row["rule_id"], "CIRCUIT.SAMPLE_VOLTAGE/" + row["rule_id"])
        values = [issue.margin for issue in item.findings
                  if (issue.margin is not None and issue.unit == row["unit"]
                      and issue.mode == row["mode"] == point["context"]["task"].mode
                      and issue.rule in aliases and row["object_id"] in issue.objects)]
        supplement = source_margins.get(key)
        if supplement is not None and supplement["unit"] == row["unit"]:
            values.append(supplement["minimum"])
        if not values:
            every_margin = False
        else:
            unit = row["unit"]
            comparable[unit] = min(comparable.get(unit, min(values)), *values)
    return covered, comparable, comparable if required and every_margin else None


def _source_job(receipt):
    if receipt.check_id != CHECK_ID or len(receipt.evidence) != 2:
        return None
    refs = [_JOB_REF.fullmatch(ref) for ref in receipt.evidence]
    if not all(refs):
        return None
    job, basis, _ = refs[0].groups()
    if (basis == receipt.output_hash and all(ref.groups()[:2] == (job, basis) for ref in refs)
            and {ref.group(3) for ref in refs} == {"rule_assessment", "solver/artifact/raw"}):
        return job
    return None


_SCOPE_FIELDS = ("domain", "mode", "check_id", "scope", "object_id", "rule_id", "unit")


def _scope_id(row):
    return tuple(row[key] for key in _SCOPE_FIELDS)


def _known_receipts(admitted, required, point):
    """Retain proved violations even when another scope is absent or ambiguous."""
    by_scope = {(row["check_id"], row["scope"]): row for row in required}
    unique = {}
    for _, ticket, _ in admitted:
        unique[ticket.key] = unique.get(ticket.key, 0) + 1
    findings, passes = [], []
    for original_id, ticket, margin in admitted:
        row = by_scope[ticket.key]
        view = assess_evidence(ticket, revision=point["revision"], key=ticket.key, input_hash=row["input_hash"])
        binding = {key: row[key] for key in _SCOPE_FIELDS} | _loc(point) | dict(
            record_id=original_id, input_hash=ticket.input_hash, job_id=_source_job(ticket),
            output_hash=ticket.output_hash, result_sha256=digest(asdict(ticket)))
        if margin is not None and view.coverage == "COMPLETE" and margin["unit"] == row["unit"]:
            binding["measured_margin"] = margin
        if view.effective_verdict == "FAIL":
            for issue in ticket.findings:
                findings.append(binding | dict(finding_id=issue.finding_id, cause=issue.cause,
                                               severity=issue.severity, objects=list(issue.objects),
                                               finding_margin=issue.margin, finding_unit=issue.unit,
                                               observation_coverage=view.coverage))
        if (view.effective_verdict == "PASS" and view.coverage == "COMPLETE" and not row["missing"]
                and unique[ticket.key] == 1):
            passes.append(binding)
    return (sorted(findings, key=lambda item: (item["scope"], item["finding_id"], item["record_id"])),
            sorted(passes, key=lambda item: (item["scope"], item["record_id"])))


def _project_rechecks(workspace, expected_pin, log, result, passed_originals, authority):
    """Reopen external D2 evidence before linking two originals; PASS alone is not closure."""
    if authority is None:
        return
    result["recheck_evidence_status"] = "HOLD"
    try:
        from . import circuit_finding_issuer as issuer
        if (type(authority) is not RecheckAuthority or type(authority.cut) is not issuer.IssuedCut
                or (authority.cut.origin, authority.cut.workspace_pin) != (workspace.origin, expected_pin)):
            return
        answer = issuer.read_issued_history(workspace, authority.ledger, authority.artifacts,
                                           authority.index_directory, control_path=authority.control_path,
                                           expected_origin=workspace.origin, expected_pin=expected_pin, include_cut=True)
        if answer["state"] != "VERIFIED_HISTORY" or answer.get("trusted_cut") != authority.cut:
            return
        by_event = {event.event_id: event for event in log.events}
        linked, rejected, fully_linked = [], [], []
        for link in answer["closed_findings"]:
            old = [failure for failure in result["verified_failures"]
                   if (failure["finding_id"], failure["job_id"], failure["workspace_pin"], failure["domain"],
                       failure["check_id"], failure["scope"]) ==
                      (link["finding_id"], link["source_job_id"], link["source_pin"], link["domain"],
                       link["check_id"], link["scope"])]
            observed = [entry for entry in passed_originals
                        if (entry["job_id"], entry["check_id"], entry["scope"], entry["domain"], entry["mode"]) ==
                           (link["rechecked_by"], link["check_id"], link["scope"], link["domain"], link["mode"])]
            event = by_event.get(link["repair_event_id"])
            if (len(old) != 1 or len(observed) != 1 or event is None
                    or _scope_id(old[0]) != _scope_id(observed[0])
                    or not old[0]["sequence"] < event.sequence <= observed[0]["sequence"]
                    or old[0]["input_hash"] == observed[0]["input_hash"]):
                rejected.append(dict(finding_id=link["finding_id"], source_job_id=link["source_job_id"],
                                     job_id=link["rechecked_by"], reason="recheck_not_in_verified_frontier"))
                continue
            proved = _later(old[0], observed[0]) | dict(closure_verified=True, repair_event_id=event.event_id)
            fully_linked.append(proved)
            linked.append({key: proved[key] for key in ("finding_id", "source_job_id", "job_id", "check_id",
                          "scope", "workspace_pin", "generation", "repair_event_id")})
        for proved in fully_linked:
            same = next((row for row in result["later_observations"] if
                         (row["source_record_id"], row["record_id"], row["finding_id"]) ==
                         (proved["source_record_id"], proved["record_id"], proved["finding_id"])), None)
            if same is None:
                result["later_observations"].append(proved)
            else:
                same.update(proved)
        result["verified_rechecks"] = linked
        result["recheck_gaps"] = rejected
        result["recheck_evidence_status"] = "HOLD" if rejected else "VERIFIED"
    except _ERRORS:
        return


def _later(original, fresh):
    return fresh | dict(finding_id=original["finding_id"], source_job_id=original["job_id"],
                        source_record_id=original["record_id"], source_pin=original["workspace_pin"],
                        source_generation=original["generation"],
                        same_input=fresh["input_hash"] == original["input_hash"], closure_verified=False)


def _walk(frames, doc, log, result, passed_originals):
    plans = [dispatch_inputs(frame["context"]) for frame in frames]
    start = next((i for i, plan in enumerate(plans) if plan[0]["status"] == "PLANNED"), None)
    if start is None:
        return result | dict(reason="same_generation_catalog_missing",
                             not_audited_before=[_loc(frame) for frame in frames])
    result["not_audited_before"] = [_loc(frame) for frame in frames[:start]]
    if not _nat(doc["start_generation"]) or doc["start_generation"] != start + 1:
        return result | dict(reason="audit_start_mismatch")
    if type(doc["cuts"]) is not list or len(doc["cuts"]) > len(frames) - start:
        raise ValueError("unexpected number of cuts")

    all_margins = True
    awaiting_later = {}

    def retain(row):
        nonlocal all_margins
        for unit, measured in row["verified_margins_by_unit"].items():
            known = result["verified_margins_by_unit"]
            known[unit] = min(known.get(unit, measured), measured)
        if row["worst_margin_by_unit"] is None:
            all_margins = False
        if row["verified_failures"]:
            if result["first_verified_failure"] is None:
                first = row["verified_failures"][0]
                result["first_verified_failure"] = {key: first[key] for key in (
                    "generation", "sequence", "workspace_pin", "check_id", "scope", "finding_id", "cause")}
            result["verified_failures"].extend(row["verified_failures"])
            for failure in row["verified_failures"]:
                awaiting_later.setdefault(_scope_id(failure), []).append(failure)
        result["cuts"].append(row)

    def stop(row, reason, *, state="UNVERIFIED"):
        row.update(status=state, reason=reason)
        retain(row)
        marker = {key: row[key] for key in ("generation", "sequence", "reason", "status")}
        result["first_evidence_gap"] = marker
        if result["first_stop"] is None:
            result.update(reason=reason, first_stop=marker)
        result["history_evidence_status"] = "INCOMPLETE"
        return result

    def observed_later(passes):
        # Store each proved scoped PASS once. A history can be long; don't
        # form the Cartesian product of failures and all later positives.
        passed_originals.extend(passes)
        for current in passes:
            originals = awaiting_later.pop(_scope_id(current), ())
            result["later_observations"].extend(_later(old, current) for old in originals)

    seen, previous_end, prior = set(), -1, None
    for i in range(start, len(frames)):
        frame, (plan, catalog, _) = frames[i], plans[i]
        row = _empty_cut(frame)
        try:
            offset = i - start
            if offset >= len(doc["cuts"]):
                return stop(row, "cut_missing")
            cut = doc["cuts"][offset]
            _keys(cut, "generation workspace_pin sequence tick through_tick catalog_sha256 incremental receipts")
            if (not _nat(cut["generation"]) or not _nat(cut["sequence"])
                    or any(cut[key] != frame[key] for key in ("generation", "workspace_pin", "sequence"))):
                return stop(row, "cut_binding_mismatch")
            tick, end = cut["tick"], cut["through_tick"]
            if not _nat(tick) or not _nat(end) or not previous_end < tick <= end:
                return stop(row, "cut_time_unverified")
            previous_end = end

            if plan["status"] != "PLANNED":
                # Only a replayed pre-commit registration for the *very next*
                # committed plan may be displayed without coverage, never a tail.
                if (i > start and i + 1 < len(frames) and frame["event"] is None
                        and frames[i + 1]["event"] is not None and frame["logical"] == frames[i - 1]["logical"]
                        and frames[i + 1]["context"]["task"] == replace(
                            frame["context"]["task"], generation=frame["generation"] + 1)
                        and plans[i + 1][0]["status"] == "PLANNED"
                        and cut["catalog_sha256"] is None and cut["incremental"] is None and cut["receipts"] == []
                        and (plans[i + 1][0]["binding"].get("plan_registered_generation") == frame["generation"]
                             or _adjacent_current_registration(frames, i, *plans[i + 1][:2]))):
                    row.update(kind="registration", status="REGISTERED_NOT_CHECKED",
                               reason="next_commit_plan_registration")
                    result["cuts"].append(row)
                    continue
                row["gaps"] = [dict(reason=plan["reason"])]
                return stop(row, "same_generation_catalog_unverified")
            if cut["catalog_sha256"] != plan["binding"]["catalog_sha256"]:
                return stop(row, "catalog_binding_mismatch")

            logical = frame["logical"]
            inventory = rule_inputs.stage_full(logical, catalog)
            required = [item for item in inventory["activations"]
                        if item["hard"] and item["applicability"] != "NOT_APPLICABLE"]
            row["required"] = [
                {key: item[key] for key in ("rule_id", "object_id", "fragment_id", "check_id", "scope", "input_hash", "unit")}
                for item in sorted(required, key=lambda item: (item["object_id"] or "", item["check_id"], item["scope"]))]
            try:
                originals = _valid_archived(cut["receipts"], frame, cut, required, seen)
            except _ERRORS:
                return stop(row, "receipt_archive_invalid")
            receipts, wrong_modes = _receipt_modes(required, tuple(item for _, item, _ in originals), frame)
            admitted = tuple(entry for entry in originals if entry[1].key not in wrong_modes)
            row["verified_failures"], passes = _known_receipts(admitted, required, frame)
            full = rule_inputs.stage_full(logical, catalog, receipts=receipts)
            source_margins = {ticket.key: margin for _, ticket, margin in admitted if margin is not None}
            row["covered"], row["verified_margins_by_unit"], row["worst_margin_by_unit"] = _coverage(
                full, receipts, frame, source_margins)
            row["gaps"] = [
                wrong_modes.get((gap.get("check_id"), gap.get("scope")), gap)
                if gap["reason"] == "missing_receipt" else gap
                for gap in verification_frontier._rule_gaps(full, receipts)
            ]
            row["gaps"].extend(gap for gap in wrong_modes.values() if gap not in row["gaps"])
            row["gaps"].extend(plan["uncovered_required_checks"])
            if i > start:
                row["kind"] = "commit" if frame["event"] is not None else "task"
            supplied = cut["incremental"]
            if row["kind"] == "commit":
                if type(supplied) is not dict:
                    return stop(row, "incremental_evidence_missing")
                event = frame["event"]
                old, old_catalog = prior
                if log.events[event.sequence - 1] != event or old.snapshot() != event.before:
                    return stop(row, "incremental_predecessor_unverified")
                try:
                    prefix = EventLog(frames[0]["logical"].snapshot())
                    for observed in log.events[:event.sequence]:
                        prefix.append(observed)
                    expected = rule_inputs.committed(prefix, event, old, logical, catalog, previous_rules=old_catalog)
                    binding = verification_frontier._incremental_binding(expected, supplied)
                    if binding:
                        row["differences"] = list(binding)
                        return stop(row, "incremental_binding_mismatch", state="DIFFERENT")
                    exact = rule_inputs.stage_full(logical, catalog, receipts=receipts, incremental=supplied)
                    before = rule_inputs.precheck(old, old_catalog)
                    row["differences"] = list(verification_frontier._inc_gaps(exact, before, expected, supplied, event))
                except _ERRORS:
                    return stop(row, "incremental_evidence_unverified")
                if row["differences"]:
                    return stop(row, "full_incremental_disagree", state="DIFFERENT")
            elif supplied is not None:
                return stop(row, "unexpected_incremental_evidence")

            if not any(item["check_id"] == CHECK_ID for item in required):
                return stop(row, "no_required_circuit_coverage")
            observed_later(passes)
            complete = (full["status"] == "COMPILED" and len(row["covered"]) == len(required)
                        and all(gap["reason"] == "receipt_fail" for gap in row["gaps"]))
            if not complete:
                reason = "receipt_finding_mode_mismatch" if wrong_modes else "positive_coverage_missing_or_failed"
                return stop(row, reason, state="BLOCKED")
            if row["verified_failures"]:
                row.update(status="BLOCKED", reason="positive_coverage_missing_or_failed",
                           evidence_status="VERIFIED_FAILURE")
                if result["first_stop"] is None:
                    result["first_stop"] = {key: row[key] for key in ("generation", "sequence", "reason", "status")}
                    result["reason"] = row["reason"]
            elif full["gate"] == "READY" and not row["gaps"]:
                row.update(status="VERIFIED", reason=None, evidence_status="VERIFIED_PASS")
                # The legacy positive frontier remains a contiguous positive
                # prefix. A later proof is shown under verified_through.
                if result["first_stop"] is None:
                    result["frontier"] = _loc(frame)
            else:
                return stop(row, "positive_coverage_missing_or_failed", state="BLOCKED")
            retain(row)
            result["verified_through"] = _loc(frame)
            prior = logical, catalog
        except _ERRORS:
            # No prepared rows from this broken cut become verified evidence.
            return stop(_empty_cut(frame), "cut_evidence_invalid")

    if all_margins and result["verified_through"] is not None:
        result["worst_margin_by_unit"] = result["verified_margins_by_unit"].copy()
    if result["first_verified_failure"] is not None:
        return result | dict(history_evidence_status="COMPLETE_WITH_FAILURES")
    return result | dict(status="VERIFIED_HISTORY", reason=None, history_evidence_status="COMPLETE")


def _review_unavailable(reason="review_inventory_unavailable"):
    return dict(state="HOLD", reason=reason, cut=None, full=[], incremental=[], first_difference=None, not_compared=[],
                verified_margins_by_unit={}, worst_margin_by_unit=None)


def _initial(reason=None):
    return dict(status="HOLD", reason=reason, verdict="UNKNOWN", not_audited_before=[],
                cuts=[], frontier=None, verified_through=None, first_stop=None, first_evidence_gap=None,
                first_verified_failure=None, history_evidence_status="INCOMPLETE",
                verified_failures=[], later_observations=[], verified_rechecks=[], recheck_gaps=[],
                recheck_evidence_status="NOT_SUPPLIED", verified_margins_by_unit={}, worst_margin_by_unit=None,
                review_inventory=_review_unavailable(reason or "review_inventory_unavailable"),
                authorizes_dispatch=False, authorizes_release=False)


def _global_stop(result, reason):
    marker = dict(generation=None, sequence=None, status="UNVERIFIED", reason=reason)
    return result | dict(reason=reason, first_stop=marker, first_evidence_gap=marker,
                         review_inventory=_review_unavailable(reason))


def audit_workspace(workspace, *, expected_pin, evidence=None, recheck_authority=None):
    """Read the admitted logical chain without dispatch, ledger writes or current PASS."""
    result = _initial()
    if not isinstance(workspace, Workspace) or not _sha(expected_pin):
        return result | dict(reason="authority_unavailable")
    if evidence is None:
        return result | dict(reason="archive_missing")
    if type(evidence) is not Evidence or type(evidence.authority) is not Authority:
        return result | dict(reason="authority_unavailable")
    grant = evidence.authority
    if (workspace.origin, expected_pin) != (grant.origin, grant.workspace_pin):
        return result | dict(reason="authority_mismatch")
    raw = evidence.payload
    if type(raw) is not bytes or not 0 < len(raw) <= _LIMIT:
        return result | dict(reason="archive_invalid")
    if sha256(raw).hexdigest() != grant.archive_sha256:
        return result | dict(reason="archive_mismatch")
    try:
        doc = parse(raw.decode("utf-8"))
        _keys(doc, "format origin workspace_pin checkpoint start_generation cuts")
        if (doc["format"], doc["origin"], doc["workspace_pin"]) != (FORMAT, grant.origin, expected_pin):
            return result | dict(reason="archive_binding_mismatch")
    except _ERRORS:
        return result | dict(reason="archive_invalid")
    try:
        state = workspace.recover(expected=expected_pin)
    except WorkspacePinMismatch:
        return _global_stop(result, "workspace_pin_mismatch")
    except _ERRORS:
        return _global_stop(result, "workspace_history_unverified")

    identity = None
    try:
        identity = (state["origin"], state["pin"], state["checkpoint"], state["blockers"])
        if identity[:2] != (grant.origin, expected_pin):
            outcome = _global_stop(result, "workspace_history_unverified")
        elif state["blockers"]:
            outcome = _global_stop(result, "workspace_blocked")
        else:
            log = EventLog.loads(state["event_log"], expected=state["checkpoint"])
            if log.checkpoint != doc["checkpoint"]:
                outcome = _global_stop(result, "archive_binding_mismatch")
            else:
                frames = _contexts(state, log)
                try:
                    passed_originals = []
                    outcome = _walk(frames, doc, log, result, passed_originals)
                    _project_rechecks(workspace, expected_pin, log, outcome, passed_originals, recheck_authority)
                except _ERRORS:
                    outcome = _global_stop(result, "cut_evidence_invalid")
                # Qualification inventory is an independent read, not a
                # replacement for the existing strict history outcome.
                try:
                    from . import circuit_frontier_review as review
                    outcome["review_inventory"] = review.compare(frames, doc, log)
                except (ImportError, *_ERRORS):
                    outcome["review_inventory"] = _review_unavailable("review_inventory_unverified")
    except _MixedDomainHistory:
        outcome = _global_stop(result, "mixed_domain_history_unsupported")
    except _ERRORS:
        outcome = _global_stop(result, "workspace_history_unverified")

    # Always recheck the already authenticated tail, including unsupported
    # domains and malformed cuts. Only actual pin movement gets that label.
    try:
        retained = workspace.recover(expected=expected_pin)
        follow = (retained["origin"], retained["pin"], retained["checkpoint"], retained["blockers"])
    except WorkspacePinMismatch:
        return _global_stop(_initial(), "workspace_cut_moved")
    except _ERRORS:
        return _global_stop(_initial(), "workspace_history_unverified")
    if follow[1] != expected_pin:
        return _global_stop(_initial(), "workspace_cut_moved")
    if identity is None or identity != follow:
        return _global_stop(_initial(), "workspace_history_unverified")
    return outcome
