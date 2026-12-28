"""Read-only R09t receipt projection for a registered manual logical obligation.

This module does not obtain reviews, schedule work, accept a queue receipt, or
authorize release. The caller pins a verified workspace tail and independent
review-anchor source; review/trace material cannot choose or mint that anchor.
"""
from dataclasses import asdict, dataclass, replace
import re
import sqlite3

from . import check_plan, power_timing, rule_inputs, rules
from .configuration_rebinding import registration_generation
from .configuration_verification import dispatch_inputs
from .configuration_workflow import _source_index
from .event_inputs import LogicalDesign
from .project import canonical, digest
from .receipts import CheckResult
from .source_checks import Source
from .transaction_inputs import decode, parse
from .transactions import Workspace


CHECK_ID = "power.timing"
METRIC = "edge_delay"
CHECKER_VERSION = "r09t:edge-delay/1"
ORIGINALS_FORMAT = "forgepcb.timing-obligation-originals/1"
ANCHOR_REFERENCE = "forgepcb.timing-review-anchor"
ANCHOR_FORMAT = ANCHOR_REFERENCE + "/1"
EVIDENCE_FORMAT = "forgepcb.timing-obligation-evidence/1"
_SHA = re.compile(r"[0-9a-f]{64}")
_FIELDS = {"format", "project_id", "revision", "domain", "target", "plan_source",
           "originals_sha256", "work_limit"}


@dataclass(frozen=True)
class _ReviewAnchor:
    """Trust input from the owner of the independent reviewed originals.

    originals_sha256 fixes, in order: ORIGINALS_FORMAT, project ID, revision,
    the exact ActivationKey as a dict, the Delay fingerprint, sorted complete
    Cases as dicts, sorted (case key, Trace fingerprint) pairs, enumeration
    completeness, the requirement Review (or null), and sorted (case key,
    circuit Review dict) pairs. Keys sort by (mode, case ID). Review dicts
    include the original Source, locator, subject, lineage and revocation.
    The anchor is not a signature, approval, or live revocation service.
    """
    project_id: str
    revision: str
    target: check_plan.ActivationKey
    originals_sha256: str


def _subject_matches(sources, review, expected):
    """Read a registered JSON object, never use the submitted packet as its own original."""
    try:
        content = sources[review.source]
        locator = review.locator
        if len(content.encode("utf-8")) > 1_048_576 or len(locator) > 1024:
            return False
        value = parse(content)
        if locator.startswith("/"):
            for part in locator[1:].split("/"):
                if re.search(r"~(?![01])", part) or type(value) is not dict:
                    return False
                value = value[part.replace("~1", "/").replace("~0", "~")]
        elif type(value) is dict and locator and "/" not in locator:
            value = value[locator]
        else:
            return False
        return type(value) is dict and canonical(value) == canonical(asdict(expected))
    except (KeyError, RecursionError, TypeError, UnicodeError, ValueError):
        return False


def _unknown(reason):
    return dict(status="UNKNOWN", reason=reason, formal=None, receipt=None)


def decode_evidence(data):
    """Decode only presented originals, never the independent pin or anchor."""
    def sequence(rows, convert):
        if type(rows) is not list:
            raise ValueError("timing evidence arrays required")
        return tuple(map(convert, rows))

    def pairs(rows):
        return sequence(rows, lambda row: sequence(row, lambda value: value))

    def case(row):
        return power_timing.Case(**(row | dict(conditions=pairs(row["conditions"]))))

    def trace(row):
        return power_timing.Trace(**(row | dict(case=case(row["case"]),
                                               initial=pairs(row["initial"]), changes=pairs(row["changes"]))))

    try:
        if type(data) is not bytes or len(data) > 1_048_576:
            raise ValueError("timing evidence must be UTF-8 bytes within the input limit")
        text = data.decode("utf-8")
        doc = parse(text)
        if (type(doc) is not dict or set(doc) != {"format", "delay", "cases", "traces", "requirement_review",
                                                "circuit_reviews", "complete"}
                or doc["format"] != EVIDENCE_FORMAT or type(doc["complete"]) is not bool):
            raise ValueError("timing evidence format mismatch")
        row = doc["delay"]
        delay = power_timing.Delay(**(row | dict(start=decode(power_timing.Event, row["start"]),
                                               end=decode(power_timing.Event, row["end"]),
                                               initial=pairs(row["initial"]))))
        cases, traces = sequence(doc["cases"], case), sequence(doc["traces"], trace)
        requirement = doc["requirement_review"]
        requirement = None if requirement is None else decode(power_timing.Review, requirement)
        reviews = {}
        for key, raw in sequence(doc["circuit_reviews"], lambda row: sequence(row, lambda value: value)):
            mode, case_id = sequence(key, lambda value: value)
            key = mode, case_id
            if any(type(value) is not str or not value or value != value.strip() for value in key) or key in reviews:
                raise ValueError("invalid or duplicate timing review key")
            reviews[key] = decode(power_timing.Review, raw)
        if (len({item.key for item in cases}) != len(cases)
                or len({item.case.key for item in traces}) != len(traces)
                or canonical(doc | dict(delay=asdict(delay), cases=list(map(asdict, cases)),
                                        traces=list(map(asdict, traces)))) != text):
            raise ValueError("noncanonical timing originals")
        return dict(delay=delay, cases=cases, traces=traces, requirement_review=requirement,
                    circuit_reviews=reviews, complete=doc["complete"])
    except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError) as exc:
        raise ValueError("invalid timing evidence document") from exc


def _anchor_history(state, wanted):
    """Report source-presence transitions from Workspace history, not evidence text."""
    history, prior = [], ()
    for version in state["versions"]:
        task = version["task"]
        sources = tuple(sorted((asdict(source) for source, _ in task.sources
                                if source.reference == ANCHOR_REFERENCE),
                               key=lambda source: (source["revision"], source["sha256"])))
        if sources != prior:
            history.append(dict(generation=task.generation, sources=sources))
            prior = sources
    wanted = asdict(wanted)
    current = prior[0] if len(prior) == 1 else None
    historical = any(wanted in row["sources"] for row in history)
    status = ("AMBIGUOUS" if len(prior) > 1 else "REGISTERED" if wanted == current else
              ("REPLACED" if current else "WITHDRAWN") if historical else "NOT_REGISTERED")
    return dict(status=status, requested=wanted, current=current, history=history)


def read(workspace, *, expected_pin, anchor_source, delay, cases, traces, requirement_review,
         circuit_reviews, complete):
    """Read current timing and its local rule gate against the same external pin.

    No externally supplied receipt, catalog, activation or previous result
    enters this path. No queue or ledger is opened. Stage READY is not SI3
    readiness, external receipt acceptance or engineering release.
    """
    no_gate = dict(gate="UNKNOWN", stage=None, binding=None, anchor=None, plan_reason=None,
                   uncovered_required_checks=None, authorizes_dispatch=False,
                   authorizes_engineering_release=False)
    result = evaluate(workspace, expected_pin=expected_pin, anchor_source=anchor_source, delay=delay,
                      cases=cases, traces=traces, requirement_review=requirement_review,
                      circuit_reviews=circuit_reviews, complete=complete)
    if result["reason"] in ("independent_registered_anchor_required", "timing_workspace_binding_unverified"):
        return result | no_gate
    try:
        state = workspace.recover(expected=expected_pin)
        plan, catalog, _ = dispatch_inputs(state)
        anchor = _anchor_history(state, anchor_source)
        view = no_gate | dict(anchor=anchor, plan_reason=plan["reason"])
        if plan["status"] != "PLANNED" and result["receipt"] is not None:
            return _unknown("timing_gate_binding_unverified") | view
        if plan["status"] == "PLANNED":
            binding = plan["binding"]
            receipt = result["receipt"]
            stage = rule_inputs.stage_full(state["inputs"]["logical"], catalog,
                                          receipts=() if receipt is None else (receipt,))
            if (stage["project_id"], stage["revision"], stage["mode"], stage["snapshot_hash"], stage["catalog_hash"]) != (
                    binding["project_id"], binding["revision"], binding["mode"], binding["snapshot_sha256"],
                    binding["catalog_sha256"]):
                return _unknown("timing_gate_binding_unverified") | no_gate
            uncovered = plan["uncovered_required_checks"]
            view |= dict(gate="BLOCKED" if uncovered else stage["gate"], stage=stage, binding=binding,
                         uncovered_required_checks=uncovered)
        if workspace.recover(expected=expected_pin)["blockers"] != state["blockers"]:
            return _unknown("timing_gate_binding_unverified") | no_gate
        return result | view
    except (AttributeError, IndexError, KeyError, OSError, RecursionError, TypeError, ValueError, sqlite3.Error):
        return _unknown("timing_gate_binding_unverified") | no_gate


def current_stage_input(workspace, *, expected_pin, anchor_source, delay, cases, traces,
                        requirement_review, circuit_reviews, complete):
    """Return only a verified current contribution for a trusted shared gate.

    A mechanically verified FAIL or bounded UNKNOWN can be an input; neither
    satisfies a required obligation. This result is not a historical acceptance,
    a publication, permission to run, or permission to release. The caller
    must independently obtain all other admissible inputs at this exact cut
    and run the complete current catalog without removing uncovered checks.
    """
    empty = dict(state="UNVERIFIED", verdict="UNKNOWN", reason=None, cut=None, activation=None,
                 scope=None, receipt=None, cases=None, timing_only_gate="UNKNOWN",
                 timing_only_gaps=None, authorizes_dispatch=False, authorizes_engineering_release=False)
    proved = read(workspace, expected_pin=expected_pin, anchor_source=anchor_source, delay=delay,
                  cases=cases, traces=traces, requirement_review=requirement_review,
                  circuit_reviews=circuit_reviews, complete=complete)
    stage, binding, receipt = proved["stage"], proved["binding"], proved["receipt"]
    diagnostics = empty | dict(reason=proved["reason"] or proved["plan_reason"],
                               timing_only_gate=proved["gate"],
                               timing_only_gaps=None if stage is None else tuple(stage["gaps"]))
    if receipt is None:
        return diagnostics
    try:
        state = workspace.recover(expected=expected_pin)
        task, logical = state["task"], state["inputs"]["logical"]
        if (state["blockers"] or type(logical) is not LogicalDesign or type(receipt) is not CheckResult
                or type(stage) is not dict or stage["entry"] != "STAGE_FULL" or type(binding) is not dict
                or (task.project_id, logical.revision, task.mode, task.generation, logical.snapshot().fingerprint)
                != (binding["project_id"], binding["revision"], binding["mode"], binding["generation"],
                    binding["snapshot_sha256"])
                or (stage["catalog_hash"], stage["snapshot_hash"]) !=
                (binding["catalog_sha256"], binding["snapshot_sha256"])):
            raise ValueError("current timing cut mismatch")
        match, = [source for source, content in task.sources if source == anchor_source
                  and source.reference == ANCHOR_REFERENCE]
        original = parse(_source_index(task)[(match.reference, match.revision)][1])
        activation = decode(check_plan.ActivationKey, original["target"])
        row, = [row for row in stage["activations"]
                if check_plan.activation_key(stage, row, generation=task.generation) == activation]
        if ((binding["domain"], row["domain"], row["check_id"], row["metric"], row["unit"],
             row["validator_version"], row["execution"], row["applicability"], row["hard"])
                != ("logical", "logical", CHECK_ID, METRIC, "us", CHECKER_VERSION, "READY", "APPLICABLE", True)
                or (receipt.revision, receipt.key, receipt.input_hash, receipt.verdict)
                != (binding["revision"], (CHECK_ID, activation.scope), row["input_hash"], proved["status"])
                or not _SHA.fullmatch(row["input_hash"])):
            raise ValueError("current timing contribution does not match the hard manual activation")
        current = workspace.recover(expected=expected_pin)
        if current["blockers"] or current["checkpoint"] != state["checkpoint"]:
            raise ValueError("current timing cut moved")
        return diagnostics | dict(state="VERIFIED_CURRENT_INPUT", verdict=receipt.verdict,
                                  cut=binding | dict(origin=state["origin"], workspace_pin=state["pin"],
                                                     event_checkpoint=state["checkpoint"]),
                                  activation=activation, receipt=receipt,
                                  scope={key: row[key] for key in ("domain", "mode", "check_id", "scope", "input_hash",
                                                                  "rule_id", "version", "validator_version",
                                                                  "object_id", "fragment_id")},
                                  cases=tuple(proved["formal"]["coverage"]))
    except (AttributeError, IndexError, KeyError, OSError, RecursionError, TypeError, ValueError, sqlite3.Error):
        return empty | dict(reason="current_timing_input_unverified")


def evaluate(workspace, *, expected_pin, anchor_source, delay, cases, traces,
             requirement_review, circuit_reviews, complete):
    """Return a bound but unsigned manual result, or UNKNOWN without a receipt.

    The exact anchor source must already be in the current verified task.
    Its canonical original binds project, logical revision/domain, activation
    (snapshot, catalog, mode and task generation), the registered plan Source,
    the reviewed-originals digest, and a bounded mechanical work limit. The
    external tail pin binds that task without making the anchor self-referential.
    This source/checkpoint contract does not authenticate a human reviewer.
    """
    if (not isinstance(workspace, Workspace) or type(expected_pin) is not str
            or not _SHA.fullmatch(expected_pin) or type(anchor_source) is not Source
            or anchor_source.reference != ANCHOR_REFERENCE or not _SHA.fullmatch(anchor_source.sha256)):
        return _unknown("independent_registered_anchor_required")
    try:
        state = workspace.recover(expected=expected_pin)
        task, logical = state["task"], state["inputs"].get("logical")
        sources = _source_index(task)
        matches = [pair for pair in sources.values() if pair[0].reference == ANCHOR_REFERENCE]
        if len(matches) != 1 or matches[0][0] != anchor_source:
            return _unknown("timing_anchor_not_uniquely_registered")

        doc = parse(matches[0][1])
        if (type(doc) is not dict or doc.keys() != _FIELDS or doc["format"] != ANCHOR_FORMAT
                or type(doc["originals_sha256"]) is not str or not _SHA.fullmatch(doc["originals_sha256"])
                or type(doc["work_limit"]) is not int or not 0 <= doc["work_limit"] <= 1_000_000):
            return _unknown("timing_anchor_original_invalid")
        target = decode(check_plan.ActivationKey, doc["target"])
        if (type(logical) is not LogicalDesign or (doc["domain"], doc["project_id"], doc["revision"])
                != ("logical", task.project_id, logical.revision)
                or (target.generation, target.mode, target.check_id, target.snapshot_hash)
                != (task.generation, task.mode, CHECK_ID, logical.snapshot().fingerprint)):
            return _unknown("timing_anchor_scope_mismatch")

        report, catalog, options = dispatch_inputs(state)
        if report["status"] != "PLANNED":
            return _unknown("current_timing_plan_unverified")
        binding = report["binding"]
        plan_source = {key: report["source"][key] for key in ("reference", "revision", "sha256")}
        if (doc["plan_source"] != plan_source or target.catalog_hash != binding["catalog_sha256"]):
            return _unknown("timing_anchor_plan_mismatch")
        first = binding.get("confirmation_generation")
        registered = registration_generation(state, first, anchor_source) if type(first) is int else None
        if (registered != task.generation and
                (registered != task.generation - 1 or state["versions"][-1]["event"] is None)):
            return _unknown("timing_anchor_registration_unverified")

        pending = [row for row in report["manual_pending"] if row["target"] == asdict(target)]
        if len(pending) != 1 or pending[0]["hard"] is not True:
            return _unknown("current_hard_manual_timing_required")
        preference = check_plan.ExecutionPreference(target, "MANUAL", **options[CHECK_ID])
        anchor = _ReviewAnchor(doc["project_id"], doc["revision"], target, doc["originals_sha256"])
        result = _evaluate_bound(logical, catalog, generation=task.generation, preference=preference,
                                 anchor=anchor, sources=dict(task.sources), delay=delay, cases=cases, traces=traces,
                                 requirement_review=requirement_review, circuit_reviews=circuit_reviews,
                                 complete=complete, budget=doc["work_limit"])
        workspace.recover(expected=expected_pin)
        return result
    except (AttributeError, IndexError, KeyError, OSError, RecursionError, TypeError, ValueError, sqlite3.Error):
        return _unknown("timing_workspace_binding_unverified")


def _evaluate_bound(logical, catalog, *, generation, preference, anchor, sources, delay, cases, traces,
             requirement_review, circuit_reviews, complete, budget):
    """Evaluate one applicable hard edge-delay activation, without rule exceptions.

    preference and anchor are separate trusted inputs for the current version;
    do not reconstruct either from this function's output. The formal report is
    kept unchanged. Only exactly bound evidence is projected into CheckResult
    for the existing stage gate, which checks the activation's input digest.
    """
    blocked = _unknown

    if (type(logical) is not LogicalDesign or type(generation) is not int or generation < 1
            or type(preference) is not check_plan.ExecutionPreference
            or preference.execution != "MANUAL" or preference.target.check_id != CHECK_ID):
        return blocked("manual_timing_preference_required")
    if (type(anchor) is not _ReviewAnchor or
            (anchor.project_id, anchor.revision, anchor.target) !=
            (logical.project_id, logical.revision, preference.target)):
        return blocked("independent_review_anchor_required")

    try:
        view = rule_inputs.project(logical, rules=catalog)
        compiled = rules.precheck(view, catalog)
        matching = [row for row in compiled["activations"]
                    if check_plan.activation_key(compiled, row, generation=generation) == anchor.target]
        if len(matching) != 1:
            return blocked("stale_or_wrong_activation")
        row, = matching
        if (row["metric"], row["unit"], row["validator_version"]) != (METRIC, "us", CHECKER_VERSION):
            return blocked("unsupported_timing_metric_or_checker")
        if (row["domain"] != "logical" or not row["hard"]
                or row["applicability"] != "APPLICABLE" or row["execution"] != "READY"
                or not row["object_id"] or not row["input_hash"]):
            return blocked("timing_obligation_not_ready")
        if (type(delay) is not power_timing.Delay
                or (delay.id, delay.mode, delay.min_us, delay.max_us) !=
                (row["rule_id"], row["mode"], row["interval"]["lower"], row["interval"]["upper"])):
            return blocked("formal_rule_mismatch")
        if (type(cases) is not tuple or any(type(case) is not power_timing.Case for case in cases)
                or type(traces) is not tuple or any(type(trace) is not power_timing.Trace for trace in traces)
                or type(circuit_reviews) is not dict
                or any(type(review) is not power_timing.Review for review in circuit_reviews.values())
                or circuit_reviews.keys() - {case.key for case in cases}
                or (requirement_review is not None and
                    (type(requirement_review) is not power_timing.Review or requirement_review.ref != row["source"]))):
            return blocked("invalid_timing_originals")
        required = asdict(requirement_review) if requirement_review is not None else None
        observed = [(key, asdict(review)) for key, review in sorted(circuit_reviews.items())]
        originals = digest([ORIGINALS_FORMAT, anchor.project_id, anchor.revision, asdict(anchor.target),
                            delay.fingerprint, [asdict(case) for case in sorted(cases, key=lambda c: c.key)],
                            sorted((trace.case.key, trace.fingerprint) for trace in traces),
                            complete, required, observed])
        if originals != anchor.originals_sha256:
            return blocked("review_originals_mismatch")
        if requirement_review is not None and not _subject_matches(sources, requirement_review, delay):
            return blocked("timing_requirement_original_unverified")
        # A bad trace cannot be used mechanically. Retain the required case so
        # it remains a coverage gap, and still assess independently bound peers.
        unverified = {trace.case.key for trace in traces if trace.case.key in circuit_reviews
                      and not _subject_matches(sources, circuit_reviews[trace.case.key], trace)}
        bound_traces = tuple(trace for trace in traces if trace.case.key not in unverified)
        formal = power_timing.verify(
            logical.revision, row["scope"], modes=(row["mode"],), cases=cases,
            rules=(delay,), traces=bound_traces, complete=complete, budget=budget,
            requirement_reviews={} if requirement_review is None else {
                (delay.mode, delay.id): requirement_review},
            circuit_reviews=circuit_reviews)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return blocked("timing_inputs_unverified")

    native = formal["receipt"]
    # The reviewed signals identify the witnessed edge pair. Add the independently
    # matched engineering object to the bound finding, but keep the original finding
    # and scope in the formal result.
    findings = tuple(replace(finding, objects=(*finding.objects, row["object_id"]))
                     for finding in native.findings)
    receipt = replace(
        native, findings=findings, input_hash=row["input_hash"],
        output_hash=digest([ORIGINALS_FORMAT, asdict(anchor), native.input_hash, native.output_hash,
                            [asdict(finding) for finding in findings]]))
    reason = "timing_trace_original_unverified" if unverified and receipt.verdict != "FAIL" else None
    return dict(status=receipt.verdict, reason=reason, formal=formal, receipt=receipt)
