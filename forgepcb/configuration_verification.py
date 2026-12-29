"""Read the current confirmed SI1 policy into the real, read-only check planner.

Only the trusted Workspace task package may register a planning original.
A projected candidate is not a job, a receipt, a reservation, or dispatch authority.
"""
from dataclasses import asdict

from . import check_plan, circuit_evidence, configuration_rebinding as rebinding, rule_inputs, rules
from ._circuit_spice_worker import timing_limit
from .configuration_workflow import (
    EXECUTIONS, POLICY_REFERENCE, _basis, _keys, _pin, _policy, _source_index, _strict_object, _text,
)
from .transaction_inputs import decode


PLAN_REFERENCE = "forgepcb.configuration-plan"
PLAN_FORMAT = PLAN_REFERENCE + "/1"
_DOMAIN = "logical"
_FIELDS = ("format", "project_id", "domain", "mode", "generation", "policy",
           "catalog_sha256", "rules", "execution", "budget")
_EXECUTION_FIELDS = ("owner", "priority", "budget_micros", "estimate_micros")


def _candidate(request):
    return dict(check_id=request.key[0], scope=request.key[1], input_hash=request.input_hash,
                roots=request.binding.roots, owner=request.owner,
                estimate_micros=request.estimate_micros)


def read_plan(state):
    """Consume a fresh Workspace.recover() result, never a draft or historical display."""
    return dispatch_inputs(state)[0]


def dispatch_inputs(state):
    """Return (read-only report, verified Rule tuple, raw per-check controls).

    A non-PLANNED report carries no catalog or control authority. Even a
    projected candidate does not claim a job, attest a receipt, or dispatch.
    """
    result = dict(status="UNKNOWN", reason=None, binding=None, source=None,
                  gate="UNKNOWN", compiler_status=None, obligations=None, coverage_gaps=None,
                  manual_pending=None, exclusions=None, issues=None, uncovered_required_checks=None,
                  auto_candidates=None, manual_candidates=None, candidate_budget=None,
                  accounting_scope="this_read_only_plan",
                  effects=dict(jobs=0, calls=0, reservations=0, spend_micros=0),
                  runtime_accounting="NOT_READ", authorizes_dispatch=False,
                  authorizes_engineering_release=False)

    def unknown(reason):
        return result | dict(reason=reason), (), {}

    task = state["task"]
    logical = state["inputs"].get(_DOMAIN)
    saved = state["configuration_confirmation"]
    if logical is None or saved is None:
        return unknown("configuration_not_confirmed")
    try:
        history = rebinding.confirmation_history(state, saved, logical, task)
        if not history:
            return unknown("configuration_not_current")
        historical = len(history) > 1
        if state["blockers"]:
            return unknown("workspace_blocked")
        sources = _source_index(task)
        plan_sources = [pair for pair in sources.values() if pair[0].reference == PLAN_REFERENCE]
        if not plan_sources:
            return unknown("planning_source_missing")
        if len(plan_sources) != 1:
            return unknown("planning_source_ambiguous")
        source, content = plan_sources[0]
        original = _strict_object(content)
        additional = rebinding.SCOPE_FIELDS if historical else ()
        if not _keys(original, _FIELDS, additional) or original["format"] != PLAN_FORMAT:
            return unknown("planning_source_invalid")
        if (original["project_id"] != task.project_id or original["domain"] != _DOMAIN
                or original["mode"] != task.mode or type(original["generation"]) is not int
                or original["generation"] != task.generation):
            return unknown("planning_scope_mismatch")
        if historical and not _keys(original, _FIELDS + additional):
            return unknown("planning_source_invalid")

        policy_source = _pin(original["policy"])
        effective = saved["configuration"]
        registered_policy = sources.get((policy_source.reference, policy_source.revision))
        if (policy_source.reference != POLICY_REFERENCE or registered_policy is None
                or registered_policy[0] != policy_source or effective["policy"] != _basis(policy_source)):
            return unknown("planning_policy_mismatch")
        policy = _strict_object(registered_policy[1])
        policy_library = _policy(policy)
        inherited = {}
        if historical:
            inherited, reason = rebinding.bind(state, saved, logical, original, policy, policy_source,
                                                policy_library, sources, source, history)
            if reason is not None:
                return unknown(reason)
        checks = effective["checks"]
        if not _keys(checks, policy["checks"]):
            return unknown("planning_policy_mismatch")

        if type(original["rules"]) is not list or not original["rules"]:
            return unknown("planning_catalog_invalid")
        catalog = tuple(decode(rules.Rule, row) for row in original["rules"])
        if ({rule.validator for rule in catalog} != checks.keys()
                or any(rule.domain != _DOMAIN or rule.hard is not policy["checks"][rule.validator]["required"]
                       or rule.hard is not checks[rule.validator]["required"]
                       or checks[rule.validator]["execution"] not in EXECUTIONS for rule in catalog)):
            return unknown("planning_catalog_policy_mismatch")
        if any(rule.validator == circuit_evidence.CHECK_ID
               and rule.validator_version != circuit_evidence.VERSION for rule in catalog):
            return unknown("planning_validator_version_mismatch")

        controls = _controls(original, checks)
        if controls is None:
            return unknown("planning_controls_invalid")

        view = rule_inputs.project(logical, rules=catalog)
        if (view.facts.project_id != task.project_id or view.facts.revision != logical.revision
                or view.facts.snapshot_kind != _DOMAIN or view.mode != task.mode):
            return unknown("planning_scope_mismatch")
        compiled = rules.precheck(view, catalog)
        if compiled["catalog_hash"] != original["catalog_sha256"]:
            return unknown("planning_catalog_mismatch")
        projection = _project(logical, view, catalog, compiled, task.generation, checks, controls)
    except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError):
        return unknown("planning_inputs_unverified")

    report = result | projection | dict(
        status="PLANNED", source=_basis(source),
        binding=dict(project_id=task.project_id, revision=logical.revision, domain=_DOMAIN,
                     mode=task.mode, generation=task.generation, snapshot_sha256=view.facts.fingerprint,
                     catalog_sha256=compiled["catalog_hash"], **inherited))
    return report, catalog, original["execution"]


def _controls(original, checks):
    """Validate even disabled and out-of-mode controls before projecting any request."""
    options = original["execution"]
    if not _keys(original["budget"], ("max_calls", "max_cost_micros")) or not _keys(options, checks):
        return None
    budget = check_plan.DispatchBudget(**original["budget"])
    for row in options.values():
        if (not _keys(row, _EXECUTION_FIELDS) or not _text(row["owner"])
                or any(type(row[k]) is not int or row[k] < 0 for k in ("priority", "budget_micros"))
                or (row["estimate_micros"] is not None and
                    (type(row["estimate_micros"]) is not int or row["estimate_micros"] < 0))):
            return None
    return options, budget, original["catalog_sha256"]


def rc_timing_wait(row, cases):
    """Currently configured R09a uses the built-in RC timing contract only."""
    if (row["domain"], row["check_id"], row["validator_version"]) != (
            _DOMAIN, circuit_evidence.CHECK_ID, circuit_evidence.VERSION):
        return ""
    root = row["object_id"]
    if any(key.startswith("case/") and key != root for key in row["required_inputs"]):
        return ""  # Leave legacy dispatch rejection for unsupported multi-case handoff roots.
    case = cases.get(root)
    return timing_limit(case.period_us, case.cycles) if case and case.mode == row["mode"] else ""


def _project(logical, view, catalog, compiled, generation, checks, controls, *, _minimum_first=frozenset()):
    """Read-only projection shared by separately bound drafts and confirmed inputs."""
    options, budget, catalog_hash = controls
    cases = {"case/" + case.scope: case for case in logical.cases}
    preferences, waits = [], {}
    for row in compiled["activations"]:
        target = check_plan.activation_key(compiled, row, generation=generation)
        execution = checks[row["check_id"]]["execution"]
        preferences.append(check_plan.ExecutionPreference(target, execution, **options[row["check_id"]]))
        if execution == "AUTO" and (reason := rc_timing_wait(row, cases)):
            waits[target] = reason
    # Neither source attests runtime evidence or manual triggers.
    plan = check_plan.project(view, catalog, expected_catalog_hash=catalog_hash,
                              generation=generation, preferences=tuple(preferences), budget=budget,
                              receipts=(), _minimum_first=_minimum_first, _execution_waits=waits)

    def rows(section):
        return [dict(item, target=asdict(item["target"])) for item in plan[section]]

    # A validator's presence in the catalog is not coverage. An out-of-mode
    # rule, an optional selector miss, or undetermined applicability cannot
    # stand in for a current obligation required by the confirmed policy.
    applicable = {item["target"].check_id for item in plan["obligations"]
                  if item["applicability"] == "APPLICABLE"}
    uncovered = [dict(check_id=check_id, execution=row["execution"], evidence_status="UNKNOWN",
                      reason="no_current_applicable_obligation", source=row["source"])
                 for check_id, row in sorted(checks.items()) if row["required"] and check_id not in applicable]

    return dict(
        gate="BLOCKED" if uncovered else plan["upstream_gate"], compiler_status=plan["upstream_status"],
        uncovered_required_checks=uncovered,
        obligations=rows("obligations"), coverage_gaps=rows("coverage_gaps"),
        manual_pending=rows("manual_pending"), exclusions=rows("exclusions"), issues=plan["issues"],
        auto_candidates=[_candidate(item) for item in plan["auto_candidates"]],
        manual_candidates=[_candidate(item) for item in plan["manual_candidates"]],
        candidate_budget=plan["budget"])
