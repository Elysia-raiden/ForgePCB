"""首次逻辑配置的过渡预检和第 1 代到第 2 代的可选确认约束。

调用方独立持有父版、操作、最低要求与目标计划的准确引用。旧草稿预检核
当前代；本入口核下一代计划，不改原件代次，也不把推演结果作为执行凭证。
"""
from dataclasses import dataclass, replace
import sqlite3

from . import configuration_minimum as minimum, configuration_verification as plans
from . import configuration_workflow as workflow, rule_inputs
from .configuration_service import ConfigurationService
from .project import canonical
from .source_checks import Source
from .transaction_inputs import input_digest


@dataclass(frozen=True)
class FirstChecks:
    """Trusted creation-time pins, never inferred from the draft or a legacy task."""
    logical_sha256: str
    minimum: Source
    plan: Source

    def validate(self, task, logical):
        _require(type(task.generation) is int and task.generation == 1 and not task.blockers
                 and ("logical", "configuration") in task.rules
                 and not any(d == "logical" and k == "configuration" for d, k, _ in task.locks)
                 and input_digest(logical) == self.logical_sha256, "initial_scope_mismatch")
        sources = workflow._source_index(task)
        floor = _original(sources, self.minimum, minimum.REFERENCE, "minimum")
        plan = _original(sources, self.plan, plans.PLAN_REFERENCE, "plan")
        policy, _ = minimum._original(sources, workflow.POLICY_REFERENCE)
        _require(workflow._keys(floor, minimum._FIELDS) and floor["format"] == minimum.FORMAT
                 and floor["revision"] == logical.revision and floor["logical_sha256"] == self.logical_sha256
                 and minimum._bound(floor, task, workflow._basis(policy)), "minimum_binding_mismatch")
        _require(workflow._keys(plan, plans._FIELDS) and plan["format"] == plans.PLAN_FORMAT
                 and minimum._bound(plan, replace(task, generation=2), workflow._basis(policy)),
                 "target_binding_mismatch")


@dataclass(frozen=True)
class Transition:
    parent_pin: str
    project_id: str
    mode: str
    revision: str
    logical_sha256: str
    generation: int
    target_generation: int
    minimum: Source
    plan: Source
    actor: str
    operation_id: str
    preview_digest: str


class _Gap(ValueError):
    pass


def _require(value, reason):
    if not value:
        raise _Gap(reason)


def _original(sources, pin, reference, role):
    count = sum(s.reference == reference for s, _ in sources.values())
    _require(count, role + "_source_missing")
    _require(count == 1, role + "_source_ambiguous")
    source, doc = minimum._original(sources, reference)
    _require(type(pin) is Source and pin == source, role + "_source_mismatch")
    return doc


def _issues(compiled, conflicts):
    for issue in compiled["issues"]:
        if issue["blocking"] and not issue.get("pending"):
            conflicts.append(dict(reason="rule_conflict", issue=issue))


def _check_floor(task, logical, config, sources, expected, conflicts):
    doc = _original(sources, expected.minimum, minimum.REFERENCE, "minimum")
    _require(workflow._keys(doc, minimum._FIELDS) and doc["format"] == minimum.FORMAT
             and minimum._bound(doc, task, config["policy"]) and doc["revision"] == logical.revision
             and doc["logical_sha256"] == expected.logical_sha256, "minimum_binding_mismatch")
    required, floor, scopes = minimum._minimum(doc, logical)
    _issues(floor, conflicts)
    valid = True
    for row in floor["activations"]:
        if row["applicability"] != "APPLICABLE" or minimum._key(row) not in scopes:
            valid = False
            continue
        setting = config["checks"].get(row["check_id"])
        if not setting or not setting["required"] or row["missing"] or not row["input_hash"]:
            valid = False
        if setting and setting["execution"] == "DISABLED":
            conflicts.append(dict(reason="minimum_disabled", setting_source=setting["setting_source"],
                                  **{k: row[k] for k in (*minimum._SCOPE, "check_id", "version", "scope")}))
    _require(valid and floor["status"] == "COMPILED"
             and {minimum._key(x) for x in floor["activations"]} == scopes, "minimum_incomplete")
    return required, scopes


def _target_inputs(task, logical, doc, config, required, scopes, conflicts):
    _require(minimum._bound(doc, task, config["policy"]), "target_binding_mismatch")
    # Recompile the parent's independent requirements on the simulated facts, not its old activations.
    floor = rule_inputs.precheck(logical, required)
    catalog, view, compiled = minimum._compile(logical, doc)
    _require(compiled["catalog_hash"] == doc["catalog_sha256"], "catalog_mismatch")
    _issues(floor, conflicts)
    _issues(compiled, conflicts)
    _require(floor["status"] == compiled["status"] == "COMPILED", "target_rules_incomplete")
    checks = config["checks"]
    _require({r.validator for r in catalog} == checks.keys()
             and all(r.hard == checks[r.validator]["required"] for r in catalog), "policy_catalog_mismatch")
    actual = {minimum._key(x): x for x in compiled["activations"]}
    _require(set(required) <= set(catalog)
             and {minimum._key(x) for x in floor["activations"]} == scopes
             and all(x["applicability"] == "APPLICABLE" and x["input_hash"] and not x["missing"]
                     and actual.get(minimum._key(x)) == x for x in floor["activations"]),
             "target_minimum_changed")
    try:
        controls = plans._controls(doc, checks)
    except minimum._INVALID:
        controls = None
    _require(controls is not None, "planning_controls_invalid")
    applicable = {row["check_id"] for row in compiled["activations"]
                  if row["hard"] and row["applicability"] == "APPLICABLE"}
    _require(all(not check["required"] or key in applicable for key, check in checks.items()),
             "target_obligations_unverified")
    return view, catalog, compiled, controls


def _project(state, doc, config, required, scopes, conflicts):
    task, logical = state.task, state.inputs["logical"]
    view, catalog, compiled, controls = _target_inputs(task, logical, doc, config, required, scopes, conflicts)
    checks = config["checks"]
    projected = plans._project(logical, view, catalog, compiled, task.generation, checks, controls)
    _require(not projected["uncovered_required_checks"] and projected["gate"] == "BLOCKED",
             "target_obligations_unverified")
    return dict(generation=task.generation, revision=logical.revision, logical_sha256=input_digest(logical),
                snapshot_sha256=view.facts.fingerprint, projection=projected)


def first_check_blocker(task, before, config, expected, *, after=None):
    """Same eligibility check for preview and replay. No scheduling, even on cold open."""
    conflicts = []
    try:
        _require(task.generation == 1 and before.configuration is None, "not_first_configuration")
        expected.validate(task, before)
        sources = workflow._source_index(task)
        required, scopes = _check_floor(task, before, config, sources, expected, conflicts)
        _require(not conflicts, "minimum_conflict")
        doc = _original(sources, expected.plan, plans.PLAN_REFERENCE, "plan")
        # No future revision or reusable activation key is invented during preview.
        if after is None:
            after = replace(before, configuration=canonical(config))
        _target_inputs(replace(task, generation=2), after, doc, config, required, scopes, conflicts)
    except _Gap as exc:
        return dict(code=str(exc), conflicts=conflicts)
    except minimum._INVALID:
        return dict(code="first_checks_unverified", conflicts=conflicts)
    return None


def _simulate(state, expected, payload, conflicts):
    task = state.task
    _require(state.ready and set(state.inputs) == {"logical"} and not task.blockers and not state.active
             and task.generation == 1 and state.configuration_confirmation is None, "unsupported_parent")
    logical = state.inputs["logical"]
    _require((expected.project_id, expected.mode, expected.revision, expected.logical_sha256)
             == (task.project_id, task.mode, logical.revision, input_digest(logical)), "parent_mismatch")
    _require(("logical", "configuration") in task.rules, "configuration_not_allowed")
    preview = workflow.evaluate(task, logical, payload["draft"])
    if preview["status"] == "CONFLICT" and preview["preview_digest"] == expected.preview_digest:
        conflicts.extend(dict(reason="configuration_conflict", issue=i) for i in preview["conflicts"])
    _require(preview["status"] == "READY" and preview["preview_digest"] == expected.preview_digest,
             "preview_mismatch")
    sources = workflow._source_index(task)
    config = preview["configuration"]
    required, scopes = _check_floor(task, logical, config, sources, expected, conflicts)
    doc = _original(sources, expected.plan, plans.PLAN_REFERENCE, "plan")
    _require(workflow._keys(doc, plans._FIELDS) and doc["format"] == plans.PLAN_FORMAT
             and type(doc["generation"]) is int and doc["generation"] == expected.target_generation,
             "target_plan_mismatch")
    _require(not conflicts, "minimum_conflict")
    # Only this detached Replay changes. The original transaction log never sees the proposal.
    outcome = state.apply("configuration", payload)
    _require(state.task == replace(task, generation=expected.target_generation)
             and tuple(outcome["impact"]["changed_ids"]) == ("configuration",), "unexpected_change")
    return _project(state, doc, config, required, scopes, conflicts)


def _report(status, reason=None, *, conflicts=(), target=None):
    return dict(status=status, reason=reason, target=target, conflicts=list(conflicts), gate="BLOCKED",
                runtime_accounting="NOT_READ", authorizes_write=False, authorizes_dispatch=False,
                authorizes_engineering_release=False)


def preview_transition(service: ConfigurationService, draft: dict, *, expected: Transition,
                       actor: str, operation_id: str):
    """Preview one exact request. No future write token or confirmed state is returned."""
    if (type(service) is not ConfigurationService or type(expected) is not Transition
            or type(expected.generation) is not int or type(expected.target_generation) is not int
            or (expected.generation, expected.target_generation) != (1, 2)
            or not all(map(workflow._text, (expected.parent_pin, actor, operation_id, expected.preview_digest)))
            or (actor, operation_id) != (expected.actor, expected.operation_id)):
        return _report("UNKNOWN", "request_mismatch")
    try:
        with service._workspace() as workspace, workspace._transaction():
            state, _ = workspace._load(expected=expected.parent_pin)
    except (OSError, ValueError, sqlite3.Error):
        return _report("UNKNOWN", "parent_unavailable")
    conflicts = []
    try:
        payload = dict(pin=expected.parent_pin, actor=actor, operation_id=operation_id,
                       preview_digest=expected.preview_digest, draft=workflow._strict_copy(draft))
        target = _simulate(state, expected, payload, conflicts)
        result = _report("SIMULATED", target=target)
    except _Gap as exc:
        result = _report("CONFLICT" if conflicts else "UNKNOWN", str(exc), conflicts=conflicts)
    except minimum._INVALID:
        result = _report("CONFLICT" if conflicts else "UNKNOWN", "transition_unverified", conflicts=conflicts)
    try:
        service._recover(expected.parent_pin)
    except (OSError, ValueError, sqlite3.Error):
        return _report("UNKNOWN", "parent_changed")
    return result
