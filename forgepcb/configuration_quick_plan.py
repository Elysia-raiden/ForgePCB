"""Read-only budget preview at the first confirmed logical version, never a queue input."""
import re
import sqlite3

from . import check_plan, circuit_evidence, configuration_minimum as minimum
from . import configuration_transition as transition, configuration_verification as plans
from .configuration_service import ConfigurationService
from .configuration_workflow import _source_index


def _basis(state):
    first = state.get("first_checks")
    if first is None:
        raise transition._Gap("first_binding_missing")
    if len(state["versions"]) != 2 or state["task"].generation != 2:
        raise transition._Gap("not_first_confirmed_generation")
    current = plans.read_plan(state)
    if current["status"] != "PLANNED" or current["gate"] != "BLOCKED":
        raise transition._Gap("current_plan_unavailable")

    parent = state["versions"][0]
    task, before = parent["task"], parent["inputs"]["logical"]
    first.validate(task, before)
    config = state["configuration"]
    conflicts = []
    required, scopes = transition._check_floor(task, before, config, _source_index(task), first, conflicts)
    original = transition._original(_source_index(state["task"]), first.plan, plans.PLAN_REFERENCE, "plan")
    view, catalog, compiled, controls = transition._target_inputs(
        state["task"], state["inputs"]["logical"], original, config, required, scopes, conflicts)
    keys = frozenset(check_plan.activation_key(compiled, row, generation=2)
                     for row in compiled["activations"] if minimum._key(row) in scopes)
    if conflicts or not keys or len(keys) != len(scopes):
        raise transition._Gap("minimum_unverified")
    return current, view, catalog, compiled, controls, keys


def _summary(state, limit):
    current, view, catalog, compiled, controls, keys = _basis(state)
    options, cap, catalog_hash = controls
    if limit.max_calls > cap.max_calls or limit.max_cost_micros > cap.max_cost_micros:
        raise transition._Gap("registered_budget_exceeded")
    trial = plans._project(state["inputs"]["logical"], view, catalog, compiled, 2, state["configuration"]["checks"],
                           (options, limit, catalog_hash), _minimum_first=keys)
    unchanged = ("gate", "compiler_status", "obligations", "coverage_gaps", "manual_pending",
                 "uncovered_required_checks", "issues")
    if any(trial[key] != current[key] for key in unchanged) or trial["manual_candidates"]:
        raise ValueError("试算与当前义务不一致")

    # The small projection carries neither queue requests nor a claim or receipt.
    rows = {}
    cases = {"case/" + case.scope: case for case in state["inputs"]["logical"].cases}
    for row in compiled["activations"]:
        key = check_plan.activation_key(compiled, row, generation=2)
        identity = row["check_id"], row["scope"]
        if identity in rows:
            raise ValueError("检查范围不唯一")
        rc_scope = circuit_evidence.sample_rule_scope(row, cases.get(row["object_id"]))
        rows[identity] = dict(check_id=key.check_id, scope=key.scope, rule_id=row["rule_id"], rc_rule_scope=rc_scope,
                              object_id=row["object_id"], fragment_id=row["fragment_id"],
                              minimum=key in keys, required=row["hard"], applicability=row["applicability"])

    def take(target):
        return rows.pop((target["check_id"], target["scope"]))

    order = [take(item) for item in trial["auto_candidates"]]
    deferred = [take(item["target"]) | dict(reason=item["reason"])
                for group in ("manual_pending", "exclusions") for item in trial[group]]
    if rows:
        raise ValueError("试算未解释全部检查项")
    return dict(status="PREVIEWED", gate=current["gate"], pin=state["pin"], binding=current["binding"],
                candidate_budget=trial["candidate_budget"], order=order, deferred=deferred,
                runtime_accounting="NOT_READ", authorizes_dispatch=False,
                authorizes_engineering_release=False)


def preview(service: ConfigurationService, *, expected_pin: str, max_calls: int, max_cost_micros: int):
    """A smaller budget can defer work, never remove the obligation or trigger manual work."""
    if type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin):
        raise ValueError("试算需要当前工作区的可信尾针")
    limit = check_plan.DispatchBudget(max_calls, max_cost_micros)
    try:
        result = _summary(service._recover(expected_pin), limit)
        service._recover(expected_pin)
    except (OSError, sqlite3.Error, *minimum._INVALID) as exc:
        return dict(status="UNKNOWN", reason=str(exc) if type(exc) is transition._Gap else "plan_unavailable",
                    gate="BLOCKED", order=None, deferred=None, candidate_budget=None,
                    runtime_accounting="NOT_READ", authorizes_dispatch=False,
                    authorizes_engineering_release=False)
    return result
