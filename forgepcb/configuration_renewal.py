"""Second-generation policy-only comparison. Never confirms, queues or re-signs.

A trusted caller supplies the independent basis and exact UTF-8 source texts.
Only the preference delta comes from the user. This does not authenticate a
publisher or create a future snapshot, task registration or approval.
"""
from dataclasses import asdict, dataclass, replace
import os
import sqlite3

from . import configuration_minimum as minimum, configuration_quick_plan as quick
from . import configuration_transition as transition, configuration_verification as plans
from . import configuration_workflow as workflow, logical_object_facts as facts
from .configuration_query import _confirmed_lock
from .configuration_service import ConfigurationService, _anchor
from .events import impact
from .project import canonical, digest
from .source_checks import Source
from .transaction_inputs import input_digest
from .transactions import Workspace


@dataclass(frozen=True)
class RenewalBasis:
    parent_pin: str
    project_id: str
    mode: str
    generation: int
    revision: str
    logical_sha256: str
    confirmation_event: str
    configuration_sha256: str
    minimum: Source
    plan: Source


def _require(condition, reason):
    if not condition:
        raise transition._Gap(reason)


def _parent(state, basis):
    task = state["task"]
    saved = state["configuration_confirmation"]
    _require(task.generation == 2 and set(state["inputs"]) == {"logical"}
             and saved and not state["blockers"] and state.get("first_checks") is not None,
             "unsupported_parent")
    logical = state["inputs"]["logical"]
    config = state["configuration"]
    _require(type(basis.generation) is int and basis.generation == task.generation
             and (basis.project_id, basis.mode, basis.revision, basis.logical_sha256,
                  basis.confirmation_event, basis.configuration_sha256) ==
                 (task.project_id, task.mode, logical.revision, input_digest(logical),
                  saved["event"]["event_id"], digest(config)), "parent_mismatch")
    for port in workflow._saved_resource_locks(logical):
        _require(_confirmed_lock(state, port, saved) is not None, "lock_origin_unverified")
    # Revalidate the first registration, actual confirmation and current plan.
    current, _, _, compiled, _, _ = quick._basis(state)
    return current, compiled


def _same_content(before, after, changing):
    # Rule and scope order is immaterial; field types, multiplicity and all
    # controls (including priorities and both budget ceilings) are material.
    def fixed(doc):
        out = {k: v for k, v in doc.items() if k not in changing}
        for key in ("rules", "scopes"):
            if key in out:
                _require(type(out[key]) is list, "invalid_source_list")
                out[key] = sorted(out[key], key=canonical)
        return canonical(out)
    return fixed(before) == fixed(after)


def _origins(state, basis, minimum_text, plan_text):
    task = state["task"]
    first = state["first_checks"]
    old = workflow._source_index(task)
    floor = transition._original(old, first.minimum, minimum.REFERENCE, "minimum")
    plan = transition._original(old, first.plan, plans.PLAN_REFERENCE, "plan")
    replacements = {first.minimum: (basis.minimum, minimum_text), first.plan: (basis.plan, plan_text)}
    _require(all(type(source) is Source and source.reference == prior.reference
                 and (source.reference, source.revision) not in old and type(body) is str
                 for prior, (source, body) in replacements.items()), "new_originals_required")
    # There is no caller-provided task patch. All other sources and locks stay fixed.
    proposal = replace(task, generation=3, sources=tuple(
        replacements.get(source, (source, text)) for source, text in task.sources))
    sources = workflow._source_index(proposal)
    next_floor = transition._original(sources, basis.minimum, minimum.REFERENCE, "minimum")
    next_plan = transition._original(sources, basis.plan, plans.PLAN_REFERENCE, "plan")
    _require(_same_content(floor, next_floor, {"generation", "logical_sha256", "revision"}),
             "minimum_changed")
    _require(_same_content(plan, next_plan, {"generation"}), "plan_controls_or_catalog_changed")
    return proposal, sources, next_plan


def _settings(state, changes):
    original = state["configuration"]
    checks = original["checks"]
    _require(type(changes) is dict and changes and all(
        type(k) is str and k in checks and type(v) is str and v in workflow.EXECUTIONS
        and v != checks[k]["execution"] for k, v in changes.items()), "invalid_preference_delta")
    policy, doc = minimum._original(workflow._source_index(state["task"]), workflow.POLICY_REFERENCE)
    overrides = {k: row["execution"] for k, row in checks.items() if row["setting_source"] == "draft"}
    _require(canonical(workflow._check_settings(doc, policy, overrides)) == canonical(checks),
             "settings_origin_mismatch")
    updated = workflow._check_settings(doc, policy, overrides | changes)
    _require(not any(row["required"] and row["execution"] == "DISABLED" for row in updated.values()),
             "required_check_disabled")
    return original | dict(checks=updated, verification=workflow._verification(updated, policy_known=True))


def _scope(row):
    return row["check_id"], row["scope"]


def _summary(plan, compiled):
    _require(plan["gate"] == "BLOCKED" and not plan["uncovered_required_checks"]
             and not plan["manual_candidates"], "obligations_unverified")
    labels = {_scope(row): minimum._key(row) for row in compiled["activations"]}
    _require(len(labels) == len(compiled["activations"]), "ambiguous_scope")

    def select(group):
        return [labels[_scope(item.get("target", item))] for item in plan[group]]

    return dict(required=sorted(select("obligations")), gaps=sorted(select("coverage_gaps")),
                automatic=select("auto_candidates"), manual=sorted(select("manual_pending")),
                excluded=sorted((labels[_scope(item["target"])], item["reason"]) for item in plan["exclusions"]),
                budget=plan["candidate_budget"])


def _compare(state, basis, changes, minimum_text, plan_text):
    current, compiled = _parent(state, basis)
    logical = state["inputs"]["logical"]
    task, sources, doc = _origins(state, basis, minimum_text, plan_text)
    config = _settings(state, changes)
    conflicts = []
    required, scopes = transition._check_floor(state["task"], logical, config, sources, basis, conflicts)
    # Recompile on the same design with the proposed settings, without
    # inventing a committed logical revision or exposing simulated queue keys.
    proposed = replace(logical, configuration=canonical(config))
    task.check({"logical": proposed})
    delta = impact(logical.snapshot(), proposed.snapshot(), whitelist=("configuration",))
    _require(delta.changed_ids == ("configuration",) and not any(
        domain == "logical" and key in delta.observe_ids for domain, key, _ in task.locks),
        "unexpected_or_locked_change")
    view, catalog, new_compiled, controls = transition._target_inputs(
        task, proposed, doc, config, required, scopes, conflicts)
    _require(not conflicts, "rules_unverified")
    projected = plans._project(proposed, view, catalog, new_compiled, task.generation, config["checks"], controls)
    before, after = _summary(current, compiled), _summary(projected, new_compiled)
    _require(before["required"] == after["required"], "obligations_changed")
    return dict(parent_pin=state["pin"], changes=[
        dict(check_id=k, previous=state["configuration"]["checks"][k]["execution"], proposed=changes[k])
        for k in sorted(changes)], before=before, after=after)


def preview_renewal(service, changes, *, basis, minimum_text, plan_text):
    """Compare an explicit change at the first confirmed cut. No write path."""
    report = dict(status="UNKNOWN", reason="renewal_unverified", gate="BLOCKED", comparison=None,
                  can_confirm=False, authorizes_write=False, authorizes_dispatch=False,
                  authorizes_engineering_release=False,
                  runtime_accounting="NOT_READ")
    if (type(service) is not ConfigurationService or type(basis) is not RenewalBasis
            or not facts._sha(basis.parent_pin)):
        return report
    try:
        delta = workflow._strict_copy(changes)
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=basis.parent_pin)
            comparison = _compare(state, basis, delta, minimum_text, plan_text)
            if not facts._current(service, opened, workspace, state):
                return report | dict(reason="parent_changed")
        return report | dict(status="PREVIEWED", reason=None, comparison=comparison)
    except transition._Gap as exc:
        return report | dict(reason=str(exc))
    except (OSError, sqlite3.Error, *minimum._INVALID):
        return report


@dataclass(frozen=True, repr=False)
class RenewalAccess:
    """A holder's explicit observation-local decision, never populated from a request."""
    workspace: Workspace
    cut: facts.FactCut
    changes: tuple[tuple[str, str], ...]
    decision_revision: str
    basis: RenewalBasis
    minimum_text: str
    plan_text: str


def _decision(authorize, workspace, cut, changes):
    try:
        grant = authorize(workspace, cut, changes)
        if (type(grant) is RenewalAccess and grant.workspace is workspace and grant.cut is cut
                and type(grant.changes) is tuple and grant.changes == changes
                and workflow._text(grant.decision_revision) and type(grant.basis) is RenewalBasis
                and grant.basis.parent_pin == cut.pin and type(grant.minimum_text) is str
                and type(grant.plan_text) is str):
            return grant, digest([grant.decision_revision, asdict(grant.basis), grant.minimum_text,
                                  grant.plan_text])
    except Exception:
        pass
    return None, None


def _read_for_host(service, changes, expected_pin, authorize):
    """Unknown or invalidated decisions disclose no comparison, including on refusal."""
    if (type(changes) is not dict or not changes or not facts._sha(expected_pin)
            or not all(workflow._text(k) and type(v) is str and v in workflow.EXECUTIONS
                       for k, v in changes.items())):
        return None
    requested = tuple(sorted(changes.items()))
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=expected_pin)
            if state["blockers"] or state.get("first_checks") is None or state["task"].generation != 2:
                return None
            cut = facts._cut(state)
            grant, decision = _decision(authorize, workspace, cut, requested)
            if grant is None:
                return None
            result = _compare(state, grant.basis, dict(requested), grant.minimum_text, grant.plan_text)
            db = workspace._db
            version, = db.execute("PRAGMA main.data_version").fetchone()
            if not facts._current(service, opened, workspace, state):
                return None
            _, final = _decision(authorize, workspace, cut, requested)
            if (decision == final and workspace._db is db and not db.in_transaction
                    and os.path.samestat(opened, service.database_path.stat())
                    and _anchor(service.origin_path) == service.workspace_origin
                    and db.execute("PRAGMA main.data_version").fetchone() == (version,)):
                return result
    except (OSError, sqlite3.Error, *minimum._INVALID):
        pass
    return None
