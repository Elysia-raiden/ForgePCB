"""只读解释当前任务缺少的规划原件和仍有提交依据的设置。

宿主以独立取得的当前尾针调用 read。说明只适用于返回的 cut，使用前须
按原尾针重读。OK 只表示说明可读，规划结果和门禁分别看 plan.status、
plan.gate。KEEP_CONFIRMATION 表示原设置有连续确认依据，本次恢复无需重提。
declared_generations 仅列注册版本各自声明的代次，不作选源依据。
first_check_registration 是创建时的历史登记，不能替代当前任务的计划原件。
任何登记、派发和签收均由原有流程独立负责。
"""
from dataclasses import asdict
import os
import sqlite3

from . import configuration_history, configuration_rebinding, configuration_verification as plans
from . import logical_object_facts as facts
from .configuration_query import _confirmed_lock
from .configuration_service import ConfigurationService, _show
from .configuration_workflow import _strict_object
from .transactions import WorkspacePinMismatch


_ACTIONS = {
    "planning_source_missing": "OBTAIN_PLAN_ORIGINAL",
    "planning_source_ambiguous": "RESOLVE_PLAN_AMBIGUITY",
    "planning_scope_mismatch": "REPLACE_OUT_OF_SCOPE_PLAN",
    "planning_registration_unverified": "OBTAIN_NEW_PLAN_REVISION",
}


def _preserved(state):
    saved = state["configuration_confirmation"]
    if saved is None or not configuration_rebinding.confirmation_history(
            state, saved, state["inputs"]["logical"], state["task"]):
        return None
    config = saved["configuration"]
    origins = {}
    for port in config.get("resource_locks", {}):
        proof = _confirmed_lock(state, port, saved)
        if proof is None:
            return None
        origins[port] = proof[1]
    # Confirmed preferences do not convey runtime evidence or execution controls.
    checks = {key: {field: row[field] for field in ("required", "execution", "setting_source", "source")}
              for key, row in config["checks"].items()}
    return dict(requirements=config["requirements"], policy=config["policy"], library=config["library"],
                checks=checks, locks={k: row["instance"] for k, row in config["locks"].items()},
                lock_confirmation_events=origins)


def _registered(task, reference):
    matches = (row for row in task.sources if row[0].reference == reference)
    return sorted(matches, key=lambda row: row[0].revision)


def _declared_generation(content):
    # The planner can reject ambiguous registrations before parsing any of them.
    # A malformed declaration must not obscure that verdict or select its peer.
    try:
        document = _strict_object(content)
    except (ValueError, RecursionError):
        return None
    generation = document.get("generation")
    if document.get("format") == plans.PLAN_FORMAT and type(generation) is int and generation > 0:
        return generation
    return None


def _requirements(task, revision, reason, confirmation, preserved):
    if preserved is None or not reason or not reason.startswith("planning_"):
        return []

    # A plan can point to the wrong policy/library even when the exact confirmed
    # originals are present. Only request those originals if registration differs.
    dependencies = []
    pins = {}
    for role in ("policy", "library"):
        pin = {k: preserved[role][k] for k in ("reference", "revision", "sha256")}
        pins[role] = pin
        observed = [asdict(source) for source, _ in _registered(task, pin["reference"])]
        if observed != [pin]:
            dependencies.append(dict(role=role, reference=pin["reference"], expected=pin,
                                     registered=observed, action="RESTORE_UNIQUE_CONFIRMED_ORIGINAL"))

    # replace_task advances the generation. Reusing the failing generation
    # would leave even a newly registered original out of scope.
    binding = dict(project_id=task.project_id, mode=task.mode, domain="logical", revision=revision,
                   generation=task.generation + 1, confirmation_event=confirmation["event_id"],
                   configuration_sha256=confirmation["configuration_sha256"],
                   locks=preserved["locks"], **pins)
    originals = _registered(task, plans.PLAN_REFERENCE)
    plan = dict(role="plan", reason=reason, action=_ACTIONS.get(reason, "VERIFY_PLAN_ORIGINAL"),
                reference=plans.PLAN_REFERENCE, format=plans.PLAN_FORMAT, required_count=1,
                registered=[asdict(source) for source, _ in originals],
                declared_generations={source.revision: _declared_generation(content)
                                      for source, content in originals},
                next_task_binding=binding,
                independent_fields=["rules", "catalog_sha256", "execution", "budget"])
    return [plan, *dependencies]


def _project(state):
    # Use the same replay for show (including read_plan), history and task originals.
    snapshot = _show(state)
    plan = snapshot["verification_plan"]
    if not state["blockers"] and set(state["inputs"]) == {"logical"}:
        history = configuration_history._project(state, None)
        confirmation = history["latest_confirmation"]
        registration = history["registration"]
    else:
        # History does not publish a registration in a blocked workspace.
        commits = configuration_history._confirmations(state)
        confirmation = next(reversed(commits.values()), None)
        registration = None
    preserved = _preserved(state)
    requirements = _requirements(state["task"], snapshot["revision"], plan["reason"],
                                 confirmation, preserved)
    return dict(status="OK", reason=None, cut=asdict(facts._cut(state)),
                workspace_blockers=snapshot["workspace_blockers"], first_check_registration=registration,
                configuration_status=snapshot["configuration_status"], confirmation=confirmation,
                configuration_action="KEEP_CONFIRMATION" if preserved is not None else None,
                preserved_settings=preserved, requirements=requirements,
                plan={key: plan[key] for key in ("status", "reason", "source", "binding", "gate",
                                                "coverage_gaps", "manual_pending",
                                                "uncovered_required_checks")})


def read(service: ConfigurationService, *, expected_pin: str) -> dict:
    """Read one pinned recovery. A stale or unverified read returns no instructions."""
    unavailable = dict(status="UNKNOWN", reason="workspace_unverified", cut=None,
                       workspace_blockers=None, configuration_status="UNKNOWN", confirmation=None,
                       configuration_action=None, first_check_registration=None,
                       preserved_settings=None, requirements=None, plan=None,
                       authorizes_write=False, authorizes_dispatch=False, authorizes_engineering_release=False,
                       runtime_accounting="NOT_READ", effects=dict(jobs=0, calls=0, reservations=0, spend_micros=0))
    if type(service) is not ConfigurationService or not facts._sha(expected_pin):
        return unavailable
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            db = workspace._db
            version = db.execute("PRAGMA main.data_version").fetchone()
            state = workspace.recover(expected=expected_pin)
            report = unavailable | _project(state)
            # As in configuration_history.read, guard the full read through delivery.
            # A task-only commit can leave both revision and event checkpoint intact.
            if (facts._current(service, opened, workspace, state)
                    and workspace._db is db and not db.in_transaction
                    and os.path.samestat(opened, service.database_path.stat())
                    and db.execute("PRAGMA main.data_version").fetchone() == version):
                return report
    except WorkspacePinMismatch:
        return unavailable | dict(reason="workspace_pin_mismatch")
    except (OSError, sqlite3.Error, AttributeError, KeyError, IndexError, TypeError, ValueError,
            RecursionError, OverflowError):
        pass
    return unavailable
