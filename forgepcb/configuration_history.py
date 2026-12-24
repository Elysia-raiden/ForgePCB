"""Bounded read of registration, committed policy history and one explicit lock.

Only consume a freshly replayed logical Workspace. No user-supplied history,
registration inference, grants or execution evidence.
"""
from dataclasses import asdict
import os
import sqlite3

from . import logical_object_facts as facts
from .configuration_query import LOCK_INTENT, _confirmed_lock
from .configuration_service import ConfigurationService
from .project import canonical, digest
from .transaction_inputs import encode


def _require(condition):
    if not condition:
        raise ValueError("configuration history unavailable")


def _confirmations(state):
    """Task replacements advance generation without advancing event sequence."""
    events = {}
    previous = None
    for version in state["versions"]:
        value = version["inputs"]["logical"].configuration
        if value == previous:
            continue
        event = version["event"]
        _require(event is not None and event.event_id not in events)
        events[event.event_id] = version
        previous = value

    latest = None
    commits = {}
    for entry in state["evidence"][1:]:
        if entry["action"] != "configuration":
            continue
        latest = entry["result"]
        receipt = latest["confirmation"]
        record = latest["event"]
        key = record["event_id"]
        version = events[key]
        event = version["event"]
        generation = version["task"].generation
        _require(key not in commits and latest["state"] == "COMMITTED"
                 and canonical(event.record()) == canonical(record)
                 and event.cause_id == digest(receipt)
                 and receipt["pin"] == entry["payload"]["pin"] == version["parent_pin"]
                 and receipt["preview"]["generation"] + 1 == generation
                 and canonical(latest["configuration"]) == version["inputs"]["logical"].configuration)
        commits[key] = dict(event_id=key, generation=generation, sequence=event.sequence,
                            revision=event.after.revision, configuration_sha256=digest(latest["configuration"]))
    _require(list(commits) == list(events) and latest == state["configuration_confirmation"])
    return commits


def _registration(state, first):
    root = state["evidence"][0]
    checks = state.get("first_checks")
    if root["format"] == "forgepcb.workspace/2":
        _require(checks is None)
        return dict(state="UNREGISTERED")
    _require(root["format"] == "forgepcb.workspace/3" and checks is not None
             and root["first_checks"] == encode(checks))
    if first is None:
        _require(state["task"].generation == 1)
        phase = "BOUND"
    else:
        _require(first["generation"] == 2 and first["sequence"] == 1)
        phase = "APPLIED" if state["task"].generation == 2 else "HISTORICAL"
    return dict(state=phase, from_generation=1, to_generation=2,
                logical_sha256=checks.logical_sha256, minimum=asdict(checks.minimum),
                plan=asdict(checks.plan))


def _lock(state, port, commits):
    if port is None:
        return None
    _require(type(port) is str and facts._target("port/" + port))
    config = state["configuration"]
    _require(config is not None and port in config["requirements"]["ports"])
    effective = config["locks"].get(port)
    if port not in config.get("resource_locks", {}):
        _require(not effective or effective["source"]["reference"] != LOCK_INTENT)
        return dict(port=port, state="NO_EXPLICIT_LOCK")
    proof = _confirmed_lock(state, port, state["configuration_confirmation"])
    _require(proof is not None)
    origin = commits[proof[1]]
    return dict(port=port, state="CONFIRMED_ORIGIN", instance=effective["instance"],
                event_id=origin["event_id"], generation=origin["generation"])


def _project(state, port):
    _require(not state["blockers"] and set(state["inputs"]) == {"logical"})
    commits = _confirmations(state)
    first = next(iter(commits.values()), None)
    last = next(reversed(commits.values()), None)
    cut = facts._cut(state)
    current = last is not None and (last["generation"], last["revision"]) == (cut.generation, cut.revision)
    return dict(cut=asdict(cut), registration=_registration(state, first),
                confirmation_count=len(commits), first_confirmation=first, latest_confirmation=last,
                latest_is_current=current, explicit_lock=_lock(state, port, commits))


def read(service: ConfigurationService, *, expected_pin, lock_port=None):
    """An OK response describes history, not engineering acceptance."""
    unavailable = dict(status="UNKNOWN", reason="history_unverified", history=None,
                       authorizes_write=False, authorizes_dispatch=False, authorizes_engineering_release=False)
    if type(service) is not ConfigurationService or not facts._sha(expected_pin):
        return unavailable
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            db = workspace._db
            version, = db.execute("PRAGMA main.data_version").fetchone()
            state = workspace.recover(expected=expected_pin)
            result = _project(state, lock_port)
            # A task-only commit during the final anchor read can preserve
            # both the logical revision and the event checkpoint.
            if (facts._current(service, opened, workspace, state)
                    and workspace._db is db and not db.in_transaction
                    and os.path.samestat(opened, service.database_path.stat())
                    and db.execute("PRAGMA main.data_version").fetchone() == (version,)):
                return unavailable | dict(status="OK", reason=None, history=result)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        pass
    return unavailable
