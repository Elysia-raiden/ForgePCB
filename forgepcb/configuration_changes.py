"""Z07 configuration change projection over an independently pinned Workspace recovery."""
from dataclasses import asdict
import re
from typing import TypedDict

from .configuration_query import LOCK_INTENT, _config_view
from .project import digest
from .transaction_inputs import parse


CURSOR = "forgepcb.configuration-change/2"
PAGE = "forgepcb.configuration-change-page/2"
_HASH = re.compile(r"[0-9a-f]{64}")


class ChangeCursor(TypedDict):
    format: str
    origin: str
    project_id: str
    task_basis: str
    scope: list[str]
    revision: str
    generation: int
    sequence: int
    event_checkpoint: str
    workspace_pin: str
    cursor_sha256: str


class ChangePage(TypedDict):
    format: str
    workspace_pin: str
    base_sha256: str
    head_sha256: str
    limit: int
    after_sequence: int
    page_sha256: str


class ChangePull(TypedDict):
    state: str
    status: str
    reason: str | None
    head: dict | None
    baseline: dict | None
    changes: list[dict]
    total_changes: int | None
    remaining_changes: int | None
    next_page: ChangePage | None
    cursor: ChangeCursor | None


def _reply(state, reason=None, **fields) -> ChangePull:
    # UNKNOWN uses the unchanged config CLI's normal read-refused exit code.
    return dict(state=state, status="UNKNOWN" if state in ("REBUILD", "HOLD") else "OK",
                reason=reason, head=None, baseline=None, changes=[], total_changes=None,
                remaining_changes=None, next_page=None, cursor=None) | fields


def _selector(value):
    if type(value) is not str or not value or len(value) > 128:
        return False
    if value == "configuration":
        return True
    group, _, key = value.partition("/")
    if group == "port":
        return bool(re.fullmatch(r"[a-zA-Z0-9_]+", key))
    return (group == "check" and bool(key) and key == key.strip()
            and all(char.isprintable() for char in key))


def _task_basis(task):
    # Ordinary commits advance generation; semantic task premises do not. Task
    # registrations are also tracked separately, even when they repeat premises.
    return digest([task.project_id, task.requirements, task.locks,
                   [asdict(src) for src, _ in task.sources],
                   task.tool_version, task.mode, task.rules, task.blockers])


def _transaction_pins(state):
    # Replay records the actual previously verified transaction hash as each
    # successor's parent_pin. In the logical-only journal every action after
    # initialization advances exactly one version. Thus that parent hash is
    # the previous version's durable tail; an event checkpoint alone is not.
    versions = state["versions"]
    actions = [entry.get("action") for entry in state["evidence"][1:]]
    if (not versions or len(actions) != len(versions) or actions[:1] != ["initialize"]
            or any(action not in ("task", "logical", "configuration") for action in actions[1:])):
        raise ValueError("logical transaction boundaries unverified")
    pins = tuple(version["parent_pin"] for version in versions[1:]) + (state["pin"],)
    if (any(type(pin) is not str or not _HASH.fullmatch(pin) for pin in pins)
            or len(set(pins)) != len(pins)):
        raise ValueError("logical transaction pins unverified")
    return pins


def _frames(state, scope):
    """Locate cuts by Replay. Never extrapolate a missing boundary from a cursor."""
    events = state["events"]
    pins = _transaction_pins(state)
    confirmation_events = {entry["result"]["event"]["event_id"] for entry in state["evidence"]
                           if entry.get("action") == "configuration"}
    frames = []
    sequence = 0
    confirmed_revision = None
    confirmed_generation = None
    for index, version in enumerate(state["versions"]):
        event = version["event"]
        task = version["task"]
        logical = version["inputs"]["logical"]
        if task.generation != index + 1:
            raise ValueError("invalid recovered generation")
        if event is not None:
            if sequence >= len(events) or event != events[sequence] or event.sequence != sequence + 1:
                raise ValueError("event absent from recovered generation")
            sequence = event.sequence
            if event.event_id in confirmation_events:
                confirmed_revision, confirmed_generation = logical.revision, task.generation
        elif index == 0 and logical.configuration is not None:
            raise ValueError("configuration present without a committed event")
        marker = dict(format=CURSOR, origin=state["origin"], project_id=task.project_id,
                      task_basis=_task_basis(task), scope=list(scope), revision=logical.revision,
                      generation=task.generation, sequence=sequence, event_checkpoint=version["checkpoint"],
                      workspace_pin=pins[index])
        marker["cursor_sha256"] = digest(marker)
        confirmation = ("UNCONFIGURED" if logical.configuration is None else
                        "CONFIRMED" if (confirmed_revision, confirmed_generation) ==
                        (logical.revision, task.generation) else "HISTORICAL")
        if logical.configuration is not None and confirmed_revision is None:
            raise ValueError("configuration has no recovered confirmation")
        frames.append((marker, logical, event, confirmation))
    if (not frames or sequence != len(events) or frames[-1][1] != state["inputs"]["logical"]
            or frames[-1][0]["event_checkpoint"] != state["checkpoint"]
            or frames[-1][0]["generation"] != state["task"].generation):
        raise ValueError("incomplete recovered cuts")
    return frames


def _scope_values(frame, scope):
    _, logical, _, confirmation = frame
    config = parse(logical.configuration) if logical.configuration is not None else None
    view = {}
    for key in scope:
        status = "UNCONFIGURED" if config is None else confirmation
        fingerprint, summary = None, None
        if config is not None:
            if key == "configuration":
                fingerprint = digest(config)
                summary = dict(policy_sha256=config["policy"]["sha256"],
                               library_sha256=config["library"]["sha256"],
                               verification_gate=config["verification"]["gate"])
            else:
                rows, _ = _config_view(config, key)
                row = rows.get(key)
                if row is None:
                    status = "NOT_PRESENT"
                elif key.startswith("check/"):
                    fingerprint = digest(rows)
                    policy, obligation = row["policy"], row["obligation"]
                    summary = dict(execution=policy["execution"], required=policy["required"],
                                   obligation_reason=obligation["reason"] if obligation else None)
                else:
                    # A different enclosing draft is not a change of an
                    # already-equivalent lock intent. Ignore only that locator.
                    for field in ("lock", "resource_lock"):
                        lock = row.get(field)
                        if lock and lock["source"]["reference"] == LOCK_INTENT:
                            row[field] = lock | {"source": {"reference": LOCK_INTENT}}
                    fingerprint = digest(rows)
                    assignment, lock = row["assignment"], row["lock"]
                    summary = dict(instance=assignment["instance"] if assignment else None,
                                   locked_instance=lock["instance"] if lock else None,
                                   lock_reference=lock["source"]["reference"] if lock else None,
                                   requested_instances=row["requirements"]["instances"],
                                   effective_instances=row["effective_requirements"]["instances"])
        view[key] = dict(state=status, value_sha256=fingerprint, summary=summary)
    return view


def _page(head, base, limit, after_sequence) -> ChangePage:
    content = dict(format=PAGE, workspace_pin=head["workspace_pin"], base_sha256=digest(base),
                   head_sha256=digest(head), limit=limit, after_sequence=after_sequence)
    return content | {"page_sha256": digest(content)}


def pull(state, *, scope, since, page, limit):
    if (type(scope) is not tuple or not 1 <= len(scope) <= 12
            or not all(map(_selector, scope)) or len(set(scope)) != len(scope)
            or type(limit) is not int or not 1 <= limit <= 50):
        return _reply("HOLD", "invalid_change_request")
    if set(state["inputs"]) != {"logical"}:
        return _reply("HOLD", "logical_only_change_scope")
    if set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"}:
        return _reply("HOLD", "workspace_continuity_unverified")
    scope = tuple(sorted(scope))
    frames = _frames(state, scope)
    current = frames[-1][0]
    head = current | {"mode": state["task"].mode}
    if since is None:
        if page is not None:
            return _reply("REBUILD", "page_requires_base_cursor", head=head)
        return _reply("BASELINE", head=head, baseline=_scope_values(frames[-1], scope),
                      total_changes=0, remaining_changes=0, cursor=current)

    if type(since) is not dict or since.keys() != current.keys() or since["format"] != CURSOR:
        return _reply("REBUILD", "invalid_change_cursor", head=head)
    if (since["origin"], since["project_id"], since["scope"]) != (
            current["origin"], current["project_id"], current["scope"]):
        return _reply("REBUILD", "change_cursor_scope_or_project_changed", head=head)
    generation = since["generation"]
    if (type(generation) is not int or not 1 <= generation <= len(frames)
            or type(since["sequence"]) is not int):
        return _reply("REBUILD", "change_cursor_not_on_verified_history", head=head)
    if type(since["workspace_pin"]) is not str or not _HASH.fullmatch(since["workspace_pin"]):
        return _reply("REBUILD", "invalid_change_cursor", head=head)
    retained = frames[generation - 1][0]
    if since["workspace_pin"] != retained["workspace_pin"]:
        return _reply("REBUILD", "change_cursor_transaction_pin_mismatch", head=head)
    if since != retained:
        return _reply("REBUILD", "change_cursor_not_on_verified_history", head=head)
    tail = frames[generation:]
    if since["task_basis"] != current["task_basis"] or any(frame[2] is None for frame in tail):
        return _reply("REBUILD", "change_cursor_task_premise_changed", head=head)

    offset = 0
    after_sequence = None
    if page is not None:
        if (type(page) is not dict or type(page.get("after_sequence")) is not int
                or type(page.get("limit")) is not int
                or page != _page(head, since, limit, page["after_sequence"])):
            return _reply("REBUILD", "page_cursor_binding_changed", head=head)
        after_sequence = page["after_sequence"]

    # Compute all relevant changes over the original event order before paging.
    # Comparing only endpoints would erase a real change followed by its reversal.
    previous = _scope_values(frames[generation - 1], scope) if tail else None
    records = []
    for frame in tail:
        marker, _, event, _ = frame
        observed = _scope_values(frame, scope)
        changes = [dict(scope=key, before=previous[key], after=observed[key],
                        invalidates_prior_view=previous[key]["state"] == "CONFIRMED")
                   for key in scope if previous[key] != observed[key]]
        if changes:
            records.append(dict(sequence=event.sequence, event_id=event.event_id,
                                parent_revision=event.before.revision, revision=event.after.revision,
                                generation=marker["generation"], changes=changes))
        previous = observed

    if after_sequence is not None:
        for index in range(limit - 1, len(records) - 1, limit):
            if records[index]["sequence"] == after_sequence:
                offset = index + 1
                break
        else:
            return _reply("REBUILD", "page_cursor_not_a_retained_boundary", head=head)
    visible = records[offset:offset + limit]
    remaining = len(records) - offset - len(visible)
    continuation = _page(head, since, limit, visible[-1]["sequence"]) if remaining else None
    return _reply("DELTA", head=head, changes=visible, total_changes=len(records),
                  remaining_changes=remaining, next_page=continuation,
                  cursor=current if continuation is None else None)


def changes_for_service(service, *, expected_pin, scope, since, page, limit):
    """Return no material on a failed disk read, pin check, or history replay."""
    import sqlite3

    from .transactions import WorkspacePinMismatch

    if type(expected_pin) is not str or not _HASH.fullmatch(expected_pin):
        return _reply("HOLD", "invalid_workspace_pin")
    try:
        state = service._recover(expected_pin)
        return pull(state, scope=scope, since=since, page=page, limit=limit)
    except WorkspacePinMismatch:
        return _reply("HOLD", "workspace_pin_mismatch")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, sqlite3.Error):
        return _reply("HOLD", "workspace_history_unverified")
