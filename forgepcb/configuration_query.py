"""SI1 scoped read over a recovered logical Workspace, not an evidence writer."""

from dataclasses import asdict

from .configuration_workflow import _path
from .project import digest
from .transaction_inputs import parse


LOCK_INTENT = "forgepcb.configuration-lock-intent"


def _source_locators(rows, registered, confirmation=None):
    """Resolve task originals and the separately proved Workspace intent locator."""
    result, missing = [], False
    for source, locator in rows:
        entry = dict(zip(("reference", "revision", "sha256"), source)) | {"locator": locator}
        if source[0] == LOCK_INTENT:
            if confirmation is None or (source, locator) != confirmation[0]:
                missing = True
                continue
            entry.update(basis="workspace_confirmation", event_id=confirmation[1])
        elif source not in registered:
            missing = True
            continue
        if entry not in result:
            result.append(entry)
    return result, missing


def _basis(source, locator=None):
    return ((source["reference"], source["revision"], source["sha256"]),
            source.get("locator") if locator is None else locator)


def _registered(task):
    return {(source.reference, source.revision, source.sha256) for source, _ in task.sources}


def _lock_pair(config, port):
    return config["locks"].get(port), config.get("resource_locks", {}).get(port)


def _confirmed_lock(state, port, saved):
    """Find the original confirmed intent and prove its uninterrupted current binding."""
    current = _lock_pair(saved["configuration"], port)
    lock, resource_lock = current
    if not lock or not resource_lock or not lock.get("source"):
        return None
    claim = _basis(lock["source"])
    source, locator = claim
    if source[0] != LOCK_INTENT or locator != _path("locks", port):
        return None
    versions = state["versions"]
    origins = [(i, event) for i, row in enumerate(versions)
               if (event := row["event"]) is not None and event.before.snapshot_kind == "logical"
               and event.before.revision == source[1]]
    if len(origins) != 1:
        return None
    start, event = origins[0]
    entries = [item for item in state["evidence"] if item.get("action") == "configuration"
               and item["result"]["event"]["event_id"] == event.event_id]
    if len(entries) != 1:
        return None
    entry, = entries
    origin = entry["result"]
    result_event, receipt, payload = origin["event"], origin["confirmation"], entry["payload"]
    if (event.event_id != result_event["event_id"] or event.before.revision != result_event["parent_revision"]
            or event.after.revision != result_event["revision"] or event.operation_id != receipt["operation_id"]
            or event.cause_id != digest(receipt) or payload["operation_id"] != receipt["operation_id"]
            or payload["preview_digest"] != receipt["preview_digest"]
            or payload["pin"] != receipt["pin"] or payload["pin"] != versions[start]["parent_pin"]):
        return None
    draft = payload["draft"]
    declared = draft.get("locks")
    instance = declared.get(port) if type(declared) is dict else None
    if type(instance) is not str or not instance:
        return None
    # The persisted projection itself cannot prove an intent; it must agree with
    # both the selected scalar in the draft and the independently recovered event.
    if claim != ((LOCK_INTENT, event.before.revision, digest(draft)), _path("locks", port)):
        return None
    if any(row.get("instance") != instance or not row.get("source") or _basis(row["source"]) != claim
           for row in current) or _lock_pair(origin["configuration"], port) != current:
        return None
    for version in versions[start:]:
        logical = version["inputs"].get("logical")
        if logical is None or logical.configuration is None:
            return None
        if _lock_pair(parse(logical.configuration), port) != current:
            return None
    return claim, event.event_id


def _config_view(config, target):
    """Return only explicit relations present in the committed configuration."""
    if config is None:
        return {}, []
    if target == "configuration":
        return {target: config}, [_basis(config["policy"]), _basis(config["library"])]
    kind, name = target.split("/", 1)
    if kind == "check":
        row = config["checks"].get(name)
        if row is None:
            return {}, []
        obligation = next((x for x in config["verification"]["obligations"]
                           if x["check_id"] == name), None)
        return {target: {"policy": row, "obligation": obligation}}, [_basis(row["source"])]
    requirements = config["requirements"]
    port = requirements["ports"].get(name)
    if port is None:
        return {}, []
    effective = config["effective_requirements"]
    assignment = config["assignment"]
    resource = assignment["assignments"].get(name)
    lock = config["locks"].get(name)
    selected = {
        target: {"requirements": port, "effective_requirements": effective["ports"][name],
                 "lock": lock, "assignment": resource, "library": config["library"]},
    }
    sources = [_basis(config["library"])]
    if lock:
        sources.append(_basis(lock["source"]))
    if resource_lock := config.get("resource_locks", {}).get(name):
        selected[target]["resource_lock"] = resource_lock
        sources.append(_basis(resource_lock["source"]))
    if resource:
        for role, signal in sorted(resource["signals"].items()):
            sources.extend((_basis(config["library"], _path("functions", resource["instance"], role)),
                            _basis(config["library"], _path("pads", signal["pad"]))))
            net = signal["net"]
            if net in requirements["pullups"]:
                selected["pullup/" + net] = requirements["pullups"][net]
    for mode, states in sorted(assignment["modes"].items()):
        if mode in requirements["modes"] and name in requirements["modes"][mode] and name in states:
            selected["mode/" + mode] = {"resource_state": states[name]}
    return selected, sources


def _logical_view(logical, target):
    """Walk only declared upstream edges; never join on display labels or inferred ID prefixes."""
    snapshot = logical.snapshot()
    facts = snapshot.index()
    pending = [target]
    selected, unresolved = {}, set()
    while pending:
        key = pending.pop()
        if key in selected or key in unresolved:
            continue
        fact = facts.get(key)
        if fact is None:
            unresolved.add(key)
            continue
        selected[key] = dict(value_ref=fact.value_ref, depends_on=fact.depends_on)
        if fact.depends_on is None:
            unresolved.add(key)
        else:
            pending.extend(fact.depends_on)

    # Scope, locator and version come from the typed current extraction, never
    # from an arbitrary matching original or an ID written by the query caller.
    roots = {}
    for prefix, records, key in (("circuit/", logical.circuits, "id"),
                                 ("model/", logical.models, "id"),
                                 ("case/", logical.cases, "scope"),
                                 ("library/", logical.libraries, "scope")):
        for record in records:
            roots[prefix + getattr(record, key)] = record
    sources = []
    def source(row, locator):
        return _basis(asdict(row), locator)
    for key in sorted(selected.keys() & roots.keys()):
        record = roots[key]
        sources.append(source(record.source, record.locator))
        value = asdict(record)
        if key.startswith("circuit/"):
            value.pop("parts")  # Parts are independently selected as fact rows.
        selected[key]["value"] = value
    for circuit in logical.circuits:
        for part in circuit.parts:
            key = "part/" + circuit.id + "/" + part.id
            if key in selected:
                # This is the containing circuit original, not an exact part locator.
                sources.append(source(circuit.source, circuit.locator))
                selected[key]["value"] = asdict(part)
    if "title" in selected:
        selected["title"]["value"] = logical.title
    if "stackup" in selected:
        sources.append(source(logical.stackup.source, None))
    return selected, sources, unresolved


def _projection(logical, target, configured):
    if configured:
        config = parse(logical.configuration) if logical.configuration is not None else None
        rows, sources = _config_view(config, target)
        return rows, sources, set()
    return _logical_view(logical, target)


def _versions(state):
    """Logical heads and their real incoming events; a task-only rebase is no edit."""
    versions = []
    for row in state["versions"]:
        logical = row["inputs"].get("logical")
        if logical is None:
            continue
        event = row["event"]
        incoming = event if event is not None and event.after.snapshot_kind == "logical" else None
        if not versions or incoming is not None:
            versions.append((logical, incoming))
    return versions


def _changes(before, after):
    return [dict(id=key, before_sha256=digest(before[key]) if key in before else None,
                 after_sha256=digest(after[key]) if key in after else None)
            for key in sorted(before.keys() | after.keys()) if before.get(key) != after.get(key)]


def _comparison_rows(logical, target, configured, unresolved_intent):
    rows = _projection(logical, target, configured)[0]
    if target.startswith("port/") and target in rows:
        row = rows[target]
        for field in ("lock", "resource_lock"):
            lock = row.get(field)
            if lock and lock["source"]["reference"] == LOCK_INTENT:
                # A new confirmation rebases the same intent on a new draft.
                # Compare its selected contents rather than the enclosing draft identity.
                row[field] = None if unresolved_intent else lock | {"source": {"reference": LOCK_INTENT}}
    return rows


def _comparison(versions, start, target, configured, *, unresolved_intent=False):
    previous = _comparison_rows(versions[start][0], target, configured, unresolved_intent)
    baseline, events = previous, []
    for logical, event in versions[start + 1:]:
        current = _comparison_rows(logical, target, configured, unresolved_intent)
        changed = _changes(previous, current)
        if changed:
            if event is None:
                raise ValueError("目标变化缺少已提交逻辑事件")
            events.append(dict(event_id=event.event_id, sequence=event.sequence,
                               parent_revision=event.before.revision, revision=event.after.revision,
                               changes=changed))
        previous = current
    return dict(base_revision=versions[start][0].revision, changes=_changes(baseline, previous),
                events=events)


def query(state, *, target, since_revision=None):
    """Project logical facts from a single pinned Workspace recovery."""
    if not target or target != target.strip():
        raise ValueError("需要精确且非空的目标 ID")
    logical = state["inputs"].get("logical")
    if logical is None:
        raise ValueError("工作区缺少逻辑工程")
    task = state["task"]
    versions = _versions(state)
    if not versions or versions[-1][0] != logical:
        raise ValueError("当前逻辑版本未绑定已恢复的历史")
    start = max(0, len(versions) - 2)
    if since_revision is not None:
        matches = [i for i, (row, _) in enumerate(versions) if row.revision == since_revision]
        if len(matches) != 1:
            raise ValueError("查询基础版不属于可唯一定位的逻辑历史")
        start = matches[0]
    configured = target == "configuration" or target.startswith(("port/", "check/"))
    report = dict(status="UNKNOWN", target=target, project_id=task.project_id, revision=logical.revision,
                  generation=task.generation, mode=task.mode, pin=state["pin"],
                  event_checkpoint=state["checkpoint"], rows={}, sources=[], comparison=None,
                  gaps=[], workspace_blockers=state["blockers"], scope="logical_workspace_not_engineering_acceptance")
    if set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"}:
        report["gaps"] = ["workspace_continuity_unverified"]
        return report
    if configured:
        saved = state["configuration_confirmation"]
        if saved is None:
            report["gaps"] = ["configuration_not_confirmed"]
            return report
        preview = saved["confirmation"]["preview"]
        if saved["event"]["revision"] != logical.revision or preview["generation"] + 1 != task.generation:
            report["gaps"] = ["configuration_not_confirmed_for_current_task_revision"]
            return report

    rows, bases, unresolved = _projection(logical, target, configured)
    confirmation = None
    unresolved_intent = False
    if target.startswith("port/") and any(source[0] == LOCK_INTENT for source, _ in bases):
        confirmation = _confirmed_lock(state, target.removeprefix("port/"), saved)
        unresolved_intent = confirmation is None
        if unresolved_intent:
            for field in ("lock", "resource_lock"):
                value = rows[target].get(field)
                if value and value["source"]["reference"] == LOCK_INTENT:
                    rows[target][field] = None
    registered = _registered(task)
    sources, missing = _source_locators(bases, registered, confirmation)
    comparison = _comparison(versions, start, target, configured, unresolved_intent=unresolved_intent)
    gaps = ["dependency_unverified:" + key for key in sorted(unresolved)] if rows else []
    if target not in rows:
        gaps.append("target_not_in_current_projection")
    elif not configured:
        gaps.append("downstream_and_native_relations_not_claimed")
        if target == "stackup" or target.startswith(("part/", "package/", "channel/")) or not sources:
            gaps.append("target_original_location_not_verified")
        if missing:
            gaps.append("current_source_unavailable")
    elif target.startswith("port/"):
        gaps += ["cross_port_relations_not_inferred", "native_and_circuit_relations_not_recorded",
                 "firmware_evidence_not_verified"]
    elif target.startswith("check/") and rows[target]["obligation"] is not None:
        gaps.append(rows[target]["obligation"]["reason"])
    if unresolved_intent:
        gaps.append("workspace_lock_intent_source_unverified")
    if configured and missing and any(source[0] != LOCK_INTENT and source not in registered
                                      for source, _ in bases):
        gaps.append("current_configuration_source_unavailable")
    return report | dict(status="OK" if target in rows else "UNKNOWN", rows=rows,
                         sources=sources, comparison=comparison, gaps=gaps)
