"""SI1: read-only configuration preview over the current trusted task and logical input."""

from dataclasses import asdict
from hashlib import sha256
import json

from . import resources
from .event_inputs import LogicalDesign
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source
from .transaction_inputs import TaskPackage, input_digest


POLICY_REFERENCE = "forgepcb.configuration-policy"
EXECUTIONS = ("DISABLED", "MANUAL", "AUTO")
PEERS = ("in", "out", "od", "turnaround")
LIMITS = ("configuration_only", "finite_pin_assignment", "no_verification_execution",
          "no_firmware_hardware_or_engineering_acceptance")


def _keys(value, required, optional=()):
    return (type(value) is dict and set(required) <= value.keys()
            and value.keys() <= {*required, *optional})


def _identifier(value):
    return (type(value) is str and bool(value)
            and all(c.isascii() and (c.isalnum() or c == "_") for c in value))


def _text(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _path(*segments):
    """RFC 6901 field locator into an exact task source (empty means document root)."""
    return "".join("/" + segment.replace("~", "~0").replace("/", "~1") for segment in segments)


def _basis(source, locator=""):
    return asdict(source) | {"locator": locator}


def _pin(value):
    if not _keys(value, ("reference", "revision", "sha256")):
        raise ValueError("invalid source identity")
    return Source(**value)


def _strict_object(text):
    def reject(_):
        raise ValueError("non-JSON constant")

    value = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject)
    if type(value) is not dict:
        raise ValueError("source must be a JSON object")
    return value


def _strict_copy(value):
    # Avoid Python-to-JSON coercions (numeric object keys, tuples, etc.).
    def check(item):
        if type(item) is dict and all(type(key) is str for key in item):
            for child in item.values():
                check(child)
        elif type(item) is list:
            for child in item:
                check(child)
        elif item is not None and type(item) not in (str, int, bool):
            raise ValueError("non-JSON draft")

    check(value)
    return json.loads(canonical(value))


def _source_index(task):
    if type(task.sources) is not tuple:
        raise ValueError("invalid task source list")
    indexed = {}
    for row in task.sources:
        if (type(row) is not tuple or len(row) != 2
                or type(row[0]) is not Source or type(row[1]) is not str):
            raise ValueError("invalid task source row")
        source, content = row
        key = source.reference, source.revision
        if key in indexed or sha256(content.encode("utf-8")).hexdigest() != source.sha256:
            raise ValueError("duplicate source version or content digest mismatch")
        indexed[key] = source, content
    return indexed


def _lock_map(value):
    return type(value) is dict and all(_identifier(k) and _identifier(v) for k, v in value.items())


def _policy(document):
    if (not _keys(document, ("library", "locks", "checks"))
            or not _lock_map(document["locks"])
            or type(document["checks"]) is not dict
            or not all(_text(k) and _keys(v, ("required", "default"))
                       and type(v["required"]) is bool and v["default"] in EXECUTIONS
                       for k, v in document["checks"].items())):
        raise ValueError("invalid configuration policy")
    return _pin(document["library"])


def _library_shape(library):
    """Keep the resource module's v1 pinmux shape; nested types must be exact."""
    if not _keys(library, ("device", "package", "source", "supply_mv", "pads", "functions")):
        return False
    source, bounds, pads, functions = (
        library[k] for k in ("source", "supply_mv", "pads", "functions"))
    return (all(_text(library[k]) for k in ("device", "package"))
            and type(source) is dict and {"url", "revision", "sha256", "pinout"} <= source.keys()
            and all(_text(x) for x in source.values())
            and type(bounds) is list and len(bounds) == 2
            and all(type(x) is int for x in bounds) and 0 < bounds[0] <= bounds[1]
            and type(pads) is dict and bool(pads)
            and all(_identifier(k) and type(v) is list and bool(v) and all(map(_identifier, v))
                    for k, v in pads.items())
            and type(functions) is dict and bool(functions)
            and all(_identifier(name) and type(group) is dict and bool(group)
                    and all(_identifier(role) and type(mux) is list and len(mux) == 3
                            and _identifier(mux[0]) and type(mux[1]) is int and mux[2] in PEERS
                            for role, mux in group.items()) for name, group in functions.items()))


def _requirements_shape(spec):
    if not _keys(spec, ("device", "package", "supply_mv", "fixed", "ports", "modes", "pullups"),
                 ("port_priority",)):
        return False
    return (all(_text(spec[k]) for k in ("device", "package"))
            and type(spec["supply_mv"]) is int
            and all(type(spec[k]) is dict for k in ("fixed", "ports", "modes", "pullups"))
            and all(_identifier(k) and _identifier(v) for k, v in spec["fixed"].items())
            and all(_identifier(k) and type(v) is int for k, v in spec["pullups"].items())
            and all(_identifier(k) and type(v) is list and all(map(_identifier, v))
                    for k, v in spec["modes"].items())
            and all(_identifier(k) and _keys(port, ("instances", "signals", "peer"))
                    and type(port["instances"]) is list and all(map(_identifier, port["instances"]))
                    and type(port["signals"]) is dict
                    and all(_identifier(r) and _identifier(n) for r, n in port["signals"].items())
                    and type(port["peer"]) is dict
                    and all(_identifier(r) and d in PEERS for r, d in port["peer"].items())
                    for k, port in spec["ports"].items())
            and ("port_priority" not in spec or
                 (type(spec["port_priority"]) is list and all(map(_identifier, spec["port_priority"])))))


def _verification(checks, *, policy_known=False, blockers=()):
    obligations = []
    for check_id, row in checks.items():
        if row["required"]:
            reason = ("manual_evidence_missing" if row["execution"] == "MANUAL"
                      else "required_evidence_missing")
            obligations.append(dict(check_id=check_id, reason=reason, evidence_status="UNKNOWN",
                                    execution=row["execution"], source=row["source"]))
    return dict(gate="BLOCKED" if obligations or blockers else "NOT_EVALUATED",
                policy_known=policy_known, obligations=obligations, task_blockers=list(blockers),
                candidates=0, jobs=0, calls=0, reservations=0, spend_micros=0,
                accounting_scope="this_preview_only")


def _check_settings(policy, policy_source, requested):
    checks = {}
    for check_id, rule in sorted(policy["checks"].items()):
        execution = requested.get(check_id, rule["default"])
        checks[check_id] = dict(
            required=rule["required"], default=rule["default"], execution=execution,
            setting_source="draft" if check_id in requested else "policy",
            evidence_status="UNKNOWN",
            state=("DISABLED" if execution == "DISABLED" else
                   "MANUAL_PENDING" if execution == "MANUAL" else "NOT_SCHEDULED"),
            candidates=0, jobs=0, calls=0, reservations=0, spend_micros=0,
            source=_basis(policy_source, _path("checks", check_id)))
    return checks


def _resource_conflicts(report, spec, capabilities, locks, library_source):
    owners = {}
    for port, request in spec["ports"].items():
        for instance in request["instances"]:
            for role, mux in capabilities[instance].items():
                entry = dict(port=port, instance=instance, role=role,
                             pad=mux["pad"], gpio=mux["gpio"], net=request["signals"][role],
                             draft_locator=_path("requirements", "ports", port),
                             pin_source=_basis(library_source, _path("functions", instance, role)),
                             pad_source=_basis(library_source, _path("pads", mux["pad"])))
                if port in locks:
                    entry["lock_source"] = locks[port]["source"]
                owners[f"{port}:{instance}.{role}@{mux['gpio']}"] = entry
    result = []
    for witness in report["rejected"]:
        sides = [owners[owner] for key in ("first", "second")
                 if (owner := witness[key]) in owners]
        resource = witness["resource"]
        if witness["code"] == "pad" and resource in spec["fixed"]:
            sides.insert(0, dict(pad=resource, net=spec["fixed"][resource],
                                 draft_locator=_path("requirements", "fixed", resource),
                                 pad_source=_basis(library_source, _path("pads", resource))))
        result.append(dict(witness, sides=sides))
    return result


def _saved_resource_locks(logical):
    """Only explicitly confirmed locks are inherited; legacy assignments are not locks."""
    if logical.configuration is None:
        return {}
    configuration = _strict_object(logical.configuration)
    records = configuration.get("resource_locks", {})
    if (type(records) is not dict
            or not all(_identifier(port) and _keys(row, ("instance", "source", "library", "binding"))
                       and _identifier(row["instance"]) and type(row["binding"]) is dict
                       and _keys(row["source"], ("reference", "revision", "sha256", "locator"))
                       and _keys(row["library"], ("reference", "revision", "sha256", "locator"))
                       for port, row in records.items())):
        raise ValueError("invalid saved resource locks")
    return records


def _resource_binding(library, capabilities, instance):
    if instance not in capabilities:
        return None
    return dict(device=library["device"], package=library["package"], roles=capabilities[instance])


def _project_resource_locks(logical, requested, candidate_sha256, policy_locks, library,
                            capabilities, library_source, report):
    """Intersect policy, confirmed project locks and proposed additions."""
    project_locks = _saved_resource_locks(logical)
    for port, instance in sorted(requested.items()):
        locator = _path("locks", port)
        prior = project_locks.get(port, policy_locks.get(port))
        if prior is not None and instance != prior["instance"]:
            report("resource_lock_replacement", status="CONFLICT", port=port, instance=instance,
                   expected=prior["instance"], draft_locator=locator, source=prior["source"])
        elif port not in project_locks:
            binding = _resource_binding(library, capabilities, instance)
            if binding is None:
                report("resource_lock_instance_not_in_library", status="CONFLICT", port=port,
                       instance=instance, draft_locator=locator, source=_basis(library_source))
                continue
            project_locks[port] = dict(
                instance=instance, binding=binding,
                source=dict(reference="forgepcb.configuration-lock-intent",
                            revision=logical.revision, sha256=candidate_sha256, locator=locator),
                library=_basis(library_source, _path("functions", instance)))

    effective_locks = dict(policy_locks)
    for port, row in sorted(project_locks.items()):
        current = policy_locks.get(port)
        if current is not None and current["instance"] != row["instance"]:
            report("resource_lock_policy_conflict", status="CONFLICT", port=port,
                   instance=row["instance"], expected=current["instance"], source=row["source"],
                   policy_source=current["source"])
        if _resource_binding(library, capabilities, row["instance"]) != row["binding"]:
            report("resource_lock_binding_changed", status="CONFLICT", port=port,
                   instance=row["instance"], source=row["source"], locked_library=row["library"],
                   current_library=_basis(library_source, _path("functions", row["instance"])))
        effective_locks[port] = dict(instance=row["instance"], source=row["source"])
    return effective_locks, project_locks


def evaluate(task: TaskPackage, logical: LogicalDesign, draft: dict) -> dict:
    """Evaluate a candidate; READY permits configuration confirmation only.

    The caller supplies the current trusted task/logical pair. The preview does
    not write either input, create evidence, reserve budget, or dispatch checks.
    """
    result = dict(status="UNKNOWN", preview_digest=None, configuration={}, conflicts=[],
                  sources=[], verification=_verification({}), scope=list(LIMITS))

    def report(code, *, status="UNKNOWN", **fields):
        result["status"] = status
        result["conflicts"].append(dict(code=code, **fields))
        return result

    try:
        if (type(task) is not TaskPackage or type(task.generation) is not int or task.generation < 1
                or type(logical) is not LogicalDesign or not _text(task.project_id)
                or not _text(logical.revision) or task.project_id != logical.project_id
                or not _text(task.mode) or task.mode != logical.stackup.scope.mode
                or type(task.blockers) is not tuple or not all(map(_text, task.blockers))
                or not logical.snapshot().complete):
            return report("current_boundary_unverified")
        sources = _source_index(task)
        logical_sha256 = input_digest(logical)
        task_data = asdict(task)
        task_data["sources"] = [asdict(sources[key][0]) for key in sorted(sources)]
        task_sha256 = digest(task_data)
    except (TypeError, ValueError, AttributeError, KeyError, RecursionError):
        return report("current_inputs_unverified")

    try:
        candidate = _strict_copy(draft)
        candidate_sha256 = digest(candidate)
    except (TypeError, ValueError, RecursionError):
        return report("invalid_draft")
    result.update(project_id=task.project_id, revision=logical.revision, generation=task.generation,
                  preview_digest=digest(["forgepcb.configuration-preview/1", task_sha256,
                                         logical_sha256, candidate_sha256]))
    if (not _keys(candidate, ("requirements", "library", "checks"), ("locks",))
            or not _lock_map(candidate.get("locks", {}))
            or type(candidate["checks"]) is not dict
            or not all(_text(k) and mode in EXECUTIONS for k, mode in candidate["checks"].items())
            or not _requirements_shape(candidate["requirements"])):
        return report("invalid_draft")
    try:
        requested_library = _pin(candidate["library"])
    except ValueError:
        return report("invalid_library_pin", draft_locator="/library")

    policies = [(s, content) for s, content in sources.values() if s.reference == POLICY_REFERENCE]
    if len(policies) != 1:
        return report("policy_source_missing_or_ambiguous", reference=POLICY_REFERENCE,
                      matching_sources=[_basis(s) for s, _ in sorted(
                          policies, key=lambda row: row[0].revision)])
    policy_source, policy_content = policies[0]
    result["sources"].append(dict(_basis(policy_source), role="configuration_policy"))
    try:
        policy = _strict_object(policy_content)
        pinned_library = _policy(policy)
    except (TypeError, ValueError, RecursionError):
        return report("invalid_policy_source", source=_basis(policy_source))

    checks = _check_settings(policy, policy_source, candidate["checks"])
    result["verification"] = _verification(checks, policy_known=True, blockers=task.blockers)
    if requested_library != pinned_library:
        return report("library_policy_pin_mismatch", status="CONFLICT",
                      draft_locator="/library", source=_basis(policy_source, "/library"),
                      expected=asdict(pinned_library), observed=asdict(requested_library))
    registered = sources.get((pinned_library.reference, pinned_library.revision))
    if registered is None or registered[0] != pinned_library or pinned_library == policy_source:
        return report("library_source_not_in_task", source=_basis(policy_source, "/library"),
                      expected=asdict(pinned_library))
    library_source, library_content = registered
    result["sources"].append(dict(_basis(library_source), role="pinmux_library"))
    try:
        library = _strict_object(library_content)
        if not _library_shape(library):
            raise ValueError("invalid pinmux library")
        capabilities = resources.capabilities(library)
    except (TypeError, ValueError, RecursionError):
        return report("invalid_library_source", source=_basis(library_source))

    spec = candidate["requirements"]
    effective = _strict_copy(spec)
    policy_locks = {port: dict(instance=instance, source=_basis(policy_source, _path("locks", port)))
                    for port, instance in sorted(policy["locks"].items())}
    try:
        locks, project_locks = _project_resource_locks(
            logical, candidate.get("locks", {}), candidate_sha256, policy_locks,
            library, capabilities, library_source, report)
    except (TypeError, ValueError, RecursionError):
        return report("saved_resource_locks_unverified")
    result["configuration"] = dict(
        requirements=spec, effective_requirements=effective, checks=checks, locks=locks,
        policy=_basis(policy_source), library=_basis(library_source),
        verification=result["verification"], assignment=None)
    if project_locks:
        result["configuration"]["resource_locks"] = project_locks

    for check_id in sorted(candidate["checks"].keys() - checks.keys()):
        report("check_not_declared_by_policy", status="CONFLICT", check_id=check_id,
               draft_locator=_path("checks", check_id), source=_basis(policy_source, "/checks"))
    for port, lock in locks.items():
        instance = lock["instance"]
        target = effective["ports"].get(port)
        if target is None or instance not in target["instances"]:
            report("locked_instance_excluded", status="CONFLICT", port=port, instance=instance,
                   draft_locator=_path("requirements", "ports", port, "instances"), source=lock["source"])
        else:
            target["instances"] = [instance]
    if result["conflicts"]:
        return result

    try:
        # Validate the submitted alternatives before narrowing them with the
        # trusted locks, so an invalid alternative can't disappear silently.
        resources.validate(spec, library, capabilities)
        assignment = resources.solve(effective, library)
    except ValueError as exc:
        return report("invalid_resource_requirements", detail=str(exc), draft_locator="/requirements",
                      source=_basis(library_source))
    except (RuntimeError, RecursionError):
        return report("resource_search_incomplete", source=_basis(library_source))

    result["configuration"]["assignment"] = dict(
        status="FEASIBLE" if assignment["status"] == "PASS" else "INFEASIBLE",
        scope=assignment["scope"], execution=assignment["execution"],
        execution_digest=assignment["execution_digest"], attempts=assignment["attempts"],
        assignments=assignment.get("assignments", {}), modes=assignment.get("modes", {}),
        firmware_status="UNKNOWN")
    if assignment["status"] != "PASS":
        result["status"] = "CONFLICT"
        result["conflicts"] = _resource_conflicts(assignment, effective, capabilities, locks, library_source)
    else:
        result["status"] = "READY"
    return result
