"""Read the optional registered configuration starting point, not an approval."""
from dataclasses import asdict
from typing import TypedDict

from . import configuration_workflow as workflow
from . import resources


REFERENCE = "forgepcb.configuration-seed"
_ERRORS = (ValueError, TypeError, RecursionError, OverflowError)


class ConfigurationSeed(TypedDict):
    status: str
    state: str
    reason: str | None
    pin: str
    project_id: str
    revision: str | None
    generation: int
    draft: dict | None
    sources: list[dict]
    check_defaults: dict[str, dict]


def read(state) -> ConfigurationSeed:
    task = state["task"]
    logical = state["inputs"].get("logical")
    basis = dict(pin=state["pin"], project_id=task.project_id,
                 revision=logical.revision if logical is not None else None,
                 generation=task.generation)

    def unavailable(reason):
        return basis | dict(status="UNKNOWN", state="UNAVAILABLE", reason=reason,
                            draft=None, sources=[], check_defaults={})

    if (set(state["inputs"]) != {"logical"} or logical is None
            or logical.project_id != task.project_id or logical.stackup.scope.mode != task.mode
            or not logical.snapshot().complete or state["active_operation"] is not None
            or set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"}):
        return unavailable("seed_workspace_unverified")
    try:
        sources = workflow._source_index(task)
    except _ERRORS:
        return unavailable("seed_sources_unverified")

    choices = [(source, text) for source, text in sources.values() if source.reference == REFERENCE]
    if len(choices) != 1:
        return unavailable("seed_source_missing" if not choices else "seed_source_ambiguous")
    source, text = choices[0]
    try:
        original = workflow._strict_object(text)
        if (set(original) != {"schema_version", "project_id", "policy", "requirements"}
                or type(original["schema_version"]) is not int or original["schema_version"] != 1
                or type(original["project_id"]) is not str):
            return unavailable("seed_document_invalid")
        claimed_policy = workflow._pin(original["policy"])
    except _ERRORS:
        return unavailable("seed_document_invalid")
    if original["project_id"] != task.project_id:
        return unavailable("seed_project_mismatch")

    policies = [(s, body) for s, body in sources.values() if s.reference == workflow.POLICY_REFERENCE]
    if len(policies) != 1:
        return unavailable("seed_policy_missing_or_ambiguous")
    policy_source, body = policies[0]
    if claimed_policy != policy_source:
        return unavailable("seed_policy_mismatch")
    try:
        policy = workflow._strict_object(body)
        library_pin = workflow._policy(policy)
    except _ERRORS:
        return unavailable("seed_policy_invalid")
    registered = sources.get((library_pin.reference, library_pin.revision))
    if registered is None or registered[0] != library_pin or library_pin in (policy_source, source):
        return unavailable("seed_library_unverified")
    library_source, body = registered
    try:
        library = workflow._strict_object(body)
        if not workflow._library_shape(library):
            return unavailable("seed_library_invalid")
        functions = resources.capabilities(library)
    except _ERRORS:
        return unavailable("seed_library_invalid")

    requirements = original["requirements"]
    try:
        if not workflow._requirements_shape(requirements):
            return unavailable("seed_requirements_invalid")
        if (requirements["device"], requirements["package"]) != (library["device"], library["package"]):
            return unavailable("seed_device_package_mismatch")
        # Verify declarations against the exact library, not compatibility with
        # every other port or project lock. Only explicit preview may solve.
        resources.validate(requirements, library, functions)
    except _ERRORS:
        return unavailable("seed_requirements_invalid")
    return basis | dict(
        status="OK", state="AVAILABLE", reason=None,
        draft=dict(requirements=requirements, library=asdict(library_source), checks={}),
        sources=[dict(workflow._basis(source, "/requirements"), role="configuration_seed"),
                 dict(workflow._basis(policy_source, "/library"), role="configuration_policy"),
                 dict(workflow._basis(library_source), role="pinmux_library")],
        # These are policy defaults only, not observed execution or evidence.
        check_defaults={name: dict(required=row["required"], default=row["default"])
                        for name, row in policy["checks"].items()})
