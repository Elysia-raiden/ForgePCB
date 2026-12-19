"""Validate continuity and independently registered authority for an SI2 planning read."""

from . import resources
from .configuration_query import _confirmed_lock
from .configuration_workflow import (
    POLICY_REFERENCE, _basis, _library_shape, _path, _pin, _resource_binding,
    _saved_resource_locks, _strict_object,
)
from .project import canonical, digest


SCOPE_FIELDS = ("revision", "confirmation_event", "configuration_sha256", "library", "locks")


def confirmation_history(state, saved, logical, task):
    """Return the replay suffix that has continuously carried this confirmation."""
    event = saved["event"]
    preview = saved["confirmation"]["preview"]
    if (preview["project_id"] != task.project_id or preview["status"] != "READY"
            or type(preview["generation"]) is not int or preview["generation"] < 1
            or preview["configuration"] != saved["configuration"]
            or logical.configuration != canonical(saved["configuration"])):
        return ()
    first = preview["generation"] + 1
    if task.generation < first:
        return ()
    versions = state["versions"]
    suffix = versions[first - 1:]
    if len(suffix) != task.generation - first + 1:
        return ()
    committed = suffix[0]["event"]
    if (committed is None or tuple(committed.record()["changed_ids"]) != ("configuration",)
            or canonical(committed.record()) != canonical(event)
            or suffix[-1]["task"] != task or suffix[-1]["inputs"].get("logical") != logical):
        return ()
    for generation, version in enumerate(suffix, first):
        recorded = version["inputs"].get("logical")
        if (version["task"].generation != generation or version["task"].project_id != task.project_id
                or version["task"].mode != task.mode or recorded is None
                or recorded.configuration != logical.configuration):
            return ()
    return suffix


def registration_generation(state, first, plan_source):
    """The plan original must originate in a post-confirmation replace_task row.

    A logical commit inherits its task sources. It cannot independently register
    an original. A registered reference/revision cannot later change bytes.
    """
    registered = None
    for version in state["versions"]:
        for observed, _ in version["task"].sources:
            if (observed.reference, observed.revision) != (plan_source.reference, plan_source.revision):
                continue
            if observed != plan_source:
                return None
            if registered is None:
                if version["task"].generation <= first or version["event"] is not None:
                    return None
                registered = version["task"].generation
    return registered


def bind(state, saved, logical, original, policy, policy_source, policy_library, sources, plan_source, history):
    """Rebind planning authority only. The historical confirmation remains unchanged."""
    effective = saved["configuration"]
    fingerprint = digest(effective)
    event = saved["event"]
    if original["revision"] != logical.revision:
        return None, "planning_scope_mismatch"
    if (original["confirmation_event"] != event["event_id"]
            or original["configuration_sha256"] != fingerprint):
        return None, "planning_confirmation_mismatch"

    library = _pin(original["library"])
    current_policy = [pair[0] for pair in sources.values() if pair[0].reference == POLICY_REFERENCE]
    current_library = [pair[0] for pair in sources.values() if pair[0].reference == library.reference]
    if current_policy != [policy_source]:
        return None, "planning_policy_mismatch"
    if (current_library != [library] or library != policy_library or library == policy_source
            or effective["library"] != _basis(library)):
        return None, "planning_library_mismatch"

    locks = {port: dict(instance=instance, source=_basis(policy_source, _path("locks", port)))
             for port, instance in policy["locks"].items()}
    lock_events = {}
    explicit = _saved_resource_locks(logical)
    if explicit:
        document = _strict_object(sources[(library.reference, library.revision)][1])
        if not _library_shape(document):
            return None, "planning_library_mismatch"
        capabilities = resources.capabilities(document)
        for port, row in sorted(explicit.items()):
            instance = row["instance"]
            if port in locks and locks[port]["instance"] != instance:
                return None, "planning_locks_mismatch"
            proof = _confirmed_lock(state, port, saved)
            observed = _resource_binding(document, capabilities, instance)
            if proof is None or observed is None or row["binding"] != observed:
                return None, "planning_resource_lock_unverified"
            locks[port] = dict(instance=instance, source=row["source"])
            lock_events[port] = proof[1]
    if original["locks"] != {port: row["instance"] for port, row in locks.items()} or effective["locks"] != locks:
        return None, "planning_locks_mismatch"

    confirmed_generation = history[0]["task"].generation
    registered = registration_generation(state, confirmed_generation, plan_source)
    if registered is None:
        return None, "planning_registration_unverified"
    return dict(confirmation_event=event["event_id"], confirmation_revision=event["revision"],
                confirmation_generation=confirmed_generation, configuration_sha256=fingerprint,
                plan_registered_generation=registered, lock_confirmation_events=lock_events), None
