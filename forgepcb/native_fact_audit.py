"""T14: reconcile checked native facts without inferring board connectivity."""

import re

from .event_inputs import NativeReadback
from .event_native import PhysicalReadback
from .events import Fact, Snapshot


SCOPES = ("components", "endpoints", "copper", "stack")
_OMITTED = ("standalone_pad_inventory", "vias", "plane_or_pour_copper",
            "further_native_objects", "electrical_continuity", "physical_verification")


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _group(uid):
    if uid.startswith(("component/", "placement/")):
        return "components"
    if uid.startswith("copper/") or uid == "trace-coverage":
        return "copper"
    if uid.startswith("layer/") or uid in ("stackup", "solder-mask"):
        return "stack"
    return None


def _valid_fact(fact):
    uid = fact.object_id
    if uid in ("component/", "placement/", "copper/", "layer/"):
        return False
    if fact.value_ref == "missing":
        return (fact.depends_on is None and
                (uid.startswith("placement/") or uid in ("trace-coverage", "stackup")))
    return _sha(fact.value_ref) and uid != "trace-coverage"


def _fact_value(fact):
    return dict(value_ref=fact.value_ref, depends_on=fact.depends_on)


def _fact_delta(actual, reference, group):
    left = {k: f for k, f in actual.items() if _group(k) == group}
    right = {k: f for k, f in reference.items() if _group(k) == group}
    unavailable = [dict(side=side, object_id=k) for side, view in (("observed", left), ("reference", right))
                   for k in sorted(view) if view[k].value_ref == "missing" or view[k].depends_on is None]
    # Explicit unknown inventories are not empty inventories. A "missing"
    # row still records a known coverage gap, but does not prove that object
    # absent on a physical board or justify counting all peer rows as extra.
    marker = {"copper": "trace-coverage", "stack": "stackup"}.get(group)
    left_unknown = marker in left and left[marker].value_ref == "missing"
    right_unknown = marker in right and right[marker].value_ref == "missing"
    missing = [] if left_unknown else [dict(object_id=k, reference=_fact_value(right[k]))
                                       for k in sorted(right.keys() - left.keys())
                                       if right[k].value_ref != "missing"]
    extra = [] if right_unknown else [dict(object_id=k, observed=_fact_value(left[k]))
                                      for k in sorted(left.keys() - right.keys())
                                      if left[k].value_ref != "missing"]
    common = left.keys() & right.keys()
    missing_value = {k for k in common if left[k].value_ref == "missing" and right[k].value_ref != "missing"}
    missing.extend(dict(object_id=k, reference=_fact_value(right[k]), observed=_fact_value(left[k]))
                   for k in sorted(missing_value))
    missing.sort(key=lambda row: row["object_id"])
    changed = [dict(object_id=k, observed=_fact_value(left[k]), reference=_fact_value(right[k]),
                    changed_fields=[field for field in ("value_ref", "depends_on")
                                    if getattr(left[k], field) != getattr(right[k], field)])
               for k in sorted(common - missing_value) if left[k] != right[k]]
    if group == "stack":
        for side, view in (("observed", left), ("reference", right)):
            if marker not in view:
                unavailable.append(dict(side=side, object_id=marker))
    return dict(status=("DIFFERENT" if missing or extra or changed else
                        "UNKNOWN" if unavailable else "MATCH"),
                missing=missing, extra=extra, changed=changed, unknown=unavailable)


def _ids(physical):
    return None if physical.traces is None else {row.copper_id: row for row in physical.traces}


def _endpoint_pairs(observed, reference):
    left, right = _ids(observed), _ids(reference)
    missing, extra, unknown = [], [], []
    if left is None or right is None:
        return dict(status="UNKNOWN", reason="trace_inventory_unavailable",
                    missing=missing, extra=extra, unknown=unknown)
    for key in sorted(left.keys() | right.keys()):
        a = left[key].terminals if key in left else ()
        b = right[key].terminals if key in right else ()
        if a is None or b is None:
            unknown.append(dict(copper_id=key, observed=a is None, reference=b is None))
            continue
        for endpoints, changes in ((set(b) - set(a), missing), (set(a) - set(b), extra)):
            changes.extend(dict(copper_id=key, component_id=p.component_id, pin=p.pin)
                           for p in sorted(endpoints))
    return dict(status=("DIFFERENT" if missing or extra else "UNKNOWN" if unknown else "MATCH"),
                missing=missing, extra=extra, unknown=unknown)


def _copper_details(observed, reference):
    left, right = _ids(observed), _ids(reference)
    if left is None or right is None:
        return []
    fields = ("net_id", "layer_id", "width_nm", "vertices_nm", "reference_layers")
    changed = []
    for key in sorted(left.keys() & right.keys()):
        a, b = left[key], right[key]
        differences = [field for field in fields if
                       None not in (getattr(a, field), getattr(b, field))
                       and getattr(a, field) != getattr(b, field)]
        if differences:
            changed.append(dict(copper_id=key, fields=differences))
    return changed


def _stack_details(observed, reference):
    if observed.stack is None or reference.stack is None:
        return None
    a, b = observed.stack.layers, reference.stack.layers
    left, right = ({l.layer_id: l for l in rows} for rows in (a, b))
    fields = ("kind", "thickness_nm", "material", "er_ppm")
    changed = []
    for key in sorted(left.keys() & right.keys()):
        differences = [field for field in fields if
                       None not in (getattr(left[key], field), getattr(right[key], field))
                       and getattr(left[key], field) != getattr(right[key], field)]
        if differences:
            changed.append(dict(layer_id=key, fields=differences))
    return dict(observed_order=[l.layer_id for l in a], reference_order=[l.layer_id for l in b],
                layer_changes=changed)


def audit(observed: NativeReadback, reference: Snapshot, *, expected_reference_sha256: str,
          reference_physical: PhysicalReadback | None = None, scope: tuple[str, ...] = SCOPES):
    """Compare the actual event facts with a separately reviewed same-version native snapshot.

    Callers supply the independently held reference fingerprint, not a digest
    derived from the object under test. `observed.snapshot()` uses the actual
    History and PhysicalReadback.facts admission. A typed independent physical
    witness, when available, must match the reference's pinned capture anchor.
    Its distinctly sourced records are needed to explain the two sets of trace
    terminals: a digest or a logical component pin list cannot supply old pads.
    A digest is not authentication, and distinct references alone do not prove
    independent acquisition; acquisition and freeze are the caller's job.

    "missing"/"extra" are relative to the reference facts, never a claim that
    a pad/copper is absent/present in material. A DIFFERENT result can coexist
    with unverified coverage. Without a usable witness, even equal facts do
    not produce overall MATCH. No files are read and no authority is issued.
    """
    answer = dict(status="UNKNOWN", issues=[], facts={}, endpoint_status=None,
                  copper_details=None, stack_details=None, not_covered=list(_OMITTED),
                  write_authorized=False, connectivity="UNKNOWN")

    def hold(reason):
        answer["issues"].append(reason)
        return answer

    if (type(scope) is not tuple or not scope or any(type(s) is not str or s not in SCOPES for s in scope)
            or len(set(scope)) != len(scope)):
        return hold("unsupported_or_ambiguous_scope")
    answer["scope"] = [s for s in SCOPES if s in scope]
    answer["not_covered"] += [s for s in SCOPES if s not in scope]
    if type(observed) is not NativeReadback or type(reference) is not Snapshot or not _sha(expected_reference_sha256):
        return hold("independent_reference_required")
    if reference.snapshot_kind != "native":
        return hold("snapshot_domain_mismatch")
    try:
        if reference.fingerprint != expected_reference_sha256:
            return hold("reference_fingerprint_mismatch")
    except (TypeError, ValueError):
        return hold("invalid_reference_snapshot")
    try:
        actual = observed.snapshot()
    except (ValueError, TypeError, KeyError, AttributeError):
        return hold("observed_readback_unverified")
    if (actual.project_id, actual.revision) != (reference.project_id, reference.revision):
        return hold("snapshot_version_mismatch")
    left, right = actual.index(), reference.index()
    if right.get("identity-head") != left["identity-head"]:
        return hold("reference_identity_mismatch")
    anchor = right.get("physical-readback")
    if anchor is None or anchor.depends_on != () or not _sha(anchor.value_ref):
        return hold("reference_capture_anchor_missing")
    if anchor == left["physical-readback"]:
        return hold("same_physical_capture")
    checked_groups = set(scope) | ({"copper"} if "endpoints" in scope else set())
    if any(not _valid_fact(f) for k, f in right.items() if _group(k) in checked_groups):
        return hold("invalid_reference_fact")
    for view in (left, right):
        if ("copper" in checked_groups and "trace-coverage" in view
                and any(k.startswith("copper/") for k in view)):
            return hold("contradictory_coverage_facts")
        if ("stack" in checked_groups and view.get("stackup") == Fact("stackup", "missing", None)
                and any(_group(k) == "stack" and k != "stackup" for k in view)):
            return hold("contradictory_coverage_facts")

    peer = None
    if reference_physical is not None:
        if type(reference_physical) is not PhysicalReadback or reference_physical.identity != observed.expected:
            return hold("reference_witness_version_mismatch")
        if reference_physical.parent_sha256 != observed.physical.parent_sha256:
            return hold("reference_parent_capture_mismatch")
        try:
            if reference_physical.fingerprint() != anchor.value_ref:
                return hold("reference_witness_digest_mismatch")
        except (TypeError, ValueError):
            return hold("reference_witness_unverified")
        a, b = observed.physical.source, reference_physical.source
        if a.reference == b.reference or a.sha256 == b.sha256:
            return hold("reference_source_not_independent")
        try:
            peer = NativeReadback(observed.history, observed.expected, reference_physical, anchor.value_ref).snapshot()
        except (ValueError, TypeError, KeyError, AttributeError):
            return hold("reference_witness_unverified")
    else:
        answer["issues"].append("reference_witness_missing")

    answer["observed_snapshot_sha256"] = actual.fingerprint
    answer["reference_snapshot_sha256"] = expected_reference_sha256
    for group in ("components", "copper", "stack"):
        if group in scope:
            answer["facts"][group] = _fact_delta(left, right, group)

    def witness_matches(group):
        if peer is None:
            return False
        return ([f for f in peer.facts if _group(f.object_id) == group]
                == [f for f in reference.facts if _group(f.object_id) == group])

    # Require the independently received facts to agree with their own raw
    # witness before using that witness to decompose a fact into object fields.
    if "endpoints" in scope:
        if witness_matches("copper"):
            answer["endpoint_status"] = _endpoint_pairs(observed.physical, reference_physical)
        else:
            answer["endpoint_status"] = dict(
                status="UNKNOWN", reason="reference_witness_missing" if peer is None
                else "reference_witness_facts_mismatch", missing=[], extra=[], unknown=[])
        if "copper" not in scope:
            # A copper fact can reveal a difference without saying whether it
            # was due to endpoints, shape, layer or dependencies.
            answer["endpoint_status"]["supporting_copper_facts"] = _fact_delta(left, right, "copper")
    for group, details in (("copper", _copper_details), ("stack", _stack_details)):
        if group in scope and witness_matches(group):
            answer[group + "_details"] = details(observed.physical, reference_physical)
        elif group in scope and peer is not None:
            answer["issues"].append("reference_" + group + "_facts_mismatch")
    if "components" in scope and peer is not None and not witness_matches("components"):
        answer["issues"].append("reference_components_facts_mismatch")
    states = [f["status"] for f in answer["facts"].values()]
    if answer["endpoint_status"] is not None:
        states.append(answer["endpoint_status"]["status"])
    if "DIFFERENT" in states:
        answer["status"] = "DIFFERENT"
    elif not answer["issues"] and states and all(state == "MATCH" for state in states):
        answer["status"] = "MATCH"
    return answer
