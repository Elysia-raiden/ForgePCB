"""Read-only before/after comparison of two independently bound dual netlist exports."""
from collections import defaultdict
from hashlib import sha256
import json
import re

from . import nets


_DIGEST = re.compile(r"[0-9a-f]{64}")
_INVALID = (ArithmeticError, AttributeError, KeyError, RecursionError, TypeError, ValueError)
_UNVERIFIED = ("export_producer_authenticity", "native_id_reuse_or_migration_outside_exports",
               "physical_connectivity_and_pinout", "write_authority_and_manufacturing")


class _Unknown(ValueError):
    def __init__(self, code, **fields):
        self.detail = {"code": code, **fields}


def _endpoint(key):
    return {"object_id": key[0], "pin": key[1]}


def _endpoints(keys):
    return [_endpoint(key) for key in sorted(keys)]


def _netlist(content, project_id, expected):
    if type(content) is not bytes or not content:
        raise _Unknown("missing_export_bytes")
    try:
        sch, pcb, evidence = nets.decode(content)
        # The checked producer Project ID is not passed through by decode.
        doc = json.loads(content, object_pairs_hook=nets.unique_object)
        ident = nets.required(doc["value"]["sch"], "projectId")
    except _INVALID:
        raise _Unknown("invalid_dual_export") from None
    if (type(evidence) is not dict or type(evidence.get("schema")) is not int
            or evidence["schema"] != 1):
        raise _Unknown("no_versioned_export_binding")
    if evidence["fingerprint"] != expected:
        raise _Unknown("export_fingerprint_mismatch")
    if ident != project_id:
        raise _Unknown("project_identity_mismatch")
    if sch.keys() != pcb.keys():
        raise _Unknown("dual_identity_disagreement", schematic_only=sorted(sch.keys()-pcb.keys()),
                       pcb_only=sorted(pcb.keys()-sch.keys()))

    assigned = {}
    for uid in sorted(sch):
        x, y = sch[uid], pcb[uid]
        if x.pins != y.pins:
            number = next(n for n in sorted(x.pins.keys() | y.pins.keys()) if x.pins.get(n) != y.pins.get(n))
            raise _Unknown("dual_endpoint_disagreement", **_endpoint((uid, number)),
                           schematic=x.pins.get(number), pcb=y.pins.get(number))
        # Keep the existing consumer's same-version display reconciliation.
        # It does not participate in establishing UID or pin correspondence.
        if x.ref != y.ref:
            raise _Unknown("dual_reference_disagreement", object_id=uid)
        assigned.update({(uid, number): net for number, net in x.pins.items()})
    return (sch, assigned, {"fingerprint": expected, "export_sha256": sha256(content).hexdigest(),
                            "editor": evidence["editor"]})


def _groups(assigned):
    names = defaultdict(set)
    for endpoint, name in assigned.items():
        if name != "":  # explicit unnamed pins are not a common network
            names[name].add(endpoint)
    return names


def _group_deltas(old, new, before, after):
    """Build overlaps only from the same stable UID and exact string pin."""
    outgoing, incoming = defaultdict(lambda: defaultdict(set)), defaultdict(lambda: defaultdict(set))
    for key in before.keys() & after.keys():
        a, b = before[key], after[key]
        if a != "" and b != "":
            outgoing[a][b].add(key)
            incoming[b][a].add(key)
    return {
        "splits": [{"before_net": a, "after_nets": [
                       {"net": b, "shared_endpoints": _endpoints(ends)} for b, ends in sorted(links.items())]}
                   for a, links in sorted(outgoing.items()) if len(links) > 1],
        "merges": [{"after_net": b, "before_nets": [
                       {"net": a, "shared_endpoints": _endpoints(ends)} for a, ends in sorted(links.items())]}
                   for b, links in sorted(incoming.items()) if len(links) > 1],
        "removed_nets": [{"net": a, "endpoints": _endpoints(old[a])} for a in sorted(old.keys()-outgoing.keys())],
        "added_nets": [{"net": b, "endpoints": _endpoints(new[b])} for b in sorted(new.keys()-incoming.keys())],
    }


def _names(old, new):
    right = {frozenset(ends): name for name, ends in new.items()}
    renames, ambiguous = {}, {}
    for a, ends in sorted(old.items()):
        b = right.get(frozenset(ends))
        if b is None or a == b:
            continue
        # Two exact endpoint sets can exchange their displayed labels. With
        # only these exports this does not prove a true reroute or a pure rename.
        # In particular, do not hide the observable assignment changes.
        target_previously_different = b in old and old[b] != ends
        source_now_different = a in new and new[a] != ends
        if target_previously_different or source_now_different:
            ambiguous[a] = b
        else:
            renames[a] = b
    return renames, ambiguous


def _name_record(a, b, old):
    return {"before_net": a, "after_net": b, "endpoints": _endpoints(old[a])}


def compare(before: bytes, after: bytes, *, project_id: str, before_fingerprint: str,
            after_fingerprint: str) -> dict:
    """Compare retained JLCEDA 2.0.0 dual exports against caller-held expectations.

    Fingerprints bind the reported project revisions, not authenticity or
    physical success. Net names are display labels, not persistent net IDs.
    A migrated pin is a stable pin with a changed observed named assignment
    beyond a complete-set rename, not an inferred edit or physical action.
    No files, design data, editor calls or writes are used by this service.
    """
    result = {"status": "UNKNOWN", "partition_status": "UNKNOWN", "scope": "static_dual_net_endpoint_delta",
              "unverified": list(_UNVERIFIED), "write_authorized": False, "issues": []}
    if (type(project_id) is not str or not project_id.strip()
            or any(type(value) is not str or _DIGEST.fullmatch(value) is None
                   for value in (before_fingerprint, after_fingerprint))):
        result["issues"].append({"code": "independent_project_and_fingerprints_required"})
        return result
    captures = {}
    for side, content, expected in (("before", before, before_fingerprint), ("after", after, after_fingerprint)):
        try:
            captures[side] = _netlist(content, project_id, expected)
        except _Unknown as exc:
            result["issues"].append({"side": side, **exc.detail})
    if result["issues"]:
        return result
    old_parts, left, a_source = captures["before"]
    new_parts, right, b_source = captures["after"]
    result.update(project_id=project_id, captures={"before": a_source, "after": b_source})
    if before_fingerprint == after_fingerprint and (left != right or old_parts.keys() != new_parts.keys()
            or any(old_parts[uid].ref != new_parts[uid].ref for uid in old_parts)):
        result["issues"].append({"code": "conflicting_facts_at_one_fingerprint"})
        return result

    old, new = _groups(left), _groups(right)
    renames, ambiguous = _names(old, new)
    disjoint_names = sorted(name for name in old.keys() & new.keys() if not old[name] & new[name])
    out = _group_deltas(old, new, left, right)
    out.update(net_renames=[_name_record(a, b, old) for a, b in renames.items()],
               ambiguous_labels=[_name_record(a, b, old) for a, b in ambiguous.items()],
               same_labels_without_overlap=disjoint_names,
               changed_named_memberships=[{"name": name, "before_endpoints": _endpoints(old[name]),
                                           "after_endpoints": _endpoints(new[name]),
                                           "shared_endpoints": _endpoints(old[name] & new[name])}
                                          for name in sorted(old.keys() & new.keys()) if old[name] != new[name]],
               empty_endpoints={"before": _endpoints({k for k, name in left.items() if name == ""}),
                                "after": _endpoints({k for k, name in right.items() if name == ""})},
               empty_endpoint_changes=[], migrated_pins=[], ambiguous_pin_assignments=[],
               added_endpoints=[_endpoint(k) | {"net": right[k]} for k in sorted(right.keys()-left.keys())],
               removed_endpoints=[_endpoint(k) | {"net": left[k]} for k in sorted(left.keys()-right.keys())],
               added_components=[{"object_id": uid, "ref": new_parts[uid].ref}
                                 for uid in sorted(new_parts.keys()-old_parts.keys())],
               removed_components=[{"object_id": uid, "ref": old_parts[uid].ref}
                                   for uid in sorted(old_parts.keys()-new_parts.keys())],
               reference_changes=[{"object_id": uid, "before": old_parts[uid].ref, "after": new_parts[uid].ref}
                                  for uid in sorted(old_parts.keys() & new_parts.keys())
                                  if old_parts[uid].ref != new_parts[uid].ref])
    for key in sorted(left.keys() & right.keys()):
        a, b = left[key], right[key]
        if a == b or renames.get(a) == b:
            continue
        delta = _endpoint(key) | {"before_net": a, "after_net": b}
        if "" in (a, b):
            out["empty_endpoint_changes"].append(delta)
        elif ambiguous.get(a) == b:
            out["ambiguous_pin_assignments"].append(delta)
        else:
            out["migrated_pins"].append(delta)

    # Endpoint inventory, unnamed states, and the partition are independent
    # of network labels. Same named endpoints are never used as a crosswalk.
    partition_match = (left.keys() == right.keys()
                       and {frozenset(ends) for ends in old.values()} == {frozenset(ends) for ends in new.values()})
    result["partition_status"] = "MATCH" if partition_match else "CHANGED"
    if ambiguous:
        result["issues"].append({"code": "endpoint_sets_keep_competing_old_or_new_labels"})
    if disjoint_names:
        result["issues"].append({"code": "same_name_without_stable_endpoint_overlap", "names": disjoint_names})
    result["status"] = ("UNKNOWN" if ambiguous or disjoint_names else "CHANGED" if not partition_match
                        or out["net_renames"] or out["reference_changes"] or out["added_components"]
                        or out["removed_components"] else "MATCH")
    result["delta"] = out
    return result
