"""Bounded requested-domain conclusions from the same fenced offline report."""

from dataclasses import replace


_LIMIT = 4
_STATES = ("MISMATCH", "UNVERIFIED", "MATCH")
_KIND = {"pin": ("pin_net_mismatch", "dual_netlist_pair"),
         "removed": ("schematic_ref_missing_from_pcb", "schematic_netlist"),
         "added": ("pcb_ref_missing_from_schematic", "pcb_netlist"),
         "ref_rename": ("designator_mismatch", "pcb_netlist"),
         "net_rename": ("net_name_mismatch", "dual_netlist_pair")}


def _label(value, limit=180):
    return value if type(value) is str and 1 <= len(value) <= limit and value.isprintable() else None


def _issue(state, reason, *, input=None, file=None, object_id=None, object_ref=None, pin=None,
           next_step="check_current_independent_evidence"):
    return dict(state=state, reason=reason, input=input, file=_label(file, 230),
                object_id=_label(object_id), object_ref=_label(object_ref), pin=_label(pin),
                next_step=next_step)


def _priority(row):
    return (_STATES.index(row["state"]), row["pin"] is None, row["object_id"] is None,
            row["object_ref"] is None, row["file"] is None)


def _result(state, issues=(), *, total=None):
    ordered = sorted(issues, key=_priority)
    counts = {kind: sum(row["state"] == kind for row in ordered) for kind in _STATES}
    if total is not None:  # Only the dual-netlist's already-capped homogeneous producer.
        counts[state] = total
    count = sum(counts.values())
    visible = ordered[:_LIMIT]
    return dict(state=state, total=count, omitted=count - len(visible), by_state=counts, issues=visible)


def _unverified(reason, **locate):
    return _result("UNVERIFIED", (_issue("UNVERIFIED", reason, **locate),))


def _source_file(dual, source):
    role = {"schematic_netlist": "SCHEMATIC", "pcb_netlist": "PCB"}.get(source)
    if role is not None:
        for row in dual.get("sources", ()):
            if row["role"] == role:
                return row["location"]
    return None


def _pair(dual, schematic, pcb):
    # These are independently retained sides, not a judgment of which side
    # is wrong. Empty string is meaningful; an unknown/oversize value is not.
    return {
        side: {"file": _label(_source_file(dual, role), 230),
               "net": "" if net == "" else _label(net)}
        for side, role, net in (("schematic", "schematic_netlist", schematic), ("pcb", "pcb_netlist", pcb))
    }


def _proof_inputs(report):
    consumers = report.consumers or {}
    return consumers, consumers.get("endpoints", {})


def _missing_pair(report, consumers, endpoints, dual):
    if report.state != "OBSERVED":
        relevant = {"file_set_drifted", "consumer_input_drifted", "retained_identity_drifted",
                    "missing_declared_document", "retained_file_mismatch", "retained_project_name_mismatch",
                    "unexpected_retained_path", "invalid_or_unavailable_retained_identity"}
        first = next((gap for gap in report.gaps if gap.reason in relevant),
                     report.gaps[0] if report.gaps else None)
        slot, location = "native_files", first.location if first else None
        if first and first.reason == "consumer_input_drifted":
            slot, location = first.location, None
        elif first and first.reason in {"retained_identity_drifted", "invalid_or_unavailable_retained_identity"}:
            slot = "identity"
        return _unverified(first.reason if first else "native_file_observation_unverified",
                           input=slot, file=location, object_id=first.object_id if first else None,
                           next_step=first.next_step if first else "reopen_same_complete_file_set")
    if report.identity_state != "MATCH":
        return _unverified("independent_native_file_identity_unverified", input="identity",
                           next_step="compare_independently_retained_identity")
    for role in consumers.get("unavailable_explicit_inputs", ()):
        if role in {"evidence", "evidence_set", "pcb_netlist", "schematic_netlist"}:
            return _unverified("explicit_independent_input_unavailable", input=role)
    reason = endpoints.get("unresolved_inputs", {}).get("netlists") or dual.get("reason") or endpoints.get("reason")
    if reason in {"consumer_evidence_scope_unverified", "explicit_consumer_evidence_unavailable"}:
        return _unverified(reason, input="evidence", next_step="select_same_cut_evidence")
    return _unverified(reason or "independent_dual_netlists_missing", input="dual_netlist_pair",
                       next_step="select_same_cut_independent_netlists")


def _dual_netlist(report):
    consumers, endpoints = _proof_inputs(report)
    dual = endpoints.get("dual_netlist", {})
    if dual.get("state") == "MATCH":
        return _result("MATCH")
    if dual.get("state") != "MISMATCH":
        return _missing_pair(report, consumers, endpoints, dual)

    # The existing comparator reports complete per-kind totals and up to
    # five samples per kind (> our four-row limit). No inference from saved
    # endpoints: this judgment is only about the independently pinned pair.
    comparison = dual["report"]
    total = sum(value for kind, value in comparison["counts"].items() if kind != "property")
    issues = []
    for kind, sample in comparison["sample"].items():
        if kind not in _KIND:
            continue
        reason, role = _KIND[kind]
        for detail in sample:
            reference = detail if kind in {"removed", "added"} else (
                detail[1] if kind == "ref_rename" else detail[0] if kind == "pin" else None)
            issue = _issue("MISMATCH", reason, input=role, file=_source_file(dual, role),
                           object_ref=reference, pin=detail[1] if kind == "pin" else None,
                           next_step="compare_two_retained_netlists")
            if kind in {"pin", "net_rename"}:
                issue["pair"] = _pair(dual, *detail[-2:])
            issues.append(issue)
    if not issues:
        issues.append(_issue("MISMATCH", "retained_netlist_disagreement", input="dual_netlist_pair",
                             next_step="compare_two_retained_netlists"))
    return _result("MISMATCH", issues, total=max(1, total))


def _saved_endpoints(report):
    consumers, endpoints = _proof_inputs(report)
    dual = endpoints.get("dual_netlist", {})
    if dual.get("state") not in {"MATCH", "MISMATCH"}:
        return _missing_pair(report, consumers, endpoints, dual)
    link = dual.get("native_link", {})
    if link.get("state") == "MATCH":
        return _result("MATCH")
    if link.get("state") == "MISMATCH":
        issues = []
        for row in link["issues"]:
            role = "pcb_netlist" if row["role"] == "PCB" else "schematic_netlist"
            issues.append(_issue("MISMATCH", row["reason"], input=role,
                                 file=row.get("locator") or _source_file(dual, role),
                                 object_id=row["uid"], pin=row.get("number"),
                                 next_step="review_native_endpoint_and_retained_netlist"))
        return _result("MISMATCH", issues or (_issue("MISMATCH", "saved_endpoints_disagree",
                                                     input="native_files"),))

    if "pin_inventory" in consumers.get("unavailable_explicit_inputs", ()):
        return _unverified("explicit_independent_input_unavailable", input="pin_inventory")
    unresolved = endpoints.get("unresolved_inputs", {}).get("pin_inventory")
    if unresolved:
        return _unverified(unresolved, input="pin_inventory", next_step="select_same_cut_pin_inventory")
    native = endpoints.get("native_endpoints", {})
    gaps = native.get("gaps", ())
    if gaps:
        return _result("UNVERIFIED", (
            _issue("UNVERIFIED", gap["reason"], input=("pin_inventory" if "pin_inventory" in gap["reason"]
                                                       else "native_files"),
                   file=gap.get("locator"), object_id=gap.get("native_id"),
                   next_step="review_native_endpoint_evidence") for gap in gaps))
    return _unverified(link.get("reason", "native_endpoints_unavailable"), input="native_files",
                       next_step="review_native_endpoint_evidence")


def _shared_consumer_blocker(consumers):
    # Both added domains use the same explicit comparison record. A failure
    # of that record does not imply the individual retained originals are stale.
    reasons = tuple(consumers.get(key, {}).get("reason") for key in ("geometry", "endpoints"))
    for reason in ("consumer_evidence_scope_unverified", "explicit_consumer_evidence_unavailable"):
        if reason in reasons:
            return _unverified(reason, input="evidence", next_step="select_same_cut_evidence")
    return None


def _saved_poses(report):
    consumers, endpoints = _proof_inputs(report)
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return _missing_pair(report, consumers, endpoints, {})
    shared = _shared_consumer_blocker(consumers)
    if shared is not None:
        return shared
    geometry = consumers.get("geometry", {})
    pose = geometry.get("pose_check", {})
    state = pose.get("state")
    if state == "MATCH":
        return _result("MATCH")
    issues = []
    for row in pose.get("issues", ()):
        row_state = row.get("state", "UNVERIFIED")
        if row_state not in ("MISMATCH", "UNVERIFIED"):
            continue
        issues.append(_issue(row_state, row.get("reason", row.get("code", "pose_comparison_unverified")),
                             input=row.get("input", row.get("source", "pose_reference")),
                             file=row.get("locator"),
                             object_id=row.get("object_id", row.get("native_id")),
                             object_ref=row.get("ref"), next_step="compare_same_cut_pose_and_lock"))
    for source, row in geometry.get("unresolved_inputs", {}).items():
        issues.append(_issue("UNVERIFIED", row["reason"], input=source, file=row["locator"],
                             next_step="select_independent_same_cut_pose_source"))
    for role in consumers.get("unavailable_explicit_inputs", ()):
        if role in {"evidence", "evidence_set", "pose_observation", "pose_reference"}:
            issues.append(_issue("UNVERIFIED", "explicit_independent_input_unavailable", input=role))
    if state == "MISMATCH" and not any(row["state"] == "MISMATCH" for row in issues):
        issues.append(_issue("MISMATCH", "saved_pose_disagrees", input="pose_reference",
                             next_step="compare_same_cut_pose_and_lock"))
    if issues:
        return _result("MISMATCH" if any(row["state"] == "MISMATCH" for row in issues) else "UNVERIFIED",
                       issues)
    return _unverified(geometry.get("reason", "independent_pose_and_lock_comparison_unverified"),
                       input="pose_reference", next_step="select_independent_same_cut_pose_source")


def _assembly_compare(report):
    consumers, endpoints = _proof_inputs(report)
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return _missing_pair(report, consumers, endpoints, {})
    shared = _shared_consumer_blocker(consumers)
    if shared is not None:
        return shared
    assembly = endpoints.get("assembly", {}).get("saved_comparison", {})
    state = assembly.get("state")
    if state == "MATCH":
        return _result("MATCH")
    issues = [_issue(row["state"], row["reason"], input="assembly_intent", file=row.get("locator"),
                     object_id=row.get("uid"), object_ref=row.get("designator"), pin=row.get("number"),
                     next_step=row.get("next_action", "compare_declared_and_saved_component"))
              for row in assembly.get("issues", ()) if row["state"] in {"UNVERIFIED", "MISMATCH"}]
    if issues:
        return _result("MISMATCH" if any(row["state"] == "MISMATCH" for row in issues) else "UNVERIFIED",
                       issues)
    reason = (endpoints.get("unresolved_inputs", {}).get("assembly_intent")
              or endpoints.get("reason") or "independent_saved_assembly_comparison_unverified")
    return _unverified(reason, input="assembly_intent", next_step="compare_declared_and_saved_component")


def _assembly(report):
    return dict(scope="declared_vs_saved_component_only",
                outside_scope=("physical_assembly", "bom_cpl_reconciliation", "eda_save", "drc"),
                **_assembly_compare(report))


# Later scopes add the actual producer-specific handler here; existing scope
# ordering, failure precedence and compact public projection remain unchanged.
_PAIR_PATHS = ("evidence_path", "schematic_netlist_path", "pcb_netlist_path")
_CHECKS = {"dual-netlist": (_dual_netlist, _PAIR_PATHS),
           "saved-endpoints": (_saved_endpoints, (*_PAIR_PATHS, "pin_inventory_path")),
           "saved-poses": (_saved_poses, ("evidence_path", "pose_observation_path", "pose_reference_path")),
           "assembly": (_assembly, ("evidence_path", "pin_inventory_path", "assembly_intent_path"))}
DOMAINS = tuple(_CHECKS)


def _selected(required):
    selected = tuple(dict.fromkeys(required))
    if not selected or any(domain not in _CHECKS for domain in selected):
        raise ValueError("unsupported required native file comparison")
    return selected


def inspect(files, *, required, identity_path=None, **evidence_paths):
    """Evaluate only requested domains, retaining the existing exact read fence."""
    from . import native_files

    selected = _selected(required)
    needed = {slot for domain in selected for slot in _CHECKS[domain][1]}
    # Unrelated supplied optional files are neither opened nor fenced in
    # strict mode; an unneeded file must not revoke this domain's proof.
    paths = {key: path for key, path in evidence_paths.items() if key in needed}
    observed = (native_files.inspect(files) if identity_path is None
                else native_files.inspect_retained(files, identity_path=identity_path, **paths))
    return record(observed, required=selected)


def record(report, *, required):
    """Return a compact structured result using an already fenced service report."""
    selected = _selected(required)
    domains = [dict(domain=domain, **_CHECKS[domain][0](report)) for domain in selected]
    state = min((row["state"] for row in domains), key=_STATES.index)
    visible = sorted((dict(domain=row["domain"], **issue)
                      for row in domains for issue in row["issues"]), key=_priority)
    counts = {kind: sum(row["by_state"][kind] for row in domains) for kind in _STATES}
    summary = dict(total=sum(counts.values()), omitted=sum(row["omitted"] for row in domains),
                   by_state=counts, first=visible[0] if visible else None)
    # Do not serialize or duplicate the full evidence reports in strict mode.
    observation = replace(report, consumers=None).record()
    return dict(strict=dict(state=state, required=selected, domains=domains, summary=summary), **observation)
