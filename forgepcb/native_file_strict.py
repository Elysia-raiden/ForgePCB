"""Bounded requested-domain conclusions from the same fenced offline report."""

from dataclasses import replace


_LIMIT = 4
_STATES = ("MISMATCH", "UNVERIFIED", "MATCH")
_KIND = {"pin": ("pin_net_mismatch", "dual_netlist_pair"),
         "removed": ("schematic_ref_missing_from_pcb", "schematic_netlist"),
         "added": ("pcb_ref_missing_from_schematic", "pcb_netlist"),
         "ref_rename": ("designator_mismatch", "dual_netlist_pair"),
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


def _result(state, issues=(), *, total=None, preferred=None):
    def rank(row):
        severity, *locator = _priority(row)
        return (severity, row is not preferred, *locator)

    ordered = sorted(issues, key=_priority if preferred is None else rank)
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
        first = next((gap for gap in report.gaps if gap.severity == "BLOCKING"), None)
        if first is None:
            first = next((gap for gap in report.gaps if gap.reason in relevant),
                         report.gaps[0] if report.gaps else None)
        slot, location = "native_files", first.location if first else None
        if first and first.reason == "consumer_input_drifted":
            slot, location = first.location, None
        elif first and first.reason in {"retained_identity_drifted", "invalid_or_unavailable_retained_identity"}:
            slot = "identity"
        issue = _issue("UNVERIFIED", first.reason if first else "native_file_observation_unverified",
                       input=slot, file=location, object_id=first.object_id if first else None,
                       next_step=first.next_step if first else "reopen_same_complete_file_set")
        if first is not None:
            issue.update({key: value for key, value in first.record().items()
                          if key in ("severity", "sources", "fields", "conflict_kind", "section_byte_relation",
                                     "device_reference")})
        return _result("UNVERIFIED", (issue,))
    if report.identity_state != "MATCH":
        return _unverified("independent_native_file_identity_unverified", input="identity",
                           next_step="compare_independently_retained_identity")
    for role in consumers.get("unavailable_explicit_inputs", ()):
        if role in {"evidence", "evidence_set", "pcb_netlist", "schematic_netlist"}:
            return _unverified("explicit_independent_input_unavailable", input=role)
    reason = endpoints.get("unresolved_inputs", {}).get("netlists") or dual.get("reason") or endpoints.get("reason")
    if reason in {"consumer_evidence_scope_unverified", "explicit_consumer_evidence_unavailable"}:
        return _unverified(reason, input="evidence", next_step="select_same_cut_evidence")
    result = _unverified(reason or "independent_dual_netlists_missing", input="dual_netlist_pair",
                         next_step="select_same_cut_independent_netlists")
    if reason == "invalid_netlist_original" and dual.get("duplicate_designator_diagnostic") is not None:
        result["issues"][0]["duplicate_designator_diagnostic"] = dual["duplicate_designator_diagnostic"]
    return result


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
        for index, detail in enumerate(sample):
            reference = detail if kind in {"removed", "added"} else (
                detail[1] if kind == "ref_rename" else detail[0] if kind == "pin" else None)
            issue = _issue("MISMATCH", reason, input=role, file=_source_file(dual, role),
                           object_ref=reference, pin=detail[1] if kind == "pin" else None,
                           next_step="compare_two_retained_netlists")
            if kind in {"pin", "net_rename"}:
                issue["pair"] = _pair(dual, *detail[-2:])
                if kind == "pin" and index < len(dual.get("pin_locations", ())):
                    for side, where in dual["pin_locations"][index].items():
                        if issue["pair"][side]["file"] is not None:
                            issue["pair"][side]["location"] = where
            elif kind == "ref_rename":
                # This comparator exposes literal refs from its two inputs,
                # not their native record keys. Do not recover UID by ref.
                issue["pair"] = {side: dict(role=role, file=_label(_source_file(dual, role), 230),
                                            object_id=None, raw=dict(designator=_label(ref)), location=None)
                                 for side, role, ref in (("schematic", "schematic_netlist", detail[0]),
                                                         ("pcb", "pcb_netlist", detail[1]))}
            issues.append(issue)
    if not issues:
        issues.append(_issue("MISMATCH", "retained_netlist_disagreement", input="dual_netlist_pair",
                             next_step="compare_two_retained_netlists"))
    return _result("MISMATCH", issues, total=max(1, total))


def _saved_pcb_nets(report):
    consumers, endpoints = _proof_inputs(report)
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return _missing_pair(report, consumers, endpoints, {})
    lane = consumers.get("saved_pcb_nets")
    if not lane or "reason" in lane:
        reason = (lane or endpoints).get("reason", "pcb_netlist_input_unverified")
        if lane and reason in ("saved_endpoint_literal_unverified", "duplicate_saved_endpoint_key"):
            from .native_files import _relative

            file, line = lane.get("file"), lane.get("line")
            if (_label(file, 230) is not None and _relative(file) and file.lower().endswith(".epcb2")
                    and type(line) is int and line > 0):
                issue = _issue("UNVERIFIED", reason, input="saved_pcb", file=file,
                               next_step="check_saved_board_and_pcb_table")
                issue["line"] = line
                return _result("UNVERIFIED", (issue,))
        return _unverified(reason, input="pcb_netlist", next_step="check_saved_board_and_pcb_table")

    def project(row):
        conflict = row["reason"] == "pcb_pad_net_mismatch"
        issue = _issue("MISMATCH" if conflict else "UNVERIFIED", row["reason"],
                       input="saved_pcb_net_comparison", object_id=row["uid"], pin=row["pin"],
                       next_step="check_saved_board_and_pcb_table")
        if conflict:
            issue.update(comparison=row["comparison"], saved_source=row["saved_source"])
        elif row["reason"] == "saved_endpoint_owner_coverage_missing":
            issue.update(file=row["file"], line=row["line"])
        elif row["reason"] in {"retained_pcb_pin_missing", "saved_pcb_pin_missing"}:
            # Only the admitted opposite-side original on this missing-pin row.
            related = _label(row.get("related_locator"), 230)
            if related is not None:
                issue["related_locator"] = related
        return issue

    return dict(_result(lane["state"], (project(row) for row in lane["issues"])),
                scope=lane["scope"], source=lane["source"], coverage=lane["coverage"])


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
            pair = row.get("comparison")
            slot = "saved_endpoint_comparison" if pair is not None or row.get("locator") else role
            issue = _issue("MISMATCH", row["reason"], input=slot,
                           file=(pair["saved"]["location"] or pair["input"]["file"]) if pair else (
                               row.get("locator") or _source_file(dual, role)),
                           object_id=row["uid"], pin=row.get("number"),
                           next_step="review_native_endpoint_and_retained_netlist")
            if pair is not None:
                issue["comparison"] = pair
            issues.append(issue)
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
        reason = row.get("reason", row.get("code", "pose_comparison_unverified"))
        default_input = "pose_observation" if reason in (
            "independent_pose_observation_missing", "pose_observation_mismatch",
            "pose_observation_shape_or_coverage_unverified", "pose_observation_duplicate_row",
            "pose_observation_extra_row", "pose_observation_netlist_identity_unverified",
            "pose_observation_extra_netlist_identity",
        ) else "pose_reference"
        issues.append(_issue(row_state, reason, input=row.get("input", row.get("source", default_input)),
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
    issues = []
    for row in assembly.get("issues", ()):
        if row["state"] not in {"UNVERIFIED", "MISMATCH"}:
            continue
        issue = _issue(row["state"], row["reason"], input="assembly_intent", file=row.get("locator"),
                       object_id=row.get("uid"), object_ref=row.get("designator"), pin=row.get("number"),
                       next_step=row.get("next_action", "compare_declared_and_saved_component"))
        if (row["reason"] in {"missing_saved_pin", "unexpected_saved_pin"} or
                (row["state"] == "MISMATCH" and row["reason"] == "saved_footprint_name_mismatch")):
            related = _label(row.get("related_locator"), 230)
            if related is not None:
                issue["related_locator"] = related
        issues.append(issue)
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


def _assembly_tables(report):
    scope = dict(scope="retained_timer_export_tables_only",
                 outside_scope=("physical_assembly", "saved_pose_to_position_table", "manufacturing", "release"))
    consumers, endpoints = _proof_inputs(report)
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return dict(scope, **_missing_pair(report, consumers, endpoints, {}))
    shared = _shared_consumer_blocker(consumers)
    if shared is not None:
        return dict(scope, **shared)
    outcome = consumers.get("assembly_tables", {})
    scope["tables"] = _table_coverage(outcome, include_expected=True)
    if outcome.get("state") == "MATCH":
        # This bounded hint is separate from strict issues and the summary.
        reviews = outcome.get("procurement_reviews")
        if reviews and report.observed_fingerprint is not None and outcome.get("fingerprint") == report.observed_fingerprint:
            scope["procurement_reviews"] = reviews
        exclusions = outcome.get("plan_exclusions")
        if (exclusions and report.observed_fingerprint is not None
                and outcome.get("fingerprint") == report.observed_fingerprint):
            scope["plan_exclusions"] = exclusions
        return dict(scope, **_result("MATCH"))
    capture_gaps = outcome.get("capture_input_gaps", {})
    issues = _table_capture_issues(capture_gaps)
    for row in outcome.get("issues", ()):
        if (row["reason"] in {"missing_table", "independent_verification_report_missing"} and
                row.get("input") in capture_gaps):
            continue
        state = row.get("state", "UNVERIFIED")
        if state in ("MISMATCH", "UNVERIFIED"):
            issue = _issue(state, row["reason"], input=row.get("input", row.get("table", "verification_report")),
                           file=row.get("file", row.get("locator")), object_id=row.get("object_id"),
                           object_ref=row.get("object_ref", row.get("designator")),
                           next_step=row.get("next_step", "select_independent_same_cut_table_originals"))
            if type(row.get("line")) is int and row["line"] > 0:
                issue["line"] = row["line"]
            reference = row.get("plan_reference")
            if (reference is not None and row["reason"] in {"missing_part", "unexpected_dnp", "unexpected_hand"}
                    and report.observed_fingerprint is not None and outcome.get("fingerprint") == report.observed_fingerprint
                    and reference.get("input") == "assembly_intent" and reference.get("object_id") == issue["object_id"]
                    and _label(reference.get("file"), 230) is not None):
                issue["plan_reference"] = reference
            issues.append(issue)
    if not issues:
        issues.append(_issue("UNVERIFIED", "missing_report_binding", input="verification_report",
                             next_step="select_independent_same_cut_report_and_digest"))
    return dict(scope, **_result(min((r["state"] for r in issues), key=_STATES.index), issues))


def _table_poses(report):
    scope = dict(scope="retained_saved_pose_to_position_tables", coordinate_frame="native_top",
                 lock_scope="saved_vs_independently_held_observation_only",
                 outside_scope=("physical_assembly", "producer_authenticity", "manufacturing", "release"))
    consumers, endpoints = _proof_inputs(report)
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return dict(scope, **_missing_pair(report, consumers, endpoints, {}))
    shared = _shared_consumer_blocker(consumers)
    if shared is not None:
        return dict(scope, **shared)
    outcome = consumers.get("table_poses", {})
    scope["tables"] = _table_coverage(outcome.get("reconciliation") or {})
    scope["native_status"] = outcome.get("native_status", "UNKNOWN")
    status = _audit_state(outcome.get("status"))
    if status == "MATCH":
        return dict(scope, **_result("MATCH"))
    assets = outcome.get("sources", {})
    capture_gaps = outcome.get("capture_input_gaps", {})
    issues = _table_capture_issues(capture_gaps)
    for row in outcome.get("issues", ()):
        role, reason = row.get("role", "native_files"), row["reason"]
        if role in capture_gaps and reason == "missing_verification_report":
            continue
        state = "MISMATCH" if reason.endswith("_digest_mismatch") or reason in {
            "native_snapshot_fingerprint_mismatch", "native_instance_identity_or_coverage_mismatch",
        } else "UNVERIFIED"
        issues.append(_issue(state, reason, input=role, file=row.get("locator") or assets.get(role),
                             next_step="select_independent_same_cut_position_evidence"))
    seen = set()
    for row in (outcome.get("reconciliation") or {}).get("issues", ()):
        role = row.get("table", "verification_report")
        if row["reason"] == "missing_table" and role in capture_gaps:
            continue
        state = "UNVERIFIED" if row["reason"] in {"missing_table", "missing_table_binding", "missing_report_binding",
                     "unverified_fabrication_report", "invalid_assembly_intent", "invalid_table_input"} else "MISMATCH"
        issue = _issue(state, row["reason"], input=role, file=assets.get(role), object_id=row.get("object_id"),
                       object_ref=row.get("designator"), next_step="select_independent_same_cut_table_originals")
        if row.get("line") is not None:
            issue["line"] = row["line"]
        issues.append(issue)
        seen.add((role, row.get("object_id"), row.get("line"), row["reason"]))
    for item in outcome.get("items", ()):
        for role, check in {"design": item["plan"], **item["tables"]}.items():
            if check["status"] in {"MATCH", "NOT_APPLICABLE"}:
                continue
            reason = check.get("reason", "saved_pose_fields_disagree")
            key = (role, item["object_id"], check.get("line"), reason)
            if key in seen:
                continue
            issue = _issue(_audit_state(check["status"]), reason, input=role, file=assets.get(role),
                           object_id=item["object_id"], object_ref=item["designator"],
                           next_step="compare_same_cut_saved_pose_and_table_row")
            issue["comparison"] = {"saved": {"role": "saved_pcb", "locator": item.get("saved_locator")},
                                   "retained": {"role": role, "file": assets.get(role), "line": check.get("line")},
                                   "fields": check.get("fields", ())}
            if check.get("line") is not None:
                issue["line"] = check["line"]
            issues.append(issue)
    if not issues:
        issues.append(_issue(status, "saved_position_tables_unverified", input="verification_report",
                             next_step="select_independent_same_cut_position_evidence"))
    return dict(scope, **_result(min((r["state"] for r in issues), key=_STATES.index), issues))


def _table_capture_issues(gaps):
    return [_issue("UNVERIFIED", reason, input=role, file=file,
                   next_step="select_distinct_same_cut_table_original")
            for role, (reason, file) in gaps.items()]


def _table_coverage(outcome, *, include_expected=False):
    # Finite fixed-format receipt, no original bytes or unbounded item lists.
    # Only the explicit assembly-tables domain displays the existing bound plan count.
    rows = []
    for row in outcome.get("tables", ()):
        visible = {key: row[key] for key in ("table", "binding", "rows")}
        if include_expected:
            count = row.get("expected")
            if type(count) is int and count >= 0:
                visible["expected"] = count
        rows.append(visible)
    return tuple(rows)


def _audit_state(status):
    return status if status in ("MATCH", "MISMATCH") else "UNVERIFIED"


def _pad_component_identity(items, gaps):
    # A local owner is a saved PCB record key, not a global component UID.
    # Warn once per affected owner outside the strict assignment verdict.
    owners = {}
    for row in items:
        if row.get("uid") is None:
            owners.setdefault(row["owner_id"], dict(owner_id=row["owner_id"],
                                                    component_source=row["component_source"]))
    cause = next((row for row in gaps if row.get("code") == "SAVED_COMPONENT_IDENTITY_UNVERIFIED"), None)
    source = (cause.get("location") or {}) if cause is not None else {}
    detail = None
    if cause is not None:
        detail = _issue("UNVERIFIED", cause["code"], input="saved_pcb", file=source.get("path"),
                        next_step="check_independently_bound_saved_component_identity")
        if type(source.get("line")) is int:
            detail["line"] = source["line"]
    count = len(owners)
    return dict(state="OBSERVED" if items and not count and cause is None else "UNVERIFIED",
                blocking=False, scope="saved_component_identity_separate_from_local_pad_association",
                unverified_owners=count, owners=tuple(owners.values())[:_LIMIT],
                owners_omitted=max(0, count - _LIMIT), source_gap=detail)


def _embedded_pads(report):
    consumers, endpoints = _proof_inputs(report)
    scope = dict(scope="saved_pcb_local_pad_associations",
                 outside_scope=("electrical_connectivity", "drc", "manufacturing", "assembly"))
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return dict(scope, **_missing_pair(report, consumers, endpoints, {}))
    projected = consumers.get("embedded_pads", {})
    local = projected.get("assignments", {})
    status = _audit_state(local.get("state"))
    scope["component_identity"] = _pad_component_identity(local.get("items", ()), projected.get("gaps", ()))
    scope["separate_checks"] = {key: projected.get(key, {}).get("state", "UNVERIFIED")
                               for key in ("board_frame", "rectangular_copper", "thickness", "process")}
    if local.get("items"):
        scope["association_count"] = len(local["items"])
        scope["associations_preview"] = tuple(
            {key: row.get(key) for key in ("owner_id", "uid", "designator", "pin", "local_pad_id",
                                          "footprint", "pcb_pad_net", "native_layer")} |
            {"pcb_source": row["pad_net_source"], "embedded_source": row["pad_source"],
             "component_source": row["component_source"], "footprint_source": row["footprint_source"]}
            for row in local["items"][:_LIMIT])
        scope["associations_omitted"] = max(0, len(local["items"]) - _LIMIT)
    copper = projected.get("rectangular_copper", {})
    if copper.get("items"):
        scope["rectangles_count"] = len(copper["items"])
        scope["rectangles_preview"] = tuple(copper["items"][:_LIMIT])
    notes = sorted((row for row in projected.get("gaps", ()) if row.get("scope") != "assignments"),
                   key=lambda row: row.get("scope") in {"thickness", "process"})
    scope["other_gaps"] = tuple(notes[:_LIMIT])
    scope["other_gaps_omitted"] = max(0, len(notes) - _LIMIT)
    if local.get("state") == "OBSERVED" and local.get("items"):
        return dict(scope, **_result("MATCH"))
    issues = []
    for row in (*local.get("issues", ()),
                *(r for r in projected.get("gaps", ())
                  if r.get("scope") == "assignments" and r.get("blocks_scope", True))):
        location = row.get("location") or {}
        issue = _issue(_audit_state(row.get("state", status)),
                       row.get("code", row.get("reason", "saved_pad_association_unverified")),
                       input="saved_pcb", file=location.get("path", row.get("file")),
                       object_id=row.get("object_id", location.get("object_id")), pin=row.get("pin"),
                       next_step="review_saved_pad_and_embedded_footprint")
        if type(location.get("line")) is int:
            issue["line"] = location["line"]
        if row.get("related"):
            issue["related"] = tuple(row["related"][:_LIMIT])
        issues.append(issue)
    if not issues:
        status = "UNVERIFIED" if status == "MATCH" else status
        issues.append(_issue(status, "saved_pad_associations_unverified", input="saved_pcb",
                             next_step="review_saved_pad_and_embedded_footprint"))
    return dict(scope, **_result(status, issues))


def _recorded_status(raw, issues):
    if any(issue["state"] == "MISMATCH" for issue in issues):
        return "MISMATCH"
    if issues:
        return "UNVERIFIED"
    return "MATCH" if raw in {"MATCH", "OBSERVED"} else "UNVERIFIED"


def _native_checks(report, key, *, outline_details=False):
    consumers, endpoints = _proof_inputs(report)
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        return {}, _missing_pair(report, consumers, endpoints, {})
    if outline_details:
        result = consumers.get("embedded_pads", {}).get("comparisons", {}).get(key, {})
    else:
        result = consumers.get(key, {})
    return result, None


def _bounded_projection(row, *, default_input, next_step):
    location = row.get("location") or {}
    reason = row.get("code") or row.get("reason") or "selected_comparison_unverified"
    issue = _issue(_audit_state(row.get("state")), reason,
                   input=row.get("input", default_input), file=location.get("path", row.get("file")),
                   object_id=row.get("object_id") or row.get("uid"),
                   pin=row.get("pin"), next_step=next_step)
    line = location.get("line", row.get("line"))
    if type(line) is int and line > 0:
        issue["line"] = line
    if row.get("related"):
        issue["related"] = tuple(row["related"][:_LIMIT])
    if row.get("native_object_id") or location.get("object_id"):
        issue["native_object_id"] = _label(row.get("native_object_id") or location["object_id"], 400)
    for name in ("field", "native_layer", "local_pad_id", "owner_id", "comparison", "frame_cause",
                 "minimum_margin_mil", "nearest_edge", "related_locator"):
        if row.get(name) is not None:
            issue[name] = row[name]
    return issue


_FRAME_ACTION = "check_same_cut_saved_and_retained_geometry"


def _frame_dependency(row):
    issue = _bounded_projection(row, default_input="board_frame", next_step=_FRAME_ACTION)
    issue["source_domain"] = "board-frame"
    return issue


def _pad_comparison(report, key):
    raw, blocked = _native_checks(report, key, outline_details=True)
    scope = dict(scope=("retained_independent_rectangular_frame_only" if key == "board_frame"
                       else "saved_supported_axis_aligned_rectangular_pad_copper_only"),
                 outside_scope=("electrical_connectivity", "clearance", "stackup", "process", "manufacturing"))
    if blocked is not None:
        return dict(scope, **blocked)
    issues = [(_frame_dependency(row) if key == "rectangular_copper" and row.get("frame_cause")
               else _bounded_projection(row, default_input=key, next_step=_FRAME_ACTION))
              for row in raw.get("issues", ())]
    status = _recorded_status(raw.get("state"), issues)
    if raw.get("source") is not None:
        scope["independent_outline_source"] = raw["source"]
    if key == "board_frame":
        for field in ("observed_bounds_mil", "expected_size_mil", "observed_size_mil", "location"):
            if raw.get(field) is not None:
                scope[field] = raw[field]
    if raw.get("coverage") is not None:
        scope["coverage"] = raw["coverage"]
    if raw.get("worst_known") is not None:
        scope["worst_known"] = raw["worst_known"]
    if raw.get("items"):
        scope["items_preview"] = tuple(raw["items"][:_LIMIT])
        scope["items_omitted"] = max(0, len(raw["items"]) - _LIMIT)
    if not issues and status != "MATCH":
        issues.append(_issue("UNVERIFIED", "same_cut_selected_geometry_unverified", input=key,
                             next_step="select_same_cut_independent_outline"))
    return dict(scope, **_result(status, issues))


def _board_frame(report):
    return _pad_comparison(report, "board_frame")


def _rectangle_copper(report):
    return _pad_comparison(report, "rectangular_copper")


def _endpoint_pad_crosscheck(report):
    raw, blocked = _native_checks(report, "endpoint_pad_crosscheck")
    scope = dict(scope="same_saved_pcb_endpoint_vs_embedded_pad_assignments",
                 outside_scope=("physical_connectivity", "schematic_netlist", "pad_copper", "manufacturing"))
    if blocked is not None:
        return dict(scope, **blocked)
    issues = [_bounded_projection(row, default_input="saved_pcb",
                                 next_step="review_both_saved_pcb_endpoint_and_embedded_pad_sources")
              for row in raw.get("issues", ())]
    status = _recorded_status(raw.get("state"), issues)
    scope["coverage"] = raw.get("counts", {})
    if raw.get("matched_example") is not None:
        scope["matched_example"] = raw["matched_example"]
    if not issues and status != "MATCH":
        issues.append(_issue("UNVERIFIED", "endpoint_pad_common_coverage_unverified", input="saved_pcb",
                             next_step="select_supported_same_cut_saved_endpoints_and_embedded_pads"))
    return dict(scope, **_result(status, issues))


def _layer_thickness(report):
    raw, blocked = _native_checks(report, "layer_thickness")
    scope = dict(scope="active_copper_and_explicit_saved_physical_records",
                 independent_constraints={"state": "UNVERIFIED",
                                          "reason": "independent_same_version_stackup_specification_missing"},
                 outside_scope=("total_board_thickness", "manufacturing_stackup", "process"))
    if blocked is not None:
        return dict(scope, **blocked)
    scope["thickness_basis"] = raw.get("thickness_basis", dict(
        state="UNVERIFIED", reason="independent_thickness_unit_unverified"))
    allowed = raw.get("independent_constraints", {})
    if allowed.get("state") == "UNVERIFIED":
        scope["independent_constraints"] = allowed
    coverage = raw.get("record_coverage", {})
    items = coverage.get("items", ())
    scope["record_coverage"] = dict(state=coverage.get("state", "UNVERIFIED"), total=len(items),
                                    items=tuple(items[:_LIMIT]), omitted=max(0, len(items) - _LIMIT))
    issues = []
    for row in raw.get("issues", ()):
        issue = _bounded_projection(row, default_input="saved_pcb_stackup",
                                    next_step="review_original_saved_layer_and_thickness_record")
        locator = _label(row.get("locator"), 230)
        if locator is not None:
            issue["locator"] = locator
            file, marker, line = locator.rpartition(":")
            if marker and file and line.isascii() and line.isdigit() and 0 < len(line) < 12 and int(line) > 0:
                issue["file"], issue["line"] = file, int(line)
            elif issue["file"] is None:
                issue["file"] = locator
        issues.append(issue)
    status = _recorded_status(coverage.get("state"), issues)
    if status == "MATCH":
        # Literal coverage cannot establish the physical scale of a saved number.
        status = "UNVERIFIED"
        issues.append(_issue(status, scope["thickness_basis"]["reason"], input="saved_pcb_stackup",
                             next_step="verify_thickness_unit_from_independent_same_version_source"))
    elif not issues:
        issues.append(_issue("UNVERIFIED", "saved_layer_thickness_records_unverified", input="saved_pcb_stackup",
                             next_step="review_original_saved_layer_and_supported_editor"))
    return dict(scope, **_result(status, issues))


def _clearance_inputs(report):
    raw, blocked = _native_checks(report, "clearance_inputs")
    scope = dict(scope="selected_native_pcb_saved_line_via_inputs",
                 clearance_check={"state": "UNVERIFIED", "reason": "independent_same_cut_clearance_rules_missing",
                                  "evaluated": False},
                 outside_scope=("clearance_pass", "electrical_connectivity", "drc", "manufacturing"))
    if blocked is not None:
        return dict(scope, **blocked)
    inputs = raw.get("inputs", {})
    items = inputs.get("items", ())
    scope["input_coverage"] = dict(inputs.get("counts", {}), total=len(items), omitted=max(0, len(items)-_LIMIT))
    scope["input_preview"] = tuple(items[:_LIMIT])
    scope["board_frame"] = raw.get("board_frame", {"state": "UNVERIFIED"})
    issues = [(_frame_dependency(row) if row.get("scope") == "board_frame"
               else _bounded_projection(row, default_input="saved_pcb_copper_input",
                                        next_step="review_bound_outline_and_original_saved_line_or_via"))
              for row in raw.get("gaps", ()) if row.get("scope") != "clearance"]
    status = _recorded_status(inputs.get("state") if items else None, issues)
    if not issues and status != "MATCH":
        issues.append(_issue("UNVERIFIED", "saved_line_via_input_scope_unverified", input="saved_pcb_copper_input",
                             next_step="review_bound_outline_and_original_saved_line_or_via"))
    return dict(scope, **_result(status, issues))


def _saved_clearance(report):
    raw, blocked = _native_checks(report, "saved_clearance")
    scope = dict(scope="supported_saved_two_face_clearance_only",
                 outside_scope=("board_connectivity", "drc", "manufacturing", "whole_board_copper_coverage"),
                 rule_evidence={"state": "UNVERIFIED"},
                 clearance_check={"state": "UNVERIFIED", "evaluated": False})
    if blocked is not None:
        return dict(scope, **blocked)
    rules = raw.get("rule_evidence", {})
    scope["rule_evidence"] = {key: rules[key] for key in
                              ("state", "source", "thresholds_mil", "native_layers") if key in rules} or scope["rule_evidence"]
    scope["clearance_check"] = raw.get("clearance_check", scope["clearance_check"])
    for key in ("coverage", "worst_known", "board_frame"):
        if raw.get(key) is not None:
            scope[key] = raw[key]
    issues = []
    for row in rules.get("issues", ()):
        issues.append(_bounded_projection(row, default_input="clearance_rules",
                                          next_step="select_independently_retained_same_cut_clearance_rules"))
    for row in raw.get("issues", ()):
        if row.get("input") == "board_frame" or row.get("scope") == "board_frame":
            issue = _frame_dependency(row)
            if issue["reason"] == "BOARD_OUTLINE_DIMENSIONS_MISMATCH" and issue["state"] == "MISMATCH":
                sizes = {key: row.get(key) for key in ("observed_size_mil", "expected_size_mil")}
                if all(type(size) in (list, tuple) and len(size) == 2
                       and all(type(axis) is str and axis for axis in size) for size in sizes.values()):
                    issue.update(sizes)
            issues.append(issue)
            continue
        issue = _bounded_projection(row, default_input="saved_clearance",
                                    next_step="review_original_saved_copper_and_applicable_clearance_rule")
        for key in ("objects", "measured_mil", "required_mil", "margin_mil", "margin_sign", "precision", "exact",
                    "actual_mil", "source"):
            if row.get(key) is not None:
                issue[key] = row[key]
        reason = issue["reason"]
        if reason == "THROUGH_VIA_DIMENSION" and row.get("dimension") in ("diameter", "drill"):
            issue["dimension"] = row["dimension"]
        elif reason == "COPPER_BOARD_EDGE" and row.get("edge") in ("left", "bottom", "right", "top"):
            issue["edge"] = row["edge"]
        elif reason == "COPPER_PAIR_SPACING":
            layers = row.get("native_layers")
            if (type(layers) in (list, tuple) and 1 <= len(layers) <= 2
                    and all(type(layer) is int and layer in (1, 2) for layer in layers)
                    and len(set(layers)) == len(layers)):
                issue["native_layers"] = layers
        issues.append(issue)
    evaluated = scope["clearance_check"].get("evaluated") is True
    state = _recorded_status(scope["clearance_check"].get("state") if evaluated else None, issues)
    if not issues and state != "MATCH":
        issues.append(_issue("UNVERIFIED", "supported_saved_clearance_scope_unverified", input="saved_clearance",
                             next_step="review_original_saved_copper_and_applicable_clearance_rule"))
    return dict(scope, **_result(state, issues))


def _saved_copper_path(report):
    raw, blocked = _native_checks(report, "saved_copper_path")
    scope = dict(scope="one_independently_declared_saved_bare_copper_terminal_pair",
                 outside_scope=("clearance", "drc", "assembly", "signal_integrity", "manufacturing"),
                 terminal_evidence={"state": "UNVERIFIED"},
                 copper_path={"state": "UNKNOWN", "evaluated": False})
    if blocked is not None:
        return dict(scope, **blocked)
    terminal = raw.get("terminal_evidence", {})
    scope["terminal_evidence"].update({key: terminal[key] for key in ("state", "source", "terminals") if key in terminal})
    if terminal.get("blocking_saved_sources"):
        scope["terminal_evidence"]["blocking_saved_sources"] = terminal["blocking_saved_sources"]
    scope["copper_path"] = raw.get("copper_path", scope["copper_path"])
    if raw.get("coverage") is not None:
        scope["coverage"] = raw["coverage"]
    for field in ("possible_contacts", "incompatible_contacts"):
        items = raw.get(field, ())
        if items:
            scope[field] = dict(total=len(items), items=tuple(items[:_LIMIT]), omitted=max(0, len(items)-_LIMIT))
    issues = []
    for row in terminal.get("issues", ()):
        step = ("select_same_cut_evidence" if row.get("input") == "evidence"
                else "select_independently_retained_same_cut_copper_terminals")
        issue = _bounded_projection(row, default_input="copper_terminals", next_step=step)
        if row.get("expected_location") is not None:
            issue["expected_location"] = row["expected_location"]
        issues.append(issue)
    preferred = None
    for row in raw.get("issues", ()):
        item = _bounded_projection(row, default_input="saved_copper_path",
                                   next_step="review_saved_copper_sources_and_contact_coverage")
        if row.get("pair_related_frame_line") is True:
            item["pair_related_frame_line"] = True
            preferred = item
        issues.append(item)
    path_state = scope["copper_path"]["state"]
    state = {"CONNECTED": "MATCH", "DISCONNECTED": "MISMATCH"}.get(path_state, "UNVERIFIED")
    if not issues and state != "MATCH":
        issues.append(_issue("UNVERIFIED", "supported_saved_copper_path_scope_unverified", input="saved_copper_path",
                             next_step="review_saved_copper_sources_and_contact_coverage"))
    return dict(scope, **_result(state, issues, preferred=preferred))


def _saved_residual(report):
    raw, blocked = _native_checks(report, "saved_residual")
    scope = dict(scope="same_mode_and_variant_saved_parent_current_residual_review_only",
                 outside_scope=("cleanup", "deletion", "manufacturing", "drc"),
                 custody={"state": "UNVERIFIED"}, residual={"state": "UNKNOWN", "evaluated": False})
    if blocked is not None:
        return dict(scope, **blocked)
    scope["custody"] = raw.get("custody", scope["custody"])
    scope["residual"] = raw.get("residual", scope["residual"]).copy()
    if "candidates" in scope["residual"]:
        rows = scope["residual"]["candidates"]
        preview = []
        for row in rows[:_LIMIT]:
            candidate = row.copy()
            route = candidate.pop("parent_route_to_retired", ())
            candidate["parent_route_to_retired"] = dict(total=len(route), items=tuple(route[:_LIMIT]),
                                                        omitted=max(0, len(route)-_LIMIT))
            preview.append(candidate)
        scope["residual"]["candidates"] = dict(total=len(rows), items=tuple(preview),
                                               omitted=max(0, len(rows)-_LIMIT))
    intent = raw.get("terminal_intent")
    omitted_by_state = {"MISMATCH": 0, "UNVERIFIED": 0}
    if intent is not None:
        view = {key: intent[key] for key in ("state", "source", "scope") if key in intent}
        for cut in ("parent", "current"):
            observed = intent.get(cut)
            if observed is not None:
                view[cut] = dict(state=observed["state"], terminals=len(observed.get("terminals", ())),
                                 line_intents=len(observed.get("line_intents", ())))
                omitted = observed.get("omitted_issues")
                counts = observed.get("omitted_by_state")
                if (type(omitted) is int and omitted > 0 and type(counts) is dict
                        and counts.keys() == omitted_by_state.keys()
                        and all(type(n) is int and n >= 0 for n in counts.values())
                        and sum(counts.values()) == omitted):
                    for severity, count in counts.items():
                        omitted_by_state[severity] += count
        changes = intent.get("changes", ())
        view["changes"] = dict(total=len(changes), items=tuple(changes[:_LIMIT]), omitted=max(0, len(changes)-_LIMIT))
        scope["terminal_intent"] = view
    if "anchor_evidence" in raw:
        proof = raw["anchor_evidence"]
        scope["anchor_evidence"] = {key: proof[key] for key in ("state", "source", "terminals") if key in proof}
    steps = {"evidence": "select_same_cut_evidence",
             "residual_intent": "select_independently_retained_terminal_and_line_intent",
             "copper_terminals": "select_independently_retained_same_cut_copper_terminals",
             "residual_relation": "select_independently_retained_direct_parent_relation",
             "parent_native_files": "select_same_project_retained_parent_originals",
             "parent_identity": "select_independently_retained_parent_identity"}
    issues = []
    for row in raw.get("issues", ()):
        related = row.get("related")
        # The residual intent producer provides one declared terminal identity
        # here, not one related entry for each of its fields.
        if (row.get("input") == "residual_intent" and type(related) is dict
                and related.keys() == {"uid", "pin", "owner_id", "local_pad_id"}):
            row = dict(row, related=(related,))
        issue = _bounded_projection(row, default_input="saved_residual",
                                    next_step=steps.get(row.get("input"), "retain_terminal_intent_and_saved_piece_evidence"))
        for key in ("cause", "cut", "version", "expected_location"):
            if row.get(key) is not None:
                issue[key] = row[key]
        issues.append(issue)
    result = scope["residual"]
    if any(issue["state"] == "MISMATCH" for issue in issues):
        state = "MISMATCH"
    elif (result["state"] in ("OBSERVED", "REVIEW_ONLY") and result["evaluated"] is True
          and result.get("intent_complete") is True and result.get("pieces_complete") is True
          and result.get("main_path") == "CONNECTED"):
        state = "MATCH"  # A completed limited review, never "clean" or permission.
    else:
        state = "UNVERIFIED"
    if not issues and state != "MATCH" and not any(omitted_by_state.values()):
        issues.append(_issue("UNVERIFIED", "saved_residual_evidence_unverified", input="saved_residual"))
    projection = _result(state, issues)
    if any(omitted_by_state.values()):
        for severity, count in omitted_by_state.items():
            projection["by_state"][severity] += count
        projection["total"] = sum(projection["by_state"].values())
        projection["omitted"] = projection["total"] - len(projection["issues"])
    return dict(scope, **projection)


# Later scopes add the actual producer-specific handler here; existing scope
# ordering, failure precedence and compact public projection remain unchanged.
_PAIR_PATHS = ("evidence_path", "schematic_netlist_path", "pcb_netlist_path")
_CHECKS = {"dual-netlist": (_dual_netlist, _PAIR_PATHS),
           "saved-endpoints": (_saved_endpoints, (*_PAIR_PATHS, "pin_inventory_path")),
           "saved-pcb-nets": (_saved_pcb_nets, ("evidence_path", "pcb_netlist_path")),
           "saved-poses": (_saved_poses, ("evidence_path", "pose_observation_path", "pose_reference_path")),
           "assembly": (_assembly, ("evidence_path", "pin_inventory_path", "assembly_intent_path")),
           "assembly-tables": (_assembly_tables, ("evidence_path", "assembly_intent_path",
               "verification_report_path", "bom_path", "positions_path", "assembly_bom_path",
               "assembly_positions_path")),
           "saved-position-tables": (_table_poses, ("evidence_path", "assembly_intent_path", "pose_observation_path",
               "verification_report_path", "bom_path", "positions_path", "assembly_bom_path",
               "assembly_positions_path")),
           "embedded-pads": (_embedded_pads, ("evidence_path", "board_outline_path")),
           "endpoint-pad-crosscheck": (_endpoint_pad_crosscheck, ()),
           "board-frame": (_board_frame, ("evidence_path", "board_outline_path")),
           "rectangular-copper": (_rectangle_copper, ("evidence_path", "board_outline_path")),
           "layer-thickness": (_layer_thickness, ("evidence_path",)),
           "clearance-inputs": (_clearance_inputs, ("evidence_path", "board_outline_path")),
           "saved-clearance": (_saved_clearance, ("evidence_path", "board_outline_path", "clearance_rules_path")),
           "saved-copper-path": (_saved_copper_path, ("evidence_path", "copper_terminals_path")),
           "saved-residual": (_saved_residual, ("evidence_path", "parent_files", "parent_identity_path",
                                                "residual_relation_path", "residual_intent_path", "copper_terminals_path"))}
DOMAINS = tuple(_CHECKS)
_DOMAIN_ORDER = {domain: index for index, domain in enumerate(DOMAINS)}


def _summary_priority(row):
    # Preserve existing severity and locator precedence. Resolve exact ties
    # by stable source scope, then favor its direct report over a dependent
    # report, then the domain registry. Never reorder tied rows within a
    # domain (e.g. the native geometry producer's own worst-item ordering).
    domain = row["domain"]
    source = row.get("source_domain", domain)
    return (*_priority(row), _DOMAIN_ORDER.get(source, len(_DOMAIN_ORDER)),
            source != domain, _DOMAIN_ORDER[domain])


def _selected(required):
    selected = tuple(dict.fromkeys(required))
    if not selected or any(domain not in _CHECKS for domain in selected):
        raise ValueError("unsupported required native file comparison")
    return selected


def inspect(files, *, required, identity_path=None, _keep_check=None,
            diagnose_saved_font=False, diagnose_multipage_pins=False, **evidence_paths):
    """Evaluate only requested domains, retaining the existing exact read fence."""
    from . import native_files

    selected = _selected(required)
    needed = {slot for domain in selected for slot in _CHECKS[domain][1]}
    # Unrelated supplied optional files are neither opened nor fenced in
    # strict mode; an unneeded file must not revoke this domain's proof.
    paths = {key: path for key, path in evidence_paths.items() if key in needed}
    pad_domains = tuple(domain for domain, cli in (("board_frame", "board-frame"),
                                                  ("rectangular_copper", "rectangular-copper")) if cli in selected)
    diagnostic = {"diagnose_saved_font": True} if diagnose_saved_font else {}
    observed = (native_files.inspect(files, **diagnostic) if identity_path is None
                else native_files.inspect_retained(files, identity_path=identity_path, **diagnostic,
                                                   _keep_check=_keep_check,
                                                   diagnose_multipage_pins=diagnose_multipage_pins,
                                                   dual_pin_locations="dual-netlist" in selected,
                                                   saved_pcb_nets="saved-pcb-nets" in selected,
                                                   assembly_tables="assembly-tables" in selected,
                                                   table_poses="saved-position-tables" in selected,
                                                   embedded_pads="embedded-pads" in selected, pad_compare=pad_domains,
                                                   crosscheck_pads="endpoint-pad-crosscheck" in selected,
                                                   layer_thickness="layer-thickness" in selected,
                                                   clearance_inputs="clearance-inputs" in selected,
                                                   saved_clearance="saved-clearance" in selected,
                                                   saved_copper_path="saved-copper-path" in selected,
                                                   saved_residual="saved-residual" in selected, **paths))
    result = record(observed, required=selected)
    if diagnose_multipage_pins:
        from .native_multipage_pins import attach

        attach(result, observed)
    return result


def record(report, *, required):
    """Return a compact structured result using an already fenced service report."""
    selected = _selected(required)
    domains = [dict(domain=domain, **_CHECKS[domain][0](report)) for domain in selected]
    state = min((row["state"] for row in domains), key=_STATES.index)
    visible = sorted((dict(domain=row["domain"], **issue)
                      for row in domains for issue in row["issues"]), key=_summary_priority)
    counts = {kind: sum(row["by_state"][kind] for row in domains) for kind in _STATES}
    summary = dict(total=sum(counts.values()), omitted=sum(row["omitted"] for row in domains),
                   by_state=counts, first=visible[0] if visible else None)
    # Do not serialize or duplicate the full evidence reports in strict mode.
    observation = replace(report, consumers=None).record()
    return dict(strict=dict(state=state, required=selected, domains=domains, summary=summary), **observation)
