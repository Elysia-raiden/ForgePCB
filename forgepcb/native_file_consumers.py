"""Project fixed, explicitly supplied evidence from one captured native file set.

This is a comparison of caller-retained evidence, not issuer authentication.
The exact native file-set reader owns the pre/post observation fence. No
consumer here opens a path, starts a client or grants a write/release action.
"""

from collections import defaultdict, deque
from dataclasses import asdict
from hashlib import sha256
import json
import re

from .adapters import Frame
from .jlc_adapter import Binding
from .nets import unique_object


_FORMAT = "forgepcb.native-files-consumer-evidence/1"
_KEYS = {"format", "project_id", "revision", "native_fingerprint", "editor",
         "frame", "pin_inventory", "netlists", "assembly_intent"}
_POSE_KEYS = {"pose_observation", "pose_reference"}
_TABLE_KEYS = {"verification_report", "board_outline", "clearance_rules", "copper_terminals",
               "residual_relation", "residual_intent"}
_FRAME_KEYS = {"origin_nm", "x_basis", "y_basis", "observed_face"}
_SOURCE_KEYS = {"source_id", "sha256"}
_SHA = re.compile(r"[0-9a-f]{64}")
_ERRORS = (AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError)


def _unverified(reason):
    return {"state": "UNVERIFIED", "reason": reason}


def _source(value):
    if (type(value) is not dict or set(value) != _SOURCE_KEYS
            or type(value["source_id"]) is not str or not value["source_id"].strip()
            or len(value["source_id"]) > 160 or not value["source_id"].isprintable()
            or type(value["sha256"]) is not str or not _SHA.fullmatch(value["sha256"])):
        raise ValueError("expected evidence source and SHA-256 required")
    return value["source_id"], value["sha256"]


def _frame(value):
    if type(value) is not dict or set(value) != _FRAME_KEYS:
        raise ValueError("explicit independently retained native coordinates required")
    return Frame(tuple(value["origin_nm"]), tuple(value["x_basis"]), tuple(value["y_basis"]),
                 value["observed_face"])


def _binding(evidence, hashes, frame):
    return Binding(evidence["project_id"], evidence["revision"], evidence["editor"], hashes, frame)


def project(snapshot, *, native_fingerprint, identity, identity_hashes, raw=None,
            pin_inventory=None, schematic_netlist=None, pcb_netlist=None, assembly_intent=None,
            pose_observation=None, pose_reference=None, verification_report=None, table_loader=None,
            reconcile_tables=False, table_poses=False, saved_pcb_nets=False, dual_pin_locations=False,
            diagnose_multipage_pins=False):
    """Use an externally supplied common scope and optional per-consumer inputs.

    Supplemental originals are (explicit source locator, captured bytes). Names
    inside an evidence record never cause a file read. identity_hashes derive
    from the matched retained native identity record, not from current bytes.
    """
    from .native_file_endpoints import (IndependentNetlists, PinInventoryInput, PinnedAssemblyIntent,
                                        PinnedNetlist, inspect)
    from .native_file_geometry import GeometryEvidence, read_geometry

    if snapshot is None or identity is None:
        reason = "independent_native_file_identity_unverified"
        return {"geometry": _unverified(reason), "endpoints": _unverified(reason)}
    if raw is None:
        return {"geometry": read_geometry(snapshot), "endpoints": inspect(snapshot)}
    try:
        evidence = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)
        if (type(evidence) is not dict or not _KEYS <= evidence.keys() <= _KEYS | _POSE_KEYS | _TABLE_KEYS or evidence["format"] != _FORMAT
                or (evidence["project_id"], evidence["revision"], evidence["native_fingerprint"])
                != (identity.project_id, identity.revision, native_fingerprint)
                or type(evidence["editor"]) is not str or not evidence["editor"].strip()):
            raise ValueError("evidence does not match current external native identity")
        matched = snapshot.matched_identity
        if (matched is None or (matched.project_id, matched.revision, snapshot.observed_fingerprint)
                != (identity.project_id, identity.revision, native_fingerprint)):
            raise ValueError("evidence does not match current captured native identity")
    except _ERRORS:
        reason = "consumer_evidence_scope_unverified"
        return {"geometry": _unverified(reason), "endpoints": _unverified(reason)}

    try:
        frame = _frame(evidence["frame"])
    except _ERRORS:
        frame = None
    if frame is None:
        geometry = _unverified("independent_frame_unverified")
    else:
        binding = _binding(evidence, identity_hashes, frame)
        if pose_observation is None and pose_reference is None and not (_POSE_KEYS & evidence.keys()):
            geometry = read_geometry(snapshot, evidence=GeometryEvidence(binding))
        else:
            from .native_file_pose_inputs import geometry_evidence

            retained, unresolved = geometry_evidence(
                binding, native_fingerprint=native_fingerprint, metadata=evidence,
                pose_observation=pose_observation, pose_reference=pose_reference, parse_source=_source)
            geometry = read_geometry(snapshot, evidence=retained)
            if unresolved:
                geometry["unresolved_inputs"] = unresolved

    pin_input, pin_gap = None, None
    if pin_inventory is not None or evidence["pin_inventory"] is not None:
        try:
            source_id, sha = _source(evidence["pin_inventory"])
            locate, data = pin_inventory
            if frame is None:
                raise ValueError("pin inventory scope requires explicit frame metadata")
            pin_input = PinInventoryInput(source_id, locate, data, sha, evidence["editor"], frame)
        except _ERRORS:
            pin_gap = "pin_inventory_input_unverified"

    net_input, net_gap = None, None
    if schematic_netlist is not None or pcb_netlist is not None or evidence["netlists"] is not None:
        try:
            independent = evidence["netlists"]
            if type(independent) is not dict or set(independent) != {"schematic", "pcb"}:
                raise ValueError("declare two separately retained netlist originals")

            def net(role, entry, asset):
                source_id, sha = _source(entry)
                location, data = asset
                return PinnedNetlist(role, source_id, location, data, sha,
                                     identity.revision, native_fingerprint)

            net_input = IndependentNetlists(net("SCHEMATIC", independent["schematic"], schematic_netlist),
                                            net("PCB", independent["pcb"], pcb_netlist))
        except _ERRORS:
            net_gap = "dual_netlist_input_unverified"

    assembly_input, assembly_gap = None, None
    if assembly_intent is not None or evidence["assembly_intent"] is not None:
        try:
            source_id, sha = _source(evidence["assembly_intent"])
            location, data = assembly_intent
            assembly_input = PinnedAssemblyIntent(source_id, location, data, sha,
                                                   identity.revision, native_fingerprint)
        except _ERRORS:
            assembly_gap = "assembly_intent_input_unverified"

    endpoints = inspect(snapshot, pin_inventory=pin_input, netlists=net_input,
                        assembly_intent=assembly_input, dual_pin_locations=dual_pin_locations)
    errors = {name: code for name, code in (("pin_inventory", pin_gap), ("netlists", net_gap),
                                           ("assembly_intent", assembly_gap)) if code is not None}
    if errors:
        endpoints = dict(endpoints, unresolved_inputs=errors)
    result = {"geometry": geometry, "endpoints": endpoints}
    if diagnose_multipage_pins:
        from . import native_multipage_pins

        result[native_multipage_pins.SLOT] = native_multipage_pins.diagnose(snapshot, net_input)
    if saved_pcb_nets:
        from .native_file_endpoints import compare_saved_pcb_nets

        try:
            declared = evidence["netlists"]
            if type(declared) is not dict or set(declared) != {"schematic", "pcb"}:
                raise ValueError("missing retained netlist declarations")
            sch_id, sch_hash = _source(declared["schematic"])
            pcb_id, pcb_hash = _source(declared["pcb"])
            if sch_id == pcb_id or sch_hash == pcb_hash:
                raise ValueError("shared netlist declaration")
            location, data = pcb_netlist
            source = PinnedNetlist("PCB", pcb_id, location, data, pcb_hash, identity.revision, native_fingerprint)
        except _ERRORS:
            result["saved_pcb_nets"] = _unverified("pcb_netlist_input_unverified")
        else:
            result["saved_pcb_nets"] = compare_saved_pcb_nets(snapshot, source)
    if table_loader is not None:
        from .native_file_assembly_reconcile import (
            PinnedVerificationReport, bound_table_roles, read_reconciliation,
        )

        pinned = None
        unbound_report_location = None
        if verification_report is not None:
            location, data = verification_report
            try:
                source, expected = _source(evidence.get("verification_report"))
            except _ERRORS:
                unbound_report_location = location
                result["assembly_tables"] = {
                    "state": "UNVERIFIED", "issues": ({"state": "UNVERIFIED",
                    "reason": "missing_report_binding", "input": "verification_report", "file": location},),
                }
            else:
                pinned = PinnedVerificationReport(source, location, data, expected, identity.project_id,
                                                  identity.revision, native_fingerprint)
        if reconcile_tables and "assembly_tables" not in result:
            result["assembly_tables"] = read_reconciliation(
                snapshot, assembly_intent=assembly_input, verification_report=pinned,
                tables=table_loader(bound_table_roles(snapshot, pinned)) if assembly_input is not None else ())
        if table_poses:
            result["table_poses"] = _position_tables(snapshot, evidence, pinned, assembly_input,
                                                     pose_observation, table_loader, bound_table_roles,
                                                     unbound_report_location=unbound_report_location)
    return result


def _position_tables(snapshot, evidence, report, design, observation, load_tables, bound_table_roles,
                     *, unbound_report_location=None):
    # The same independent, caller-held source descriptors bind each original.
    # Neither the report, the pose file nor the capture can self-issue these pins.
    report_location = None if report is None else report.location
    sources = {"verification_report": report_location,
               "design": None if design is None else design.location,
               "observations": None if observation is None else observation[0]}
    if report is None or design is None or observation is None:
        missing = tuple(
            {"reason": "missing_report_binding", "role": role, "locator": unbound_report_location}
            if role == "verification_report" and unbound_report_location is not None
            else {"reason": "missing_" + role, "role": role}
            for role, file in sources.items() if file is None)
        return {"status": "UNKNOWN", "issues": missing, "sources": sources}
    try:
        _, observed_sha = _source(evidence.get("pose_observation"))
    except _ERRORS:
        return {"status": "UNKNOWN", "issues": ({"reason": "independent_pose_observation_binding_required",
                                                 "role": "observations"},), "sources": sources}

    from .assembly_pose_audit import Anchor, audit_snapshot

    anchor = Anchor(snapshot.observed_fingerprint, design.expected_sha256, observed_sha,
                    report.expected_sha256)
    captured = (load_tables(bound_table_roles(snapshot, report))
                if sha256(design.data).hexdigest() == anchor.design_sha256 and
                sha256(observation[1]).hexdigest() == anchor.observations_sha256 else ())
    sources.update({item.role: item.location for item in captured})
    result = audit_snapshot(snapshot, design.data, {item.role: item.data for item in captured},
                            report=report.data, observations=observation[1], anchor=anchor, editor=evidence["editor"])
    return dict(result, sources=sources)


def _held_scope(raw, snapshot):
    identity = snapshot.matched_identity
    if raw is None or identity is None:
        raise ValueError("same-cut evidence record required")
    evidence = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)
    if (type(evidence) is not dict or not _KEYS <= evidence.keys() <= _KEYS | _POSE_KEYS | _TABLE_KEYS
            or evidence["format"] != _FORMAT or (evidence["project_id"], evidence["revision"],
                    evidence["native_fingerprint"]) !=
                    (identity.project_id, identity.revision, snapshot.observed_fingerprint)):
        raise ValueError("evidence does not match independently retained version")
    return identity, evidence


def _retained_outline(snapshot, raw, outline):
    from .native_file_pads import PinnedBoardOutline

    retained, blocker = None, None
    if outline is not None:
        location, data = outline
        try:
            identity, evidence = _held_scope(raw, snapshot)
        except _ERRORS:
            blocker = dict(state="UNVERIFIED", code="board_outline_evidence_scope_unverified",
                           input="evidence")
        else:
            try:
                source, wanted = _source(evidence.get("board_outline"))
                retained = PinnedBoardOutline(source, location, data, wanted, identity.revision,
                                              snapshot.observed_fingerprint)
            except _ERRORS:
                blocker = dict(state="UNVERIFIED", code="independent_board_outline_binding_required",
                               input="board_outline", file=location)
    return retained, blocker


def project_embedded_pads(snapshot, *, raw, outline, compare=(), partial_assignments=False):
    from .native_file_pads import inspect

    retained, blocker = _retained_outline(snapshot, raw, outline)
    result = inspect(snapshot, outline=retained, compare=compare, partial_assignments=partial_assignments)
    # Scope errors are not a mismatch in the saved board. Expose the real
    # failing input on either explicitly selected geometry comparison only.
    if blocker is not None:
        for name, row in result.get("comparisons", {}).items():
            if row["state"] == "UNVERIFIED":
                issues = row.get("issues", ())
                if name in ("board_frame", "rectangular_copper") and outline is not None:
                    # An explicitly supplied but rejected outline is not absent.
                    # Keep the precise binding blocker instead of its derived gap.
                    issues = tuple(issue for issue in issues
                                   if not (issue.get("scope") == "board_frame"
                                           and issue.get("code") == "INDEPENDENT_OUTLINE_MISSING"))
                    if name == "rectangular_copper":
                        # Keep the genuine frame dependency and its original
                        # native location; attach only the already-known cause.
                        issues = tuple(dict(issue, frame_cause=blocker["code"])
                                       if (issue.get("code") == "BOUND_BOARD_FRAME_REQUIRED"
                                           and "frame_cause" not in issue)
                                       else issue for issue in issues)
                row["issues"] = (blocker, *issues)
    return result


def project_stackup(snapshot, *, raw):
    from .native_file_geometry import read_stackup

    try:
        _, evidence = _held_scope(raw, snapshot)
        editor = evidence["editor"]
    except _ERRORS:
        result = read_stackup(snapshot)
        if raw is not None:
            issues = result.get("issues", ())
            # The submitted scope was rejected, so the missing verified editor
            # is a consequence, not a second independent original-record gap.
            # Preserve any other native identity or source-record diagnostic.
            if len(issues) == 1 and issues[0].get("code") == "saved_stackup_editor_unverified":
                issues = ()
            result["issues"] = (dict(code="layer_thickness_evidence_scope_unverified", input="evidence"),
                                *issues)
        return result
    return read_stackup(snapshot, editor=editor)


def project_clearance_inputs(snapshot, *, raw, outline):
    from .native_file_clearance import read_clearance_inputs

    retained, blocker = _retained_outline(snapshot, raw, outline)
    result = read_clearance_inputs(snapshot, outline=retained)
    if blocker is not None and result["inputs"]["state"] == "UNVERIFIED":
        gaps = result.get("gaps", ())
        if outline is not None:
            # A supplied outline rejected by the current binding is not absent.
            # Keep its precise dependency blocker and all other observed issues.
            gaps = tuple(gap for gap in gaps
                         if not (gap.get("scope") == "board_frame"
                                 and gap.get("code") == "INDEPENDENT_OUTLINE_MISSING"))
        result["gaps"] = (dict(blocker, scope="board_frame"), *gaps)
    return result


def _competing_originals(evidence):
    for role in ("pin_inventory", "assembly_intent", "pose_observation", "pose_reference",
                 "verification_report", "board_outline"):
        yield evidence.get(role)
    raw = evidence.get("netlists")
    if type(raw) is dict:
        for role in ("schematic", "pcb"):
            yield raw.get(role)


def project_saved_clearance(snapshot, *, raw, outline, rule, rule_gap):
    from .native_file_clearance_rules import PinnedClearanceRules, read_rules

    def rule_stop(reason, *, input="clearance_rules", file=None):
        return dict(rule_evidence=dict(state="UNVERIFIED", issues=(
                    dict(state="UNVERIFIED", code=reason, input=input, file=file),)),
                    clearance_check=dict(state="UNVERIFIED", evaluated=False), issues=())

    if rule_gap is not None:
        return rule_stop(rule_gap[0], file=rule_gap[1])
    pinned = None
    if rule is not None:
        location, data = rule
        try:
            identity, evidence = _held_scope(raw, snapshot)
        except _ERRORS:
            return rule_stop("clearance_rules_evidence_scope_unverified", input="evidence")
        try:
            source, wanted = _source(evidence.get("clearance_rules"))
        except _ERRORS:
            return rule_stop("clearance_rules_independent_binding_required", file=location)
        for descriptor in (*_competing_originals(evidence), evidence.get("copper_terminals")):
            try:
                other_source, other_sha = _source(descriptor)
            except _ERRORS:
                continue
            if source == other_source or wanted == other_sha:
                return rule_stop("clearance_rules_source_not_independent", file=location)
        pinned = PinnedClearanceRules(source, location, data, wanted, identity.project_id,
                                      identity.revision, snapshot.observed_fingerprint)
    thresholds, proof = read_rules(snapshot, supplied=pinned)
    if thresholds is None:
        return dict(rule_evidence=proof, clearance_check=dict(state="UNVERIFIED", evaluated=False), issues=())
    retained, obstacle = _retained_outline(snapshot, raw, outline)
    if obstacle is not None:
        return dict(rule_evidence=proof, clearance_check=dict(state="UNVERIFIED", evaluated=False),
                    issues=(dict(obstacle, input=obstacle.get("input", "board_frame")),))
    from .native_file_clearance_check import check

    result = check(snapshot, outline=retained, thresholds=thresholds)
    evaluated = result.get("evaluated", False)
    return dict(result, rule_evidence=proof,
                clearance_check=dict(state=result["state"] if evaluated else "UNVERIFIED", evaluated=evaluated))


def _pair_frame_line(report, issues, anchors):
    """Find one actual framed-out LINE in either anchor's contact neighborhood."""
    frame = report.get("board_frame", {}).get("source")
    if not frame:
        return None
    graph = defaultdict(list)
    for contact in report.get("contacts", ()):
        if contact["relation"] in ("OVERLAP", "TANGENT"):
            a, b = contact["nodes"]
            graph[a].append(b)
            graph[b].append(a)
    distance = dict.fromkeys(anchors, 0)
    pending = deque(anchors)
    while pending:
        here = pending.popleft()
        for other in graph[here]:
            if other not in distance:
                distance[other] = distance[here] + 1
                pending.append(other)
    lines = [(distance[node["node_id"]], node["source"]) for node in report.get("nodes", ())
             if node["node_id"] in distance and node["source"]["kind"] == "LINE"
             and node["frame_position"] in ("PROJECTION_OUTSIDE", "PROJECTION_NOT_CONTAINED")]
    for _, origin in sorted(lines, key=lambda row: (row[0], row[1]["path"], row[1]["line"], row[1]["object_id"])):
        for index, issue in enumerate(issues):
            if (issue.get("code") in ("SAVED_COPPER_PROJECTION_OUTSIDE_FRAME", "SAVED_COPPER_PROJECTION_NOT_CONTAINED")
                    and issue.get("location") == origin and frame in issue.get("related", ())):
                return index
    return None


def _copper_terminal_admission(snapshot, *, raw, terminal, terminal_gap, evidence_gap=None):
    def stop(code, *, input="copper_terminals", file=None):
        return None, dict(state="UNVERIFIED", issues=(
                    dict(state="UNVERIFIED", code=code, input=input, file=file),))

    if evidence_gap is not None:
        return stop(evidence_gap, input="evidence")
    if terminal_gap is not None:
        return stop(terminal_gap[0], file=terminal_gap[1])
    if terminal is None:
        return stop("independent_copper_terminal_pair_missing")
    location, data = terminal
    try:
        identity, evidence = _held_scope(raw, snapshot)
    except _ERRORS:
        return stop("copper_terminal_evidence_scope_unverified", input="evidence")
    try:
        source, expected = _source(evidence.get("copper_terminals"))
    except _ERRORS:
        return stop("copper_terminal_independent_binding_required", file=location)
    from .native_file_expected_terminals import PinnedExpectedTerminalPair, TerminalSource, read_expected_pair

    competing = []
    for descriptor in (*_competing_originals(evidence), evidence.get("clearance_rules")):
        try:
            other_source, other_sha = _source(descriptor)
        except _ERRORS:
            continue
        competing.append(TerminalSource(other_source, None, other_sha))
    return read_expected_pair(snapshot, supplied=PinnedExpectedTerminalPair(
        source, location, data, expected, identity.project_id, identity.revision,
        snapshot.observed_fingerprint, snapshot.pcb.document_id), competing_sources=tuple(competing))


def project_saved_copper_path(snapshot, *, raw, terminal, terminal_gap, evidence_gap=None):
    """Bind one external terminal pair, then analyze only the same saved bytes."""
    pair, proof = _copper_terminal_admission(snapshot, raw=raw, terminal=terminal, terminal_gap=terminal_gap,
                                              evidence_gap=evidence_gap)
    if pair is None:
        return dict(terminal_evidence=proof, copper_path=dict(state="UNKNOWN", evaluated=False), issues=())

    from .native_file_copper_paths import analyze_pair, capture, pad_node_id

    read = capture(snapshot)
    start, end = pair
    analyzed = analyze_pair(read, start_pad_net_id=start.pad_net_source.object_id,
                            end_pad_net_id=end.pad_net_source.object_id)
    state = analyzed["state"]
    coverage = read.report.get("coverage", {})
    issues = list(analyzed["issues"])
    witness, evaluated = analyzed.get("witness", ()), analyzed.get("evaluated") is True
    if (not evaluated or (state == "CONNECTED" and not witness)
            or (state == "DISCONNECTED" and coverage.get("complete") is not True)):
        state = "UNKNOWN"
    # Report only bounded, actual candidate-contact locations from this pair's
    # traversal. No full graph, no suggestion that a possible contact is a path.
    possible = set((analyzed.get("path") or {}).get("possible_only_edges", ()))
    possible_contacts = tuple(row for row in read.report.get("contacts", ())
                              if row["relation"] == "TANGENT" and row["edge"] in possible)
    if state == "DISCONNECTED":
        issues.append(dict(state="MISMATCH", code="EXPECTED_SAVED_COPPER_PATH_DISCONNECTED",
                           input="saved_copper_path", location=asdict(start.pad_net_source),
                           related=(asdict(end.pad_net_source),)))
    elif state == "UNKNOWN":
        focus = _pair_frame_line(read.report, issues, (pad_node_id(start.pad_net_source.object_id),
                                                      pad_node_id(end.pad_net_source.object_id)))
        if focus is not None:
            issues[focus] = dict(issues[focus], pair_related_frame_line=True)
        issues.append(dict(state="UNVERIFIED", code="SAVED_COPPER_PATH_COVERAGE_OR_CONTACT_UNVERIFIED",
                           input="saved_copper_path", location=asdict(start.pad_net_source),
                           related=(asdict(end.pad_net_source),)))
    result = dict(state=state, evaluated=evaluated)
    if state == "CONNECTED":
        result["witness"] = witness
    return dict(terminal_evidence=proof, copper_path=result, coverage=coverage, issues=issues,
                possible_contacts=possible_contacts, incompatible_contacts=read.report.get("incompatible_contacts", ()))


def read_residual_relation(snapshot, *, raw, relation):
    from .native_file_residual_scope import ScopeGap, read_relation

    if relation is None:
        return None, residual_gap("independent_residual_relation_missing", input="residual_relation")
    location, original = relation
    try:
        _, evidence = _held_scope(raw, snapshot)
    except _ERRORS:
        return None, residual_gap("residual_evidence_scope_unverified", input="evidence")
    try:
        source, expected = _source(evidence.get("residual_relation"))
    except _ERRORS:
        return None, residual_gap("residual_relation_independent_binding_required", input="residual_relation", file=location)
    for descriptor in (*_competing_originals(evidence), evidence.get("clearance_rules"), evidence.get("copper_terminals")):
        try:
            competing_id, competing_sha = _source(descriptor)
        except _ERRORS:
            continue
        if source == competing_id or expected == competing_sha:
            return None, residual_gap("residual_relation_source_not_independent", input="residual_relation", file=location)
    originals = snapshot.entry, *snapshot.pages, snapshot.pcb
    if any(row.sha256 == expected for row in originals) or expected == sha256(raw).hexdigest():
        return None, residual_gap("residual_relation_source_not_independent", input="residual_relation", file=location)
    try:
        return read_relation(snapshot, raw=original, locator=location, source_id=source, expected_sha256=expected), None
    except ScopeGap as exc:
        return None, residual_gap(str(exc), input="residual_relation", file=location)


def residual_gap(code, *, input, file=None, custody=None, cause=None):
    issue = dict(state="UNVERIFIED", code=code, input=input, file=file)
    if cause is not None:
        issue["cause"] = cause
    return dict(custody=custody or {"state": "UNVERIFIED"}, residual=dict(state="UNKNOWN", evaluated=False),
                issues=(issue,))


def _residual_intent(parent, current, *, relation, raw, intent_input):
    from .native_file_expected_terminals import TerminalSource
    from .native_file_residual_intent import PinnedResidualIntent, read_terminal_change

    locator, data = intent_input
    try:
        _, evidence = _held_scope(raw, current)
        source, expected = _source(evidence.get("residual_intent"))
    except _ERRORS:
        return None, dict(state="UNVERIFIED", issues=(dict(state="UNVERIFIED", input="residual_intent",
                      code="residual_intent_independent_binding_required", file=locator),))
    competing = [TerminalSource(relation.source_id, relation.locator, relation.sha256)]
    for descriptor in (*_competing_originals(evidence), evidence.get("clearance_rules"), evidence.get("copper_terminals")):
        try:
            other_source, other_sha = _source(descriptor)
        except _ERRORS:
            continue
        competing.append(TerminalSource(other_source, None, other_sha))
    p, c = relation.parent, relation.current
    return read_terminal_change(parent, current, supplied=PinnedResidualIntent(
        source, locator, data, expected, c.project_id, c.mode, c.variant,
        p.revision, p.native_fingerprint, c.revision, c.native_fingerprint), competing_sources=tuple(competing))


def _retained_residual_anchors(anchors, operands):
    def key(terminal):
        return (terminal.uid, terminal.pin, terminal.owner_id, terminal.local_pad_id,
                terminal.pad_net_source.object_id, terminal.pcb_pad_net)

    for anchor in anchors:
        for roster in (operands.parent, operands.current):
            matching = [row for row in roster if key(row.terminal) == key(anchor)]
            if len(matching) != 1 or matching[0].purpose != "ACTIVE":
                return False
    return True


def project_saved_residual(parent, current, *, relation, raw, anchor_input, anchor_gap, intent_input, intent_gap):
    """Review one proved A/B scope; never issue a physical or write authorization."""
    custody = relation.custody()
    if intent_gap is not None:
        return residual_gap(intent_gap[0], input="residual_intent", file=intent_gap[1], custody=custody)
    if intent_input is None:
        return residual_gap("residual_terminal_and_piece_proof_missing", input="saved_residual", custody=custody)
    operands, intent = _residual_intent(parent, current, relation=relation, raw=raw, intent_input=intent_input)
    issues = list(intent.get("issues", ()))
    for cut in ("parent", "current"):
        issues.extend((intent.get(cut) or {}).get("line_issues", ()))
    result = dict(custody=custody, residual=dict(state="UNKNOWN", evaluated=False), terminal_intent=intent, issues=issues)
    if operands is None:
        return result

    anchors, proof = _copper_terminal_admission(current, raw=raw, terminal=anchor_input, terminal_gap=anchor_gap)
    result["anchor_evidence"] = proof
    issues.extend(proof.get("issues", ()))
    if anchors is None:
        return result
    if not _retained_residual_anchors(anchors, operands):
        issues.append(dict(state="UNVERIFIED", code="RESIDUAL_ACTIVE_ANCHORS_UNVERIFIED", input="copper_terminals"))
        return result

    from .native_file_residual import analyze, selection

    scope = selection(current, anchors=anchors)
    if scope is None:
        issues.append(dict(state="UNVERIFIED", code="RESIDUAL_ANCHOR_PHYSICAL_SCOPE_UNVERIFIED", input="copper_terminals"))
        return result
    native_layer, net_id, anchor_ids = scope
    outcome = analyze(parent, current, operands=operands, native_layer=native_layer, net_id=net_id,
                      anchor_pad_net_ids=anchor_ids)
    issues.extend(outcome["issues"])
    candidates = outcome["candidates"] if outcome["state"] == "OBSERVED" else ()
    state = "REVIEW_ONLY" if candidates else outcome["state"]
    result["residual"] = dict(state=state, evaluated=outcome["evaluated"], main_path=outcome["main_path"],
                              intent_complete=outcome["intent_complete"], pieces_complete=outcome["pieces_complete"],
                              native_layer=native_layer, saved_net_label=net_id, write_authorized=False,
                              release_authorized=False, candidates=candidates)
    return result
