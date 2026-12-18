"""R05b/X03: scoped, read-only footprint change review over admitted versions."""
from dataclasses import dataclass
from hashlib import sha256

from . import adapters, assembly_plan, footprint_audit, identity_history, nets, project
from . import jlc_adapter as jlc


_INVALID = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)
_DOMAINS = {"sch_netlist": "netlist", "pcb_netlist": "netlist", "native_document": "document"}
_MAPPING_GAPS = {"mapping_review_unverified", "mapping_review_withdrawn", "mapping_review_validity_unknown",
                 "mapping_review_inactive", "footprint_review_or_plan_unverified", "mapping_editor_mismatch",
                 "mapping_not_independent_of_delivery", "mapping_not_independent_of_delivery_pair"}
_UNVERIFIED = ("reviewer_and_library_authenticity", "physical_footprint_geometry_and_pin_order",
               "actual_assembly_or_manufacturing", "write_and_release_authority")


@dataclass(frozen=True, repr=False)
class Side:
    """Retained design, assembly intent, actual capture and its delivered receipts."""

    design: dict
    intent: dict
    delivered: bytes
    netlist: bytes
    capture: footprint_audit.Capture
    mapping: dict | None = None
    mapping_review: footprint_audit.MappingReview | None = None


@dataclass(frozen=True, repr=False)
class VersionPin:
    """Independently recorded correspondence to an admitted history revision.

    history_sha256 is the trusted Head digest before, or the independently
    reviewed Revision fingerprint after. The authority holder fixes this link
    alongside the footprint-audit anchors and retained bytes, not from the
    footprint result. Checksums do not authenticate the holder or its sources.
    """

    anchors: footprint_audit.Anchors
    history_sha256: str
    delivery_sha256: str
    pin_inventory_sha256: str


def _unavailable(code):
    return dict(status="UNKNOWN", issues=[code], parts=[])


def _valid(pin):
    return (type(pin) is VersionPin and type(pin.anchors) is footprint_audit.Anchors
            and all(footprint_audit._sha(x) for x in (pin.history_sha256, pin.delivery_sha256,
                                                     pin.pin_inventory_sha256,
                                                     pin.anchors.saved_fingerprint, pin.anchors.plan_sha256,
                                                     pin.anchors.netlist_sha256))
            and all(footprint_audit._text(x) for x in (pin.anchors.project_id, pin.anchors.native_revision)))


def _bound(raw, expected):
    return type(raw) is bytes and bool(raw) and sha256(raw).hexdigest() == expected


def _known_inputs(value, pin):
    """All independently pinned comparison subjects, not a source credential."""
    if not _valid(pin) or type(value) is not Side:
        return set(), set(), None
    anchors = pin.anchors
    hashes = {pin.delivery_sha256, pin.pin_inventory_sha256, anchors.saved_fingerprint, anchors.netlist_sha256}
    labels = set()
    try:
        capture = value.capture
        files = footprint_audit._native_inputs(capture, anchors)
        if capture.pin_inventory.sha256 != pin.pin_inventory_sha256:
            raise ValueError
        # Only the saved manifest independently binds a label to bytes.
        # The pin inventory has an independent byte digest, but its Artifact
        # location is transport metadata and cannot identify a map's source.
        labels.update(files)
        hashes.update(files.values())
        if not _bound(value.netlist, anchors.netlist_sha256):
            raise ValueError
        sch, pcb, export = nets.decode(value.netlist)
        doc = footprint_audit._decode(value.netlist)
        if (not export or type(export["schema"]) is not int or export["schema"] != 1
                or export["editor"] != capture.binding.editor or export["fingerprint"] != anchors.saved_fingerprint
                or any(doc["value"][side]["projectId"] != anchors.project_id for side in ("sch", "pcb"))):
            raise ValueError
        hashes.add(export["sha256"])
    except _INVALID:
        return hashes, labels, None
    return hashes, labels, {"sch_netlist": frozenset(sch), "pcb_netlist": frozenset(pcb)}


def _pair_source(mapping, subjects):
    source = mapping.get("source") if type(mapping) is dict else None
    return type(source) is dict and (
        type(source.get("sha256")) is str and source["sha256"] in subjects[0]
        or type(source.get("reference")) is str and source["reference"] in subjects[1])


def _native_members(capture, anchors, report):
    # Use only the complete flat logical adapter result, independently
    # approved in _known_inputs. Do not mine opaque/partial records for IDs.
    try:
        observed = adapters.read(jlc.StaticJLC(capture.binding, capture.documents, capture.pin_inventory),
                                 capture.entry, jlc.LOGICAL,
                                 project_id=anchors.project_id, revision=anchors.native_revision)
        if (observed.status == "READ" and observed.logical is not None
                and all(not part.instance for part in observed.logical.components)):
            return frozenset(part.native_id for part in observed.logical.components)
        report["native_gaps"] = sorted({gap.reason for gap in observed.gaps})
    except _INVALID:
        pass
    return None


def _corroborated_members(netlists, verified_ids):
    if netlists is None or verified_ids is None:
        return frozenset()
    return netlists["sch_netlist"] & netlists["pcb_netlist"] & verified_ids


def _project_membership(report, netlists, verified_ids):
    """Apply one public membership scope, regardless of the alias policy."""
    # When no domain sets were admitted, preserve the existing source/variant
    # decision (and any R3 version-local contradictions on expected members).
    claims = report.get("extras")
    if claims is None:
        return
    admitted = _corroborated_members(netlists, verified_ids)
    extras, gaps, extra_domains = {}, [], {}
    for domain, candidates in claims.items():
        if candidates is None:
            extras[domain] = None
            gaps.append(domain)
            continue
        candidates = set(candidates)
        confirmed = sorted(candidates & admitted)
        if candidates - admitted:
            # No UID, count, footprint or label from outside the admitted
            # identity projection; a domain gap is not a contradiction.
            gaps.append(domain)
            extras[domain] = confirmed or None
        else:
            extras[domain] = confirmed
        for uid in confirmed:
            extra_domains.setdefault(uid, []).append(domain + "_extra_component")
    report["extras"] = extras
    if gaps:
        report["membership_gaps"] = tuple(sorted(gaps))

    # Ordinary audit rows name planned members only. When this bridge has
    # scoped identity correspondence, do not project a row outside it.
    prior = report["parts"]
    kept = [row for row in prior if verified_ids is None or row["object_id"] in verified_ids]
    plan_gap = len(kept) != len(prior)
    if plan_gap:
        # No proof fingerprint for a broader mapping than the bound plan
        # rows that this consumer can actually acknowledge.
        report.pop("provenance", None)
    kept.extend(dict(object_id=uid, status="DIFFERENT", footprints={}, differences=extra_domains[uid],
                     unknown=[domain + "_footprint_unproved" for domain in _DOMAINS])
                for uid in sorted(extra_domains))
    report["parts"] = kept
    if any(row["status"] == "DIFFERENT" for row in kept):
        report["status"] = "DIFFERENT"
    elif gaps or plan_gap or report["issues"] or any(row["status"] != "MATCH" for row in kept):
        report["status"] = "UNKNOWN"
    else:
        report["status"] = "MATCH"


def _retain_independent_conflicts(report, value, anchors, variant, roles, definitions, netlists, verified_ids):
    """Separate alias-free membership, definition and role facts from map review."""
    if (netlists is None or report["parts"] or not report["issues"]
            or not set(report["issues"]) <= _MAPPING_GAPS):
        return
    try:
        contract = footprint_audit._decode(value.delivered)
        delivery = assembly_plan.resolve(contract, fingerprint=anchors.saved_fingerprint)
        if delivery["variant"] != variant:
            report["status"] = "DIFFERENT"
            report["issues"].append("delivery_variant_mismatch")
            return
        actual_roles = footprint_audit._roles(delivery)
        actual = {p["object_id"]: project.digest(p["footprint"]) for p in contract["parts"]}
    except _INVALID:
        return

    expected = definitions.keys()
    if verified_ids is None:
        # Preserve R3's version-local discrepancies on already expected
        # members, even if the other side's historical link cannot be proved.
        admitted = netlists["sch_netlist"] & netlists["pcb_netlist"] & expected
        native = None
    else:
        admitted = _corroborated_members(netlists, verified_ids) & expected
        native = _native_members(value.capture, anchors, report)
        views = {"delivery": actual.keys(), **netlists, "native_document": native}
        # Private candidate sets, as in the ordinary auditor. The common
        # projection below determines what can be reported from each domain.
        report["extras"] = {domain: None if ids is None else ids - expected for domain, ids in views.items()}
    for uid in sorted(admitted):
        differences = []
        if uid not in actual:
            differences.append("delivery_missing_component")
        else:
            if actual[uid] != definitions[uid]:
                differences.append("delivery_design_footprint_mismatch")
            differences.extend("assembly_" + f + "_mismatch" for f in footprint_audit._ROLE_FIELDS
                               if roles[uid][f] != actual_roles[uid][f])
        if native is not None and uid not in native:
            differences.append("native_document_missing_component")
        if differences:
            report["parts"].append(dict(object_id=uid, status="DIFFERENT", footprints={}, differences=differences,
                                        unknown=[domain + "_footprint_unproved" for domain in _DOMAINS]))
            report["status"] = "DIFFERENT"


def _side(value, pin, now, subjects, netlists, verified_ids):
    if not _valid(pin) or type(value) is not Side:
        return _unavailable("independent_version_binding_required"), {}, {}, None
    if not _bound(value.delivered, pin.delivery_sha256):
        return _unavailable("delivery_version_bytes_unbound"), {}, {}, None
    if (type(value.capture) is not footprint_audit.Capture
            or type(value.capture.pin_inventory) is not adapters.Artifact
            or value.capture.pin_inventory.sha256 != pin.pin_inventory_sha256):
        return _unavailable("pin_inventory_version_unbound"), {}, {}, None
    try:
        # Detach these JSON inputs once. The plan delta uses exactly the
        # independently scoped definitions passed to the real per-side audit.
        design = footprint_audit._decode(project.canonical(value.design).encode())
        intent = footprint_audit._decode(project.canonical(value.intent).encode())
        mapping = (None if value.mapping is None
                   else footprint_audit._decode(project.canonical(value.mapping).encode()))
    except _INVALID:
        return _unavailable("invalid_inputs"), {}, {}, None
    review = value.mapping_review
    blocked = (_pair_source(mapping, subjects) and footprint_audit._approval(review, now) is None)
    # The existing auditor still receives the original mapping request. If it
    # names a comparison subject, withhold approval rather than substituting
    # an "exact" policy or admitting its alias-dependent evidence.
    report = footprint_audit.audit(design, intent, value.delivered, value.netlist, anchors=pin.anchors,
                                   capture=value.capture, mapping=mapping,
                                   mapping_review=None if blocked else review, now=now)
    if blocked and report["issues"] == ["mapping_review_unverified"]:
        report["issues"] = ["mapping_not_independent_of_delivery_pair"]
    try:
        variant, roles = footprint_audit._intent(design, intent)
        if footprint_audit._plan_hash(design, pin.anchors.project_id, variant, roles) != pin.anchors.plan_sha256:
            raise ValueError
        # A planned definition (including same-name pad shape changes) is not
        # a measured library property. Expose only independently scoped digests.
        definitions = {p["object_id"]: project.digest(p["footprint"]) for p in design["parts"]}
    except _INVALID:
        return report, {}, {}, None
    _retain_independent_conflicts(report, value, pin.anchors, variant, roles, definitions, netlists, verified_ids)
    _project_membership(report, netlists, verified_ids)
    return report, definitions, roles, variant


def _lineage(history, expected_parent, candidate, before, after, trusted_migrations):
    if (not _valid(before) or not _valid(after) or type(history) is not identity_history.History
            or type(expected_parent) is not identity_history.Head or type(candidate) is not identity_history.Revision):
        return None, "verified_parent_and_candidate_required"
    if (history.head != expected_parent or candidate.parent != expected_parent
            or type(candidate.generation) is not int or candidate.generation != expected_parent.generation + 1
            or (expected_parent.project_id, expected_parent.version, expected_parent.digest) !=
            (before.anchors.project_id, before.anchors.native_revision, before.history_sha256)
            or candidate.version != after.anchors.native_revision or after.anchors.project_id != expected_parent.project_id):
        return None, "independent_history_version_mismatch"
    try:
        if candidate.fingerprint() != after.history_sha256:
            return None, "independent_candidate_history_mismatch"
        _, evaluated = history.advance(candidate, trusted_migrations=trusted_migrations)
    except _INVALID:
        return None, "history_evidence_invalid"
    if not evaluated["recorded"]:
        return None, "stable_identity_correspondence_unproved"
    # This bridge's actual footprint producer is flat. Never flatten an
    # instance path into another identical UID from a deeper level.
    if any(m["instance"] for m in evaluated["mappings"]):
        return None, "hierarchical_footprint_correspondence_unsupported"
    return evaluated, None


def _summary(report, pin, variant):
    stamped = report.get("provenance", {})
    summary = dict(status=report["status"], native_revision=pin.anchors.native_revision if _valid(pin) else None,
                   variant=variant, issues=tuple(report["issues"]), native_gaps=tuple(report.get("native_gaps", ())),
                   review_sha256=stamped.get("sha256"), extras=report.get("extras", {}),
                   contradictions=tuple(dict(object_id=row["object_id"], differences=tuple(row["differences"]))
                                        for row in report["parts"] if row["status"] == "DIFFERENT"))
    if "membership_gaps" in report:
        summary["membership_gaps"] = report["membership_gaps"]
    return summary


def _observed(row):
    if row is None:
        return dict(status="UNKNOWN", footprints={}, differences=(), unknown=("no_bound_footprint_observation",))
    return {field: tuple(row[field]) if field in ("differences", "unknown") else row[field]
            for field in ("status", "footprints", "differences", "unknown")}


def _alias_changes(a, b):
    # Compare only domain labels actually witnessed and accepted against their
    # own independent mappings; a missing native witness is never an alias.
    if not a or not b or "expected" not in a or "expected" not in b:
        return ()
    return tuple(domain for domain, field in _DOMAINS.items()
                 if a["footprints"].get(domain) == a["expected"][field]
                 and b["footprints"].get(domain) == b["expected"][field]
                 and a["expected"][field] != b["expected"][field])


def _domains(side, evidence):
    if evidence is None:
        return {side + ":footprint_evidence"}
    domains = set()
    for reason in (*evidence["differences"], *evidence["unknown"]):
        match = next((key for key in (*_DOMAINS, "delivery", "assembly") if reason.startswith(key + "_")), None)
        domains.add(side + ":" + (match or "footprint_evidence"))
    return domains


def _part(mapping, sides, rows, display):
    a, b = mapping["native_id"], mapping["after_id"]
    stable = mapping["persistent_id"]
    left, right = sides
    old_row, new_row = rows[0].get(a), rows[1].get(b)
    before_definition, after_definition = left[1].get(a), right[1].get(b)
    before_role, after_role = left[2].get(a), right[2].get(b)
    old, new = _observed(old_row), _observed(new_row)
    scope = _domains("before", old_row) | _domains("after", new_row)
    changes = []
    if before_definition is None or after_definition is None:
        scope.add("design_evidence")
    elif before_definition != after_definition:
        changes.append("design_footprint_changed")
        scope.add("design_footprint")
    aliases = _alias_changes(old_row, new_row) if before_definition and before_definition == after_definition else ()
    if aliases:
        changes.append("reviewed_alias_changed")
    if before_role is not None and after_role is not None and before_role != after_role:
        changes.append("assembly_role_changed")
        scope.add("assembly_intent")
    if stable in display:
        changes.append("designator_changed")
    if a != b:
        changes.append("reviewed_native_identity_migration")
    states = {old["status"], new["status"]}
    status = ("DIFFERENT" if "DIFFERENT" in states else "UNKNOWN" if "UNKNOWN" in states or "design_evidence" in scope
              else "CHANGED" if changes else "MATCH")
    return dict(persistent_id=stable, before_object_id=a, after_object_id=b, status=status,
                changes=tuple(changes), verified_alias_domains=aliases,
                definition_sha256=(before_definition, after_definition), assembly_roles=(before_role, after_role),
                designator_change=display.get(stable), before=old, after=new, review_domains=tuple(sorted(scope)))


def compare(before: Side, after: Side, *, before_pin: VersionPin, after_pin: VersionPin,
            history: identity_history.History, expected_parent: identity_history.Head,
            candidate: identity_history.Revision, trusted_migrations: tuple[identity_history.Migration, ...] = (),
            now: int | None = None) -> dict:
    """Reconcile each version and align only independently reviewed stable IDs.

    Unknown evidence cannot erase an observed contradiction. Neither two equal
    delivery errors nor a design/alias change alone says anything physical.
    A valid lineage is used solely for identity, never to fill the native,
    dual-export or delivery package from its historical summary. Neither
    reviewed mapping can cite any known artifact being compared by this pair.
    If alias review fails, only independently bound membership, definition
    and role facts remain. In every mode, publication of extra members needs
    both admitted netlists and verified correspondence. Extras in a domain
    listed in membership_gaps are confirmed entries only, not a complete list.
    """
    linked, issue = _lineage(history, expected_parent, candidate, before_pin, after_pin, trusted_migrations)
    pairs = linked["mappings"] if linked is not None else ()
    left_ids, right_ids = {m["native_id"] for m in pairs}, {m["after_id"] for m in pairs}
    left_inputs = _known_inputs(before, before_pin)
    right_inputs = _known_inputs(after, after_pin)
    subjects = left_inputs[0] | right_inputs[0], left_inputs[1] | right_inputs[1]
    left = _side(before, before_pin, now, subjects, left_inputs[2], left_ids if linked is not None else None)
    right = _side(after, after_pin, now, subjects, right_inputs[2], right_ids if linked is not None else None)
    versions = {"before": _summary(left[0], before_pin, left[3]), "after": _summary(right[0], after_pin, right[3])}
    result = dict(status="UNKNOWN", scope="adjacent_static_footprint_review", versions=versions,
                  lineage="UNKNOWN", issues=(), parts=(), review_instances=(), variant_change=None,
                  write_authorized=False, unverified=_UNVERIFIED)
    states = {left[0]["status"], right[0]["status"]}
    if "DIFFERENT" in states:
        result["status"] = "DIFFERENT"

    if issue:
        result["issues"] = (issue,)
        return result
    result["lineage"] = "VERIFIED_PARENT_PREVIEW"

    if (left[1].keys() - left_ids or right[1].keys() - right_ids
            or any(part["object_id"] not in ids for report, ids in ((left[0], left_ids), (right[0], right_ids))
                   for part in report["parts"])):
        result["issues"] = ("plan_instances_outside_verified_correspondence",)
        states.add("UNKNOWN")
    display = {d["persistent_id"]: (d["before"], d["after"]) for d in linked["name_changes"] if d["kind"] == "ref"}
    rows = tuple({p["object_id"]: p for p in side[0]["parts"]} for side in (left, right))
    parts = tuple(_part(item, (left, right), rows, display) for item in pairs)
    variant_change = (left[3], right[3]) if all((left[3], right[3])) and left[3] != right[3] else None

    states.update(p["status"] for p in parts)
    result.update(parts=parts, variant_change=variant_change,
                  review_instances=tuple(p["persistent_id"] for p in parts if p["review_domains"]))
    result["status"] = ("DIFFERENT" if "DIFFERENT" in states else "UNKNOWN" if "UNKNOWN" in states
                        else "CHANGED" if "CHANGED" in states or variant_change else "MATCH")
    return result
