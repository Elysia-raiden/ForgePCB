"""Read-only comparison of two independently pinned, explicit assembly variants.

Covers the shared native-top coordinate domain on one reviewed PCB lineage,
exact same-domain footprints, and the existing same-face rectangular SMD
PAD_NET projection. No table or release is produced.
"""
from dataclasses import dataclass
from decimal import Decimal, Inexact, localcontext
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import re
import stat

from . import (assembly_plan, build_binding, build_routing, emit, fabrication, native_poses, nets, pcb_preflight,
               pour_evidence, project)


@dataclass(frozen=True)
class Candidate:
    """Caller-authorized saved folder and original UTF-8 contract and export bytes."""

    root: Path
    design: bytes
    observations: bytes


@dataclass(frozen=True)
class Anchors:
    """Expected facts held independently of the Candidate being reviewed.

    The project/canvas lineage and top-view coordinate-domain identity are
    reviewed by the caller. The digests bind bytes/versions, not authenticity
    or physical truth. Two intents may share an original board fingerprint.
    """

    fingerprint: str
    design_sha256: str
    observations_sha256: str
    project_id: str
    pcb_id: str
    frame_scope: str
    variant: str


@dataclass(frozen=True)
class _Owner:
    # Only the existing delivery verifier's ref and stable UID projection.
    ref: str
    uid: str


@dataclass(frozen=True)
class _SavedMaterialBytes:
    raw: bytes

    def read_text(self, *, encoding):
        # Reuse the saved-record parser on the bytes checked against the capture.
        return self.raw.decode(encoding)


class _Gap(ValueError):
    def __init__(self, reason, status="UNKNOWN"):
        self.reason, self.status = reason, status


_ERROR = (KeyError, TypeError, AttributeError, ValueError, OSError, ArithmeticError, RecursionError)
_COORDINATES = {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"}
_LOCAL_MPN = "conflicting_saved_material_declarations"
_CROSS_MPN = "saved_instance_material_cross_domain_mismatch"
_NOT_CHECKED = ("unreported_material_identity", "manufacturing_and_connectivity", "nonrectangular_or_through_pads",
                "copper_outline_and_routing", "editor_authenticity_or_cross_revision_lineage", "table_release")


def _label(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _sha(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _checked(anchors):
    return (type(anchors) is Anchors
            and all(_sha(key) for key in (anchors.fingerprint, anchors.design_sha256, anchors.observations_sha256))
            and all(_label(key) for key in (anchors.project_id, anchors.pcb_id, anchors.frame_scope, anchors.variant)))


def _require(ok, reason, status="UNKNOWN"):
    if not ok:
        raise _Gap(reason, status)


def _nonfinite(value):
    raise ValueError("non-finite JSON")


def _float(value):
    result = float(value)
    if not isfinite(result):
        _nonfinite(value)
    return result


def _json(raw, parse_float):
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=nets.unique_object,
                       parse_constant=_nonfinite, parse_float=parse_float)
    if type(value) is not dict:
        raise ValueError("Object required")
    return value


def _bound(candidate, anchors):
    _require(type(candidate) is Candidate and type(candidate.design) is bytes
             and type(candidate.observations) is bytes, "original_inputs_unavailable")
    _require(sha256(candidate.design).hexdigest() == anchors.design_sha256,
             "design_digest_mismatch", "MISMATCH")
    _require(sha256(candidate.observations).hexdigest() == anchors.observations_sha256,
             "export_digest_mismatch", "MISMATCH")
    try:
        design = _json(candidate.design, _float)
        export = _json(candidate.observations, Decimal)["value"]
        sch, pcb, receipt = nets.decode(candidate.observations)
    except _ERROR:
        raise _Gap("invalid_original_inputs") from None
    _require((design.get("revision"), design.get("variant")) == (anchors.fingerprint, anchors.variant),
             "variant_or_candidate_mismatch", "MISMATCH")
    _require(type(receipt) is dict and type(receipt.get("schema")) is int and receipt["schema"] == 1,
             "unsealed_native_export")
    _require(receipt["fingerprint"] == anchors.fingerprint, "export_candidate_mismatch", "MISMATCH")
    _require(all(export[side]["projectId"] == anchors.project_id for side in ("sch", "pcb")),
             "export_project_mismatch", "MISMATCH")
    try:
        plan = assembly_plan.resolve(design, native={part.ref: uid for uid, part in pcb.items()},
                                     fingerprint=anchors.fingerprint)
        footprints = build_binding.footprints(design, plan["variant"], None, None)
    except _ERROR:
        raise _Gap("invalid_or_unbound_assembly_intent") from None
    _require(nets.check(sch, pcb, limit=0)["connectivity"] == "PASS", "dual_netlist_identity_or_pin_mismatch", "MISMATCH")
    return export, (sch, pcb), plan, footprints, _declared_parts(design, (sch, pcb), footprints)


def _declared_parts(design, netlists, footprints):
    parts = {}
    for part in design["parts"]:
        uid = part["object_id"]
        sides = tuple(side[uid] for side in netlists)
        name = footprints.items[uid].netlist
        value, pins = part.get("value"), part.get("pins")
        _require(type(value) is str and type(pins) is dict, "incomplete_value_or_pin_declaration")
        _require(all(side.pins == pins and side.attrs["Footprint"] == name and side.attrs["Value"] == value
                     for side in sides), "design_netlist_part_or_pin_mismatch", "MISMATCH")
        mpn_a, mpn_b = (side.attrs["Manufacturer Part"] for side in sides)
        _require(all(value in (None, "") or _label(value) for value in (mpn_a, mpn_b)),
                 "unsupported_material_declaration")
        _require(not (mpn_a and mpn_b) or mpn_a == mpn_b, "dual_netlist_material_mismatch", "MISMATCH")
        footprint = {key: value for key, value in part["footprint"].items() if key != "pads"}
        parts[uid] = (value, (mpn_a if mpn_a and mpn_b else None), pins, footprint, build_routing._local_pads(part))
    return parts


def _check_instance_material(root, files, netlists):
    # Only actual instance declarations and material IDs in their bound
    # DEVICE matter. Library display/default Value and names are not identity.
    field_mpn = "Manufacturer Part"
    cleared_material = {"Value": set(), field_mpn: set()}
    direct = {"SCH_PAGE": {}, "PCB": {}}
    local_conflicts = {"SCH_PAGE": {}, "PCB": {}}
    matched = {"SCH_PAGE": set(), "PCB": set()}
    scopes = {".esch2": ("SCH_PAGE", netlists[0]), ".epcb2": ("PCB", netlists[1])}
    for key in files:
        scope = scopes.get(Path(key).suffix.lower())
        if scope is None:
            continue
        domain, parts = scope
        by_ref = {p.ref: (uid, p) for uid, p in parts.items()}
        raw = native_poses._saved_bytes(root, files, key)
        docs = emit.sections(_SavedMaterialBytes(raw), domain, saved=True)
        offset = 0
        for page in docs:
            if page[0][1]["docType"] == domain:
                break
            offset += len(page)
        instances, external_mpn = {}, {}
        for line, (head, body) in enumerate(page, offset + 1):
            if head["type"] == "COMPONENT":
                _require(head["id"] not in instances, "saved_delivery_or_pad_evidence_unverified")
                instances[head["id"]] = (line, body["attrs"])
            elif head["type"] == "ATTR" and body and body.get("key") == field_mpn and body.get("parentId"):
                external_mpn[body["parentId"]] = (line, head["id"])
        devices = {doc[0][1]["uuid"]: doc for doc in docs if doc[0][1]["docType"] == "DEVICE"}
        for owner, attrs in emit.properties(page).items():
            if "Designator" not in attrs:
                continue
            line, native = instances[owner]
            uid, part = by_ref[attrs["Designator"]["value"]]
            # Keep the delivery binding on this exact read. A display ref is
            # only a locator; the original instance must have the same UID.
            saved_uid = attrs["Unique ID"]["value"] if domain == "SCH_PAGE" else native["Unique ID"]
            _require(uid not in matched[domain] and saved_uid == uid
                     and ("Unique ID" not in attrs or attrs["Unique ID"]["value"] == uid)
                     and ("Unique ID" not in native or native["Unique ID"] == uid),
                     "saved_delivery_or_pad_evidence_unverified")
            matched[domain].add(uid)
            observed = part.attrs
            library, = (body["attributes"] for head, body in devices[attrs["Device"]["value"]]
                        if head["type"] == "META")
            inline = native.get(field_mpn)
            outer = attrs.get(field_mpn, {}).get("value")
            own = dict(domain=domain, path=key, instance_id=owner)
            for field in ("Value", field_mpn):
                claims = [native[field]] if field in native else []
                if field in attrs:
                    claims.append(attrs[field]["value"])
                if field == field_mpn and field in library:
                    claims.append(library[field])
                _require(all(value is None or type(value) is str for value in claims),
                         "unsupported_saved_material_declaration")
                concrete = {value for value in claims if value not in (None, "")}
                if len(concrete) > 1:
                    # Keep the old hard guard for Value, inappropriate or
                    # library-only claims, and any concrete export for this UID.
                    # The supported case is exactly two direct literal values.
                    _require(field == field_mpn and _label(inline) and _label(outer) and inline != outer
                             and concrete == {inline, outer}
                             and all(side[uid].attrs[field_mpn] in (None, "") for side in netlists), _LOCAL_MPN)
                    attr_line, attr_id = external_mpn[owner]
                    local_conflicts[domain][uid] = (
                        dict(own, line=line, record_id=owner, source="inline_component",
                             field_path="attrs." + field_mpn, value=inline),
                        dict(own, line=attr_line, record_id=attr_id, source="instance_attr",
                             field_path="value", value=outer),
                    )
                    cleared_material[field_mpn].add(uid)
                    continue
                expected = observed[field]
                # Value has already matched the independent design as an
                # exact string, including "". Only the optional MPN can be
                # unspecified on export.
                if concrete and (field == "Value" or expected not in (None, "")):
                    _require(concrete == {expected}, "saved_material_vs_export_mismatch", "MISMATCH")
                if claims and not concrete:
                    # A present blank is not a legacy omitted field. Only a
                    # concrete same-domain source for this field can resolve
                    # it; neither the export nor a library default Value can.
                    cleared_material[field].add(uid)
            # The same-domain guards above already assert that concrete
            # declarations agree. The comparison uses only a direct source,
            # never a library default or a value backfilled from the export.
            if uid in local_conflicts[domain]:
                continue
            if _label(inline):
                location = dict(line=line, record_id=owner, source="inline_component",
                                field_path="attrs." + field_mpn, value=inline)
            elif _label(outer):
                attr_line, attr_id = external_mpn[owner]
                location = dict(line=attr_line, record_id=attr_id, source="instance_attr",
                                field_path="value", value=outer)
            else:
                continue
            direct[domain][uid] = dict(own, **location)
    _require(matched["SCH_PAGE"] == netlists[0].keys() and matched["PCB"] == netlists[1].keys(),
             "saved_delivery_or_pad_evidence_unverified")
    local = tuple({"reason": _LOCAL_MPN, "object_id": uid, "field": field_mpn, "sources": rows[uid]}
                  for rows in local_conflicts.values() for uid in sorted(rows))
    sch, pcb = direct["SCH_PAGE"], direct["PCB"]
    cross = tuple({"reason": _CROSS_MPN, "object_id": uid, "field": field_mpn, "sources": (sch[uid], pcb[uid])}
                  for uid in sorted(sch.keys() & pcb.keys()) if sch[uid]["value"] != pcb[uid]["value"])
    return cleared_material, local + cross


def _native_material(candidate, anchors, netlists, plan, footprints):
    root = Path(candidate.root)
    _require(root.is_dir() and not root.is_symlink(), "saved_candidate_unavailable")
    files = project.snapshot(root)
    _require(project.digest(files) == anchors.fingerprint, "saved_candidate_mismatch", "MISMATCH")
    project.validate(root, files)
    entry, = (key for key in files if key.lower().endswith(".eprj3"))
    saved_board, = (key for key in files if key.lower().endswith(".epcb2"))
    manifest = native_poses._object(native_poses._saved_bytes(root, files, entry))
    pcbs = manifest["profile"]["pcbs"]
    _require(type(pcbs) in (dict, list), "invalid_board_identity_evidence")
    pcb_id, = pcbs
    _require(pcb_id == anchors.pcb_id, "saved_board_identity_mismatch", "MISMATCH")
    indexed = {item["designator"]: _Owner(item["designator"], item["object_id"]) for item in plan["items"]}
    build_binding.verify_delivery(root, indexed, footprints)
    cleared_material, conflicts = _check_instance_material(root, files, netlists)
    return files, saved_board, cleared_material, conflicts


def _capture(candidate, anchors, bound, original):
    export, netlists, plan, _, parts = bound
    files, saved_board, cleared_material, _ = original
    root = Path(candidate.root)
    try:
        fabrication._verify_saved_assembly(root, files, root / saved_board, export, plan, *netlists)
    except _ERROR:
        raise _Gap("saved_pose_or_intent_unverified") from None
    raw = native_poses._saved_bytes(root, files, saved_board)
    records = native_poses._read_saved(raw, anchors.pcb_id).project(poses=False)
    poses = {uid: pose for uid, pose in native_poses._saved(records).values()}
    pads = pour_evidence._native_pads(records, raw, netlists)
    items = {item["object_id"]: item for item in plan["items"]}
    with localcontext() as ctx:
        ctx.prec = 48
        ctx.traps[Inexact] = True
        for uid, (_, _, pins, _, local) in parts.items():
            x, y, angle, layer, _ = poses[uid]
            component = {"x": x, "y": y, "angle": Decimal(angle) / 1000}
            for pin, shape in local.items():
                expected = (pins[pin], layer, *build_routing._placed(component, shape))
                _require(pads.get((uid, pin)) == expected, "saved_pad_vs_independent_design_mismatch", "MISMATCH")
    _require(project.snapshot(Path(candidate.root)) == files, "original_changed_during_read")
    return items, parts, poses, pads, cleared_material


def _closing_stamps(root, files):
    # Project enumeration remains the authority for the admitted file set.
    # These are path-to-path stamps, not cross-source fstat comparisons.
    reason = "original_changed_during_read"
    info = root.lstat()
    _require(stat.S_ISDIR(info.st_mode) and not pcb_preflight._is_link(info) and info.st_ino, reason)
    identity = pcb_preflight._ident(info)
    stamped = {}
    for path in project.native_files(root):
        name = path.relative_to(root).as_posix()
        _require(name in files, reason)
        info = path.lstat()
        _require(stat.S_ISREG(info.st_mode) and not pcb_preflight._is_link(info) and info.st_ino, reason)
        stamped[name] = (pcb_preflight._ident(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    _require(stamped.keys() == files.keys(), reason)
    return identity, stamped


def _changed_original(inspected, *, located):
    initial = {}
    if located:
        for side, candidate, files, _ in inspected:
            try:
                initial[side] = _closing_stamps(Path(candidate.root), files)
            except _ERROR:
                return side
    for side, candidate, files, _ in inspected:
        try:
            unchanged = project.snapshot(Path(candidate.root)) == files
        except _ERROR:
            unchanged = False
        if not unchanged:
            return side
    # A peer's payload read can overlap a resave of the first root. Only
    # release locators after both payload reads and one shared stamp census.
    # This does not lock the workspace or guard writes after observation.
    if located:
        for side, candidate, files, _ in reversed(inspected):
            try:
                unchanged = _closing_stamps(Path(candidate.root), files) == initial[side]
            except _ERROR:
                unchanged = False
            if not unchanged:
                return side
    return None


def _mil(value):
    # Canonical reported decimal string; equality is on the exact saved
    # values, never on formatted coordinates or rounded tolerances.
    text = str(value)
    if not value:
        return "0"
    mantissa, sep, exponent = text.partition("E")
    return (mantissa.rstrip("0").rstrip(".") if "." in mantissa else mantissa) + sep + exponent


def _pose(pose):
    x, y, angle, layer, locked = pose
    return {"x_mil": _mil(x), "y_mil": _mil(y), "rotation_mdeg": angle, "layer": {1: "T", 2: "B"}[layer],
            "locked": locked}


def _pad(pad):
    if pad is None:
        return None
    _, layer, x, y, w, h = pad
    return {"layer": {1: "T", 2: "B"}[layer], "center_mil": (_mil(x), _mil(y)),
            "size_mil": (_mil(w), _mil(h))}


def _pair(before, after):
    return {"before": before, "after": after}


def _state(item):
    return {key: item[key] for key in ("state", "installation")}


def _changes(before, after):
    old_items, old_parts, old_poses, old_pads, old_cleared = before
    new_items, new_parts, new_poses, new_pads, new_cleared = after
    cleared_value = old_cleared["Value"] | new_cleared["Value"]
    cleared_mpn = old_cleared["Manufacturer Part"] | new_cleared["Manufacturer Part"]
    changes, engineering, material_unknown = [], [], []
    for uid in sorted(old_items.keys() | new_items.keys()):
        if uid not in old_items or uid not in new_items:
            engineering.append({"object_id": uid, "kind": "component_added" if uid in new_items else "component_removed"})
            continue
        old, new = old_items[uid], new_items[uid]
        a_value, a_material, a_pins, a_footprint, a_local = old_parts[uid]
        b_value, b_material, b_pins, b_footprint, b_local = new_parts[uid]
        value_known = uid not in cleared_value
        mpn_known = a_material is not None and b_material is not None and uid not in cleared_mpn
        if not (value_known and mpn_known):
            material_unknown.append(uid)
        for kind, distinct in (
            ("value_changed", value_known and a_value != b_value),
            ("manufacturer_part_changed", mpn_known and a_material != b_material),
            ("footprint_definition_changed", a_footprint != b_footprint),
        ):
            if distinct:
                engineering.append({"object_id": uid, "kind": kind})
        pins = sorted(a_pins.keys() | b_pins.keys())
        for kind, keys in (
            ("pin_declaration_changed", [pin for pin in pins if a_pins.get(pin) != b_pins.get(pin)]),
            ("local_pad_definition_changed", [pin for pin in pins if a_local.get(pin) != b_local.get(pin)]),
        ):
            if keys:
                engineering.append({"object_id": uid, "kind": kind, "pins": tuple(keys)})
        row = {"object_id": uid}
        if old["designator"] != new["designator"]:
            row["designator"] = _pair(old["designator"], new["designator"])
        if _state(old) != _state(new):
            row["assembly"] = _pair(_state(old), _state(new))
        if old_poses[uid] != new_poses[uid]:
            row["pose"] = _pair(_pose(old_poses[uid]), _pose(new_poses[uid]))
        pad_delta = []
        for pin in pins:
            key = uid, pin
            left, right = old_pads.get(key), new_pads.get(key)
            if left is None or right is None or left[1:] != right[1:]:
                pad_delta.append({"pin": pin, **_pair(_pad(left), _pad(right))})
        if pad_delta:
            row["physical_pads"] = tuple(pad_delta)
        if len(row) > 1:
            changes.append(row)
    return tuple(changes), tuple(engineering), tuple(material_unknown)


def compare(before: Candidate, after: Candidate, *, before_anchors: Anchors | None,
            after_anchors: Anchors | None) -> dict:
    """Review old and new without granting access or producing assembly files.

    The caller must authorize and serialize reads of both supplied folders.
    Evidence must be pinned separately for each historic/current intent even
    when the native project bytes match. No label is used to match across UIDs.
    MISMATCH means directly conflicting bindings; UNKNOWN includes missing or
    unsupported evidence, and may coexist with independently admitted changes.
    Omitted optional native MPN/Value fields permit the legacy export-level
    comparison only. An explicit unresolved native clear does not get that
    fallback and places the affected UID in material_unknown, independently
    of its assembly, pose and pad changes. Different explicit saved SCH and
    PCB MPNs on one admitted UID/candidate are reported without selecting a
    material or converting that conflict into a replacement between variants.
    A rejected same-domain MPN never makes the pair table-comparable, even
    if other, separately qualified assembly or geometry facts are available.
    """
    report = dict(status="UNKNOWN", scope="assembly_variant_delta", coordinates=None, changes=(),
                  engineering_changes=(), material_unknown=(), issues=(), authorizes_manufacturing=False,
                  unverified=_NOT_CHECKED)
    if not _checked(before_anchors) or not _checked(after_anchors):
        return report | {"issues": ({"reason": "independent_version_anchors_unavailable"},)}
    left = before_anchors.project_id, before_anchors.pcb_id, before_anchors.frame_scope
    right = after_anchors.project_id, after_anchors.pcb_id, after_anchors.frame_scope
    if left != right:
        return report | {"status": "MISMATCH", "issues": ({"reason": "different_board_or_frame_scope"},)}
    versions = (("before", before, before_anchors), ("after", after, after_anchors))
    bound, captured = [], []
    for side, candidate, anchors in versions:
        try:
            bound.append(_bound(candidate, anchors))
        except _Gap as issue:
            return report | {"status": issue.status, "issues": ({"side": side, "reason": issue.reason},)}
        except _ERROR:
            return report | {"issues": ({"side": side, "reason": "incomplete_declared_part_evidence"},)}
    inspected, failure = [], None
    for (side, candidate, anchors), package in zip(versions, bound, strict=True):
        _, netlists, plan, footprints, _ = package
        try:
            original = _native_material(candidate, anchors, netlists, plan, footprints)
        except _Gap as issue:
            return report | (failure or {"status": issue.status, "issues": ({"side": side, "reason": issue.reason},)})
        except _ERROR:
            return report | (failure or {"issues": ({"side": side, "reason": "saved_delivery_or_pad_evidence_unverified"},)})
        files, _, _, local_issues = original
        inspected.append((side, candidate, files, local_issues))
        try:
            captured.append(_capture(candidate, anchors, package, original))
        except _Gap as issue:
            failure = failure or {"status": issue.status, "issues": ({"side": side, "reason": issue.reason},)}
            if issue.reason == "original_changed_during_read":
                return report | failure
        except _ERROR:
            failure = failure or {"status": "UNKNOWN",
                                  "issues": ({"side": side, "reason": "saved_delivery_or_pad_evidence_unverified"},)}
        # A layout failure stops comparison, not observation of the other
        # already bound candidate. Keep its material and closing gates, and
        # retain the first blocker for the whole report.
    issues = tuple({"side": side, **issue} for side, _, _, local_issues in inspected for issue in local_issues)
    if failure and not issues:
        return report | failure
    # A layout failure carries the old reason first, never comparative
    # changes; independently verified material notes still need their own
    # closing read. Any moving source withholds the notes on both sides.
    changed = _changed_original(inspected, located=bool(issues))
    if changed is not None:
        return report | (failure or {"issues": ({"side": changed, "reason": "original_changed_during_read"},)})
    cross = any(issue["reason"] == _CROSS_MPN for issue in issues)
    if failure:
        blocker, = failure["issues"]
        retained = {**blocker, "status": failure["status"]}
        return report | {"status": "MISMATCH" if cross else failure["status"], "issues": (retained, *issues)}
    changes, engineering, material_unknown = _changes(*captured)
    local = any(issue["reason"] == _LOCAL_MPN for issue in issues)
    status = ("MISMATCH" if cross else "UNKNOWN" if local else "ENGINEERING_CHANGE" if engineering else
              "UNKNOWN" if material_unknown else
              "CHANGED" if any(set(row) - {"object_id", "designator"} for row in changes) else "MATCH")
    return report | dict(status=status, before={"fingerprint": before_anchors.fingerprint,
                                               "variant": before_anchors.variant},
                         after={"fingerprint": after_anchors.fingerprint, "variant": after_anchors.variant},
                         coordinates=None if local else dict(_COORDINATES), changes=changes, engineering_changes=engineering,
                         material_unknown=material_unknown, issues=issues)
