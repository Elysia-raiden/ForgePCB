"""Optional physical-pin identity diagnosis over already captured originals."""
from collections import defaultdict
import json

from . import board, jlc_adapter as jlc, native_poses, nets
from . import native_file_endpoints as endpoints
from .multipage_pin_pairing import Instance, InstanceKey, Issue, Pin, Relation, pair_pins
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


SLOT = "multipage_pin_diagnostic"
_SCOPE = "explicit_three_role_physical_pin_identity_only"
_MAX_PREVIEW = 4


def unverified(reason, **detail):
    return dict(scope=_SCOPE, state="UNVERIFIED", reason=reason, **detail)


def attach(output, report):
    """View an opt-in result only after the captured-input fence has held."""
    if report.state != "OBSERVED" or report.identity_state != "MATCH":
        diagnostic = unverified("independent_native_file_identity_unverified")
    else:
        diagnostic = (report.consumers or {}).get(SLOT) or unverified("independent_dual_netlists_missing")
    if "consumers" in output:
        output["consumers"].pop(SLOT, None)
    output[SLOT] = diagnostic

def _text(value):
    if (type(value) is not str or not 1 <= len(value) <= 180 or
            not value.isprintable() or value.strip() != value):
        raise ValueError("unsupported identity literal")
    return value


def _table(source, identity):
    raw = json.loads(source.data, object_pairs_hook=nets.unique_object)
    if raw["projectId"] != identity.project_id or raw["version"] != "2.0.0":
        raise ValueError("netlist scope")
    parts = {}
    for raw_key, part in raw["components"].items():
        key = _text(raw_key)
        meta = part["props"]
        uid, ref, channel = (_text(meta[k]) for k in ("Unique ID", "Designator", "Channel ID"))
        if uid in parts:
            raise ValueError("ambiguous UID")
        pin_map = part["pinInfoMap"]
        if type(pin_map) is not dict or not pin_map:
            raise ValueError("missing pin records")
        pins = []
        for number, entry in pin_map.items():
            _text(number)
            if entry["number"] != number or type(entry["net"]) is not str:
                raise ValueError("invalid physical pin")
            pins.append(Pin(number, _text(endpoints._pointer("components", key, "pinInfoMap", number))))
        parts[uid] = key, ref, channel, tuple(pins)
    return raw, parts


def _flat(data):
    embedded = data.get("attrs", {})
    if (type(embedded) is not dict or embedded.get("Reuse Block") or data.get("partitionId")
            or data.get("pinSwap") or data.get("pinSwapInfo") or data.get("layerIdReplacements")
            or data.get("parentId") not in (None, "") or data.get("mirror") or data.get("isMirror")):
        raise ValueError("unproved instance scope")
    return embedded


def _schematic(snapshot):
    found = {}
    for page in snapshot.pages:
        evidence = jlc._Evidence()
        scoped = jlc._records(jlc.artifact(page.data, location=page.relative_path),
                              evidence, read_pad_nets=True)
        if not scoped or evidence.gaps or scoped[0] != ("SCH_PAGE", page.document_id):
            raise ValueError("unproved page original")
        rows = scoped[1]
        attrs = jlc._attrs(rows, evidence)
        if evidence.gaps:
            raise ValueError("ambiguous page attributes")
        for row in rows["COMPONENT"]:
            key = _text(row.source.native_id)
            own = attrs[key]
            embedded = _flat(row.body)
            if own.get("Reuse Block"):
                raise ValueError("unproved reuse lineage")
            uid = _text(native_poses._saved_field(embedded, own, "Unique ID"))
            ref = _text(native_poses._saved_field(embedded, own, "Designator"))
            if uid in found:
                raise ValueError("ambiguous saved schematic UID")
            channel = None
            if any("Channel ID" in side for side in (embedded, own)):
                values = [side["Channel ID"] for side in (embedded, own) if "Channel ID" in side]
                if any(value != "" for value in values):
                    channel = _text(native_poses._saved_field(embedded, own, "Channel ID"))
            found[uid] = _text(page.document_id), key, ref, channel
    return found


def _board(snapshot):
    original = native_poses._read_saved(snapshot.pcb.data, snapshot.pcb.document_id)
    cut = original.project(poses=False)
    owners = cut["COMPONENT"]
    by_owner, pads = defaultdict(dict), defaultdict(list)
    for data in cut["ATTR"].values():
        name = data["key"]
        if name not in ("Unique ID", "Designator", "Channel ID", "Reuse Block"):
            continue
        owner = board.normalized(_text(data["parentId"]))
        if owner not in owners or name in by_owner[owner]:
            raise ValueError("ambiguous PCB owner attribute")
        by_owner[owner][name] = data["value"]
    for key, data in cut["PAD_NET"].items():
        tag, owner, number, pin_key = board.decode(key)
        if (tag != "PAD_NET" or owner not in owners or data.get("partitionId")
                or type(data.get("padNet")) is not str):
            raise ValueError("unproved saved PCB pad owner")
        pads[owner].append(Pin(_text(number), _text(pin_key)))
    parts = {}
    for owner, data in owners.items():
        attrs = by_owner[owner]
        embedded = _flat(data)
        if attrs.get("Reuse Block"):
            raise ValueError("unproved reuse lineage")
        uid, ref, channel = (_text(native_poses._saved_field(embedded, attrs, key))
                             for key in ("Unique ID", "Designator", "Channel ID"))
        if uid in parts:
            raise ValueError("ambiguous saved PCB UID")
        parts[uid] = _text(owner), ref, channel, tuple(pads[owner])
    return parts


def _preview(issues, *, schematic_anchors=None):
    def record(issue):
        result = dict(reason=issue.reason, role=issue.role)
        if issue.uid:
            result["uid"] = issue.uid
        if issue.pin:
            result["pin"] = issue.pin
        # Only a missing literal pin from the fully related three-role
        # comparison can disclose its already verified schematic anchor.
        # It does not locate or authenticate an absent peer's pin.
        if (schematic_anchors is not None and issue.reason == "missing_physical_pin"
                and issue.uid in schematic_anchors):
            result["schematic_page"], result["schematic_component_id"] = schematic_anchors[issue.uid]
        if issue.detail:
            result["detail"] = issue.detail[:_MAX_PREVIEW]
            result["detail_omitted"] = max(0, len(issue.detail) - _MAX_PREVIEW)
        return result
    return dict(total=len(issues), omitted=max(0, len(issues) - _MAX_PREVIEW),
                issues=tuple(record(issue) for issue in issues[:_MAX_PREVIEW]))


def diagnose(snapshot, pair):
    """Compare anchors only, never promote existing connectivity or naming verdicts."""
    if type(pair) is not endpoints.IndependentNetlists:
        return unverified("independent_dual_netlists_missing")
    if (type(snapshot) is not NativeFileSnapshot or type(snapshot.pages) is not tuple
            or type(snapshot.matched_identity) is not NativeFileIdentity):
        return unverified("independent_native_file_identity_unverified")
    identity = snapshot.matched_identity
    a, b = pair.schematic, pair.pcb
    originals = snapshot.entry, *snapshot.pages, snapshot.pcb
    if (any(type(item) is not NativeFile or type(item.data) is not bytes for item in originals)
            or snapshot.project_name != identity.project_name
            or (snapshot.entry.role, snapshot.pcb.role) != ("ENTRY", "PCB")
            or any(page.role != "SCHEMATIC" for page in snapshot.pages)
            or not endpoints._matched_file_cut(snapshot, originals)):
        return unverified("independent_native_file_identity_unverified")
    if (any(type(side) is not endpoints.PinnedNetlist or not endpoints._body_is_pinned(side)
            or endpoints._matches_native(side, originals)
            or (side.revision, side.native_fingerprint) != (identity.revision, snapshot.observed_fingerprint)
            for side in (a, b)) or (a.role, b.role) != ("SCHEMATIC", "PCB")):
        return unverified("netlist_source_or_cut_unverified")
    if any(getattr(a, k) == getattr(b, k) for k in ("source_id", "location", "expected_sha256")):
        return unverified("netlist_sources_not_distinct")
    try:
        (left_raw, sch), (right_raw, pcb) = (_table(source, identity) for source in (a, b))
        if left_raw == right_raw:
            return unverified("netlist_sources_not_distinct")
        pages, saved = _schematic(snapshot), _board(snapshot)
        if not (sch.keys() == pcb.keys() == pages.keys() == saved.keys()):
            return unverified("distinct_instance_scope_unverified")
        groups = {role: [] for role in ("schematic", "pcb_live", "pcb_saved")}
        relations, naming = [], []
        for uid in sorted(sch):
            page, atom, page_ref, channel = pages[uid]
            # Do not recover a generated Channel prefix from zIndex, source
            # order, a suffix, or corroborating netlist values.
            if channel is None:
                return unverified("missing_independent_channel_page_binding", uid=uid, page=page)
            skey, sref, sch_channel, sp = sch[uid]
            pkey, pref, pcb_channel, pp = pcb[uid]
            owner, bref, board_channel, bp = saved[uid]
            if not (channel == sch_channel == pcb_channel == board_channel):
                return unverified("explicit_channel_page_conflict", uid=uid, page=page)
            doc = _text(snapshot.pcb.document_id)
            if sref != page_ref:
                naming.append(Issue("saved_schematic_designator_conflict", "schematic",
                                    uid, detail=(page_ref, sref)))
            left = InstanceKey(uid, page, channel, atom, skey)
            live = InstanceKey(uid, doc, channel, pkey, pkey)
            disk = InstanceKey(uid, doc, channel, owner, owner)
            groups["schematic"].append(Instance(left, sref, sp))
            groups["pcb_live"].append(Instance(live, pref, pp))
            groups["pcb_saved"].append(Instance(disk, bref, bp))
            relations.append(Relation(left, live, disk))
        result = pair_pins(**groups, relations=relations)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, ArithmeticError):
        return unverified("multipage_operand_unverified")
    return dict(scope=_SCOPE, state="IDENTITIES_MAPPED" if result.complete else "UNVERIFIED",
                paired_pins=len(result.pins), naming=_preview(tuple(sorted((*result.naming_issues, *naming)))),
                coverage=_preview(result.coverage_issues,
                                  schematic_anchors={uid: (page, atom)
                                                     for uid, (page, atom, _, _) in pages.items()}))
