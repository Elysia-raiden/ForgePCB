"""Read-only stale-terminal leads, never a copper continuity or deletion test."""

from dataclasses import dataclass
from hashlib import sha256
import re

from . import native_fact_audit, net_endpoint_delta, nets
from .event_inputs import NativeReadback
from .event_native import PadEnd, PhysicalReadback
from .events import Snapshot


@dataclass(frozen=True)
class Scope:
    """The caller's currently authorized board, terminal keys and segment keys."""

    project_id: str
    board_id: str
    terminals: tuple[tuple[str, str], ...]  # exact logical UID, exact pin string
    segments: tuple[str, ...]  # explicitly reviewed segment keys across these versions


@dataclass(frozen=True)
class PadLink:
    logical: tuple[str, str]
    terminal: PadEnd
    pad_key: str  # independent evidence of physical pad correspondence, not derived from PadEnd


@dataclass(frozen=True)
class NetLink:
    label: str  # the exact dual-export spelling, only in this version
    native_net: str
    net_key: str  # reviewed semantic identity; a name or position is not a net key


@dataclass(frozen=True)
class SegmentLink:
    segment: str
    copper_id: str
    present: bool  # independent current identification or explicit retirement of this exact copper key


@dataclass(frozen=True)
class VersionPin:
    """Independent scope, artifact and mapping anchors for one reviewed version.

    The supplied full export digest is in addition to its version fingerprint.
    The physical and reference digests separately pin the two native captures.
    The native types do not encode a PCB document ID, stand-alone PAD IDs, or
    cross-version copper aliases. The independently reviewed board and maps
    are facts from the caller, not facts reconstructed from the payload.
    """

    project_id: str
    board_id: str
    revision: str
    project_fingerprint: str
    export_sha256: str
    observed_physical_sha256: str
    reference_snapshot_sha256: str
    pads: tuple[PadLink, ...]
    segments: tuple[SegmentLink, ...]
    nets: tuple[NetLink, ...] = ()


@dataclass(frozen=True)
class Capture:
    export: bytes
    observed: NativeReadback
    reference: Snapshot
    reference_physical: PhysicalReadback | None


_NOT_COVERED = ("standalone_pad_inventory", "unmapped_or_unauthorized_objects", "vias_and_planes",
                "contacts_at_line_crossings_or_junctions", "branch_purpose_or_useless_copper",
                "unreviewed_split_or_rekeyed_copper_ancestry",
                "physical_connectivity_and_manufacturing", "Y16_coverage", "write_authority")


def _key(value):
    return type(value) is str and bool(value) and value.strip() == value


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _pair(value):
    return type(value) is tuple and len(value) == 2 and all(map(_key, value))


def _scope_ok(scope):
    return (type(scope) is Scope and _key(scope.project_id) and _key(scope.board_id)
            and type(scope.terminals) is tuple and scope.terminals and all(map(_pair, scope.terminals))
            and len(set(scope.terminals)) == len(scope.terminals)
            and type(scope.segments) is tuple and scope.segments and all(map(_key, scope.segments))
            and len(set(scope.segments)) == len(scope.segments))


def _maps(pin, scope):
    if (type(pin.pads) is not tuple or type(pin.segments) is not tuple or type(pin.nets) is not tuple
            or any(type(link) is not SegmentLink or not _key(link.segment) or not _key(link.copper_id)
                   or type(link.present) is not bool for link in pin.segments)
            or any(type(link) is not PadLink or not _pair(link.logical) or not _key(link.pad_key)
                   or type(link.terminal) is not PadEnd for link in pin.pads)
            or any(type(link) is not NetLink or type(link.label) is not str or not link.label
                   or not _key(link.native_net) or not _key(link.net_key) for link in pin.nets)):
        return None
    pads = {link.logical: link for link in pin.pads}
    segments = {link.segment: link for link in pin.segments}
    labels = {link.label: link for link in pin.nets}
    native = {link.native_net: link for link in pin.nets}
    if (not (len(pads) == len(pin.pads) == len({x.terminal for x in pin.pads}) == len({x.pad_key for x in pin.pads}))
            or not (len(segments) == len(pin.segments) == len({x.copper_id for x in pin.segments}))
            or not (len(labels) == len(native) == len(pin.nets) == len({x.net_key for x in pin.nets}))
            or pads.keys() - set(scope.terminals) or segments.keys() - set(scope.segments)):
        return None
    return pads, segments, labels, native


def _bound_export(capture, pin, scope):
    return (type(capture) is Capture and type(pin) is VersionPin
            and (pin.project_id, pin.board_id) == (scope.project_id, scope.board_id)
            and _key(pin.revision) and _sha(pin.project_fingerprint) and _sha(pin.export_sha256)
            and type(capture.export) is bytes and sha256(capture.export).hexdigest() == pin.export_sha256)


def _native_pair(capture, pin):
    observed, reference, peer = capture.observed, capture.reference, capture.reference_physical
    if (type(observed) is not NativeReadback or type(reference) is not Snapshot
            or not _sha(pin.observed_physical_sha256) or not _sha(pin.reference_snapshot_sha256)
            or observed.expected_physical_sha256 != pin.observed_physical_sha256
            or (getattr(observed.expected, "project_id", None), getattr(observed.expected, "version", None))
            != (pin.project_id, pin.revision)
            or (reference.project_id, reference.revision) != (pin.project_id, pin.revision)):
        return None
    result = native_fact_audit.audit(observed, reference, expected_reference_sha256=pin.reference_snapshot_sha256,
                                    reference_physical=peer, scope=("endpoints", "copper"))
    # Global fact or endpoint status may be DIFFERENT or UNKNOWN due to a
    # separate row. Use only locally corroborated results once audit admitted
    # both distinct typed captures against the pinned truth facts.
    endpoints = result["endpoint_status"]
    if (type(peer) is not PhysicalReadback or not endpoints or "reason" in endpoints
            or "copper" not in result["facts"]):
        return None
    traces = tuple({trace.copper_id: trace for trace in physical.traces} for physical in (observed.physical, peer))
    # The mapping's semantic association still comes from the reviewer.
    # Confirm only that the two current native facts establish that net key.
    reference_facts = reference.index()
    net_ids = {key[4:] for key, fact in observed.snapshot().index().items()
               if key.startswith("net/") and fact.depends_on == () and fact == reference_facts.get(key)}
    return traces, net_ids


def _authorized_assignments(content, authorized):
    # Called only after net_endpoint_delta admitted both sides and their
    # version anchors from these exact immutable bytes. Its delta does not
    # include unchanged labels per pin, so read that projection via the same
    # public decoder. Never derive the independent semantic links from it.
    parts, _, _ = nets.decode(content)
    return {(uid, pin): parts[uid].pins[pin] for uid, pin in authorized
            if uid in parts and pin in parts[uid].pins}


def _targets(report, old_export, new_export, authorized, old_names, new_names):
    candidate = {}
    changes = report["delta"]
    for category, reason in (("removed_endpoints", "removed_terminal"),
                             ("empty_endpoint_changes", "disconnected_terminal")):
        for row in changes[category]:
            key = row["object_id"], row["pin"]
            if key not in authorized:
                continue
            before, after = (row["net"], None) if reason == "removed_terminal" else (
                row["before_net"], row["after_net"])
            # A formerly unnamed pad is not evidence of prior net incidence.
            if before and (reason == "removed_terminal" or after == ""):
                candidate[key] = reason, before, after
    before = _authorized_assignments(old_export, authorized)
    after = _authorized_assignments(new_export, authorized)
    for key in before.keys() & after.keys():
        a, b = before[key], after[key]
        if not a or not b:
            continue
        old, new = old_names.get(a), new_names.get(b)
        if old is not None and new is not None and old.net_key == new.net_key:
            continue  # semantic continuity, regardless of editable labels
        # Unresolved links are merely candidates for a local UNKNOWN if the
        # mapped copper still lists the pad, never evidence of migration.
        candidate[key] = "migrated_terminal", a, b
    return candidate


def _on_trace(pair, link, terminal):
    if link is None:
        return "UNKNOWN", None
    first, second = (view.get(link.copper_id) for view in pair)
    if not link.present:
        # Retirement is a separately reviewed identity fact, not an
        # inference from an unrecognized, possibly stale copper ID.
        return ("ABSENT" if first is second is None else "UNKNOWN"), None
    if first is None or second is None:
        return "UNKNOWN", None
    if terminal is None or first.terminals is None or second.terminals is None:
        return "UNKNOWN", None
    a, b = terminal in first.terminals, terminal in second.terminals
    if a and b and first.net_id == second.net_id:
        return "LISTED", first.net_id
    return ("NOT_LISTED" if not a and not b else "UNKNOWN"), None


def compare(before: Capture, after: Capture, *, scope: Scope, before_pin: VersionPin, after_pin: VersionPin) -> dict:
    """Return only authorized positive residue clues, scoped gaps, or NO_CLUE.

    An exact previously listed pad on an independently mapped previously
    evidenced segment must still be listed by *both* current native lanes.
    Absence of a queried key is not retirement without an independently
    reviewed explicit retirement and two complete typed inventories.
    Migrations compare independently reviewed net identities, even for
    identical endpoint sets and labels. The current trace must still list
    the pad on the independently confirmed former net, not another network.
    Shape, adjacency, and line length are never used. NO_CLUE does not mean safe to edit, no terminal anywhere,
    or that copper without an explicit component terminal has no purpose.
    """
    result = dict(status="UNKNOWN", clues=[], gaps=[], not_covered=list(_NOT_COVERED),
                  write_authorized=False)
    if not _scope_ok(scope):
        result["gaps"].append({"code": "current_authorized_board_projection_required"})
        return result
    inputs = {"before": (before, before_pin), "after": (after, after_pin)}
    for side, (capture, pin) in inputs.items():
        if not _bound_export(capture, pin, scope):
            result["gaps"].append({"code": "independent_board_export_binding_mismatch", "side": side})
    if result["gaps"]:
        return result
    if (before_pin.revision == after_pin.revision
            or before_pin.project_fingerprint == after_pin.project_fingerprint):
        result["gaps"].append({"code": "distinct_reviewed_versions_required"})
        return result
    logical = net_endpoint_delta.compare(before.export, after.export, project_id=scope.project_id,
                                         before_fingerprint=before_pin.project_fingerprint,
                                         after_fingerprint=after_pin.project_fingerprint)
    if "delta" not in logical:
        result["gaps"].append({"code": "dual_net_evidence_unavailable"})
        return result
    maps, pairs = {}, {}
    for side, (capture, pin) in inputs.items():
        maps[side] = _maps(pin, scope)
        if maps[side] is None:
            result["gaps"].append({"code": "unproved_or_unscoped_identity_mapping", "side": side})
            continue
        pairs[side] = _native_pair(capture, pin)
        if pairs[side] is None:
            result["gaps"].append({"code": "native_terminal_evidence_unavailable", "side": side})
    if result["gaps"]:
        return result
    (old_pads, old_segments, old_names, _), (new_pads, new_segments, new_names, new_native) = maps.values()
    old_traces, old_nets = pairs["before"]
    new_traces, new_nets = pairs["after"]
    old_names = {label: link for label, link in old_names.items() if link.native_net in old_nets}
    new_names = {label: link for label, link in new_names.items() if link.native_net in new_nets}
    new_native = {net: link for net, link in new_native.items() if net in new_nets}
    candidates = _targets(logical, before.export, after.export, set(scope.terminals), old_names, new_names)
    for key, (kind, old_label, new_label) in sorted(candidates.items()):
        end = dict(object_id=key[0], pin=key[1])
        prior, current = old_pads.get(key), new_pads.get(key)
        if prior is None:
            result["gaps"].append(dict(code="prior_pad_binding_unproved", **end))
            continue
        for segment in sorted(scope.segments):
            where = end | dict(segment=segment)
            old_copper = old_segments.get(segment)
            new_copper = new_segments.get(segment)
            old, old_net = _on_trace(old_traces, old_copper, prior.terminal)
            new, new_net = _on_trace(new_traces, new_copper,
                                     current.terminal if current is not None else None)
            if old in ("ABSENT", "NOT_LISTED") and new in ("ABSENT", "NOT_LISTED"):
                continue
            if new == "ABSENT":  # verified complete current trace inventories, not empty endpoints
                continue
            if current is None or prior.pad_key != current.pad_key:
                result["gaps"].append(dict(code="current_pad_correspondence_unproved", **where))
                continue
            if old == "UNKNOWN" or new == "UNKNOWN":
                result["gaps"].append(dict(code="segment_terminal_evidence_unproved", **where))
                continue
            if new == "NOT_LISTED":
                continue
            if old != "LISTED":
                result["gaps"].append(dict(code="prior_incidence_unproved", **where))
                continue
            old_link = old_names.get(old_label)
            if old_link is None or old_link.native_net != old_net:
                result["gaps"].append(dict(code="prior_network_binding_unproved", **where))
                continue
            if kind == "migrated_terminal":
                target = new_names.get(new_label)
                actual = new_native.get(new_net)
                if target is None or actual is None:
                    result["gaps"].append(dict(code="current_network_binding_unproved", **where))
                    continue
                if target.net_key == actual.net_key:
                    continue  # the old section can legally serve the new network
                if actual.net_key != old_link.net_key:
                    result["gaps"].append(dict(code="current_copper_not_on_proved_former_net", **where))
                    continue
            result["clues"].append(dict(code=kind + "_still_listed", **where,
                                        evidence={"before": before_pin.revision, "after": after_pin.revision,
                                                  "basis": "exact_pad_listed_by_both_native_lanes",
                                                  "same_reviewed_pad_and_segment": True}))
    result["status"] = "REVIEW" if result["clues"] else "UNKNOWN" if result["gaps"] else "NO_CLUE"
    return result
