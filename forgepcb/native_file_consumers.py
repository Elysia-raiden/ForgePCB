"""Project fixed, explicitly supplied evidence from one captured native file set.

This is a comparison of caller-retained evidence, not issuer authentication.
The exact native file-set reader owns the pre/post observation fence. No
consumer here opens a path, starts a client or grants a write/release action.
"""

import json
import re

from .adapters import Frame
from .jlc_adapter import Binding
from .nets import unique_object


_FORMAT = "forgepcb.native-files-consumer-evidence/1"
_KEYS = {"format", "project_id", "revision", "native_fingerprint", "editor",
         "frame", "pin_inventory", "netlists", "assembly_intent"}
_POSE_KEYS = {"pose_observation", "pose_reference"}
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
            pose_observation=None, pose_reference=None):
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
        if (type(evidence) is not dict or not _KEYS <= evidence.keys() <= _KEYS | _POSE_KEYS or evidence["format"] != _FORMAT
                or (evidence["project_id"], evidence["revision"], evidence["native_fingerprint"])
                != (identity.project_id, identity.revision, native_fingerprint)
                or type(evidence["editor"]) is not str or not evidence["editor"].strip()):
            raise ValueError("evidence does not match current external native identity")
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
                        assembly_intent=assembly_input)
    errors = {name: code for name, code in (("pin_inventory", pin_gap), ("netlists", net_gap),
                                           ("assembly_intent", assembly_gap)) if code is not None}
    if errors:
        endpoints = dict(endpoints, unresolved_inputs=errors)
    return {"geometry": geometry, "endpoints": endpoints}
