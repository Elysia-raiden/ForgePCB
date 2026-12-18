"""Read-only reconciliation of independently reviewed footprint bindings."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import math
from pathlib import PurePosixPath
import re

from . import adapters, assembly_plan, build_binding, jlc_adapter as jlc, nets, project


_INVALID = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)
_ROLE_FIELDS = ("state", "installation", "layer")
_UNVERIFIED = ("component_markings_or_actual_installation", "land_pattern_dimensions_and_pin_order",
               "library_authenticity", "electrical_connectivity", "write_authority_and_manufacturing")


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


@dataclass(frozen=True)
class Anchors:
    """Independent caller-held values, not reconstructed from a delivery."""
    project_id: str
    native_revision: str
    saved_fingerprint: str
    netlist_sha256: str
    plan_sha256: str


@dataclass(frozen=True)
class Capture:
    """Original immutable StaticJLC inputs, not a caller-composed Observation.

    Labels are exact project-relative native paths for the saved fingerprint,
    not evidence of a document's type or an instruction to open a file.
    Fingerprint-only .ecfg/.evar contents are not interpreted.
    """
    binding: jlc.Binding
    entry: adapters.Artifact
    documents: tuple[adapters.Artifact, ...]
    pin_inventory: adapters.Artifact
    fingerprint_only: tuple[adapters.Artifact, ...] = ()


@dataclass(frozen=True)
class MappingReview:
    """Independent current review of a map with optional declared validity.

    An interval is left-inclusive/right-exclusive in the caller's shared time
    base. Without an interval the caller must have determined it is current.
    This type neither issues review nor detects replay of a revoked decision.
    """
    sha256: str
    valid_from: int | None = None
    expires_at: int | None = None
    withdrawn: bool = False


def _roles(plan):
    return {item["object_id"]: {f: item["pose"]["layer"] if f == "layer" else item[f]
                                for f in _ROLE_FIELDS} for item in plan["items"]}


def _intent(design, intent):
    if type(intent) is not dict or set(intent) != {"variant", "coordinates", "items"}:
        raise ValueError("expected independent and unbound assembly intent")
    # Resolve declaration semantics with the existing resolver. This sentinel
    # does not connect any approved assembly variant to a delivered revision.
    tag = "footprint-audit-plan-only"
    plan = assembly_plan.resolve(dict(design, revision=tag, variant=intent["variant"],
                                      assembly=dict(intent, revision=tag)))
    return plan["variant"], _roles(plan)


def _plan_hash(design, project_id, variant, roles):
    if not _text(project_id):
        raise ValueError("expected a stable project identity")
    return project.digest(["forgepcb.footprint-audit-plan/1", project_id,
                           build_binding.footprint_scope(design, variant), roles])


def plan_scope(design, intent, *, project_id):
    """Review scope of design definitions and roles; not a delivered receipt.

    Display refs, placements and delivery bytes are not used for identity.
    The reviewer can pin this scope before receipt of any delivered content.
    """
    return _plan_hash(design, project_id, *_intent(design, intent))


def _approval(review, now):
    if type(review) is not MappingReview or not _sha(review.sha256) or type(review.withdrawn) is not bool:
        return "mapping_review_unverified"
    if review.withdrawn:
        return "mapping_review_withdrawn"
    if review.valid_from is None and review.expires_at is None:
        return None
    if (any(type(t) is not int or t < 0 for t in (review.valid_from, review.expires_at, now))
            or not review.valid_from < review.expires_at):
        return "mapping_review_validity_unknown"
    if not review.valid_from <= now < review.expires_at:
        return "mapping_review_inactive"
    return None


def _artifact_role(artifact, suffixes):
    if type(artifact) is not adapters.Artifact:
        raise ValueError
    label = artifact.location
    posix = PurePosixPath(label)
    if (posix.is_absolute() or "\\" in label or ".." in posix.parts
            or posix.as_posix() != label or posix.suffix.lower() not in suffixes
            or artifact.encoding != jlc.artifact(artifact.raw, location=label).encoding):
        raise ValueError
    return label


def _native_inputs(capture, anchors):
    if (type(capture) is not Capture or type(capture.binding) is not jlc.Binding
            or type(capture.documents) is not tuple or type(capture.fingerprint_only) is not tuple):
        raise ValueError
    entry = _artifact_role(capture.entry, (".eprj3",))
    if "/" in entry:
        raise ValueError
    names = [entry, *(_artifact_role(item, (".epcb2", ".esch2")) for item in capture.documents)]
    scoped = (capture.entry, *capture.documents)
    digests = {key: item.sha256 for key, item in zip(names, scoped, strict=True)}
    for item in capture.fingerprint_only:
        names.append(_artifact_role(item, (".ecfg", ".evar")))
        digests[names[-1]] = item.sha256
    if len(digests) != len(names) or project.digest(digests) != anchors.saved_fingerprint:
        raise ValueError
    binding, inventory = capture.binding, capture.pin_inventory
    if ((binding.project_id, binding.revision) != (anchors.project_id, anchors.native_revision)
            or dict(binding.hashes) != {item.location: digests[item.location] for item in scoped}
            or binding.pin_inventory_sha256 is None or type(inventory) is not adapters.Artifact
            or binding.pin_inventory_sha256 != inventory.sha256 or inventory.location in digests
            or inventory.sha256 in digests.values()):
        raise ValueError
    return digests


def _decode(raw):
    def finite(token):
        result = float(token)
        if not math.isfinite(result):
            raise ValueError
        return result

    if type(raw) is not bytes:
        raise ValueError
    return json.loads(raw, object_pairs_hook=nets.unique_object, parse_float=finite, parse_constant=finite)


def audit(design, intent, delivered: bytes, netlist: bytes, *, anchors: Anchors, capture: Capture,
          mapping=None, mapping_review: MappingReview | None = None, now: int | None = None):
    """Compare an independent plan, actual dual netlist and native logical readback.

    The caller independently fixes the plan scope, native version, project
    fingerprint, raw export digest, StaticJLC pins and any reviewed alias map.
    A checksum is consistency evidence, not authentication. Assembly state
    means the delivered declaration, never actual installation inferred from
    Add into BOM, a package name or the presence of a native object.

    No files or client UI are opened. Only StaticJLC's supported native logical
    subset can conclude MATCH; composite geometry gives no logical package.
    Missing evidence stays UNKNOWN; proven contradictions from another admitted
    domain remain visible.
    """
    report = dict(status="UNKNOWN", issues=[], parts=[], unverified=list(_UNVERIFIED),
                  write_authorized=False)

    def hold(reason):
        report["issues"].append(reason)
        return report

    if (type(anchors) is not Anchors or not _text(anchors.project_id) or not _text(anchors.native_revision)
            or not all(_sha(k) for k in (anchors.plan_sha256, anchors.saved_fingerprint, anchors.netlist_sha256))):
        return hold("independent_anchors_required")
    try:
        variant, expected_roles = _intent(design, intent)
        if _plan_hash(design, anchors.project_id, variant, expected_roles) != anchors.plan_sha256:
            return hold("design_intent_scope_mismatch")
        specs = {p["object_id"]: project.canonical(p["footprint"]) for p in design["parts"]}
    except _INVALID:
        return hold("invalid_design_intent")
    if mapping is not None or mapping_review is not None:
        if mapping is None or (issue := _approval(mapping_review, now)) is not None:
            return hold("mapping_review_unverified" if mapping is None else issue)
    try:
        plan = build_binding.footprints(design, variant, mapping,
                                        None if mapping_review is None else mapping_review.sha256)
    except _INVALID:
        return hold("footprint_review_or_plan_unverified")

    try:
        files = _native_inputs(capture, anchors)
    except _INVALID:
        return hold("native_originals_unbound")
    try:
        if type(netlist) is not bytes or sha256(netlist).hexdigest() != anchors.netlist_sha256:
            return hold("netlist_original_unbound")
        doc = _decode(netlist)
        sch, pcb, export = nets.decode(netlist)
        if (not export or type(export["schema"]) is not int or export["schema"] != 1
                or export["fingerprint"] != anchors.saved_fingerprint
                or any(doc["value"][side]["projectId"] != anchors.project_id for side in ("sch", "pcb"))
                or export["editor"] != capture.binding.editor):
            return hold("netlist_scope_mismatch")
    except _INVALID:
        return hold("invalid_dual_netlist")
    if plan.editor is not None and plan.editor != export["editor"]:
        return hold("mapping_editor_mismatch")
    if mapping is not None:
        source = plan.provenance["source"]
        known_delivery_digests = {*files.values(), anchors.saved_fingerprint,
                                  anchors.netlist_sha256, export["sha256"]}
        # Include the actual contract bytes, not a filename, a field inside
        # the contract, or a digest of reserialized JSON. A matching review
        # of the map cannot turn a known delivery artifact into an independent
        # source. Non-matches do not authenticate other or historical sources.
        if type(delivered) is bytes:
            known_delivery_digests.add(sha256(delivered).hexdigest())
        if source["reference"] in files or source["sha256"] in known_delivery_digests:
            return hold("mapping_not_independent_of_delivery")

    try:
        contract = _decode(delivered)
        delivered_plan = assembly_plan.resolve(contract, fingerprint=anchors.saved_fingerprint)
        if delivered_plan["variant"] != variant:
            report["status"] = "DIFFERENT"
            return hold("delivery_variant_mismatch")
        delivered_roles = _roles(delivered_plan)
        delivered_specs = {part["object_id"]: project.canonical(part["footprint"]) for part in contract["parts"]}
    except _INVALID:
        return hold("delivery_contract_unproved")
    observed = adapters.read(jlc.StaticJLC(capture.binding, capture.documents, capture.pin_inventory),
                             capture.entry, jlc.LOGICAL, project_id=anchors.project_id,
                             revision=anchors.native_revision)
    packages = None
    if observed.status == "READ" and observed.logical is not None:
        if all(not part.instance for part in observed.logical.components):
            packages = {part.native_id: part.package for part in observed.logical.components}
    if packages is None:
        report["issues"].append("native_document_observation_unproved")
        report["native_gaps"] = sorted({gap.reason for gap in observed.gaps})

    netlists = {"sch_netlist": sch, "pcb_netlist": pcb}
    expected_ids = set(plan.items)
    extras = {domain: None if items is None else sorted(items.keys() - expected_ids)
              for domain, items in (("delivery", delivered_specs), *netlists.items(),
                                    ("native_document", packages))}
    report.update(project_id=anchors.project_id, variant=variant, fingerprint=anchors.saved_fingerprint,
                  provenance=plan.provenance, extras=extras)
    for uid, wanted in sorted(plan.items.items()):
        observed_fp, unknown, rejected = {}, [], []

        def check(domain, present, value, target):
            if not present:
                rejected.append(domain + "_missing_component")
            elif not _text(value):
                unknown.append(domain + "_footprint_unproved")
            elif value != target:
                rejected.append(domain + "_footprint_mismatch")
            observed_fp[domain] = value if _text(value) else None

        for domain, parts in netlists.items():
            row = parts.get(uid)
            check(domain, row is not None, None if row is None else row.attrs["Footprint"], wanted.netlist)
        if packages is None:
            unknown.append("native_document_footprint_unproved")
            observed_fp["native_document"] = None
        else:
            check("native_document", uid in packages, packages.get(uid), wanted.document)
        if uid not in delivered_specs:
            rejected.append("delivery_missing_component")
        elif specs[uid] != delivered_specs[uid]:
            rejected.append("delivery_design_footprint_mismatch")
        actual_role = delivered_roles.get(uid)
        if actual_role is not None:
            rejected.extend("assembly_" + f + "_mismatch" for f in _ROLE_FIELDS
                            if actual_role[f] != expected_roles[uid][f])
        report["parts"].append(dict(
            object_id=uid, expected=asdict(wanted), footprints=observed_fp,
            expected_assembly=expected_roles[uid], delivered_assembly=actual_role,
            status="DIFFERENT" if rejected else "UNKNOWN" if unknown else "MATCH",
            differences=rejected, unknown=unknown))
    if any(extras.values()) or any(p["status"] == "DIFFERENT" for p in report["parts"]):
        report["status"] = "DIFFERENT"
    elif not report["issues"] and all(p["status"] == "MATCH" for p in report["parts"]):
        report["status"] = "MATCH"
    return report
