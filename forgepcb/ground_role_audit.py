"""Read-only cross-check of explicit ground roles on stable logical endpoints."""

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import re

from . import adapters, footprint_audit, ground_role, identity, jlc_adapter, nets, project


_DOMAINS = ("schematic_export", "pcb_export", "native_logical")
_SOURCES = {"export", "native"}
_ROLES = {"GROUND", "NON_GROUND"}
_INVALID = (ArithmeticError, AttributeError, KeyError, RecursionError, TypeError, ValueError)
_NOT_COVERED = ("native_schematic_only_pin_connectivity", "unbound_or_unapproved_endpoints",
                "electrical_and_physical_connectivity", "copper_and_pour", "write_authority_and_manufacturing")


@dataclass(frozen=True, order=True)
class Endpoint:
    object_id: str
    pin: str  # literal pin text, never a number or display reference


@dataclass(frozen=True)
class Network:
    """External reviewed semantic identity and exact per-source bindings.

    Export names need not be equal. A nameless/unreported export binding is
    None, not a common net for every blank pin. native_id is the already
    approved JLC logical wire key, not the wire's reported display name.
    """

    network_id: str
    role: str
    schematic_name: str | None
    pcb_name: str | None
    native_id: str | None


@dataclass(frozen=True)
class Assignment:
    endpoint: Endpoint
    network_id: str


@dataclass(frozen=True)
class RolePlan:
    """Independent expectations, never derived from the supplied captures."""

    project_id: str
    native_revision: str
    saved_fingerprint: str
    networks: tuple[Network, ...] = field(repr=False)
    assignments: tuple[Assignment, ...] = field(repr=False)


@dataclass(frozen=True)
class Anchors:
    project_id: str
    native_revision: str
    saved_fingerprint: str
    editor: str
    role_plan_sha256: str
    export_sha256: str | None = None
    native_inventory_sha256: str | None = None


@dataclass(frozen=True)
class Access:
    """Trusted current endpoint disclosure and whole-source read permission.

    The holder supplies existing permissions and independent expected
    digests. "export" permits inspecting the entire exact retained dual
    envelope; endpoints control disclosure, not authority to read a side
    or an individual row from an otherwise unapproved envelope.
    Neither the request nor its sealed export is an issuer. Remove a
    revoked source or endpoint from the freshly supplied Access.
    """

    anchors: Anchors = field(repr=False)
    endpoints: tuple[Endpoint, ...]
    sources: tuple[str, ...] = ()


def _text(value):
    return type(value) is str and bool(value) and value.isprintable() and value.strip() == value


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _valid_endpoint(endpoint):
    return type(endpoint) is Endpoint and _text(endpoint.object_id) and _text(endpoint.pin)


def _valid_anchors(value):
    return (type(value) is Anchors
            and all(map(_text, (value.project_id, value.native_revision, value.editor)))
            and _sha(value.saved_fingerprint) and _sha(value.role_plan_sha256)
            and all(d is None or _sha(d) for d in (value.export_sha256, value.native_inventory_sha256)))


def _plan(plan):
    if (type(plan) is not RolePlan or not _text(plan.project_id) or not _text(plan.native_revision)
            or not _sha(plan.saved_fingerprint) or type(plan.networks) is not tuple
            or type(plan.assignments) is not tuple):
        raise ValueError("需要独立的地网角色和端点声明")
    networks = {}
    aliases = {domain: defaultdict(list) for domain in _DOMAINS}
    for row in plan.networks:
        if (type(row) is not Network or not _text(row.network_id)
                or not _text(row.role) or row.role not in _ROLES or row.network_id in networks):
            raise ValueError("无效或重复的角色网络")
        networks[row.network_id] = row
        for domain, alias in zip(_DOMAINS, (row.schematic_name, row.pcb_name, row.native_id), strict=True):
            if alias is not None:
                if not _text(alias):
                    raise ValueError("网络绑定必须确切或明确未知")
                aliases[domain][alias].append(row)
    assignments = {}
    for row in plan.assignments:
        if (type(row) is not Assignment or not _valid_endpoint(row.endpoint) or not _text(row.network_id)
                or row.network_id not in networks or row.endpoint in assignments):
            raise ValueError("无效或重复的端点角色声明")
        assignments[row.endpoint] = networks[row.network_id]
    return assignments, aliases


def plan_fingerprint(plan: RolePlan) -> str:
    """A canonical pin for the *independently reviewed* role plan, not a signature."""
    _plan(plan)
    return project.digest(["forgepcb-ground-role-plan/1", plan.project_id, plan.native_revision,
                           plan.saved_fingerprint,
                           [asdict(row) for row in sorted(plan.networks, key=lambda row: row.network_id)],
                           [asdict(row) for row in sorted(plan.assignments, key=lambda row: row.endpoint)]])


def _exports(content, anchors):
    if type(content) is not bytes or not _sha(anchors.export_sha256) or sha256(content).hexdigest() != anchors.export_sha256:
        return None, None
    raw = json.loads(content, object_pairs_hook=nets.unique_object)
    if type(raw) is not dict or raw.get("ok") is not True or type(raw.get("value")) is not dict:
        return None, None
    evidence = raw.get("forgepcb")
    sides = raw["value"].get("sch"), raw["value"].get("pcb")
    if (type(evidence) is not dict or type(evidence.get("schema")) is not int or evidence["schema"] != 1
            or (evidence.get("fingerprint"), evidence.get("editor")) != (anchors.saved_fingerprint, anchors.editor)
            or any(type(side) is not dict or nets.required(side, "projectId") != anchors.project_id
                   for side in sides)):
        return None, None
    try:
        # Preserve the existing paired decoder and its full behavior for
        # good exports. A paired failure is not itself a side diagnosis.
        sch, pcb, _ = nets.decode(content)
        return sch, pcb
    except _INVALID:
        # Verified metadata and bytes alone are not a valid seal. Validate
        # the original envelope as-is using the same seal check, without
        # rewrapping or admitting any partial/new export as a verified pair.
        if evidence != nets.seal(raw, anchors.saved_fingerprint, anchors.editor):
            return None, None

    def independently(side):
        try:
            # Validate the unmodified original side, including duplicates
            # and literal pin agreement. Never filter out a hidden bad row
            # and call the remaining records an accepted side.
            return nets.parse(side)
        except _INVALID:
            return None

    return independently(sides[0]), independently(sides[1])


def _native(capture, anchors):
    if type(capture) is not footprint_audit.Capture or not _sha(anchors.native_inventory_sha256):
        return None
    binding = capture.binding
    if (type(binding) is not jlc_adapter.Binding or binding.editor != anchors.editor
            or binding.pin_inventory_sha256 != anchors.native_inventory_sha256):
        return None
    # Same already-approved saved-file (including configuration) and pin
    # inventory boundary as footprint_audit, not a digest from the readback.
    footprint_audit._native_inputs(capture, anchors)
    observed = adapters.read(jlc_adapter.StaticJLC(binding, capture.documents, capture.pin_inventory),
                             capture.entry, jlc_adapter.LOGICAL,
                             project_id=anchors.project_id, revision=anchors.native_revision)
    if (observed.status != "READ" or type(observed.logical) is not identity.Snapshot
            or observed.logical.project_id != anchors.project_id):
        return None
    parts = {}
    for part in observed.logical.components:
        if part.instance or part.native_id in parts:
            return None
        parts[part.native_id] = part
    return parts


def _finding(status, reason, role=None):
    return {"status": status, "reason": reason} if role is None else {
        "status": status, "reason": reason, "role": role,
    }


def _evidence(domain, parts, key, wanted, aliases):
    if parts is None:
        return _finding("UNKNOWN", "current_source_unavailable")
    part = parts.get(key.object_id)
    if part is None or key.pin not in part.pins:
        return _finding("UNKNOWN", "exact_stable_endpoint_unproved")
    actual = part.pins[key.pin]
    if domain == "native_logical":
        if type(actual) is not identity.Pin or actual.state != "connected":
            return _finding("UNKNOWN", "bound_native_net_unproved")
        actual = actual.net_id
    if not _text(actual):
        return _finding("UNKNOWN", "unnamed_or_unbound_net")
    links = aliases[domain].get(actual, ())
    if len(links) != 1:
        return _finding("UNKNOWN", "independent_net_binding_unproved")
    linked, = links
    if linked.network_id != wanted.network_id:
        reason = "role_conflict" if linked.role != wanted.role else "different_network_with_same_role"
        return _finding("DIFFERENT", reason, linked.role)
    if wanted.role == "GROUND" and domain != "native_logical":
        name = wanted.schematic_name if domain == "schematic_export" else wanted.pcb_name
        # Reuse the admitted executable exact-anchor check for each available
        # named side. The caller independently chose the role and alias; the
        # verifier never invokes its legacy default name.
        try:
            ground_role.check_netlists((parts,), ground_role.GroundTarget(name, key.object_id, key.pin))
        except _INVALID:
            return _finding("UNKNOWN", "exact_ground_anchor_unproved")
    return _finding("MATCH", "verified_role_and_network", linked.role)


def _status(values):
    values = set(values)
    return "DIFFERENT" if "DIFFERENT" in values else "MATCH" if values == {"MATCH"} else "UNKNOWN"


def audit(plan: RolePlan, *, access: Access | None = None, export: bytes | None = None,
          native: footprint_audit.Capture | None = None) -> dict:
    """Audit oriented exact network declarations; never authorize a pour/write.

    Native logical evidence is the admitted *joint* WIRE/PAD_NET snapshot, not
    a second per-side schematic endpoint proof. Independently established
    conflicts on either export or the saved logical source are retained even
    when another domain has insufficient authority or evidence. This does not
    relax the paired export contract: shared envelope/project/receipt faults
    preclude both exports; only content of a separately parsed side can be
    unavailable without invalidating the other under a valid common seal.
    """
    report = dict(status="UNKNOWN", endpoints=[], not_covered=_NOT_COVERED, write_authorized=False)
    if (type(access) is not Access or not _valid_anchors(access.anchors)
            or type(access.endpoints) is not tuple or not all(map(_valid_endpoint, access.endpoints))
            or len(set(access.endpoints)) != len(access.endpoints)
            or type(access.sources) is not tuple or any(type(s) is not str or s not in _SOURCES for s in access.sources)
            or len(set(access.sources)) != len(access.sources) or not access.endpoints):
        return report
    anchors = access.anchors
    try:
        if ((plan.project_id, plan.native_revision, plan.saved_fingerprint) !=
                (anchors.project_id, anchors.native_revision, anchors.saved_fingerprint)
                or plan_fingerprint(plan) != anchors.role_plan_sha256):
            return report
        assigned, aliases = _plan(plan)
    except _INVALID:
        return report

    views = dict.fromkeys(_DOMAINS)
    if "export" in access.sources:
        try:
            views["schematic_export"], views["pcb_export"] = _exports(export, anchors)
        except _INVALID:
            pass  # untrusted raw diagnostics are not output to the caller
    if "native" in access.sources:
        try:
            views["native_logical"] = _native(native, anchors)
        except _INVALID:
            pass

    for key in sorted(access.endpoints):
        wanted = assigned.get(key)
        checks = {domain: (_evidence(domain, views[domain], key, wanted, aliases) if wanted is not None
                           else _finding("UNKNOWN", "independent_role_unproved")) for domain in _DOMAINS}
        report["endpoints"].append({"object_id": key.object_id, "pin": key.pin,
                                    "expected_role": wanted.role if wanted is not None else None,
                                    "status": _status(row["status"] for row in checks.values()), "checks": checks})
    report["status"] = _status(row["status"] for row in report["endpoints"])
    return report
