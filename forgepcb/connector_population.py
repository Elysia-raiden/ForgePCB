"""X02: independently required connector versus declared assembly, not physical fit.

Capture needs a trusted holder of the complete, same-candidate assembly inputs.
Review consumes a separately pinned single-object projection and the existing
interface admission inputs. Neither stage can approve or change the candidate.
"""
from dataclasses import asdict, dataclass
import re

from . import assembly_plan, interface_admission
from .assembly_demand import NativeObservation, plan_digest
from .project import digest
from .source_checks import Source


def _name(value):
    return type(value) is str and bool(value) and value.isprintable() and value == value.strip()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True, repr=False)
class Target:
    """One candidate across the pinned interface view and assembly revision/variant."""

    interface: interface_admission.Scope
    after_view_sha256: str
    assembly_revision: str
    variant: str

    def __post_init__(self):
        if (type(self.interface) is not interface_admission.Scope or not _sha(self.after_view_sha256)
                or not _name(self.assembly_revision) or not _name(self.variant)):
            raise ValueError("需要同一候选的接口、装配版本和变体锚点")


@dataclass(frozen=True, repr=False)
class ConnectorBinding:
    """Independent cross-map: the checked connector's native ID to its assembly UID."""

    target: Target
    connector_native_id: str
    assembly_object_id: str
    source: Source
    locator: str

    def __post_init__(self):
        if (type(self.target) is not Target or type(self.source) is not Source
                or not all(map(_name, (self.connector_native_id, self.assembly_object_id, self.locator)))):
            raise ValueError("需要独立的连接器与装配对象身份映射")

    @property
    def fingerprint(self):
        return digest(["connector-population/binding:1", asdict(self)])


@dataclass(frozen=True, repr=False)
class CaptureAuthority:
    """Trusted complete-input anchors, held only at the assembly source."""

    target: Target
    binding_sha256: str
    native_sha256: str
    plan_sha256: str

    def __post_init__(self):
        if type(self.target) is not Target or not all(map(_sha, (
                self.binding_sha256, self.native_sha256, self.plan_sha256))):
            raise ValueError("需要独立装配计划、原生身份观测和映射锚点")


def native_fingerprint(native: NativeObservation):
    """Pin the independently observed native identities, not the design's labels."""
    if type(native) is not NativeObservation:
        raise ValueError("需要独立同版原生身份")
    return digest(["connector-population/native:1", native.project_id, native.revision,
                   sorted(native.identities)])


@dataclass(frozen=True, repr=False)
class Observation:
    """One actual resolved declaration; fingerprint is not a read grant."""

    target: Target
    binding_sha256: str
    assembly_object_id: str
    state: str
    installation: str | None
    side: str

    def __post_init__(self):
        if (type(self.target) is not Target or not _sha(self.binding_sha256)
                or not _name(self.assembly_object_id) or self.state not in ("FIT", "DNP", "PAD")
                or (self.installation not in ("hand", "machine") if self.state == "FIT"
                    else self.installation is not None)
                or self.side not in ("T", "B")):
            raise ValueError("需要明确装配对象、安装方式及面别")

    @property
    def fingerprint(self):
        return digest(["connector-population/observed:1", asdict(self)])


def capture(design, native: NativeObservation, binding: ConnectorBinding, *,
            authority: CaptureAuthority) -> Observation | None:
    """Resolve the intact plan at its authorized holder; retain only the selected UID.

    A whole missing, invalid or unproven plan yields no observation. This
    function neither projects the raw inputs before resolution nor issues a
    new expected digest for the current reader.
    """
    if type(authority) is not CaptureAuthority:
        raise ValueError("需要独立装配读取许可")
    target = authority.target
    if (type(binding) is not ConnectorBinding or binding.target != target
            or binding.fingerprint != authority.binding_sha256 or type(native) is not NativeObservation
            or (native.project_id, native.revision) != (target.interface.project_id, target.assembly_revision)):
        return None
    try:
        if native_fingerprint(native) != authority.native_sha256 or type(design) is not dict:
            return None
        plan = assembly_plan.resolve(design, native=dict(native.identities), fingerprint=target.assembly_revision)
        if plan["variant"] != target.variant or plan_digest(plan) != authority.plan_sha256:
            return None
        row = next((item for item in plan["items"] if item["object_id"] == binding.assembly_object_id), None)
        if row is None:
            return None
        return Observation(target, authority.binding_sha256, binding.assembly_object_id,
                           row["state"], row["installation"], row["pose"]["layer"])
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return None


@dataclass(frozen=True, repr=False)
class FitRequirement:
    """Separate explicit fitted/optional policy with a present effective interval."""

    target: Target
    binding_sha256: str
    required: bool
    source: Source
    locator: str
    effective_from: int
    expires_at: int
    withdrawn: bool = False

    def __post_init__(self):
        if (type(self.target) is not Target or not _sha(self.binding_sha256)
                or type(self.required) is not bool or type(self.source) is not Source or not _name(self.locator)
                or type(self.effective_from) is not int or type(self.expires_at) is not int
                or not 0 <= self.effective_from < self.expires_at or type(self.withdrawn) is not bool):
            raise ValueError("需要独立的必装或可选条款及有效区间")

    @property
    def fingerprint(self):
        return digest(["connector-population/fit:1", asdict(self)])


@dataclass(frozen=True, repr=False)
class Authority:
    """Independently held current reader anchors; no authority comes from a report."""

    target: Target
    interface: interface_admission.Authority
    checked_at: int
    binding_sha256: str | None
    observation_sha256: str | None
    requirement_sha256: str | None
    read_global_status: bool = False

    def __post_init__(self):
        if (type(self.target) is not Target or type(self.interface) is not interface_admission.Authority
                or self.target.interface != self.interface.scope
                or self.interface.after_view_sha256 not in (None, self.target.after_view_sha256)
                or type(self.checked_at) is not int or self.checked_at < 0
                or any(pin is not None and not _sha(pin) for pin in (
                    self.binding_sha256, self.observation_sha256, self.requirement_sha256))
                or type(self.read_global_status) is not bool):
            raise ValueError("需要一致的当前接口、装配证据及范围授权")


def _match_connector(interface, binding, authority):
    if (authority.binding_sha256 is None or type(binding) is not ConnectorBinding
            or binding.target != authority.target or binding.fingerprint != authority.binding_sha256):
        return None
    scope = authority.target.interface
    connector = interface["connector"] or {}
    after = connector.get("after")
    if interface["interface"] != scope.interface or after is None or (
            (tuple(connector["instance"]), connector["persistent_id"]) != scope.connector):
        return None
    loc = after["location"]
    if ((loc["native_id"], loc["fingerprint"], loc["revision"]) !=
            (binding.connector_native_id, authority.target.after_view_sha256, scope.revision)):
        return None
    return after


def _required(requirement, authority):
    if (authority.requirement_sha256 is not None and type(requirement) is FitRequirement
            and requirement.target == authority.target
            and requirement.binding_sha256 == authority.binding_sha256
            and not requirement.withdrawn and requirement.effective_from <= authority.checked_at < requirement.expires_at
            and requirement.fingerprint == authority.requirement_sha256):
        return "REQUIRED" if requirement.required else "OPTIONAL"
    return "UNKNOWN"


def _population(binding, after, observation, requirement, authority):
    population = dict(requirement="UNKNOWN", declared_state="UNKNOWN", installation=None,
                      side_check="UNKNOWN", status="UNKNOWN")
    if after is None:
        return population
    needed = _required(requirement, authority)
    population["requirement"] = needed
    if (authority.observation_sha256 is None or type(observation) is not Observation
            or observation.target != authority.target
            or observation.binding_sha256 != authority.binding_sha256
            or observation.assembly_object_id != binding.assembly_object_id
            or observation.fingerprint != authority.observation_sha256):
        return population
    # Candidate declaration compared to pinned interface observation; no
    # inference about physical fit, tooling, or an axis transform.
    face = {"front": "T", "back": "B"}.get(after["pose"]["face"])
    side = "UNKNOWN" if face is None else "MATCH" if face == observation.side else "MISMATCH"
    status = ("SATISFIED" if observation.state == "FIT" else "REQUIRED_NOT_FITTED") if needed == "REQUIRED" else (
        "NOT_REQUIRED" if needed == "OPTIONAL" else "UNKNOWN")
    return dict(requirement=needed, declared_state=observation.state, installation=observation.installation,
                side_check=side, status=status)


def review(locks: interface_admission.LockObservation | None, port: interface_admission.PortBinding | None,
           binding: ConnectorBinding | None, observation: Observation | None, requirement: FitRequirement | None,
           *, parent_boundary, current_boundary, authority: Authority):
    """Report independent population, face, and existing lock/boundary results.

    An explained local connector stays readable if another interface blocks
    the whole lock gate. A reader without an explicit global-status grant
    receives no aggregate state or outside identity.
    """
    if type(authority) is not Authority:
        raise ValueError("需要独立当前接口及装配审阅权限")
    if type(locks) is interface_admission.LockObservation and locks.now != authority.checked_at:
        locks = None
    found = interface_admission.review(locks, port, parent_boundary=parent_boundary,
                                       current_boundary=current_boundary, authority=authority.interface)
    after = _match_connector(found, binding, authority)
    current = found["current_interface"]
    whole = found["whole_lock_gate"] if authority.read_global_status else None
    return dict(population=_population(binding, after, observation, requirement, authority),
                local_lock=found["local_lock"]["status"],
                current_interface="UNKNOWN" if current is None else current["actions"][0]["status"],
                whole_lock_gate=None if whole is None else whole["status"],
                authorizes_execution=False, write_authorized=False, authorizes_release=False,
                physical_verification="UNKNOWN")
