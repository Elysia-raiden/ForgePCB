"""Y02: actual assembly intent → complete local batch demand → existing cost service.

The trusted caller independently pins the resolved plan and the authorized material
mapping for one project, revision, variant and mode. This module neither derives
material identity from display data nor grants material knowledge access. The
result is a local comparison, not a fabrication order or purchase instruction.
"""
from collections import Counter
from dataclasses import asdict, dataclass
import re

from . import assembly_plan, boundary, cost_inputs
from .project import digest
from .source_checks import Source


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class ObjectMaterial:
    """One exact stable native object and one complete, unnormalized material key."""
    object_id: str
    module: str
    material: str

    def __post_init__(self):
        if not all(_text(s) for s in (self.object_id, self.module, self.material)):
            raise ValueError("需要精确的稳定对象、模块与完整物料标识")


@dataclass(frozen=True)
class BatchLoss:
    """Additional units for the entire batch, not per board or per module."""
    material: str
    units: int

    def __post_init__(self):
        if not _text(self.material) or type(self.units) is not int or self.units < 0:
            raise ValueError("需要明确的整批物料损耗件数")


@dataclass(frozen=True)
class MaterialMap:
    """Current authorized original, fixed to one assembly and economic scope."""
    project_id: str
    revision: str
    variant: str
    mode: str
    source: Source
    objects: tuple[ObjectMaterial, ...]
    loss: tuple[BatchLoss, ...]

    def __post_init__(self):
        if (not all(_text(s) for s in (self.project_id, self.revision, self.variant, self.mode))
                or type(self.source) is not Source or type(self.objects) is not tuple
                or any(type(r) is not ObjectMaterial for r in self.objects)
                or type(self.loss) is not tuple or any(type(r) is not BatchLoss for r in self.loss)
                or len({r.object_id for r in self.objects}) != len(self.objects)
                or len({r.material for r in self.loss}) != len(self.loss)):
            raise ValueError("需要一份没有重复对象或物料损耗的明确授权映射")

    @property
    def fingerprint(self):
        """For independently held anchors; never authorizes recomputed input by itself."""
        return digest(["assembly-material-map:1", self.project_id, self.revision,
                       self.variant, self.mode, asdict(self.source),
                       [asdict(r) for r in sorted(self.objects, key=lambda r: r.object_id)],
                       [asdict(r) for r in sorted(self.loss, key=lambda r: r.material)]])


@dataclass(frozen=True)
class NativeObservation:
    """Trusted native identity observation, explicitly bound to project/revision."""
    project_id: str
    revision: str
    identities: tuple[tuple[str, str], ...]

    def __post_init__(self):
        if (not _text(self.project_id) or not _text(self.revision)
                or type(self.identities) is not tuple or not self.identities
                or any(type(pair) is not tuple or len(pair) != 2 or not all(_text(v) for v in pair)
                       for pair in self.identities)
                or len(dict(self.identities)) != len(self.identities)
                or len({uid for _, uid in self.identities}) != len(self.identities)):
            raise ValueError("需要同版原生身份的完整一对一观测")


@dataclass(frozen=True)
class Authority:
    """Already verified by the caller; not an API for issuing or extending authority."""
    project_id: str
    revision: str
    variant: str
    mode: str
    plan_sha256: str
    map_sha256: str

    def __post_init__(self):
        if (not all(_text(s) for s in (self.project_id, self.revision, self.variant, self.mode))
                or not _sha(self.plan_sha256) or not _sha(self.map_sha256)):
            raise ValueError("需要工程、版本、变体、工况及独立的装配和映射锚点")


def plan_digest(resolved):
    """Anchor from the caller's independently verified, actual assembly_plan.resolve result."""
    return digest(["assembly-demand-plan:1", resolved])


def _unknown(reason, gaps=()):
    return dict(status="UNKNOWN", reason=reason, gaps=gaps, demands=(), excluded=())


def project(design, native: NativeObservation, material_map: MaterialMap, *, authority: Authority):
    """Project complete demands, without looking up any quotes.

    The caller supplies an independently observed native designator-to-ID map.
    It gates assembly_plan identity only. Demand itself joins stable object IDs,
    not designators. Explicit DNP/PAD objects need no material mapping. Every
    fitted material needs one verified whole-batch loss entry (zero is explicit).
    Pricing state is taken from the resolved objects, independently of the
    design variant or the hand/machine installation method.
    """
    if type(authority) is not Authority or type(material_map) is not MaterialMap:
        raise ValueError("需已授权的物料映射和独立锚点")
    scope = authority.project_id, authority.revision, authority.variant, authority.mode
    if (material_map.project_id, material_map.revision, material_map.variant, material_map.mode) != scope:
        return _unknown("mapping_outside_scope")
    if material_map.fingerprint != authority.map_sha256:
        return _unknown("mapping_anchor_mismatch")
    if type(design) is not dict or type(native) is not NativeObservation:
        return _unknown("assembly_inputs_unverified")
    if (native.project_id, native.revision) != (authority.project_id, authority.revision):
        return _unknown("native_observation_outside_scope")
    try:
        plan = assembly_plan.resolve(design, native=dict(native.identities), fingerprint=authority.revision)
        pinned = plan["variant"] == authority.variant and plan_digest(plan) == authority.plan_sha256
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        return _unknown("assembly_inputs_unverified")
    if not pinned:
        return _unknown("assembly_anchor_mismatch")

    items = {r["object_id"]: r for r in plan["items"]}
    mapping = {r.object_id: r for r in material_map.objects}
    if mapping.keys() - items.keys():
        return _unknown("unobserved_mapping_object")
    fitted = {uid: r["state"] for uid, r in items.items() if r["state"] == "FIT"}
    missing = tuple(sorted(fitted.keys() - mapping.keys()))
    if missing:
        # A partial bill is not necessarily even a cost lower bound: extra
        # units can change whole-order tiers or MOQ for the same material.
        return _unknown("fitted_material_mapping_missing",
                        tuple(dict(object_id=uid) for uid in missing))

    counts = Counter((mapping[uid].module, mapping[uid].material) for uid in fitted)
    pricing_states = {mapping[uid].material: state for uid, state in fitted.items()}
    materials = set(pricing_states)
    losses = {r.material: r.units for r in material_map.loss}
    if losses.keys() - materials:
        return _unknown("batch_loss_outside_fitted_materials")
    if materials - losses.keys():
        return _unknown("batch_loss_missing",
                        tuple(dict(material=k) for k in sorted(materials - losses.keys())))

    demands = []
    charged = set()
    for (module, material), units in sorted(counts.items()):
        # Demand has a per-module field, but this loss is for the pooled
        # material. The first sorted module is only the serialization carrier.
        demands.append(boundary.Demand(module, material, units, 0 if material in charged else losses[material]))
        charged.add(material)
    return dict(status="READY" if demands else "EMPTY", reason=None, gaps=(),
                project_id=authority.project_id, revision=authority.revision, variant=authority.variant,
                mode=authority.mode, source_sha256=material_map.source.sha256, demands=tuple(demands),
                pricing_states=tuple(sorted(pricing_states.items())),
                excluded=tuple(dict(object_id=uid, state=r["state"]) for uid, r in items.items()
                               if uid not in fitted))


def estimate(limits: boundary.Boundary, mode, design, native: NativeObservation, material_map: MaterialMap,
             fees: boundary.Fees, *, authority: Authority, queries, records, evidence, now):
    """Use the real cost adapter on a complete selected assembly, without ordering."""
    if type(limits) is not boundary.Boundary or type(authority) is not Authority:
        raise ValueError("需当前工程边界和独立授权")
    if (limits.project_id, limits.revision, mode) != (authority.project_id, authority.revision, authority.mode):
        return dict(status="UNKNOWN", reason="cost_boundary_mismatch", demand=None, cost=None)
    demand = project(design, native, material_map, authority=authority)
    if demand["status"] != "READY":
        # The existing cost service requires a nonempty Demand list. An empty
        # assembly has no material demand, not necessarily zero whole-order fees.
        return dict(status="UNKNOWN", reason=demand["reason"] or "no_assembly_material_demand",
                    demand=demand, cost=None)
    # Candidate variant was already verified against the independent design
    # and mapping. Knowledge uses a different dimension: assembly state of
    # the demand. Never infer it from a variant label, or rewrite a quote,
    # query or access token to make a different state applicable.
    expected = dict(demand["pricing_states"])
    if (type(queries) is not dict or queries.keys() != expected.keys()
            or any(type(q) is not cost_inputs.MaterialQuery or q.context.assembly != expected[material]
                   for material, q in queries.items())):
        return dict(status="UNKNOWN", reason="cost_query_assembly_scope_unverified", demand=demand, cost=None)
    try:
        cost = cost_inputs.estimate(limits, mode, demand["demands"], fees, queries=queries, records=records,
                                    evidence=evidence, now=now, channel="local")
    except ValueError:
        return dict(status="UNKNOWN", reason="cost_inputs_unverified", demand=demand, cost=None)
    return dict(status=cost["status"], reason=None, demand=demand, cost=cost)
