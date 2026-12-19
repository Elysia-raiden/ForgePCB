"""Explain alternate assembly lots using the existing local, read-only gates.

Two lots are alternatives, not a combined order. Whole-lot valuations use R00
via assembly_cost_delta; this module never adds inventory, orders or quotes.
Table impacts are recheck obligations, not verification of existing TSV bytes.
"""
from collections import Counter
from dataclasses import dataclass
import re

from . import assembly_cost_delta, assembly_demand, assembly_plan, budget_compare, knowledge
from . import package_boundary_delta as process
from .project import digest


_ERRORS = (ValueError, TypeError, KeyError, AttributeError, RecursionError, ArithmeticError)
_TABLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")
_MONEY = ("known_lower_bound", "per_board_material", "procurement", "total")


def _label(v):
    return type(v) is str and bool(v) and v == v.strip() and v.isprintable()


def _sha(v):
    return type(v) is str and re.fullmatch("[0-9a-f]{64}", v) is not None


def _tick(v):
    return type(v) is int and v >= 0


@dataclass(frozen=True, repr=False)
class Scenario:
    costs: assembly_cost_delta.Frame
    package: process.Frame | None = None


@dataclass(frozen=True, repr=False)
class Review:
    """Supplied by the trusted local reviewer, never filled from an audit result.

    Covers the full design/plan/map of one scenario and its whole-batch cost
    manifest. Individual cost records additionally need current exact grants.
    An independent package review has its own exact candidate, inventory,
    policy and disclosed keys. Neither review authorizes actual procurement.
    """
    assembly: assembly_demand.Authority
    design_sha256: str
    valuation_sha256: str | None
    grants: tuple[knowledge.Access, ...] = ()
    package: process.Anchor | None = None
    process_keys: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, repr=False)
class Authority:
    project_id: str
    material: str
    package_id: str
    objects: tuple[str, ...]
    read_at: int
    before: Review | None
    after: Review | None


def design_fingerprint(design):
    """Fingerprint an independently retained design, not a grant or a readback."""
    return digest(["assembly-exposure-design:1", design])


def _scope(review):
    a = review.assembly
    return a.project_id, a.revision, a.variant, a.mode


def _cost_input(scenario, review, auth):
    if (type(scenario) is not Scenario or type(scenario.costs) is not assembly_cost_delta.Frame
            or type(review) is not Review or type(review.assembly) is not assembly_demand.Authority
            or review.assembly.project_id != auth.project_id or not _sha(review.design_sha256)):
        return None, None
    f = scenario.costs
    if ((f.limits.project_id, f.limits.revision, f.material_map.variant, f.mode) != _scope(review)
            or (f.native.project_id, f.native.revision) != _scope(review)[:2]):
        return None, None
    try:
        if (any(f.design.get(key, auth.project_id) != auth.project_id for key in ("project", "project_id"))
                or design_fingerprint(f.design) != review.design_sha256):
            return None, None
        demand = assembly_demand.project(f.design, f.native, f.material_map, authority=review.assembly)
        if demand["status"] not in ("READY", "EMPTY"):
            return None, None
        plan = assembly_plan.resolve(f.design, native=dict(f.native.identities), fingerprint=review.assembly.revision)
        if assembly_demand.plan_digest(plan) != review.assembly.plan_sha256:
            return None, None
        items = {row["object_id"]: row for row in plan["items"]}
        materials = {row.object_id: row.material for row in f.material_map.objects}
        # Scope comes from the trusted selection, not observed position,
        # designator, part hints, or a library name resembling the substitute.
        selected = set(auth.objects)
        if (not selected <= items.keys()
                or any(items[uid]["state"] == "FIT" and materials.get(uid) != auth.material for uid in selected)):
            return None, None
        parts = {row["object_id"]: row for row in f.design["parts"]}
        result = {uid: (items[uid], parts[uid]) for uid in selected}
    except _ERRORS:
        return None, None
    try:
        good_cost = (_sha(review.valuation_sha256)
                     and type(review.grants) is tuple
                     and all(type(g) is knowledge.Access for g in review.grants)
                     and len({g.context for g in review.grants}) == len(review.grants)
                     and f.as_of <= auth.read_at
                     and assembly_cost_delta.valuation_fingerprint(f, demand["demands"]) == review.valuation_sha256)
        return (f if good_cost else None), result
    except _ERRORS:
        return None, result


def _costs(a, b, auth):
    out = [None, None]
    if a is None and b is None:
        return out

    def bound(x, y):
        return assembly_cost_delta.Authority(
            x.assembly, y.assembly, budget_compare.Authority(
                auth.project_id, x.valuation_sha256, y.valuation_sha256, auth.read_at, x.grants, y.grants))

    if a is not None and b is not None:
        pair = assembly_cost_delta.compare(a, b, authority=bound(auth.before, auth.after))
        return [pair["before"], pair["after"]]
    i, item, review = (0, a, auth.before) if a is not None else (1, b, auth.after)
    # Read only the known side using its own existing authority in the paired
    # API. This never lends its policy, prices or anchors to the other lot.
    out[i] = assembly_cost_delta.compare(item, item, authority=bound(review, review))["before"]
    return out


def _process(scenario, review, auth):
    if (type(scenario) is not Scenario or type(review) is not Review
            or type(review.assembly) is not assembly_demand.Authority
            or type(review.package) is not process.Anchor or type(scenario.package) is not process.Frame):
        return "UNKNOWN", ()
    anchor = review.package
    point = anchor.point
    # An earlier candidate's authority or a package of the same display name
    # cannot validate this labor/lot scenario.
    if ((point.project_id, point.revision, point.mode, point.candidate_id) !=
            (auth.project_id, review.assembly.revision, review.assembly.mode, auth.package_id)
            or point.position not in auth.objects
            or review.assembly.project_id != auth.project_id or anchor.checked_at != auth.read_at):
        return "UNKNOWN", ()
    try:
        result = process.compare(scenario.package, None,
                   authority=process.Authority(anchor, anchor, review.process_keys))["before"]
    except _ERRORS:
        return "UNKNOWN", ()
    denied = tuple(row["key"][1] for row in result["dependencies"]
                   if row["key"][0] == "manufacturing" and row["status"] == "REJECT")
    return ("REJECT" if denied else "REVIEWED" if result["status"] == "COMPARABLE"
            else "UNKNOWN"), denied


def _placement(items):
    if items is None:
        return None
    c = Counter(item["installation"] or item["state"] for item, _ in items.values())
    return dict(machine=c["machine"], hand=c["hand"], dnp=c["DNP"], pad=c["PAD"])


def _pin_count(part):
    pins = part.get("pins")
    # The placement TSV consumes only the size. Count actual string keys:
    # integer-like strings are not normalized (so "01" and "1" count twice).
    return len(pins) if type(pins) is dict and all(map(_label, pins)) else None


def _table_impacts(before, after):
    if before is None or after is None:
        return None, None, {
            name: dict(status="UNKNOWN", gaps=("paired_intent_unverified",)) for name in _TABLES}
    issues = {name: set() for name in _TABLES}
    gaps = {name: set() for name in _TABLES}
    intent = set()

    def review(bom, cpl, left, right, old, new, p, q):
        # Full original tables hold all instances; machine companions only
        # read fields for instances actually furnished to that machine table.
        # Missing fields on the excluded side must not invent a machine gap.
        if not (left or right):
            return
        values = p.get("value"), q.get("value")
        pins = _pin_count(p), _pin_count(q)
        if (left and type(values[0]) is not str) or (right and type(values[1]) is not str):
            gaps[bom].add("value_unverified")
            gaps[cpl].add("value_unverified")
        elif left and right and values[0] != values[1]:
            issues[bom].add("component_value_changed")
            issues[cpl].add("component_value_changed")
        if (left and pins[0] is None) or (right and pins[1] is None):
            gaps[cpl].add("pin_count_unverified")
        elif left and right and pins[0] != pins[1]:
            issues[cpl].add("pin_count_changed")
        if left != right:
            issues[bom].add("machine_membership_changed")
            issues[cpl].add("machine_membership_changed")
        else:
            for reason, a, b in (
                    ("designator_changed", old["designator"], new["designator"]),
                    ("footprint_changed", p["footprint"]["name"], q["footprint"]["name"])):
                if a != b:
                    issues[bom].add(reason)
                    issues[cpl].add(reason)
            if old["pose"] != new["pose"]:
                issues[cpl].add("pose_changed")

    for uid, (old, p) in before.items():
        new, q = after[uid]
        if old["state"] != new["state"] or old["installation"] != new["installation"]:
            intent.add("placement_intent_changed")
        review("bom.tsv", "positions.tsv", True, True, old, new, p, q)
        review("assembly-bom.tsv", "assembly-positions.tsv", old["included"], new["included"],
               old, new, p, q)
    coverage = {name: dict(status="UNKNOWN" if missing else "COMPARED", gaps=tuple(sorted(missing)))
                for name, missing in gaps.items()}
    # Older callers looking only at recheck still see a gap as a reason to
    # review, not an empty difference. Known changes remain alongside gaps.
    recheck = {name: tuple(sorted(issues[name] | gaps[name])) for name in _TABLES if issues[name] or gaps[name]}
    return recheck, tuple(sorted(intent)), coverage


def _amounts(cost):
    if cost is None or cost["reason"] is not None:
        return dict(status="UNKNOWN", quantity=None, currency=None, as_of=None, **dict.fromkeys(_MONEY))
    return {key: cost[key] for key in ("status", "quantity", "currency", "as_of", *_MONEY)}


def explain(before: Scenario | None, after: Scenario | None, *, authority: Authority | None):
    """Local controlled output; no order, manufacturing, or edit permission.

    Exact scenario differences are arithmetic, not a price attributed solely
    to the substitute. Partial floors stand separately; subtracting them
    would not prove a lower bound on the real change. No cross-lot common
    stock claim is inferred from equal quantities, source names or amounts.
    Table reasons cover only the selected stable instances and known intents;
    an empty reason list never endorses the actual table, other instances or
    the absence of additional changes. Table coverage is for selected intent
    fields, not a statement about existing table bytes. Process review is only
    for the exact approved package position, not a manufacturing process release.
    Withheld plan, cost or process evidence never stands in for another arm.
    """
    if not (type(authority) is Authority and _label(authority.project_id) and _label(authority.material)
            and _label(authority.package_id) and _tick(authority.read_at)
            and type(authority.objects) is tuple and authority.objects
            and all(map(_label, authority.objects)) and len(set(authority.objects)) == len(authority.objects)):
        authority = None
    reviews = (None, None) if authority is None else (authority.before, authority.after)
    inputs = [(None, None)] * 2 if authority is None else [
        _cost_input(case, review, authority) for case, review in zip((before, after), reviews)]
    cases = [None, None] if authority is None else _costs(inputs[0][0], inputs[1][0], authority)
    processes = [("UNKNOWN", ())] * 2 if authority is None else [
        _process(case, review, authority) for case, review in zip((before, after), reviews)]
    tables, intent, table_coverage = _table_impacts(inputs[0][1], inputs[1][1])
    sides = [dict(placement=_placement(items), cost=_amounts(cost),
                  process=status, hard_prohibitions=denied)
             for (_, items), cost, (status, denied) in zip(inputs, cases, processes)]
    a, b = cases
    exact = (a is not None and b is not None and a["reason"] is None and b["reason"] is None
             and a["mode"] == b["mode"] and a["basis"] == b["basis"]
             and a["currency"] is not None and a["currency"] == b["currency"])
    delta = {k: b[k] - a[k] if exact and type(a[k]) is int and type(b[k]) is int else None for k in _MONEY[1:]}
    status = ("REJECT" if any(side["process"] == "REJECT" or side["cost"]["status"] == "REJECT" for side in sides)
              else "UNKNOWN" if any(row["status"] == "UNKNOWN" for row in table_coverage.values())
              or delta["total"] is None or
              any(side["process"] == "UNKNOWN" or side["cost"]["status"] == "UNKNOWN" for side in sides)
              else "EXPLAINED")
    return dict(status=status, before=sides[0], after=sides[1], exact_cost_delta=delta,
                tables_to_recheck=tables, table_coverage=table_coverage, intent_recheck=intent,
                joint_procurement="UNKNOWN",
                authorizes_purchase=False, authorizes_manufacturing=False)
