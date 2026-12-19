"""Y02: compare actual assembly demand using authorized batch valuations.

The producer independently pins each resolved assembly/material map and each
cost snapshot. Budget snapshots are not minted from observed demands to
make a comparison pass. This service never orders, allocates or authorizes.
"""
from dataclasses import asdict, dataclass, replace

from . import assembly_demand, boundary, budget_compare, cost_inputs
from .project import canonical, digest


_METRICS = ("per_board_material", "procurement", "total", "hard_limit", "target")


def _text(value):
    return type(value) is str and bool(value) and value == value.strip()


def _money(value, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError("需要已确认的合规数量或金额")
    return value


@dataclass(frozen=True, repr=False)
class Frame:
    design: dict
    native: assembly_demand.NativeObservation
    material_map: assembly_demand.MaterialMap
    limits: boundary.Boundary
    mode: str
    basis: str
    as_of: int
    fees: boundary.Fees
    queries: tuple[cost_inputs.MaterialQuery, ...] = ()
    records: tuple[budget_compare.RecordAt, ...] = ()

    def __post_init__(self):
        if (type(self.design) is not dict or type(self.native) is not assembly_demand.NativeObservation
                or type(self.material_map) is not assembly_demand.MaterialMap or type(self.limits) is not boundary.Boundary
                or not _text(self.mode) or not _text(self.basis) or type(self.fees) is not boundary.Fees
                or type(self.queries) is not tuple or any(type(q) is not cost_inputs.MaterialQuery for q in self.queries)
                or type(self.records) is not tuple or any(type(r) is not budget_compare.RecordAt for r in self.records)):
            raise ValueError("需要固定装配、工程成本口径和本地估价输入")
        _money(self.as_of)


@dataclass(frozen=True)
class Authority:
    before_assembly: assembly_demand.Authority
    after_assembly: assembly_demand.Authority
    budget: budget_compare.Authority

    def __post_init__(self):
        if (type(self.before_assembly) is not assembly_demand.Authority
                or type(self.after_assembly) is not assembly_demand.Authority
                or type(self.budget) is not budget_compare.Authority):
            raise ValueError("需要各自独立确认的装配和估价授权")


def _snapshot(frame, demands):
    return budget_compare.CostSnapshot(frame.limits, frame.mode, frame.basis, frame.as_of, demands,
                                       frame.fees, frame.queries, frame.records)


def valuation_fingerprint(frame, demands):
    """Capture the trusted valuation manifest without reading quote bodies.

    Nonempty valuations use the existing budget snapshot format verbatim.
    A proven empty assembly binds the batch economics and fees instead; no
    material query or record is used to value it.
    """
    if (type(frame) is not Frame or type(demands) is not tuple
            or any(type(d) is not boundary.Demand for d in demands)):
        raise ValueError("需要已核的真实整批需求")
    if demands:
        return _snapshot(frame, demands).fingerprint
    if frame.queries:
        raise ValueError("空装配不应访问物料报价")
    limits = frame.limits
    return digest(["assembly-cost-fees-only:1", limits.project_id, limits.revision, frame.mode, frame.basis,
                   frame.as_of, sorted((asdict(f) for f in limits.facts), key=canonical), asdict(frame.fees)])


def _unverified(reason):
    # No raw assembly diagnostics, record IDs, quantities or input metadata
    # from a side whose independent binding did not verify.
    return dict(status="UNKNOWN", reason=reason, assembly="UNKNOWN", revision=None, mode=None, basis=None,
                as_of=None, quantity=None, currency=None, hard_limit=None, target=None, known_lower_bound=None,
                per_board_material=None, procurement=None, total=None, pending=(), material_gaps=(), fee_gap=None)


def _check_originals(snapshot, queries, grants, read_at):
    """Check bodies only behind both exact grants and the fixed full manifest.

    A failure is attributed by the declared keys in each licensed slice,
    not by the possibly replaced body's claimed material or source. Leave
    actual knowledge selection and cost arithmetic to the existing services.
    """
    economic = boundary.evaluate(snapshot.limits, snapshot.mode, (("economic", "quantity"),
                                                                   ("economic", "currency")))
    cash = economic["dimensions"]["economic"]
    if (economic["pending"] or type(cash["quantity"]["value"]) is not int
            or cash["quantity"]["value"] < 1 or not _text(cash["currency"]["value"])):
        return snapshot, queries, set()

    declared = {row.fingerprint: row for row in snapshot.records}
    fresh = {g.context: g for g in grants}
    slices = {}
    for q in queries:
        now, then = fresh.get(q.context), q.access
        if (then is None or then.context != q.context or not then.granted_at <= snapshot.as_of < then.expires_at
                or now is None or not now.granted_at <= read_at < now.expires_at):
            continue
        keys = set(then.record_hashes).intersection(declared)
        if keys.issubset(now.record_hashes):
            slices[q.context] = keys
    damaged, possibly_relevant = set(), set()
    for key in sorted(set().union(*slices.values())):
        row = declared[key]
        try:
            if row.record.fingerprint == key:
                continue
        except (ValueError, TypeError, RecursionError):
            pass
        damaged.add(key)
        # The proof metadata is pinned separately from the suspect body.
        # Missing, withdrawn or out-of-time proof cannot supply an eligible
        # stock/quote. An otherwise live proof might, so do not select any
        # remaining offer for an affected material as a unique price.
        proof = row.evidence
        if proof is not None and not proof.withdrawn and proof.reviewed_at <= snapshot.as_of < proof.expires_at:
            possibly_relevant.add(key)

    if not damaged:
        return snapshot, queries, set()
    blocked = {ctx.model for ctx, keys in slices.items() if keys & possibly_relevant}
    # Do not accidentally make a previously incomplete disclosure slice
    # complete by omitting a damaged declaration from the local view.
    queries = tuple(q if q.context in slices else replace(q, access=None) for q in queries
                    if q.context.model not in blocked)
    projected = replace(snapshot, records=tuple(row for row in snapshot.records if row.fingerprint not in damaged))
    return projected, queries, blocked


def _prepare(frame, assembly, authority, *, before):
    anchor = authority.before_sha256 if before else authority.after_sha256
    read_at = authority.read_at
    if ((frame.limits.project_id, frame.limits.revision, frame.mode) !=
            (assembly.project_id, assembly.revision, assembly.mode)
            or any(frame.design.get(field, assembly.project_id) != assembly.project_id
                   for field in ("project", "project_id"))):
        return None, _unverified("assembly_boundary_mismatch")
    if frame.as_of > read_at:
        return None, _unverified("future_valuation")
    try:
        actual = assembly_demand.project(frame.design, frame.native, frame.material_map, authority=assembly)
        if actual["status"] not in ("READY", "EMPTY"):
            return None, _unverified("assembly_demand_unverified")
        if actual["status"] == "EMPTY":
            if frame.queries:
                return None, _unverified("cost_query_outside_assembly_scope")
            if valuation_fingerprint(frame, ()) != anchor:
                return None, _unverified("snapshot_binding_mismatch")
            return None, _fees_only(frame)
        snapshot = _snapshot(frame, actual["demands"])
        if snapshot.fingerprint != anchor:
            return None, _unverified("snapshot_binding_mismatch")

        expected = dict(actual["pricing_states"])
        queries = tuple(q for q in snapshot.queries if q.context.model in expected and
                        (q.context.project, q.context.revision, q.context.scenario, q.context.assembly) ==
                        (assembly.project_id, assembly.revision, assembly.mode, expected[q.context.model]))
        # Extra descriptors do not provide evidence about a fitted material.
        # The original immutable snapshot (including any rejected descriptor)
        # has already been compared with the independent anchor.
        access = authority.before_access if before else authority.after_access
        checked, queries, blocked = _check_originals(snapshot, queries, access, read_at)
        if checked is not snapshot or queries != snapshot.queries or len(queries) != len(expected):
            return None, _with_query_gaps(checked, queries, expected, blocked, authority, before=before)
        return snapshot, None
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
        return None, _unverified("cost_inputs_unverified")


def _fees_only(frame):
    # R00 rejects an empty Demand list. Do not invent a zero-priced line.
    # Reuse its real boundary evaluation; no quote/inventory arithmetic is
    # needed once a complete assembly projection proves no materials.
    required = ("quantity", "currency", "hard_limit")
    checked = boundary.evaluate(frame.limits, frame.mode, tuple(("economic", k) for k in required))
    cash = checked["dimensions"]["economic"]
    pending = [k for k in required if ("economic", k) in checked["pending"]]
    case = _unverified(None) | dict(assembly="EMPTY", revision=frame.limits.revision, mode=frame.mode,
                                    basis=frame.basis, as_of=frame.as_of, pending=tuple(pending))
    if "quantity" in pending or "currency" in pending:
        return case
    quantity = _money(cash["quantity"]["value"], minimum=1)
    currency = cash["currency"]["value"]
    if not _text(currency):
        raise ValueError("需要明确的项目币种")
    hard = None if "hard_limit" in pending else _money(cash["hard_limit"]["value"])
    t = cash.get("target")
    target = _money(t["value"]) if t is not None and t["state"] == "confirmed" else None
    fees = frame.fees
    if not _text(fees.as_of):
        raise ValueError("需要已固定的费用时点")
    fee_gap = "fee_currency_mismatch" if fees.currency != currency else None
    known, missing_fee = 0, False
    for name in ("board", "assembly", "stencil", "one_off"):
        amount = None if fee_gap else getattr(fees, name)
        if amount is None:
            pending.append("fees:" + name)
            missing_fee = True
        else:
            known += _money(amount)
    status = "REJECT" if hard is not None and known > hard else "UNKNOWN" if pending else "COMPARABLE"
    return case | dict(status=status, quantity=quantity, currency=currency, hard_limit=hard, target=target,
                       known_lower_bound=known, per_board_material=0, procurement=0,
                       total=None if missing_fee else known, pending=tuple(pending), fee_gap=fee_gap)


def _priced(case):
    return (_unverified(case["reason"]) if case["reason"] is not None else case | {"assembly": "READY"})


def _single(snapshot, authority, *, before, projection=False):
    # The other side cannot be passed to the nonempty intake. Reuse the
    # exact authorized side in both argument positions only to get its one
    # valuation. This does not add any readable record or retag any token.
    anchor = authority.before_sha256 if before else authority.after_sha256
    access = authority.before_access if before else authority.after_access
    if projection:
        # Only called on a filtered projection of an already pinned snapshot.
        # The local view fingerprint is not an independent valuation anchor:
        # it binds these in-memory inputs for the estimator, never new rights.
        anchor = snapshot.fingerprint
        scopes = {q.context for q in snapshot.queries}
        access = tuple(grant for grant in access if grant.context in scopes)
    single = replace(authority, before_sha256=anchor, after_sha256=anchor, before_access=access, after_access=access)
    return _priced(budget_compare.compare(snapshot, snapshot, authority=single)["before"])


def _no_price_queries(snapshot):
    # Material demand is still real and nonempty. The real R00 estimator
    # determines the fee floor with no source lookup, quotes, or stock claims.
    economics = boundary.evaluate(snapshot.limits, snapshot.mode, (("economic", "currency"),
                                                                  ("economic", "quantity")))
    fees, fee_gap = snapshot.fees, None
    if not economics["pending"]:
        code = economics["dimensions"]["economic"]["currency"]["value"]
        if fees.currency != code:
            fees = replace(fees, currency=code, board=None, assembly=None, stencil=None, one_off=None)
            fee_gap = "fee_currency_mismatch"
    priced = boundary.estimate(snapshot.limits, snapshot.mode, snapshot.demands, {}, {}, fees)
    return _unverified(None) | dict(
        status=priced["status"], assembly="READY", revision=snapshot.limits.revision, mode=snapshot.mode,
        basis=snapshot.basis, as_of=snapshot.as_of, quantity=priced.get("quantity"),
        currency=priced.get("currency"), hard_limit=priced.get("hard_limit"), target=priced.get("target"),
        known_lower_bound=priced.get("known_spend"), pending=tuple(priced["pending"]), fee_gap=fee_gap)


def _with_query_gaps(snapshot, queries, expected, blocked, authority, *, before):
    priced_materials = {q.context.model for q in queries}
    missing = sorted(expected.keys() - priced_materials)
    if not queries:
        case = _no_price_queries(snapshot)
        pending = case["pending"]
    else:
        # R00 pools by exact material. Include ALL module lines and batch
        # loss for each remaining material, with the same fees and limits.
        # This preserves MOQ/tiers/inventory, so the component subtotal plus
        # fees is a lower bound even when other disjoint materials lack a
        # usable query. It is never an exact whole-basket price in that case.
        part = replace(snapshot, queries=queries, demands=tuple(
            demand for demand in snapshot.demands if demand.material in priced_materials))
        case = _single(part, authority, before=before, projection=True)
        if not missing or case["reason"] is not None:
            return case
        pending = case["pending"]
        if case["quantity"] is not None:
            pending += tuple(f"{kind}:{material}" for material in missing for kind in ("stock", "quote"))
    gaps = (*case["material_gaps"], *(dict(
        material=material, gaps=("cost_original_unverified" if material in blocked else "cost_query_unavailable",),
        source_issues=()) for material in missing))
    return case | dict(status="REJECT" if case["status"] == "REJECT" else "UNKNOWN",
                       per_board_material=None, procurement=None, total=None, pending=pending,
                       material_gaps=tuple(sorted(gaps, key=lambda gap: gap["material"])))


def _combine(before, after, *, force=None):
    # Only the mixed/empty comparison path needs subtraction here; normal
    # material pricing and its comparisons use budget_compare directly.
    if force is not None:
        reason = force
    elif before["reason"] or after["reason"]:
        reason = "comparison_inputs_unverified"
    elif before["mode"] != after["mode"]:
        reason = "different_mode"
    elif before["basis"] != after["basis"]:
        reason = "different_accounting_basis"
    elif before["currency"] is None or after["currency"] is None:
        reason = "currency_unconfirmed"
    elif before["currency"] != after["currency"]:
        reason = "different_currency"
    else:
        reason = None
    differences = {k: after[k] - before[k] if reason is None and
                   type(before[k]) is int and type(after[k]) is int else None for k in _METRICS}
    compared = sum(differences[k] is not None for k in _METRICS[:3])
    state = "COMPARED" if compared == 3 else "PARTIAL" if compared else "UNKNOWN"
    changed = (None if before["quantity"] is None or after["quantity"] is None
               else before["quantity"] != after["quantity"])
    return dict(status=state, reason=reason or (None if state == "COMPARED" else "incomplete_cost_evidence"),
                before=before, after=after, differences=differences, quantity_changed=changed)


def compare(before, after, *, authority):
    """Return two independently pinned local cost outcomes and exact deltas.

    Material quantities are never exported by module. Pooled batch loss is
    passed unchanged from assembly_demand; its serialization module is not a
    cost allocation. No hold, rejection or uncertain side grants permission.
    """
    if type(before) is not Frame or type(after) is not Frame or type(authority) is not Authority:
        raise ValueError("需要两个真实装配帧和独立的本地比较授权")
    budget = authority.budget
    if ((before.limits.project_id, after.limits.project_id, authority.before_assembly.project_id,
         authority.after_assembly.project_id) != (budget.project_id,) * 4):
        return dict(status="UNKNOWN", reason="project_mismatch", before=None, after=None,
                    differences=None, quantity_changed=None, authorizes_purchase=False)
    a, prior = _prepare(before, authority.before_assembly, budget, before=True)
    b, current = _prepare(after, authority.after_assembly, budget, before=False)
    if a is not None and b is not None:
        actual = budget_compare.compare(a, b, authority=budget)
        prior, current = _priced(actual["before"]), _priced(actual["after"])
        if a.mode != b.mode and prior["reason"] is None and current["reason"] is None:
            actual = _combine(prior, current, force="different_mode")
        result = actual | dict(before=prior, after=current)
    else:
        if a is not None:
            prior = _single(a, budget, before=True)
        if b is not None:
            current = _single(b, budget, before=False)
        result = _combine(prior, current)
    return result | dict(authorizes_purchase=False)
