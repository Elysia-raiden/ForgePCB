"""Y01/Y02: local comparison of independently authorized cost snapshots.

A snapshot's valuation time is not the time at which a person is allowed to read
it. The trusted caller supplies both snapshots' anchors and current disclosure
authorizations. Candidate costs use the existing estimator; no sources or
amounts are borrowed between cases. This is not a purchasing or billing action.
"""
from dataclasses import asdict, dataclass, replace
import re

from . import boundary, cost_inputs, knowledge
from .project import canonical, digest


def _text(value):
    return type(value) is str and bool(value) and value == value.strip()


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _tick(value):
    return type(value) is int and value >= 0


def _typed(rows, cls):
    return type(rows) is tuple and all(type(r) is cls for r in rows)


@dataclass(frozen=True)
class RecordAt:
    """A trusted snapshot's declared record key, original and evidence metadata.

    Keep the declared fingerprint separate, so snapshot verification and
    access filtering need not hash price content before checking current rights.
    """
    fingerprint: str
    record: knowledge.Record
    evidence: knowledge.Evidence | None = None

    def __post_init__(self):
        if (not _hex(self.fingerprint) or type(self.record) is not knowledge.Record
                or (self.evidence is not None and type(self.evidence) is not knowledge.Evidence)):
            raise ValueError("需要已登记物料记录及原件定位")


@dataclass(frozen=True)
class CostSnapshot:
    limits: boundary.Boundary
    mode: str
    basis: str
    as_of: int
    demands: tuple[boundary.Demand, ...]
    fees: boundary.Fees
    queries: tuple[cost_inputs.MaterialQuery, ...]
    records: tuple[RecordAt, ...] = ()

    def __post_init__(self):
        if (type(self.limits) is not boundary.Boundary or not _text(self.mode) or not _text(self.basis)
                or not _tick(self.as_of) or not _typed(self.demands, boundary.Demand)
                or not self.demands or type(self.fees) is not boundary.Fees
                or not _typed(self.queries, cost_inputs.MaterialQuery) or not _typed(self.records, RecordAt)
                or len({q.context.model for q in self.queries}) != len(self.queries)
                or len({r.fingerprint for r in self.records}) != len(self.records)):
            raise ValueError("需要明确预算口径、估价时点、完整需求和唯一物料记录登记")

    @property
    def fingerprint(self):
        """For an independently held manifest; does not access quote bodies."""
        bounds = self.limits
        return digest(["budget-snapshot:1", bounds.project_id, bounds.revision, self.mode, self.basis,
                       self.as_of, sorted((asdict(f) for f in bounds.facts), key=canonical),
                       sorted((asdict(d) for d in self.demands), key=canonical), asdict(self.fees),
                       sorted((asdict(q) for q in self.queries), key=canonical),
                       sorted(((r.fingerprint, None if r.evidence is None else asdict(r.evidence))
                               for r in self.records), key=lambda item: item[0])])


@dataclass(frozen=True)
class Authority:
    """Two allowed snapshots and separate current, exact-context rights to read.

    Supplying a past read token in CostSnapshot alone never grants access now.
    A token may be used in both roles if it actually covers both times. This
    envelope is supplied by the trusted local caller, not minted here.
    """
    project_id: str
    before_sha256: str
    after_sha256: str
    read_at: int
    before_access: tuple[knowledge.Access, ...] = ()
    after_access: tuple[knowledge.Access, ...] = ()

    def __post_init__(self):
        if (not _text(self.project_id) or not _hex(self.before_sha256) or not _hex(self.after_sha256)
                or not _tick(self.read_at)):
            raise ValueError("需要本次可信读取时点和两套预算锚点")
        for grants in (self.before_access, self.after_access):
            if not _typed(grants, knowledge.Access) or len({g.context for g in grants}) != len(grants):
                raise ValueError("每侧只能给每一精确查询一个当前许可")


def _active(token, context, at):
    return (token is not None and token.context == context and token.granted_at <= at < token.expires_at)


def _matching_records(frame, current, read_at):
    granted = {permit.context: permit for permit in current}
    declared = {row.fingerprint for row in frame.records}
    allowed = {}
    for query in frame.queries:
        fresh = granted.get(query.context)
        if not (_active(query.access, query.context, frame.as_of) and _active(fresh, query.context, read_at)):
            continue
        snapshot_keys = declared.intersection(query.access.record_hashes)
        if not snapshot_keys <= set(fresh.record_hashes):
            # Selecting only a visible subset of one material's authorized
            # snapshot could turn conflicting stock or offers into a false
            # unique result. Leave that material unknown, not the other lots.
            continue
        for fingerprint in snapshot_keys:
            allowed.setdefault(fingerprint, set()).add((query.context, query.subject))

    records, evidence, projected = [], {}, {}
    for row in frame.records:
        contexts = allowed.get(row.fingerprint)
        if not contexts:
            continue  # no read or digest of a denied price, even for the old case
        record = row.record
        if record.fingerprint != row.fingerprint:
            raise ValueError("已授权物料记录不对应固定快照")
        scope = (record.context, record.subject)
        # Authentic does not mean comparable: a licensed catalog can contain
        # other topics, revisions or assembly states. Only exact material
        # candidates can participate in the existing cost estimator.
        if scope not in contexts or type(record.value) is not knowledge.Material:
            continue
        records.append(record)
        projected.setdefault(scope, []).append(row.fingerprint)
        if row.evidence is not None:
            evidence[row.fingerprint] = row.evidence

    # The estimator shares one record pool across queries. Do not let a row
    # admitted for one query pass another query's old token when its current
    # access has narrowed. Narrow only after checking the entire historical
    # slice above, so an unobservable competing quote cannot become unique.
    queries = {}
    for query in frame.queries:
        keys = projected.get((query.context, query.subject), ())
        permit = replace(query.access, record_hashes=tuple(sorted(keys))) if keys else None
        queries[query.context.model] = replace(query, access=permit)
    return tuple(records), evidence, queries


def _case_unknown(frame, reason):
    return dict(status="UNKNOWN", reason=reason, revision=frame.limits.revision, mode=frame.mode,
                basis=frame.basis, as_of=frame.as_of, quantity=None, currency=None, hard_limit=None,
                target=None, known_lower_bound=None, per_board_material=None, procurement=None,
                total=None, pending=(), material_gaps=(), fee_gap=None)


def _case(frame, anchor, grants, read_at):
    if frame.as_of > read_at:
        return _case_unknown(frame, "future_valuation")
    try:
        if frame.fingerprint != anchor:
            return _case_unknown(frame, "snapshot_binding_mismatch")
        queries = {q.context.model: q for q in frame.queries}
        if (queries.keys() != {d.material for d in frame.demands}
                or any((q.context.project, q.context.revision, q.context.scenario) !=
                       (frame.limits.project_id, frame.limits.revision, frame.mode)
                       for q in queries.values())):
            return _case_unknown(frame, "query_outside_snapshot")
        # Like cost_inputs, do not inspect prices until the project quantity
        # and accounting currency are confirmed. No cost policy is inferred.
        plan = boundary.evaluate(frame.limits, frame.mode, (("economic", "quantity"),
                                                            ("economic", "currency")))
        cash = plan["dimensions"]["economic"]
        if not plan["pending"] and (type(cash["quantity"]["value"]) is not int
                                    or cash["quantity"]["value"] <= 0
                                    or not _text(cash["currency"]["value"])):
            return _case_unknown(frame, "budget_inputs_unverified")
        if plan["pending"]:
            records, evidence = (), {}
        else:
            records, evidence, queries = _matching_records(frame, grants, read_at)
        priced = cost_inputs.estimate(frame.limits, frame.mode, frame.demands, frame.fees,
                                      queries=queries, records=records, evidence=evidence,
                                      now=frame.as_of, channel="local")
    except (ValueError, TypeError, RecursionError):
        return _case_unknown(frame, "cost_snapshot_unverified")
    return dict(status=priced["status"], reason=None, revision=frame.limits.revision, mode=frame.mode,
                basis=frame.basis, as_of=frame.as_of, quantity=priced.get("quantity"),
                currency=priced.get("currency"), hard_limit=priced.get("hard_limit"),
                target=priced.get("target"), known_lower_bound=priced.get("known_spend"),
                per_board_material=priced["per_board_material"], procurement=priced["procurement"],
                total=priced["total"], pending=tuple(priced["pending"]), fee_gap=priced["fee_gap"],
                material_gaps=tuple(dict(material=r["material"], gaps=r["gaps"],
                                         source_issues=r["visible_source_issues"])
                                    for r in priced["reconciliation"] if r["gaps"]))


_COST_METRICS = ("per_board_material", "procurement", "total")
_LIMIT_METRICS = ("hard_limit", "target")


def compare(before: CostSnapshot, after: CostSnapshot, *, authority: Authority):
    """Return exact after-minus-before values, not differences of lower bounds."""
    if type(before) is not CostSnapshot or type(after) is not CostSnapshot or type(authority) is not Authority:
        raise ValueError("需要两套预算快照和当前本地授权")
    if (before.limits.project_id, after.limits.project_id) != (authority.project_id, authority.project_id):
        return dict(status="UNKNOWN", reason="project_mismatch", before=None, after=None, differences=None,
                    quantity_changed=None)

    prior = _case(before, authority.before_sha256, authority.before_access, authority.read_at)
    current = _case(after, authority.after_sha256, authority.after_access, authority.read_at)
    if prior["reason"] or current["reason"]:
        reason = "comparison_inputs_unverified"
    elif prior["basis"] != current["basis"]:
        reason = "different_accounting_basis"
    elif prior["currency"] is None or current["currency"] is None:
        reason = "currency_unconfirmed"
    elif prior["currency"] != current["currency"]:
        reason = "different_currency"
    else:
        reason = None
    differences = {k: current[k] - prior[k] if reason is None and
                   type(prior[k]) is int and type(current[k]) is int else None
                   for k in (*_COST_METRICS, *_LIMIT_METRICS)}
    compared = sum(differences[k] is not None for k in _COST_METRICS)
    state = "COMPARED" if compared == len(_COST_METRICS) else "PARTIAL" if compared else "UNKNOWN"
    count_changed = None if prior["quantity"] is None or current["quantity"] is None else (
        prior["quantity"] != current["quantity"])
    return dict(status=state, reason=reason or ("incomplete_cost_evidence" if state != "COMPARED" else None),
                before=prior, after=current, differences=differences, quantity_changed=count_changed)
