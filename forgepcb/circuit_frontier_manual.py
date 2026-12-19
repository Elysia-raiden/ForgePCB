"""Consume independent D3 timing admissions without issuing or retiming them."""
from dataclasses import asdict, dataclass
from pathlib import Path

from . import check_plan, circuit_frontier_audit as audit, rule_inputs
from .configuration_verification import dispatch_inputs
from .project import canonical, digest
from .receipts import CheckResult, assess_evidence
from .source_checks import Source

_CHECK = "power.timing"
_REF = "forgepcb.timing-review-anchor"


@dataclass(frozen=True)
class TimingBinding:
    issuer_id: str
    store_id: str
    store_path: str
    clock_domain: str

    def __post_init__(self):
        names = (self.issuer_id, self.clock_domain)
        if (not audit._sha(self.store_id) or type(self.store_path) is not str
                or not Path(self.store_path).is_absolute() or "\0" in self.store_path
                or not all(type(x) is str and 0 < len(x) <= 256 and x == x.strip() and "\0" not in x
                           for x in names)):
            raise ValueError("independently provisioned timing controller binding required")


@dataclass(frozen=True, repr=False)
class TimingInput:
    """Head and observation-clock limit independently retained by the caller."""
    authority: object
    head: object
    as_of: int

    def __post_init__(self):
        if not audit._nat(self.as_of):
            raise ValueError("trusted timing clock boundary required")


def _bound(owner, source):
    if owner.timing is None:
        if source is not None:
            raise ValueError("timing controller not provisioned")
        return None
    try:
        from . import timing_admission as controlled
    except ImportError as exc:
        raise ValueError("independent timing issuer is unavailable") from exc
    if type(source) is not TimingInput or type(source.authority) is not controlled.TimingAuthority:
        raise ValueError("timing authority and external head required")
    authority, binding = source.authority, owner.timing
    if (type(source.head) is not controlled.TimingHead or
            (authority.issuer_id, authority.store_id, str(authority.store_path),
             authority.origin, authority.project_id, authority.clock_domain) !=
            (binding.issuer_id, binding.store_id, binding.store_path,
             owner.origin, owner.project, binding.clock_domain)):
        raise ValueError("timing controller does not match the externally provisioned owner")
    return controlled


def checkpoint(owner, source):
    controlled = _bound(owner, source)
    if controlled is None:
        return None
    verified = controlled.read_head(authority=source.authority, expected_head=source.head)
    if verified != source.head:
        raise ValueError("independent timing head changed")
    return dict(sequence=source.head.sequence, sha256=source.head.sha256, as_of=source.as_of)


def inventory(owner, source, workspace, pin):
    controlled = _bound(owner, source)
    if controlled is None:
        return None
    result = controlled.read_inventory(workspace, authority=source.authority,
                                       expected_head=source.head, expected_pin=pin)
    if (type(result) is not controlled.TimingInventory or result.head != source.head
            or type(result.observations) is not tuple or len(result.observations) > 4096
            or type(result.pending_operations) is not tuple or len(result.pending_operations) > 4096):
        raise ValueError("independent timing inventory unavailable")
    return result


def observation(owner, source, workspace, pin, operation):
    controlled = _bound(owner, source)
    if controlled is None or type(operation) is not str or not operation or len(operation) > 256:
        raise ValueError("exact timing observation locator required")
    just_read = controlled.read_observation(workspace, authority=source.authority, expected_head=source.head,
                                            expected_pin=pin, operation=operation)
    if type(just_read) is not controlled.TimingAdmission or just_read.operation != operation:
        raise ValueError("exact timing observation not recovered by the external issuer")
    return just_read


def checked(owner, source, item, point):
    """Independently bind a D3 admission to the Workspace plan, not a receipt's claims."""
    controlled = _bound(owner, source)
    if controlled is None or type(item) is not controlled.TimingAdmission:
        raise ValueError("timing admission has not been recovered from the independent issuer")
    case, logical = point["context"], point["logical"]
    task = case["task"]
    report, catalog, _ = dispatch_inputs(case)
    if report["status"] != "PLANNED":
        raise ValueError("the current independent timing catalogue is unavailable")
    bind = report["binding"]
    expected_cut = dict(origin=owner.origin, workspace_pin=point["workspace_pin"],
                        event_checkpoint=case["checkpoint"], event_sequence=point["sequence"],
                        task_generation=point["generation"], project_id=owner.project,
                        revision=point["revision"], domain="logical", mode=task.mode,
                        snapshot_sha256=bind["snapshot_sha256"], catalog_sha256=bind["catalog_sha256"])
    activation = item.activation
    if (type(item.cut) is not controlled.TimingCut or asdict(item.cut) != expected_cut
            or type(activation) is not check_plan.ActivationKey
            or type(item.anchor_source) is not Source or item.anchor_source.reference != _REF
            or type(item.edge_source) is not Source
            or item.clock_domain != owner.timing.clock_domain):
        raise ValueError("timing admission cut, original source or activation mismatch")
    source_in_task, = [registered for registered, _ in task.sources if registered.reference == _REF]
    if source_in_task != item.anchor_source:
        raise ValueError("timing anchor has been removed or replaced")
    plan = rule_inputs.precheck(logical, catalog)
    row, = (a for a in plan["activations"] if a["check_id"] == _CHECK and a["hard"] is True
            and a["applicability"] == "APPLICABLE"
            and check_plan.activation_key(plan, a, generation=task.generation) == activation)
    if sum(m["target"] == asdict(activation) and m["hard"] is True for m in report["manual_pending"]) != 1:
        raise ValueError("timing source does not correspond to the manual pending row")
    if (activation.check_id != _CHECK or activation.mode != task.mode
            or row["domain"] != "logical" or row["mode"] != task.mode or not audit._sha(row["input_hash"])):
        raise ValueError("the independent activation is not the current hard manual timing scope")
    ticket = item.result
    if (type(ticket) is not CheckResult or (ticket.revision, ticket.key, ticket.input_hash) !=
            (point["revision"], (_CHECK, activation.scope), row["input_hash"])
            or item.result_sha256 != digest(asdict(ticket))
            or any(issue.mode != task.mode for issue in ticket.findings)):
        raise ValueError("timing result does not bind the exact input and scope")
    observed = assess_evidence(ticket, revision=point["revision"], key=ticket.key, input_hash=row["input_hash"])
    if observed.effective_verdict != ticket.verdict:
        raise ValueError("unverified timing result")
    if (type(item.operation) is not str or not item.operation or len(item.operation) > 256
            or not audit._sha(item.record_id) or not audit._nat(item.registration_order)
            or not audit._nat(item.observation_order)
            or not 0 < item.registration_order < item.observation_order <= source.head.sequence
            or not audit._nat(item.accepted_at) or item.accepted_at > source.as_of
            or item.expires_at is not None and (not audit._nat(item.expires_at) or item.expires_at <= item.accepted_at)
            or item.revoked_at is not None and (not audit._nat(item.revoked_at)
                                                 or not item.accepted_at <= item.revoked_at <= source.as_of)):
        raise ValueError("unproved timing registration or observation order")
    # Clock/expiry/revocation are actual D3 values. They are never compared to
    # the unrelated D2 source order or a visit counter.
    status = ("timing_admission_revoked" if item.revoked_at is not None else
              "timing_admission_expired" if item.expires_at is not None and item.expires_at <= source.as_of else None)
    proof = dict(operation=item.operation, source_record_id=item.record_id,
                 record_id=digest(["manual-timing", owner.timing.issuer_id, item.record_id]),
                 workspace_pin=point["workspace_pin"], generation=point["generation"],
                 domain="logical", scope=activation.scope, mode=task.mode, source_order=item.observation_order,
                 registered_order=item.registration_order, accepted_at=item.accepted_at,
                 clock_domain=item.clock_domain, activation=asdict(activation),
                 anchor_source=asdict(item.anchor_source), edge_source=asdict(item.edge_source),
                 result_sha256=item.result_sha256, result=asdict(ticket), expires_at=item.expires_at)
    margin = getattr(item, "margin_evidence", None)
    if margin is not None:
        if (type(margin) is not controlled.TimingMarginEvidence or margin.complete is not True
                or margin.result_sha256 != item.result_sha256 or type(margin.minimum_us) is not int
                or ticket.verdict not in ("PASS", "FAIL") or (margin.minimum_us < 0) != (ticket.verdict == "FAIL")
                or {comparison.mode for comparison in margin.comparisons} != {task.mode}):
            raise ValueError("manual timing margin is not bound to the admitted original")
        proof["margin_evidence"] = dict(unit="us", minimum=margin.minimum_us, method="complete_reviewed_case_min_us",
                                        result_sha256=item.result_sha256, source_sha256=item.edge_source.sha256)
    return proof, status


def window(item, opened):
    return (opened is not None and item["source_order"] > opened["sequence"]
            and item["accepted_at"] >= opened["as_of"])


def same(first, second):
    return canonical(first) == canonical(second)

def extends(owner, source, prefix):
    if prefix is None:
        return source is None
    controlled = _bound(owner, source)
    if controlled is None or source.as_of < prefix["as_of"] or source.head.sequence < prefix["sequence"]:
        return False
    wanted = controlled.TimingHead(prefix["sequence"], prefix["sha256"])
    if source.head == wanted:
        return controlled.read_head(authority=source.authority, expected_head=source.head) == source.head
    verify = getattr(controlled, "verify_prefix", None)
    return verify is not None and verify(authority=source.authority, expected_head=source.head, prefix=wanted) is True

def same_retained_original(retained, fresh):
    """Allow only a cold extra margin when the original issuer sealed none.

    The freshly verified D3 quantity is not admitted under the old authority
    and is never used to upgrade the old receipt. New sealed quantities must
    match exactly. Every other original field retains exact comparison.
    """
    if "margin_evidence" not in retained and "margin_evidence" in fresh:
        fresh = {key: value for key, value in fresh.items() if key != "margin_evidence"}
    return same(retained, fresh)


def same_sealed_margin(retained, sealed):
    field = "margin_evidence"
    return (field in retained) == (field in sealed) and same(retained.get(field), sealed.get(field))
