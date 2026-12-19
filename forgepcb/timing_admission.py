"""Independent hot admission of preregistered manual edge originals.

Only a trusted publisher chooses the store, clock and grants. A CheckResult,
report, CLI result or frontier archive is never a publishing input.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from pathlib import Path
import re
from secrets import token_hex
import sqlite3

from . import check_plan, rule_inputs, timing_obligation as manual
from .configuration_verification import dispatch_inputs
from .project import canonical, digest
from .receipts import CheckResult, Finding, RoleCoverage, Usage
from .source_checks import Source
from .transaction_inputs import decode, parse
from .transactions import Workspace, WorkspacePinMismatch


_SHA = re.compile(r"[0-9a-f]{64}")
_ERRORS = (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError,
           RuntimeError, TypeError, ValueError, sqlite3.Error)
_MAX = 256
_SCHEMA = (
    "CREATE TABLE binding (original TEXT NOT NULL)",
    "CREATE TABLE journal (sequence INTEGER PRIMARY KEY, original TEXT NOT NULL, sha256 TEXT NOT NULL)",
)


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _text(value):
    return type(value) is str and 0 < len(value) <= 256 and value.strip() == value and "\0" not in value


def _tick(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True, repr=False)
class TimingAuthority:
    store_path: Path
    issuer_id: str
    store_id: str
    origin: str
    project_id: str
    clock_domain: str

    def __post_init__(self):
        if (not isinstance(self.store_path, Path) or not self.store_path.is_absolute()
                or not _sha(self.store_id) or not _sha(self.origin)
                or not all(map(_text, (self.issuer_id, self.project_id, self.clock_domain)))):
            raise ValueError("independent timing control identity required")


@dataclass(frozen=True)
class TimingHead:
    sequence: int
    sha256: str

    def __post_init__(self):
        if not _tick(self.sequence) or not _sha(self.sha256):
            raise ValueError("independent timing journal head required")


@dataclass(frozen=True)
class TimingClock:
    domain: str
    tick: int

    def __post_init__(self):
        if not _text(self.domain) or not _tick(self.tick):
            raise ValueError("independent timing clock required")


@dataclass(frozen=True)
class TimingCut:
    origin: str
    workspace_pin: str
    event_checkpoint: str
    event_sequence: int
    task_generation: int
    project_id: str
    revision: str
    domain: str
    mode: str
    snapshot_sha256: str
    catalog_sha256: str

    def __post_init__(self):
        if (not all(map(_sha, (self.origin, self.workspace_pin, self.event_checkpoint,
                               self.snapshot_sha256, self.catalog_sha256)))
                or not _tick(self.event_sequence) or not _tick(self.task_generation) or not self.task_generation
                or self.domain != "logical" or not all(map(_text, (self.project_id, self.revision, self.mode)))):
            raise ValueError("exact logical timing cut required")


@dataclass(frozen=True)
class ObservationGrant:
    operation: str
    cut: TimingCut
    activation: check_plan.ActivationKey
    anchor_source: Source
    edge_source: Source
    opens_at: int
    closes_at: int
    expires_at: int | None = None

    def __post_init__(self):
        if (not _text(self.operation) or type(self.cut) is not TimingCut
                or type(self.activation) is not check_plan.ActivationKey
                or type(self.anchor_source) is not Source or self.anchor_source.reference != manual.ANCHOR_REFERENCE
                or type(self.edge_source) is not Source or self.edge_source.reference == self.anchor_source.reference
                or not _tick(self.opens_at) or not _tick(self.closes_at) or self.opens_at >= self.closes_at
                or (self.expires_at is not None
                    and (not _tick(self.expires_at) or self.expires_at < self.closes_at))):
            raise ValueError("separate timing anchor, edge original and exact authorization window required")


@dataclass(frozen=True)
class TimingComparison:
    mode: str
    case: str
    rule: str
    delay_us: int
    margin_us: int
    trace_sha256: str
    requirement_sha256: str

    def __post_init__(self):
        if (not all(map(_text, (self.mode, self.case, self.rule)))
                or type(self.delay_us) is not int or type(self.margin_us) is not int
                or not all(map(_sha, (self.trace_sha256, self.requirement_sha256)))):
            raise ValueError("invalid admitted timing comparison")


@dataclass(frozen=True)
class TimingMarginEvidence:
    comparisons: tuple[TimingComparison, ...]
    result_sha256: str

    def __post_init__(self):
        if (type(self.comparisons) is not tuple or not self.comparisons
                or any(type(row) is not TimingComparison for row in self.comparisons)
                or not _sha(self.result_sha256)):
            raise ValueError("complete admitted timing comparisons required")

    @property
    def minimum_us(self):
        return min(row.margin_us for row in self.comparisons)

    @property
    def complete(self):
        return True


@dataclass(frozen=True)
class TimingAdmission:
    operation: str
    registration_order: int
    observation_order: int
    record_id: str
    cut: TimingCut
    activation: check_plan.ActivationKey
    anchor_source: Source
    edge_source: Source
    result: CheckResult
    result_sha256: str
    clock_domain: str
    accepted_at: int
    expires_at: int | None
    revoked_at: int | None = None
    margin_evidence: TimingMarginEvidence | None = None


@dataclass(frozen=True)
class TimingInventory:
    head: TimingHead
    observations: tuple[TimingAdmission, ...]
    pending_operations: tuple[str, ...]


def _binding(authority):
    if type(authority) is not TimingAuthority:
        raise ValueError("independent timing control required")
    return {key: value for key, value in vars(authority).items() if key != "store_path"}


@contextmanager
def _transaction(authority, *, write=False):
    path = authority.store_path
    if not path.is_file() or path.resolve(strict=True) != path:
        raise ValueError("trusted timing control path must be a real file")
    mode = "rw" if write else "ro"
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True)) as db, db:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        if db.execute("SELECT original FROM binding").fetchall() != [(canonical(_binding(authority)),)]:
            raise ValueError("timing issuer identity mismatch")
        yield db


def create(store_path, *, issuer_id, origin, project_id, clock_domain):
    """Provision a distinct trusted store, not a public replay/issuance endpoint."""
    path = Path(store_path)
    path = path.parent.resolve(strict=True) / path.name
    authority = TimingAuthority(path, issuer_id, token_hex(32), origin, project_id, clock_domain)
    path.touch(exist_ok=False, mode=0o600)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        for command in _SCHEMA:
            db.execute(command)
        db.execute("INSERT INTO binding VALUES (?)", (canonical(_binding(authority)),))
    return authority, _genesis(authority)


def _genesis(authority):
    return TimingHead(0, digest(["forgepcb.timing-admission/1", _binding(authority)]))


def _grant(doc):
    grant = ObservationGrant(**(doc | dict(cut=decode(TimingCut, doc["cut"]),
        activation=decode(check_plan.ActivationKey, doc["activation"]),
        anchor_source=decode(Source, doc["anchor_source"]), edge_source=decode(Source, doc["edge_source"]))))
    if canonical(asdict(grant)) != canonical(doc):
        raise ValueError("noncanonical timing grant")
    return grant


def _checkresult(doc):
    result = CheckResult(**(doc | dict(findings=tuple(Finding(**row) for row in doc["findings"]),
        usage=Usage(**doc["usage"]),
        role_coverage=None if doc["role_coverage"] is None else RoleCoverage(**doc["role_coverage"]))))
    if canonical(asdict(result)) != canonical(doc):
        raise ValueError("noncanonical timing result")
    return result


def _margin(rows, evidence, receipt):
    """Retain a complete set only; missing/disputed cases never become zero."""
    if rows is None:
        return None
    if type(rows) is not list or receipt.gap or receipt.verdict not in ("PASS", "FAIL"):
        raise ValueError("incomplete timing cannot attest a complete margin")
    comparisons = tuple(decode(TimingComparison, row) for row in rows)
    delay = evidence["delay"]
    traces = {trace.case.key: trace.fingerprint for trace in evidence["traces"]}
    keys = sorted(case.key for case in evidence["cases"])
    if not evidence["complete"] or [(row.mode, row.case) for row in comparisons] != keys:
        raise ValueError("admitted timing comparisons do not cover the exact cases")
    for row in comparisons:
        expected = min(x for x in (
            None if delay.min_us is None else row.delay_us - delay.min_us,
            None if delay.max_us is None else delay.max_us - row.delay_us) if x is not None)
        if (row.mode, row.rule, row.margin_us, row.requirement_sha256, row.trace_sha256) != (
                delay.mode, delay.id, expected, delay.fingerprint, traces[(row.mode, row.case)]):
            raise ValueError("timing margin is not bound to the original case and rule")
    margin = TimingMarginEvidence(comparisons, digest(asdict(receipt)))
    if (margin.minimum_us < 0) != (receipt.verdict == "FAIL"):
        raise ValueError("timing margin and admitted verdict disagree")
    return margin


def _replay(db, authority, expected_head):
    if type(expected_head) is not TimingHead:
        raise ValueError("independent timing journal head required")
    head, last_tick = _genesis(authority), -1
    registrations, accepted, revoked = {}, {}, {}
    for index, (sequence, wire, sha) in enumerate(
            db.execute("SELECT sequence, original, sha256 FROM journal ORDER BY sequence"), 1):
        if index > _MAX or sequence != index or sha != digest([sequence, head.sha256, wire]):
            raise ValueError("timing journal gap or corruption")
        doc = parse(wire)
        action, operation, tick = (doc[k] for k in ("action", "operation", "tick"))
        if not _text(operation) or not _tick(tick) or tick < last_tick:
            raise ValueError("timing journal chronology is unverified")
        if action == "register":
            grant = _grant(doc["grant"])
            raw = doc["original"].encode("utf-8")
            if (operation != grant.operation or operation in registrations
                    or set(doc) != {"action", "operation", "tick", "grant", "original"}
                    or (grant.cut.origin, grant.cut.project_id) != (authority.origin, authority.project_id)
                    or not grant.opens_at <= tick < grant.closes_at
                    or len(raw) > 1_048_576 or sha256(raw).hexdigest() != grant.edge_source.sha256):
                raise ValueError("timing registration is unverified")
            registrations[operation] = (grant, raw, index)
        elif action == "observe":
            grant, raw, registered = registrations[operation]
            result, input_hash = _checkresult(doc["result"]), doc["input_hash"]
            fields = {"action", "operation", "tick", "result", "input_hash"}
            if (set(doc) not in (fields, fields | {"comparisons"})
                    or operation in accepted or operation in revoked or not grant.opens_at <= tick < grant.closes_at
                    or not _sha(input_hash) or (result.revision, result.key, result.input_hash, result.rechecked) != (
                        grant.cut.revision, (manual.CHECK_ID, grant.activation.scope), input_hash, ())):
                raise ValueError("timing observation is unverified")
            margins = (_margin(doc["comparisons"], manual.decode_evidence(raw), result)
                       if "comparisons" in doc else None)
            accepted[operation] = TimingAdmission(operation, registered, index, sha, grant.cut,
                grant.activation, grant.anchor_source, grant.edge_source, result, digest(asdict(result)),
                authority.clock_domain, tick, grant.expires_at, margin_evidence=margins)
        elif action == "revoke":
            grant, _, _ = registrations[operation]
            cut = decode(TimingCut, doc["cut"])
            if (set(doc) != {"action", "operation", "tick", "cut"} or operation in revoked
                    or (cut.origin, cut.project_id) != (authority.origin, authority.project_id)
                    or cut.task_generation < grant.cut.task_generation):
                raise ValueError("timing revocation is unverified")
            revoked[operation] = tick
        else:
            raise ValueError("unknown timing journal action")
        head, last_tick = TimingHead(sequence, sha), tick
    if head != expected_head:
        raise ValueError("independent timing head does not match")
    return head, last_tick, registrations, accepted, revoked


def read_head(*, authority, expected_head):
    """Confirm, never discover or self-issue, an independently held exact head."""
    try:
        with _transaction(authority) as db:
            return _replay(db, authority, expected_head)[0]
    except _ERRORS:
        return None


def verify_prefix(*, authority, expected_head, prefix):
    """Prove prefix membership under a supplied exact later independent head."""
    try:
        if type(prefix) is not TimingHead or type(expected_head) is not TimingHead:
            return False
        if prefix.sequence > expected_head.sequence:
            return False
        with _transaction(authority) as db:
            _replay(db, authority, expected_head)
            if prefix.sequence == 0:
                return prefix == _genesis(authority)
            row = db.execute("SELECT sha256 FROM journal WHERE sequence=?", (prefix.sequence,)).fetchone()
            return row == (prefix.sha256,)
    except _ERRORS:
        return False


def _cut(workspace, pin, authority):
    if not isinstance(workspace, Workspace) or workspace.origin != authority.origin:
        raise ValueError("timing workspace identity mismatch")
    state = workspace.recover(expected=pin)
    plan, catalog, _ = dispatch_inputs(state)
    if state["blockers"] or plan["status"] != "PLANNED":
        raise ValueError("current timing plan unavailable")
    binding = plan["binding"]
    cut = TimingCut(state["origin"], state["pin"], state["checkpoint"], len(state["events"]),
        state["task"].generation, binding["project_id"], binding["revision"], binding["domain"],
        binding["mode"], binding["snapshot_sha256"], binding["catalog_sha256"])
    if cut.project_id != authority.project_id:
        raise ValueError("timing project mismatch")
    return cut, state, plan, catalog


def _activation(grant, state, plan, catalog):
    activation = grant.activation
    (source, contents), = [(source, text) for source, text in state["task"].sources
                           if source.reference == manual.ANCHOR_REFERENCE]
    if source != grant.anchor_source or sha256(contents.encode()).hexdigest() != source.sha256:
        raise ValueError("timing anchor is not independently registered")
    if decode(check_plan.ActivationKey, parse(contents)["target"]) != activation:
        raise ValueError("timing grant does not match the registered activation")
    if sum(row["target"] == asdict(activation) and row["hard"] for row in plan["manual_pending"]) != 1:
        raise ValueError("timing activation is not uniquely hard and manual")
    compiled = rule_inputs.precheck(state["inputs"]["logical"], catalog)
    row, = [row for row in compiled["activations"]
            if check_plan.activation_key(compiled, row, generation=grant.cut.task_generation) == activation]
    if (row["metric"], row["unit"], row["check_id"], row["validator_version"], row["execution"], row["applicability"]) != (
        manual.METRIC, "us", manual.CHECK_ID, manual.CHECKER_VERSION, "READY", "APPLICABLE"):
        raise ValueError("not the current hard manual edge activation")
    return row


def _hold(reason):
    return dict(state="HOLD", reason=reason, head=None)


def _clock(authority, clock):
    if type(clock) is not TimingClock or clock.domain != authority.clock_domain:
        raise ValueError("independent timing clock domain mismatch")
    return clock.tick


def _append(db, head, last_tick, doc):
    if head.sequence >= _MAX or doc["tick"] < last_tick:
        raise ValueError("timing journal bound or chronology mismatch")
    wire = canonical(doc)
    next_head = TimingHead(head.sequence + 1, digest([head.sequence + 1, head.sha256, wire]))
    db.execute("INSERT INTO journal VALUES (?, ?, ?)", (next_head.sequence, wire, next_head.sha256))
    return next_head


def register(workspace, *, authority, expected_head, grant, edge_bytes, clock):
    """Freeze the externally pinned original before deciding its outcome."""
    try:
        tick = _clock(authority, clock)
        if (type(grant) is not ObservationGrant or type(edge_bytes) is not bytes
                or not edge_bytes or len(edge_bytes) > 1_048_576
                or sha256(edge_bytes).hexdigest() != grant.edge_source.sha256):
            return _hold("timing_edge_original_unverified")
        if not grant.opens_at <= tick < grant.closes_at:
            return _hold("timing_observation_outside_window")
        actual, state, plan, catalog = _cut(workspace, grant.cut.workspace_pin, authority)
        if actual != grant.cut:
            return _hold("timing_cut_mismatch")
        _activation(grant, state, plan, catalog)
        decoded = manual.decode_evidence(edge_bytes)  # Schema only, not an evaluation.
        if not decoded["traces"]:
            return _hold("timing_edge_observation_empty")
        with workspace._claim_guard(actual.workspace_pin, actual.task_generation, fixed_pin=True):
            with _transaction(authority, write=True) as db:
                head, last, registrations, _, _ = _replay(db, authority, expected_head)
                if grant.operation in registrations:
                    old_grant, old_bytes, _ = registrations[grant.operation]
                    return (dict(state="REPLAY", reason=None, head=head)
                            if (old_grant, old_bytes) == (grant, edge_bytes) else _hold("timing_operation_conflict"))
                if any((g.cut, g.activation, g.edge_source) == (actual, grant.activation, grant.edge_source)
                       for g, _, _ in registrations.values()):
                    return _hold("timing_edge_original_already_registered")
                head = _append(db, head, last, dict(action="register", operation=grant.operation,
                    tick=tick, grant=asdict(grant), original=edge_bytes.decode("utf-8")))
        return dict(state="REGISTERED", reason=None, head=head)
    except WorkspacePinMismatch:
        return _hold("timing_workspace_pin_not_current")
    except _ERRORS:
        return _hold("timing_registration_unverified")


def observe(workspace, *, authority, expected_head, expected_pin, operation, clock):
    """Consume only the prior original and observe at the physically pinned cut."""
    try:
        tick = _clock(authority, clock)
        with _transaction(authority) as db:
            head, _, registrations, accepted, revoked = _replay(db, authority, expected_head)
        if operation not in registrations or operation in revoked:
            return _hold("timing_registration_unavailable")
        grant, original, _ = registrations[operation]
        if grant.cut.workspace_pin != expected_pin:
            return _hold("timing_cut_mismatch")
        if not grant.opens_at <= tick < grant.closes_at:
            return _hold("timing_observation_outside_window")
        actual, state, plan, catalog = _cut(workspace, expected_pin, authority)
        if actual != grant.cut:
            return _hold("timing_cut_mismatch")
        inputs = manual.decode_evidence(original)
        local = manual.read(workspace, expected_pin=expected_pin, anchor_source=grant.anchor_source, **inputs)
        receipt = local["receipt"]
        row = _activation(grant, state, plan, catalog)
        if (type(receipt) is not CheckResult or
                (receipt.revision, receipt.key, receipt.input_hash, receipt.rechecked) != (
                    grant.cut.revision, (manual.CHECK_ID, grant.activation.scope), row["input_hash"], ())):
            return _hold(local["reason"] or "timing_observation_unverified")
        comparison_wire = None
        if not local["formal"]["coverage"] and receipt.verdict in ("PASS", "FAIL"):
            comparison_wire = [dict(mode=item["mode"], case=item["case"], rule=item["rule"],
                delay_us=item["delay_us"], margin_us=item["margin_us"], trace_sha256=item["trace_hash"],
                requirement_sha256=item["requirement_hash"]) for item in local["formal"]["comparisons"]]
            _margin(comparison_wire, inputs, receipt)
        with workspace._claim_guard(actual.workspace_pin, actual.task_generation, fixed_pin=True):
            with _transaction(authority, write=True) as db:
                head, last, _, current_observations, _ = _replay(db, authority, head)
                if operation in current_observations:
                    return dict(state="REPLAY", reason=None, head=head) if operation in accepted else _hold("timing_observation_conflict")
                entry = dict(action="observe", operation=operation, tick=tick,
                             result=asdict(receipt), input_hash=row["input_hash"])
                if comparison_wire is not None:
                    entry["comparisons"] = comparison_wire
                head = _append(db, head, last, entry)
        return dict(state="ACCEPTED", reason=None, head=head)
    except WorkspacePinMismatch:
        return _hold("timing_workspace_pin_not_current")
    except _ERRORS:
        return _hold("timing_observation_unverified")


def revoke(workspace, *, authority, expected_head, expected_cut, operation, clock):
    """The trusted controller explicitly withdraws; never overwrite old evidence."""
    try:
        tick = _clock(authority, clock)
        actual, _, _, _ = _cut(workspace, expected_cut.workspace_pin, authority)
        if expected_cut != actual:
            return _hold("timing_cut_mismatch")
        with workspace._claim_guard(actual.workspace_pin, actual.task_generation, fixed_pin=True):
            with _transaction(authority, write=True) as db:
                head, last, registrations, _, revoked = _replay(db, authority, expected_head)
                if operation not in registrations or registrations[operation][0].cut.task_generation > actual.task_generation:
                    return _hold("timing_registration_unavailable")
                if operation in revoked:
                    return dict(state="REPLAY", reason=None, head=head)
                head = _append(db, head, last, dict(action="revoke", operation=operation,
                                                    tick=tick, cut=asdict(actual)))
        return dict(state="REVOKED", reason=None, head=head)
    except WorkspacePinMismatch:
        return _hold("timing_workspace_pin_not_current")
    except _ERRORS:
        return _hold("timing_revocation_unverified")


def read_inventory(workspace, *, authority, expected_head, expected_pin):
    """Exact current-cut inventory; no grant, repair or read-side recomputation."""
    try:
        actual, _, _, _ = _cut(workspace, expected_pin, authority)
        with _transaction(authority) as db:
            head, _, registrations, accepted, revoked = _replay(db, authority, expected_head)
        pending = tuple(op for op, (grant, _, _) in registrations.items()
                        if grant.cut == actual and op not in accepted and op not in revoked)
        observations = tuple(replace(obs, revoked_at=revoked.get(op)) for op, obs in accepted.items()
                             if obs.cut == actual)
        if _cut(workspace, expected_pin, authority)[0] != actual or read_head(
                authority=authority, expected_head=expected_head) != head:
            return None
        return TimingInventory(head, observations, pending)
    except _ERRORS:
        return None


def read_observation(workspace, *, authority, expected_head, expected_pin, operation):
    inventory = read_inventory(workspace, authority=authority, expected_head=expected_head, expected_pin=expected_pin)
    if inventory is None:
        return None
    return next((item for item in inventory.observations if item.operation == operation), None)


def read_history(*, authority, expected_head):
    """Read the issuer's exact history, without claiming any row is current."""
    try:
        with _transaction(authority) as db:
            head, _, registrations, accepted, revoked = _replay(db, authority, expected_head)
        observations = tuple(replace(obs, revoked_at=revoked.get(op)) for op, obs in accepted.items())
        pending = tuple(op for op in registrations if op not in accepted and op not in revoked)
        return TimingInventory(head, observations, pending)
    except _ERRORS:
        return None


def verify_current_admission(workspace, *, authority, expected_head, expected_pin,
                             clock, anchor_source, edge_source, edge_bytes):
    """Require exact independently asserted sources and unique live coverage.

    The packet is only compared and recomputed, never published or accepted
    here. A verified FAIL or bounded UNKNOWN is evidence, not a passing gate.
    """
    def hold(reason, *, current=None):
        return dict(state="HOLD", reason=reason, observation=None, receipt=None, current=current,
                    authorizes_dispatch=False, authorizes_engineering_release=False)

    try:
        now = _clock(authority, clock)
        if (type(anchor_source) is not Source or type(edge_source) is not Source or type(edge_bytes) is not bytes
                or not 0 < len(edge_bytes) <= 1_048_576 or sha256(edge_bytes).hexdigest() != edge_source.sha256
                or anchor_source.reference != manual.ANCHOR_REFERENCE or edge_source.reference == anchor_source.reference):
            return hold("timing_admission_external_source_unverified")
        inventory = read_inventory(workspace, authority=authority, expected_head=expected_head, expected_pin=expected_pin)
        if inventory is None:
            return hold("timing_admission_cut_unverified")
        current = manual.current_stage_input(workspace, expected_pin=expected_pin, anchor_source=anchor_source,
                                             **manual.decode_evidence(edge_bytes))
        # Return no unadmitted CheckResult on any branch.
        diagnostic = {key: current[key] for key in ("state", "verdict", "reason", "scope", "cases",
                                                    "timing_only_gate", "timing_only_gaps")}
        if (current["state"] != "VERIFIED_CURRENT_INPUT" or type(current["receipt"]) is not CheckResult):
            return hold(current["reason"] or "timing_admission_current_original_unverified", current=diagnostic)
        matching = tuple(row for row in inventory.observations if row.activation == current["activation"])
        if inventory.pending_operations:
            return hold("timing_admission_inventory_pending", current=diagnostic)
        live = tuple(row for row in matching if row.accepted_at <= now
                     and (row.expires_at is None or now < row.expires_at) and row.revoked_at is None)
        if len(live) > 1:
            return hold("timing_admission_activation_ambiguous", current=diagnostic)
        if not live:
            reason = ("timing_admission_revoked" if any(row.revoked_at is not None for row in matching) else
                      "timing_admission_expired" if any(row.expires_at is not None and now >= row.expires_at
                                                        for row in matching) else
                      "timing_admission_not_yet_effective" if matching else "timing_admission_missing")
            return hold(reason, current=diagnostic)
        item, = live
        cut = current["cut"]
        expected = (cut["origin"], cut["workspace_pin"], cut["event_checkpoint"], cut["project_id"], cut["revision"],
                    cut["domain"], cut["mode"], cut["generation"], cut["snapshot_sha256"], cut["catalog_sha256"])
        actual = item.cut
        if ((actual.origin, actual.workspace_pin, actual.event_checkpoint, actual.project_id, actual.revision,
             actual.domain, actual.mode, actual.task_generation, actual.snapshot_sha256, actual.catalog_sha256) != expected
                or item.anchor_source != anchor_source or item.edge_source != edge_source
                or item.result != current["receipt"] or item.result_sha256 != digest(asdict(current["receipt"]))):
            return hold("timing_admission_source_or_result_mismatch", current=diagnostic)
        if read_inventory(workspace, authority=authority, expected_head=expected_head, expected_pin=expected_pin) != inventory:
            return hold("timing_admission_cut_moved", current=diagnostic)
        return hold(None, current=diagnostic) | dict(state="VERIFIED_CURRENT", observation=item, receipt=item.result)
    except _ERRORS:
        return hold("timing_admission_inputs_unverified")
