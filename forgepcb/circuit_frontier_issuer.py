"""Capture actual circuit execution evidence outside the full-audit path.

The caller provisions this controller's storage and retains its heads out of
band. A digest or an archived result alone is neither an issuer nor authority.
This module does not submit a command, dispatch a check or settle a Ledger.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import sqlite3

from . import circuit_finding_issuer as finding_issuer, circuit_frontier_audit as frontier, rule_inputs
from . import circuit_frontier_manual as manual
from .circuit_frontier_manual import TimingBinding, TimingInput
from .circuit_finding_history import _load_bytes
from .circuit_finding_issuer import CircuitFindingController, _binding, _ledger_location
from .circuit_finding_issuer import _transaction as _read_d2
from .circuit_inspect import _MAX_RECORD_BYTES, _evidence_summary, _settlement_receipt
from .configuration_verification import PLAN_FORMAT, PLAN_REFERENCE, dispatch_inputs
from .context_ledger import Ledger
from .events import EventLog
from .project import canonical, digest
from .transaction_inputs import encode, parse
from .transactions import Workspace, WorkspacePinMismatch


_PROTOCOL = "forgepcb.circuit-frontier-issuer/2"
_ORDER_STRIDE = 32768
_ZERO = "0" * 64
_ERRORS = frontier._ERRORS


class _MixedDomain(ValueError):
    pass


@dataclass(frozen=True, repr=False)
class Owner:
    issuer_id: str
    origin: str
    project: str
    ledger_uri: str
    budget_sha256: str
    finding_control: str
    receipt_lifetime: None  # sequence proves ordering, not elapsed acceptance time
    timing: TimingBinding | None = None

    def __post_init__(self):
        if (not all(frontier._sha(x) for x in (self.issuer_id, self.origin, self.budget_sha256))
                or not self.project or not self.ledger_uri or not Path(self.finding_control).is_absolute()
                or self.receipt_lifetime is not None
                or (self.timing is not None and type(self.timing) is not TimingBinding)):
            raise ValueError("externally provisioned frontier owner required")


@dataclass(frozen=True)
class Head:
    sequence: int
    sha256: str

    def __post_init__(self):
        if not frontier._nat(self.sequence) or not frontier._sha(self.sha256):
            raise ValueError("independently retained issuer head required")


@dataclass(frozen=True, repr=False)
class SourceCut:
    """Independent controller epoch and exact Ledger checkpoint (no time claim)."""
    d2_epoch: int
    ledger_checkpoint: str

    def __post_init__(self):
        if not frontier._nat(self.d2_epoch) or not frontier._sha(self.ledger_checkpoint):
            raise ValueError("independent controller cut required")


@dataclass(frozen=True, repr=False)
class PendingAdmission:
    source: SourceCut
    operation: str
    job_id: str
    scope: str

    def __post_init__(self):
        if (type(self.source) is not SourceCut or not all(frontier._sha(x) for x in (self.operation, self.job_id))
                or type(self.scope) is not str or not self.scope):
            raise ValueError("independent pending reservation identity required")


@dataclass(frozen=True, repr=False)
class Admission:
    """Independent expectation of D2's actual hot controller and Ledger cut."""
    d2_epoch: int
    ledger_checkpoint: str
    operation: str
    job_id: str

    def __post_init__(self):
        if (not frontier._nat(self.d2_epoch)
                or not all(frontier._sha(x) for x in (self.ledger_checkpoint, self.operation, self.job_id))):
            raise ValueError("independently known controller admission required")


@dataclass(frozen=True)
class Seal:
    head: Head
    authority: frontier.Authority
    event_checkpoint: str
    ledger_checkpoint: str


def _path(value):
    candidate = Path(value)
    if candidate.is_symlink():
        raise ValueError("frontier controller must not be a link")
    return candidate.parent.resolve(strict=True) / candidate.name


def _owner_wire(owner):
    data = asdict(owner)
    if data["timing"] is None:
        # Preserve previously provisioned native-only v2 controller bytes.
        del data["timing"]
    return canonical(data)


def _digest_entry(owner, sequence, previous, wire):
    return digest([_PROTOCOL, owner.issuer_id, owner.origin, sequence, previous, wire])


def _blocked(reason):
    return dict(state="HOLD", reason=reason, authorizes_dispatch=False, authorizes_release=False)


@contextmanager
def _transaction(path, *, write=False):
    with closing(sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"),
                                 uri=True, timeout=10)) as conn:
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise


def _state(workspace, owner, pin):
    if not isinstance(workspace, Workspace) or workspace.origin != owner.origin or not frontier._sha(pin):
        raise ValueError("wrong Workspace or tail authority")
    state = workspace.recover(expected=pin)
    if (state["pin"] != pin or state["task"].project_id != owner.project
            or state["origin"] != owner.origin):
        raise ValueError("Workspace unavailable at the admitted tail")
    if any(set(row["inputs"]) != {"logical"} for row in state["versions"]):
        raise _MixedDomain("mixed or native-only Workspace history")
    if state["blockers"]:
        raise ValueError("Workspace unavailable at the admitted tail")
    log = EventLog.loads(state["event_log"], expected=state["checkpoint"])
    return state, log, frontier._contexts(state, log)


def _registered_current_confirmation(old, registration, current, report):
    """A plan first registered by the adjacent task, not a historical rebind."""
    old_context, registered, committed = (point["context"] for point in (old, registration, current))
    old_task, new_task, current_task = (context["task"] for context in (old_context, registered, committed))
    prior_rows, registered_rows, committed_rows = (context["evidence"] for context in
                                                     (old_context, registered, committed))
    if (len(registered_rows) != len(prior_rows) + 1 or registered_rows[:-1] != prior_rows
            or len(committed_rows) != len(registered_rows) + 1 or committed_rows[:-1] != registered_rows
            or new_task.generation != old_task.generation + 1
            or current_task != replace(new_task, generation=new_task.generation + 1)
            or registration["sequence"] != old["sequence"] or registration["event"] is not None
            or registered["inputs"] != old_context["inputs"] or registered["checkpoint"] != old_context["checkpoint"]
            or registered["versions"][-1]["parent_pin"] != old["workspace_pin"]
            or committed["versions"][-1]["parent_pin"] != registration["workspace_pin"]):
        return False
    task_row = dict(action="task", payload=dict(pin=old["workspace_pin"], task=encode(new_task)),
                    result=dict(state="REBOUND"))
    if canonical(registered_rows[-1]) != canonical(task_row):
        return False

    # The only task delta is its generation and one freshly authored plan
    # original. Preserve policy/library/other originals and all task controls.
    def others(task):
        return tuple(row for row in task.sources if row[0].reference != PLAN_REFERENCE)

    if replace(new_task, generation=old_task.generation, sources=others(new_task)) != replace(
            old_task, sources=others(old_task)):
        return False
    (plan_source, raw), = (row for row in new_task.sources if row[0].reference == PLAN_REFERENCE)
    if (any((source.reference, source.revision) == (plan_source.reference, plan_source.revision)
            for version in old_context["versions"] for source, _ in version["task"].sources)
            or sha256(raw.encode("utf-8")).hexdigest() != plan_source.sha256
            or report["source"] != (asdict(plan_source) | {"locator": ""})):
        return False
    plan = parse(raw)
    if (plan["format"], plan["project_id"], plan["domain"], plan["mode"], plan["generation"]) != (
            PLAN_FORMAT, current_task.project_id, "logical", current_task.mode, current_task.generation):
        return False

    # Workspace.recover already replays the actual draft against the plan's
    # parent and independently checks confirmation policy, library and locks.
    # Require that same persisted COMMITTED confirmation at this exact event.
    row = committed_rows[-1]
    if row["action"] != "configuration":
        return False
    event, result, payload = current["event"].record(), row["result"], row["payload"]
    if (result != committed["configuration_confirmation"] or result["state"] != "COMMITTED"
            or canonical(result["event"]) != canonical(event) or event["changed_ids"] != ("configuration",)
            or payload["pin"] != registration["workspace_pin"] or payload["operation_id"] != event["operation_id"]):
        return False
    confirmation = result["confirmation"]
    return (all(confirmation[key] == payload[key] for key in ("pin", "operation_id", "actor", "preview_digest"))
            and digest(confirmation) == event["cause_id"])


def _ledger(owner, ledger):
    if (type(ledger) is not Ledger or _ledger_location(ledger) != owner.ledger_uri
            or ledger.budget.project != owner.project or digest(asdict(ledger.budget)) != owner.budget_sha256):
        raise ValueError("wrong independent Ledger")
    return ledger.audit()


def _row(db, owner, job, ledger, anchor):
    control, records = _binding(db, owner.origin, ledger), _ledger(owner, ledger)
    if control["epoch"] != anchor.d2_epoch or records["checkpoint"] != anchor.ledger_checkpoint:
        raise ValueError("controller or Ledger checkpoint changed")
    if db.execute("SELECT 1 FROM attempts WHERE phase <> 'COMPLETE'").fetchone():
        raise ValueError("an observed attempt needs reconciliation")
    db.row_factory = sqlite3.Row
    item, = db.execute("SELECT phase, seq, hot, record FROM attempts WHERE job=? AND operation=?",
                       (job, anchor.operation))
    if item["phase"] != "COMPLETE" or not frontier._nat(item["seq"]):
        raise ValueError("a hot completion is required")
    return item["seq"], parse(item["hot"]), parse(item["record"]), records


def _manual_ambiguities(proofs):
    """Detect independently admitted duplicates without choosing a winning receipt."""
    by_activation = {}
    for proof in proofs:
        by_activation.setdefault(canonical(proof["activation"]), {})[proof["source_record_id"]] = proof
    gaps = []
    for _, group in sorted(by_activation.items()):
        if len(group) <= 1:
            continue
        records = [group[key] for key in sorted(group)]
        first = records[0]
        gaps.append(dict(reason="frontier_manual_current_activation_ambiguous",
                         scope=first["scope"], activation=first["activation"],
                         source_record_ids=[row["source_record_id"] for row in records],
                         record_ids=[row["record_id"] for row in records]))
    return gaps


def _controller(controller, owner, ledger):
    if (type(controller) is not CircuitFindingController
            or str(controller.control) != owner.finding_control or controller._ledger is not ledger
            or controller._origin != owner.origin):
        raise ValueError("wrong hot issuer")


def _source(controller, owner, ledger, boundary):
    _controller(controller, owner, ledger)
    if type(boundary) is not SourceCut:
        raise ValueError("independent source boundary required")

    def read():
        with _read_d2(controller.control) as db:
            bound = _binding(db, owner.origin, ledger)
            attempts = [dict(row) for row in db.execute(
                "SELECT operation, pin, scope, phase, job, seq, hot, record FROM attempts ORDER BY operation")]
            audit = _ledger(owner, ledger)
        return bound["epoch"], attempts, audit

    a = read()
    epoch, attempts, audit = a
    if (epoch, audit["checkpoint"]) != (boundary.d2_epoch, boundary.ledger_checkpoint) or read() != a:
        raise ValueError("source boundary drift")
    orders = [row["seq"] for row in attempts if row["seq"] is not None]
    if (len(attempts) > 4096 or sorted(orders) != list(range(1, len(orders) + 1))
            or any(row["phase"] not in ("STARTED", "CLAIMED", "OBSERVED", "COMPLETE") for row in attempts)):
        raise ValueError("unbounded or broken D2 hot sequence")
    return dict(epoch=epoch, audit=audit, order=len(orders), attempts=attempts)


def _live(controller, owner, ledger, epoch, checkpoint):
    stable = _source(controller, owner, ledger, SourceCut(epoch, checkpoint))
    if any(row["phase"] != "COMPLETE" for row in stable["attempts"]):
        raise ValueError("current admission controller has an unresolved attempt")


def _tick(order, journal_index):
    # Source orders occupy whole slots. The D1 suffix orders boundaries with
    # equal source heads but is never included in an original admission tick.
    return order * _ORDER_STRIDE + (0 if journal_index is None else 4 * journal_index + 1)


def _sampled_margin(basis, receipt, source_sha256):
    """Bound the measured worst-cycle peak in mV, without interpolation or rounding up."""
    assessment = basis["evidence"]["rule_assessment"]
    if (receipt.verdict not in ("PASS", "FAIL") or not assessment["acquisition_complete"]
            or assessment["missing_cycles"] or not assessment["cycles"]):
        return None
    # _evidence_summary already recomputed the exact source maxima and checked
    # the original floating comparison. Use the same represented threshold, then
    # evaluate the difference exactly and floor to a conservative whole mV.
    threshold = Fraction(assessment["lower_mv"] / 1000)
    delta = 1000 * min(Fraction(cycle["peak"]["voltage_v"]) - threshold for cycle in assessment["cycles"])
    minimum = delta.numerator // delta.denominator
    if (minimum < 0) != (receipt.verdict == "FAIL"):
        raise ValueError("sampled-cycle worst margin does not match the inspected receipt")
    return dict(unit="mV", minimum=minimum, method="sampled_cycle_peak_floor_mV",
                result_sha256=digest(asdict(receipt)), source_sha256=source_sha256)


def _archive_original(proof, accepted_at):
    row = {key: proof[key] for key in ("record_id", "workspace_pin", "generation", "result")}
    if "margin_evidence" in proof:
        row["margin_evidence"] = proof["margin_evidence"]
    return row | dict(accepted_at=accepted_at)


def _original(controller, owner, workspace, frame, ledger, anchor):
    _controller(controller, owner, ledger)
    if type(anchor) is not Admission:
        raise ValueError("independent admission required")
    job, pin = anchor.job_id, frame["workspace_pin"]
    with _read_d2(controller.control) as db:
        seq, hot, record, audit = _row(db, owner, job, ledger, anchor)
    disposition = hot["disposition"]
    claim, observed = hot["claim_pin"], hot["observed_pin"]
    active = disposition == "ACCEPTED" and claim == pin and observed == pin
    if (record["disposition"] != disposition or record["observed_pin"] != observed or hot["domain"] != "logical"
            or (not active and not (observed == pin and claim != pin and disposition != "ACCEPTED"
                                    or observed == claim and claim != pin and disposition == "ACCEPTED"))):
        raise ValueError("hot observation is outside the relevant current or historical cut")
    if active:
        claim_frame = frame
    else:
        _, _, frames = _state(workspace, owner, pin)
        claim_frame, = (point for point in frames if point["workspace_pin"] == claim
                        and point["generation"] <= frame["generation"])
    reader = getattr(finding_issuer, "read_complete_admission", None)
    if reader is None:
        raise ValueError("the controlled D2 admission reader is unavailable")
    issued = reader(workspace, ledger, controller.artifacts, controller.replicas,
                    control_path=controller.control, expected_origin=owner.origin,
                    expected_pin=pin, operation=anchor.operation, job_id=job)
    expected = dict(
        state="CURRENT_ADMISSION" if active else "ARCHIVE", currently_accepted=active,
        origin=owner.origin, job_id=job, admission_order=seq, observed_pin=observed, claim_pin=claim,
        task_generation=claim_frame["generation"], domain="logical", check_id=hot["check_id"],
        scope=hot["scope"], roots=tuple(hot["roots"]), checker_version=hot["version"],
        input_hash=hot["input_hash"], ledger_checkpoint=anchor.ledger_checkpoint,
        hot_ledger_checkpoint=hot["ledger_checkpoint"], response_hash=hot["response_hash"],
        evidence_sha256=record["evidence_sha256"], settlement_sha256=record["settlement_sha256"])
    if any(issued.get(key) != value for key, value in expected.items()):
        raise ValueError("D2 controller did not verify the exact hot observation")
    row, = (item for item in audit["rows"] if item["operation"] == digest(job))
    if ((seq, job, claim_frame["generation"]) != (record["sequence"], record["job_id"], hot["task_generation"])
            or row != hot["ledger_row"] or row["state"] != "RETURNED"
            or row["response_hash"] != hot["response_hash"]):
        raise ValueError("admission does not belong to the observed ledger and task")
    name = digest(job) + ".json"
    basis = _load_bytes(controller.artifacts / name, record["evidence_sha256"], _MAX_RECORD_BYTES)
    settled = _load_bytes(controller.artifacts / (digest(job) + ".settlement.json"),
                          record["settlement_sha256"], _MAX_RECORD_BYTES)
    summary, receipt, _ = _evidence_summary(basis, row, job, owner.project, name)
    if (_settlement_receipt(settled, row, job, name) != receipt or settled["state"] != disposition
            or settled["evidence_file"] != name or summary["workspace_pin"] != claim
            or summary["task_generation"] != claim_frame["generation"]
            or (receipt.revision, receipt.check_id, receipt.scope, receipt.input_hash) != (
                claim_frame["revision"], hot["check_id"], hot["scope"], hot["input_hash"])):
        raise ValueError("hot admission and original receipt or waveform disagree")
    report, catalog, _ = dispatch_inputs(claim_frame["context"])
    if report["status"] != "PLANNED":
        raise ValueError("the claim's original rule catalogue is unavailable")
    activation, = (item for item in rule_inputs.precheck(claim_frame["logical"], catalog)["activations"]
                   if (item["check_id"], item["scope"], item["input_hash"]) == (*receipt.key, receipt.input_hash)
                   and item["applicability"] == "APPLICABLE"
                   and sorted({item["object_id"], *item["required_inputs"]}) == list(hot["roots"])
                   and item["validator_version"] == hot["version"])
    if activation["mode"] != claim_frame["context"]["task"].mode:
        raise ValueError("admission has the wrong operating mode")
    with _read_d2(controller.control) as db:
        if _row(db, owner, job, ledger, anchor) != (seq, hot, record, audit):
            raise ValueError("controller moved during original read")
    _state(workspace, owner, pin)
    proof = dict(job_id=job, operation=anchor.operation, d2_sequence=seq, evidence_sha256=record["evidence_sha256"],
                 settlement_sha256=record["settlement_sha256"], ledger_checkpoint=anchor.ledger_checkpoint,
                 workspace_pin=claim, observed_pin=observed, captured_at_pin=pin,
                 disposition=disposition, currently_accepted=active,
                 generation=claim_frame["generation"], record_id=digest([owner.issuer_id, seq, job]),
                 result=asdict(receipt))
    measured = _sampled_margin(basis, receipt, record["evidence_sha256"])
    return proof if measured is None else proof | dict(margin_evidence=measured)


class FrontierIssuer:
    """Mutation is only append with a separately expected head on this owner store."""

    def __init__(self, path, *, owner):
        if type(owner) is not Owner:
            raise ValueError("owner control binding required")
        self.path, self._owner = _path(path), owner

    @classmethod
    def create(cls, path, *, owner):
        self = cls(path, owner=owner)
        self.path.touch(mode=0o600, exist_ok=False)
        with _transaction(self.path, write=True) as db:
            db.execute("CREATE TABLE owner(body TEXT NOT NULL)")
            db.execute("CREATE TABLE journal(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, sha TEXT NOT NULL)")
            db.execute("INSERT INTO owner VALUES (?)", (_owner_wire(owner),))
        return self

    def _read(self, db, expected):
        if type(expected) is not Head:
            raise ValueError("trusted expected journal head required")
        (bound,), = db.execute("SELECT body FROM owner")
        if bound != _owner_wire(self._owner):
            raise ValueError("frontier store belongs to another controller")
        entries, current = [], Head(0, _ZERO)
        for index, wire, attached in db.execute("SELECT seq,body,sha FROM journal ORDER BY seq"):
            if (index > 4096 or index != current.sequence + 1
                    or attached != _digest_entry(self._owner, index, current.sha256, wire)):
                raise ValueError("frontier journal has a gap or replacement")
            entries.append(parse(wire))
            current = Head(index, attached)
        if current != expected:
            raise ValueError("frontier journal differs from externally retained head")
        return entries

    def _append(self, db, head, record):
        wire = canonical(record)
        if len(wire.encode()) > frontier._LIMIT:
            raise ValueError("retained frontier record exceeds bound")
        index = head.sequence + 1
        if index > 4096:
            raise ValueError("frontier journal exceeds its audit bound")
        added = Head(index, _digest_entry(self._owner, index, head.sha256, wire))
        db.execute("INSERT INTO journal VALUES (?, ?, ?)", (index, wire, added.sha256))
        return added

    @staticmethod
    def _open(entries):
        last = next((row for row in reversed(entries) if row["kind"] in ("open", "seal")), None)
        if last is None or last["kind"] != "open":
            raise ValueError("no open admitted frontier cut")
        return last

    def read_source_cut(self, ledger, controller, *, expected_ledger_checkpoint, expected_d2_epoch=None):
        """Read stability from the owner-bound controller, not an archive or public issue report."""
        try:
            _controller(controller, self._owner, ledger)
            with _read_d2(controller.control) as db:
                epoch = _binding(db, self._owner.origin, ledger)["epoch"]
            if expected_d2_epoch is not None and (not frontier._nat(expected_d2_epoch) or epoch != expected_d2_epoch):
                return _blocked("frontier_source_cut_unavailable")
            cut = SourceCut(epoch, expected_ledger_checkpoint)
            _source(controller, self._owner, ledger, cut)
            return dict(state="VERIFIED_SOURCE", source=cut)
        except _ERRORS:
            return _blocked("frontier_source_cut_unavailable")

    def capture_commit(self, workspace, *, expected_pin, expected_head, ledger, controller, boundary, timing=None):
        """At the real committed tail, retain original COMMITTED output before audit."""
        try:
            with _transaction(self.path, write=True) as db:
                entries = self._read(db, expected_head)
                state, log, frames = _state(workspace, self._owner, expected_pin)
                source = _source(controller, self._owner, ledger, boundary)
                try:
                    timing_open = manual.checkpoint(self._owner, timing)
                except _ERRORS:
                    return _blocked("frontier_manual_open_authority_unverified")
                report, catalog, _ = dispatch_inputs(state)
                if report["status"] != "PLANNED":
                    return _blocked("same_generation_catalog_unavailable")
                current = frames[-1]
                prior = next((row for row in reversed(entries) if row["kind"] == "open"), None)
                increment = None
                registrations = []
                if prior is None:
                    first = next((frame for frame in frames if dispatch_inputs(frame["context"])[0]["status"] == "PLANNED"), None)
                    if first != current:
                        return _blocked("frontier_historical_cut_missing")
                else:
                    if entries[-1]["kind"] != "seal":
                        return _blocked("frontier_prior_cut_not_sealed")
                    if (source["epoch"] < entries[-1]["source_cut"]["d2_epoch"]
                            or source["order"] < entries[-1]["source_order"]):
                        return _blocked("frontier_source_rollback")
                    timing_prior = entries[-1].get("timing_seal")
                    if timing_prior is not None and not manual.extends(self._owner, timing, timing_prior):
                        return _blocked("frontier_manual_source_rollback")
                    old, = (frame for frame in frames if frame["workspace_pin"] == prior["pin"])
                    intervening = frames[old["generation"]:current["generation"] - 1]
                    event = current["event"]
                    if (event is None or event.sequence != old["sequence"] + 1
                            or event.before != old["logical"].snapshot()
                            or state["outcomes"].get(event.operation_id) != "COMMITTED"
                            or any(frame["event"] is not None for frame in intervening)
                            or len(intervening) > 1):
                        return _blocked("frontier_event_gap_or_unobserved_task_transition")
                    if intervening:
                        entry, = intervening
                        if (entry["logical"] != old["logical"]
                                or current["context"]["task"] != replace(
                                    entry["context"]["task"], generation=current["generation"])):
                            return _blocked("frontier_plan_registration_not_proved")
                        binding = report["binding"]
                        if "plan_registered_generation" in binding:
                            proved = binding["plan_registered_generation"] == entry["generation"]
                        else:
                            proved = _registered_current_confirmation(old, entry, current, report)
                        if not proved:
                            return _blocked("frontier_plan_registration_not_proved")
                        registrations = [frontier._loc(entry)]
                    old_plan, old_catalog, _ = dispatch_inputs(old["context"])
                    if old_plan["status"] != "PLANNED":
                        return _blocked("frontier_previous_catalog_unavailable")
                    increment = rule_inputs.committed(log, event, old["logical"], current["logical"],
                                                      catalog, previous_rules=old_catalog)
                opened = dict(kind="open", pin=expected_pin, cut=frontier._loc(current),
                              registrations=registrations, checkpoint=log.checkpoint, incremental=increment,
                              catalog_sha256=report["binding"]["catalog_sha256"],
                              source_order=source["order"], source_cut=asdict(boundary),
                              timing_open=timing_open, prior_returned=sorted(row["operation"] for row in source["audit"]["rows"]
                                                    if row["role"] == "verification" and row["state"] != "RESERVED"),
                              tick=_tick(source["order"], expected_head.sequence + 1))
                if _source(controller, self._owner, ledger, boundary) != source:
                    return _blocked("frontier_source_cut_moved")
                if manual.checkpoint(self._owner, timing) != timing_open:
                    return _blocked("frontier_manual_source_cut_moved")
                _state(workspace, self._owner, expected_pin)
                return dict(state="CAPTURED", head=self._append(db, expected_head, opened))
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_commit_not_captured")

    def verify_open_cut(self, workspace, ledger, controller, *, expected_pin, expected_head):
        """Check the live owner-bound cut without issuing or admitting anything."""
        try:
            with _transaction(self.path) as db:
                opened = self._open(self._read(db, expected_head))
            if opened["pin"] != expected_pin:
                return _blocked("frontier_open_cut_wrong_pin")
            state, log, frames = _state(workspace, self._owner, expected_pin)
            report, _, _ = dispatch_inputs(state)
            if (report["status"] != "PLANNED" or opened["cut"] != frontier._loc(frames[-1])
                    or opened["checkpoint"] != log.checkpoint
                    or opened["catalog_sha256"] != report["binding"]["catalog_sha256"]):
                return _blocked("frontier_open_cut_unverified")
            _controller(controller, self._owner, ledger)
            with _read_d2(controller.control) as db:
                epoch = _binding(db, self._owner.origin, ledger)["epoch"]
            boundary = SourceCut(epoch, _ledger(self._owner, ledger)["checkpoint"])
            observed = _source(controller, self._owner, ledger, boundary)
            # Advancing the legitimate source within the same open cut is
            # expected. Only a rollback, identity mismatch, or a concurrent
            # source/tail/head change during this preflight fails the read.
            if epoch < opened["source_cut"]["d2_epoch"] or observed["order"] < opened["source_order"]:
                return _blocked("frontier_source_rollback")
            with _transaction(self.path) as db:
                if self._open(self._read(db, expected_head)) != opened:
                    return _blocked("frontier_open_cut_unverified")
            if _source(controller, self._owner, ledger, boundary) != observed:
                return _blocked("frontier_source_cut_moved")
            _state(workspace, self._owner, expected_pin)
            return dict(state="VERIFIED_OPEN", pin=expected_pin, head=expected_head,
                        authorizes_dispatch=False, authorizes_release=False)
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_open_cut_unverified")

    def capture_admission(self, workspace, ledger, controller, *, expected_pin, expected_head, admission):
        """Capture the designated controller's exact real COMPLETE hot observation."""
        try:
            with _transaction(self.path, write=True) as db:
                entries = self._read(db, expected_head)
                open_cut = self._open(entries)
                if open_cut["pin"] != expected_pin:
                    return _blocked("frontier_admission_wrong_cut")
                _, _, frames = _state(workspace, self._owner, expected_pin)
                proof = _original(controller, self._owner, workspace, frames[-1], ledger, admission)
                captured = [row for row in entries if row["kind"] in ("receipt", "archived_receipt")]
                if any(row["original"]["job_id"] == proof["job_id"] for row in captured):
                    return _blocked("frontier_admission_already_captured")
                if any(row["original"]["d2_sequence"] == proof["d2_sequence"] for row in captured):
                    return _blocked("frontier_duplicate_hot_sequence")
                active = proof["currently_accepted"]
                if active:
                    if (proof["d2_sequence"] <= open_cut["source_order"]
                            or digest(proof["job_id"]) in open_cut["prior_returned"]):
                        return _blocked("frontier_admission_predates_open")
                else:
                    pending, = (row["pending"] for row in entries if row["kind"] == "seal"
                                and row["pending"] is not None and row["pending"]["job_id"] == proof["job_id"])
                    if ((pending["workspace_pin"], pending["operation"], pending["scope"]) !=
                            (proof["workspace_pin"], proof["operation"], proof["result"]["scope"])
                            or pending["source_order"] >= proof["d2_sequence"]):
                        return _blocked("frontier_archival_resolution_unbound")
                retained = dict(kind="receipt" if active else "archived_receipt", original=proof,
                                accepted_at=_tick(proof["d2_sequence"], None))
                return dict(state="CAPTURED" if active else "ARCHIVED",
                            head=self._append(db, expected_head, retained))
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_admission_unverified")

    def capture_manual_timing(self, workspace, *, expected_pin, expected_head, timing, operation):
        """Observe D3's original live-cut acceptance, never a supplied receipt or full report."""
        try:
            with _transaction(self.path, write=True) as db:
                entries = self._read(db, expected_head)
                opened = self._open(entries)
                if opened["pin"] != expected_pin:
                    return _blocked("frontier_manual_admission_wrong_cut")
                _, _, frames = _state(workspace, self._owner, expected_pin)
                timing_now = manual.checkpoint(self._owner, timing)
                if (timing_now is None or opened.get("timing_open") is None
                        or not manual.extends(self._owner, timing, opened["timing_open"])):
                    return _blocked("frontier_manual_open_authority_unverified")
                accepted = manual.observation(self._owner, timing, workspace, expected_pin, operation)
                proof, status = manual.checked(self._owner, timing, accepted, frames[-1])
                if not manual.window(proof, opened["timing_open"]):
                    return _blocked("frontier_manual_admission_predates_open")
                if any(row["kind"] == "manual_receipt" and
                       (row["original"]["source_record_id"] == proof["source_record_id"]
                        or row["original"]["operation"] == operation
                        or row["original"]["source_order"] == proof["source_order"])
                       for row in entries):
                    return _blocked("frontier_manual_admission_already_captured")
                if manual.observation(self._owner, timing, workspace, expected_pin, operation) != accepted:
                    return _blocked("frontier_manual_source_cut_moved")
                _state(workspace, self._owner, expected_pin)
                head = self._append(db, expected_head, dict(kind="manual_receipt", original=proof))
                return dict(state="CAPTURED" if status is None else "ARCHIVED", head=head, reason=status,
                            authorizes_dispatch=False, authorizes_release=False)
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_manual_admission_unverified")

    @staticmethod
    def _pending(source, frames, retained, reservation):
        # No replacement, no synthetic receipt: exactly one independently
        # recorded D2 claim and actual unsettled Ledger row for a hard scope.
        claim, = (entry for entry in source["attempts"] if entry["phase"] != "COMPLETE")
        frame = frames[-1]
        if ((claim["phase"], claim["operation"], claim["job"], claim["scope"], claim["pin"],
                claim["seq"], claim["hot"], claim["record"]) !=
                ("CLAIMED", reservation.operation, reservation.job_id, reservation.scope,
                 frame["workspace_pin"], None, None, None)):
            raise ValueError("pending controller attempt does not identify the genuine reservation")
        key = digest(reservation.job_id)
        row, = (item for item in source["audit"]["rows"] if item["operation"] == key)
        if ((row["role"], row["state"], row["actual"], row["response_hash"]) != ("verification", "RESERVED", None, None)
                or key in retained):
            raise ValueError("pending Ledger debit is not an unadmitted genuine reservation")
        report, catalog, _ = dispatch_inputs(frame["context"])
        if report["status"] != "PLANNED":
            raise ValueError("pending cut has no current bound catalogue")
        activation, = (item for item in rule_inputs.precheck(frame["logical"], catalog)["activations"]
                       if item["scope"] == reservation.scope and item["hard"] and item["applicability"] == "APPLICABLE")
        if row["input_hash"] != activation["input_hash"]:
            raise ValueError("reserved debit does not bind the exact hard activation")
        return dict(job_id=reservation.job_id, operation=reservation.operation, scope=reservation.scope,
                    check_id=activation["check_id"], input_hash=activation["input_hash"],
                    workspace_pin=frame["workspace_pin"], generation=frame["generation"],
                    source_order=source["order"], source_cut=asdict(reservation.source),
                    ledger_row_sha256=digest(row), reason="reservation_pending_at_cut")

    def seal_cut(self, workspace, ledger, *, expected_pin, expected_head, controller, boundary, timing=None):
        """Close only a fully reconciled source cut."""
        return self._seal(workspace, ledger, controller, expected_pin, expected_head, boundary, None, timing)

    def seal_pending_cut(self, workspace, ledger, controller, *, expected_pin, expected_head, reservation, timing=None):
        """Before advancing Workspace, pin one genuine hard reservation as an irreversible gap."""
        if type(reservation) is not PendingAdmission:
            return _blocked("frontier_pending_reservation_unverified")
        return self._seal(workspace, ledger, controller, expected_pin, expected_head, reservation.source, reservation, timing)

    def _seal(self, workspace, ledger, controller, expected_pin, expected_head, boundary, reservation, timing):
        try:
            with _transaction(self.path, write=True) as db:
                entries = self._read(db, expected_head)
                opened = self._open(entries)
                _, log, frames = _state(workspace, self._owner, expected_pin)
                source = _source(controller, self._owner, ledger, boundary)
                audit = source["audit"]
                if (opened["pin"], opened["checkpoint"]) != (expected_pin, log.checkpoint):
                    return _blocked("frontier_open_cut_moved")
                if source["epoch"] < opened["source_cut"]["d2_epoch"] or source["order"] < opened["source_order"]:
                    return _blocked("frontier_source_rollback")
                billed = {row["operation"] for row in audit["rows"] if row["role"] == "verification"}
                retained_rows = [row["original"] for row in entries if row["kind"] in ("receipt", "archived_receipt")]
                retained = {digest(row["job_id"]) for row in retained_rows}
                previous_pending = {digest(row["pending"]["job_id"]) for row in entries
                                    if row["kind"] == "seal" and row["pending"] is not None}
                if previous_pending - {digest(row["job_id"]) for row in retained_rows if not row["currently_accepted"]}:
                    return _blocked("frontier_prior_reservation_unresolved")
                pending = None
                if reservation is not None:
                    pending = self._pending(source, frames, retained, reservation)
                    if any(row["workspace_pin"] == expected_pin and row["result"]["scope"] == pending["scope"]
                           for row in retained_rows if row["currently_accepted"]):
                        return _blocked("frontier_pending_scope_already_covered")
                    if billed != retained | {digest(pending["job_id"])}:
                        return _blocked("frontier_ledger_inventory_unreconciled")
                elif billed != retained:
                    return _blocked("frontier_ledger_inventory_unreconciled")
                elif any(row["phase"] != "COMPLETE" for row in source["attempts"]):
                    return _blocked("frontier_source_attempt_unresolved")
                timing_now = manual.checkpoint(self._owner, timing)
                timing_open = opened.get("timing_open")
                timing_read = manual.inventory(self._owner, timing, workspace, expected_pin)
                if timing_read is not None:
                    if timing_open is None or not manual.extends(self._owner, timing, timing_open):
                        return _blocked("frontier_manual_source_rollback")
                    if timing_read.pending_operations:
                        return _blocked("frontier_manual_observation_unresolved")
                manual_results = {}
                for item in (() if timing_read is None else timing_read.observations):
                    proof, status = manual.checked(self._owner, timing, item, frames[-1])
                    if not manual.window(proof, timing_open):
                        return _blocked("frontier_manual_admission_predates_open")
                    if proof["source_record_id"] in manual_results:
                        return _blocked("frontier_manual_duplicate_observation")
                    manual_results[proof["source_record_id"]] = (proof, status)
                captured_timing = {
                    row["original"]["source_record_id"]: row["original"] for row in entries
                    if row["kind"] == "manual_receipt" and row["original"]["workspace_pin"] == expected_pin}
                if set(captured_timing) != set(manual_results):
                    return _blocked("frontier_manual_inventory_unreconciled")
                if any(not manual.same(captured_timing[key], proof) for key, (proof, _) in manual_results.items()):
                    return _blocked("frontier_manual_original_drift")
                previous = next((row for row in reversed(entries) if row["kind"] == "seal"), None)
                cuts = [] if previous is None else previous["archive"]["cuts"].copy()
                # Registrations in front of a commit have no admitted receipts.
                # Give each an ordered slot before the open cut's actual issuer tick.
                tick = opened["tick"]
                for i, reg in enumerate(opened["registrations"], 1):
                    at = tick - len(opened["registrations"]) + i - 1
                    cuts.append({k: reg[k] for k in ("generation", "workspace_pin", "sequence")} |
                                dict(tick=at, through_tick=at, catalog_sha256=None, receipts=[], incremental=None))
                if cuts and cuts[-1]["through_tick"] >= tick:
                    return _blocked("frontier_cut_time_conflict")
                cutoff = _tick(source["order"], expected_head.sequence + 1)
                candidates = sorted((row for row in entries if row["kind"] == "receipt"
                                     and row["original"]["workspace_pin"] == expected_pin),
                                    key=lambda row: row["accepted_at"])
                visible = []
                rejected = [dict(record_id=row["original"]["record_id"], scope=row["original"]["result"]["scope"],
                                 reason="archive_only", disposition=row["original"]["disposition"],
                                 job_id=row["original"]["job_id"], workspace_pin=row["original"]["workspace_pin"])
                            for row in entries if row["kind"] == "archived_receipt"
                            and row["original"]["captured_at_pin"] == expected_pin]
                for row in candidates:
                    original = row["original"]
                    if not tick <= row["accepted_at"] <= cutoff:
                        return _blocked("frontier_admission_source_order_outside_cut")
                    visible.append(_archive_original(original, row["accepted_at"]))
                for offset, (proof, status) in enumerate(sorted(manual_results.values(),
                                                                  key=lambda row: row[0]["source_order"]), 1):
                    if status is not None:
                        rejected.append(dict(record_id=proof["record_id"], scope=proof["scope"], reason=status,
                                             operation=proof["operation"], workspace_pin=proof["workspace_pin"]))
                        continue
                    # The legacy archive represents proven containment with
                    # an interior slot. Actual timing issuer order and clock
                    # are stored separately and have no order relative to D2.
                    projected = tick + offset
                    if projected >= cutoff:
                        return _blocked("frontier_manual_observation_interval_unverified")
                    visible.append(_archive_original(proof, projected))
                cuts.append({k: opened["cut"][k] for k in ("generation", "workspace_pin", "sequence")} |
                            dict(tick=tick, through_tick=cutoff, catalog_sha256=opened["catalog_sha256"],
                                 receipts=visible, incremental=opened["incremental"]))
                archive = dict(format=frontier.FORMAT, origin=self._owner.origin,
                               workspace_pin=expected_pin, checkpoint=log.checkpoint,
                               start_generation=cuts[0]["generation"], cuts=cuts)
                payload = canonical(archive).encode()
                if len(payload) > frontier._LIMIT:
                    return _blocked("frontier_archive_exceeds_bound")
                fingerprint = sha256(payload).hexdigest()
                if _source(controller, self._owner, ledger, boundary) != source:
                    return _blocked("frontier_source_cut_moved")
                _state(workspace, self._owner, expected_pin)
                if (manual.checkpoint(self._owner, timing) != timing_now
                        or manual.inventory(self._owner, timing, workspace, expected_pin) != timing_read):
                    return _blocked("frontier_manual_source_cut_moved")
                _state(workspace, self._owner, expected_pin)
                done = dict(kind="seal", archive=archive, archive_sha256=fingerprint, rejected=rejected,
                            ledger_checkpoint=audit["checkpoint"], pending=pending, source_cut=asdict(boundary),
                            source_order=source["order"], timing_seal=timing_now)
                head = self._append(db, expected_head, done)
                return dict(state="SEALED" if pending is None else "SEALED_PENDING",
                            gap=pending, seal=Seal(
                    head, frontier.Authority(self._owner.origin, expected_pin, fingerprint),
                    log.checkpoint, audit["checkpoint"]))
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_seal_unavailable" if reservation is None else "frontier_pending_reservation_unverified")

    def _read_archive(self, workspace, ledger, *, seal):
        """Consume only an independently retained archive, without writing."""

        try:
            if type(seal) is not Seal:
                return _blocked("frontier_external_seal_required")
            pin = seal.authority.workspace_pin
            _, log, _ = _state(workspace, self._owner, pin)
            before = _ledger(self._owner, ledger)
            with _transaction(self.path) as db:
                entries = self._read(db, seal.head)
                original = entries[-1]
            wire = canonical(original["archive"]).encode()
            if (original["kind"] != "seal"
                    or (seal.authority.origin, pin, seal.event_checkpoint, seal.ledger_checkpoint) !=
                       (self._owner.origin, original["archive"]["workspace_pin"],
                        log.checkpoint, before["checkpoint"])
                    or original["ledger_checkpoint"] != seal.ledger_checkpoint
                    or sha256(wire).hexdigest() != seal.authority.archive_sha256):
                return _blocked("frontier_external_seal_mismatch")
            _state(workspace, self._owner, pin)
            with _transaction(self.path) as db:
                self._read(db, seal.head)
            if _ledger(self._owner, ledger) != before:
                return _blocked("frontier_ledger_cut_moved")
            pending = [row["pending"] for row in entries if row["kind"] == "seal" and row["pending"] is not None]
            timing_sources = [{key: row["original"][key] for key in (
                "record_id", "source_record_id", "operation", "workspace_pin", "generation", "scope",
                "registered_order", "source_order", "accepted_at", "clock_domain", "result_sha256")}
                for row in entries if row["kind"] == "manual_receipt"]
            return dict(state="VERIFIED_INPUT", evidence=frontier.Evidence(seal.authority, wire),
                        rejected=original["rejected"], historical_pending=pending, timing_sources=timing_sources,
                        authorizes_dispatch=False, authorizes_release=False)
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_external_seal_unavailable")

    def read_evidence(self, workspace, ledger, *, seal, timing=None):
        """Provide pinned history, with a distinct HOLD for unconfirmed current manual coverage."""
        archive = self._read_archive(workspace, ledger, seal=seal)
        if archive["state"] != "VERIFIED_INPUT":
            return archive
        if self._owner.timing is None:
            return archive if timing is None else _blocked("frontier_manual_authority_not_configured")
        pin = seal.authority.workspace_pin
        past = {k: v for k, v in archive.items() if k not in ("state", "evidence")}
        past["historical_evidence"] = archive["evidence"]
        try:
            _, _, frames = _state(workspace, self._owner, pin)
            with _transaction(self.path) as db:
                entries = self._read(db, seal.head)
            opened, finalized = next(row for row in reversed(entries) if row["kind"] == "open"), entries[-1]
            timed_at_cut = finalized["timing_seal"]
            if timed_at_cut is None or not manual.extends(self._owner, timing, timed_at_cut):
                raise ValueError("supplied timing head is not a current descendant of the sealed D3 source")
            original_inventory = manual.inventory(self._owner, timing, workspace, pin)
            label_map = {row["original"]["record_id"]: row["original"] for row in entries
                         if row["kind"] == "manual_receipt" and row["original"]["workspace_pin"] == pin}
            cut = finalized["archive"]["cuts"][-1]
            if cut["workspace_pin"] != pin:
                raise ValueError("manual archive pin changed")
            sealed = {row["record_id"]: row for row in cut["receipts"] if row["record_id"] in label_map}
            point = frames[-1]
            exact, gaps, active_timing = [], [], []
            if original_inventory.pending_operations:
                gaps.append(dict(reason="frontier_manual_observation_unresolved"))
            for entry in original_inventory.observations:
                proof, status = manual.checked(self._owner, timing, entry, point)
                label = proof["record_id"]
                if not manual.window(proof, opened["timing_open"]):
                    gaps.append(dict(record_id=label, scope=proof["scope"], reason="frontier_manual_admission_predates_open"))
                    continue
                if status is None:
                    active_timing.append(proof)
                if label not in sealed:
                    if status is None:
                        gaps.append(dict(record_id=label, scope=proof["scope"], reason="frontier_manual_current_inventory_unsealed"))
                    continue
                if (not manual.same_retained_original(label_map[label], proof)
                        or not manual.same_sealed_margin(label_map[label], sealed[label])):
                    gaps.append(dict(record_id=label, scope=proof["scope"], reason="frontier_manual_current_original_drift"))
                    continue
                if status is not None:
                    gaps.append(dict(record_id=label, scope=proof["scope"], reason=status))
                    continue
                exact.append({key: proof[key] for key in ("record_id", "source_record_id", "operation",
                    "workspace_pin", "generation", "scope", "activation", "anchor_source", "edge_source",
                    "result_sha256", "source_order", "accepted_at", "clock_domain")})
            gone = sealed.keys() - {row["record_id"] for row in exact} - {row.get("record_id") for row in gaps}
            gaps.extend(dict(record_id=label, scope=label_map[label]["scope"],
                             reason="frontier_manual_current_original_missing") for label in sorted(gone))
            report, catalog, _ = dispatch_inputs(point["context"])
            if report["status"] != "PLANNED":
                raise ValueError("manual coverage plan unavailable")
            admitted_scopes = {row["scope"] for row in exact}
            gaps.extend(dict(scope=row["scope"], reason="frontier_manual_required_receipt_missing")
                        for row in rule_inputs.precheck(point["logical"], catalog)["activations"]
                        if row["check_id"] == "power.timing" and row["hard"] and row["applicability"] == "APPLICABLE"
                        and row["scope"] not in admitted_scopes and not any(gap.get("scope") == row["scope"] for gap in gaps))
            if (manual.inventory(self._owner, timing, workspace, pin) != original_inventory
                    or not manual.extends(self._owner, timing, timed_at_cut)):
                raise ValueError("manual source moved during read")
            retained = self._read_archive(workspace, ledger, seal=seal)
            if retained["state"] != "VERIFIED_INPUT":
                return retained
            ambiguous = _manual_ambiguities(active_timing)
            if ambiguous:
                return past | _blocked(ambiguous[0]["reason"]) | dict(manual_admissions=[], manual_gaps=ambiguous + gaps)
            if gaps:
                return past | _blocked(gaps[0]["reason"]) | dict(manual_admissions=exact, manual_gaps=gaps)
            return archive | dict(manual_admissions=exact, manual_gaps=[])
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return past | _blocked("frontier_manual_current_source_unverified") | dict(manual_admissions=[], manual_gaps=[
                dict(reason="frontier_manual_current_source_unverified")])

    def read_current_receipts(self, workspace, ledger, controller, *, seal, expected_d2_epoch, timing=None):
        """Return original, exact current receipts only; not an engineering verdict."""
        try:
            read = self._read_archive(workspace, ledger, seal=seal)
            if read["state"] != "VERIFIED_INPUT":
                return read
            if not frontier._nat(expected_d2_epoch):
                return _blocked("frontier_current_admission_authority_required")
            _live(controller, self._owner, ledger, expected_d2_epoch, seal.ledger_checkpoint)
            pin = seal.authority.workspace_pin
            state, _, frames = _state(workspace, self._owner, pin)
            current = frames[-1]
            archive = parse(read["evidence"].payload.decode())
            cut = archive["cuts"][-1]
            if (cut["generation"], cut["workspace_pin"]) != (current["generation"], pin):
                return _blocked("frontier_current_cut_unavailable")
            with _transaction(self.path) as db:
                entries = self._read(db, seal.head)
            saved = {row["original"]["record_id"]: row["original"] for row in entries
                     if row["kind"] == "receipt" and row["original"]["workspace_pin"] == pin}
            originals, sources, manual_gaps = [], [], []
            manual_saved = {row["original"]["record_id"]: row["original"] for row in entries
                            if row["kind"] == "manual_receipt" and row["original"]["workspace_pin"] == pin}
            latest_timing, timing_read, live_timing = None, None, {}
            try:
                latest_timing = manual.checkpoint(self._owner, timing)
                timing_seal = entries[-1].get("timing_seal")
                if timing_seal is not None and not manual.extends(self._owner, timing, timing_seal):
                    raise ValueError("manual source predates the sealed cutoff")
                timing_read = manual.inventory(self._owner, timing, workspace, pin)
                if timing_read is not None:
                    if timing_read.pending_operations:
                        manual_gaps.append(dict(reason="frontier_manual_observation_unresolved"))
                    current_manual_labels = {row["record_id"] for row in cut["receipts"] if row["record_id"] in manual_saved}
                    for admission in timing_read.observations:
                        proof, status = manual.checked(self._owner, timing, admission, current)
                        label = proof["record_id"]
                        if label in live_timing:
                            raise ValueError("ambiguous original timing observation")
                        live_timing[label] = proof, status
                        if label not in current_manual_labels and status is None:
                            manual_gaps.append(dict(record_id=label, scope=proof["scope"],
                                                    reason="frontier_manual_current_inventory_unsealed"))
            except _ERRORS:
                live_timing = {}
                manual_gaps.append(dict(reason="frontier_manual_current_source_unverified"))
            manual_verified = []
            for retained in cut["receipts"]:
                label = retained["record_id"]
                if label in manual_saved:
                    old_manual = manual_saved[label]
                    proof, status = live_timing.get(label, (None, "frontier_manual_current_original_missing"))
                    if (not manual.same_sealed_margin(old_manual, retained) or
                            (proof is not None and not manual.same_retained_original(old_manual, proof))):
                        status = "frontier_manual_current_original_drift"
                    if status is not None:
                        manual_gaps.append(dict(record_id=label, scope=old_manual["scope"], reason=status))
                        continue
                    checked = frontier._receipt(retained["result"])
                    if not manual.same(asdict(checked), proof["result"]):
                        manual_gaps.append(dict(record_id=label, scope=old_manual["scope"],
                                                reason="frontier_manual_current_original_drift"))
                        continue
                    manual_verified.append((checked, {key: proof[key] for key in (
                        "record_id", "source_record_id", "operation", "workspace_pin", "generation", "scope",
                        "source_order", "accepted_at", "clock_domain", "anchor_source", "edge_source", "result_sha256")} |
                        dict(check_id=checked.check_id, kind="manual_timing")))
                    continue
                old = saved[label]
                anchor = Admission(expected_d2_epoch, seal.ledger_checkpoint, old["operation"], old["job_id"])
                proof = _original(controller, self._owner, workspace, current, ledger, anchor)
                # The live Ledger checkpoint can advance after the original
                # admission, but every original and its typed receipt must match.
                exact = ("job_id", "operation", "d2_sequence", "evidence_sha256", "settlement_sha256",
                         "workspace_pin", "observed_pin", "captured_at_pin", "disposition",
                         "currently_accepted", "generation", "record_id", "result")
                if ("margin_evidence" in old and proof.get("margin_evidence") != old["margin_evidence"]
                        or retained.get("margin_evidence") != old.get("margin_evidence")
                        or any(canonical(proof[key]) != canonical(old[key]) for key in exact)):
                    raise ValueError("original current receipt changed")
                checked = frontier._receipt(retained["result"])
                if canonical(asdict(checked)) != canonical(proof["result"]):
                    raise ValueError("current issuer payload no longer identifies the original receipt")
                originals.append(checked)
                sources.append({key: proof[key] for key in exact if key != "result"} |
                               ({"margin_evidence": old["margin_evidence"]} if "margin_evidence" in old else {}) |
                               dict(check_id=checked.check_id, scope=checked.scope))
            try:
                if (manual.checkpoint(self._owner, timing) != latest_timing
                        or manual.inventory(self._owner, timing, workspace, pin) != timing_read):
                    raise ValueError("timing source moved during read")
            except _ERRORS:
                manual_verified = []
                live_timing = {}
                manual_gaps.append(dict(reason="frontier_manual_current_source_moved"))
            ambiguous = _manual_ambiguities(proof for proof, status in live_timing.values() if status is None)
            if ambiguous:
                manual_verified = []
                manual_gaps = ambiguous + manual_gaps
            for receipt, receipt_source in manual_verified:
                originals.append(receipt)
                sources.append(receipt_source)
            plan, catalog, _ = dispatch_inputs(state)
            if plan["status"] != "PLANNED" or plan["binding"]["catalog_sha256"] != cut["catalog_sha256"]:
                return _blocked("frontier_current_catalog_unverified")
            expected = [row for row in rule_inputs.precheck(current["logical"], catalog)["activations"]
                        if row["applicability"] == "APPLICABLE"]
            admitted, modes = frontier._receipt_modes(expected, tuple(originals), current)
            if self._owner.timing is not None:
                timing_scopes = {item.scope for item in admitted if item.check_id == "power.timing"}
                manual_gaps.extend(dict(scope=row["scope"], reason="frontier_manual_required_receipt_missing")
                                   for row in expected if row["check_id"] == "power.timing" and row["hard"]
                                   and row["scope"] not in timing_scopes
                                   and not any(gap.get("scope") == row["scope"] for gap in manual_gaps))
            again = self._read_archive(workspace, ledger, seal=seal)
            if again["state"] != "VERIFIED_INPUT":
                return again
            _live(controller, self._owner, ledger, expected_d2_epoch, seal.ledger_checkpoint)
            _state(workspace, self._owner, pin)
            return dict(state="VERIFIED_INPUT", receipts=admitted, originals=tuple(originals), sources=sources,
                        rejected=read["rejected"] + manual_gaps + list(modes.values()),
                        manual_state="HOLD" if manual_gaps else
                        "VERIFIED_INPUT" if self._owner.timing is not None else "NOT_CONFIGURED",
                        authorizes_dispatch=False, authorizes_release=False)
        except WorkspacePinMismatch:
            return _blocked("workspace_cut_moved")
        except _MixedDomain:
            return _blocked("mixed_domain_history_unsupported")
        except _ERRORS:
            return _blocked("frontier_current_original_unverified")
