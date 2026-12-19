"""Bind an existing logical circuit claim to R09a preparation; never dispatch.

The formal path compares the original claim's persisted reservation and
controller boundary with a fresh Workspace read. An unconfigured legacy
ticket can still describe a circuit in isolation, but is not eligible for
formal execution. Neither path settles the claim or runs a solver.
"""
from dataclasses import asdict, dataclass

from . import circuit_evidence
from .project import digest
from .transaction_inputs import parse


@dataclass(frozen=True)
class CircuitHandoff:
    job_id: str
    workspace_pin: str
    task_generation: int
    queue_generation: int
    queue_scope: str
    queue_input_hash: str
    case_root: str
    prepared: circuit_evidence.Prepared
    configuration_bound: bool = False

    @property
    def preparation_input_hash(self):
        """R09a's waveform binding, not the queue checker's input hash."""
        return self.prepared.request.input_hash


def prepare_claim(workspace, service, ledger, ticket, *, expected_pin, solver_version, max_points):
    """Use only the original local claim, current persisted facts, and fixed solver controls.

    The service and ledger are the trusted original instances. The caller must
    serialize sync/claim/handoff and must not substitute a pin from after claim.
    If this raises, the caller still owns the actual claim lifecycle; there is
    no cancellation, retry, or manufactured receipt here.
    """
    if (type(ticket) is not tuple or len(ticket) != 2
            or any(type(value) is not str or not value for value in (*ticket, expected_pin))):
        raise ValueError("claim_and_workspace_pin_required")
    job_id, payload = ticket
    try:
        job = service.get(job_id)
    except KeyError:
        raise ValueError("claim_not_current_running") from None
    if (job.state != "RUNNING" or job.job_id != job_id
            or not any(current.job_id == job_id for current in service.jobs)):
        raise ValueError("claim_not_current_running")
    req = job.request
    bound = req.binding
    if (bound.snapshot.snapshot_kind != "logical"
            or bound.check_id != circuit_evidence.CHECK_ID
            or bound.checker_version != circuit_evidence.VERSION):
        raise ValueError("unsupported_claim_checker")
    if req.wait_reason or req.runtime_epoch is None or req.rule_input_hash is None:
        raise ValueError("claim_inputs_not_ready")

    # The service already persists the original payload's digest on reservation.
    # Use that public readback, not a reconstructed wire payload or a new hold.
    holds = [row for row in ledger.audit()["rows"] if row["operation"] == digest(job_id)]
    expected = dict(role="verification", state="RESERVED", page_hash=digest(payload),
                    input_hash=req.input_hash, policy_hash=digest(asdict(req)),
                    target_hash=digest([req.owner, bound.check_id, bound.checker_version]),
                    wire_bytes=len(payload.encode("utf-8")), upper_bound=req.estimate_micros)
    if len(holds) != 1 or any(holds[0].get(k) != v for k, v in expected.items()):
        raise ValueError("claim_payload_not_reserved")
    envelope = parse(payload)
    fields = dict(job_id=job_id, revision=bound.snapshot.revision, domain="logical",
                  generation=bound.generation, check_id=bound.check_id, scope=bound.scope,
                  version=bound.checker_version, input_hash=req.input_hash,
                  runtime_epoch=req.runtime_epoch)
    if type(envelope) is not dict or any(envelope.get(k) != v for k, v in fields.items()):
        raise ValueError("claim_payload_binding_mismatch")

    state = workspace.recover(expected=expected_pin)
    task = state["task"]
    design = state["inputs"].get("logical")
    if (state["blockers"] or design is None or design.snapshot() != bound.snapshot
            or task.project_id != bound.snapshot.project_id
            or ledger.budget.project != task.project_id):
        raise ValueError("claim_workspace_not_current")

    configuration = state["configuration_confirmation"]
    configured_workspace = design.configuration is not None or configuration is not None
    formal = getattr(service, "configuration_bound", False) is True
    if formal:
        try:
            original_boundary = service.claim_boundary(job_id)
        except KeyError:
            raise ValueError("configured_claim_boundary_missing") from None
        if (design.configuration is None or configuration is None
                or type(envelope.get("task_generation")) is not int
                or envelope.get("workspace_pin") != expected_pin
                or state["pin"] != expected_pin
                or envelope["task_generation"] != task.generation
                or original_boundary != (expected_pin, task.generation)):
            raise ValueError("configured_claim_boundary_mismatch")
    elif configured_workspace or "workspace_pin" in envelope or "task_generation" in envelope:
        raise ValueError("configured_workspace_requires_bound_claim")

    case_roots = [root for root in bound.roots if root.startswith("case/")]
    if len(case_roots) != 1:
        raise ValueError("claim_needs_one_explicit_case_root")
    root = case_roots[0]
    cases = [case for case in design.cases if "case/" + case.scope == root]
    if len(cases) != 1 or cases[0].mode != task.mode:
        raise ValueError("claim_case_not_current")
    case = cases[0]
    circuits = [circuit for circuit in design.circuits if circuit.id == case.circuit]
    if len(circuits) != 1:
        raise ValueError("claim_circuit_not_current")
    circuit = circuits[0]
    model_ids = {part.model for part in circuit.parts}
    models = tuple(model for model in design.models if model.id in model_ids)
    facts = envelope.get("facts")
    if (type(facts) is not dict or {key for key in facts if key.startswith("case/")} != {root}
            or any(circuit_fact.object_id not in facts
                   for circuit_fact in circuit_evidence.logical_facts((circuit,), models, (case,)))):
        raise ValueError("claim_circuit_dependencies_unbound")

    # Prepare must independently agree with the persisted circuit, case and model facts.
    # Its binding uses the case scope (not the opaque rule scope) and the actual
    # queue generation. Solver controls are immutable for this handoff, not part
    # of the old rule hash. Do not relabel either hash or create a second request.
    prepared = circuit_evidence.prepare(
        bound.snapshot, circuit, models, case, generation=bound.generation,
        solver_version=solver_version, max_points=max_points, owner=req.owner,
        needed_by=req.needed_by, priority=req.priority,
        budget_micros=req.budget_micros, estimate_micros=req.estimate_micros)
    if prepared.request.wait_reason:
        raise ValueError("circuit_preparation_has_gaps")
    return CircuitHandoff(job_id, state["pin"], task.generation, bound.generation,
                          bound.scope, req.input_hash, root, prepared, formal)
