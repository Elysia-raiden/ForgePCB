"""Q61-B01: public, synthetic configuration → proposed work → actual queue → stage_full.

The configuration, rule observations, and receipt issuer are separate fixture
inputs. Only the test runner submits Requests; neither a draft nor a budget
estimate is evidence of dispatch, completion, or permission to run equipment.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import boundary, boundary_questions, check_plan, context_ledger, rules
from forgepcb import configuration_admission as admission
from forgepcb import configuration_compare as configuration
from forgepcb import verification_queue as queue
from forgepcb.check_plan_delta import PlanInput
from forgepcb.events import EngineeringEvent, EventLog, Fact, Snapshot
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding

from test_configuration_compare import authority, fact
from test_resource_conflicts import inputs, reverse_keys


PROJECT = "controller-prototype"
REVISION = "reviewed-v6"
MODE, DOMAIN = "run", "native"
UART, I2C = "native/trace:uart-tx", "native/trace:i2c-sda"
REQUIRED = "signal-width"
ADVISORY = "optional-sda-observation"


_EXECUTION_BOUNDARIES = {
    queue.VerificationQueue.request.__code__: "request",
    queue.VerificationQueue.claim.__code__: "claim",
    context_ledger.Ledger._reserve.__code__: "reserve",
}


@contextmanager
def observe_execution_calls():
    """Observe the real synchronous boundaries, for *all* fixture instances.

    The original methods still execute. A check of only the intended worker
    or ledger cannot detect a preview writing to some other worker or ledger.
    """
    observed = []
    previous = sys.getprofile()

    def trace(frame, event, arg):
        if event == "call":
            operation = _EXECUTION_BOUNDARIES.get(frame.f_code)
            if operation is not None:
                observed.append((operation, frame.f_locals["self"]))

    sys.setprofile(trace)
    try:
        yield observed
    finally:
        sys.setprofile(previous)


def original_view():
    # An independently supplied native rule projection. Neither the candidate
    # requirements nor the resource solver is allowed to invent these facts.
    facts = Snapshot(PROJECT, REVISION, DOMAIN, (
        Fact(UART, "observation:uart-tx-shape", ()),
        Fact(I2C, "observation:i2c-sda-shape", ()),
        Fact("draw/title", "original-page-caption", ()),
    ))
    return rules.View(facts, MODE, (
        rules.Subject(UART, "trace", ("console/TX",), (rules.Fragment("uart-segment", "edge", "top"),),
                      net="UTX"),
        rules.Subject(I2C, "trace", ("sensor/SDA",), (rules.Fragment("sda-segment", "interior", "top"),),
                      net="DATA"),
    ))


def source(view, generation=7, *, uart="AUTO", i2c="AUTO", advisory="DISABLED"):
    catalog = (
        rules.Rule("board-width", "r1", "synthetic:rule-authority", rules.Selector(objects=(UART, I2C)),
                   (MODE,), DOMAIN, "width", "nm", rules.Interval(120, None), REQUIRED, "1"),
        rules.Rule("sda-inspection", "r1", "synthetic:advisory-authority", rules.Selector(objects=(I2C,)),
                   (MODE,), DOMAIN, "width", "nm", rules.Interval(160, None), ADVISORY, "1", hard=False),
    )
    compiled = rules.precheck(view, catalog)
    preferences = tuple(check_plan.ExecutionPreference(
        check_plan.activation_key(compiled, row, generation=generation),
        advisory if not row["hard"] else uart if row["object_id"] == UART else i2c,
        owner="fixture-checker", priority=5 if row["object_id"] == UART else 2,
        budget_micros=9, estimate_micros=3 if row["hard"] else 2,
    ) for row in compiled["activations"])
    return PlanInput(view, catalog, compiled["catalog_hash"], generation, preferences,
                     budget=check_plan.DispatchBudget(3, 12), receipts=())


def binding(candidate_id, authorized_requirements, authorized_source):
    """Fixture control plane registers an original, not a result of the draft under review."""
    facts = authorized_source.view.facts
    slot = admission.Slot(candidate_id, authorized_source.view.mode, facts.snapshot_kind)
    return admission.RuleBinding(
        slot, facts.project_id, facts.revision, authorized_source.generation, digest(authorized_requirements),
        authorized_source.expected_catalog_hash, admission.plan_fingerprint(authorized_source),
        tuple(admission.receipt_fingerprint(r) for r in authorized_source.receipts),
    )


def project(data):
    return check_plan.project(data.view, data.catalog, generation=data.generation,
                              expected_catalog_hash=data.expected_catalog_hash,
                              preferences=data.preferences, triggered=data.triggered, budget=data.budget,
                              receipts=data.receipts)


class ConfigurationExecutionFlowTests(TestCase):
    def setUp(self):
        spec, self.library = inputs()
        del spec["ports"]["debug"]
        spec["ports"]["sensor"]["instances"] = ["I2C2"]
        spec["modes"] = {MODE: ["console", "sensor"]}
        self.spec = spec
        self.view = original_view()
        self.candidate = configuration.Candidate("ordinary-draft", "USER", deepcopy(spec))

    def review(self, candidate, pinned, data, *, registered=True):
        facts = pinned.view.facts
        scope = boundary.ActionScope(PROJECT, facts.revision, MODE)
        actions = tuple(boundary_questions.ActionRequest(
            port, boundary.ReviewInterface(scope, port)) for port in ("console", "sensor"))
        trusted = replace(authority(self.spec, self.library, actions=()),
                          revision=facts.revision, required_actions=actions)
        policy = boundary.Boundary(PROJECT, facts.revision, tuple(
            fact("protection", "exposure:" + port, "internal", modes=(MODE,)) for port in ("console", "sensor")))
        original = binding(candidate.candidate_id, trusted.reference_requirements, pinned)
        registry = (original,) if registered else ()
        observation = admission.Observation(original.slot, data)
        originals = canonical([self.spec, self.library, candidate.requirements, asdict(trusted),
                               asdict(policy), asdict(pinned), asdict(data), tuple(map(asdict, registry))])
        with observe_execution_calls() as effects:
            result = admission.review(policy, self.library, (candidate,), (observation,),
                                      authority=trusted, rule_bindings=registry)
        self.assertEqual([kind for kind, _ in effects], [],
                         "admission preview must not request, claim or reserve on any instance")
        self.assertEqual(canonical([self.spec, self.library, candidate.requirements, asdict(trusted),
                                    asdict(policy), asdict(pinned), asdict(data), tuple(map(asdict, registry))]), originals)
        self.assertFalse(result["authorizes_confirmation"])
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["authorizes_execution"])
        row, = result["candidates"]
        observed, = row["verification_by_mode"]
        self.assertEqual((observed["mode"], observed["domain"], observed["generation"]),
                         (MODE, DOMAIN, pinned.generation) if registered else (MODE, None, None))
        self.assertEqual(row["resource"]["status"], "PASS")
        assigned = row["resource"]["analysis"]["baseline"]["assignments"]
        self.assertEqual({p: a["instance"] for p, a in assigned.items()}, {"console": "UART1", "sensor": "I2C2"})
        self.assertEqual(row["boundary_by_mode"][0]["explanation"]["can_continue"], ("console", "sensor"))
        if pinned == data and registered:
            with observe_execution_calls() as effects:
                expected = project(data)
            self.assertEqual([kind for kind, _ in effects], [],
                             "direct plan projection must not request, claim or reserve on any instance")
            self.assertEqual(observed["plan"], expected)
        return row, observed

    def fresh_queue(self, data, *, label="fixture"):
        return queue.VerificationQueue(data.view.facts, "independent:scene",
                                       generation=data.generation, namespace=label)

    def assert_not_submitted(self, worker, requests=()):
        self.assertEqual((worker.candidate(), worker.claim(), worker.archive, worker.notifications),
                         (None, None, (), ()))
        for request in requests:
            self.assertIsNone(worker.latest(request.key))

    def submit(self, data, worker, request, *, object_id):
        # Explicitly check the independently intended route before exercising
        # the in-memory queue; a preview does not itself grant this permission.
        self.assertEqual((request.binding.snapshot, request.binding.generation),
                         (data.view.facts, worker.generation))
        self.assertEqual(request.binding.roots, (object_id,))
        compiled = rules.precheck(data.view, data.catalog)
        expected, = [r for r in compiled["activations"]
                     if (r["object_id"], r["check_id"]) == (object_id, request.key[0])]
        self.assertEqual((request.key, request.input_hash),
                         ((expected["check_id"], expected["scope"]), expected["input_hash"]))
        posted = worker.request(request)
        self.assertEqual(posted.state, "QUEUED")
        claimed = worker.claim()
        self.assertEqual((claimed.job_id, claimed.request, claimed.state), (posted.job_id, request, "RUNNING"))
        return claimed

    def result(self, job, *, failed_object=None):
        req = job.request
        findings = () if failed_object is None else (Finding(
            "fixture-narrow-signal", (failed_object,), MODE, "independent synthetic observation", "blocking"),)
        return CheckResult(req.binding.snapshot.revision, *req.key, "COMPLETED", "FAIL" if findings else "PASS",
                           ("synthetic:checker-original",), findings, input_hash=req.input_hash)

    def accept(self, worker, job, *, failed_object=None):
        receipt = self.result(job, failed_object=failed_object)
        self.assertEqual(worker.finish(job.job_id, receipt), "ACCEPTED")
        self.assertEqual(worker.get(job.job_id).state, "DONE")
        return receipt

    def stage(self, data, worker, receipts):
        # Two independent consumers: rules gets exact admitted originals from
        # this fixture, while the queue barrier reads its own actual history.
        full = rules.stage_full(data.view, data.catalog, receipts=receipts)
        barrier = worker.barrier(data.view, data.catalog, observed_scene_ref="independent:scene")
        self.assertEqual(full["gate"], barrier["rule_gate"])
        gaps = lambda report: tuple((r["object_id"], r["check_id"], r["scope"], r["reason"]) for r in report["gaps"])
        self.assertEqual(gaps(full), gaps(barrier))
        return full, barrier

    def request_for(self, candidates, port):
        selected, = [request for request in candidates if request.binding.roots == (port,)]
        return selected

    def test_all_three_operators_reach_the_same_gate_only_after_real_receipts(self):
        initial = source(self.view)
        comparable = []
        for operator, requirements in (("USER", deepcopy(self.spec)), ("MODEL", reverse_keys(self.spec)),
                                       ("MIXED", deepcopy(self.spec))):
            with self.subTest(operator=operator):
                candidate = configuration.Candidate(operator.lower(), operator, requirements)
                worker = self.fresh_queue(initial, label=operator)
                row, observed = self.review(candidate, initial, initial)
                plan = observed["plan"]
                self.assertEqual(row["review_state"], "PENDING")
                self.assertEqual(plan["upstream_gate"], "BLOCKED")
                self.assertEqual({(g["object_id"], g["reason"]) for g in plan["coverage_gaps"]},
                                 {(UART, "missing_receipt"), (I2C, "missing_receipt")})
                self.assertEqual(plan["budget"]["candidate_calls"], 2)
                self.assertEqual(plan["budget"]["candidate_estimate_micros"], 6)
                self.assert_not_submitted(worker, plan["auto_candidates"])
                _, before = self.stage(initial, worker, ())
                self.assertEqual(len(before["missing_jobs"]), 2)
                receipts = ()
                for obj in (UART, I2C):
                    request = self.request_for(plan["auto_candidates"], obj)
                    receipt = self.accept(worker, self.submit(initial, worker, request, object_id=obj))
                    receipts += (receipt,)
                    _, actual = self.stage(initial, worker, receipts)
                    if obj == UART:
                        self.assertEqual(actual["state"], "BLOCKED")
                        self.assertEqual([g["object_id"] for g in actual["gaps"]], [I2C])
                self.assertEqual(len({receipt.scope for receipt in receipts}), 2)
                self.assertEqual({receipt.check_id for receipt in receipts}, {REQUIRED})
                self.assertEqual(actual["state"], "READY_FOR_REVIEW")
                self.assertIsNone(worker.claim())
                after = replace(initial, receipts=receipts)
                final, observed = self.review(candidate, after, after)
                self.assertEqual((final["review_state"], observed["plan"]["upstream_gate"]),
                                 ("REVIEWABLE_IN_SCOPE", "READY"))
                self.assertEqual(observed["plan"]["auto_candidates"], ())
                comparable.append({k: v for k, v in final.items() if k not in ("candidate_id", "author")})
        self.assertEqual(len(comparable), 3, "all three independent operator cases must finish")
        self.assertEqual(comparable, [comparable[0]] * 3)

    def test_optional_off_costs_no_slot_and_stopping_automatic_does_not_waive_required(self):
        initial = source(self.view, advisory="AUTO")
        worker = self.fresh_queue(initial)
        _, live = self.review(self.candidate, initial, initial)
        self.assertEqual({r.key[0] for r in live["plan"]["auto_candidates"]}, {REQUIRED, ADVISORY})
        self.assertEqual(live["plan"]["budget"]["candidate_estimate_micros"], 8)
        off = source(self.view)
        _, quiet = self.review(self.candidate, off, off)
        self.assertEqual(quiet["plan"]["obligations"], live["plan"]["obligations"])
        self.assertEqual(quiet["plan"]["budget"]["candidate_estimate_micros"], 6)
        self.assertEqual(quiet["plan"]["budget"]["candidate_calls"], 2)
        advisory_key, = [r.key for r in live["plan"]["auto_candidates"] if r.key[0] == ADVISORY]
        self.assertIsNone(worker.latest(advisory_key))

        stopped = source(self.view, uart="DISABLED")
        _, stopped_observed = self.review(self.candidate, stopped, stopped)
        plan = stopped_observed["plan"]
        sensor, = plan["auto_candidates"]
        self.assertEqual(plan["budget"]["candidate_estimate_micros"], 3)
        self.assertEqual({(r["object_id"], r["reason"]) for r in plan["exclusions"]},
                         {(UART, "disabled"), (I2C, "disabled")})
        self.assert_not_submitted(worker, (sensor,))
        accepted = self.accept(worker, self.submit(stopped, worker, sensor, object_id=I2C))
        _, actual = self.stage(stopped, worker, (accepted,))
        self.assertIsNone(worker.claim())
        self.assertIsNone(worker.latest(advisory_key))
        self.assertEqual([(r["object_id"], r["reason"], r["job_state"]) for r in actual["gaps"]],
                         [(UART, "missing_receipt", "MISSING")])
        again = replace(stopped, receipts=(accepted,))
        row, observed = self.review(self.candidate, again, again)
        self.assertEqual((row["review_state"], observed["plan"]["upstream_gate"]), ("PENDING", "BLOCKED"))
        self.assertEqual(observed["plan"]["budget"]["candidate_calls"], 0)

    def test_one_explicit_manual_trigger_is_pending_until_the_single_job_finishes(self):
        initial = source(self.view, uart="MANUAL")
        worker = self.fresh_queue(initial)
        _, waiting = self.review(self.candidate, initial, initial)
        pending, = waiting["plan"]["manual_pending"]
        self.assertEqual(pending["object_id"], UART)
        self.assertEqual(waiting["plan"]["manual_candidates"], ())
        sensor, = waiting["plan"]["auto_candidates"]
        registered = self.accept(worker, self.submit(initial, worker, sensor, object_id=I2C))
        still_waiting = replace(initial, receipts=(registered,))
        _, waiting = self.review(self.candidate, still_waiting, still_waiting)
        self.assertEqual(waiting["plan"]["auto_candidates"], ())
        self.assertIsNone(worker.claim())
        self.assertEqual(self.stage(still_waiting, worker, (registered,))[1]["state"], "BLOCKED")
        triggered = replace(still_waiting, triggered=(pending["target"],))
        _, enabled = self.review(self.candidate, triggered, triggered)
        manual, = enabled["plan"]["manual_candidates"]
        self.assertEqual(enabled["plan"]["budget"]["candidate_calls"], 1)
        self.assertIsNone(worker.latest(manual.key))
        job = self.submit(triggered, worker, manual, object_id=UART)
        self.assertIsNone(worker.claim())
        self.assertEqual(self.stage(triggered, worker, (registered,))[1]["gaps"][0]["job_state"], "RUNNING")
        proof = self.accept(worker, job)
        # The test controller consumes its one-shot request; simply recomputing
        # a projection does not remember, dispatch, or retry that request.
        finished = replace(still_waiting, receipts=(registered, proof))
        result, done = self.review(self.candidate, finished, finished)
        self.assertEqual(done["plan"]["manual_candidates"], ())
        self.assertEqual(done["plan"]["budget"]["candidate_calls"], 0)
        self.assertEqual(worker.latest(manual.key).merged, 0)
        self.assertIsNone(worker.claim())
        self.assertEqual(result["review_state"], "REVIEWABLE_IN_SCOPE")
        self.assertEqual(self.stage(finished, worker, (registered, proof))[1]["state"], "READY_FOR_REVIEW")

    def test_exact_registered_trigger_does_not_imply_dispatch_or_budget_reservation(self):
        base = source(self.view, uart="MANUAL", i2c="MANUAL")
        worker = self.fresh_queue(base, label="actual-explicit-worker")
        pool = context_ledger.Budget(PROJECT, "isolated no-call budget", 2, 20, 20, 20)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "verification-control.sqlite3"
            ledger = context_ledger.Ledger.create(path, pool)
            untouched = path.read_bytes()
            audit = ledger.audit()
            self.assertEqual((audit["calls"], audit["held_micros"], audit["rows"]), (0, 0, []))

            row, waiting = self.review(self.candidate, base, base)
            self.assertEqual(row["review_state"], "PENDING")
            self.assertEqual(waiting["plan"]["manual_candidates"], ())
            pending = {item["object_id"]: item["target"] for item in waiting["plan"]["manual_pending"]}
            self.assertEqual(pending.keys(), {UART, I2C})
            uart = replace(base, triggered=(pending[UART],))
            sensor = replace(base, triggered=(pending[I2C],))
            self.assertNotEqual(pending[UART].scope, pending[I2C].scope)
            self.assertEqual((uart.view, uart.generation), (sensor.view, sensor.generation))

            # Before the registrar approves it, even the exact live target
            # is not authorized. Registering the other current target does
            # not authorize substituting it into that same slot.
            for name, approved, proposed in (("unregistered", base, uart),
                                              ("substitution", uart, sensor),
                                              ("reverse substitution", sensor, uart)):
                with self.subTest(name=name):
                    denied, reviewed = self.review(self.candidate, approved, proposed)
                    self.assertEqual((denied["review_state"], reviewed["state"], reviewed["reason"],
                                      reviewed["plan"]), ("UNKNOWN", "UNKNOWN", "plan_fingerprint_mismatch", None))

            approved_requests = {}
            for obj, fixed in ((UART, uart), (I2C, sensor)):
                row, actual = self.review(self.candidate, fixed, fixed)
                plan = actual["plan"]
                selected, = plan["manual_candidates"]
                self.assertEqual((selected.binding.roots, selected.binding.generation, plan["upstream_gate"]),
                                 ((obj,), fixed.generation, "BLOCKED"))
                self.assertEqual((row["review_state"], actual["state"], actual["reason"]),
                                 ("PENDING", "OBSERVED", None))
                self.assertEqual((plan["auto_candidates"], plan["budget"]["candidate_calls"],
                                  plan["budget"]["candidate_estimate_micros"]), ((), 1, 3))
                approved_requests[obj] = selected
            self.assert_not_submitted(worker, approved_requests.values())
            self.assertEqual(self.stage(base, worker, ())[1]["state"], "BLOCKED")
            self.assertEqual(ledger.audit(), audit)
            self.assertEqual(path.read_bytes(), untouched)

            # Separate positive control: deliberately dispatch one real job
            # and write a genuine local reservation with no external call.
            request = approved_requests[UART]
            with observe_execution_calls() as queue_effects:
                claimed = self.submit(uart, worker, request, object_id=UART)
            self.assertEqual(queue_effects, [("request", worker), ("claim", worker)])
            self.assertEqual(worker.get(claimed.job_id).state, "RUNNING")
            self.assertIsNone(worker.latest(approved_requests[I2C].key))
            self.assertEqual(ledger.audit(), audit)

            reservation = dict(operation=digest(["explicit-synthetic-control", request.input_hash]),
                               role="fixture-only", target_hash=digest(["local-test-target"]),
                               input_hash=request.input_hash, page_hash=digest(["empty-fixture-page"]),
                               policy_hash=digest(["explicit-test-authorization"]), wire_bytes=1,
                               input_tokens=None, upper_bound=3)
            with observe_execution_calls() as ledger_effects:
                ledger._reserve([reservation])
            self.assertEqual(ledger_effects, [("reserve", ledger)])
            held = ledger.audit()
            entry, = held["rows"]
            self.assertEqual((held["calls"], held["held_micros"], entry["operation"], entry["state"]),
                             (1, 3, reservation["operation"], "RESERVED"))
            self.assertIsNone(entry["actual"])

    def test_registered_but_old_or_disabled_trigger_does_not_launch_a_current_job(self):
        base = source(self.view, uart="MANUAL", i2c="MANUAL")
        _, old = self.review(self.candidate, base, base)
        old_key = next(row["target"] for row in old["plan"]["manual_pending"] if row["object_id"] == UART)
        now = source(self.view, generation=8, uart="MANUAL", i2c="MANUAL")
        _, new = self.review(self.candidate, now, now)
        live_key = next(row["target"] for row in new["plan"]["manual_pending"] if row["object_id"] == UART)
        self.assertEqual((old_key.scope, old_key.check_id), (live_key.scope, live_key.check_id))
        self.assertNotEqual(old_key.generation, live_key.generation)
        stale = replace(now, triggered=(old_key,))
        worker = self.fresh_queue(now, label="still-no-explicit-submission")
        row, observed = self.review(self.candidate, stale, stale)
        self.assertEqual((row["review_state"], observed["reason"]), ("UNKNOWN", "execution_scope_unverified"))
        self.assertEqual(observed["plan"]["unused_triggers"], (old_key,))

        disabled = replace(source(self.view, generation=8, uart="DISABLED", i2c="MANUAL"),
                           triggered=(live_key,))
        disabled_row, stopped = self.review(self.candidate, disabled, disabled)
        self.assertEqual((disabled_row["review_state"], stopped["reason"]), ("PENDING", None))
        self.assertIn((UART, REQUIRED, "disabled"), {
            (item["object_id"], item["target"].check_id, item["reason"]) for item in stopped["plan"]["exclusions"]})
        for plan in (observed["plan"], stopped["plan"]):
            self.assertEqual(plan["upstream_gate"], "BLOCKED")
            self.assertEqual((plan["manual_candidates"], plan["auto_candidates"],
                              plan["budget"]["candidate_calls"], plan["budget"]["candidate_estimate_micros"]),
                             ((), (), 0, 0))
            self.assertEqual({item["object_id"] for item in plan["coverage_gaps"]}, {UART, I2C})
        self.assert_not_submitted(worker)
        self.assertEqual(self.stage(now, worker, ())[1]["state"], "BLOCKED")

    def test_late_pass_with_even_the_same_scope_hash_and_revision_cannot_be_registered_as_current(self):
        old = source(self.view)
        worker = self.fresh_queue(old)
        _, first = self.review(self.candidate, old, old)
        old_uart = self.request_for(first["plan"]["auto_candidates"], UART)
        before = self.submit(old, worker, old_uart, object_id=UART)
        worker.refresh_generation(8, scene_ref="independent:scene")
        self.assertEqual(worker.get(before.job_id).reason, "generation_changed")
        late = self.result(before)
        self.assertEqual(worker.finish(before.job_id, late), "stale_binding")
        self.assertEqual(worker.archive, ((before.job_id, "stale_binding", late),))
        with self.assertRaises(ValueError):
            worker.request(old_uart)
        now = source(self.view, generation=worker.generation)
        _, current = self.review(self.candidate, now, now)
        next_uart = self.request_for(current["plan"]["auto_candidates"], UART)
        self.assertEqual((next_uart.key, next_uart.input_hash), (late.key, late.input_hash))
        self.assertEqual(now.view.facts.revision, late.revision)
        # Negative control: the bare receipt looks valid to a consumer with
        # only revision/scope/input, not the actual controller acceptance.
        weak = rules.stage_full(now.view, now.catalog, receipts=(late,))
        self.assertEqual({g["object_id"] for g in weak["gaps"]}, {I2C})
        result, observed = self.review(self.candidate, now, replace(now, receipts=(late,)))
        self.assertEqual((result["review_state"], observed["reason"]), ("UNKNOWN", "receipt_scope_unverified"))
        self.assertEqual({g["object_id"] for g in observed["plan"]["coverage_gaps"]}, {UART, I2C})
        self.assertEqual(self.stage(now, worker, ())[1]["rule_gate"], "BLOCKED")

        current_receipts = tuple(self.accept(worker, self.submit(
            now, worker, self.request_for(current["plan"]["auto_candidates"], obj), object_id=obj))
            for obj in (I2C, UART))
        # The two claims must still refer to today's explicitly posted jobs.
        # The current result body need not be byte-distinct from older work.
        registered = replace(now, receipts=current_receipts)
        accepted, observed = self.review(self.candidate, registered, registered)
        self.assertEqual((accepted["review_state"], observed["plan"]["upstream_gate"]),
                         ("REVIEWABLE_IN_SCOPE", "READY"))
        self.assertEqual(self.stage(now, worker, current_receipts)[1]["state"], "READY_FOR_REVIEW")
        self.assertEqual(worker.archive, ((before.job_id, "stale_binding", late),))

    def test_revoked_neighbor_receipt_cannot_hide_a_registered_current_fail(self):
        initial = source(self.view)
        worker = self.fresh_queue(initial)
        _, observed = self.review(self.candidate, initial, initial)
        requests = observed["plan"]["auto_candidates"]
        adverse = self.accept(worker, self.submit(initial, worker,
                              self.request_for(requests, UART), object_id=UART), failed_object=UART)
        sensor = self.accept(worker, self.submit(initial, worker, self.request_for(requests, I2C), object_id=I2C))
        all_receipts = replace(initial, receipts=(adverse, sensor))
        revoked = replace(all_receipts, receipts=(adverse,))
        full, actual = self.stage(initial, worker, (adverse, sensor))
        self.assertEqual([(g["object_id"], g["reason"]) for g in full["gaps"]], [(UART, "receipt_fail")])
        self.assertEqual(actual["open_blocking"], 1)
        result, observed = self.review(self.candidate, revoked, all_receipts)
        self.assertEqual((result["review_state"], observed["reason"]), ("BLOCKED", "receipt_scope_unverified"))
        self.assertEqual({(g["object_id"], g["reason"]) for g in observed["plan"]["coverage_gaps"]},
                         {(UART, "receipt_fail"), (I2C, "missing_receipt")})
        self.assertEqual(observed["plan"]["upstream_gate"], "BLOCKED")
        self.assertEqual(worker.archive, ())

        # A recognized candidate with the whole observation grant removed
        # cannot recover the plan, scope hashes or receipt evidence by offering
        # that same (previously genuinely received) observation.
        no_scope, hidden = self.review(self.candidate, all_receipts, all_receipts, registered=False)
        self.assertEqual((no_scope["review_state"], hidden["reason"], hidden["plan"]),
                         ("UNKNOWN", "rule_scope_not_registered", None))
        for token in (adverse.scope, sensor.scope, "synthetic:checker-original", UART, I2C):
            self.assertNotIn(token, repr(hidden))

    def test_wrong_project_scope_or_native_fragments_cannot_use_the_pinned_observation(self):
        initial = source(self.view)
        worker = self.fresh_queue(initial)
        foreign = replace(self.view, facts=replace(self.view.facts, project_id="other-controller"))
        migrated = replace(self.view, subjects=tuple(
            replace(subject, fragments=(rules.Fragment("uart-segment", "edge", "bottom"),))
            if subject.object_id == UART else subject for subject in self.view.subjects))
        variants = ((foreign, "plan_scope_mismatch"),
                    (replace(self.view, facts=replace(self.view.facts, snapshot_kind="logical")), "plan_scope_mismatch"),
                    (replace(self.view, mode="diagnostic"), "plan_scope_mismatch"),
                    (migrated, "plan_fingerprint_mismatch"))
        for view, reason in variants:
            with self.subTest(reason=reason, view=view):
                row, observed = self.review(self.candidate, initial, replace(initial, view=view))
                self.assertEqual((row["review_state"], observed["reason"]), ("UNKNOWN", reason))
                self.assertIsNone(observed["plan"])
                self.assert_not_submitted(worker)
        actual = rules.precheck(self.view, initial.catalog)
        moved = rules.precheck(migrated, initial.catalog)
        self.assertEqual((actual["catalog_hash"], actual["snapshot_hash"]),
                         (moved["catalog_hash"], moved["snapshot_hash"]))
        def uart_hash(plan):
            return next(r["input_hash"] for r in plan["activations"] if r["object_id"] == UART)
        self.assertNotEqual(uart_hash(actual), uart_hash(moved))

    def test_real_unrelated_title_commit_keeps_the_obligations_not_the_old_receipt(self):
        old = source(self.view)
        worker = self.fresh_queue(old)
        _, observed = self.review(self.candidate, old, old)
        uart = self.request_for(observed["plan"]["auto_candidates"], UART)
        old_job = self.submit(old, worker, uart, object_id=UART)
        newer = replace(self.view.facts, revision="reviewed-v7", facts=tuple(
            replace(f, value_ref="updated-caption") if f.object_id == "draw/title" else f for f in self.view.facts.facts))
        event = EngineeringEvent("independent-title-change", "caption", 1, "software-fixture", self.view.facts, newer)
        log = EventLog(self.view.facts)
        change = log.append(event)
        log_original = log.dumps()
        self.assertEqual(change.observe_ids, ("draw/title",))
        self.assertEqual(worker.committed(event), change)
        # No physical input changed, so the in-flight operation wasn't
        # reported cancelled by the queue. Its old receipt still can't close.
        self.assertEqual(worker.get(old_job.job_id).state, "RUNNING")
        late = self.result(old_job)
        self.assertEqual(worker.finish(old_job.job_id, late), "stale_binding")
        now = source(replace(self.view, facts=newer), generation=worker.generation)
        _, current = self.review(self.candidate, now, now)
        new_uart = self.request_for(current["plan"]["auto_candidates"], UART)
        self.assertEqual((new_uart.key, new_uart.input_hash), (uart.key, uart.input_hash))
        self.assertEqual(new_uart.binding.snapshot.revision, "reviewed-v7")
        self.assertEqual({g["object_id"] for g in current["plan"]["coverage_gaps"]}, {UART, I2C})
        self.assertEqual(self.stage(now, worker, ())[1]["state"], "BLOCKED")
        self.assertEqual(log.dumps(), log_original)
