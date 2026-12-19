"""A05 exact edge identity on one logical Workspace with two real RC scopes."""

from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import os
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb import check_plan, circuit_current_receipts as current_rc, circuit_finding_issuer as d2
from forgepcb import circuit_frontier_audit as audit, circuit_frontier_issuer as d1, rule_inputs, timing_admission as hot
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_session import load_local, open_circuit_audit_workspace, open_session
from forgepcb.configuration_verification import dispatch_inputs
from forgepcb.context_ledger import Ledger
from forgepcb.events import EventLog
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import decode, parse
from forgepcb.transactions import Workspace

from a05_dual_scope_timing_fixture import A05DualScopeFixture
from a04_mixed_workspace_fixture import CASE, SECOND_CASE, VALIDATOR, scope, wire


def _source(path):
    return decode(Source, parse(path.read_bytes().decode("utf-8")))


class A05DualScopeAuthoringTests(TestCase):
    def test_default_two_scopes_case_only_override_and_title_keep_complete_dual_catalog(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        fixture = A05DualScopeFixture(self, Path(scratch.name))
        confirmed = fixture.bootstrap()
        slow, _, _ = fixture.edit_dual(confirmed, "a05-independent-both-100", 100, "500")
        published = fixture.config("show", "--pin", slow["pin"], "--include-logical")["logical"]
        self.assertEqual({row["id"]: row["overrides"] for row in published["cases"]}, {"dc": [], "dc-other": []})
        changed, _, _ = fixture.edit_dual(slow, "a05-only-case-a", None, "500", case_overrides={CASE: 1})
        revised = fixture.config("show", "--pin", changed["pin"], "--include-logical")["logical"]
        self.assertEqual({row["id"]: row["overrides"] for row in revised["cases"]}, {
            "dc": [["load", 1, "ohm"]], "dc-other": []})
        self.assertEqual(changed["events"][-1]["changed_ids"], [CASE])
        self.assertEqual(published["circuits"], revised["circuits"])
        caption = fixture.edit_title(changed, "a05-caption-only", "isolated dual-scope caption")
        self.assertEqual(caption["events"][-1]["changed_ids"], ["title"])
        self.assertEqual({item["scope"] for item in caption["verification_plan"]["auto_candidates"]},
                         {scope(CASE), scope(SECOND_CASE)})
        self.assertTrue(fixture.latest_timing_files.edge_source.is_file())


@skipUnless(os.getenv("FORGEPCB_NGSPICE") and os.getenv("FORGEPCB_NGSPICE_SHA256"),
            "real Linux ngspice and independent pin required")
class A05TimingProvenanceTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.fx = A05DualScopeFixture(self, Path(scratch.name))
        self.head = self.fx.bootstrap(initial_case_overrides={SECOND_CASE: 1})
        self.fx.trusted_local()
        self.local = load_local(self.fx.local)
        self.ledger = Ledger.create(self.fx.ledger, self.local.budget)
        self.origin = self.fx.origin.read_text(encoding="ascii").strip()
        self.indexes = self.fx.root / "rc-replicas"
        self.indexes.mkdir()
        self.rc_store = self.fx.controls / "rc-controller.sqlite"
        self.rc = d2.CircuitFindingController.create(self.rc_store, self.fx.artifacts, self.indexes,
                                                    origin=self.origin, ledger=self.ledger)
        self.ta, self.th = hot.create(self.fx.controls / "manual-timing.sqlite", issuer_id="fixture-independent-manual",
            origin=self.origin, project_id="demo", clock_domain="a05-independent-timing-ticks")
        timing = d1.TimingBinding(self.ta.issuer_id, self.ta.store_id, str(self.ta.store_path), self.ta.clock_domain)
        owner = d1.Owner(digest("a05 independent frontier"), self.origin, "demo",
                         self.ledger._uri.removesuffix("?mode=rw"), digest(asdict(self.ledger.budget)),
                         str(self.rc.control), None, timing=timing)
        self.frontier = d1.FrontierIssuer.create(self.fx.controls / "d1-frontier.sqlite", owner=owner)
        self.fh = d1.Head(0, "0" * 64)

    def _boundary(self):
        answer = self.frontier.read_source_cut(self.ledger, self.rc,
            expected_ledger_checkpoint=self.ledger.audit()["checkpoint"])
        self.assertEqual(answer["state"], "VERIFIED_SOURCE", answer)
        return answer["source"]

    def _run_rc(self, pin, label, case, expected):
        wanted = scope(case)  # fixed from the independently authored selector/case identity
        op = digest([self.origin, pin, label, case])
        capability = replace(self.local.capability, scope=replace(self.local.capability.scope, scope=wanted))
        independently_scoped = replace(self.local, capability=capability)
        with (open_session(self.fx.db, self.fx.origin, pin, independently_scoped, self.fx.ledger, write=True) as hot_rc,
              open_circuit_audit_workspace(self.fx.db, self.fx.origin) as readback):
            controller = d2.CircuitFindingController(self.rc_store, self.fx.artifacts, self.indexes,
                                                     origin=self.origin, ledger=hot_rc.ledger)
            runner = CircuitExecution(hot_rc.workspace, hot_rc.ledger, hot_rc.observe_scene, runtime=hot_rc.runtime,
                                      solver=hot_rc.solver, artifacts=self.fx.artifacts, expected=pin)
            run = controller.run_once(runner, operation=op, expected_pin=pin, scope=wanted,
                                      audit_workspace=readback, include_run=True)
        self.assertEqual((run["state"], run["issue_state"]), ("ACCEPTED", "COMPLETE"), run)
        job = run["job_id"]
        original = json.loads((self.fx.artifacts / (digest(job) + ".json")).read_bytes())["queue_receipt"]
        self.assertEqual((original["verdict"], original["scope"]), (expected, wanted))
        source = self._boundary()
        with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as ws:
            recorded = self.frontier.capture_admission(ws, self.ledger, self.rc, expected_pin=pin,
                expected_head=self.fh, admission=d1.Admission(source.d2_epoch, source.ledger_checkpoint, op, job))
        self.assertEqual(recorded["state"], "CAPTURED", recorded)
        self.fh = recorded["head"]
        return job

    def _time(self, tick):
        return d1.TimingInput(self.ta, self.th, tick)

    def _timing_write(self, fn, tick, **kwargs):
        before = self.fx.snapshot(), self.ledger.audit()
        with closing(sqlite3.connect(self.fx.db)) as db:
            result = fn(Workspace(db, self.origin), authority=self.ta, expected_head=self.th,
                        clock=hot.TimingClock(self.ta.clock_domain, tick), **kwargs)
        self.assertEqual((self.fx.snapshot(), self.ledger.audit()), before)
        if result["head"] is not None:
            self.th = result["head"]
        return result

    def _read_timing(self, pin, tick, source, edge, packet):
        with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as workspace:
            return hot.verify_current_admission(workspace, authority=self.ta, expected_head=self.th, expected_pin=pin,
                clock=hot.TimingClock(self.ta.clock_domain, tick), anchor_source=source, edge_source=edge, edge_bytes=packet)

    def _rc_proof(self, pin, tick, job_ids):
        with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as ws:
            published = self.rc.publish(ws, expected_pin=pin)
            self.assertEqual(published["state"], "PUBLISHED", published)
            state = ws.recover(expected=pin)
            _, catalog, _ = dispatch_inputs(state)
            projected = rule_inputs.precheck(state["inputs"]["logical"], catalog)
            boundary = self._boundary()
            out = []
            for row in (row for row in projected["activations"] if row["check_id"] == VALIDATOR):
                self.assertIs(row["hard"], True)
                case = row["object_id"]
                target = current_rc.ReceiptTarget("logical", VALIDATOR, row["validator_version"], row["scope"],
                    projected["mode"], state["task"].generation, row["input_hash"], (case,))
                clock = current_rc.VerifierClock("fixed-synthetic-rc-window", tick)
                document = dict(format=current_rc.VALIDITY_FORMAT, origin=self.origin, workspace_pin=pin,
                    control_epoch=boundary.d2_epoch, index_sha256=published["index_sha256"], clock_domain=clock.domain,
                    records=[dict(record_id=digest(["forgepcb.rc-acceptance/1", self.origin, job_ids[case]]),
                                  accepted_at=tick-1, valid_from=tick, expires_at=tick+5, no_expiry=False)])
                validity = wire(self.fx.controls / (str(tick) + case.rsplit("/", 1)[-1] + "-validity.json"), document)
                answer = current_rc.read_current_rc(ws, self.ledger, self.fx.artifacts, self.indexes,
                    control_path=self.rc_store, expected_origin=self.origin, expected_pin=pin, target=target,
                    clock=clock, validity_file=validity, expected_validity_sha256=sha256(validity.read_bytes()).hexdigest())
                self.assertEqual(answer["state"], "VERIFIED_CURRENT", answer)
                receipt, = answer["current_receipts"]
                self.assertEqual((receipt.target.scope, receipt.job_id), (scope(case), job_ids[case]))
                out.append(receipt.result)
        return tuple(out), state

    def test_exact_independent_timing_sources_on_dual_current_and_full_incremental_replay(self):
        previous = None, None
        clock_schedule = (("fast", 1, "500", "PASS", "PASS", 0),
                          ("steady-rc-fail", 100, "500", "FAIL", "PASS", 0),
                          ("timing-300", 101, "300", "FAIL", "FAIL", -200),
                          ("missing-case", 102, "missing", "FAIL", "UNKNOWN", None))
        for i, (label, ohms, profile, rc_expected, timing_expected, margin) in enumerate(clock_schedule, 1):
            tick = i * 10
            head, catalog, files = self.fx.edit_dual(self.head, label, ohms, profile)
            pin = head["pin"]
            with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as ws:
                opened = self.frontier.capture_commit(ws, expected_pin=pin, expected_head=self.fh,
                    ledger=self.ledger, controller=self.rc, boundary=self._boundary(), timing=self._time(tick))
            self.assertEqual(opened["state"], "CAPTURED", opened)
            self.fh = opened["head"]
            jobs = {case: self._run_rc(pin, label, case, verdict)
                    for case, verdict in ((CASE, rc_expected), (SECOND_CASE, "PASS"))}
            receipts, state = self._rc_proof(pin, tick, jobs)
            rc_gaps = ({(VALIDATOR, scope(CASE), "receipt_fail")} if rc_expected == "FAIL" else set())
            original_anchor, original_edge, packet = _source(files.anchor), _source(files.edge_source), files.packet.read_bytes()
            missing = self._read_timing(pin, tick + 1, original_anchor, original_edge, packet)
            self.assertEqual((missing["state"], missing["reason"], missing["receipt"]),
                             ("HOLD", "timing_admission_missing", None))
            logical = state["inputs"]["logical"]
            compiled = rule_inputs.precheck(logical, catalog)
            row, = (row for row in compiled["activations"] if row["check_id"] == "power.timing")
            active = check_plan.activation_key(compiled, row, generation=head["generation"])
            unadmitted = rule_inputs.stage_full(logical, catalog, receipts=receipts)
            self.assertEqual({(g["check_id"], g["scope"], g["reason"]) for g in unadmitted["gaps"]},
                             rc_gaps | {("power.timing", active.scope, "missing_receipt")})
            cut = hot.TimingCut(self.origin, pin, state["checkpoint"], len(state["events"]),
                head["generation"], state["task"].project_id, logical.revision, "logical", compiled["mode"],
                compiled["snapshot_hash"], compiled["catalog_hash"])
            grant = hot.ObservationGrant(label, cut, active, original_anchor, original_edge, tick, tick+8, tick+9)
            wrong = replace(grant, cut=replace(cut, task_generation=cut.task_generation + 1))
            self.assertEqual(self._timing_write(hot.register, tick+1, grant=wrong, edge_bytes=packet)["reason"],
                             "timing_cut_mismatch")
            self.assertEqual(self._timing_write(hot.register, tick+1, grant=grant, edge_bytes=packet)["state"], "REGISTERED")
            self.assertEqual(self._timing_write(hot.observe, tick+2, expected_pin=pin, operation=label)["state"], "ACCEPTED")
            with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as ws:
                capture = self.frontier.capture_manual_timing(ws, expected_pin=pin, expected_head=self.fh,
                                                              timing=self._time(tick+2), operation=label)
            self.assertEqual(capture["state"], "CAPTURED", capture)
            self.fh = capture["head"]
            with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as ws:
                seal = self.frontier.seal_cut(ws, self.ledger, expected_pin=pin, expected_head=self.fh,
                    controller=self.rc, boundary=self._boundary(), timing=self._time(tick+3))
            self.assertEqual(seal["state"], "SEALED", seal)
            self.fh = seal["seal"].head
            verified = self._read_timing(pin, tick+3, original_anchor, original_edge, packet)
            self.assertEqual(verified["state"], "VERIFIED_CURRENT", verified)
            self.assertIs(type(verified["receipt"]), CheckResult)
            self.assertEqual(verified["receipt"].verdict, timing_expected)
            observed = verified["observation"]
            self.assertEqual((observed.edge_source, observed.anchor_source, observed.activation),
                             (original_edge, original_anchor, active))
            self.assertEqual(observed.margin_evidence.minimum_us if observed.margin_evidence else None, margin)
            if observed.margin_evidence:
                self.assertEqual(observed.margin_evidence.result_sha256, observed.result_sha256)
                self.assertEqual({r.case for r in observed.margin_evidence.comparisons}, {"nominal", "corner"})

            wrong_edge = replace(original_edge, revision="other-independent-revision")
            bad = self._read_timing(pin, tick+3, original_anchor, wrong_edge, packet)
            self.assertEqual((bad["state"], bad["reason"], bad["receipt"]),
                             ("HOLD", "timing_admission_source_or_result_mismatch", None))
            expired = self._read_timing(pin, tick+9, original_anchor, original_edge, packet)
            self.assertEqual((expired["state"], expired["reason"], expired["receipt"]),
                             ("HOLD", "timing_admission_expired", None))
            complete = receipts + (observed.result,)
            full = rule_inputs.stage_full(logical, catalog, receipts=complete)
            timing_gap = {"PASS": set(), "FAIL": {("power.timing", active.scope, "receipt_fail")},
                          "UNKNOWN": {("power.timing", active.scope, "receipt_coverage_incomplete")}}[timing_expected]
            self.assertEqual({(g["check_id"], g["scope"], g["reason"]) for g in full["gaps"]}, rc_gaps | timing_gap)
            if previous[0] is not None:
                log = EventLog.loads(state["event_log"], expected=state["checkpoint"])
                incremental = rule_inputs.committed(log, log.events[-1], previous[0], logical, catalog,
                                                     previous_rules=previous[1])
                cycle = rule_inputs.stage_full(logical, catalog, receipts=complete, incremental=incremental)
                self.assertEqual((cycle["drift"], cycle["gaps"], cycle["activations"]),
                                 ([], full["gaps"], full["activations"]))
                omitted = incremental | dict(activations=[a for a in incremental["activations"]
                                                           if a["check_id"] != "power.timing"])
                missing_input = rule_inputs.stage_full(logical, catalog, receipts=complete, incremental=omitted)
                self.assertEqual(missing_input["gate"], "BLOCKED")
                self.assertTrue(missing_input["drift"])
            if i == 1:
                with open_circuit_audit_workspace(self.fx.db, self.fx.origin) as ws:
                    evidence = self.frontier.read_evidence(ws, self.ledger, seal=seal["seal"], timing=self._time(tick+3))
                    cold = audit.audit_workspace(ws, expected_pin=pin, evidence=evidence["evidence"])
                self.assertEqual((cold["status"], cold["first_stop"]), ("VERIFIED_HISTORY", None), cold)
            if i == 2:
                self.assertEqual(self._timing_write(hot.revoke, tick+4, expected_cut=cut, operation=label)["state"],
                                 "REVOKED")
                dead = self._read_timing(pin, tick+4, original_anchor, original_edge, packet)
                self.assertEqual((dead["reason"], dead["receipt"]), ("timing_admission_revoked", None))
                reopened, = (row for row in hot.read_history(authority=self.ta, expected_head=self.th).observations
                             if row.operation == label)
                self.assertEqual((reopened.result, reopened.record_id, reopened.revoked_at),
                                 (observed.result, observed.record_id, tick+4))
            previous = logical, catalog
            self.head = head
        self.assertEqual(self.ledger.audit()["calls"], 8)
        self.assertEqual({row["state"] for row in self.ledger.audit()["rows"]}, {"RETURNED"})
