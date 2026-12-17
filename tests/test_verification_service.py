"""R04c：仅临时 Workspace、合成电阻、两段合成铜和确定性本地替身。"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import rules
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.receipts import CheckResult, Finding, RoleCoverage, Usage
from forgepcb.rules import Interval, Rule, Selector
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import review_text
from forgepcb.transactions import Approval, Workspace, input_digest
from forgepcb.verification_service import ContinuousVerification, ModelReadback, Policy, RuntimeReadback
from test_event_inputs import design, native_child, native_root
from test_transaction_workspace import SOURCES, TASK


LOAD = "part/test/load"
TUNE = ("circuit/test", "drawing", LOAD)
WIRE = ("copper/route-a",)
LOGIC = Rule("R", "1", "synthetic", Selector(roles=("channel",)), ("run",),
             "logical", "errors", "count", Interval(0, 0), "resistance", "1", (LOAD, "model/r"))
NATIVE = Rule("W", "1", "synthetic", Selector(objects=WIRE), ("run",),
              "native", "width", "nm", Interval(3, 6), "width", "1")
POLICY = Policy("local", 3, 10, 5)
BUDGET = Budget("demo", "checks", 50, 500000, 0, 500)


def local_inventory(scope, ids):
    # 独立的合成运行端：内存原件与固定版本，不从工程/目录复制期望值。
    originals = {"r": b"r", "v": b"v"}
    return RuntimeReadback(scope, 1, "available",
                           tuple(ModelReadback(k, Source(k, "1", sha256(originals[k]).hexdigest()), "available")
                                 for k in ids if k in originals))


def start(store, ledger, catalog=(LOGIC, NATIVE), observe=lambda: "scene:1",
          runtime=local_inventory, policy=POLICY, **kwargs):
    return ContinuousVerification(store, catalog, {r.validator: policy for r in catalog},
                                  ledger, observe, observe_runtime=runtime, **kwargs)


class Inventory:
    """从测试专用运行目录实读原件，和 Workspace 资料分开。"""
    def __init__(self, folder):
        self.folder = folder
        folder.mkdir()
        self.path = folder / "runtime-resistor"
        self.version = "1"
        self.reference = "r"
        self.state = "available"
        self.serial = 1
        self.scopes = []

    def publish(self, data=None, **updates):
        self.serial += 1
        for key, value in updates.items():
            setattr(self, key, value)
        if data is None:
            self.path.unlink(missing_ok=True)
        else:
            self.path.write_bytes(data)

    def __call__(self, scope, ids):
        self.scopes.append(scope)
        rows = []
        if "v" in ids:
            rows.extend(local_inventory(scope, ("v",)).models)
        if "r" in ids and self.path.is_file():
            state = self.state if self.state in ("unknown", "revoked") else "available"
            rows.append(ModelReadback("r", Source(self.reference, self.version,
                                                 sha256(self.path.read_bytes()).hexdigest()), state))
        return RuntimeReadback(scope, self.serial, "available", tuple(rows))



def response(payload, *, severity=None, cost=2, **changes):
    request = json.loads(payload)
    issue = (Finding("R", (LOAD,), "run", "limit", severity),) if severity else ()
    return replace(CheckResult(request["revision"], request["check_id"], request["scope"],
                               "COMPLETED", "FAIL" if issue else "PASS", ("local:test",),
                               issue, usage=Usage(cost_micros=cost), input_hash=request["input_hash"]),
                   **changes)


def check(payload):
    body = json.loads(payload)
    if body["check_id"] == "resistance":
        value = body["parts"][LOAD]
        if value["unit"] != "ohm" or value["value"] > 60:
            return response(payload, severity="blocking")
    elif body["check_id"] == "width":
        if not 3 <= body["widths_nm"][WIRE[0]] <= 6:
            return response(payload, severity="blocking")
    return response(payload)


class ServiceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.db = self.path / "ws.db"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.ledger = Ledger.create(self.path / "budget.db", BUDGET)

    def workspace(self, *steps):
        """预先固化全部逐版审阅原件，不在交付时补造。"""
        data, first, _ = native_root()
        a, b = first.physical.traces
        trace = native_child(first, data, traces=(replace(a, width_nm=5), b))
        task = replace(TASK, sources=SOURCES, requirements=(("D1", "调整电阻、图签和线宽"),), rules=tuple(
            ("logical", k) for k in (*TUNE, "title", "model/r")) + (("native", WIRE[0]),))
        inputs = dict(logical=design(), native=first)
        approvals = []
        for i, change in enumerate(steps, 1):
            op = f"op{i}"
            domain = "native" if change == "trace" else "logical"
            target = trace if domain == "native" else change
            names = WIRE if domain == "native" else TUNE if type(change) is not str else ("title",)
            if type(change) is str and domain == "logical":
                target = design(str(i+1), title=change)
            text = review_text(replace(task, generation=i), inputs[domain], target,
                               operation_id=op, requirement_id="D1", rationale="调整", whitelist=names)
            proof = Source("review:" + op, "1", sha256(text.encode()).hexdigest())
            task = replace(task, sources=task.sources + ((proof, text),))
            approvals.append((target, Approval("pending", input_digest(target), op,
                                                "D1", "调整", proof, names)))
            inputs[domain] = target
        self.store = Workspace.create(self.conn, task, logical=design(), native=first)
        self.approvals = approvals
        return self.store

    def commit(self, index):
        value, action = self.approvals[index]
        approval = replace(action, pin=self.store.recover()["pin"])
        if action.whitelist == WIRE:
            return self.store.write_native(value, approval)
        return self.store.commit_logical(value, approval)

    def test_y09_ordered_replay_real_commits_cold_process_and_native_isolation(self):
        store = self.workspace(design("2", value=55), "trace", design("3", value=60))
        service = start(store, self.ledger)
        first, physical = service.jobs
        self.assertEqual(service.run_one(check), "ACCEPTED")
        self.commit(0)
        service.sync()
        second, unchanged = service.jobs
        self.assertEqual(unchanged, physical)
        self.assertNotEqual(first.request.input_hash, second.request.input_hash)
        self.commit(1)
        self.assertEqual(service.sync()["blockers"], ("readback_required",))
        self.assertIsNone(service.claim())
        self.assertEqual(len(service.events), 1)
        store.reconcile("op2")
        self.commit(2)
        state = store.recover()
        with patch.object(rules, "committed", wraps=rules.committed) as consume:
            service.sync()
            current, width = service.jobs
            service.sync()
            self.assertEqual([c.args[0].sequence for c in consume.call_args_list], [2, 3])
        self.assertEqual(service.events, state["events"])
        self.assertEqual((service.get(second.job_id).state, current.merged), ("STALE", 1))
        self.assertEqual((width.request.binding.generation, current.request.binding.generation), (2, 3))
        self.assertEqual(service.jobs, (current, width))
        self.assertEqual([service.run_one(check) for _ in range(3)], ["ACCEPTED", "ACCEPTED", None])
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        code = """
import sys
sys.path.insert(0, 'tests')
from test_verification_service import Workspace, Ledger, BUDGET, sqlite3, start, check
db, origin, budget, pin, old = sys.argv[1:]
s = start(Workspace(sqlite3.connect(db), origin), Ledger(budget, BUDGET), expected=pin)
assert [e.sequence for e in s.events] == [1,2,3]
assert s.barrier()['state'] == 'BLOCKED'
assert all(j.state == 'QUEUED' and j.job_id != old for j in s.jobs)
assert s.run_one(check) == s.run_one(check) == 'ACCEPTED'
assert s.barrier()['state'] == 'READY_FOR_REVIEW'
"""
        subprocess.run([sys.executable, "-B", "-c", code, self.db, store.origin,
                        self.path / "budget.db", state["pin"], current.job_id], check=True, timeout=30)
        self.assertEqual(self.ledger.audit()["calls"], 5)
        self.assertEqual(store.recover()["pin"], state["pin"])

    def test_y04_cancel_late_and_resistor_aba(self):
        store = self.workspace(design("2", value=70), design("3", value=50))
        service = start(store, self.ledger, (LOGIC,))
        job_id, payload = service.claim()
        service.cancel(job_id)
        self.assertEqual(service.finish(job_id, check(payload)), "not_current_running")
        service.retry(job_id)
        service.run_one(check)
        source, = service.jobs
        self.commit(0)
        old, late = service.claim()
        self.assertEqual(check(late).verdict, "FAIL")
        self.commit(1)
        self.assertEqual(service.finish(old, check(late)), "stale_binding")
        current, = service.jobs
        self.assertEqual(service.get(old).state, "CANCELLED")
        self.assertEqual(current.request.input_hash, source.request.input_hash)
        self.assertEqual((current.state, service.notifications), ("QUEUED", ()))
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        latest, text = service.claim()
        self.assertEqual(service.finish(job_id, check(payload)), "not_dispatched_or_duplicate")
        self.assertEqual(service.finish(latest, check(text)), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.assertEqual(len(service.archive), 3)

    def test_y04_title_chain_must_issue_new_reference_and_task_rebind_must_retest(self):
        store = self.workspace("B", "C")
        service = start(store, self.ledger, (LOGIC,))
        service.run_one(check)
        source, = service.jobs
        self.commit(0)
        self.commit(1)
        service.sync()
        ref, = service.jobs
        self.assertEqual((ref.state, ref.reused_from), ("REFERENCED", source.job_id))
        self.assertEqual(ref.request.binding.generation, 3)
        self.assertEqual(ref.request.input_hash, source.request.input_hash)
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.assertEqual(self.ledger.audit()["calls"], 1)
        state = store.recover()
        store.replace_task(replace(state["task"], generation=4, tool_version="tool:8"),
                           expected=state["pin"])
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(service.sync()["jobs"][0].state, "QUEUED")
        self.assertEqual(len(service.events), 2)

    def test_y07_fresh_stage_rebuild_even_if_listener_missed_event_or_dropped_activation(self):
        store = self.workspace(design("2", value=70))
        service = start(store, self.ledger, (LOGIC,))
        service.run_one(check)
        self.commit(0)
        with patch("forgepcb.verification_queue.stage_full", wraps=rules.stage_full) as full:
            gate = service.barrier()
            self.assertEqual(len(full.call_args_list), 2)
        self.assertEqual(gate["state"], "BLOCKED")
        self.assertEqual(gate["domains"]["logical"]["gaps"][0]["job_state"], "STALE")
        real = rules.committed

        def lost(*args, **kwargs):
            return real(*args, **kwargs) | dict(activations=[])

        with patch.object(rules, "committed", side_effect=lost):
            service.sync()
        report = service.barrier()["domains"]["logical"]
        self.assertEqual(report["rule_gate"], "BLOCKED")
        self.assertEqual(report["drift"][0]["reason"], "missing_activation")
        self.assertEqual(report["gaps"][0]["object_id"], "channel/link")

    def test_gap_quarantine_and_complete_rescan(self):
        store = self.workspace("B", "C")
        service = start(store, self.ledger, (LOGIC,))
        service.run_one(check)
        self.commit(0)
        self.commit(1)
        state = store.recover()
        with patch.object(store, "recover", return_value=state | dict(events=state["events"][1:])):
            with self.assertRaises(ValueError):
                service.sync()
            self.assertEqual(service.barrier()["blockers"], ("reconciliation_required",))
        self.assertFalse(service.events)
        service.sync()
        self.assertEqual(service.events, state["events"])
        self.assertEqual(service.jobs[0].state, "QUEUED")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        service.run_one(check)
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")

    def test_y03_issue_escalation_exception_incomplete_recheck_and_explicit_close(self):
        service = start(self.workspace(design("2", value=70), design("3", value=50)),
                        self.ledger, (LOGIC,))
        self.commit(0)
        for severity in ("important", "important", "blocking"):
            service.run_one(lambda p: response(p, severity=severity))
            self.assertEqual(service.barrier()["state"], "BLOCKED")
            service.retry(service.jobs[0].job_id)

        def broken(payload):
            raise RuntimeError("local tool failed")

        service.run_one(broken)
        self.assertEqual([n["event"] for n in service.notifications], ["open", "escalated", "tool_error"])
        fid = service.notifications[0]["finding_id"]
        self.commit(1)
        service.run_one(check)
        self.assertEqual(service.barrier()["domains"]["logical"]["open_blocking"], 1)
        service.retry(service.jobs[0].job_id)
        service.run_one(lambda p: response(p, rechecked=(fid,), gap="未覆盖"))
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        service.retry(service.jobs[0].job_id)
        service.run_one(lambda p: response(p, rechecked=(fid,)))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")

    def test_y07_partial_pass_stale_running_and_unrelated_job(self):
        optional = replace(NATIVE, hard=False, validator="zOptional")
        service = start(self.workspace("B"), self.ledger, (LOGIC, optional))
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        job, text = service.claim()
        self.assertEqual(service.barrier()["domains"]["logical"]["gaps"][0]["job_state"], "RUNNING")
        self.assertEqual(service.finish(job, response(text, verdict="STALE")), "stale_result")
        service.retry(job)
        coverage = RoleCoverage("a", "a", (("port", "wanted"),), ())
        service.run_one(lambda p: response(p, role_coverage=coverage))
        report = service.barrier()["domains"]["logical"]
        self.assertEqual(report["gaps"][0]["reason"], "receipt_coverage_incomplete")
        self.commit(0)
        service.sync()
        self.assertEqual(service.jobs[0].state, "QUEUED")
        service.run_one(check)
        self.assertIsNotNone(service.claim())
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")

    def test_scene_change_reopens_even_after_aba_and_no_workspace_writes(self):
        store = self.workspace()
        scene = ["A"]
        service = start(store, self.ledger, (LOGIC,), observe=lambda: scene[0])
        path = store.copy_path("base")
        original = path.read_bytes()
        with patch.object(store, "_publish", side_effect=AssertionError("禁止写现场")):
            service.run_one(check)
            self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
            scene[0] = "B"
            self.assertEqual(service.barrier()["state"], "BLOCKED")
            scene[0] = "A"
            self.assertEqual(service.barrier()["state"], "BLOCKED")
            service.run_one(check)
            self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
            path.write_bytes(original + b" ")
            self.assertIn("parent_drift", service.barrier()["blockers"])
            path.write_bytes(original)
            self.assertEqual(service.sync()["jobs"][0].state, "QUEUED")

    def test_scene_observation_changes_during_full_check(self):
        scene = ["A"]
        service = start(self.workspace(), self.ledger, (LOGIC,), observe=lambda: scene[0])
        service.run_one(check)

        def change(*args, **kwargs):
            scene[0] = "B"
            return rules.stage_full(*args, **kwargs)

        with patch("forgepcb.verification_queue.stage_full", side_effect=change):
            self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(service.sync()["jobs"][0].state, "QUEUED")

    def test_shared_reservations_release_only_after_settlement_and_overrun_blocks(self):
        limited = Ledger.create(self.path / "low.db", replace(BUDGET, max_cost_micros=7))
        service = start(self.workspace(), limited)
        job, text = service.claim()
        self.assertIsNone(service.claim())
        self.assertEqual(limited.audit()["held_micros"], 5)
        self.assertEqual(service.finish(job, check(text)), "ACCEPTED")
        self.assertEqual(service.jobs[1].state, "QUEUED")
        self.assertEqual(service.run_one(lambda p: response(p, cost=6)), "budget_exceeded")
        self.assertTrue(limited.audit()["overrun"])
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(service.retry(service.jobs[1].job_id).reason, "budget_reservation_denied")

    def test_y09_missing_solver_model_unknown_cost_and_budget(self):
        store = self.workspace()
        missing = replace(LOGIC, required_inputs=(LOAD, "model/unavailable"))
        service = start(store, self.ledger, (missing,))
        waiting, = service.jobs
        self.assertIn("input:model/unavailable", waiting.request.missing)
        self.assertEqual(waiting.reason, "waiting_for_inputs")
        for upper, reason in ((None, "missing_estimate"), (11, "over_budget")):
            service = ContinuousVerification(store, (LOGIC,),
                                             {"resistance": replace(POLICY, estimate_micros=upper)},
                                             self.ledger, lambda: "scene", observe_runtime=local_inventory)
            self.assertEqual(service.jobs[0].reason, reason)
            self.assertIsNone(service.run_one(self.fail))
        self.assertEqual(self.ledger.audit()["calls"], 0)
        limited = Ledger.create(self.path / "other.db", replace(BUDGET, max_calls=1))
        service = start(store, limited)
        service.run_one(check)
        self.assertIsNone(service.run_one(self.fail))
        self.assertEqual(service.jobs[1].reason, "budget_reservation_denied")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(limited.audit()["cost_micros"], 2)

    def test_c06_real_resistor_commit_original_missing_waits_and_restores_once(self):
        store = self.workspace(design("2", value=59))
        runtime = Inventory(self.path / "runtimes")
        initial = store.recover()
        raw = {store.copy_path("base"): store.copy_path("base").read_bytes()}
        service = start(store, self.ledger, runtime=runtime, policy=replace(POLICY, estimate_micros=7))
        self.commit(0)
        pin = store.recover()["pin"]
        self.assertNotEqual(pin, initial["pin"])
        saved = store.recover()
        model = next(m for m in saved["inputs"]["logical"].models if m.id == "r")
        self.assertEqual((model.id, model.source.revision, dict(saved["task"].sources)[model.source]),
                         ("r", "1", "r"))
        logic, native = service.sync()["jobs"]
        self.assertEqual((logic.state, logic.reason), ("WAITING", "waiting_for_runtime"))
        self.assertEqual(logic.request.runtime_gaps, (("model/r", "runtime_missing"),))
        self.assertEqual(native.state, "QUEUED")
        self.assertEqual(self.ledger.audit()["rows"], [])
        self.assertEqual(service.run_one(check), "ACCEPTED")  # 无关原生检查可跑
        budget = self.ledger.audit()
        self.assertIsNone(service.run_one(self.fail))
        self.assertEqual(self.ledger.audit(), budget)
        self.assertEqual(service.notifications, ())
        barrier = service.barrier()
        self.assertEqual(barrier["state"], "BLOCKED")
        gap, = barrier["domains"]["logical"]["gaps"]
        self.assertEqual((gap["missing"], gap["job_state"]), (("model/r",), "WAITING"))
        runtime.publish(b"r")
        ready, _ = service.sync()["jobs"]
        self.assertEqual(ready.state, "QUEUED")
        self.assertEqual(ready.request.binding, logic.request.binding)
        self.assertEqual(service.sync()["jobs"][0], ready)
        self.assertEqual(self.ledger.audit(), budget)
        with patch.object(store, "_publish", side_effect=AssertionError("验证不许写工程")):
            job, payload = service.claim()
            self.assertEqual(job, ready.job_id)
            self.assertEqual(self.ledger.audit()["held_micros"], budget["held_micros"] + 7)
            self.assertEqual(service.finish(job, check(payload)), "ACCEPTED")
            self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.assertIsNone(service.run_one(self.fail))
        self.assertEqual(self.ledger.audit()["calls"], 2)
        self.assertEqual(store.recover()["pin"], pin)
        self.assertEqual(store.recover()["events"], saved["events"])
        self.assertTrue(all(p.read_bytes() == data for p, data in raw.items()))

    def test_c06_unknown_wrong_version_source_scope_and_revoked_close_gate(self):
        store = self.workspace()
        runtime = Inventory(self.path / "runtimes")
        read = [runtime]
        service = start(store, self.ledger, (LOGIC,), runtime=lambda s, ids: read[0](s, ids))
        runtime.publish(b"r", version="2")
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_wrong_version"),))
        runtime.publish(b"wrong", version="1")
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_wrong_source"),))
        runtime.publish(b"r", reference="wrong")
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_wrong_source"),))
        for state in ("unknown", "revoked"):
            runtime.publish(b"r", reference="r", state=state)
            self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                             (("model/r", "runtime_" + state),))
        read[0] = lambda s, ids: RuntimeReadback(replace(s, scope="other"), 99, "available", ())
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_scope_mismatch"),))
        read[0] = lambda s, ids: None
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_unknown"),))
        read[0] = runtime
        runtime.publish(b"r", state="available")
        self.assertEqual(service.sync()["jobs"][0].state, "QUEUED")
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_c06_revoked_immediately_before_reserve_and_other_scope_remains_ready(self):
        store = self.workspace()
        runtime = Inventory(self.path / "runtimes")
        runtime.publish(b"r")
        other = replace(LOGIC, rule_id="other", required_inputs=(), validator="second")
        # 同域但真正与模型无关的规则可排。
        service = start(store, self.ledger, (LOGIC, other), runtime=runtime)
        self.assertTrue(all(j.state == "QUEUED" for j in service.jobs))
        audit = self.ledger.audit

        def retire():
            # sync 的首次读回已为绿，在预算预检与真正交付之间撤销。
            runtime.publish()
            return audit()

        with patch.object(self.ledger, "audit", side_effect=retire):
            job, payload = service.claim()
        self.assertEqual(json.loads(payload)["check_id"], "second")
        self.assertEqual(audit()["calls"], 1)
        self.assertEqual(service.jobs[0].request.runtime_gaps, (("model/r", "runtime_missing"),))
        self.assertEqual(service.finish(job, response(payload)), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "BLOCKED")

    def test_c06_barrier_detects_revocation_aba_and_late_budget_settles(self):
        store = self.workspace("B")
        runtime = Inventory(self.path / "runtimes")
        runtime.publish(b"r")
        service = start(store, self.ledger, (LOGIC,), runtime=runtime,
                        policy=replace(POLICY, estimate_micros=7))
        self.assertEqual(service.run_one(check), "ACCEPTED")
        first, = service.jobs
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        runtime.publish(b"r", state="revoked")
        # 冻结未先 sync，不得接受旧绿灯或改现场。
        with patch("forgepcb.verification_queue.stage_full", wraps=rules.stage_full) as full:
            gate = service.barrier()
            self.assertEqual(full.call_count, 2)
        self.assertEqual(gate["domains"]["logical"]["gaps"][0]["runtime_gaps"],
                         (("model/r", "runtime_revoked"),))
        runtime.publish(b"r", state="available")
        self.assertEqual(service.barrier()["domains"]["logical"]["gaps"][0]["reason"],
                         "runtime_reverification_required")
        ready, = service.sync()["jobs"]
        self.assertNotEqual(ready.job_id, first.job_id)
        job, payload = service.claim()
        runtime.publish()
        waiting, = service.sync()["jobs"]
        self.assertEqual((waiting.state, service.get(job).reason), ("WAITING", "runtime_inputs_changed"))
        runtime.publish(b"r")
        now, = service.sync()["jobs"]
        self.assertEqual(now.state, "QUEUED")
        self.assertEqual(service.sync()["jobs"][0], now)
        self.assertEqual(service.finish(job, check(payload)), "runtime_inputs_changed")
        self.assertEqual(self.ledger.audit()["held_micros"], 4)
        self.assertEqual(self.ledger.audit()["calls"], 2)
        self.assertEqual(service.notifications, ())
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.commit(0)
        service.sync()
        self.assertEqual(service.jobs[0].state, "QUEUED")
        self.assertEqual(service.run_one(check), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")

    def test_c06_capability_revoked_during_full_gate_recheck(self):
        runtime = Inventory(self.path / "runtimes")
        runtime.publish(b"r")
        phase = ["available"]

        def read(scope, ids):
            observed = runtime(scope, ids)
            return replace(observed, serial=observed.serial + 1, state="revoked") if (
                phase[0] == "revoked") else observed

        service = start(self.workspace(), self.ledger, (LOGIC,), runtime=read)
        self.assertEqual(service.run_one(check), "ACCEPTED")
        original_read = service._observe
        calls = []

        def scene():
            calls.append(1)
            if len(calls) == 2:
                phase[0] = "revoked"
            return original_read()

        with patch.object(service, "_observe", side_effect=scene):
            report = service.barrier()
        self.assertEqual(report["state"], "BLOCKED")
        self.assertIn("runtime_inputs_changed", report["blockers"])
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_capability_revoked"),))
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_c06_transitive_dependency_and_unobserved_serial_change(self):
        rule = replace(LOGIC, required_inputs=("case/test/dc",))
        store = self.workspace()
        runtime = Inventory(self.path / "runtimes")
        runtime.publish(b"r")
        service = start(store, self.ledger, (rule,), runtime=runtime)
        self.assertEqual(service.run_one(lambda p: response(p)), "ACCEPTED")
        self.assertEqual(runtime.scopes[-1].model_ids, ("r", "v"))
        runtime.publish()
        runtime.publish(b"r")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(service.sync()["jobs"][0].state, "QUEUED")
        runtime.serial -= 1  # 延迟、重复投送的旧绿灯不能提高证据。
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_replayed"), ("model/v", "runtime_replayed")))

    def test_c06_observer_missing_never_assumes_workspace_artifacts_are_runtime_artifacts(self):
        service = start(self.workspace(), self.ledger, (LOGIC,), runtime=None)
        self.assertEqual(service.jobs[0].request.runtime_gaps, (("model/r", "runtime_unknown"),))
        self.assertIsNone(service.run_one(self.fail))
        self.assertEqual(self.ledger.audit()["calls"], 0)



if __name__ == "__main__":
    unittest.main()
