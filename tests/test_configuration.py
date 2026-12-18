"""P01 / Z01–Z03, public resource fixture and synthetic evidence only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sqlite3
import unittest
from unittest.mock import patch

from forgepcb import boundary, identity, identity_history, interface_locks as r02, resources
from forgepcb.configuration import (
    Actor, CheckDefinition, Configuration, Draft, Edit, InterfaceGuard, Provenance,
)
from forgepcb.configuration_runtime import Observation, Runtime
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.receipts import CheckResult, Finding, RoleCoverage, Usage, assess_evidence
from forgepcb.verification_queue import VerificationQueue


BASE = Path(__file__).resolve().parents[1] / "examples" / "control"
MODES = ("reset", "run")
USER, AGENT, VERIFIER = Actor("owner", "USER"), Actor("assistant", "AGENT"), Actor("test-lab", "VERIFIER")


def provenance(nature="DESIGN_CHOICE", state="confirmed", source="fixture:choice", modes=("run",)):
    return Provenance(nature, state, source, modes, "source_or_input_changes", "before_dependent_decision")


def policy(check, mode="DISABLED", required=False, *, state="confirmed"):
    return Edit(("policy", check), dict(execution=mode, required=required), provenance(state=state))


def physical(port, instance, *, nature="USER_BOUNDARY", state="confirmed"):
    kind = "lock" if nature == "USER_BOUNDARY" else "resource"
    return Edit((kind, port), instance, provenance(nature, state, "fixture:" + port, MODES))


def value(name, v, *, nature="DESIGN_CHOICE", state="confirmed", source=None, modes=("run",)):
    return Edit(("fact", name), v, provenance(nature, state, source or ("fixture:" + name), modes))


def write_permission(permission="allowed"):
    return Edit(("boundary", "permissions", "write"), permission,
                provenance("USER_BOUNDARY", source="fixture:owner-permission"))


def checks():
    return tuple(CheckDefinition(name, "run", "synthetic/1", "fixture:" + name,
                                 name in ("connectivity", "timing"), (("fact", dep),),
                                 (dep + "/observed",), ("fact", "tool/" + name),
                                 when=(((("fact", "has_sim"), True),) if name == "sim" else ()),
                                 budget_micros=2, estimate_micros=2)
                 for name, dep in (("connectivity", "net"), ("timing", "sequence"),
                                   ("sim", "resistor"), ("emi", "stack")))


class ConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.spec = resources.read(BASE / "board.json")
        self.lib = resources.read(BASE / "stm32g030f6p6.json")

    def configuration(self, name="p", *, extra=(), permission="allowed", interface=False):
        return Configuration.create(self.base / (name + ".db"), project=name, mode="run",
                                    resource_spec=self.spec, resource_library=self.lib, checks=checks(),
                                    interface_required=interface, initial=(
                  (USER, (write_permission(permission), *extra)),
                  (VERIFIER, tuple(value("tool/" + c.id, True, nature="VERIFIED_FACT") for c in checks())),
                  (AGENT, (value("net", "test_net"), value("sequence", "A_then_B"),
                           value("resistor", 10000), value("stack", "logic_only"), value("has_sim", True)))))

    def draft(self, cfg, op, *changes, actor=USER, parent=None):
        return Draft(parent or cfg.recover()["pin"], op, actor, changes)

    def commit(self, cfg, op, *changes, actor=USER):
        draft = self.draft(cfg, op, *changes, actor=actor)
        return cfg.commit(draft, approved=cfg.preflight(draft)["proposal"])

    def runtime(self, cfg):
        ledger = Ledger.create(self.base / "ledger.db", Budget(cfg.recover()["project"], "local", 15, 90000, 20, 30))
        return Runtime(cfg, ledger), ledger

    @staticmethod
    def observation(ticket, *, coverage=None, cost=1, until=100):
        d = json.loads(ticket.payload)
        expected = d["evidence_requirements"]
        target_hash, roles = expected["expected_requirements_hash"], expected["required_roles"]
        observed = roles if coverage is None else [r for r in roles if r[1] in coverage]
        result = CheckResult(d["revision"], d["check"], d["mode"], "COMPLETED", "PASS",
                             evidence=("fixture:independent-output",), input_hash=d["input_hash"],
                             usage=Usage(cost_micros=cost),
                             role_coverage=RoleCoverage(target_hash, target_hash, roles, observed))
        return Observation(result, tuple(d["required_coverage"] if coverage is None else coverage),
                           "fixture:run/readback", until)

    def test_z02_documented_resource_example_same_semantics_three_paths(self):
        paths = [self.configuration("manual"), self.configuration("agent"), self.configuration("mixed")]
        opts = (physical("console", ["USART1", "USART2"], nature="DESIGN_CHOICE"),
                physical("sensor", ["I2C1"], nature="DESIGN_CHOICE"))
        self.assertEqual(self.commit(paths[0], "both", *opts)["status"], "COMMITTED")
        self.assertEqual(self.commit(paths[1], "both", *opts, actor=AGENT)["status"], "COMMITTED")
        self.commit(paths[2], "serial-first", opts[0])
        self.commit(paths[2], "model-completes", opts[1], actor=AGENT)
        views = [path.inspect()["resources"] for path in paths]
        self.assertEqual(views[0], views[1])
        self.assertEqual(views[1], views[2])
        self.assertEqual(views[0]["feasible"], [{"console": "USART2", "debug": "SWD", "sensor": "I2C1"}])
        self.assertEqual(views[0]["preferred"]["console"]["instance"], "USART2")
        self.assertIn("PB6", repr(views[0]["conflicts"]))
        self.assertIn("PB7", repr(views[0]["conflicts"]))
        self.assertEqual([x.recover()["events"][0]["actor"]["role"] for x in paths], ["USER", "AGENT", "USER"])
        for idx, cfg in enumerate(paths):
            self.assertEqual(self.commit(cfg, "lock-I2C", physical("sensor", "I2C1"))["status"], "COMMITTED")
            impossible = self.draft(cfg, "both-locks", physical("console", "USART1"))
            view = cfg.preflight(impossible)
            self.assertEqual(view["status"], "REJECT")
            self.assertEqual(view["resources"]["resolution_options"]["console"], ["USART2"])
            self.assertEqual(view["resources"]["feasible"], [])
            if idx == 0:
                expected = view["resources"]
            self.assertEqual(view["resources"], expected)
            self.assertFalse(cfg.commit(impossible, approved=view["proposal"])["submitted"])
            bypass = self.draft(cfg, "agent-unlocks", Edit(("lock", "sensor"), None, None), actor=AGENT)
            self.assertEqual(cfg.preflight(bypass)["authority"][0]["reason"], "user_boundary")

    def test_z02_mixed_owner_lock_then_agent_adds_only_non_locked_choice_and_stale_rejected(self):
        cfg = self.configuration()
        prior = cfg.recover()
        plan = self.draft(cfg, "stale-agent", physical("sensor", ["I2C1"], nature="DESIGN_CHOICE"),
                          actor=AGENT)
        submitted = self.commit(cfg, "owner-lock", physical("sensor", "I2C1"))
        self.assertEqual(submitted["status"], "COMMITTED")
        stale = cfg.preflight(plan)
        self.assertEqual(stale["status"], "STALE")
        self.assertEqual(stale["concurrent"][0]["current"]["actor"]["id"], "owner")
        self.assertEqual(stale["concurrent"][0]["key"], ["lock", "sensor"])
        self.assertEqual(cfg.commit(plan, approved=stale["proposal"])["status"], "STALE")
        fresh = self.commit(cfg, "new-agent", physical("console", ["USART2"], nature="DESIGN_CHOICE"),
                            actor=AGENT)
        self.assertEqual(fresh["status"], "COMMITTED")
        recovered = Configuration(self.base / "p.db", cfg.origin).recover(expected=fresh["pin"])
        self.assertEqual(recovered["generation"], 3)
        self.assertEqual(recovered["events"][0]["parent"], prior["pin"])
        self.assertEqual(recovered["events"][0]["changes"], cfg.recover()["events"][0]["changes"])

    def test_sqlite_parent_cas_concurrent_and_exact_retry(self):
        cfg = self.configuration()
        initial = cfg.recover()
        a = self.draft(cfg, "one", value("label", "X"))
        b = self.draft(cfg, "two", value("label", "Y"))
        approvals = [cfg.preflight(d)["proposal"] for d in (a, b)]
        with ThreadPoolExecutor(2) as executor:
            rows = list(executor.map(lambda item: cfg.commit(item[0], approved=item[1]),
                                     zip((a, b), approvals)))
        self.assertEqual(sorted(r["status"] for r in rows), ["COMMITTED", "STALE"])
        winner = next(i for i, r in enumerate(rows) if r["status"] == "COMMITTED")
        retry = cfg.commit((a, b)[winner], approved=approvals[winner])
        self.assertEqual(retry["status"], "ALREADY_COMMITTED")
        self.assertEqual(len(cfg.recover()["events"]), 1)
        self.assertEqual(cfg.recover()["events"][0]["parent"], initial["pin"])
        with self.assertRaises(ValueError):
            cfg.recover(expected=initial["pin"])
        with closing(sqlite3.connect(self.base / "p.db")) as db, db:
            db.execute("UPDATE config_journal SET body='{}' WHERE seq=1")
        with self.assertRaises(ValueError):
            cfg.recover()

    def test_provenance_state_and_boundary_are_separate(self):
        cfg = self.configuration()
        agent_claims_lock = self.draft(cfg, "no", physical("console", "USART2"), actor=AGENT)
        self.assertEqual(cfg.preflight(agent_claims_lock)["status"], "REJECT")
        self.commit(cfg, "experience", value("preferred", "fast", nature="EXPERIENCE",
                                             state="proposed"), actor=AGENT)
        self.commit(cfg, "derived", value("separation", "unknown", state="derived"), actor=AGENT)
        self.commit(cfg, "pending", value("decision", None, state="pending"), actor=AGENT)
        self.assertEqual([list(e["changes"].values())[0]["provenance"]["state"]
                          for e in cfg.recover()["events"]], ["proposed", "derived", "pending"])
        blocked = self.configuration("blocked", permission="forbidden")
        request = self.draft(blocked, "grant-self", write_permission())
        result = blocked.preflight(request)
        self.assertEqual(result["status"], "REJECT")
        self.assertEqual(result["boundary"]["proposed"]["status"], "COMPARABLE")
        self.assertFalse(blocked.commit(request, approved=result["proposal"])["submitted"])

    def test_required_interface_integration_does_not_fake_pass_without_r02(self):
        cfg = self.configuration(interface=True)
        draft = self.draft(cfg, "change", physical("console", "USART2"))
        report = cfg.preflight(draft)
        self.assertEqual(report["interface"]["reason"], "missing_native_interface_guard")
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(cfg.recover()["generation"], 1)

    def test_z01_zero_calls_queue_and_reserve_for_disabled_optional_but_mandatory_blocks(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        before = cfg.recover()
        draft = self.draft(cfg, "settings", policy("emi"), policy("sim"),
                           policy("timing", "MANUAL"), policy("connectivity", "AUTO"))
        seen = []
        original = VerificationQueue.request

        def spy(q, req, **kwargs):
            seen.append(req.key[0])
            return original(q, req, **kwargs)

        with patch.object(VerificationQueue, "request", spy):
            preview = cfg.preflight(draft)
            self.assertEqual(cfg.recover(), before)
            self.assertEqual(preview["status"], "READY")
            self.assertEqual(ledger.audit()["calls"], 0)
            self.assertEqual(seen, [])
            self.assertEqual(cfg.commit(draft, approved=preview["proposal"])["status"], "COMMITTED")
            status = runtime.status(now=1)
            self.assertEqual(set(status["blockers"]), {"connectivity", "timing"})
            self.assertEqual(status["checks"]["sim"]["verdict"], "NOT_REQUESTED")
            self.assertEqual(status["checks"]["emi"]["runtime"], "NOT_SCHEDULED")
            self.assertEqual(seen, ["connectivity"])
            self.assertEqual(ledger.audit()["calls"], 0)
            ticket = runtime.claim(now=2)
            self.assertEqual(json.loads(ticket.payload)["check"], "connectivity")
            self.assertIsNone(runtime.claim(now=2))
            self.assertEqual(runtime.finish(ticket.id, self.observation(ticket), now=3), "ACCEPTED")
            self.assertEqual(runtime.status(now=4)["blockers"], ("timing",))
            manual = runtime.claim(now=5, manual="timing")
            self.assertEqual(runtime.finish(manual.id, self.observation(manual), now=6), "ACCEPTED")
            self.assertFalse(runtime.status(now=7)["blockers"])
            self.assertEqual(seen, ["connectivity", "timing"])
            self.assertEqual(ledger.audit()["calls"], 2)

    def test_z03_running_disable_restart_reenable_and_unrelated_results(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        self.commit(cfg, "auto", policy("connectivity", "AUTO"), policy("sim", "AUTO"))
        connection = runtime.claim(now=1)
        self.assertEqual(runtime.finish(connection.id, self.observation(connection), now=2), "ACCEPTED")
        sim_old = runtime.claim(now=3)
        self.assertEqual(json.loads(sim_old.payload)["check"], "sim")
        events = cfg.recover()["events"]
        self.commit(cfg, "resistor-change", value("resistor", 22000), actor=AGENT)
        self.commit(cfg, "disable", policy("sim"))
        old_status = runtime.status(now=4)
        self.assertEqual(old_status["cancel_requested"], (sim_old.id,))
        self.assertEqual(old_status["checks"]["connectivity"]["verdict"], "PASS")
        self.assertEqual(old_status["checks"]["sim"]["verdict"], "NOT_REQUESTED")
        self.assertIsNone(runtime.claim(now=4))
        reopened_cfg = Configuration(self.base / "p.db", cfg.origin)
        reopened = Runtime(reopened_cfg, ledger)
        self.assertEqual(reopened.status(now=5)["checks"]["connectivity"]["evidence"]["ticket"], connection.id)
        self.assertEqual(reopened.finish(sim_old.id, self.observation(sim_old), now=6), "STALE_RUNTIME")
        self.assertEqual(reopened.finish(sim_old.id, self.observation(sim_old), now=7), "STALE_RUNTIME")
        self.assertEqual(ledger.audit()["calls"], 2)
        self.assertEqual(ledger.audit()["held_micros"], 2)
        self.commit(cfg, "reenable", policy("sim", "AUTO", required=True))
        pending = reopened.status(now=8)
        self.assertIn("sim", pending["blockers"])
        self.assertEqual(cfg.recover()["events"][:len(events)], events)
        current = reopened.claim(now=9)
        sampled, prior_sample = json.loads(current.payload), json.loads(sim_old.payload)
        self.assertNotEqual(sampled["input_hash"], prior_sample["input_hash"])
        self.assertEqual([(x["key"], x["value"]["value"]) for x in sampled["inputs"]],
                         [(["fact", "resistor"], 22000)])
        self.assertNotIn("test_net", current.payload)
        self.assertEqual(reopened.finish(current.id, self.observation(current), now=10), "ACCEPTED")
        self.assertEqual(reopened.status(now=11)["checks"]["sim"]["verdict"], "PASS")
        self.commit(cfg, "change-label", value("display/label", "new"), actor=AGENT)
        label_only = reopened.status(now=12)
        self.assertEqual(label_only["checks"]["sim"]["generation"], pending["checks"]["sim"]["generation"])
        self.assertEqual(label_only["checks"]["sim"]["evidence"]["ticket"], current.id)
        self.assertEqual(label_only["checks"]["connectivity"]["evidence"]["ticket"], connection.id)
        self.assertIsNone(reopened.claim(now=12))

    def test_z03_current_disabled_mandatory_honors_current_selected_evidence(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        self.commit(cfg, "on", policy("timing", "AUTO"))
        ticket = runtime.claim(now=1)
        self.assertEqual(runtime.finish(ticket.id, self.observation(ticket), now=2), "ACCEPTED")
        self.commit(cfg, "off", policy("timing"))
        prior = runtime.status(now=3)["checks"]["timing"]
        self.assertEqual((prior["execution"], prior["verdict"], prior["blocked"]), ("DISABLED", "PASS", False))
        self.commit(cfg, "changed", value("sequence", "B_then_A"), actor=AGENT)
        status = runtime.status(now=4)["checks"]["timing"]
        self.assertEqual((status["verdict"], status["blocked"]), ("UNKNOWN", True))
        self.assertIsNone(runtime.claim(now=4))
        self.assertEqual(ledger.audit()["calls"], 1)

    def test_z03_no_unrelated_inflight_invalidation_and_display_no_new_generation(self):
        cfg = self.configuration()
        runtime, _ = self.runtime(cfg)
        self.commit(cfg, "on", policy("timing", "AUTO"), policy("sim", "AUTO"))
        sim, timing = runtime.claim(now=1), runtime.claim(now=2)
        self.assertEqual((json.loads(sim.payload)["check"], json.loads(timing.payload)["check"]), ("sim", "timing"))
        self.commit(cfg, "toggle", policy("sim"))
        self.commit(cfg, "label", value("display/label", "updated"), actor=AGENT)
        status = runtime.status(now=3)
        self.assertEqual(status["cancel_requested"], (sim.id,))
        self.assertEqual(runtime.finish(sim.id, self.observation(sim), now=4), "STALE_POLICY")
        self.assertEqual(runtime.finish(timing.id, self.observation(timing), now=5), "ACCEPTED")
        self.assertEqual(runtime.status(now=6)["checks"]["timing"]["verdict"], "PASS")

    def test_partial_scope_unknown_applicability_fence_and_no_restart_reissue(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        self.commit(cfg, "on", policy("sim", "AUTO", required=True))
        job = runtime.claim(now=1)
        reopened = Runtime(cfg, ledger)
        self.assertEqual(reopened.status(now=2)["checks"]["sim"]["runtime"], "UNRESOLVED_DISPATCH")
        self.assertIsNone(reopened.claim(now=2))
        with self.assertRaises(ValueError):
            runtime.claim(now=2)
        self.assertEqual(reopened.finish(job.id, self.observation(job), now=3), "STALE_RUNTIME")
        self.commit(cfg, "pending", value("has_sim", True, state="proposed"), actor=AGENT)
        self.assertEqual(reopened.status(now=4)["checks"]["sim"]["applicability"], "UNDETERMINED")
        self.assertIsNone(reopened.claim(now=4))
        self.commit(cfg, "present", value("has_sim", True), actor=AGENT)
        new = reopened.claim(now=5)
        self.assertEqual(reopened.finish(new.id, self.observation(new, coverage=()), now=6),
                         "INSUFFICIENT_COVERAGE")
        self.assertTrue(reopened.status(now=7)["checks"]["sim"]["blocked"])

    def test_cross_store_failure_holds_upper_bound_but_never_returns_ticket(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        self.commit(cfg, "on", policy("sim", "AUTO"))
        with patch("forgepcb.configuration_runtime._append", side_effect=OSError("synthetic interrupted journal")):
            with self.assertRaises(OSError):
                runtime.claim(now=1)
        self.assertEqual(ledger.audit()["held_micros"], 2)
        self.assertEqual([r["kind"] for r in cfg.recover()["runtime"]], ["runtime_open"])
        self.assertIsNotNone(runtime.claim(now=2))
        self.assertEqual(ledger.audit()["held_micros"], 4)

    def test_real_r00_action_gate_is_bound_to_current_configuration(self):
        cfg = self.configuration()
        declaration = Edit(("boundary", "manufacturing", "process:via_in_pad"), "forbidden",
                           provenance("USER_BOUNDARY", source="fixture:fab"))
        envelope = Edit(("boundary", "mechanical", "envelope:U1"), "room",
                        provenance("USER_BOUNDARY"))
        self.assertEqual(self.commit(cfg, "boundary", declaration, envelope)["status"], "COMMITTED")
        scope = boundary.ActionScope("p", cfg.recover()["pin"], "run")
        via = boundary.ProcessDrill("v", boundary.DrillSpan.THROUGH, True, True, False)
        candidate = boundary.ProcessCandidate("pkg", "fixture:synthetic-via", (via,), ())
        action = boundary.ComparePackage(scope, "U1", candidate)
        self.assertEqual(cfg.boundary_preflight(action)["status"], "REJECT")
        control = replace(candidate, drills=(replace(via, in_pad=False),))
        self.assertEqual(cfg.boundary_preflight(replace(action, candidate=control))["status"], "COMPARABLE")
        with self.assertRaises(ValueError):
            cfg.boundary_preflight(replace(action, scope=replace(scope, revision="old")))

    def test_real_r02_same_count_pin_swap_blocks_config_commit(self):
        cfg = self.configuration(interface=True)
        draft = self.draft(cfg, "resource-config", physical("console", "USART2"))
        scope = cfg.preflight(draft)
        key = (("main",), "synthetic-connector")
        a = r02.Signal("request", "in", 3300, "high_z", "D", "v1")
        b = r02.Signal("reply", "out", 3300, "low", "D", "v1")
        part = identity.Component(*key, "page", "J7", "pair",
                                  {"01": identity.Pin("a"), "1": identity.Pin("b")})
        logical = identity.Snapshot("p", {"page": "logic"}, {"a": "A", "b": "B"}, (part,))
        read = r02.InterfaceView(logical, "r1", "run", "fixture:origin",
                                 {key: r02.Pose(1, 2, 0, "front")},
                                 {key: r02.Device("P", "pair", "map", "fit")}, {"a": a, "b": b},
                                 {}, {(*key, "01"): a, (*key, "1"): b})
        history = identity_history.History.bootstrap(identity_history.Revision("r1", 1, None, logical))
        before = history.dumps()
        uid = history.bindings(history.head)[0]["persistent_id"]
        pins = {((key[0]), uid, "01"): r02.PinLock("a", a), ((key[0]), uid, "1"): r02.PinLock("b", b)}
        intent = r02.Intent("p", "r1", "run", "fixture:intent", "fixture:contract", pins, ())
        locks = r02.LockSet(history.head, read.fingerprint(), intent)
        good = replace(read, revision="r2", source="fixture:candidate")
        bad_part = replace(part, pins={"01": identity.Pin("b"), "1": identity.Pin("a")})
        bad = replace(good, logical=replace(logical, components=(bad_part,)))
        guard = InterfaceGuard(scope["pin"], scope["semantic_digest"], read, bad, locks, history,
                               identity_history.Revision("r2", 2, history.head, bad.logical), 10)
        failed = cfg.preflight(draft, interface=guard)
        self.assertEqual((failed["status"], failed["interface"]["status"]), ("REJECT", "FAIL"))
        self.assertTrue(any(row["status"] == "FAIL" for row in failed["interface"]["pins"]))
        self.assertEqual(cfg.recover()["generation"], 1)
        safe = replace(guard, after=good, candidate=replace(guard.candidate, snapshot=good.logical))
        allowed = cfg.preflight(draft, interface=safe)
        self.assertEqual((allowed["status"], allowed["interface"]["status"]), ("READY", "PASS"))
        self.assertFalse(allowed["interface"]["authorizes_execution"])
        self.assertEqual(cfg.commit(draft, approved=allowed["proposal"], interface=safe)["status"], "COMMITTED")
        self.assertEqual(history.dumps(), before)
        self.assertEqual(cfg.recover()["events"][-1]["interface"]["scope_hash"],
                         allowed["interface"]["scope_hash"])

    def test_settled_but_unpersisted_finish_cannot_admit_old_runtime_after_restart(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        self.commit(cfg, "on", policy("timing", "AUTO"))
        ticket = runtime.claim(now=1)
        result = self.observation(ticket)
        with patch("forgepcb.configuration_runtime._append", side_effect=OSError("synthetic ack interruption")):
            with self.assertRaises(OSError):
                runtime.finish(ticket.id, result, now=2)
        self.assertEqual(ledger.audit()["held_micros"], 1)
        self.assertTrue(runtime.status(now=3)["checks"]["timing"]["blocked"])
        restarted = Runtime(cfg, ledger)
        self.assertEqual(restarted.finish(ticket.id, result, now=4), "STALE_RUNTIME")
        self.assertTrue(restarted.status(now=5)["checks"]["timing"]["blocked"])

    def test_r10a_gate_cannot_turn_gap_or_missing_roles_into_pass(self):
        cfg = self.configuration()
        runtime, _ = self.runtime(cfg)
        self.commit(cfg, "on", policy("timing", "MANUAL"), policy("emi", "MANUAL"))
        for check, required in (("timing", True), ("emi", False)):
            for change in ({"gap": "known unresolved region"}, {"role_coverage": None}):
                with self.subTest(check=check, change=change):
                    ticket = runtime.claim(now=1, manual=check)
                    proof = self.observation(ticket)
                    # Outer scope is deliberately full, but R10a's actual receipt is not.
                    self.assertTrue(proof.coverage)
                    bad = replace(proof, result=replace(proof.result, **change))
                    self.assertEqual(runtime.finish(ticket.id, bad, now=2), "INSUFFICIENT_COVERAGE")
                    view = runtime.status(now=3)["checks"][check]
                    self.assertEqual((view["verdict"], view["blocked"]), ("UNKNOWN", required))
                    self.assertIsNone(view["evidence"])
                    readback = view["latest_report"]["assessment"]
                    self.assertEqual((readback["reported_verdict"], readback["effective_verdict"]),
                                     ("PASS", "UNKNOWN"))
            good = runtime.claim(now=4, manual=check)
            independent = replace(self.observation(good), coverage=("wrapper-does-not-prove-coverage",))
            self.assertEqual(runtime.finish(good.id, independent, now=5), "ACCEPTED")
            current = runtime.status(now=6)["checks"][check]
            self.assertNotIn("wrapper-does-not-prove-coverage", repr(current["evidence"]["coverage"]))
            self.assertEqual((current["verdict"], current["blocked"]), ("PASS", False))

    def test_r10a_role_coverage_from_result_cannot_certify_its_own_requirement(self):
        cfg = self.configuration()
        runtime, _ = self.runtime(cfg)
        self.commit(cfg, "on", policy("timing", "MANUAL"))
        for replace_roles, expected in (
                (lambda r: replace(r, required=(("timing", "wrong role"),),
                                   observed=(("timing", "wrong role"),)), "STALE_EVIDENCE"),
                (lambda r: replace(r, reported_requirements_hash="wrong",
                                   expected_requirements_hash="wrong"), "STALE_EVIDENCE"),
                (lambda r: replace(r, observed=()), "INSUFFICIENT_COVERAGE")):
            job = runtime.claim(now=1, manual="timing")
            proof = self.observation(job)
            bad = replace(proof, result=replace(proof.result, role_coverage=replace_roles(proof.result.role_coverage)))
            self.assertEqual(runtime.finish(job.id, bad, now=2), expected)
            self.assertIn("timing", runtime.status(now=3)["blockers"])
        failure = runtime.claim(now=4, manual="timing")
        proof = self.observation(failure)
        # An authenticated, bound negative finding is not discarded just because PASS coverage is missing.
        fail = replace(proof.result, verdict="FAIL", gap="other trace not observed",
                       findings=(Finding("timing", ("sequence",), "run", "late", "blocking"),))
        self.assertEqual(runtime.finish(failure.id, replace(proof, result=fail), now=5), "ACCEPTED")
        view = runtime.status(now=6)["checks"]["timing"]
        self.assertEqual((view["verdict"], view["blocked"]), ("FAIL", True))
        self.assertEqual(view["evidence"]["assessment"]["coverage"], "INCOMPLETE")

    def test_assignment_without_role_coverage_is_actual_r10a_unknown_even_with_outer_full(self):
        cfg = Configuration.create(self.base / "assignment.db", project="assign-demo", mode="run",
                                   resource_spec=self.spec, resource_library=self.lib,
                                   checks=(CheckDefinition("assign", "pin_assignment", "r10a/1", "fixture:spec",
                                           True, (("fact", "pins"),), ("pins-observed",), ("fact", "tool"),
                                           budget_micros=2, estimate_micros=2,
                                           evidence_roles=(("console", "TX"), ("console", "RX")),
                                           evidence_requirements_hash="trusted:pinout"),),
                                   initial=((USER, (write_permission(),)), (AGENT, (
                                       value("pins", 2, modes=("pin_assignment",)),)),
                                       (VERIFIER, (value("tool", True, nature="VERIFIED_FACT",
                                                         modes=("pin_assignment",)),))))
        runtime, _ = self.runtime(cfg)
        setting = Edit(("policy", "assign"), dict(execution="MANUAL", required=True),
                       provenance(modes=("pin_assignment",)))
        self.assertEqual(self.commit(cfg, "requested", setting)["status"], "COMMITTED")
        job = runtime.claim(now=1, manual="assign")
        good = self.observation(job)
        bad = replace(good, result=replace(good.result, role_coverage=None))
        self.assertEqual(assess_evidence(bad.result).effective_verdict, "UNKNOWN")
        self.assertEqual(runtime.finish(job.id, bad, now=2), "INSUFFICIENT_COVERAGE")
        self.assertTrue(runtime.status(now=3)["checks"]["assign"]["blocked"])
        next_job = runtime.claim(now=4, manual="assign")
        self.assertEqual(runtime.finish(next_job.id, self.observation(next_job), now=5), "ACCEPTED")
        self.assertFalse(runtime.status(now=6)["checks"]["assign"]["blocked"])

    def expire_automatic_timing(self, *, limits=None):
        cfg = self.configuration()
        if limits is None:
            runtime, ledger = self.runtime(cfg)
        else:
            ledger = Ledger.create(self.base / "ledger.db", limits)
            runtime = Runtime(cfg, ledger)
        self.commit(cfg, "on", policy("timing", "AUTO"))
        first = runtime.claim(now=1)
        proof = self.observation(first, until=4)
        self.assertEqual(runtime.finish(first.id, proof, now=2), "ACCEPTED")
        return cfg, runtime, ledger, first, proof

    def test_auto_expiry_is_unknown_until_a_single_fresh_receipt(self):
        cfg, runtime, ledger, first, old = self.expire_automatic_timing()
        accepted = runtime.status(now=2)["checks"]["timing"]
        self.assertEqual((accepted["verdict"], accepted["blocked"]), ("PASS", False))
        self.assertEqual(accepted["evidence"]["ticket"], first.id)
        at_expiry = runtime.status(now=4)["checks"]["timing"]
        self.assertEqual((at_expiry["verdict"], at_expiry["blocked"], at_expiry["evidence"]),
                         ("UNKNOWN", True, None))
        self.assertEqual(at_expiry["refresh"]["reason"], "backoff")
        self.assertEqual(at_expiry["refresh"]["eligible_at"], 5)
        self.assertEqual(at_expiry["latest_report"]["assessment"]["reason"], "expired")
        self.assertIsNone(runtime.claim(now=4))
        self.assertEqual(ledger.audit()["calls"], 1)
        expired = runtime.status(now=5)["checks"]["timing"]
        self.assertEqual((expired["runtime"], expired["refresh"]["reason"]), ("QUEUED", "eligible"))
        self.assertEqual(ledger.audit()["calls"], 1)
        renewal = runtime.claim(now=5)
        data = json.loads(renewal.payload)
        self.assertNotEqual(renewal.id, first.id)
        self.assertEqual(data["refresh_of"], first.id)
        for key in ("check", "revision", "generation", "input_hash", "evidence_requirements", "inputs"):
            self.assertEqual(data[key], json.loads(first.payload)[key])
        self.assertIsNone(runtime.claim(now=5))
        self.assertEqual(runtime.status(now=5)["checks"]["timing"]["refresh"]["used"], 1)
        self.assertEqual(runtime.finish(first.id, old, now=6), "ACCEPTED")  # historical ACK only
        self.assertEqual(runtime.finish(first.id, replace(old, valid_until=800), now=6),
                         "CONFLICTING_DUPLICATE")
        self.assertIn("timing", runtime.status(now=6)["blockers"])
        fresh = self.observation(renewal, until=8)
        self.assertEqual(runtime.finish(renewal.id, fresh, now=7), "ACCEPTED")
        self.assertEqual(runtime.status(now=7)["checks"]["timing"]["evidence"]["ticket"], renewal.id)
        reopened = Runtime(Configuration(self.base / "p.db", cfg.origin), ledger)
        self.assertEqual(reopened.finish(renewal.id, fresh, now=1000), "ACCEPTED")
        long_expired = reopened.status(now=1000)["checks"]["timing"]
        self.assertEqual((long_expired["verdict"], long_expired["blocked"], long_expired["evidence"]),
                         ("UNKNOWN", True, None))
        self.assertEqual(long_expired["refresh"]["reason"], "limit_reached")
        self.assertIsNone(reopened.claim(now=1000))
        self.assertEqual(ledger.audit()["calls"], 2)

    def test_auto_expired_restart_then_concurrent_claims_take_one_slot_only(self):
        cfg, original, ledger, first, _ = self.expire_automatic_timing()
        current = Runtime(Configuration(self.base / "p.db", cfg.origin), ledger)
        self.assertEqual(original.status(now=1000)["checks"]["timing"]["runtime"], "FENCED")
        with self.assertRaisesRegex(ValueError, "围栏"):
            original.claim(now=1000)
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda _: current.claim(now=1000), range(8)))
        claimed = [ticket for ticket in results if ticket is not None]
        self.assertEqual(len(claimed), 1)
        second = claimed[0]
        self.assertEqual(json.loads(second.payload)["refresh_of"], first.id)
        self.assertEqual([r["operation"] for r in ledger.audit()["rows"]], [first.id, second.id])
        renewed = Runtime(cfg, ledger)
        status = renewed.status(now=1001)["checks"]["timing"]
        self.assertEqual((status["runtime"], status["refresh"]["used"]), ("UNRESOLVED_DISPATCH", 1))
        self.assertIsNone(renewed.claim(now=1001))  # durable dispatch, ACK may have been lost
        self.assertEqual(renewed.finish(second.id, self.observation(second, until=2000), now=1002),
                         "STALE_RUNTIME")
        self.assertIsNone(renewed.claim(now=1003))
        self.assertIn("timing", renewed.status(now=1003)["blockers"])
        self.assertEqual(ledger.audit()["calls"], 2)

    def test_auto_expiry_ledger_budget_denial_is_readable_and_does_not_charge(self):
        cfg, runtime, ledger, _, _ = self.expire_automatic_timing(
            limits=Budget("p", "local", 15, 90000, 20, 2))
        before = cfg.recover()
        for now in (5, 6, 1000):
            blocked = runtime.status(now=now)["checks"]["timing"]
            self.assertEqual((blocked["runtime"], blocked["verdict"], blocked["refresh"]["reason"]),
                             ("WAITING", "UNKNOWN", "budget_reservation_denied"))
            self.assertTrue(blocked["blocked"])
            self.assertEqual(blocked["refresh"]["used"], 0)
            self.assertIsNone(runtime.claim(now=now))
        self.assertEqual(cfg.recover(), before)
        self.assertEqual(ledger.audit()["calls"], 1)
        reopened = Runtime(cfg, ledger)
        self.assertEqual(reopened.status(now=1001)["checks"]["timing"]["refresh"]["reason"],
                         "budget_reservation_denied")

    def test_auto_expiry_ledger_commit_without_dispatch_does_not_reserve_twice(self):
        cfg, runtime, ledger, first, _ = self.expire_automatic_timing(
            limits=Budget("p", "local", 2, 90000, 20, 3))
        # 先预留后追加配置日志；只能修复原槽位，不能伪造已持久发票。
        with patch("forgepcb.configuration_runtime._append", side_effect=OSError("journal unavailable")):
            for now in (5, 6, 1000):
                with self.assertRaises(OSError):
                    runtime.claim(now=now)
        self.assertEqual(ledger.audit()["calls"], 2)
        reserved = ledger.audit()["rows"][-1]
        self.assertEqual(reserved["state"], "RESERVED")
        self.assertEqual([r["ticket"] for r in cfg.recover()["runtime"] if r["kind"] == "dispatch"],
                         [first.id])
        reopened = Runtime(cfg, ledger)
        self.assertEqual(reopened.status(now=1001)["checks"]["timing"]["refresh"]["used"], 0)
        replacement = reopened.claim(now=1001)
        self.assertEqual(replacement.id, reserved["operation"])
        self.assertEqual(ledger.audit()["calls"], 2)
        self.assertIsNone(reopened.claim(now=1001))
        self.assertEqual(reopened.finish(replacement.id, self.observation(replacement, until=3000), now=1002),
                         "ACCEPTED")
        self.assertEqual(ledger.audit()["held_micros"], 2)

    def test_auto_refresh_failure_is_not_expiration_and_cannot_spend_again(self):
        cfg, runtime, ledger, first, old = self.expire_automatic_timing()
        renewal = runtime.claim(now=5)
        proof = self.observation(renewal, until=10)
        tool_failure = replace(proof, result=replace(proof.result, execution="ERROR", verdict="UNKNOWN"))
        self.assertEqual(runtime.finish(renewal.id, tool_failure, now=6), "UNVERIFIED_EVIDENCE")
        self.assertEqual(runtime.finish(first.id, old, now=10), "ACCEPTED")
        self.assertEqual(runtime.finish(renewal.id, proof, now=10), "CONFLICTING_DUPLICATE")
        stop = runtime.status(now=1000)["checks"]["timing"]
        self.assertEqual((stop["verdict"], stop["blocked"]), ("UNKNOWN", True))
        self.assertEqual(stop["refresh"]["reason"], "previous_attempt_not_accepted")
        self.assertEqual(stop["latest_report"]["assessment"]["reason"], "tool_error")
        self.assertIsNone(runtime.claim(now=1000))
        self.assertEqual(ledger.audit()["calls"], 2)
        self.commit(cfg, "real-input-change", value("sequence", "A_with_delay"), actor=AGENT)
        new_ticket = runtime.claim(now=1001)
        self.assertNotIn("refresh_of", json.loads(new_ticket.payload))
        self.assertEqual(runtime.finish(new_ticket.id, self.observation(new_ticket, until=2000), now=1002),
                         "ACCEPTED")

    def test_confirmed_failure_blocks_without_expiration_recovery(self):
        cfg = self.configuration(extra=(policy("timing", "AUTO"),))
        runtime, ledger = self.runtime(cfg)
        first = runtime.claim(now=1)
        proof = self.observation(first, until=4)
        failure = replace(proof, result=replace(proof.result, verdict="FAIL", findings=(
            Finding("timing", ("sequence",), "run", "A missing from waveform", "blocking"),)))
        self.assertEqual(runtime.finish(first.id, failure, now=2), "ACCEPTED")
        for now in (2, 4, 5, 1000):
            check = runtime.status(now=now)["checks"]["timing"]
            self.assertEqual((check["verdict"], check["blocked"], check["refresh"]["reason"]),
                             ("FAIL", True, "confirmed_violation"))
            self.assertEqual(check["latest_report"]["assessment"]["effective_verdict"], "FAIL")
            self.assertIsNone(runtime.claim(now=now))
        self.assertEqual(ledger.audit()["calls"], 1)

    def test_refresh_stays_bound_to_inputs_and_policy_and_optional_disable_is_free(self):
        cfg, runtime, ledger, _, _ = self.expire_automatic_timing()
        prior = runtime.status(now=4)["checks"]["timing"]
        self.commit(cfg, "display-and-optional", value("display/label", "other"), policy("emi"))
        expiry = runtime.status(now=5)["checks"]["timing"]
        self.assertEqual(expiry["generation"], prior["generation"])
        self.assertEqual(expiry["refresh"]["scope"], prior["refresh"]["scope"])
        renewal = runtime.claim(now=5)
        self.commit(cfg, "manual-through-user", policy("timing", "MANUAL"))
        self.assertIn(renewal.id, runtime.status(now=6)["cancel_requested"])
        self.assertIsNone(runtime.claim(now=6))
        self.assertEqual(runtime.finish(renewal.id, self.observation(renewal, until=20), now=7),
                         "STALE_POLICY")
        self.commit(cfg, "auto-again", policy("timing", "AUTO"))
        self.assertEqual(runtime.status(now=8)["checks"]["timing"]["refresh"]["reason"], "limit_reached")
        self.assertIsNone(runtime.claim(now=8))
        self.commit(cfg, "change-source", value("sequence", "C_then_A"), actor=AGENT)
        fresh = runtime.claim(now=9)
        self.assertNotEqual(json.loads(fresh.payload)["input_hash"], json.loads(renewal.payload)["input_hash"])
        self.assertNotIn("refresh_of", json.loads(fresh.payload))
        self.assertEqual(runtime.finish(fresh.id, self.observation(fresh, until=10), now=9), "ACCEPTED")
        self.assertIsNone(runtime.claim(now=10))  # next input's own bounded backoff
        self.assertIsNotNone(runtime.claim(now=11))
        self.assertEqual(ledger.audit()["calls"], 4)
        self.assertEqual(runtime.status(now=11)["checks"]["emi"]["runtime"], "NOT_SCHEDULED")

    def test_manual_expiration_retry_and_late_duplicate_do_not_override_new_result(self):
        cfg = self.configuration()
        runtime, ledger = self.runtime(cfg)
        self.commit(cfg, "on", policy("timing", "MANUAL"))
        first = runtime.claim(now=1, manual="timing")
        observed = self.observation(first, until=5)
        self.assertEqual(runtime.finish(first.id, observed, now=2), "ACCEPTED")
        self.assertIsNone(runtime.claim(now=4, manual="timing"))
        expired = runtime.status(now=5)["checks"]["timing"]
        self.assertEqual((expired["verdict"], expired["blocked"]), ("UNKNOWN", True))
        self.assertEqual(expired["latest_report"]["assessment"]["effective_verdict"], "UNKNOWN")
        self.assertEqual(expired["runtime"], "EXPIRED")
        second = runtime.claim(now=5, manual="timing")
        self.assertNotEqual(first.id, second.id)
        self.assertIsNone(runtime.claim(now=6, manual="timing"))
        self.assertEqual(runtime.finish(second.id, self.observation(second, until=20), now=7), "ACCEPTED")
        self.assertEqual(runtime.finish(first.id, observed, now=8), "ACCEPTED")  # historical ACK
        self.assertEqual(runtime.finish(first.id, self.observation(first, until=50), now=8),
                         "CONFLICTING_DUPLICATE")
        self.assertEqual(runtime.status(now=9)["checks"]["timing"]["evidence"]["ticket"], second.id)
        self.assertEqual(ledger.audit()["calls"], 2)

    def test_late_correct_coverage_never_becomes_effective_after_policy_restored(self):
        cfg = self.configuration()
        runtime, _ = self.runtime(cfg)
        self.commit(cfg, "on", policy("sim", "MANUAL", required=True))
        ticket = runtime.claim(now=1, manual="sim")
        proof = self.observation(ticket)
        self.commit(cfg, "off", policy("sim", required=True))
        self.assertEqual(runtime.finish(ticket.id, proof, now=2), "STALE_POLICY")
        late = cfg.recover()["runtime"][-1]["assessment"]
        self.assertEqual((late["reported_verdict"], late["effective_verdict"]), ("PASS", "UNKNOWN"))
        self.commit(cfg, "on-again", policy("sim", "MANUAL", required=True))
        state = runtime.status(now=3)["checks"]["sim"]
        self.assertEqual((state["verdict"], state["blocked"], state["evidence"]), ("UNKNOWN", True, None))

    def test_agent_may_propose_but_not_grant_r00_permission_in_any_mode_or_nature(self):
        cfg = self.configuration()
        process = ("boundary", "manufacturing", "process:via_in_pad")
        reuse = ("boundary", "permissions", "reuse")
        publish = ("boundary", "permissions", "publish")
        self.commit(cfg, "declare-envelope", Edit(("boundary", "mechanical", "envelope:U1"), "clear",
                                                  provenance("USER_BOUNDARY", modes=MODES)))
        candidate = boundary.ProcessCandidate("P", "fixture:hole", (
            boundary.ProcessDrill("via", boundary.DrillSpan.THROUGH, True, True, False),), ())

        def decision(mode="run"):
            scope = boundary.ActionScope("p", cfg.recover()["pin"], mode)
            return cfg.boundary_preflight(boundary.ComparePackage(scope, "U1", candidate))

        self.assertEqual(decision()["status"], "HOLD")
        for key in (process, reuse, publish):
            for nature in ("DESIGN_CHOICE", "USER_BOUNDARY", "VERIFIED_FACT"):
                request = self.draft(cfg, "elevate", Edit(key, "allowed", provenance(nature)), actor=AGENT)
                result = cfg.preflight(request)
                self.assertEqual((result["status"], result["authority"][0]["reason"]),
                                 ("REJECT", "permission_owner"))
                self.assertFalse(cfg.commit(request, approved=result["proposal"])["submitted"])
        proposal = Edit(process, "allowed", provenance(state="proposed"))
        self.assertEqual(self.commit(cfg, "model-proposes", proposal, actor=AGENT)["status"], "COMMITTED")
        self.assertEqual(decision()["status"], "HOLD")
        self.assertEqual(decision()["pending"], [("manufacturing", process[2])])
        verified = Edit(process, "allowed", provenance("VERIFIED_FACT"))
        self.assertEqual(self.commit(cfg, "verifier-grants", verified, actor=VERIFIER)["status"], "REJECT")
        design = Edit(process, "allowed", provenance("DESIGN_CHOICE"))
        self.assertEqual(self.commit(cfg, "user-wrong-nature", design)["status"], "REJECT")
        grant = Edit(process, "allowed", provenance("USER_BOUNDARY", modes=("reset",)))
        self.assertEqual(self.commit(cfg, "owner-reset-only", grant)["status"], "COMMITTED")
        self.assertEqual(decision("reset")["status"], "COMPARABLE")
        self.assertEqual(decision("run")["status"], "HOLD")
        scope_hack = Edit(process, "allowed", provenance("USER_BOUNDARY", modes=MODES))
        self.assertEqual(self.commit(cfg, "scope-expansion", scope_hack, actor=AGENT)["status"], "REJECT")
        self.assertEqual(self.commit(cfg, "downgrade", proposal, actor=AGENT)["status"], "REJECT")
        self.assertEqual(self.commit(cfg, "remove", Edit(process, None, None), actor=AGENT)["status"], "REJECT")
        self.assertEqual(self.commit(cfg, "ordinary", value("label", "ok"), actor=AGENT)["status"], "COMMITTED")
        self.assertEqual(decision("run")["status"], "HOLD")
        self.assertEqual(self.commit(cfg, "owner-explicitly-expands", scope_hack)["status"], "COMMITTED")
        self.assertEqual(decision("run")["status"], "COMPARABLE")
