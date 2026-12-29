"""Independent fixed-tree CLI rehearsal of the R09a plan budget/cohort boundary."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb.circuit_finding_issuer import CircuitFindingController
from forgepcb.circuit_session import load_local
from forgepcb.context_ledger import Ledger
from forgepcb.project import canonical, digest
from circuit_cli_fixture import CircuitCliFixture, read_json, write_input
from test_circuit_execution import prepare_rc_bundle
from test_logical_cli import VALIDATOR, prepare_review


CASES = ("dc", "plan-independent-peer")
TIMINGS = {"healthy": (100, 5), "duration": (100001, 100), "period": (1000001, 5)}
OTHER = "rules:" + ("0" * 64)


def object_id(case):
    return "case/test/" + case


def scope(case):
    # Independent schema material, never selected from an emitted queue.
    raw = json.dumps(["early-circuit-plan", "logical", "run", object_id(case), "case"],
                     ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "rules:" + sha256(raw).hexdigest()


class Fixture(CircuitCliFixture):
    def boot(self, timings, label, *, plan_budget=None):
        self.models = prepare_rc_bundle(self.inputs, execution="AUTO")
        bundle_file = self.inputs / "bundle.json"
        self.task = self.inputs / "task.json"
        bundle = read_json(bundle_file)
        seed, = bundle["logical"]["cases"]
        cases = []
        for case in CASES:
            fields = deepcopy(seed)
            period, cycles = timings[case]
            fields.update(id=case, period_us=period, cycles=cycles)
            independent = canonical({k: fields[k] for k in
                                     ("id", "mode", "period_us", "pulse_high_us", "cycles", "max_step_us")})
            original = dict(reference="a12-plan-review:declared:" + case, revision="1",
                            sha256=sha256(independent.encode("utf-8")).hexdigest())
            fields.update(source=original, locator="/case")
            bundle["task"]["sources"].append([original, independent])
            cases.append(fields)
        bundle["logical"]["cases"] = cases
        write_input(bundle_file, bundle)
        write_input(self.task, bundle["task"])
        opened = self.config("init", "--bundle", bundle_file)
        draft = self.inputs / "ready.json"
        preview = self.config("preview", "--draft", draft)
        self.test.assertEqual((preview["pin"], preview["can_confirm"]), (opened["pin"], True))
        saved = self.config("confirm", "--draft", draft, "--pin", opened["pin"],
                            "--preview-digest", preview["preview_digest"],
                            "--operation-id", "plan-review-confirm", "--actor", "isolated synthetic reviewer")
        initial = self.config("show")
        self.test.assertEqual(initial["events"], [saved["event"]])

        export = self.root / "configuration-export.json"
        write_input(export, self.config("show", "--pin", initial["pin"], "--include-logical"))
        review = self.root / "independent-approval"
        operation = "approve-a12-plan-" + label
        _, permit = prepare_review(self.task, export, review, operation=operation, resistance=1)
        task_file = review / "task.json"
        task = read_json(task_file)
        entry, = [item for item in task["sources"] if item[0]["reference"] == "forgepcb.configuration-plan"]
        plan = json.loads(entry[1])
        early, = [rule for rule in plan["rules"] if rule["validator"] == VALIDATOR]
        early["selector"]["objects"] = sorted(map(object_id, CASES))
        self.test.assertEqual(plan["budget"], {"max_calls": 1, "max_cost_micros": 9})
        if plan_budget is not None:
            plan["budget"] = plan_budget
        plan["catalog_sha256"] = digest([plan["rules"], []])
        entry[1] = canonical(plan)
        entry[0]["sha256"] = sha256(entry[1].encode("utf-8")).hexdigest()
        write_input(task_file, task)
        head = self._replace_and_commit(initial, operation, export, review, permit, required_mv=20)
        self.test.assertEqual(len(head["events"]), 2)

        self.trusted_local()
        local = read_json(self.local)
        self.locals = {}
        for case in CASES:
            declared = deepcopy(local)
            declared["capability"]["scope"] = scope(case)
            self.locals[case] = self.root / (case + "-operator-control.json")
            write_input(self.locals[case], declared)
        local_budget = load_local(self.locals[CASES[0]]).budget
        self.test.assertEqual(local_budget.max_calls, 4)
        self.ledger_instance = Ledger.create(self.ledger, local_budget)
        self.finding_control = self.root / "findings.sqlite"
        self.index = self.root / "published-index"
        self.index.mkdir()
        CircuitFindingController.create(self.finding_control, self.artifacts, self.index,
                                        origin=self.origin.read_text(encoding="ascii").strip(),
                                        ledger=self.ledger_instance)
        return initial, head

    def observe(self, head, action, *, holder, selected=None, codes=(0, 1)):
        before = self.protected()
        old_audit = self.ledger_instance.audit()
        flags = ["--db", self.db, "--origin", self.origin, "--pin", head["pin"],
                 "--local", self.locals[holder], "--ledger", self.ledger, "--artifacts", self.artifacts]
        if selected is not None:
            flags += ["--scope", selected]
        if action == "run":
            flags += ["--authorize-run", "--finding-control", self.finding_control, "--finding-index", self.index]
        result = self.invoke("circuit", action, *flags, code=codes)
        new_audit = self.ledger_instance.audit()
        self.test.assertEqual(new_audit["rows"][:len(old_audit["rows"])], old_audit["rows"])
        after = self.protected()
        return dict(response=result, new_calls=new_audit["calls"] - old_audit["calls"],
                    checkpoint_equal=new_audit["checkpoint"] == old_audit["checkpoint"],
                    changed_files=sorted(k for k in before.keys() | after.keys()
                                         if before.get(k) != after.get(k)),
                    newly_settled=new_audit["rows"][len(old_audit["rows"]):])

    def protected(self):
        return {**self.snapshot(), **self.originals_snapshot()}


@skipUnless(os.getenv("FORGEPCB_NGSPICE") and os.getenv("FORGEPCB_NGSPICE_SHA256"), "pinned real ngspice required")
class A12PlanReviewTests(TestCase):
    def matrix(self, invalid_kind, *, invalid_first, max_calls=1, max_cost_micros=9):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        f = Fixture(self, Path(scratch.name))
        first, second = sorted(CASES, key=scope)
        bad, good = (first, second) if invalid_first else (second, first)
        timings = {bad: TIMINGS[invalid_kind], good: TIMINGS["healthy"]}
        limits = {"max_calls": max_calls, "max_cost_micros": max_cost_micros}
        old, head = f.boot(timings, invalid_kind + ("-first" if invalid_first else "-second"),
                           plan_budget=limits)
        before = f.ledger_instance.audit()
        self.assertEqual(before["calls"], 0)
        plan = head["verification_plan"]
        observations = {}
        observations["status"] = f.observe(head, "status", holder=good, codes=0)
        observations["stale"] = f.observe(old, "run", holder=good, selected=scope(good), codes=2)
        observations["wrong"] = f.observe(head, "run", holder=good, selected=OTHER)
        observations["unscoped"] = f.observe(head, "run", holder=good)
        # Use matching operator capability for the invalid case, so its timing
        # cannot be mistaken for missing permission or an unverified original.
        observations["invalid"] = f.observe(head, "run", holder=bad, selected=scope(bad))
        observations["healthy"] = f.observe(head, "run", holder=good, selected=scope(good))
        observations["retry"] = f.observe(head, "run", holder=good, selected=scope(good))
        audit = f.ledger_instance.audit()
        archives = {}
        for path in f.artifacts.glob("*.json"):
            doc = read_json(path)
            if len(path.stem) == 64 and "queue_receipt" in doc:
                receipt = doc["queue_receipt"]
                row, = [item for item in audit["rows"] if item["operation"] == path.stem]
                self.assertEqual((row["state"], row["response_hash"]), ("RETURNED", digest(receipt)))
                archives[path.stem] = {"scope": receipt["scope"], "execution": receipt["execution"],
                                      "verdict": receipt["verdict"], "response_hash": row["response_hash"]}
        print("A12_PLAN_OBSERVATION " + json.dumps(
            dict(timing=timings, timing_violation=invalid_kind, bad_scope=scope(bad), good_scope=scope(good),
                 scope_order=sorted(map(scope, CASES)), pin=head["pin"], events=head["events"], audit=audit,
                 plan={k: plan[k] for k in ("status", "gate", "auto_candidates", "candidate_budget",
                                            "exclusions", "obligations", "coverage_gaps")},
                 observations=observations, observation_order=list(observations), runtime_ledger_max_calls=4,
                 archived_queue_receipts=archives), sort_keys=True))

        def expect(label, state, call_delta=0):
            arm = observations[label]
            actual = arm["response"].get("state", arm["response"].get("status"))
            self.assertEqual((actual, arm["new_calls"]), (state, call_delta), arm)
            if not call_delta:
                self.assertTrue(arm["checkpoint_equal"], arm)
                self.assertEqual(arm["changed_files"], [], arm)
                self.assertEqual(arm["newly_settled"], [], arm)

        with self.subTest(section="independent-plan"):
            self.assertEqual(plan["candidate_budget"], {**limits,
                                                        "candidate_calls": 1, "candidate_estimate_micros": 4})
            self.assertEqual([row["scope"] for row in plan["auto_candidates"]], [scope(good)])
            rejected, = [row for row in plan["exclusions"] if row["target"]["scope"] == scope(bad)]
            self.assertTrue(rejected.get("reason"), rejected)
            self.assertNotIn(rejected["reason"], ("over_call_budget", "over_cost_budget", "disabled"))
        with self.subTest(section="runtime-cohort"):
            r = observations["status"]["response"]
            rows = {row["scope"]: row for row in r["jobs"]}
            self.assertEqual({key: val["state"] for key, val in rows.items()},
                             {scope(bad): "WAITING", scope(good): "QUEUED"}, r)
            self.assertIn(invalid_kind, json.dumps(rows[scope(bad)]).lower(), r)
            expect("status", "MULTIPLE_CANDIDATES")
        with self.subTest(section="unscoped"):
            expect("unscoped", "MULTIPLE_CANDIDATES")
        with self.subTest(section="invalid-scope"):
            expect("invalid", "NO_CLAIM")
        with self.subTest(section="absent-scope"):
            expect("wrong", "SCOPE_UNAVAILABLE")
        with self.subTest(section="stale-pin"):
            expect("stale", "ERROR")
        with self.subTest(section="healthy-scope"):
            expect("healthy", "ACCEPTED", 1)
            receipt = observations["healthy"]["response"]
            self.assertEqual((receipt["selected_scope"], receipt["verdict"]), (scope(good), "PASS"))
            job_id = receipt["job_id"]
            self.assertEqual(archives[digest(job_id)]["scope"], scope(good))
            self.assertEqual(archives[digest(job_id)]["verdict"], "PASS")
            self.assertEqual(len(archives), 1)
            self.assertEqual(audit["calls"], 1)
        with self.subTest(section="exact-retry"):
            expect("retry", "ALREADY_ATTEMPTED")
            self.assertEqual(observations["retry"]["response"]["job_id"],
                             observations["healthy"]["response"]["job_id"])

    def test_healthy_control_explicit_scope_really_runs_and_reuses(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        f = Fixture(self, Path(scratch.name))
        winner, _ = sorted(CASES, key=scope)
        _, head = f.boot({case: TIMINGS["healthy"] for case in CASES}, "all-healthy")
        plan = head["verification_plan"]
        self.assertEqual([row["scope"] for row in plan["auto_candidates"]], [scope(winner)])
        first = f.observe(head, "run", holder=winner, selected=scope(winner), codes=0)
        run = first["response"]
        self.assertEqual((run["state"], run["verdict"], run["selected_scope"], first["new_calls"]),
                         ("ACCEPTED", "PASS", scope(winner), 1))
        job = run["job_id"]
        archive = read_json(f.artifacts/(digest(job) + ".json"))["queue_receipt"]
        row, = first["newly_settled"]
        self.assertEqual((archive["scope"], archive["verdict"], row["state"], row["response_hash"]),
                         (scope(winner), "PASS", "RETURNED", digest(archive)))
        retry = f.observe(head, "run", holder=winner, selected=scope(winner), codes=1)
        self.assertEqual((retry["response"]["state"], retry["response"]["job_id"],
                          retry["new_calls"], retry["changed_files"]),
                         ("ALREADY_ATTEMPTED", job, 0, []))
        self.assertTrue(retry["checkpoint_equal"])
        print("A12_PLAN_CONTROL " + json.dumps(dict(scope=scope(winner), explicit=first, repeat=retry,
                                                    archive=archive), sort_keys=True))

    def test_invalid_duration_first_must_not_starve_later_healthy_scope(self):
        self.matrix("duration", invalid_first=True)

    def test_period_invalid_second_still_prevents_implicit_dispatch(self):
        self.matrix("period", invalid_first=False)

    def test_invalid_duration_cannot_consume_exact_fit_cost_with_call_slack(self):
        self.matrix("duration", invalid_first=True, max_calls=2, max_cost_micros=4)
