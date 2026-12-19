"""Synthetic independent originals and process harness for the SI2b CLI tests."""

from copy import deepcopy
from dataclasses import replace
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from forgepcb.event_inputs import LogicalDesign
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, encode, input_digest, review_text

from test_circuit_execution import prepare_rc_bundle
from test_configuration_cli import POLICY, ROOT
from test_logical_cli import CASE, VALIDATOR, prepare_approval, prepare_review


SECOND_CASE = "case/test/dc-other"


def write_input(path, payload):
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _add_second_case(bundle_file):
    bundle = read_json(bundle_file)
    (first,) = bundle["logical"]["cases"]
    second = deepcopy(first)
    second["id"] = SECOND_CASE.rsplit("/", 1)[1]
    bundle["logical"]["cases"].append(second)
    write_input(bundle_file, bundle)


def _require_fixture_circuit(bundle_file, task_file):
    # Publish separately pinned fixture policy before SI1. Do not alter an
    # acknowledged configuration or convert a runtime job into an obligation.
    bundle = read_json(bundle_file)
    task = bundle["task"]
    (pair,) = [row for row in task["sources"] if row[0]["reference"] == POLICY]
    original, content = pair
    policy = json.loads(content)
    policy["checks"][VALIDATOR] = dict(required=True, default="MANUAL")
    pair[1] = _canonical(policy)
    original["sha256"] = sha256(pair[1].encode("utf-8")).hexdigest()
    write_input(bundle_file, bundle)
    write_input(task_file, task)


def _amend_fixture_catalog(task_file, *, required_mv, two_cases, required_circuit):
    # Change an independent registered original before rebind/approval, not a
    # planner projection, a queue entry, or a receipt.
    task = read_json(task_file)
    (pair,) = [item for item in task["sources"]
               if item[0]["reference"] == "forgepcb.configuration-plan"]
    original, content = pair
    plan = json.loads(content)
    (early,) = [rule for rule in plan["rules"] if rule["validator"] == VALIDATOR]
    if required_mv is not None:
        early["interval"]["lower"] = required_mv
    if required_circuit:
        early["hard"] = True
    if two_cases:
        early["selector"]["objects"].append(SECOND_CASE)
        plan["budget"]["max_calls"] = 2
    plan["catalog_sha256"] = sha256(_canonical([plan["rules"], []]).encode("utf-8")).hexdigest()
    pair[1] = _canonical(plan)
    original["sha256"] = sha256(pair[1].encode("utf-8")).hexdigest()
    write_input(task_file, task)


class CircuitCliFixture:
    def __init__(self, test, root):
        self.test = test
        self.root = root
        self.work = root / "同一工程 # RC"
        self.work.mkdir()
        self.db = self.work / "workspace.sqlite"
        self.origin = self.work / "origin.txt"
        self.ledger = self.work / "budget.sqlite"
        self.artifacts = self.work / "artifacts"
        self.artifacts.mkdir()
        self.inputs = root / "independent-inputs"
        self.model_root = root / "runtime-originals"
        self.model_root.mkdir()
        self.local = root / "trusted-local.json"

    def invoke(self, *args, code=0):
        env = os.environ.copy()
        for key in ("FORGEPCB_NGSPICE", "FORGEPCB_NGSPICE_SHA256", "PYTHONPATH"):
            env.pop(key, None)
        child = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", *map(str, args)],
            cwd=ROOT, env=env, capture_output=True, encoding="utf-8", timeout=40,
        )
        accepted_codes = code if isinstance(code, tuple) else (code,)
        self.test.assertIn(child.returncode, accepted_codes, (args, child.stdout, child.stderr))
        self.test.assertEqual(child.stderr, "")
        self.test.assertEqual(len(child.stdout.splitlines()), 1, child.stdout)
        return json.loads(child.stdout)

    def config(self, action, *args, code=0):
        # Every real config subprocess must leave the authored originals and
        # pre-existing execution state alone. The workspace itself may change.
        originals = self.originals_snapshot()
        execution = self.execution_snapshot()
        result = self.invoke("config", action, "--db", self.db, "--origin", self.origin,
                             *args, code=code)
        self.test.assertEqual(self.originals_snapshot(), originals, action)
        self.test.assertEqual(self.execution_snapshot(), execution, action)
        return result

    def originals_snapshot(self):
        return {file.relative_to(self.root).as_posix(): (file.read_bytes(), file.stat().st_mtime_ns)
                for file in self.root.rglob("*")
                if file.is_file() and not file.is_relative_to(self.work)}

    def execution_snapshot(self):
        # Includes the whole budget file (and any sidecar), attempt marker and
        # evidence archive, but excludes the mutable workspace and its anchor.
        return {name: value for name, value in self.snapshot().items()
                if (name in {self.ledger.name, self.ledger.name + "-journal",
                             self.ledger.name + "-wal", self.ledger.name + "-shm"}
                    or name.startswith(("forgepcb-circuit-", "artifacts/")))}

    def circuit(self, action, pin, *args, code=0, artifacts=None, db=None):
        return self.invoke("circuit", action, "--db", self.db if db is None else db, "--origin", self.origin,
                           "--pin", pin, "--local", self.local, "--ledger", self.ledger,
                           "--artifacts", artifacts or self.artifacts, *args, code=code)

    def snapshot(self):
        return {file.relative_to(self.work).as_posix(): (file.read_bytes(), file.stat().st_mtime_ns)
                for file in self.work.rglob("*") if file.is_file()}

    def configure(self, execution="AUTO", *, two_cases=False, allow_title=False, required_circuit=False):
        if required_circuit:
            self.test.assertIn(execution, ("MANUAL", "DISABLED"))
        self.models = prepare_rc_bundle(self.inputs, execution=execution)
        self.two_cases = two_cases
        self.required_circuit = required_circuit
        bundle = self.inputs / "bundle.json"
        self.task = self.inputs / "task.json"
        if required_circuit:
            _require_fixture_circuit(bundle, self.task)
        if two_cases:
            _add_second_case(bundle)
        if allow_title:
            # Independent initial fixture authority, not a change to the
            # production resource policy or a runtime bypass of its scope.
            payload = read_json(bundle)
            locks = payload["task"]["locks"]
            title_locks = [row for row in locks if row[:2] == ["logical", "title"]]
            self.test.assertEqual(len(title_locks), 1)
            payload["task"]["locks"] = [row for row in locks if row not in title_locks]
            write_input(bundle, payload)
            write_input(self.inputs / "task.json", payload["task"])
        first = self.config("init", "--bundle", bundle)
        draft = self.inputs / "ready.json"
        review = self.config("preview", "--draft", draft)
        self.test.assertEqual(review["pin"], first["pin"])
        confirmed = self.config("confirm", "--draft", draft, "--pin", first["pin"],
                                "--preview-digest", review["preview_digest"],
                                "--operation-id", "c31-si1", "--actor", "合成配置操作者")
        self.test.assertEqual(confirmed["state"], "COMMITTED")
        saved = self.config("show")
        self.test.assertEqual(saved["events"], [confirmed["event"]])
        return saved

    def edit(self, prior, operation, ohms, *, required_mv=None):
        export = self.root / (operation + "-export.json")
        write_input(export, self.config("show", "--pin", prior["pin"], "--include-logical"))
        review_dir = self.root / operation
        _, template = prepare_review(self.task, export, review_dir, operation=operation, resistance=ohms)
        task, target = review_dir / "task.json", review_dir / "target.json"
        if required_mv is not None or self.two_cases or self.required_circuit:
            _amend_fixture_catalog(task, required_mv=required_mv, two_cases=self.two_cases,
                                   required_circuit=self.required_circuit)
        return self._replace_and_commit(prior, operation, export, review_dir, template,
                                        required_mv=20 if required_mv is None else required_mv)

    def reconfigure_execution(self, prior, operation, execution):
        # Register authority for the configuration command, not for editing a
        # logical target's configuration field. Keep the independent policy.
        source_task = decode(TaskPackage, read_json(self.task))
        amended = replace(source_task, generation=prior["generation"] + 1,
                          rules=(("logical", "configuration"),))
        task_file = self.root / (operation + "-configuration-authority.json")
        write_input(task_file, encode(amended))
        self.test.assertEqual(self.config("replace-task", "--task", task_file, "--pin", prior["pin"]),
                              {"state": "REBOUND"})
        self.task = task_file
        parent = self.config("show")
        self.test.assertEqual((parent["revision"], parent["generation"], parent["events"]),
                              (prior["revision"], prior["generation"] + 1, prior["events"]))
        draft = read_json(self.inputs / "ready.json")
        draft["checks"][VALIDATOR] = execution
        draft_file = self.root / (operation + "-draft.json")
        write_input(draft_file, draft)
        preview = self.config("preview", "--draft", draft_file)
        self.test.assertEqual(preview["pin"], parent["pin"])
        confirmed = self.config("confirm", "--draft", draft_file, "--pin", parent["pin"],
                                "--preview-digest", preview["preview_digest"],
                                "--operation-id", operation, "--actor", "独立合成策略操作者")
        self.test.assertEqual((confirmed["state"], confirmed["event"]["changed_ids"]),
                              ("COMMITTED", ["configuration"]))
        head = self.config("show")
        self.test.assertEqual(head["events"], prior["events"] + [confirmed["event"]])
        self.test.assertEqual(head["configuration"]["checks"][VALIDATOR]["execution"], execution)
        return head

    def edit_title(self, prior, operation, title, *, required_mv):
        export = self.root / (operation + "-export.json")
        shown = self.config("show", "--pin", prior["pin"], "--include-logical")
        write_input(export, shown)
        before = decode(LogicalDesign, shown["logical"])
        self.test.assertNotEqual(before.title, title)
        revision = "reviewed-" + operation
        target = replace(before, revision=revision, title=title, stackup=replace(
            before.stackup, scope=replace(before.stackup.scope, revision=revision)))
        previous = decode(TaskPackage, read_json(self.task))
        self.test.assertFalse(any(row[:2] == ("logical", "title") for row in previous.locks))
        generation = prior["generation"] + 1
        prior_plan, = [pair for pair in previous.sources if pair[0].reference == "forgepcb.configuration-plan"]
        plan = json.loads(prior_plan[1])
        # Keep the independently authored rules intact. Bind them to the
        # current confirmed configuration and the forthcoming committed head.
        configuration = shown["configuration"]
        plan.update(revision=revision, generation=generation + 1,
                    confirmation_event=shown["last_confirmation"]["event"]["event_id"],
                    configuration_sha256=sha256(_canonical(configuration).encode("utf-8")).hexdigest(),
                    locks={port: lock["instance"] for port, lock in configuration["locks"].items()})
        plan_original = _canonical(plan)
        plan_source = replace(prior_plan[0], revision=str(generation),
                              sha256=sha256(plan_original.encode("utf-8")).hexdigest())
        whitelist = ("title",)
        requirement = "caption-only"
        rationale = "合成独立审批：只替换图签，不调整电气输入与规则"
        task = replace(previous, generation=generation, requirements=((requirement, "只调整图签"),),
                       rules=(("logical", "title"),),
                       sources=tuple(pair for pair in previous.sources if pair != prior_plan)
                       + ((plan_source, plan_original),))
        review = review_text(task, before, target, operation_id=operation, requirement_id=requirement,
                             rationale=rationale, whitelist=whitelist)
        decision = Source("fixture-review:" + operation, str(generation),
                          sha256(review.encode("utf-8")).hexdigest())
        task = replace(task, sources=task.sources + ((decision, review),))
        review_dir = self.root / operation
        review_dir.mkdir()
        write_input(review_dir / "task.json", encode(task))
        write_input(review_dir / "target.json", encode(target))
        template = review_dir / "approval-template.json"
        write_input(template, encode(Approval("fill-from-rebound-parent", input_digest(target), operation,
                                             requirement, rationale, decision, whitelist)))
        return self._replace_and_commit(prior, operation, export, review_dir, template,
                                        required_mv=required_mv, changed_ids=["title"])

    def _replace_and_commit(self, prior, operation, export, review_dir, template, *,
                            required_mv, changed_ids=None):
        task, target = review_dir / "task.json", review_dir / "target.json"
        document = read_json(task)
        ((plan_source, plan_bytes),) = [pair for pair in document["sources"]
                                        if pair[0]["reference"] == "forgepcb.configuration-plan"]
        self.test.assertEqual(plan_source["sha256"], sha256(plan_bytes.encode("utf-8")).hexdigest())
        plan_original = json.loads(plan_bytes)
        self.test.assertEqual(plan_original["catalog_sha256"],
                              sha256(_canonical([plan_original["rules"], []]).encode("utf-8")).hexdigest())
        (rule,) = [entry for entry in plan_original["rules"] if entry["validator"] == VALIDATOR]
        self.test.assertEqual(rule["interval"]["lower"], required_mv)
        rebind = self.config("replace-task", "--task", task, "--pin", prior["pin"])
        self.test.assertEqual(rebind, {"state": "REBOUND"})
        parent = self.config("show")
        self.test.assertEqual((parent["revision"], parent["generation"], parent["events"]),
                              (prior["revision"], prior["generation"] + 1, prior["events"]))
        self.test.assertNotEqual(parent["pin"], prior["pin"])
        prior_logical = read_json(export)["logical"]
        rebound = self.config("show", "--pin", parent["pin"], "--include-logical")
        self.test.assertEqual(rebound["logical"], prior_logical)
        target_logical = read_json(target)
        approval = review_dir / "approval.json"
        prepare_approval(template, parent["pin"], approval)
        envelope = read_json(approval)
        self.test.assertEqual(envelope, read_json(template) | {"pin": parent["pin"]})
        ((decision_source, decision_bytes),) = [pair for pair in document["sources"]
                                                if pair[0] == envelope["evidence"]]
        self.test.assertEqual(decision_source["sha256"], sha256(decision_bytes.encode("utf-8")).hexdigest())
        decision = json.loads(decision_bytes)
        before_sha = sha256(_canonical(prior_logical).encode("utf-8")).hexdigest()
        target_sha = sha256(_canonical(target_logical).encode("utf-8")).hexdigest()
        self.test.assertEqual((decision["before"], decision["target"], envelope["target"]),
                              (before_sha, target_sha, target_sha))
        committed = self.config("commit-logical", "--target", target, "--approval", approval,
                                "--pin", parent["pin"])
        self.test.assertEqual(committed["state"], "COMMITTED")
        event = committed["event"]
        if changed_ids is not None:
            self.test.assertEqual(event["changed_ids"], changed_ids)
            self.test.assertEqual(committed["impact"]["observe_ids"], ["drawing", "title"])
            self.test.assertFalse(committed["impact"]["full_recheck"])
        self.test.assertEqual((event["operation_id"], event["parent_event_id"], event["parent_revision"]),
                              (operation, prior["events"][-1]["event_id"], prior["revision"]))
        self.task = task
        head = self.config("show")
        self.test.assertEqual(head["events"], prior["events"] + [event])
        self.test.assertEqual(head["generation"], parent["generation"] + 1)
        self.test.assertNotEqual(head["pin"], parent["pin"])
        published = self.config("show", "--pin", head["pin"], "--include-logical")
        self.test.assertEqual(published.pop("logical"), target_logical)
        self.test.assertEqual(published, head)
        plan = head["verification_plan"]
        self.test.assertEqual(plan["status"], "PLANNED", plan)
        self.test.assertEqual(plan["source"], plan_source | {"locator": ""})
        self.test.assertEqual((plan["binding"]["generation"], plan["binding"]["revision"]),
                              (head["generation"], event["revision"]))
        self.test.assertEqual(plan["effects"], dict(jobs=0, calls=0, reservations=0, spend_micros=0))
        self.test.assertFalse(plan["authorizes_dispatch"])
        return head

    def trusted_local(self, *, cost=40):
        # The operator supplies the hash independently. This read only verifies
        # the declared binary identity and must not generate the trusted value.
        library = Path(os.environ["FORGEPCB_NGSPICE"]).resolve(strict=True)
        expected = os.environ["FORGEPCB_NGSPICE_SHA256"]
        with library.open("rb") as binary:
            self.test.assertEqual(file_digest(binary, "sha256").hexdigest(), expected)
        originals = []
        for model in self.models:
            relative = model.id + ".original"
            (self.model_root / relative).write_bytes(model.source.reference.encode("utf-8"))
            originals.append(dict(model_id=model.id, reference=model.source.reference,
                                  revision=model.source.revision, path=relative))
        # This fixed synthetic review scope is an independent operator input;
        # never derive capability from a row reported by the project.
        scope_material = json.dumps(["early-circuit-plan", "logical", "run", CASE, "case"],
                                    separators=(",", ":"), ensure_ascii=False)
        scope = "rules:" + sha256(scope_material.encode("utf-8")).hexdigest()
        write_input(self.local, dict(
            format="forgepcb.circuit-local/1", scene="independent:synthetic-RC-scene",
            model_root=str(self.model_root), models=originals,
            capability=dict(project="demo", domain="logical", mode="run", check_id=VALIDATOR,
                            scope=scope, checker_version="r09a:1", owner="fixture-owner",
                            model_ids=["c", "d", "r"], serial=1, state="available"),
            solver=dict(library=str(library), sha256=expected, max_points=400),
            budget=dict(project="demo", pool="local-RC", max_calls=4, max_bytes=100_000,
                        max_input_tokens=0, max_cost_micros=cost),
        ))
