"""SI2a through the CLI only: the fixture writes independent inputs, never events/jobs."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.event_inputs import LogicalDesign
from forgepcb.project import canonical, digest
from forgepcb.rules import Interval, Rule, Selector
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, encode, input_digest, review_text

from test_configuration_cli import POLICY, ROOT, _write, prepare_fixture


VALIDATOR = "circuit.early_sim"
CASE = "case/test/dc"
REQUIREMENT = "target-load"
# Preset engineering change set for this fixture. Do not ask the implementation
# under test to derive the whitelist that will be used to review its result.
ALLOWED = ("circuit/test", "drawing", "part/test/load")


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _registered(reference, revision, text):
    return Source(reference, str(revision), sha256(text.encode("utf-8")).hexdigest()), text


def prepare_bootstrap(directory, *, execution="AUTO"):
    directory = Path(directory)
    original, _ = prepare_fixture(directory)
    bundle = _read(directory / "bundle.json")
    policy_data = json.loads(next(text for source, text in bundle["task"]["sources"]
                                  if source == asdict(original)))
    policy_data["checks"][VALIDATOR] = policy_data["checks"].pop("spice")
    source, text = _registered(POLICY, "si2a-policy-1", canonical(policy_data))
    bundle["task"]["sources"] = [
        (key, raw) for key, raw in bundle["task"]["sources"] if key["reference"] != POLICY
    ] + [(asdict(source), text)]
    draft = _read(directory / "ready.json")
    draft["checks"] = {VALIDATOR: execution}
    _write(directory / "bundle.json", bundle)
    _write(directory / "ready.json", draft)
    _write(directory / "task.json", bundle["task"])


def prepare_review(previous_task, shown, directory, *, operation, resistance):
    """External author/reviewer creates the target, decision and task originals.

    Uses the public, explicitly pinned logical input export. It does not import
    Workspace, run the planner, or generate an event. The approval binds this
    pre-existing decision to the post-rebind pin in a separate step.
    """
    directory = Path(directory)
    directory.mkdir()
    prior = decode(TaskPackage, _read(previous_task))
    basis = _read(shown)
    before = decode(LogicalDesign, basis["logical"])
    revision = "reviewed-" + operation
    circuit, = before.circuits
    target = replace(before, revision=revision,
                     circuits=(replace(circuit, parts=tuple(
                         replace(part, value=resistance) if part.id == "load" else part
                         for part in circuit.parts)),),
                     stackup=replace(before.stackup, scope=replace(before.stackup.scope, revision=revision)))
    generation = basis["generation"] + 1
    policy = next(key for key, _ in prior.sources if key.reference == POLICY)
    library = next(key for key, _ in prior.sources if key.reference == basis["configuration"]["library"]["reference"])

    catalog = [asdict(Rule(
        "early-circuit-plan", "fixture:1", "fixture:si2a-sample-expectation",
        Selector(roles=("circuit_case",), objects=(CASE,)), ("run",), "logical",
        "sample_voltage", "mV", Interval(20, None), VALIDATOR, "r09a:1", hard=False)),
        asdict(Rule(
        "timing-review", "fixture:1", "fixture:si1-hand-review",
        Selector(objects=("channel/link",)), ("run",), "logical", "width", "nm",
        Interval(120, None), "timing", "fixture:1", required_inputs=("stackup",), hard=True))]
    planning = dict(format="forgepcb.configuration-plan/1", project_id=prior.project_id,
                    domain="logical", mode="run", generation=generation + 1, revision=revision,
                    policy=asdict(policy), confirmation_event=basis["last_confirmation"]["event"]["event_id"],
                    configuration_sha256=digest(basis["configuration"]), library=asdict(library),
                    locks={"console": "USART2"},
                    catalog_sha256=digest([catalog, []]), rules=catalog,
                    execution={key: dict(owner="fixture-owner", priority=1, budget_micros=9, estimate_micros=4)
                               for key in (VALIDATOR, "timing")},
                    budget=dict(max_calls=1, max_cost_micros=9))
    registered_plan = _registered("forgepcb.configuration-plan", generation, canonical(planning))
    task = replace(prior, generation=generation, requirements=((REQUIREMENT, "仅调整合成负载电阻"),),
                   rules=tuple(("logical", key) for key in ALLOWED),
                   sources=tuple(pair for pair in prior.sources if pair[0].reference != "forgepcb.configuration-plan")
                   + (registered_plan,))
    rationale = f"合成审查：负载电阻同单位改为 {resistance} Ω，保留线路和配置"
    decision = review_text(task, before, target, operation_id=operation, requirement_id=REQUIREMENT,
                           rationale=rationale, whitelist=ALLOWED)
    evidence = _registered("fixture-review:" + operation, generation, decision)
    task = replace(task, sources=task.sources + (evidence,))
    _write(directory / "task.json", encode(task))
    _write(directory / "target.json", encode(target))
    decision_source, _ = evidence
    decision_file = directory / "approval-template.json"
    _write(decision_file, encode(Approval("fill-from-rebound-parent", input_digest(target), operation,
                                         REQUIREMENT, rationale, decision_source, ALLOWED)))
    return asdict(registered_plan[0]), decision_file


def prepare_approval(template, pin, dest):
    """The independent reviewer binds their existing decision to the observed parent."""
    _write(Path(dest), _read(template) | {"pin": pin})


class LogicalCliTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.root = root
        self.files = root / "originals"
        self.area = root / "同一工程"
        self.area.mkdir()
        self.db = self.area / "one.sqlite"
        self.anchor = self.area / "anchor.txt"

    def invoke(self, action, *extra, code=0):
        child = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.anchor), *map(str, extra)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(child.returncode, code, (child.stdout, child.stderr))
        self.assertEqual(child.stderr, "")
        return json.loads(child.stdout)

    def on_disk(self):
        return {file.name: (file.read_bytes(), file.stat().st_mtime_ns) for file in self.area.iterdir()}

    def bootstrap(self, execution):
        prepare_bootstrap(self.files, execution=execution)
        initial = self.invoke("init", "--bundle", self.files / "bundle.json")
        draft = self.files / "ready.json"
        preview = self.invoke("preview", "--draft", draft)
        config = self.invoke("confirm", "--draft", draft, "--pin", initial["pin"],
                             "--preview-digest", preview["preview_digest"], "--operation-id", "si1-config",
                             "--actor", "合成配置操作者")
        return initial, config, self.invoke("show")

    def reviewed_change(self, prior, previous_task, operation, resistance):
        prior_files = self.on_disk()
        exported = self.invoke("show", "--pin", prior["pin"], "--include-logical")
        self.assertEqual(self.on_disk(), prior_files)
        shown = self.root / (operation + "-before.json")
        _write(shown, exported)
        area = self.root / operation
        plan_source, template = prepare_review(previous_task, shown, area, operation=operation,
                                               resistance=resistance)
        task, target = area / "task.json", area / "target.json"
        rebound = self.invoke("replace-task", "--pin", prior["pin"], "--task", task)
        self.assertEqual(rebound, {"state": "REBOUND"})
        parent = self.invoke("show")
        self.assertEqual((parent["revision"], parent["generation"], parent["events"]),
                         (prior["revision"], prior["generation"] + 1, prior["events"]))
        self.assertNotEqual(parent["pin"], prior["pin"])
        self.assertEqual(parent["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(parent["verification_plan"]["status"], "UNKNOWN")
        self.assertIsNone(parent["verification_plan"]["auto_candidates"])

        after_rebind = self.on_disk()
        self.assertEqual(self.invoke("replace-task", "--pin", prior["pin"], "--task", task, code=2)["status"],
                         "ERROR")
        approval = area / "approval.json"
        prepare_approval(template, parent["pin"], approval)
        bad = area / "missing-original.json"
        missing = _read(approval)
        missing["evidence"]["sha256"] = "0" * 64
        _write(bad, missing)
        stale = area / "stale-approval.json"
        prepare_approval(template, prior["pin"], stale)
        for envelope, pin in ((stale, prior["pin"]), (bad, parent["pin"]), (approval, prior["pin"])):
            rejected = self.invoke("commit-logical", "--pin", pin, "--target", target, "--approval", envelope, code=2)
            self.assertEqual(rejected["status"], "ERROR")
        self.assertEqual(self.on_disk(), after_rebind)

        commit = self.invoke("commit-logical", "--pin", parent["pin"], "--target", target, "--approval", approval)
        self.assertEqual(commit["state"], "COMMITTED")
        self.assertEqual(set(commit["event"]["changed_ids"]), set(ALLOWED))
        self.assertIn(CASE, commit["impact"]["observe_ids"])
        self.assertEqual(commit["event"]["parent_event_id"], prior["events"][-1]["event_id"])
        self.assertEqual(commit["event"]["parent_revision"], prior["revision"])
        self.assertEqual(commit["event"]["operation_id"], operation)
        published = self.on_disk()
        self.assertEqual(set(published), set(prior_files))
        self.assertEqual(published[self.anchor.name], prior_files[self.anchor.name])
        self.assertEqual(self.invoke("commit-logical", "--pin", parent["pin"], "--target", target,
                                     "--approval", approval), commit)
        self.assertEqual(self.on_disk(), published)

        cold = self.invoke("show")
        self.assertEqual(self.on_disk(), published)
        self.assertEqual(cold["generation"], parent["generation"] + 1)
        self.assertEqual(cold["events"], prior["events"] + [commit["event"]])
        self.assertEqual(cold["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(cold["last_confirmation"], prior["last_confirmation"])
        self.assertEqual(cold["configuration"], prior["configuration"])
        readback = self.invoke("show", "--pin", cold["pin"], "--include-logical")
        self.assertEqual(readback["logical"], _read(target))
        self.assertEqual(readback["logical"]["title"], exported["logical"]["title"])
        plan = cold["verification_plan"]
        self.assertEqual(plan["status"], "PLANNED", plan)
        self.assertEqual(plan["source"], plan_source | {"locator": ""})
        self.assertEqual((plan["binding"]["revision"], plan["binding"]["generation"]),
                         (commit["event"]["revision"], cold["generation"]))
        self.assertEqual((plan["binding"]["confirmation_event"], plan["binding"]["plan_registered_generation"]),
                         (cold["last_confirmation"]["event"]["event_id"], parent["generation"]))
        self.assertEqual(plan["effects"], dict(jobs=0, calls=0, reservations=0, spend_micros=0))
        self.assertFalse(plan["authorizes_dispatch"])
        return cold, task, plan

    def test_real_cli_si1_then_two_reviewed_changes_with_new_plans_on_same_workspace(self):
        initial, config, confirmed = self.bootstrap("AUTO")
        self.assertEqual(confirmed["events"], [config["event"]])
        self.assertEqual(self.invoke("show", "--include-logical", code=2)["status"], "ERROR")
        self.assertEqual(self.invoke("show", "--pin", initial["pin"], "--include-logical", code=2)["status"], "ERROR")
        first, task, first_plan = self.reviewed_change(confirmed, self.files / "task.json", "change-1", 65)
        second, _, second_plan = self.reviewed_change(first, task, "change-2", 90)
        self.assertEqual((first["generation"], second["generation"]), (4, 6))
        (a,), (b,) = first_plan["auto_candidates"], second_plan["auto_candidates"]
        self.assertEqual((a["check_id"], b["check_id"], a["roots"], b["roots"]),
                         (VALIDATOR, VALIDATOR, [CASE], [CASE]))
        self.assertNotEqual(a["input_hash"], b["input_hash"])
        self.assertEqual(second_plan["gate"], "BLOCKED")
        self.assertEqual([row["target"]["check_id"] for row in second_plan["manual_pending"]], ["timing"])

    def test_same_logical_commit_leaves_optional_disabled_rule_without_candidates(self):
        _, _, confirmed = self.bootstrap("DISABLED")
        _, _, plan = self.reviewed_change(confirmed, self.files / "task.json", "disabled-branch", 65)
        self.assertEqual(plan["auto_candidates"], [])
        self.assertEqual([(row["target"]["check_id"], row["reason"]) for row in plan["exclusions"]],
                         [(VALIDATOR, "disabled")])

    def test_incomplete_model_diagnostics_belong_to_the_refused_target_only(self):
        _, _, head = self.bootstrap("AUTO")
        shown = self.invoke("show", "--pin", head["pin"], "--include-logical")
        before = decode(LogicalDesign, shown["logical"])
        task = decode(TaskPackage, _read(self.files / "task.json"))
        for state in ("withdrawn", "missing"):
            revision = "request-" + state
            models = tuple(replace(model, state=state) if model.id == "r" else model
                           for model in before.models if not (model.id == "r" and state == "missing"))
            target = replace(before, revision=revision, models=models,
                             stackup=replace(before.stackup, scope=replace(before.stackup.scope,
                                                                         revision=revision)))
            task = replace(task, generation=head["generation"] + 1, rules=(("logical", "model/r"),))
            decision = dict(operation_id=revision, requirement_id=task.requirements[0][0],
                            rationale="核验负载模型可用性", whitelist=("model/r",))
            source, text = _registered("review:" + revision, task.generation,
                                       review_text(task, before, target, **decision))
            task = replace(task, sources=task.sources + ((source, text),))
            _write(self.files / "task.json", encode(task))
            self.invoke("replace-task", "--pin", head["pin"], "--task", self.files / "task.json")
            head = self.invoke("show")
            approval = Approval(pin=head["pin"], target=input_digest(target), evidence=source, **decision)
            _write(self.files / "approval.json", encode(approval))
            _write(self.files / "target.json", encode(target))
            original = self.on_disk()
            error = self.invoke("commit-logical", "--pin", head["pin"], "--target", self.files / "target.json",
                                "--approval", self.files / "approval.json", code=2)
            self.assertEqual(error["status"], "ERROR")
            self.assertEqual(error["input_revision"], revision)
            self.assertEqual(error["model_gaps"], [{"object_id": "model/r", "state": state}])
            self.assertEqual(self.invoke("show"), head)
            self.assertEqual(head["revision"], before.revision)
            self.assertEqual(head["events"], shown["events"])
            self.assertEqual(self.on_disk(), original)
