"""SI2a: the real rule inputs for a current, on-disk logical circuit case."""
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest

from forgepcb import rule_inputs, rules
from forgepcb.circuit_evidence import CHECK_ID, VERSION
from forgepcb.configuration_workflow import evaluate
from forgepcb.events import EventLog
from forgepcb.transaction_inputs import review_text
from forgepcb.transactions import Approval, Workspace, input_digest
from forgepcb.verification_queue import from_activation
from test_workspace_configuration import _fixture, _source


CASE = "case/test/dc"
CIRCUIT = rules.Rule("circuit", "1", "synthetic circuit requirement",
                     rules.Selector(roles=("circuit_case",)), ("run",), "logical",
                     "voltage", "mV", rules.Interval(1, 20), CHECK_ID, VERSION)
CHANNEL = rules.Rule("channel", "1", "pre-existing wildcard", rules.Selector(), ("run",), "logical",
                      "impedance", "count", rules.Interval(12, 15), "legacy.channel", "v1")


def _activation(plan, rule=CIRCUIT):
    row, = [row for row in plan["activations"] if row["rule_id"] == rule.rule_id]
    return row


class CircuitRuleProjectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "demo.sqlite"
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)
        self.task, self.logical, self.draft = _fixture()
        self.workspace = Workspace.create(self.connection, self.task, logical=self.logical)

    def _prepare_commit(self, operation, change, whitelist):
        state = self.workspace.recover()
        parent = state["inputs"]["logical"]
        revision = f"revision-{operation}"
        target = change(replace(parent, revision=revision,
                                stackup=replace(parent.stackup, scope=replace(parent.stackup.scope,
                                                                              revision=revision))))
        task = state["task"]
        task = replace(task, generation=task.generation + 1,
                       rules=tuple(sorted(set(task.rules) | {("logical", key) for key in whitelist})))
        decision = review_text(task, parent, target, operation_id=operation, requirement_id="D1",
                               rationale="review exact synthetic change", whitelist=whitelist)
        evidence = _source("review-" + operation, decision)
        self.workspace.replace_task(replace(task, sources=task.sources + (evidence,)), expected=state["pin"])
        current = self.workspace.recover()
        approval = Approval(current["pin"], input_digest(target), operation, "D1",
                            "review exact synthetic change", evidence[0], whitelist)
        return target, approval

    def _commit(self, operation, change, whitelist):
        target, approval = self._prepare_commit(operation, change, whitelist)
        self.workspace.commit_logical(target, approval)
        return self.workspace.recover()["pin"]

    def _read_compiled(self, pin):
        with closing(sqlite3.connect(self.path)) as new_connection:
            state = Workspace(new_connection, self.workspace.origin).recover(expected=pin)
        log = EventLog.loads(state["event_log"], expected=state["checkpoint"])
        prior, current = (v["inputs"]["logical"] for v in state["versions"][-2:])
        catalog = (CIRCUIT, CHANNEL)
        candidate = rule_inputs.precheck(current, catalog)
        increment = rule_inputs.committed(log, log.events[-1], prior, current, catalog)
        full = rule_inputs.stage_full(current, catalog, incremental=increment)
        self.assertEqual(full["drift"], [])
        self.assertEqual(candidate["activations"], increment["activations"])
        self.assertEqual(candidate["activations"], full["activations"])
        return state, _activation(candidate), increment, full

    def test_committed_parameter_and_model_recompile_but_title_does_not(self):
        initial = self.workspace.recover()
        draft_preview = evaluate(initial["task"], initial["inputs"]["logical"], self.draft)
        self.workspace.confirm_configuration(self.draft, pin=initial["pin"], operation_id="config",
                                             actor="operator", preview_digest=draft_preview["preview_digest"])
        before = self.workspace.recover()
        initial_plan = rule_inputs.precheck(before["inputs"]["logical"], (CIRCUIT, CHANNEL))
        original = _activation(initial_plan)
        self.assertEqual((original["object_id"], original["fragment_id"], original["execution"]),
                         (CASE, "case", "READY"))
        self.assertEqual((original["check_id"], original["validator_version"]), (CHECK_ID, VERSION))
        self.assertEqual(original["required_inputs"], ())
        request = from_activation(before["inputs"]["logical"].snapshot(), before["task"].generation,
                                  initial_plan, original, owner="test", priority=1, budget_micros=0,
                                  estimate_micros=0)
        self.assertEqual(request.binding.roots, (CASE,))

        def change_load(design):
            circuit, = design.circuits
            parts = tuple(replace(part, value=60) if part.id == "load" else part for part in circuit.parts)
            return replace(design, circuits=(replace(circuit, parts=parts),))

        changed = self._commit("load", change_load, ("circuit/test", "part/test/load", "drawing"))
        _, new, delta, full = self._read_compiled(changed)
        self.assertEqual(new["scope"], original["scope"])
        self.assertNotEqual(new["input_hash"], original["input_hash"])
        self.assertIn(CASE, delta["observe_ids"])
        self.assertEqual(delta["invalidated"], [original])
        self.assertEqual(delta["reconsider"], [new])
        self.assertIn((CASE, "missing_receipt"), {(g["object_id"], g["reason"]) for g in full["gaps"]})

        def change_model(design):
            models = tuple(replace(model, maximum=model.maximum + 5) if model.id == "r" else model
                           for model in design.models)
            return replace(design, models=models)

        changed = self._commit("model", change_model, ("model/r",))
        _, model, delta, _ = self._read_compiled(changed)
        self.assertEqual(delta["changed_ids"], ("model/r",))
        self.assertTrue({CASE, "circuit/test", "part/test/load"} <= set(delta["observe_ids"]))
        self.assertEqual(model["scope"], new["scope"])
        self.assertNotEqual(model["input_hash"], new["input_hash"])
        self.assertEqual(delta["invalidated"], [new])

        changed = self._commit("title", lambda design: replace(design, title="Caption only"), ("title",))
        saved, caption, delta, _ = self._read_compiled(changed)
        self.assertEqual(saved["inputs"]["logical"].configuration, before["inputs"]["logical"].configuration)
        self.assertEqual(delta["observe_ids"], ("drawing", "title"))
        self.assertEqual(caption, model)
        self.assertEqual((delta["reconsider"], delta["invalidated"]), ([], []))

    def test_case_mode_and_validator_partition_preserve_old_channel_wildcard(self):
        run, = self.logical.cases
        sleep = replace(run, id="standby", mode="sleep")
        design = replace(self.logical, cases=(run, sleep))
        default = rule_inputs.project(design)
        old = rule_inputs.project(design, rules=(CHANNEL,))
        self.assertEqual(default, old)
        self.assertEqual([item.object_id for item in old.subjects], ["channel/link"])
        legacy = _activation(rule_inputs.precheck(design, (CHANNEL,)), CHANNEL)
        broad_circuit = replace(CIRCUIT, selector=rules.Selector())
        view = rule_inputs.project(design, rules=(broad_circuit, CHANNEL))
        self.assertEqual([(item.object_id, item.role) for item in view.subjects],
                         [(CASE, "circuit_case"), ("channel/link", "channel")])
        mixed = rules.precheck(view, (broad_circuit, CHANNEL))
        self.assertEqual(_activation(mixed, CHANNEL), legacy)
        self.assertEqual(_activation(mixed)["object_id"], CASE)
        wrong_mode = replace(CIRCUIT, modes=("sleep",))
        wrong_case = replace(CIRCUIT, selector=rules.Selector(objects=("case/test/standby",)))
        for rule, reason in ((wrong_mode, "outside_mode"), (wrong_case, "no_match")):
            with self.subTest(reason=reason):
                row = _activation(rule_inputs.precheck(design, (rule,)))
                self.assertEqual(row["applicability"], "NOT_APPLICABLE")
                self.assertEqual(row["reason"], reason)

    def test_committed_case_moved_outside_current_mode_withdraws_the_old_scope(self):
        old = _activation(rule_inputs.precheck(self.logical, (CIRCUIT,)))
        pin = self._commit("mode", lambda design: replace(
            design, cases=(replace(design.cases[0], mode="sleep"),)), (CASE,))
        _, current, increment, full = self._read_compiled(pin)
        self.assertEqual(increment["changed_ids"], (CASE,))
        self.assertEqual(increment["withdrawn"], [old])
        self.assertEqual(increment["invalidated"], [old])
        self.assertEqual(increment["reconsider"], [])
        self.assertEqual(current["applicability"], "NOT_APPLICABLE")
        self.assertEqual(current["reason"], "no_match")
        self.assertEqual(full["gate"], "BLOCKED")

    def test_missing_withdrawn_or_out_of_mode_model_waits_without_disk_bypass(self):
        source, load = self.logical.models
        examples = (((source,), "input:model/r"),
                    ((source, replace(load, state="withdrawn")), "input:model/r"),
                    ((source, replace(load, modes=("sleep",))), "model_outside_mode:r"))
        for models, gap in examples:
            with self.subTest(gap=gap, models=models):
                design = replace(self.logical, models=models)
                precheck = rule_inputs.precheck(design, (CIRCUIT,))
                row = _activation(precheck)
                self.assertEqual((precheck["status"], row["applicability"], row["execution"]),
                                 ("UNKNOWN", "APPLICABLE", "WAITING"))
                self.assertEqual(row["object_id"], CASE)
                self.assertIn(gap, row["missing"])
                self.assertIsNone(row["input_hash"])
                full = rule_inputs.stage_full(design, (CIRCUIT,))
                self.assertEqual(full["gate"], "BLOCKED")
                self.assertEqual(full["gaps"][0]["reason"], "waiting_for_inputs")

        target, approval = self._prepare_commit("remove-model", lambda design: replace(design, models=(source,)),
                                                ("model/r",))
        before = self.workspace.recover()
        self.assertFalse(target.snapshot().complete)
        with self.assertRaisesRegex(ValueError, "有效输入不完整"):
            self.workspace.commit_logical(target, approval)
        self.assertEqual(self.workspace.recover(), before)
