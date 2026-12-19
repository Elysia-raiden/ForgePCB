"""D2 title-authoring fixture on top of the shared C04 real CLI fixture."""

from dataclasses import replace
from hashlib import sha256
import json
import os
import subprocess
import sys
from unittest.mock import patch

from forgepcb.event_inputs import LogicalDesign
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, encode, input_digest, review_text

import circuit_cli_fixture as c04
from circuit_cli_fixture import read_json, write_input, _canonical
from test_configuration_cli import ROOT
from test_logical_cli import VALIDATOR, prepare_approval


class CircuitTitleFixture(c04.CircuitCliFixture):
    def configure(self, execution="AUTO", *, allow_title=False, **options):
        if not allow_title:
            return super().configure(execution, **options)
        original_bundle = c04.prepare_rc_bundle

        def author_title_authority(folder, *, execution):
            models = original_bundle(folder, execution=execution)
            bundle = folder / "bundle.json"
            document = read_json(bundle)
            locks = document["task"]["locks"]
            title_locks = [row for row in locks if row[:2] == ["logical", "title"]]
            self.test.assertEqual(len(title_locks), 1)
            document["task"]["locks"] = [row for row in locks if row not in title_locks]
            write_input(bundle, document)
            write_input(folder / "task.json", document["task"])
            return models

        # Change independent fixture authority before SI1, never the live project.
        with patch.object(c04, "prepare_rc_bundle", side_effect=author_title_authority):
            return super().configure(execution, **options)

    def invoke(self, *args, code=0):
        if not isinstance(code, tuple):
            return super().invoke(*args, code=code)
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
        # Re-register just the generation/revision binding of the independent
        # catalog. Its rules and scope must survive a presentation-only edit.
        plan.update(revision=revision, generation=generation + 1)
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
