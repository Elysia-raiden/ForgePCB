"""Synthetic one-Workspace integration fixture; real solver, admissions and cold CLI."""

from collections import Counter
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns
from unittest import TestCase, skipUnless

from forgepcb import check_plan, circuit_finding_issuer as issuer, rule_inputs, rules, timing_obligation as timing
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_runtime import LocalCircuitRuntime
from forgepcb.circuit_session import load_local
from forgepcb.configuration_verification import PLAN_REFERENCE
from forgepcb.context_ledger import Ledger
from forgepcb.events import EventLog
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding, RoleCoverage, Usage
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from forgepcb.transactions import Workspace
from circuit_cli_fixture import CircuitCliFixture, SECOND_CASE, _add_second_case, read_json, write_input
from test_a03_timing_link import _document
import test_circuit_cli as rc
from test_circuit_execution import prepare_rc_bundle
from test_configuration_cli import POLICY
from test_logical_cli import CASE, VALIDATOR, prepare_review
import test_timing_obligation_workspace as reviewed


def wire(path, original):
    path.write_bytes(canonical(original).encode("utf-8"))
    return path


def scope(case):
    return "rules:" + digest(["early-circuit-plan", "logical", "run", case, "case"])


def archived_result(doc):
    result = CheckResult(**(doc | dict(findings=tuple(Finding(**row) for row in doc["findings"]),
                                       usage=Usage(**doc["usage"]),
                                       role_coverage=None if doc["role_coverage"] is None else
                                       RoleCoverage(**doc["role_coverage"]))))
    if canonical(asdict(result)) != canonical(doc):
        raise ValueError("noncanonical archived receipt")
    return result


class MixedFixture(CircuitCliFixture):
    """Authors configuration/anchors separately, before the observed solve/read."""

    frontier_cli_args = ()
    latest_capture = None

    def config(self, action, *args, code=0):
        if action == "commit-logical" and self.frontier_cli_args:
            reply = super().config(action, *args, *self.frontier_cli_args, code=code)
            self.latest_capture = reply.get("frontier_capture")
            return reply
        return super().config(action, *args, code=code)

    def bootstrap(self):
        self.models = prepare_rc_bundle(self.inputs, execution="AUTO")
        self.task = self.inputs / "task.json"
        bundle_path = self.inputs / "bundle.json"
        _add_second_case(bundle_path)
        bundle = read_json(bundle_path)
        basis, = [row for row in bundle["task"]["sources"] if row[0]["reference"] == POLICY]
        policy = json.loads(basis[1])
        policy["checks"] = {VALIDATOR: dict(required=True, default="AUTO"),
                            timing.CHECK_ID: dict(required=True, default="MANUAL")}
        source, text = reviewed._original(POLICY, "a03-mixed-policy", canonical(policy))
        bundle["task"]["locks"] = [row for row in bundle["task"]["locks"] if row[:2] != ["logical", "title"]]
        bundle["task"]["sources"].remove(basis)
        bundle["task"]["sources"].append((asdict(source), text))
        wire(bundle_path, bundle)
        wire(self.task, bundle["task"])
        draft_path = self.inputs / "ready.json"
        draft = read_json(draft_path)
        draft["checks"] = {VALIDATOR: "AUTO", timing.CHECK_ID: "MANUAL"}
        wire(draft_path, draft)
        initial = self.config("init", "--bundle", bundle_path)
        preview = self.config("preview", "--draft", draft_path)
        saved = self.config("confirm", "--pin", initial["pin"], "--draft", draft_path,
                            "--preview-digest", preview["preview_digest"], "--operation-id", "mixed-config",
                            "--actor", "independent-synthetic-config")
        self.test.assertEqual(saved["state"], "COMMITTED")
        raw = reviewed.ORIGINALS.read_bytes()
        self.test.assertEqual(sha256(raw).hexdigest(), reviewed.ORIGINALS_SHA256)
        self.manual = json.loads(raw)
        self.controls = self.root / "independent-retention"
        self.reports = self.root / "presented-evidence"
        self.controls.mkdir()
        self.reports.mkdir()
        self.cut_started = {}
        return self.config("show")

    def declare(self, package, target, *, plan, selected, profile):
        """A fixture-side authority: derives pins from authored facts, never report output."""
        requirement, text = reviewed._original("a03:mixed-requirement", "1", reviewed._requirement_text(self.manual))
        source_locator = f"requirement:{requirement.reference}@{requirement.revision}:requirement_original:{requirement.sha256}"
        early, = [row for row in plan["rules"] if row["validator"] == VALIDATOR]
        early = early | dict(hard=True, interval=dict(lower=1500, upper=None),
                             selector=early["selector"] | dict(objects=[selected]))
        manual = rules.Rule(self.manual["rule_id"], "1", source_locator,
                            rules.Selector(objects=(self.manual["object_id"],)), ("run",), "logical",
                            timing.METRIC, "us", rules.Interval(500, None), timing.CHECK_ID, timing.CHECKER_VERSION)
        catalog = tuple(sorted((decode(rules.Rule, json.loads(canonical(early))), manual),
                               key=lambda rule: rule.rule_id))
        compiled = rule_inputs.precheck(target, catalog)
        row, = [item for item in compiled["activations"] if item["check_id"] == timing.CHECK_ID]
        target_key = check_plan.activation_key(compiled, row, generation=plan["generation"])
        prepared, originals_digest = reviewed._prepare_evidence(self.manual, target, target_key, profile, requirement)
        alternate, _ = reviewed._prepare_evidence(self.manual, target, target_key, "300", requirement)
        plan |= dict(rules=list(map(asdict, catalog)), catalog_sha256=compiled["catalog_hash"],
                     execution={VALIDATOR: plan["execution"][VALIDATOR], timing.CHECK_ID: plan["execution"][VALIDATOR]})
        plan_source, plan_text = reviewed._original(PLAN_REFERENCE, package.generation, canonical(plan))
        anchor_doc = dict(format=timing.ANCHOR_FORMAT, project_id=target.project_id, revision=target.revision,
                          domain="logical", target=asdict(target_key), plan_source=asdict(plan_source),
                          originals_sha256=originals_digest, work_limit=100)
        anchor, anchor_text = reviewed._original(timing.ANCHOR_REFERENCE, package.generation, canonical(anchor_doc))
        sources = tuple((source, contents) for source, contents in package.sources if source.reference not in
                        (PLAN_REFERENCE, timing.ANCHOR_REFERENCE, requirement.reference))
        sources = tuple(pair for pair in sources if not pair[0].reference.startswith("a02:trace:"))
        package = replace(package, sources=sources + ((requirement, text), (plan_source, plan_text), (anchor, anchor_text))
                          + reviewed._registered_capture_sources(self.manual, profile))
        name = f"generation-{plan['generation']}"
        authority = wire(self.controls / (name + "-timing-source.json"), asdict(anchor))
        evidence = wire(self.reports / (name + "-timing.json"), _document(prepared))
        other = wire(self.reports / (name + "-alternate.json"), _document(alternate))
        return package, catalog, (authority, evidence, other)

    def edit_with_timing(self, prior, label, resistance, profile):
        exported = wire(self.root / (label + "-before.json"),
                        self.config("show", "--pin", prior["pin"], "--include-logical"))
        folder = self.root / label
        _, template = prepare_review(self.task, exported, folder, operation=label, resistance=resistance)
        from forgepcb.event_inputs import LogicalDesign
        package = decode(TaskPackage, read_json(folder / "task.json"))
        target = decode(LogicalDesign, read_json(folder / "target.json"))
        plan, = [json.loads(text) for source, text in package.sources if source.reference == PLAN_REFERENCE]
        package, catalog, timing_files = self.declare(package, target, plan=plan, selected=CASE, profile=profile)
        write_input(folder / "task.json", encode(package))
        before_register = monotonic_ns()
        head = self._replace_and_commit(prior, label, exported, folder, template, required_mv=1500)
        # The isolated fixture observer records its own synthetic chronology at
        # the operation boundaries, before any later audit result exists.
        self.cut_started[prior["generation"] + 1] = before_register
        self.cut_started[head["generation"]] = monotonic_ns()
        (candidate,) = head["verification_plan"]["auto_candidates"]
        (obligation,) = head["verification_plan"]["manual_pending"]
        self.test.assertEqual((candidate["check_id"], candidate["scope"], obligation["target"]["check_id"],
                               obligation["hard"]), (VALIDATOR, scope(CASE), timing.CHECK_ID, True))
        return head, catalog, timing_files

    def shift_case(self, prior):
        from forgepcb.event_inputs import LogicalDesign
        current = self.config("show", "--pin", prior["pin"], "--include-logical")
        logical = decode(LogicalDesign, current["logical"])
        old = decode(TaskPackage, read_json(self.task))
        package = replace(old, generation=prior["generation"] + 1)
        plan, = [json.loads(text) for source, text in old.sources if source.reference == PLAN_REFERENCE]
        package, catalog, timing_files = self.declare(package, logical,
            plan=plan | dict(generation=package.generation), selected=SECOND_CASE, profile="500")
        package_file = wire(self.root / "publish-other-case.json", encode(package))
        self.test.assertEqual(self.config("replace-task", "--pin", prior["pin"], "--task", package_file),
                              {"state": "REBOUND"})
        live = self.config("show", "--include-logical", "--pin",
                           self.config("show")["pin"])
        (new,) = live["verification_plan"]["auto_candidates"]
        self.test.assertEqual((live["revision"], live["events"], live["logical"]), (
            prior["revision"], current["events"], current["logical"]))
        self.test.assertEqual((new["check_id"], new["scope"]), (VALIDATOR, scope(SECOND_CASE)))
        return live, catalog, timing_files
