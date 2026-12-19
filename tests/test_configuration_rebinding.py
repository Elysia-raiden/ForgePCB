"""SI2a: persisted confirmation, approved logical revision and independent planning original."""

from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import circuit_evidence, rules
from forgepcb.configuration_verification import PLAN_FORMAT, PLAN_REFERENCE, read_plan
from forgepcb.configuration_workflow import evaluate
from forgepcb.event_inputs import LogicalDesign
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, input_digest, review_text
from forgepcb.transactions import Workspace

from test_configuration_cli import ROOT, prepare_fixture


def original(reference, revision, text):
    return Source(reference, revision, sha256(text.encode("utf-8")).hexdigest()), text


class ConfigurationRebindingTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        inputs = root / "inputs"
        old_policy, self.library = prepare_fixture(inputs)
        bundle = json.loads((inputs / "bundle.json").read_text(encoding="utf-8"))
        task = decode(TaskPackage, bundle["task"])
        self.logical = decode(LogicalDesign, bundle["logical"])
        policy = json.loads(dict(task.sources)[old_policy])
        policy["checks"][circuit_evidence.CHECK_ID] = policy["checks"].pop("spice")
        self.policy, text = original(old_policy.reference, "si2a-policy", canonical(policy))
        sources = tuple(row for row in task.sources if row[0] != old_policy) + ((self.policy, text),)
        self.whitelist = ("circuit/test", "drawing", "part/test/load")
        task = replace(task, sources=sources, rules=task.rules + tuple(("logical", k) for k in self.whitelist))
        self.draft = json.loads((inputs / "ready.json").read_text(encoding="utf-8"))
        self.draft["checks"] = {circuit_evidence.CHECK_ID: "AUTO"}
        self.draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C2", "I2C1"]
        self.draft["locks"] = {"sensor": "I2C1", "console": "USART2"}

        self.open_workspace(root / "workspace", task)

    def open_workspace(self, area, task):
        area.mkdir()
        self.db, self.anchor = area / "project.sqlite", area / "origin.txt"
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        self.ws = Workspace.create(db, task, logical=self.logical)
        self.anchor.write_text(self.ws.origin + "\n", encoding="ascii")
        self.state = self.ws.recover()

    def confirm(self, *, draft=None, op="confirm"):
        draft = self.draft if draft is None else draft
        state = self.ws.recover()
        preview = evaluate(state["task"], state["inputs"]["logical"], draft)
        self.assertEqual(preview["status"], "READY")
        return self.ws.confirm_configuration(draft, pin=state["pin"], operation_id=op, actor="fixture",
                                             preview_digest=preview["preview_digest"])

    def change_value(self):
        state = self.ws.recover()
        before = state["inputs"]["logical"]
        circuit, = before.circuits
        parts = tuple(replace(part, value=82) if part.id == "load" else part for part in circuit.parts)
        revision = "reviewed-82-ohm"
        stackup = replace(before.stackup, scope=replace(before.stackup.scope, revision=revision))
        target = replace(before, revision=revision, stackup=stackup, circuits=(replace(circuit, parts=parts),))
        next_task = replace(state["task"], generation=state["task"].generation + 1)
        op, requirement, why = "change-load", "configuration", "Independently scoped load change"
        decision = review_text(next_task, before, target, operation_id=op, requirement_id=requirement,
                               rationale=why, whitelist=self.whitelist)
        source, text = original("fixture:change-load-approval", "1", decision)
        next_task = replace(next_task, sources=next_task.sources + ((source, text),))
        self.ws.replace_task(next_task, expected=state["pin"])
        parent = self.ws.recover()
        approval = Approval(parent["pin"], input_digest(target), op, requirement, why, source, self.whitelist)
        committed = self.ws.commit_logical(target, approval)
        self.assertEqual(set(committed["impact"]["changed_ids"]), set(self.whitelist))
        return self.ws.recover()

    def initial_original(self, generation=2, validator_version=circuit_evidence.VERSION):
        catalog = [asdict(rule) for rule in (
            rules.Rule("a-sim", "independent:1", "fixture:si2a", rules.Selector(roles=("circuit_case",),
                       objects=("case/test/dc",)), ("run",), "logical", "rise_time", "us",
                       rules.Interval(None, 500), circuit_evidence.CHECK_ID, validator_version,
                       hard=False),
            rules.Rule("b-timing", "independent:1", "fixture:si2a", rules.Selector(objects=("channel/link",)),
                       ("run",), "logical", "width", "nm", rules.Interval(170, None), "timing", "validator:1",
                       required_inputs=("stackup",), hard=True))]
        return dict(format=PLAN_FORMAT, project_id="demo", domain="logical", mode="run",
                    generation=generation, policy=asdict(self.policy),
                    catalog_sha256=digest([catalog, []]), rules=catalog,
                    execution={check: dict(owner="fixture:planning-only", priority=1,
                                           budget_micros=11, estimate_micros=7)
                               for check in (circuit_evidence.CHECK_ID, "timing")},
                    budget=dict(max_calls=1, max_cost_micros=9))

    def planning_original(self, state, *, generation=None, **overrides):
        confirmation = state["configuration_confirmation"]
        generation = state["task"].generation + 1 if generation is None else generation
        return self.initial_original(generation) | dict(
            revision=state["inputs"]["logical"].revision,
            confirmation_event=confirmation["event"]["event_id"],
            configuration_sha256=digest(confirmation["configuration"]), library=asdict(self.library),
            locks={"console": "USART2", "sensor": "I2C1"}) | overrides

    def register(self, document, *, modify_sources=lambda rows: rows, plan_revision=None):
        state = self.ws.recover()
        task = state["task"]
        generation = task.generation + 1
        pin, text = original(PLAN_REFERENCE, plan_revision or f"independent-{generation}", canonical(document))
        task = replace(task, generation=generation, sources=tuple(modify_sources(task.sources)) + ((pin, text),))
        self.ws.replace_task(task, expected=state["pin"])
        return pin

    def cold(self):
        before = [(path.read_bytes(), path.stat().st_mtime_ns) for path in (self.db, self.anchor)]
        child = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", "show",
                                "--db", str(self.db), "--origin", str(self.anchor)],
                               cwd=ROOT, check=True, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(before, [(path.read_bytes(), path.stat().st_mtime_ns) for path in (self.db, self.anchor)])
        return json.loads(child.stdout)

    def test_current_independent_plan_consumes_revised_case_without_changing_confirmation(self):
        saved = self.confirm()
        self.register(self.planning_original(self.ws.recover()))
        before = self.cold()["verification_plan"]
        self.assertEqual(before["status"], "PLANNED", before)
        previous, = before["auto_candidates"]
        changed = self.change_value()
        stale = self.cold()["verification_plan"]
        self.assertEqual((stale["status"], stale["reason"]), ("UNKNOWN", "planning_scope_mismatch"))
        pin = self.register(self.planning_original(changed),
                            modify_sources=lambda rows: (r for r in rows if r[0].reference != PLAN_REFERENCE))
        shown = self.cold()
        self.assertEqual(shown["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(shown["last_confirmation"], saved)
        self.assertEqual([event["operation_id"] for event in shown["events"]], ["confirm", "change-load"])
        plan = shown["verification_plan"]
        self.assertEqual(plan["status"], "PLANNED", plan)
        self.assertEqual(plan["source"], asdict(pin) | {"locator": ""})
        self.assertEqual((plan["binding"]["revision"], plan["binding"]["generation"]), ("reviewed-82-ohm", 6))
        self.assertEqual(plan["binding"]["confirmation_event"], saved["event"]["event_id"])
        self.assertEqual(plan["binding"]["lock_confirmation_events"],
                         {"console": saved["event"]["event_id"], "sensor": saved["event"]["event_id"]})
        for port, instance in self.draft["locks"].items():
            actual = shown["configuration"]["locks"][port]
            self.assertEqual(actual, dict(instance=instance, source=dict(
                reference="forgepcb.configuration-lock-intent", revision="1", sha256=digest(self.draft),
                locator=f"/locks/{port}")))
        self.assertEqual(plan["gate"], "BLOCKED")
        self.assertEqual([item["target"]["check_id"] for item in plan["manual_pending"]], ["timing"])
        candidate, = plan["auto_candidates"]
        self.assertEqual((candidate["check_id"], candidate["roots"]), (circuit_evidence.CHECK_ID, ["case/test/dc"]))
        self.assertEqual(previous["roots"], candidate["roots"])
        self.assertNotEqual(previous["input_hash"], candidate["input_hash"])
        self.assertEqual(plan["candidate_budget"]["candidate_calls"], 1)
        self.assertEqual(plan["effects"], dict(jobs=0, calls=0, reservations=0, spend_micros=0))
        self.assertFalse(plan["authorizes_dispatch"])
        self.assertFalse(plan["authorizes_engineering_release"])

    def test_no_configuration_and_later_missing_source_are_not_default_activation(self):
        self.assertEqual(read_plan(self.state)["reason"], "configuration_not_confirmed")
        self.confirm()
        self.change_value()
        plan = self.cold()["verification_plan"]
        self.assertEqual(plan["reason"], "planning_source_missing")
        self.assertIsNone(plan["auto_candidates"])

    def test_first_confirmation_checks_the_circuit_validator_version(self):
        base = self.state["task"]
        parent = self.db.parent.parent
        for label, version in (("supported", circuit_evidence.VERSION), ("unknown", "r09a:unknown")):
            with self.subTest(version=version):
                doc = self.initial_original(validator_version=version)
                plan_source = original(PLAN_REFERENCE, "first-" + label, canonical(doc))
                self.open_workspace(parent / label, replace(base, sources=base.sources + (plan_source,)))
                self.confirm()
                shown = self.cold()
                plan = shown["verification_plan"]
                self.assertEqual((shown["configuration_status"], shown["generation"]), ("CONFIRMED_CURRENT", 2))
                if label == "unknown":
                    self.assertEqual((plan["status"], plan["reason"], plan["auto_candidates"]),
                                     ("UNKNOWN", "planning_validator_version_mismatch", None))
                else:
                    self.assertEqual((plan["status"], plan["gate"]), ("PLANNED", "BLOCKED"))
                    candidate, = plan["auto_candidates"]
                    self.assertEqual((candidate["check_id"], candidate["roots"]),
                                     (circuit_evidence.CHECK_ID, ["case/test/dc"]))

    def test_wrong_generation_scope_and_continuity_cannot_make_candidates(self):
        self.confirm()
        changed = self.change_value()
        base = self.planning_original(changed)
        obsolete = deepcopy(base["rules"])
        obsolete[0]["validator_version"] = "r09a:obsolete"
        for label, override, reason in (
            ("generation", {"generation": 2}, "scope_mismatch"), ("revision", {"revision": "1"}, "scope_mismatch"),
            ("mode", {"mode": "sleep"}, "scope_mismatch"), ("domain", {"domain": "native"}, "scope_mismatch"),
            ("project", {"project_id": "foreign"}, "scope_mismatch"),
            ("confirmation", {"confirmation_event": "0" * 64}, "confirmation_mismatch"),
            ("configuration", {"configuration_sha256": "0" * 64}, "confirmation_mismatch"),
            ("locks-omitted", {"locks": {"console": "USART2"}}, "locks_mismatch"),
            ("locks-replaced", {"locks": {"console": "USART2", "sensor": "I2C2"}}, "locks_mismatch"),
            ("policy-lock-replaced", {"locks": {"console": "USART1", "sensor": "I2C1"}}, "locks_mismatch"),
            ("catalog", {"catalog_sha256": "0" * 64}, "catalog_mismatch"),
            ("validator", {"rules": obsolete, "catalog_sha256": digest([obsolete, []])}, "validator_version_mismatch"),
            ("execution", {"execution": {"timing": {}}}, "controls_invalid"),
            ("budget", {"budget": {"max_calls": True, "max_cost_micros": 9}}, "inputs_unverified"),
        ):
            with self.subTest(label=label):
                current = self.ws.recover()
                doc = base | {"generation": current["task"].generation + 1} | override
                self.register(doc, modify_sources=lambda rows: (row for row in rows if row[0].reference != PLAN_REFERENCE))
                plan = read_plan(self.ws.recover())
                self.assertEqual(plan["status"], "UNKNOWN", plan)
                self.assertEqual(plan["reason"], "planning_" + reason)
                self.assertIsNone(plan["auto_candidates"])

    def test_same_name_different_library_policy_or_plan_is_unknown(self):
        self.confirm()
        changed = self.change_value()
        base = self.planning_original(changed)
        for needle in (self.library.reference, self.policy.reference, PLAN_REFERENCE):
            with self.subTest(reference=needle):
                state = self.ws.recover()
                doc = base | {"generation": state["task"].generation + 1}
                if needle == PLAN_REFERENCE:
                    other = original(needle, "same-name-alternate", canonical(doc))
                else:
                    other = original(needle, "same-name-alternate", "different original")
                self.register(doc, modify_sources=lambda rows: (
                    *(row for row in rows if row[0].reference not in (PLAN_REFERENCE,)
                      and row[0].revision != "same-name-alternate"), other))
                plan = read_plan(self.ws.recover())
                self.assertEqual(plan["status"], "UNKNOWN", plan)
                self.assertIsNone(plan["auto_candidates"])

    def test_old_confirmation_cannot_bind_newly_confirmed_different_policy_settings(self):
        self.confirm()
        changed = self.change_value()
        historical = self.planning_original(changed)
        self.confirm(draft=deepcopy(self.draft) | {"checks": {circuit_evidence.CHECK_ID: "DISABLED"}},
                     op="replacement")
        now = self.ws.recover()
        self.register(historical | {"generation": now["task"].generation + 1,
                                    "revision": now["inputs"]["logical"].revision})
        plan = read_plan(self.ws.recover())
        self.assertEqual(plan["status"], "UNKNOWN", plan)
        self.assertIsNone(plan["auto_candidates"])

    def test_existing_source_revision_cannot_be_reissued_with_new_bytes(self):
        self.confirm()
        changed = self.change_value()
        plan = self.planning_original(changed)
        self.register(plan, plan_revision="must-be-immutable")
        self.register(plan | {"generation": 6}, plan_revision="must-be-immutable",
                      modify_sources=lambda rows: (row for row in rows if row[0].reference != PLAN_REFERENCE))
        rebound = read_plan(self.ws.recover())
        self.assertEqual((rebound["status"], rebound["reason"], rebound["auto_candidates"]),
                         ("UNKNOWN", "planning_registration_unverified", None))

    def test_changed_bytes_under_the_same_library_or_policy_version_cannot_be_rebound(self):
        self.confirm()
        changed = self.change_value()
        for field, old in (("library", self.library), ("policy", self.policy)):
            with self.subTest(field=field):
                # Whitespace changes raw identity without changing the JSON's meaning.
                replacement = original(old.reference, old.revision, dict(changed["task"].sources)[old] + " ")
                base = self.planning_original(self.ws.recover(), **{field: asdict(replacement[0])})
                self.register(base, modify_sources=lambda _: (
                    *(row for row in changed["task"].sources if row[0] != old), replacement))
                rebound = read_plan(self.ws.recover())
                self.assertEqual((rebound["status"], rebound["reason"], rebound["auto_candidates"]),
                                 ("UNKNOWN", f"planning_{field}_mismatch", None))
