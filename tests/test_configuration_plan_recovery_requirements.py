"""Synthetic task originals and real on-disk configuration transactions."""
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import configuration_history, logical_object_facts, rules, stackup
from forgepcb.circuit_evidence import Circuit, Model, Part
from forgepcb.configuration_plan_recovery_requirements import read
from forgepcb.configuration_service import ConfigurationService
from forgepcb.configuration_transition import FirstChecks
from forgepcb.configuration_verification import read_plan
from forgepcb.event_inputs import LogicalDesign
from forgepcb.project import canonical, digest
from forgepcb.source_checks import PinTable, Source
from forgepcb.transaction_inputs import TaskPackage, encode, input_digest, parse
from forgepcb.transactions import Workspace


PLAN = "forgepcb.configuration-plan"
MINIMUM = "forgepcb.configuration-minimum"
CHECK = "channel.width"


def original(reference, revision, document):
    return Source(reference, revision, digest(document)), canonical(document)


def logical_input(source):
    pins = (("1", "N"), ("2", "REF"))
    part = Part("R1", "R", 100, "ohm", pins)
    circuit = Circuit("c", "REF", (part,), source, "/c", True)
    model = Model("R", "resistor", ("1", "2"), 1, 1000, ("run",), source, "/R")
    table = PinTable(source, "R", "v1", "/pins", ("test",), "R", "P", pins, True)
    scope = stackup.Scope("fixture", "r1", "line", "A", "run", "L1", ("L2",), "single", 1000)
    layers = (stackup.Layer("L1", "copper", rules.Interval(10, 20), source),
              stackup.Layer("core", "dielectric", rules.Interval(80, 90), source,
                            rules.Interval(3000000, 4000000)),
              stackup.Layer("L2", "copper", rules.Interval(10, 20), source))
    stack = stackup.Stackup(scope, source, layers, stackup.Mask(source, False))
    return LogicalDesign("fixture", "r1", "synthetic", (circuit,), (model,), (), (table,), stack)


def width_rule():
    return rules.Rule("width", "1", "test-policy", rules.Selector(roles=("channel",)),
                      ("run",), "logical", "width", "nm", rules.Interval(1, 10), CHECK, "1")


def minimum_original(logical, policy):
    # Declare the required scope up front, without consulting planner activations.
    return original(MINIMUM, "minimum-1", dict(
        format=MINIMUM + "/1", project_id="fixture", generation=1, mode="run", domain="logical",
        revision="r1", logical_sha256=input_digest(logical), policy=asdict(policy),
        rules=[asdict(width_rule())],
        scopes=[dict(rule_id="width", object_id="channel/line", fragment_id="channel")]))


def plan_document(generation, policy):
    # Pin the supplied catalog independently of the planner's computed result.
    catalog = [asdict(width_rule())]
    return dict(format=PLAN + "/1", project_id="fixture", mode="run", domain="logical",
                generation=generation, policy=asdict(policy), rules=catalog,
                catalog_sha256=digest([catalog, []]),
                execution={CHECK: dict(owner="test", priority=1, budget_micros=10, estimate_micros=5)},
                budget=dict(max_calls=1, max_cost_micros=10))


class WorkspaceCase(unittest.TestCase):
    bind_first_checks = True

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "workspace.db"
        self.origin = Path(directory.name) / "origin"
        design = original("test.design", "d1", {"kind": "synthetic"})
        library = original("test.library", "l1", dict(
            device="Test", package="P", supply_mv=[3000, 3500],
            source=dict(url="https://test.invalid/lib", revision="1", sha256=design[0].sha256,
                        pinout="test"),
            pads={"P1": ["G1"]}, functions={"TX0": {"TX": ["G1", 1, "out"]}}))
        policy = original("forgepcb.configuration-policy", "p1", dict(
            library=asdict(library[0]), locks={}, checks={CHECK: dict(required=True, default="AUTO")}))
        self.library, self.policy = library[0], policy[0]
        self.base = (design, policy, library)
        logical = logical_input(design[0])
        self.minimum = minimum_original(logical, self.policy)
        self.first_plan = original(PLAN, "first", plan_document(2, self.policy))
        self.contract = FirstChecks(input_digest(logical), self.minimum[0], self.first_plan[0])
        self.task = TaskPackage("fixture", 1, (("test", "check width"),), (),
                                self.base + (self.minimum, self.first_plan), "test-1", "run",
                                (("logical", "configuration"),))
        bundle = parse(canonical(dict(task=encode(self.task), logical=encode(logical))))
        initial = ConfigurationService.initialize(self.db, self.origin, bundle,
                                                  first_checks=self.contract if self.bind_first_checks else None)
        self.draft = dict(
            requirements=dict(device="Test", package="P", supply_mv=3300, fixed={}, pullups={},
                              ports={"serial": dict(instances=["TX0"], signals={"TX": "OUT"},
                                                    peer={"TX": "in"})}, modes={"run": ["serial"]}),
            library=asdict(self.library), locks={"serial": "TX0"}, checks={CHECK: "MANUAL"})
        self.preview = self.open().preview(self.draft, expected_pin=initial["pin"])
        self.assertTrue(self.preview["can_confirm"], self.preview["conflicts"])

    def open(self):
        return ConfigurationService.open(self.db, self.origin)

    def joined_reads(self, head):
        pin = head["pin"]
        service = self.open()
        snapshot = service.show(expected_pin=pin)
        self.assertEqual(snapshot, head)
        history = configuration_history.read(service, expected_pin=pin,
                                             lock_port="serial" if head["last_confirmation"] else None)
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            state = Workspace(db, service.workspace_origin).recover(expected=pin)
            plan = read_plan(state)
        self.assertEqual(plan, snapshot["verification_plan"])
        self.assertEqual(plan["runtime_accounting"], "NOT_READ")
        self.assertIs(plan["authorizes_dispatch"], False)
        self.assertIs(plan["authorizes_engineering_release"], False)
        self.assertEqual(state["task"].sources, self.task.sources)
        result = read(service, expected_pin=pin)
        self.assertEqual(service.show(expected_pin=pin), head)
        if head["workspace_blockers"]:
            self.assertEqual(history["status"], "UNKNOWN")
            self.assertIsNone(result["first_check_registration"])
            return result
        self.assertEqual(history["status"], "OK")
        record = history["history"]
        self.assertEqual(result["first_check_registration"], record["registration"])
        self.assertEqual(record["cut"], result["cut"])
        self.assertEqual(record["latest_confirmation"], result["confirmation"])
        self.assertEqual(record["latest_is_current"], head["configuration_status"] == "CONFIRMED_CURRENT")
        if self.bind_first_checks:
            phase = {1: "BOUND", 2: "APPLIED"}.get(head["generation"], "HISTORICAL")
            self.assertEqual(snapshot["first_check_binding"]["state"], phase)
            self.assertEqual(record["registration"], dict(
                state=phase, from_generation=1, to_generation=2, logical_sha256=self.contract.logical_sha256,
                minimum=asdict(self.minimum[0]), plan=asdict(self.first_plan[0])))
        else:
            self.assertNotIn("first_check_binding", head)
            self.assertEqual(record["registration"], {"state": "UNREGISTERED"})
        if snapshot["last_confirmation"]:
            self.assertEqual(record["confirmation_count"], 1)
            self.assertEqual(record["first_confirmation"], result["confirmation"])
            self.assertEqual(record["explicit_lock"], dict(
                state="CONFIRMED_ORIGIN", port="serial", instance="TX0", generation=2,
                event_id=snapshot["last_confirmation"]["event"]["event_id"]))
        return result


class PreviewTests(WorkspaceCase):
    def test_ready_preview_is_not_a_preserved_confirmation(self):
        head = self.open().show(expected_pin=self.preview["pin"])
        self.assertIsNone(head["last_confirmation"])
        self.assertEqual(head["events"], [])
        result = self.joined_reads(head)
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["configuration_status"], "NOT_CONFIGURED")
        self.assertIsNone(result["confirmation"])
        self.assertIsNone(result["configuration_action"])
        self.assertIsNone(result["preserved_settings"])
        self.assertEqual(result["requirements"], [])
        self.assertEqual(result["plan"]["reason"], "configuration_not_confirmed")
        self.assertEqual(result["plan"]["gate"], "UNKNOWN")
        self.assertIs(result["authorizes_dispatch"], False)


class ConfirmedCase(WorkspaceCase):
    def setUp(self):
        super().setUp()
        self.committed = self.open().confirm(self.draft, expected_pin=self.preview["pin"],
                                              preview_digest=self.preview["preview_digest"],
                                              actor="tester", operation_id="confirm-1")
        self.assertEqual(self.committed["state"], "COMMITTED")
        self.head = self.open().show()

    def replacement_plan(self, generation, revision):
        document = plan_document(generation, self.policy)
        event = self.committed["event"]
        document.update(revision=event["revision"], confirmation_event=event["event_id"],
                        configuration_sha256=digest(self.committed["configuration"]),
                        library=asdict(self.library), locks=self.draft["locks"])
        return original(PLAN, revision, document)

    def replace_plans(self, *plans):
        self.replace_task(self.base + plans)

    def replace_task(self, sources, *, blockers=(), expected_pin=None):
        new_task = replace(self.task, generation=self.head["generation"] + 1,
                           sources=sources, blockers=blockers)
        with closing(sqlite3.connect(self.db)) as db:
            workspace = Workspace(db, self.open().workspace_origin)
            pin = self.head["pin"] if expected_pin is None else expected_pin
            outcome = workspace.replace_task(new_task, expected=pin)
            self.assertEqual(outcome["state"], "REBOUND")
        self.task = new_task
        self.head = self.open().show()

    def report(self):
        result = self.joined_reads(self.head)
        self.assertEqual(result["status"], "OK", result["reason"])
        self.assertEqual(result["cut"], dict(
            project_id="fixture", mode="run", generation=self.head["generation"], pin=self.head["pin"],
            revision=self.head["revision"], event_checkpoint=self.head["event_checkpoint"]))
        self.assertEqual(result["configuration_status"], self.head["configuration_status"])
        self.assertEqual(result["configuration_action"], "KEEP_CONFIRMATION")
        self.assertEqual(self.head["last_confirmation"], self.committed)
        event = self.committed["event"]
        self.assertEqual(result["confirmation"], dict(
            event_id=event["event_id"], generation=2, revision=event["revision"],
            sequence=event["sequence"], configuration_sha256=digest(self.committed["configuration"])))
        preserved = result["preserved_settings"]
        self.assertEqual(preserved["requirements"], self.draft["requirements"])
        self.assertEqual(preserved["locks"], self.draft["locks"])
        self.assertEqual(preserved["lock_confirmation_events"], {"serial": event["event_id"]})
        self.assertEqual(preserved["policy"], asdict(self.policy) | {"locator": ""})
        self.assertEqual(preserved["library"], asdict(self.library) | {"locator": ""})
        self.assertEqual(preserved["checks"][CHECK]["execution"], "MANUAL")
        self.assertEqual(preserved["checks"][CHECK]["setting_source"], "draft")
        for key in ("status", "reason", "source", "binding", "gate", "coverage_gaps",
                    "manual_pending", "uncovered_required_checks"):
            self.assertEqual(result["plan"][key], self.head["verification_plan"][key])
        for key in ("authorizes_write", "authorizes_dispatch", "authorizes_engineering_release"):
            self.assertIs(result[key], False)
        self.assertEqual(result["runtime_accounting"], "NOT_READ")
        self.assertEqual(result["effects"], dict(calls=0, jobs=0, reservations=0, spend_micros=0))
        return result

    def assert_plan_gap(self, reason, action, originals):
        self.assertEqual(self.head["verification_plan"]["reason"], reason)
        report = self.report()
        self.assertEqual(report["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(report["plan"]["status"], "UNKNOWN")
        self.assertEqual(report["plan"]["gate"], "UNKNOWN")
        self.assertIsNone(report["plan"]["source"])
        self.assertIsNone(report["plan"]["coverage_gaps"])
        requirement, = report["requirements"]
        self.assertEqual(requirement["reason"], reason)
        self.assertEqual(requirement["action"], action)
        self.assertEqual(requirement["role"], "plan")
        self.assertEqual(requirement["reference"], PLAN)
        self.assertEqual(requirement["required_count"], 1)
        self.assertEqual(requirement["registered"], [asdict(source) for source, _ in originals])
        self.assertEqual(requirement["independent_fields"], ["rules", "catalog_sha256", "execution", "budget"])
        self.assertEqual(requirement["next_task_binding"], dict(
            project_id="fixture", domain="logical", mode="run", generation=self.head["generation"] + 1,
            revision=self.committed["event"]["revision"], confirmation_event=self.committed["event"]["event_id"],
            configuration_sha256=digest(self.committed["configuration"]), policy=asdict(self.policy),
            library=asdict(self.library), locks={"serial": "TX0"}))
        return report


class LegacyTests(ConfirmedCase):
    bind_first_checks = False

    def test_task_originals_alone_do_not_prove_a_first_checks_contract(self):
        self.assertEqual(self.report()["plan"]["status"], "PLANNED")


class RecoveryTests(ConfirmedCase):
    def test_real_task_commit_at_delivery_then_cold_read_of_independent_plan(self):
        self.replace_plans()
        prior = self.assert_plan_gap("planning_source_missing", "OBTAIN_PLAN_ORIGINAL", [])
        old_pin = prior["cut"]["pin"]
        service = self.open()
        current = logical_object_facts._current

        def advance_before_delivery(*args, **kwargs):
            # Only control timing. Run the real check and commit via a separate connection.
            checked = current(*args, **kwargs)
            self.assertTrue(checked)
            self.replace_plans(self.first_plan)
            return checked

        with patch.object(logical_object_facts, "_current", advance_before_delivery):
            delivery = read(service, expected_pin=old_pin)
        self.assertEqual(self.head["generation"], 4)
        self.assertNotEqual(self.head["pin"], old_pin)
        self.assertEqual(self.head["event_checkpoint"], prior["cut"]["event_checkpoint"])
        self.assertEqual(self.head["revision"], prior["cut"]["revision"])
        for rejected in (delivery, read(service, expected_pin=old_pin)):
            self.assertEqual(rejected["status"], "UNKNOWN")
            for field in ("cut", "plan", "confirmation", "configuration_action",
                          "first_check_registration", "preserved_settings", "requirements"):
                self.assertIsNone(rejected[field])
            self.assertIs(rejected["authorizes_dispatch"], False)
            self.assertIs(rejected["authorizes_write"], False)

        gap = self.assert_plan_gap("planning_scope_mismatch", "REPLACE_OUT_OF_SCOPE_PLAN",
                                   [self.first_plan])
        self.assertEqual(gap["requirements"][0]["next_task_binding"]["generation"], 5)
        # Issue from the original confirmation and independent rules, never the old advice.
        fresh = self.replacement_plan(5, "independent-5")
        with self.assertRaisesRegex(ValueError, "任务包父版已经过期"):
            self.replace_task(self.base + (fresh,), expected_pin=old_pin)
        self.assertEqual(self.open().show(), self.head)
        self.replace_plans(fresh)
        restored = self.report()
        self.assertEqual(restored["cut"]["generation"], 5)
        self.assertEqual(restored["confirmation"], prior["confirmation"])
        self.assertEqual(restored["preserved_settings"], prior["preserved_settings"])
        self.assertEqual(restored["requirements"], [])
        self.assertEqual(restored["plan"]["status"], "PLANNED")
        self.assertEqual(restored["plan"]["source"], asdict(fresh[0]) | {"locator": ""})
        self.assertEqual(restored["plan"]["binding"]["plan_registered_generation"], 5)
        self.assertEqual(restored["plan"]["gate"], "BLOCKED")

    def test_confirmation_survives_missing_plan_and_cold_recovery(self):
        confirmed = self.head
        self.assertEqual(confirmed["generation"], 2)
        self.assertEqual(confirmed["configuration_status"], "CONFIRMED_CURRENT")
        self.assertEqual(confirmed["verification_plan"]["status"], "PLANNED")
        self.assertEqual(confirmed["verification_plan"]["gate"], "BLOCKED")
        self.assertEqual(self.report()["requirements"], [])

        self.replace_plans()
        missing = self.head
        self.assertEqual(missing["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(missing["last_confirmation"], self.committed)
        gap = self.assert_plan_gap("planning_source_missing", "OBTAIN_PLAN_ORIGINAL", [])

        replacement = self.replacement_plan(4, "recovered")
        self.replace_plans(replacement)
        self.assertEqual(self.head["revision"], missing["revision"])
        self.assertEqual(self.head["event_checkpoint"], missing["event_checkpoint"])
        self.assertNotEqual(self.head["pin"], gap["cut"]["pin"])
        stale = read(self.open(), expected_pin=gap["cut"]["pin"])
        self.assertEqual((stale["status"], stale["reason"]), ("UNKNOWN", "workspace_pin_mismatch"))
        for key in ("cut", "confirmation", "configuration_action", "first_check_registration",
                    "preserved_settings", "requirements", "plan"):
            self.assertIsNone(stale[key])
        self.assertEqual(self.head["last_confirmation"], self.committed)
        self.assertEqual(self.head["events"], confirmed["events"])
        restored = self.head["verification_plan"]
        self.assertEqual(restored["status"], "PLANNED")
        self.assertEqual(restored["source"], asdict(replacement[0]) | {"locator": ""})
        self.assertEqual(restored["binding"]["plan_registered_generation"], 4)
        self.assertEqual(restored["binding"]["confirmation_generation"], 2)
        self.assertEqual(restored["binding"]["confirmation_event"], self.committed["event"]["event_id"])
        self.assertEqual(restored["gate"], "BLOCKED")
        self.assertEqual([r["target"]["check_id"] for r in restored["manual_pending"]], [CHECK])
        recovered = self.report()
        self.assertEqual(recovered["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(recovered["requirements"], [])

    def test_one_matching_registration_can_plan_after_confirmation(self):
        self.replace_plans(self.replacement_plan(3, "a"))
        result = self.report()
        self.assertEqual(result["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(result["plan"]["status"], "PLANNED")
        self.assertEqual(result["plan"]["gate"], "BLOCKED")
        self.assertEqual(result["requirements"], [])

    def test_reusing_first_revision_with_new_bytes_requires_independent_registration(self):
        # All bindings target generation 3. Only the source revision collides.
        reused = self.replacement_plan(3, "first")
        self.assertNotEqual(reused[0].sha256, self.first_plan[0].sha256)
        self.replace_plans(reused)
        gap = self.assert_plan_gap("planning_registration_unverified", "OBTAIN_NEW_PLAN_REVISION", [reused])
        self.assertEqual(gap["first_check_registration"]["plan"], asdict(self.first_plan[0]))
        self.assertEqual(gap["requirements"][0]["declared_generations"], {"first": 3})

        fresh = self.replacement_plan(4, "independent-4")
        self.replace_plans(fresh)
        restored = self.report()
        self.assertEqual(restored["confirmation"], gap["confirmation"])
        self.assertEqual(restored["first_check_registration"], gap["first_check_registration"])
        self.assertEqual(restored["plan"]["status"], "PLANNED")
        self.assertEqual(restored["plan"]["source"], asdict(fresh[0]) | {"locator": ""})
        self.assertEqual(restored["plan"]["binding"]["plan_registered_generation"], 4)
        self.assertEqual(restored["requirements"], [])

    def test_second_registered_revision_is_ambiguous_even_for_identical_bytes(self):
        first, second = self.replacement_plan(3, "a"), self.replacement_plan(3, "b")
        self.replace_plans(second, first)
        self.assert_plan_gap("planning_source_ambiguous", "RESOLVE_PLAN_AMBIGUITY", [first, second])

    def test_only_plan_generation_is_wrong(self):
        wrong = self.replacement_plan(2, "a")
        self.replace_plans(wrong)
        self.assert_plan_gap("planning_scope_mismatch", "REPLACE_OUT_OF_SCOPE_PLAN", [wrong])

    def test_same_committed_configuration_with_missing_old_and_competing_originals(self):
        confirmed = self.head
        self.assertEqual(confirmed["verification_plan"]["source"],
                         asdict(self.first_plan[0]) | {"locator": ""})
        # Keep the exact original that already gave a real plan before the task changed.
        self.replace_plans(self.first_plan)
        old = self.assert_plan_gap("planning_scope_mismatch", "REPLACE_OUT_OF_SCOPE_PLAN",
                                   [self.first_plan])

        self.replace_plans()
        missing = self.assert_plan_gap("planning_source_missing", "OBTAIN_PLAN_ORIGINAL", [])

        first = self.replacement_plan(5, "a")
        alternative = parse(first[1])
        alternative["budget"]["max_cost_micros"] = 20
        second = original(PLAN, "b", alternative)
        self.assertNotEqual(first[0].sha256, second[0].sha256)
        self.replace_plans(second, first)
        competing = self.assert_plan_gap("planning_source_ambiguous", "RESOLVE_PLAN_AMBIGUITY",
                                         [first, second])

        self.assertEqual(old["requirements"][0]["declared_generations"], {"first": 2})
        self.assertEqual(missing["requirements"][0]["declared_generations"], {})
        self.assertEqual(competing["requirements"][0]["declared_generations"], {"a": 5, "b": 5})
        self.assertEqual(self.head["events"], confirmed["events"])
        for generation, report in enumerate((old, missing, competing), start=3):
            self.assertEqual(report["cut"]["generation"], generation)
            self.assertEqual(report["cut"]["event_checkpoint"], confirmed["event_checkpoint"])
            self.assertEqual(report["cut"]["revision"], confirmed["revision"])
            self.assertEqual(report["confirmation"], old["confirmation"])
            self.assertEqual(report["preserved_settings"], old["preserved_settings"])

    def test_unreadable_competitor_cannot_be_discarded_to_pick_a_plan(self):
        matching = self.replacement_plan(3, "a")
        unreadable = original(PLAN, "b", ["not a plan document"])
        self.replace_plans(matching, unreadable)
        report = self.assert_plan_gap("planning_source_ambiguous", "RESOLVE_PLAN_AMBIGUITY",
                                      [matching, unreadable])
        self.assertEqual(report["requirements"][0]["declared_generations"], {"a": 3, "b": None})

    def test_workspace_blocker_does_not_imply_a_missing_plan_or_lost_confirmation(self):
        self.replace_task(self.base + (self.replacement_plan(3, "a"),), blockers=("pending_review",))
        result = self.report()
        self.assertEqual(result["workspace_blockers"], ("pending_review",))
        self.assertEqual(result["plan"]["reason"], "workspace_blocked")
        self.assertEqual(result["plan"]["gate"], "UNKNOWN")
        self.assertEqual(result["requirements"], [])

    def test_missing_registered_policy_requires_exact_confirmed_original(self):
        plan = self.replacement_plan(3, "a")
        without_policy = tuple(row for row in self.base if row[0] != self.policy)
        self.replace_task(without_policy + (plan,))
        result = self.report()
        self.assertEqual(result["plan"]["reason"], "planning_policy_mismatch")
        check_plan, dependency = result["requirements"]
        self.assertEqual(check_plan["registered"], [asdict(plan[0])])
        self.assertEqual(dependency, dict(role="policy", reference=self.policy.reference,
                                          action="RESTORE_UNIQUE_CONFIRMED_ORIGINAL",
                                          registered=[], expected=asdict(self.policy)))

    def test_ambiguous_library_keeps_the_confirmed_pin(self):
        other = original(self.library.reference, "l2", parse(self.base[2][1]))
        self.replace_task(self.base + (other, self.replacement_plan(3, "a")))
        result = self.report()
        self.assertEqual(result["plan"]["reason"], "planning_library_mismatch")
        check_plan, dependency = result["requirements"]
        self.assertEqual(check_plan["next_task_binding"]["library"], asdict(self.library))
        self.assertEqual(dependency, dict(role="library", reference=self.library.reference,
                                          action="RESTORE_UNIQUE_CONFIRMED_ORIGINAL",
                                          registered=[asdict(self.library), asdict(other[0])],
                                          expected=asdict(self.library)))
