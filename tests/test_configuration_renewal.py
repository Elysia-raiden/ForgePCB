"""Policy comparison on a real Workspace. Nothing here grants write authority."""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import configuration_renewal as renewal, context_ledger, verification_queue
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import input_digest
import test_first_configuration as fixture


class RenewalTests(TestCase):
    def prepare(self, *, legacy=False, changes=None):
        f = fixture.FirstConfigurationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.prepare(legacy=legacy)
        self.f = f
        self.draft = f.f.draft | dict(checks=changes or {"project": "MANUAL"}, locks={"debug": "SWD"})
        view = f.service.preview(self.draft, expected_pin=f.pin)
        self.assertTrue(view["can_confirm"], view.get("conflicts"))
        f.service.confirm(self.draft, **f.arguments(view))
        self.service = ConfigurationService.open(f.db, f.origin)
        shown = self.service.show()
        self.pin = shown["pin"]
        state = self.service._recover(self.pin)
        task = state["task"]
        logical = state["inputs"]["logical"]
        first = f.contract
        self.floor = json.loads(dict(task.sources)[first.minimum])
        self.floor.update(generation=2, revision=logical.revision, logical_sha256=input_digest(logical))
        self.plan = json.loads(dict(task.sources)[first.plan]) | dict(generation=3)
        self.basis = renewal.RenewalBasis(
            self.pin, task.project_id, task.mode, 2, logical.revision, input_digest(logical),
            shown["last_confirmation"]["event"]["event_id"], digest(shown["configuration"]),
            Source(first.minimum.reference, "next-min", digest(self.floor)),
            Source(first.plan.reference, "next-plan", digest(self.plan)))
        self.before = self.stamp()

    def stamp(self):
        return [(p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ino) for p in (self.f.db, self.f.origin)]

    def compare(self, changes=None, *, basis=None, plan=None, floor=None, **options):
        anchor = basis or self.basis
        if plan is not None:
            anchor = replace(anchor, plan=replace(anchor.plan, sha256=digest(plan)))
        if floor is not None:
            anchor = replace(anchor, minimum=replace(anchor.minimum, sha256=digest(floor)))
        args = dict(basis=anchor, minimum_text=canonical(self.floor if floor is None else floor),
                    plan_text=canonical(self.plan if plan is None else plan))
        result = renewal.preview_renewal(self.service, {"opt": "DISABLED"} if changes is None else changes,
                                       **(args | options))
        self.assertEqual((result["gate"], result["runtime_accounting"]), ("BLOCKED", "NOT_READ"))
        for field in ("can_confirm", "authorizes_write", "authorizes_dispatch", "authorizes_engineering_release"):
            self.assertIs(result[field], False)
        return result

    def refused(self, **kwargs):
        result = self.compare(**kwargs)
        self.assertEqual((result["status"], result["comparison"]), ("UNKNOWN", None))
        self.assertEqual(self.before, self.stamp())

    def test_optional_off_preserves_locked_assignment_and_separate_hard_scopes(self):
        self.prepare()
        port = self.service.query("port/debug", expected_pin=self.pin)
        with patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError), \
                patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError):
            result = self.compare()
        self.assertEqual(result["status"], "PREVIEWED", result)
        view = result["comparison"]
        before, after = view["before"], view["after"]
        self.assertEqual(before["required"], after["required"])
        self.assertEqual({r[0] for r in after["required"]}, {"A", "B", "W", "P"})
        self.assertEqual([r[0] for r in after["manual"]], ["P"])
        self.assertEqual([r[0][0] for r in after["excluded"]], ["O"])
        self.assertEqual([before["budget"]["candidate_calls"], after["budget"]["candidate_calls"]], [4, 3])
        self.assertEqual(after["budget"]["candidate_estimate_micros"], 15)
        cold = ConfigurationService.open(self.f.db, self.f.origin)
        self.assertEqual(port, cold.query("port/debug", expected_pin=self.pin))
        self.assertIn("SWD", canonical(port))
        changed = self.draft | dict(checks={"project": "MANUAL", "opt": "DISABLED"})
        preview = cold.preview(changed, expected_pin=self.pin)
        self.assertFalse(preview["can_confirm"])
        with self.assertRaises(ValueError):
            cold.confirm(changed, expected_pin=self.pin, actor="test", operation_id="second",
                         preview_digest=preview["preview_digest"])
        self.assertEqual(self.before, self.stamp())

    def test_preferences_only_and_no_required_disable(self):
        self.prepare()
        for change in ({}, {"width": "DISABLED"}, {"project": "DISABLED"}, {"opt": "AUTO"},
                       {"opt": True}, {"opt": "OTHER"}, {"extra": "AUTO"}, {"locks": {}},
                       {"project": "MANUAL", "opt": "DISABLED"}):
            with self.subTest(change=change):
                self.refused(changes=change)
        switched = self.compare({"circuit.early_sim": "MANUAL", "project": "AUTO"})
        self.assertEqual(switched["status"], "PREVIEWED", switched)
        self.assertEqual({r[0] for r in switched["comparison"]["after"]["manual"]}, {"A", "B"})
        self.assertEqual(self.before, self.stamp())

    def test_even_independently_rehashed_sources_must_match_scope_and_controls(self):
        self.prepare()
        for key, value in (("generation", 2), ("generation", 3.0), ("project_id", "other"),
                           ("rules", self.plan["rules"][:-1]), ("catalog_sha256", "1"*64),
                           ("budget", dict(max_calls=6, max_cost_micros=50)),
                           ("budget", dict(max_calls=5, max_cost_micros=51))):
            with self.subTest(key=key, value=value):
                self.refused(plan=self.plan | {key: value})
        for key, value in (("owner", "other"), ("priority", True), ("estimate_micros", 4),
                           ("priority", 1), ("budget_micros", 10)):
            plan = deepcopy(self.plan)
            plan["execution"]["opt"][key] = value
            self.refused(plan=plan)
        for key, value in (("revision", "previous"), ("generation", 1), ("logical_sha256", "1"*64),
                           ("scopes", self.floor["scopes"][:1]), ("rules", self.floor["rules"][:1])):
            self.refused(floor=self.floor | {key: value})
        ordered = self.compare(plan=self.plan | dict(rules=self.plan["rules"][::-1]),
                               floor=self.floor | dict(scopes=self.floor["scopes"][::-1]))
        self.assertEqual(ordered["status"], "PREVIEWED", ordered)
        self.assertEqual(ordered, self.compare())

    def test_wrong_cut_old_source_alias_and_other_formats_fail_closed(self):
        self.prepare()
        for field in ("parent_pin", "project_id", "mode", "revision", "logical_sha256",
                      "confirmation_event", "configuration_sha256", "generation"):
            self.refused(basis=replace(self.basis, **{field: 2.0 if field == "generation" else "0"*64}))
        self.refused(plan_text=canonical(self.plan)+" ")
        self.refused(minimum_text="{}")
        self.refused(basis=replace(self.basis, plan=replace(self.basis.plan, revision=self.f.contract.plan.revision)))
        self.prepare(legacy=True)
        self.refused()

    def test_current_policy_defaults_are_not_a_replacement_for_existing_choices(self):
        self.prepare(changes={"project": "MANUAL", "opt": "DISABLED"})
        result = self.compare({"width": "MANUAL"})
        self.assertEqual(result["status"], "PREVIEWED", result)
        view = result["comparison"]
        self.assertEqual(view["before"]["excluded"], view["after"]["excluded"])
        self.assertEqual({r[0] for r in view["after"]["manual"]}, {"P", "W"})
        self.assertEqual({r[0] for r in view["after"]["automatic"]}, {"A", "B"})
        self.assertEqual(self.before, self.stamp())

    def test_change_of_task_during_projection_suppresses_the_result(self):
        self.prepare()
        fn = renewal._compare
        def advance(*args):
            answer = fn(*args)
            self.assertIsNotNone(answer["after"])
            with self.service._workspace(write=True) as w:
                w.replace_task(replace(args[0]["task"], generation=3), expected=self.pin)
            return answer
        with patch.object(renewal, "_compare", side_effect=advance):
            report = self.compare()
        self.assertEqual((report["status"], report["comparison"]), ("UNKNOWN", None))
        self.assertEqual(self.service.show()["generation"], 3)
        self.before = self.stamp()
        self.refused()
