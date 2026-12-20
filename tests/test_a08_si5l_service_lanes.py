"""Actual CLI and model-role service callers share one persisted logical Workspace.

The model is an explicitly declared synthetic caller of the public service,
not a running model, authenticated account, alternate planner or mock.
"""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb.configuration_service import ConfigurationService
from forgepcb.transactions import WorkspacePinMismatch

from a08_si5l_fixture import Si5lWorkspace, json_bytes
from test_a08_si5l_cli import Si5lAssertions


def wire(value):
    # Compare the actual JSON encoding of the service's tuples to the CLI wire.
    return json.loads(json_bytes(value))


def conditional(state="NOT_APPLICABLE", *, candidates=(), checked=()):
    return dict(conditional_state=state, conditional_candidates=list(candidates),
                conditional_checked_ports=list(checked), conditional_unverified_ports=[],
                conditional_truncated=False, conditional_exhaustive=False)


class A08Si5lServiceTests(Si5lAssertions, unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.ws = Si5lWorkspace(self, Path(area.name))
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=self.ws.initial["pin"])

    def proposals(self, expected_pin, label, expected_pairs, *, unchanged=None):
        ws = self.ws
        before = ws.snapshot()
        observed = set()
        for console, sensor, _ in ws.inputs["candidate_pairs"]:
            pair = (console, sensor)
            with self.subTest(parent=label, pair=pair):
                draft = ws.draft(pair=pair)
                model = self.service.preview(draft, expected_pin=expected_pin)
                allowed = pair in expected_pairs
                can_commit = allowed and pair != unchanged
                cli = ws.cli("preview", "--draft", ws.write(f"{label}-{console}-{sensor}", draft),
                             "--pin", expected_pin, code=0 if can_commit else 1)
                self.assertEqual(wire(model), cli)
                self.assertEqual(model["can_confirm"], can_commit)
                if pair == unchanged:
                    self.assertEqual(model["confirmation_blockers"], ["configuration_unchanged"])
                choices = model["resource_options"]
                if allowed:
                    self.assertEqual(model["status"], "READY")
                    self.assertEqual(choices, dict(state="FEASIBLE_WITNESS",
                        option_domains=dict(debug=["SWD"], console=[console], sensor=[sensor]),
                        selected=dict(debug="SWD", console=console, sensor=sensor), exhaustive=False)
                        | conditional())
                elif label == "new-lock":
                    self.assertEqual(choices, dict(state="NOT_EVALUATED",
                        option_domains=dict(debug=["SWD"], console=[], sensor=[sensor]),
                        selected=None, exhaustive=False) | conditional())
                else:
                    self.assertEqual(choices, dict(state="NO_FEASIBLE_ASSIGNMENT",
                        option_domains=dict(debug=["SWD"], console=[console], sensor=[sensor]),
                        selected=None, exhaustive=True) | conditional("NO_AUTHORIZED_PENDING_LOCK"))
                self.assertEqual(model["pin"], expected_pin)
                if allowed:
                    self.assert_selection(model, pair)
                    observed.add(pair)
                self.assert_policy(ws, model)
        self.assertEqual(observed, expected_pairs)
        self.assertEqual(ws.snapshot(), before)

    def test_exact_same_parent_and_user_locked_model_supplement_survive_cold_reopen(self):
        ws = self.ws
        pin, base_rev = (ws.initial[key] for key in ("pin", "revision"))
        actors, operations = (ws.inputs[key] for key in ("actors", "operations"))
        pre = {(a, b) for a, b, allowed in ws.inputs["candidate_pairs"] if allowed}
        self.proposals(pin, "same-parent", pre)
        bad = ws.draft(locks=ws.inputs["conflict_locks"])
        legal = ws.draft(pair=ws.inputs["stale_pair"])
        prev_model = self.service.preview(legal, expected_pin=pin)
        self.assertTrue(prev_model["can_confirm"])
        bad_model = self.service.preview(bad, expected_pin=pin)
        self.assertEqual(wire(bad_model), ws.preview(ws.write("same-parent-dual-lock", bad), feasible=False))
        self.assert_dual_lock_conflict(ws, bad_model, bad)
        # Expected witnesses are independently authored in the finite truth
        # table: change one tentative lock, preserving the other and SWD.
        expected_tuples = (
            ("console", "USART1", "USART2", dict(console="USART2", debug="SWD", sensor="I2C1"),
             dict(debug="SWD", sensor="I2C1")),
            ("sensor", "I2C1", "I2C2", dict(console="USART1", debug="SWD", sensor="I2C2"),
             dict(console="USART1", debug="SWD")),
        )
        original_intent = dict(reference="forgepcb.configuration-lock-intent", revision=base_rev,
                               sha256=sha256(json_bytes(bad)).hexdigest())
        expected = [dict(state="ACTION_REQUIRED", action="REPLACE_PENDING_DRAFT_LOCK_AND_PREVIEW",
                         port=port, requested_instance=old, witnessed_instance=new,
                         selected=assignment, preserved_locks=preserved, can_confirm=False,
                         pending_lock_source=original_intent | {"locator": "/locks/" + port})
                    for port, old, new, assignment, preserved in expected_tuples]
        self.assertEqual(bad_model["resource_options"], dict(state="NO_FEASIBLE_ASSIGNMENT",
            option_domains=dict(console=["USART1"], debug=["SWD"], sensor=["I2C1"]),
            selected=None, exhaustive=True) |
            conditional("WITNESSED", candidates=expected, checked=("console", "sensor")))
        pre_confirm_files = ws.snapshot()
        for port, _, alternate, assignment, _ in expected_tuples:
            exact = ws.draft(locks=ws.inputs["conflict_locks"] | {port: alternate})
            reprobe = self.service.preview(exact, expected_pin=pin)
            self.assertEqual(wire(reprobe), ws.cli("preview", "--draft", ws.write("reprobe-" + port, exact),
                                                   "--pin", pin))
            self.assertTrue(reprobe["can_confirm"])
            self.assertEqual(reprobe["resource_options"]["selected"], assignment)
            self.assertNotEqual(reprobe["preview_digest"], bad_model["preview_digest"])
        self.assertEqual(ws.snapshot(), pre_confirm_files)

        winning = ws.draft(pair=ws.inputs["primary_pair"], locks={"console": ws.inputs["locked_console"]})
        path = ws.write("first-actor", winning)
        first_preview = ws.preview(path)
        self.assertEqual(first_preview["pin"], prev_model["pin"])
        before = ws.snapshot()
        owner_commit = ws.confirm(path, first_preview, actors["cli"], operations["winning"])
        self.assertEqual(owner_commit["confirmation"]["actor"], actors["cli"])
        one, = ws.cli("show")["events"]
        self.assertEqual(one, owner_commit["event"])
        winner = ws.cli("show")
        after_owner = ws.snapshot()
        for fixed in (ws.origin, ws.ledger_file):
            self.assertEqual(before[fixed.name], after_owner[fixed.name])
        with self.assertRaises(ValueError) as denied:
            self.service.confirm(legal, expected_pin=pin, preview_digest=prev_model["preview_digest"],
                                 actor=actors["model"], operation_id=operations["stale"])
        with self.subTest("the GUI must distinguish this true stale rejection from uncertain submission"):
            self.assertIsInstance(denied.exception, WorkspacePinMismatch)
        self.assertEqual(ws.snapshot(), after_owner)

        # A fresh caller recovers the winning operator's lock, not its discarded preview.
        self.service = ConfigurationService.open(ws.db, ws.origin, expected_pin=winner["pin"])
        model_read = self.service.show(expected_pin=winner["pin"])
        self.assertEqual(wire(model_read), winner)
        after_pin = winner["pin"]
        lock = winner["configuration"]["resource_locks"]["console"]
        self.assertEqual(lock["instance"], ws.inputs["locked_console"])
        self.proposals(after_pin, "new-lock", {p for p in pre if p[0] == lock["instance"]},
                       unchanged=tuple(ws.inputs["primary_pair"]))
        fresh_refusal = self.service.preview(legal, expected_pin=after_pin)
        self.assertEqual(wire(fresh_refusal), ws.preview(ws.write("same-old-proposal", legal), feasible=False))
        conflict, = fresh_refusal["conflicts"]
        self.assertEqual((conflict["code"], conflict["source"]), ("locked_instance_excluded", lock["source"]))

        # A normal scope-local alternative may be committed by the separate
        # synthetic model actor, but never replaces the persisted user's lock.
        supplement = ws.draft(pair=ws.inputs["supplement_pair"])
        staged = self.service.preview(supplement, expected_pin=after_pin)
        self.assertEqual(wire(staged), ws.preview(ws.write("mixed-legal-supplement", supplement)))
        self.assertEqual(staged["configuration"]["resource_locks"]["console"], lock)
        args = dict(expected_pin=after_pin, preview_digest=staged["preview_digest"],
                    actor=actors["model"], operation_id=operations["model"])
        added = self.service.confirm(supplement, **args)
        two = added["event"]
        self.assertEqual((added["state"], two["parent_revision"], two["changed_ids"],
                          added["confirmation"]["actor"]),
                         ("COMMITTED", winner["revision"], ["configuration"], actors["model"]))
        committed = ws.snapshot()
        self.assertEqual(self.service.confirm(supplement, **args), added)
        with self.assertRaises(ValueError):
            self.service.confirm(supplement, **(args | {"actor": actors["workbench"]}))
        self.assertEqual(ws.snapshot(), committed)

        cold = ws.cli("show")
        current_pin = cold["pin"]
        self.assertEqual(cold["events"], [one, wire(two)])
        self.assertEqual(cold["configuration"]["resource_locks"]["console"], lock)
        self.assert_selection(cold, ws.inputs["supplement_pair"])
        self.assert_policy(ws, cold)
        reopened = ConfigurationService.open(ws.db, ws.origin, expected_pin=current_pin)
        self.assertEqual(wire(reopened.show(expected_pin=current_pin)), cold)
        for target in ("port/sensor", "port/console", "check/power.timing", "check/circuit.early_sim"):
            with self.subTest(target=target):
                model_query = reopened.query(target, expected_pin=current_pin, since_revision=winner["revision"])
                cli_query = ws.cli("query", "--pin", current_pin, "--target", target,
                                   "--since-revision", winner["revision"])
                self.assertEqual(wire(model_query), cli_query)
                expected_change = ({"mode/run", "port/sensor"} if target == "port/sensor" else set())
                self.assertEqual({r["id"] for r in model_query["comparison"]["changes"]}, expected_change)
                self.assertEqual([r["event_id"] for r in model_query["comparison"]["events"]],
                                 [two["event_id"]] if expected_change else [])
        console = reopened.query("port/console", expected_pin=current_pin, since_revision=base_rev)
        self.assertEqual(console["rows"]["port/console"]["lock"]["source"], lock["source"])
        self.assertIn(lock["source"] | {"basis": "workspace_confirmation", "event_id": one["event_id"]},
                      console["sources"])
        self.assertEqual(ws.snapshot(), committed)
        ws.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
