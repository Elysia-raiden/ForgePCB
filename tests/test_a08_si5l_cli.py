"""A08 baseline: real CLI establishes the independent three-lane truth table."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from a08_si5l_fixture import Si5lWorkspace, json_bytes


class Si5lAssertions:
    def assert_policy(self, ws, report):
        config = report["configuration"]
        rows = config["checks"]
        required, optional = (rows[ws.inputs[key]] for key in ("manual", "optional"))
        self.assertEqual((required["required"], required["execution"], required["state"],
                          required["setting_source"], required["evidence_status"]),
                         (True, "MANUAL", "MANUAL_PENDING", "policy", "UNKNOWN"))
        self.assertEqual((optional["required"], optional["execution"], optional["state"],
                          optional["setting_source"], optional["evidence_status"]),
                         (False, "DISABLED", "DISABLED", "draft", "UNKNOWN"))
        self.assertEqual(required["source"], asdict(ws.policy) | {"locator": "/checks/power.timing"})
        self.assertEqual(optional["source"], asdict(ws.policy) | {"locator": "/checks/circuit.early_sim"})
        gate = report["verification"]
        self.assertEqual(gate["gate"], "BLOCKED")
        self.assertEqual(gate["obligations"], [dict(check_id=ws.inputs["manual"],
            reason="manual_evidence_missing", evidence_status="UNKNOWN", execution="MANUAL", source=required["source"])])
        for row in (required, optional, gate):
            self.assertEqual({key: row[key] for key in ("candidates", "jobs", "calls", "reservations", "spend_micros")},
                             dict(candidates=0, jobs=0, calls=0, reservations=0, spend_micros=0))

    def assert_selection(self, report, expected):
        chosen = report["configuration"]["assignment"]["assignments"]
        self.assertEqual({name: chosen[name]["instance"] for name in chosen},
                         dict(debug="SWD", console=expected[0], sensor=expected[1]))

    def assert_dual_lock_conflict(self, ws, report, draft):
        self.assertEqual((report["status"], report["can_confirm"]), ("CONFLICT", False))
        self.assertEqual(report["configuration"]["assignment"]["status"], "INFEASIBLE")
        self.assertEqual(report["configuration"]["locks"]["debug"],
                         {"instance": "SWD", "source": asdict(ws.policy) | {"locator": "/locks/debug"}})
        locks = report["configuration"]["resource_locks"]
        intent = dict(reference="forgepcb.configuration-lock-intent", revision=report["revision"],
                      sha256=sha256(json_bytes(draft)).hexdigest())
        self.assertEqual({port: row["instance"] for port, row in locks.items()}, ws.inputs["conflict_locks"])
        self.assertTrue(all(row["code"] == "pad" for row in report["conflicts"]))
        pads = {row["resource"]: row["sides"] for row in report["conflicts"]}
        self.assertEqual(set(pads), set(ws.inputs["conflict_pads"]))
        for pad, expected_sides in ws.inputs["conflict_pads"].items():
            sides = {side["port"]: side for side in pads[pad]}
            self.assertCountEqual([(v["port"], v["role"], v["gpio"]) for v in sides.values()],
                                  [tuple(v) for v in expected_sides])
            for name, side in sides.items():
                self.assertEqual(side["instance"], ws.inputs["conflict_locks"][name])
                self.assertEqual(side["draft_locator"], "/requirements/ports/" + name)
                self.assertEqual(side["lock_source"], intent | {"locator": "/locks/" + name})
                self.assertEqual(side["pin_source"], asdict(ws.library) |
                                 {"locator": f"/functions/{side['instance']}/{side['role']}"})
                self.assertEqual(side["pad_source"], asdict(ws.library) | {"locator": "/pads/" + pad})
        self.assert_policy(ws, report)


class A08Si5lCliTests(Si5lAssertions, unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.ws = Si5lWorkspace(self, Path(area.name))

    def test_complete_same_parent_feasible_set_with_two_original_conflict_sides(self):
        ws = self.ws
        before = ws.snapshot()
        expected = {(a, b) for a, b, allowed in ws.inputs["candidate_pairs"] if allowed}
        observed = set()
        for console, sensor, allowed in ws.inputs["candidate_pairs"]:
            with self.subTest(console=console, sensor=sensor):
                candidate = ws.write(f"pair-{console}-{sensor}", ws.draft(pair=(console, sensor)))
                preview = ws.preview(candidate, feasible=allowed)
                self.assertEqual((preview["pin"], preview["can_confirm"]), (ws.initial["pin"], allowed))
                if preview["can_confirm"]:
                    self.assert_selection(preview, (console, sensor))
                    observed.add((console, sensor))
                else:
                    self.assertEqual({c["resource"] for c in preview["conflicts"]}, {"1", "20"})
                self.assert_policy(ws, preview)
        self.assertEqual(observed, expected)

        both = ws.draft(locks=ws.inputs["conflict_locks"])
        both_path = ws.write("double-locked", both)
        report = ws.preview(both_path, feasible=False)
        self.assertEqual((report["pin"], report["revision"]), (ws.initial["pin"], ws.initial["revision"]))
        self.assert_dual_lock_conflict(ws, report, both)
        with_locks = ws.draft(pair=ws.inputs["primary_pair"], locks={"console": ws.inputs["locked_console"]})
        ready = ws.preview(ws.write("independently-allowed", with_locks))
        self.assert_selection(ready, ws.inputs["primary_pair"])
        self.assertEqual(ready["configuration"]["locks"]["console"]["instance"], ws.inputs["locked_console"])
        self.assertEqual(ws.cli("show")["events"], [])
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_real_cli_other_actor_wins_stale_proposal_exact_retry_and_cold_related_diff(self):
        ws = self.ws
        actors, ops = (ws.inputs[k] for k in ("actors", "operations"))
        before = ws.snapshot()
        old_proposal = ws.write("formerly-legal", ws.draft(pair=ws.inputs["stale_pair"]))
        old = ws.preview(old_proposal)
        self.assert_selection(old, ws.inputs["stale_pair"])
        current_draft = ws.draft(pair=ws.inputs["primary_pair"], locks={"console": ws.inputs["locked_console"]})
        current_path = ws.write("owner-lock", current_draft)
        current = ws.preview(current_path)
        self.assertEqual((old["pin"], current["pin"]), (ws.initial["pin"], ws.initial["pin"]))
        self.assertNotEqual(old["preview_digest"], current["preview_digest"])
        self.assertEqual(ws.snapshot(), before)

        committed = ws.confirm(current_path, current, actors["cli"], ops["winning"])
        event = committed["event"]
        self.assertEqual((committed["state"], event["parent_revision"], event["changed_ids"]),
                         ("COMMITTED", ws.initial["revision"], ["configuration"]))
        self.assertEqual({k: committed["confirmation"][k] for k in ("actor", "operation_id", "pin")},
                         dict(actor=actors["cli"], operation_id=ops["winning"], pin=current["pin"]))
        after = ws.snapshot()
        self.assertNotEqual(before[ws.db.name], after[ws.db.name])
        for item in (ws.origin, ws.ledger_file):
            self.assertEqual(before[item.name], after[item.name])

        self.assertEqual(ws.confirm(current_path, current, actors["cli"], ops["winning"]), committed)
        self.assertEqual(ws.confirm(old_proposal, old, actors["model"], ops["stale"], code=2)["status"], "ERROR")
        self.assertEqual(ws.confirm(current_path, current, actors["model"], ops["winning"], code=2)["status"], "ERROR")
        self.assertEqual(ws.confirm(old_proposal, current, actors["cli"], ops["winning"], code=2)["status"], "ERROR")
        self.assertEqual(ws.snapshot(), after)

        cold = ws.cli("show")
        self.assertEqual(cold["events"], [event])
        self.assertEqual(cold["last_confirmation"], committed)
        self.assertEqual(cold["configuration"], current["configuration"])
        self.assertNotEqual(cold["pin"], ws.initial["pin"])
        self.assert_policy(ws, cold)
        self.assertEqual(ws.cli("show", "--pin", ws.initial["pin"], code=2)["status"], "ERROR")
        excluded = ws.preview(old_proposal, feasible=False)
        self.assertEqual((excluded["pin"], excluded["can_confirm"]), (cold["pin"], False))
        conflict, = excluded["conflicts"]
        self.assertEqual((conflict["code"], conflict["port"], conflict["instance"]),
                         ("locked_instance_excluded", "console", ws.inputs["locked_console"]))
        source = cold["configuration"]["resource_locks"]["console"]["source"]
        self.assertEqual(conflict["source"], source)

        diff = ws.cli("query", "--pin", cold["pin"], "--target", "port/console",
                      "--since-revision", ws.initial["revision"])
        self.assertEqual((diff["status"], diff["pin"], diff["target"]), ("OK", cold["pin"], "port/console"))
        self.assertEqual(diff["rows"]["port/console"]["resource_lock"],
                         cold["configuration"]["resource_locks"]["console"])
        self.assertIn(source | {"basis": "workspace_confirmation", "event_id": event["event_id"]}, diff["sources"])
        self.assertEqual(diff["comparison"]["base_revision"], ws.initial["revision"])
        self.assertEqual({row["id"] for row in diff["comparison"]["changes"]}, {"port/console", "mode/run"})
        self.assertEqual([row["event_id"] for row in diff["comparison"]["events"]], [event["event_id"]])
        self.assertEqual((diff["generation"], diff["event_checkpoint"]),
                         (cold["generation"], cold["event_checkpoint"]))
        self.assertEqual(ws.snapshot(), after)
        ws.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
