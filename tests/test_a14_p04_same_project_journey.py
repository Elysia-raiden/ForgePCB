"""One synthetic A14 journey, using existing CLI commands and a scoped P04 host.

The earliest authoring scaffold is Si5lWorkspace's independently supplied
{task, logical} bundle for config init. The CLI edit route still takes JSON
drafts. Actor values record who explicitly confirmed; they do not authenticate
a user, call a model, or grant P04 access. Only the separate synthetic host
provides P04's current read decision. No action is processed by this fixture.
"""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from a08_si5l_fixture import Si5lWorkspace
from forgepcb.__main__ import main
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access


GOALS = ("configuration",)
SCOPE = ("port/console", "port/debug", "port/sensor", "check/power.timing")
PROTECTED = ("title",)


class A14P04SameProjectJourneyTests(TestCase):
    def _continuation(self, ws, pin, host, *selection):
        output = StringIO()
        with redirect_stdout(output):
            status = main(["config", "continuation", "--db", str(ws.db), "--origin", str(ws.origin),
                           "--pin", pin, *selection], continuation_authorize=host)
        return status, json.loads(output.getvalue())

    def _assert_rendered_metrics(self, page, population):
        self.assertIs(page["read_only"], True)
        metrics = page["metrics"]
        self.assertEqual(metrics["utf8_bytes"], len(page["text"].encode("utf-8")))
        self.assertEqual(metrics["population"], population)
        return metrics

    def test_two_explicit_configuration_actors_then_cold_scoped_continuation(self):
        with TemporaryDirectory() as scratch:
            ws = Si5lWorkspace(self, Path(scratch))
            actors, operations = (ws.inputs[key] for key in ("actors", "operations"))
            unchanged = ws.snapshot()
            self.assertEqual(ws.cli("show")["configuration_status"], "NOT_CONFIGURED")
            pair = ("USART1", "I2C1")
            trial = ws.preview(ws.write("user-unadjusted", ws.draft(pair=pair)), feasible=False)
            self.assertEqual({row["code"] for row in trial["conflicts"]}, {"pad"})
            self.assertEqual(ws.snapshot(), unchanged)
            path = ws.write("user-adjusted", ws.draft(pair=ws.inputs["primary_pair"],
                            locks={"console": ws.inputs["locked_console"]}))
            preflight = ws.preview(path)
            self.assertEqual((preflight["pin"], preflight["can_confirm"]), (ws.initial["pin"], True))
            saved = ws.confirm(path, preflight, actors["cli"], operations["winning"])
            locked = ws.cli("show")
            self.assertEqual(locked["events"], [saved["event"]])
            self.assertEqual(saved["confirmation"]["actor"], actors["cli"])

            # The scoped host is fixture input, not granted by the CLI actor,
            # passed selector, or last confirmation. It pins each read.
            def host_for(pin):
                return lambda store: Access(store, ws.inputs["project"], pin, GOALS, SCOPE, PROTECTED)

            old_service = ConfigurationService.open(ws.db, ws.origin, expected_pin=locked["pin"])
            prior = old_service.continuation(authorize=host_for(locked["pin"]))
            self.assertEqual((prior.state, prior.cut.pin), ("CONTEXT", locked["pin"]))

            supplement = ws.draft(pair=ws.inputs["supplement_pair"])
            self.assertNotIn("locks", supplement)
            path = ws.write("delegated-sensor-supplement", supplement)
            preflight = ws.preview(path)
            self.assertEqual((preflight["pin"], preflight["can_confirm"]), (locked["pin"], True))
            added = ws.confirm(path, preflight, actors["model"], operations["model"])
            self.assertEqual(added["confirmation"]["actor"], actors["model"])
            self.assertNotEqual(added["confirmation"]["actor"], saved["confirmation"]["actor"])
            self.assertEqual(added["confirmation"]["pin"], locked["pin"])

            # Reopen with fresh CLI processes and then a new service handle.
            current = ws.cli("show")
            pin = current["pin"]
            self.assertEqual(current["project_id"], ws.inputs["project"])
            self.assertEqual(current["events"], [saved["event"], added["event"]])
            before_cfg, after_cfg = locked["configuration"], current["configuration"]
            before_assignment, after_assignment = (cfg["assignment"]["assignments"]
                                                    for cfg in (before_cfg, after_cfg))
            self.assertEqual((before_assignment["sensor"]["instance"], after_assignment["sensor"]["instance"]),
                             ("I2C1", "I2C2"))
            for port in ("console", "debug"):
                self.assertEqual(before_assignment[port], after_assignment[port])
                self.assertEqual(before_cfg["locks"][port], after_cfg["locks"][port])
            self.assertEqual(before_cfg["resource_locks"]["console"], after_cfg["resource_locks"]["console"])
            self.assertEqual(before_cfg["checks"], after_cfg["checks"])
            self.assertEqual(before_cfg["verification"], after_cfg["verification"])
            # The retained logical event is coarse-grained. The scoped read
            # below proves relevant row changes, not a generic JSON-path diff.
            self.assertEqual(current["events"][1]["changed_ids"], ["configuration"])
            stable = ws.snapshot()
            for fixed in (ws.origin, ws.ledger_file):
                self.assertEqual(stable[fixed.name], unchanged[fixed.name])
            sensor = ws.cli("query", "--pin", pin, "--target", "port/sensor",
                            "--since-revision", locked["revision"])
            self.assertEqual((sensor["status"], sensor["pin"], sensor["generation"], sensor["event_checkpoint"]),
                             ("OK", pin, current["generation"], current["event_checkpoint"]))
            self.assertEqual(sensor["rows"]["port/sensor"]["assignment"]["instance"], "I2C2")
            change_ids = ["mode/run", "port/sensor"]
            delta = sensor["comparison"]
            self.assertEqual([row["id"] for row in delta["changes"]], change_ids)
            event, = delta["events"]
            self.assertEqual(event["event_id"], added["event"]["event_id"])
            self.assertEqual([row["id"] for row in event["changes"]], change_ids)

            host = host_for(pin)
            cold = ConfigurationService.open(ws.db, ws.origin, expected_pin=pin)
            reassess = cold.continuation(authorize=host, prior=prior.cut)
            self.assertEqual(reassess.state, "REASSESS")
            self.assertEqual((reassess.cut.pin, reassess.cut.generation, reassess.cut.event_checkpoint),
                             (pin, current["generation"], current["event_checkpoint"]))
            self.assertIn("related_input_changed", reassess.reasons)
            targets = {row.name: row for row in reassess.targets}
            event, = targets["port/sensor"].events
            self.assertEqual((event.event_id, event.changed_ids), (added["event"]["event_id"], tuple(change_ids)))
            for target in ("port/console", "port/debug", "check/power.timing"):
                self.assertEqual((targets[target].changed_ids, targets[target].events), ((), ()))
            self.assertIn("manual_evidence_missing", targets["check/power.timing"].gaps)
            self.assertEqual(reassess.resource_locks, prior.resource_locks)
            self.assertEqual(reassess.object_locks, prior.object_locks)
            same_cut = cold.continuation(authorize=host, prior=reassess.cut)
            self.assertEqual(same_cut.state, "CONTEXT")
            self.assertTrue(all(row.events == () for row in same_cut.targets))
            timing = next(row for row in same_cut.targets if row.name == "check/power.timing")
            self.assertIn("manual_evidence_missing", timing.gaps)

            code, overview = self._continuation(ws, pin, host)
            self.assertEqual((code, overview["status"]), (0, "CURRENT"))  # No comparison baseline on this CLI.
            self.assertIn("保护 title：不得修改图签", overview["text"])
            self.assertIn("接口锁 console：USART2", overview["text"])
            self.assertIn("可展开详情", overview["text"])
            self.assertNotIn(saved["event"]["event_id"], overview["text"])
            summary = self._assert_rendered_metrics(overview, "all_sections")
            # The compact text represents the goal, title, two locks and
            # timing; the sixth distinct scoped item (sensor) is omitted.
            self.assertNotIn("port/sensor", overview["text"])
            self.assertEqual((summary["shown_objects"], summary["omitted_objects"]), (5, 1))
            self.assertEqual(summary["shown_rows"] + summary["omitted_rows"],
                             sum(section["rows"] for section in overview["sections"]))

            anchor = overview["view_anchor"]
            code, locks = self._continuation(ws, pin, host, "--section", "locks", "--view-anchor", anchor)
            self.assertEqual((code, locks["status"], locks["view_anchor"]), (0, "CURRENT", anchor))
            self.assertIn(saved["event"]["event_id"], locks["text"])
            self.assertNotIn(added["event"]["event_id"], locks["text"])
            lock_detail = self._assert_rendered_metrics(locks, "locks")
            self.assertEqual((lock_detail["shown_objects"], lock_detail["omitted_objects"]), (4, 0))

            code, attention = self._continuation(ws, pin, host, "--section", "attention", "--view-anchor", anchor)
            self.assertEqual((code, attention["status"], attention["view_anchor"]), (0, "CURRENT", anchor))
            self.assertIn("未决 check/power.timing：人工证据仍缺", attention["text"])
            self.assertIn("不派发检查", attention["text"])
            attention_detail = self._assert_rendered_metrics(attention, "attention")
            self.assertEqual((attention_detail["shown_objects"], attention_detail["omitted_objects"]), (1, 0))

            # Normal standalone CLI has no registered host. It must not
            # interpret unavailable as an empty task or no remaining work.
            unhosted = ws.cli("continuation", "--pin", pin, code=1)
            self.assertEqual(unhosted["status"], "UNVERIFIED")
            self.assertNotIn("view_anchor", unhosted)
            absent = self._assert_rendered_metrics(unhosted, None)
            self.assertIsNone(absent["shown_objects"])
            self.assertIsNone(absent["omitted_objects"])
            self.assertEqual(ws.snapshot(), stable)
            ws.assert_no_runtime()
