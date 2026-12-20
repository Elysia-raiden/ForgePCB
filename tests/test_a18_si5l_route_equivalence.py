"""Equal inputs, distinct audit actors: real CLI and real Tk on four isolated P0 branches.

Tk is required on the dedicated display lane (FORGEPCB_REQUIRE_GUI_TESTS=1).
No route uses a model, simulator, fake Workspace, or synthesized authority.
"""

from copy import copy, deepcopy
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb.context_ledger import Ledger
from a08_si5l_fixture import Si5lWorkspace
from test_a08_si5l_cli import Si5lAssertions
import test_a09_si5l_live_three_lane as baseline
import test_a16_hostless_user_journey as hostless


class _Evidence(Si5lAssertions):
    def fork(self, ws, path):
        """Same exact already-initialized logical parent; separate physical stores."""
        alternate = copy(ws)
        alternate.work, alternate.authored, alternate.runtime_vacant = (
            path / "工作区", path / "草稿", path / "无运行")
        for folder in (alternate.work, alternate.authored, alternate.runtime_vacant):
            folder.mkdir(parents=True)
        alternate.db, alternate.origin, alternate.ledger_file = (
            alternate.work / item.name for item in (ws.db, ws.origin, ws.ledger_file))
        baseline.backup_database(ws.db, alternate.db)
        baseline.backup_database(ws.ledger_file, alternate.ledger_file)
        alternate.origin.write_bytes(ws.origin.read_bytes())
        alternate.ledger = Ledger(alternate.ledger_file, ws.ledger.budget, expected=ws.empty_ledger["checkpoint"])
        for original, branch in ((ws.db, alternate.db), (ws.origin, alternate.origin),
                                 (ws.ledger_file, alternate.ledger_file)):
            self.assertFalse(original.samefile(branch))
        self.assertEqual(alternate.cli("show", "--pin", ws.initial["pin"]), ws.cli("show", "--pin", ws.initial["pin"]))
        alternate.assert_no_runtime()
        return alternate

    def phase_input(self, ws, phase):
        pair = ws.inputs["primary_pair" if phase == 1 else "supplement_pair"]
        locks = {"console": ws.inputs["locked_console"]} if phase == 1 else {}
        return ws.draft(pair=pair, locks=locks)

    def probe(self, ws, preview, phase, parent):
        if phase == 1:
            seen = set()
            for console, sensor, feasible in ws.inputs["candidate_pairs"]:
                pair = (console, sensor)
                report = preview(ws.draft(pair=pair), feasible)
                self.assertEqual((report["pin"], report["can_confirm"]), (parent["pin"], feasible))
                self.assert_policy(ws, report)
                if feasible:
                    self.assert_selection(report, pair)
                    seen.add(pair)
                else:
                    self.assertEqual({row["resource"] for row in report["conflicts"]},
                                     set(ws.inputs["conflict_pads"]))
            self.assertEqual(seen, {(a, b) for a, b, ok in ws.inputs["candidate_pairs"] if ok})
            bad = ws.draft(locks=ws.inputs["conflict_locks"])
            report = preview(bad, False)
            self.assert_dual_lock_conflict(ws, report, bad)
            conflicts = tuple(sorted((row["resource"], tuple(sorted(
                (side["port"], side["instance"], side["role"], side["gpio"], side["draft_locator"],
                 side["lock_source"]["locator"], side["pin_source"]["locator"], side["pad_source"]["locator"])
                for side in row["sides"]))) for row in report["conflicts"]))
            return conflicts, tuple(sorted(seen))

        # This pair was feasible at P0, but cannot cross the first real lock.
        stale = preview(ws.draft(pair=ws.inputs["stale_pair"]), False)
        denial, = stale["conflicts"]
        lock = parent["configuration"]["resource_locks"]["console"]
        self.assertEqual((denial["code"], denial["port"], denial["instance"], denial["source"]),
                         ("locked_instance_excluded", "console", lock["instance"], lock["source"]))
        self.assert_policy(ws, stale)
        return denial["code"], denial["port"], denial["instance"], denial["draft_locator"]

    def cli_step(self, ws, phase, parent, label):
        stable = ws.snapshot()
        ordinal = 0

        def preview(draft, feasible):
            nonlocal ordinal
            ordinal += 1
            path = ws.write(f"{label}-probe-{ordinal}", draft)
            return ws.cli("preview", "--draft", path, "--pin", parent["pin"], code=0 if feasible else 1)

        observations = self.probe(ws, preview, phase, parent)
        revised = ws.write(f"{label}-revised", self.phase_input(ws, phase))
        ready = ws.cli("preview", "--draft", revised, "--pin", parent["pin"])
        self.assertTrue(ready["can_confirm"])
        self.assertEqual(ws.snapshot(), stable)
        actor, operation = f"{label} · CLI 合成操作者", "a18-cli-" + label
        receipt = ws.confirm(revised, ready, actor, operation)
        self.assertEqual((receipt["state"], receipt["confirmation"]["operation_id"]), ("COMMITTED", operation))
        after = ws.cli("show")
        self.assertEqual(after["last_confirmation"], receipt)
        return self.assert_step(ws, parent, after, ready, phase, actor, observations)

    def assert_step(self, ws, parent, head, preview, phase, actor, observations):
        event = head["events"][-1]
        approval = head["last_confirmation"]["confirmation"]
        self.assertEqual(head["events"][:-1], parent["events"])
        old_event = parent["events"][-1]["event_id"] if parent["events"] else None
        self.assertEqual((event["sequence"], event["parent_event_id"], event["parent_revision"],
                          event["kind"], event["snapshot_kind"], event["changed_ids"]),
                         (phase, old_event, parent["revision"], "logic_committed", "logical", ["configuration"]))
        self.assertEqual((approval["actor"], approval["pin"], approval["operation_id"], approval["preview_digest"]),
                         (actor, parent["pin"], event["operation_id"], preview["preview_digest"]))
        self.assertTrue(event["operation_id"])
        self.assertEqual(head["configuration"], preview["configuration"])
        self.assert_selection(head, ws.inputs["primary_pair" if phase == 1 else "supplement_pair"])
        self.assert_policy(ws, head)
        config = head["configuration"]
        self.assertEqual(set(config["resource_locks"]), {"console"})
        owner_lock = config["resource_locks"]["console"]
        self.assertEqual((owner_lock["instance"], owner_lock["source"]["locator"]),
                         (ws.inputs["locked_console"], "/locks/console"))
        self.assertEqual(config["locks"]["console"]["source"], owner_lock["source"])
        self.assertEqual(config["locks"]["debug"], dict(instance="SWD", source=asdict(ws.policy) | {"locator": "/locks/debug"}))
        if phase == 2:
            self.assertEqual(owner_lock, parent["configuration"]["resource_locks"]["console"])
        ws.assert_no_runtime()
        return head, observations

    def cold_semantics(self, ws, head):
        stable = ws.snapshot()
        live = ws.cli("show", "--pin", head["pin"], "--include-logical")
        self.assertEqual(live["events"], head["events"])
        self.assertEqual(live["configuration"], head["configuration"])
        self.assertEqual(live["configuration_status"], "CONFIRMED_CURRENT")
        config = live["configuration"]
        original_lock = config["resource_locks"]["console"]
        res = ws.cli("query", "--target", "port/console", "--pin", head["pin"],
                     "--since-revision", ws.initial["revision"])
        self.assertEqual(res["rows"]["port/console"]["resource_lock"], original_lock)
        self.assertIn(original_lock["source"] | {"basis": "workspace_confirmation", "event_id": head["events"][0]["event_id"]},
                      res["sources"])
        modes = config["assignment"]
        facts = live["logical"]["circuits"]
        nets = tuple((circuit["id"], part["id"], tuple(sorted(map(tuple, part["pins"]))))
                     for circuit in facts for part in circuit["parts"])
        self.assertEqual(nets, (("synthetic", "input", (("n", "ground"), ("p", "supply"))),))
        plan = live["verification_plan"]
        self.assertEqual((live["verification"]["gate"], plan["status"], plan["reason"]),
                         ("BLOCKED", "UNKNOWN", "planning_source_missing"))
        status = ws.cli("results", "--pin", head["pin"], code=1)
        self.assertEqual((status["status"], status["reason"], status["review"], status["rows"]),
                         ("UNVERIFIED", "si3_authority_unavailable", None, []))
        self.assertTrue(status["read_only"])
        self.assertFalse(status["authorizes_dispatch"] or status["authorizes_release"])
        ws.assert_no_runtime()
        self.assertEqual(ws.snapshot(), stable)
        # Compare resource and net facts, policy roles and evidence states,
        # not the route-specific operation, revision, cut or output hashes.
        return dict(assignments={port: (row["instance"], row["signals"]) for port, row in modes["assignments"].items()},
                    modes=modes["modes"], nets=nets, requirements=config["requirements"],
                    locks={port: (row["instance"], row["source"]["reference"], row["source"]["locator"])
                           for port, row in config["locks"].items()},
                    checks={name: tuple(row[key] for key in ("required", "execution", "state", "evidence_status"))
                            for name, row in config["checks"].items()},
                    gates=(live["verification"]["gate"], plan["status"], plan["reason"],
                           status["status"], status["reason"]))


class A18PublishedCliRouteTests(_Evidence, unittest.TestCase):
    def test_public_cli_two_actors_keep_the_same_explicit_lock_and_cold_gates(self):
        with TemporaryDirectory() as tmp:
            parent = Si5lWorkspace(self, Path(tmp))
            branch = self.fork(parent, Path(tmp) / "CLI 对照")
            frozen = parent.snapshot()
            p0 = branch.cli("show")
            first, _ = self.cli_step(branch, 1, p0, "cli-first")
            final, _ = self.cli_step(branch, 2, first, "cli-second")
            self.cold_semantics(branch, final)
            self.assertEqual(parent.snapshot(), frozen)


class A18RealThreeRouteTests(_Evidence, unittest.TestCase):
    # Reuse the genuine Windows-tested Tk/file-dialog drivers, not the
    # prior test's branch assumptions or isolated different-input writer.
    live_window = baseline.A09LiveThreeLane.live_window
    display_unavailable = baseline.A09LiveThreeLane.display_unavailable
    operate = baseline.A09LiveThreeLane.operate
    select = baseline.A09LiveThreeLane.select
    load = baseline.A09LiveThreeLane.load
    cold_gui = baseline.A09LiveThreeLane.cold_gui
    text = staticmethod(baseline.A09LiveThreeLane.text)
    _port = hostless.A16HostlessTkJourneyTests._port

    def gui_step(self, ws, phase, parent, label):
        stable = ws.snapshot()
        with self.live_window(ws, parent["pin"]) as app:
            ordinal = 0
            actor = f"{label} · GUI 合成操作者"
            app.tabs.select(app.edit_page)
            app.root.update()
            app.actor.delete(0, "end")
            app.actor.insert(0, actor)

            def preview(draft, feasible):
                nonlocal ordinal
                ordinal += 1
                self.load(app, ws.write(f"{label}-probe-{ordinal}", draft))
                self.operate(app, app.preview_button)
                self.assertEqual(not app.confirm_button.instate(("disabled",)), feasible)
                if not feasible:
                    shown = self.text(app.details)
                    self.assertIn("试配冲突 · 不可提交", shown)
                    if phase == 1 and draft.get("locks") == ws.inputs["conflict_locks"]:
                        for witness in ("PB6", "PB7", "/pads/20", "/pads/1", "/locks/console", "/locks/sensor"):
                            self.assertIn(witness, shown)
                return baseline.wire(app.preview_result)

            observations = self.probe(ws, preview, phase, parent)
            proposed = self.phase_input(ws, phase)
            start = deepcopy(proposed)
            start.pop("locks")
            if phase == 1:
                start["checks"][ws.inputs["optional"]] = "AUTO"
            else:
                start["requirements"]["ports"]["sensor"]["instances"] = ws.inputs["instances"]["sensor"]
            self.load(app, ws.write(f"{label}-before-form", start))
            if phase == 1:
                self.select(app, app.port, "console")
                self.select(app, app.lock, ws.inputs["locked_console"])
                self.operate(app, app.apply_button)
                app.tabs.select(app.feature_page)
                app.root.update()
                self.select(app, app.check, ws.inputs["optional"])
                self.select(app, app.policy, "关闭")
                self.operate(app, app.feature_preview_button)
                self.operate(app, app.feature_review_button)
            else:
                self._port(app, "sensor", ws.inputs["supplement_pair"][1])
                self.operate(app, app.preview_button)
            ready = baseline.wire(app.preview_result)
            self.assertTrue(ready["can_confirm"])
            self.assertEqual(baseline.wire(app.candidate.draft), proposed)
            self.assertEqual(ws.snapshot(), stable)
            self.operate(app, app.confirm_button)
            self.assertTrue(app.confirm_button.instate(("disabled",)))
            head = baseline.wire(app.snapshot)
            app.tabs.select(app.result_page)
            app.root.update()
            self.operate(app, app.result_summary_button)
            displayed = self.text(app.result_detail)
            for literal in ("正式送审资格：未核", "当前逻辑计划门禁：未核", "不是运行结果", "阻断"):
                self.assertIn(literal, displayed)
        return self.assert_step(ws, parent, head, ready, phase, actor, observations)

    def test_four_paths_from_exact_p0_have_the_same_business_facts(self):
        with TemporaryDirectory() as tmp:
            parent = Si5lWorkspace(self, Path(tmp))
            self.assertTrue(parent.origin.is_file())
            # Fail the strict real-display lane before running CLI branch writes
            # if Tk/window creation is not actually available.
            with self.live_window(parent, parent.initial["pin"]):
                pass
            frozen = parent.snapshot()
            p0 = parent.cli("show")
            witnessed, identified = [], set()
            for route in (("gui", "gui"), ("cli", "cli"), ("gui", "cli"), ("cli", "gui")):
                label = "-".join(route)
                with self.subTest(route=label):
                    ws = self.fork(parent, Path(tmp) / label)
                    current, findings = p0, []
                    for phase, interface in enumerate(route, 1):
                        previous = current
                        current, evidence = getattr(self, interface + "_step")(ws, phase, previous, f"{label}-{phase}")
                        findings.append(evidence)
                        identity = current["last_confirmation"]["confirmation"]
                        self.assertNotIn(identity["actor"], identified)
                        self.assertNotIn(identity["operation_id"], identified)
                        identified.update((identity["actor"], identity["operation_id"]))
                    saved = ws.snapshot()
                    comparison = self.cold_semantics(ws, current)
                    # New interpreter + mapped Tk after closing either writer.
                    cold = self.cold_gui(ws, current["pin"])
                    self.assertEqual(cold["snapshot"], current)
                    self.assertTrue(cold["disabled"])
                    self.assertIn("必需手动验证缺证", cold["overview"])
                    self.assertIn("/locks/console", cold["query"])
                    self.assertIn("已存策略：可选 · 关闭 · 证据 未知", cold["features"])
                    self.assertEqual(ws.snapshot(), saved)
                    witnessed.append((tuple(findings), comparison))
            self.assertEqual(len(witnessed), 4)
            self.assertEqual(witnessed, [witnessed[0]] * 4)
            self.assertEqual(len(identified), 16)
            self.assertEqual(parent.snapshot(), frozen)
            parent.assert_no_runtime()
