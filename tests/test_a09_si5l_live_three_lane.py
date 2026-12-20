"""A09: real Tk controls and real CLI on one persisted independent Workspace.

The only substituted surface is the OS file picker (a fixed local test path).
There is no mocked service, widget, verification result, runtime or model. The
model role is a declared synthetic CLI actor, not a model invocation. With
FORGEPCB_REQUIRE_GUI_TESTS=1, missing Tk or a display is an error, not a pass.
"""
from contextlib import closing, contextmanager
from copy import copy, deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.context_ledger import Ledger
from forgepcb.workbench_gui import Workbench

from a08_si5l_fixture import ROOT, Si5lWorkspace, cli_env, json_bytes
from test_a08_si5l_cli import Si5lAssertions


def wire(value):
    return json.loads(json_bytes(value))


def backup_database(source, destination):
    """Real SQLite backup, never a shared handle, link or new project init."""
    with (closing(sqlite3.connect(source.resolve(strict=True).as_uri() + "?mode=ro", uri=True)) as reader,
          closing(sqlite3.connect(destination)) as writer):
        reader.backup(writer)


class P0ModelReference(Si5lAssertions):
    def confirm_independent_p0_model(self, ws):
        p0 = ws.initial["pin"]
        initial = ws.cli("show", "--pin", p0)
        self.assertEqual(initial["events"], [])
        before = ws.snapshot()
        # Keep one exact P0 origin and pin, but no shared DB, anchor, budget
        # file or connection. This fork is test-only and starts before either
        # branch writes. It is not cloning access to a person's project.
        alternate = copy(ws)
        root = ws.work.parent / "独立 P0 模型 CLI 分支"
        root.mkdir()
        alternate.work = root / "work"
        alternate.authored = root / "drafts"
        alternate.runtime_vacant = root / "no runtime"
        for directory in (alternate.work, alternate.authored, alternate.runtime_vacant):
            directory.mkdir()
        alternate.db = alternate.work / ws.db.name
        alternate.origin = alternate.work / ws.origin.name
        alternate.ledger_file = alternate.work / ws.ledger_file.name
        backup_database(ws.db, alternate.db)
        backup_database(ws.ledger_file, alternate.ledger_file)
        alternate.origin.write_bytes(ws.origin.read_bytes())
        alternate.ledger = Ledger(alternate.ledger_file, ws.ledger.budget, expected=ws.empty_ledger["checkpoint"])
        for original, copied in ((ws.db, alternate.db), (ws.origin, alternate.origin),
                                 (ws.ledger_file, alternate.ledger_file)):
            self.assertFalse(original.samefile(copied))
        self.assertEqual(alternate.origin.read_bytes(), ws.origin.read_bytes())
        self.assertEqual(alternate.cli("show", "--pin", p0), initial)
        self.assertEqual(alternate.ledger.audit(), ws.ledger.audit())

        # Independent authored primary pair shared by both physical paths.
        # The model does not declare a project user lock. The GUI path will
        # explicitly add it later (never substitute it into this branch).
        pure = ws.draft(pair=ws.inputs["primary_pair"])
        source = ws.write("a09-p0-model-shared-original", pure)
        branch_draft = alternate.authored / source.name
        branch_draft.write_bytes(source.read_bytes())
        self.assertEqual(branch_draft.read_bytes(), source.read_bytes())
        cross = ws.cli("preview", "--pin", p0, "--draft", source)
        proposed = alternate.cli("preview", "--pin", p0, "--draft", branch_draft)
        self.assertEqual(proposed, cross)
        self.assert_selection(proposed, ws.inputs["primary_pair"])
        self.assert_policy(ws, proposed)
        branch_before = alternate.snapshot()
        actor = ws.inputs["actors"]["model"]
        committed = alternate.confirm(branch_draft, proposed, actor, "a09-pure-model-p0")
        cold = alternate.cli("show")
        event, = cold["events"]
        self.assertEqual((committed["state"], committed["event"], committed["previous_configuration"]),
                         ("COMMITTED", event, None))
        self.assertEqual((event["sequence"], event["parent_event_id"], event["parent_revision"],
                          event["snapshot_kind"], event["changed_ids"]),
                         (1, None, initial["revision"], "logical", ["configuration"]))
        who = committed["confirmation"]
        self.assertEqual((who["actor"], who["pin"], who["preview_digest"]),
                         (actor, p0, proposed["preview_digest"]))
        self.assertEqual(cold["configuration"], proposed["configuration"])
        self.assertNotIn("resource_locks", cold["configuration"])
        self.assertEqual(set(cold["configuration"]["locks"]), {"debug"})
        self.assertNotEqual(cold["pin"], p0)
        branch_after = alternate.snapshot()
        self.assertNotEqual(branch_after[alternate.db.name], branch_before[alternate.db.name])
        for path in (alternate.origin, alternate.ledger_file):
            self.assertEqual(branch_before[path.name], branch_after[path.name])
        self.assertEqual(alternate.confirm(branch_draft, proposed, actor, "a09-pure-model-p0"), committed)
        self.assertEqual(alternate.snapshot(), branch_after)
        self.assertEqual(ws.cli("show", "--pin", p0), initial)
        self.assertEqual(ws.snapshot(), before)
        alternate.assert_no_runtime()
        return alternate, cold

    def compare_independent_p0_writes(self, ws, pure, gui):
        m_event, = pure["events"]
        g_event, = gui["events"]
        equal_parent = ("project_id", "parent_revision", "parent_event_id", "parent_hash", "before_refs",
                        "kind", "snapshot_kind", "sequence", "changed_ids")
        self.assertEqual({key: m_event[key] for key in equal_parent}, {key: g_event[key] for key in equal_parent})
        for key in ("event_id", "operation_id", "revision", "after_refs", "cause_id", "snapshot_hash"):
            self.assertNotEqual(m_event[key], g_event[key])
        self.assertEqual(pure["generation"], gui["generation"])
        self.assertNotEqual(pure["pin"], gui["pin"])
        self.assertNotEqual(pure["event_checkpoint"], gui["event_checkpoint"])
        pure_receipt = pure["last_confirmation"]["confirmation"]
        gui_receipt = gui["last_confirmation"]["confirmation"]
        self.assertEqual((pure_receipt["pin"], gui_receipt["pin"]), (ws.initial["pin"], ws.initial["pin"]))
        self.assertEqual((pure_receipt["actor"], gui_receipt["actor"]),
                         (ws.inputs["actors"]["model"], ws.inputs["actors"]["workbench"]))
        self.assertNotEqual(pure_receipt["preview_digest"], gui_receipt["preview_digest"])

        # Identical physical assignments, policy, checked obligations and
        # registered sources; only the explicitly GUI-confirmed port lock
        # explains the software configuration's substantive difference.
        visible = deepcopy(gui["configuration"])
        only_gui_lock = visible.pop("resource_locks")
        self.assertEqual(set(only_gui_lock), {"console"})
        self.assertEqual(only_gui_lock["console"]["instance"], ws.inputs["locked_console"])
        self.assertEqual(visible["locks"].pop("console")["source"], only_gui_lock["console"]["source"])
        self.assertEqual(visible, pure["configuration"])
        self.assertEqual(gui["verification"], pure["verification"])
        self.assertEqual(gui["sources"], pure["sources"])


class A09PureModelP0Tests(P0ModelReference, unittest.TestCase):
    def test_real_model_role_cli_can_confirm_an_independent_exact_p0_branch(self):
        with TemporaryDirectory() as directory:
            ws = Si5lWorkspace(self, Path(directory))
            self.confirm_independent_p0_model(ws)
            ws.assert_no_runtime()


class A09LiveThreeLane(P0ModelReference, unittest.TestCase):
    @contextmanager
    def live_window(self, ws, pin):
        try:
            import tkinter as tk
        except ImportError as error:
            self.display_unavailable(error)
        try:
            root = tk.Tk()
        except tk.TclError as error:
            self.display_unavailable(error)
        try:
            app = Workbench(root, ConfigurationService.open)
            # This is the same pre-pinned open used by the workbench dispatcher;
            # no fake ConfigurationService or transient Workspace is involved.
            def open_at(db, origin):
                svc = ConfigurationService.open(db, origin, expected_pin=pin)
                return svc, svc.show(expected_pin=pin)
            self.assertTrue(app.open_workspace(ws.db, ws.origin, opener=open_at), app.status.get())
            root.update()
            self.assertTrue(root.winfo_ismapped())
            self.assertEqual(app.snapshot["pin"], pin)
            yield app
        finally:
            root.destroy()  # Release GUI resources before the temporary directory is removed.

    def display_unavailable(self, error):
        message = f"真实 Tk 控件验收未运行：{error}"
        if os.environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
            self.fail(message)
        self.skipTest(message)

    @staticmethod
    def text(widget):
        return widget.get("1.0", "end-1c")

    def operate(self, app, button):
        self.assertFalse(button.instate(("disabled",)))
        button.invoke()
        app.root.update()

    def select(self, app, widget, value):
        self.assertIn(value, widget.cget("values"))
        widget.set(value)
        widget.event_generate("<<ComboboxSelected>>", when="tail")
        app.root.update()

    def load(self, app, path):
        app.tabs.select(app.edit_page)
        app.root.update()
        # The real action still authenticates/parses the unchanged fixture bytes.
        with patch.object(app.dialog, "askopenfilename", return_value=str(path)) as chooser:
            self.operate(app, app.load_button)
        chooser.assert_called_once()
        self.assertEqual(app.draft, json.loads(path.read_bytes()))
        self.assertIsNone(app.candidate)

    def compare_preview(self, ws, gui, cli, pair, *, feasible):
        self.assertEqual(wire(gui.preview_result), cli)
        self.assert_policy(ws, cli)
        contents = self.text(gui.details)
        for literal in ("预检父针：" + cli["pin"], "当前验证：阻断",
                        "待决 power.timing：必需手动验证缺证",
                        "检查 power.timing：必需 · 手动 · 证据 未知",
                        "检查 circuit.early_sim：可选 · 关闭 · 证据 未知",
                        ws.library.sha256, ws.policy.sha256):
            self.assertIn(literal, contents)
        self.assertEqual(not gui.confirm_button.instate(("disabled",)), feasible)
        if feasible:
            self.assert_selection(cli, pair)
            self.assertEqual(gui.candidate.digest, cli["preview_digest"])
            self.assertEqual(gui.candidate.pin, cli["pin"])
            for port, instance in zip(("debug", "console", "sensor"), ("SWD", *pair), strict=True):
                self.assertIn(f"  {port} → {instance}\n", contents)
        else:
            self.assertIsNone(gui.candidate)
            self.assertNotIn("合法候选（共享服务已核", contents)
            self.assertIn("试配冲突 · 不可提交", contents)

    def cold_gui(self, ws, pin):
        # A genuinely fresh interpreter creates mapped Tk controls and reads
        # back the original Workspace. No file chooser or test driver is reused.
        script = """
import json, sys
from pathlib import Path
import tkinter as tk
from forgepcb.configuration_service import ConfigurationService
from forgepcb.context_ledger import Ledger
from forgepcb.workbench_gui import Workbench
db, origin, pin, optional = sys.argv[1:]
root = tk.Tk()
try:
    app = Workbench(root, ConfigurationService.open)
    def opener(database, anchor):
        service = ConfigurationService.open(database, anchor, expected_pin=pin)
        return service, service.show(expected_pin=pin)
    if not app.open_workspace(Path(db), Path(origin), opener=opener):
        raise RuntimeError(app.status.get())
    root.update()
    assert root.winfo_ismapped()
    app.tabs.select(app.data_page)
    app.query_target_value.set("port/console")
    app.query_button.invoke()
    root.update()
    app.tabs.select(app.feature_page)
    app.check.set(optional)
    app.check.event_generate("<<ComboboxSelected>>", when="tail")
    root.update()
    print(json.dumps(dict(snapshot=app.snapshot, disabled=app.confirm_button.instate(("disabled",)),
        overview=app.overview.get("1.0","end-1c"), query=app.query_result.get("1.0","end-1c"),
        features=app.feature_detail.get("1.0","end-1c")), ensure_ascii=True))
finally:
    root.destroy()
"""
        child = subprocess.run(
            [sys.executable, "-S", "-B", "-c", script, str(ws.db), str(ws.origin), pin, ws.inputs["optional"]],
            cwd=ROOT, env=cli_env(), capture_output=True, encoding="utf-8", timeout=45)
        self.assertEqual((child.returncode, child.stderr), (0, ""), child.stdout)
        self.assertEqual(len(child.stdout.splitlines()), 1)
        return json.loads(child.stdout)

    def test_same_parent_tk_and_model_cli_then_actual_gui_lock_and_actual_cli_supplement(self):
        # Run the display check before creating any project in a no-display
        # environment, through the actual Tk type rather than a Tcl-only fake.
        try:
            import tkinter as tk
            probe = tk.Tk()
        except (ImportError, RuntimeError) as error:
            self.display_unavailable(error)
        except tk.TclError as error:
            self.display_unavailable(error)
        else:
            probe.update_idletasks()  # Let ttk finish its pending theme setup before destroy.
            probe.destroy()

        with TemporaryDirectory() as directory:
            ws = Si5lWorkspace(self, Path(directory))
            actors, ops = (ws.inputs[key] for key in ("actors", "operations"))
            p0 = ws.initial["pin"]
            before = ws.snapshot()
            model_branch, pure_model = self.confirm_independent_p0_model(ws)
            model_after = model_branch.snapshot()
            feasible = {(a, b) for a, b, allowed in ws.inputs["candidate_pairs"] if allowed}
            gui_feasible, cli_feasible = set(), set()
            old_preview = old_path = None
            with self.live_window(ws, p0) as gui:
                gui.tabs.select(gui.edit_page)
                gui.root.update()
                gui.actor.insert(0, actors["workbench"])
                gui.root.update()
                for a, b, allowed in ws.inputs["candidate_pairs"]:
                    pair = (a, b)
                    path = ws.write("a09-pair-" + a + "-" + b, ws.draft(pair=pair))
                    cli = ws.cli("preview", "--pin", p0, "--draft", path, code=0 if allowed else 1)
                    self.load(gui, path)
                    self.operate(gui, gui.preview_button)
                    self.compare_preview(ws, gui, cli, pair, feasible=allowed)
                    if gui.candidate is not None:
                        gui_feasible.add(pair)
                    if cli["can_confirm"]:
                        cli_feasible.add(pair)
                    if list(pair) == ws.inputs["stale_pair"]:
                        old_path, old_preview = path, cli
                self.assertEqual((gui_feasible, cli_feasible), (feasible, feasible))
                self.assertIsNotNone(old_preview)
                self.assertTrue(old_preview["can_confirm"])

                double = ws.draft(locks=ws.inputs["conflict_locks"])
                path = ws.write("a09-conflicting-user-locks", double)
                cli = ws.cli("preview", "--pin", p0, "--draft", path, code=1)
                self.load(gui, path)
                self.operate(gui, gui.preview_button)
                self.compare_preview(ws, gui, cli, (), feasible=False)
                self.assert_dual_lock_conflict(ws, cli, double)
                rendered = self.text(gui.details)
                intent = sha256(json_bytes(double)).hexdigest()
                for evidence in ("PB6", "PB7", "/pads/20", "/pads/1", "/locks/console", "/locks/sensor",
                                 "/functions/USART1/TX", "/functions/I2C1/SDA", intent,
                                 "console：本次草稿 USART1 → USART2", "sensor：本次草稿 I2C1 → I2C2",
                                 "须手动改本次草稿锁并重新预检"):
                    self.assertIn(evidence, rendered)
                self.assertEqual(ws.snapshot(), before)
                self.assertEqual(ws.cli("show", "--pin", p0)["events"], [])

                # The actual GUI user edits a resource lock and the feature
                # policy, then submits from the same original P0.
                winning = ws.draft(pair=ws.inputs["primary_pair"],
                                   locks={"console": ws.inputs["locked_console"]})
                expected_path = ws.write("a09-independent-exact-winner", winning)
                win_preview = ws.cli("preview", "--pin", p0, "--draft", expected_path)
                gui_open = ws.draft(pair=ws.inputs["primary_pair"])
                gui_open["checks"][ws.inputs["optional"]] = "AUTO"
                self.load(gui, ws.write("a09-before-ui-edits", gui_open))
                self.select(gui, gui.port, "console")
                self.select(gui, gui.lock, ws.inputs["locked_console"])
                self.assertTrue(gui.preview_button.instate(("disabled",)))
                self.operate(gui, gui.apply_button)
                gui.tabs.select(gui.feature_page)
                gui.root.update()
                self.select(gui, gui.check, ws.inputs["optional"])
                self.select(gui, gui.policy, "关闭")
                self.operate(gui, gui.feature_preview_button)
                self.compare_preview(ws, gui, win_preview, ws.inputs["primary_pair"], feasible=True)
                self.assertEqual(gui.candidate.draft, winning)
                self.assertIn("共享服务对草稿的预检：可选 · 关闭 · 证据 未知", self.text(gui.feature_detail))
                self.assertEqual(ws.snapshot(), before)
                self.operate(gui, gui.feature_review_button)
                self.operate(gui, gui.confirm_button)
                first = ws.cli("show")
                (e1,) = first["events"]
                accepted = first["last_confirmation"]
                self.assertEqual(wire(gui.snapshot), first)
                self.assertEqual((e1["parent_revision"], e1["changed_ids"]), (ws.initial["revision"], ["configuration"]))
                receipt = accepted["confirmation"]
                self.assertEqual((receipt["actor"], receipt["pin"], receipt["preview_digest"]),
                                 (actors["workbench"], p0, win_preview["preview_digest"]))
                self.assertEqual(first["configuration"], win_preview["configuration"])
                self.assert_policy(ws, first)
                self.compare_independent_p0_writes(ws, pure_model, first)
                self.assertEqual(model_branch.cli("show"), pure_model)
                self.assertEqual(model_branch.snapshot(), model_after)
                self.assertTrue(gui.confirm_button.instate(("disabled",)))
                after_first = ws.snapshot()
                self.assertNotEqual(after_first[ws.db.name], before[ws.db.name])
                gui.confirm_button.invoke()  # Second press after the true readback must be inert.
                gui.root.update()
                self.assertEqual(ws.snapshot(), after_first)
                for path in (ws.origin, ws.ledger_file):
                    self.assertEqual(after_first[path.name], before[path.name])

                # Same actual CLI can replay the exact GUI request, but cannot
                # submit its formerly legal standalone preview over the GUI lock.
                self.assertEqual(ws.confirm(expected_path, win_preview, actors["workbench"],
                                            receipt["operation_id"]), accepted)
                self.assertEqual(ws.confirm(old_path, old_preview, actors["model"], ops["stale"],
                                            code=2)["status"], "ERROR")
                fresh_old = ws.cli("preview", "--pin", first["pin"], "--draft", old_path, code=1)
                denied, = fresh_old["conflicts"]
                lock = first["configuration"]["resource_locks"]["console"]
                self.assertEqual((denied["code"], denied["source"]), ("locked_instance_excluded", lock["source"]))
                self.assertEqual(ws.snapshot(), after_first)

                # The separate authorized CLI actor actually commits the
                # legitimate scope-local supplement; it cannot write the user's lock.
                path = ws.write("a09-real-model-cli-supplement", ws.draft(pair=ws.inputs["supplement_pair"]))
                proposed = ws.cli("preview", "--pin", first["pin"], "--draft", path)
                self.assertEqual(proposed["configuration"]["resource_locks"]["console"], lock)
                added = ws.confirm(path, proposed, actors["model"], ops["model"])
                e2 = added["event"]
                self.assertEqual((e2["parent_revision"], e2["changed_ids"], added["confirmation"]["actor"]),
                                 (first["revision"], ["configuration"], actors["model"]))
            # The original Tk root has been destroyed. Re-create the workbench
            # in a new real Python process after the CLI writer exits.
            cold = ws.cli("show")
            after_second = ws.snapshot()
            self.assertEqual(cold["events"], [e1, e2])
            self.assertEqual(ws.confirm(path, proposed, actors["model"], ops["model"]), added)
            self.assertEqual(cold["configuration"]["resource_locks"]["console"], lock)
            self.assert_selection(cold, ws.inputs["supplement_pair"])
            self.assert_policy(ws, cold)
            from_gui = self.cold_gui(ws, cold["pin"])
            self.assertEqual(from_gui["snapshot"], cold)
            self.assertTrue(from_gui["disabled"])
            for literal in (cold["pin"], "已存事件：2", actors["model"], "power.timing", "必需手动验证缺证"):
                self.assertIn(literal, from_gui["overview"])
            # The pane exposes source identity/locator; the CLI query below
            # independently proves its linked first engineering event.
            for literal in (cold["pin"], "port/console", "USART2", "/locks/console",
                            lock["source"]["sha256"]):
                self.assertIn(literal, from_gui["query"])
            self.assertIn("已存策略：可选 · 关闭 · 证据 未知", from_gui["features"])

            for target in ("port/console", "port/sensor", "check/power.timing", "check/circuit.early_sim"):
                rows = ws.cli("query", "--pin", cold["pin"], "--target", target, "--since-revision", first["revision"])
                expected_ids = {"mode/run", "port/sensor"} if target == "port/sensor" else set()
                self.assertEqual({r["id"] for r in rows["comparison"]["changes"]}, expected_ids)
                self.assertEqual([r["event_id"] for r in rows["comparison"]["events"]],
                                 [e2["event_id"]] if expected_ids else [])
                if target == "port/console":
                    self.assertIn(lock["source"] | {"basis": "workspace_confirmation", "event_id": e1["event_id"]},
                                  rows["sources"])
            # This is a read/preview/configuration test. Do not infer runtime
            # proof from a missing planning source, policy UNKNOWN, or a zero ledger.
            self.assertEqual((cold["verification_plan"]["status"], cold["verification_plan"]["reason"]),
                             ("UNKNOWN", "planning_source_missing"))
            self.assertEqual(ws.snapshot(), after_second)
            self.assertEqual(ws.snapshot()[ws.ledger_file.name], before[ws.ledger_file.name])
            self.assertEqual(model_branch.cli("show"), pure_model)
            self.assertEqual(model_branch.snapshot(), model_after)
            model_branch.assert_no_runtime()
            ws.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
