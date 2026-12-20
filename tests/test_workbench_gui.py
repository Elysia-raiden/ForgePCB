"""P06 test seam. Headless checks do not constitute actual GUI sign-off."""
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
import json
from os import environ, name
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless

from forgepcb.transaction_inputs import TaskPackage, decode
from forgepcb.event_inputs import LogicalDesign
from forgepcb.transactions import Workspace
from forgepcb.configuration_workflow import evaluate
from forgepcb.workbench_gui import (Workbench, _Candidate, _Submission, _draft_from_configuration,
                                    _overview_text, _pending_readback, _preview_lines, _receipt_event_id,
                                    _strict_draft)

from test_configuration_cli import ROOT, prepare_fixture


def new_synthetic(path):
    """Author a public fixture-only draft and two independent Workspace originals."""
    fixture = path / "inputs"
    prepare_fixture(fixture)
    bundle = json.loads((fixture / "bundle.json").read_bytes())
    for item in bundle["task"]["sources"]:
        if item[0]["reference"] == "forgepcb.configuration-policy":
            import hashlib

            policy = json.loads(item[1])
            policy["locks"] = {"debug": "SWD"}
            item[1] = json.dumps(policy, ensure_ascii=False)
            item[0]["sha256"] = hashlib.sha256(item[1].encode()).hexdigest()
    draft = json.loads((fixture / "ready.json").read_bytes())
    draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
    logical, task = decode(LogicalDesign, bundle["logical"]), decode(TaskPackage, bundle["task"])
    db, origin = path / "合成工程.sqlite", path / "独立锚.txt"
    conn = sqlite3.connect(db)
    try:
        ws = Workspace.create(conn, task, logical=logical)
        pin = ws.recover()["pin"]
        origin.write_text(ws.origin + "\n", encoding="ascii")
    finally:
        conn.close()
    draft_file = fixture / "gui-draft.json"
    draft_file.write_text(json.dumps(draft, ensure_ascii=False), encoding="utf-8")
    return db, origin, pin, draft_file


class WorkbenchPresentationTests(TestCase):
    def test_confirmed_configuration_projects_a_draft_without_redeclaring_locks_or_committing(self):
        saved = dict(requirements={"ports": {"console": {"instances": ["USART1", "USART2"]}}},
                     library=dict(reference="registered", revision="1", sha256="a" * 64, locator="/library"),
                     locks={"console": {"instance": "USART2"}}, checks={
                         "timing": dict(execution="MANUAL", setting_source="policy"),
                         "spice": dict(execution="DISABLED", setting_source="draft")})
        before = deepcopy(saved)
        draft = _draft_from_configuration(saved)
        self.assertEqual(draft["locks"], {})
        self.assertEqual(draft["checks"], {"spice": "DISABLED"})
        self.assertEqual(set(draft["library"]), {"reference", "revision", "sha256"})
        draft["requirements"]["ports"]["console"]["instances"].clear()
        self.assertEqual(saved, before)

    def test_visible_conflict_has_both_actors_and_sources_but_no_legal_assignment(self):
        digest, pin = "a" * 64, "b" * 64
        original = dict(reference="synthetic-lock", revision="1", locator="/locks/console", sha256=digest)
        result = dict(status="CONFLICT", pin=pin, verification=dict(gate="BLOCKED", obligations=[
            dict(check_id="timing", reason="manual_evidence_missing")]), conflicts=[
            dict(witness=dict(code="pad", resource="PB6", first="console:USART1", second="sensor:I2C1"),
                 sides=[dict(port="console", instance="USART1", lock_source=original),
                        dict(port="sensor", instance="I2C1", pad_source=original)])],
            resource_options=dict(state="NO_FEASIBLE_ASSIGNMENT", option_domains={"console": ["USART1"]},
                                  selected=None))
        text = _preview_lines(result)
        for part in ("冲突", "PB6", "USART1", "I2C1", "synthetic-lock", digest, pin, "timing", "缺证"):
            self.assertIn(part, text)
        self.assertNotIn("合法候选（共享服务已核", text)

    def test_conditional_alternative_is_not_a_legal_candidate_or_an_automatic_edit(self):
        conditional = dict(state="ACTION_REQUIRED", action="REPLACE_PENDING_DRAFT_LOCK_AND_PREVIEW",
            port="console", requested_instance="USART1", witnessed_instance="USART2",
            selected={"console": "USART2", "sensor": "I2C1"},
            preserved_locks={"sensor": "I2C1"}, can_confirm=False,
            pending_lock_source=dict(reference="draft-source", revision="1", locator="/locks/console"))
        response = dict(status="CONFLICT", can_confirm=False, resource_options=dict(
            state="NO_FEASIBLE_ASSIGNMENT", selected=None, conditional_candidates=[conditional],
            conditional_truncated=True))
        before = deepcopy(response)
        projected = _preview_lines(response)
        self.assertIn("须手动改本次草稿锁并重新预检", projected)
        self.assertIn("USART1 → USART2", projected)
        self.assertIn("保留的其它锁：sensor → I2C1", projected)
        self.assertIn("draft-source", projected)
        self.assertIn("未覆盖全部可能", projected)
        self.assertNotIn("合法候选（共享服务已核", projected)
        self.assertEqual(response, before)

    def test_historical_preview_is_not_the_current_plan_or_pending_inventory(self):
        snapshot = dict(project_id="demo", revision="historical", generation=8, pin="0" * 64,
                        configuration_status="HISTORICAL_CONFIRMATION", verification=dict(
                            gate="BLOCKED", obligations=[dict(check_id="old-timing", reason="manual_evidence_missing")]),
                        verification_plan=dict(gate="READY", status="PLANNED",
                            binding=dict(project_id="demo", domain="logical", revision="historical", generation=8),
                            source=dict(reference="plan", revision="original", sha256="f" * 64),
                            uncovered_required_checks=[
                            dict(check_id="current-spice", reason="required_evidence_missing")]))
        message = _overview_text(snapshot)
        self.assertIn("上次确认的历史预检门禁（不是当前门禁）：阻断", message)
        self.assertIn("历史预检缺口 old-timing", message)
        self.assertIn("当前执行计划门禁：当前输入门禁就绪", message)
        self.assertIn("当前计划未涵盖：current-spice", message)
        self.assertNotIn("当前配置预检待决 old-timing", message)

    def test_readback_distinguishes_real_same_id_collision_competition_and_old_exact_receipt(self):
        with TemporaryDirectory() as directory, ExitStack() as handles:
            db, origin, p0, path = new_synthetic(Path(directory))
            sql = sqlite3.connect(db)
            handles.callback(sql.close)
            ws = Workspace(sql, origin.read_text(encoding="ascii").strip())

            def snapshot():
                state = ws.recover()
                return dict(pin=state["pin"], last_confirmation=state["configuration_confirmation"],
                            events=[event.record() for event in state["events"]])

            def candidate(draft):
                state = ws.recover()
                point = evaluate(state["task"], state["inputs"]["logical"], draft)
                self.assertEqual(point["status"], "READY", point)
                return _Candidate(draft, state["pin"], point["preview_digest"])

            def commit(attempt):
                return ws.confirm_configuration(attempt.candidate.draft, pin=attempt.candidate.pin,
                    preview_digest=attempt.candidate.digest, actor=attempt.actor, operation_id=attempt.operation_id)

            good_draft = _strict_draft(path) | {"locks": {"console": "USART2", "sensor": "I2C1"}}
            other_draft = good_draft | {"locks": {"console": "USART1", "sensor": "I2C2"}}
            first = _Submission(candidate(good_draft), "真实夹具甲", "same-id")
            stale = _Submission(candidate(other_draft), "真实夹具丙", "never-applied")
            other_request = _Submission(stale.candidate, first.actor, first.operation_id)
            other_actor = replace(first, actor="真实夹具乙")
            self.assertEqual(_pending_readback(snapshot(), first), "UNPROVEN")
            self.assertEqual(first.candidate.pin, p0)

            receipt = commit(first)
            loaded = snapshot()
            self.assertEqual(_pending_readback(loaded, first), "CONFIRMED")  # Exact last receipt, no response.
            for competing in (other_request, other_actor):
                with self.assertRaises(ValueError):
                    commit(competing)  # The actual authority rejects each same-ID mismatch.
                self.assertIsNone(_receipt_event_id(receipt, competing))
                self.assertEqual(_pending_readback(loaded, competing), "ID_UNPROVEN")
            with self.assertRaises(ValueError):
                commit(stale)
            self.assertEqual(_pending_readback(loaded, stale), "STALE")

            later_draft = good_draft | {"locks": {}, "checks": {"spice": "AUTO"}}
            later = _Submission(candidate(later_draft), "真实后续确认", "later-id")
            later_receipt = commit(later)
            loaded = snapshot()
            self.assertEqual(loaded["last_confirmation"], later_receipt)
            self.assertEqual(_pending_readback(loaded, first), "ID_UNPROVEN")  # Old ID only is not proof.
            eid = _receipt_event_id(receipt, first)
            self.assertEqual(eid, receipt["event"]["event_id"])
            confirmed = replace(first, receipt_event_id=eid)
            self.assertEqual(_pending_readback(loaded, confirmed), "CONFIRMED")
            self.assertEqual(_pending_readback(loaded, replace(first, receipt_event_id="0" * 64)), "ID_UNPROVEN")
            self.assertEqual(commit(first), receipt)  # Original exact retry, not a new operation.
            self.assertEqual(snapshot()["events"], loaded["events"])

    def test_pending_blocks_both_dialog_and_direct_open_without_touching_either_workspace(self):
        attempt = object()
        messages = []

        def forbidden(*_args, **_kwargs):
            self.fail("pending operation reached the file chooser or a Workspace opener")

        probe = SimpleNamespace(pending=attempt, _say=messages.append,
                                dialog=SimpleNamespace(askopenfilename=forbidden), open_service=forbidden)
        probe._opening_blocked = lambda: Workbench._opening_blocked(probe)
        Workbench.choose(probe)
        self.assertFalse(Workbench.open_workspace(probe, Path("other.sqlite"), Path("anchor"), opener=forbidden))
        self.assertIs(probe.pending, attempt)
        self.assertEqual(len(messages), 2)
        self.assertTrue(all("未证实" in message for message in messages))

    def test_loaded_draft_is_read_only_and_rejects_duplicate_keys(self):
        with TemporaryDirectory() as directory:
            _, _, _, draft = new_synthetic(Path(directory))
            original = draft.read_bytes()
            self.assertEqual(_strict_draft(draft)["requirements"]["ports"]["sensor"]["instances"],
                             ["I2C1", "I2C2"])
            self.assertEqual(draft.read_bytes(), original)
            duplicate = Path(directory) / "dup.json"
            duplicate.write_bytes(b'{"requirements":{},"requirements":{},"library":{},"checks":{}}')
            with self.assertRaisesRegex(ValueError, "重复"):
                _strict_draft(duplicate)

    @skipUnless(name != "nt", "Linux display failure regression; no native host window is requested")
    def test_missing_display_reports_error_before_calling_service(self):
        env = dict(environ)
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        script = """
from pathlib import Path
from forgepcb.workbench_gui import launch
def forbidden(*_):
    raise AssertionError('must not open service')
try:
    launch(open_service=forbidden, open_initial=forbidden, initial=(Path('db'), Path('origin')))
except RuntimeError as error:
    assert '无法打开工作台' in str(error), error
else:
    raise AssertionError('headless should not report success')
"""
        child = subprocess.run([sys.executable, "-B", "-c", script], cwd=ROOT, env=env,
                               capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual((child.returncode, child.stdout, child.stderr), (0, "", ""))


class WorkbenchTkTests(TestCase):
    """Live Tk bindings plus real service, not an OS pointer or manual-UI claim."""

    def setUp(self):
        def unavailable(reason):
            if environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
                self.fail(reason)
            self.skipTest(reason)

        try:
            import tkinter as tk
        except ImportError as error:
            unavailable(f"未装 Tk：{error}")
        try:
            self.window = tk.Tk()
        except tk.TclError as error:
            unavailable(f"无可用 Tk 显示；真实工作台未验：{error}")
        self.addCleanup(self.window.destroy)
        try:
            from forgepcb.configuration_service import ConfigurationService
        except ImportError as error:
            unavailable(f"需组合 D1 共享服务：{error}")
        self.open = ConfigurationService.open

    def test_live_controls_preview_conflict_then_commit_once_and_cold_reopen(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            db, origin, parent, draft_file = new_synthetic(path)
            originals = {file: file.read_bytes() for file in (db, origin, draft_file)}
            gui = Workbench(self.window, self.open)
            self.assertTrue(gui.open_workspace(db, origin))
            self.window.update()
            self.assertEqual(gui.snapshot["pin"], parent)
            self.assertIn("尚未配置", gui.overview.get("1.0", "end"))
            gui.tabs.select(gui.edit_page)
            self.window.update()

            # Actual Tk controls use an explicit synthetic file. Only the
            # platform chooser is provided this fixed path; no business fake.
            chooser = gui.dialog.askopenfilename
            try:
                gui.dialog.askopenfilename = lambda **_options: str(draft_file)
                gui.load_button.invoke()
            finally:
                gui.dialog.askopenfilename = chooser

            def lock(port, value):
                gui.port.set(port)
                gui.port.event_generate("<<ComboboxSelected>>")
                self.window.update()
                gui.lock.set(value)
                gui.lock.event_generate("<<ComboboxSelected>>")
                self.window.update()
                gui.apply_button.invoke()
                self.window.update()

            lock("console", "USART1")
            lock("sensor", "I2C1")
            gui.preview_button.invoke()
            self.window.update()
            conflict = gui.details.get("1.0", "end")
            self.assertIn("试配冲突", conflict)
            for required in ("USART1", "I2C1", "PB6", "SHA-256"):
                self.assertIn(required, conflict)
            self.assertIsNone(gui.candidate)
            self.assertTrue(gui.confirm_button.instate(("disabled",)))
            self.assertEqual({file: file.read_bytes() for file in originals}, originals)

            lock("console", "USART2")
            gui.preview_button.invoke()
            self.window.update()
            visible = gui.details.get("1.0", "end")
            self.assertIn("合法候选（共享服务已核", visible)
            self.assertIn("console → USART2", visible)
            self.assertIn("sensor → I2C1", visible)
            self.assertIn("当前验证：阻断", visible)
            self.assertEqual(gui.candidate.pin, parent)
            self.assertEqual({file: file.read_bytes() for file in originals}, originals)

            gui.actor.insert(0, "夹具人工确认")
            self.assertFalse(gui.confirm_button.instate(("disabled",)))
            gui.confirm_button.invoke()
            self.window.update()
            after = gui.snapshot
            self.assertEqual(len(after["events"]), 1)
            self.assertEqual(after["last_confirmation"]["confirmation"]["actor"], "夹具人工确认")
            self.assertNotEqual(after["pin"], parent)
            self.assertTrue(gui.confirm_button.instate(("disabled",)))
            committed = db.read_bytes()
            gui.confirm_button.invoke()
            gui.refresh_button.invoke()
            self.assertEqual(db.read_bytes(), committed)
            self.assertEqual(gui.snapshot["events"], after["events"])
            self.assertEqual({file: file.read_bytes() for file in (origin, draft_file)},
                             {file: originals[file] for file in (origin, draft_file)})

            cold = """
from pathlib import Path
import sys
import tkinter as tk
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
db, origin, after = sys.argv[1:]
root = tk.Tk()
app = Workbench(root, ConfigurationService.open)
assert app.open_workspace(Path(db), Path(origin))
root.update()
assert app.snapshot['pin'] == after and len(app.snapshot['events']) == 1
assert '当前版已确认' in app.overview.get('1.0', 'end')
assert '夹具人工确认' in app.overview.get('1.0', 'end')
assert app.snapshot['configuration']['resource_locks']['console']['instance'] == 'USART2'
assert app.snapshot['configuration']['resource_locks']['sensor']['instance'] == 'I2C1'
assert app.confirm_button.instate(('disabled',))
root.destroy()
"""
            child = subprocess.run([sys.executable, "-B", "-c", cold, str(db), str(origin), after["pin"]],
                                   cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
            self.assertEqual((child.returncode, child.stdout, child.stderr), (0, "", ""))
            self.assertEqual(db.read_bytes(), committed)
