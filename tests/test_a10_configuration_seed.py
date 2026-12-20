"""A10 independent seed originals and the same scoped read through CLI/workbench."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from os import environ
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from forgepcb.workbench_gui import Workbench
from test_a09_workbench_draft import _Window
from test_configuration_cli import ROOT, prepare_fixture


def prepare_seed_fixture(directory, *, case="valid", console="USART1"):
    """Write independent, unconfirmed originals; no generated drafts from the service."""
    directory = Path(directory)
    policy, library = prepare_fixture(directory, lock=console)
    bundle_file = directory / "bundle.json"
    bundle = json.loads(bundle_file.read_text(encoding="utf-8"))
    source_draft = directory / "ready.json"
    draft = json.loads(source_draft.read_text(encoding="utf-8"))
    draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
    source_draft.write_text(canonical(draft), encoding="utf-8")
    declaration = dict(schema_version=1, project_id="demo", policy=asdict(policy),
                       requirements=deepcopy(draft["requirements"]))
    task = decode(TaskPackage, bundle["task"])
    if case == "project":
        declaration["project_id"] = "different"
    elif case == "policy":
        declaration["policy"]["revision"] = "historical"
    elif case == "boolean":
        declaration["schema_version"] = True
    elif case == "package":
        declaration["requirements"]["package"] = "different"
    elif case == "resource":
        declaration["requirements"]["ports"]["sensor"]["instances"] = ["UNKNOWN_RESOURCE"]
    elif case == "locks":
        declaration["locks"] = {"sensor": "I2C2"}
    elif case == "coverage":
        declaration["coverage"] = {"status": "PASS"}
    elif case == "library":
        task = replace(task, sources=tuple(row for row in task.sources if row[0] != library))

    raw = canonical(declaration)
    if case == "duplicate":
        raw = '{"schema_version":1,' + raw[1:]
    records = []
    if case != "missing":
        for version in ("independent-1", "independent-2") if case == "ambiguous" else ("independent-1",):
            source = Source("forgepcb.configuration-seed", version, sha256(raw.encode("utf-8")).hexdigest())
            records.append((source, raw))
    if records:
        task = replace(task, sources=task.sources + tuple(records))
    bundle_file.write_text(canonical(bundle | {"task": encode(task)}), encoding="utf-8")
    return bundle_file, source_draft, policy, library


class A10SeedTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def call(self, db, origin, action, *args, code=0):
        result = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(db), "--origin", str(origin), *map(str, args)],
            cwd=ROOT, encoding="utf-8", capture_output=True, timeout=25)
        self.assertEqual((result.returncode, result.stderr), (code, ""), result.stdout)
        return json.loads(result.stdout)

    def workspace(self, case="valid", *, console="USART1"):
        created = self.root / case
        created.mkdir()
        bundle, explicit, policy, library = prepare_seed_fixture(created / "originals", case=case, console=console)
        db, origin = created / "project.sqlite", created / "independent-origin"
        self.call(db, origin, "init", "--bundle", bundle)
        service = ConfigurationService.open(db, origin)
        return service, explicit, policy, library

    def disk(self, service):
        paths = [service.database_path, service.origin_path]
        return tuple((p.read_bytes(), p.stat().st_mtime_ns) for p in paths)

    def test_seed_cli_and_service_same_facts_default_policy_and_no_solve_or_write(self):
        from unittest.mock import patch

        service, explicit, policy, library = self.workspace()
        db, origin = service.database_path, service.origin_path
        pin = service.show()["pin"]
        stable = self.disk(service)
        reply = self.call(db, origin, "seed", "--pin", pin)
        with patch("forgepcb.resources.solve", side_effect=AssertionError("seed must not allocate")):
            self.assertEqual(reply, service.seed(expected_pin=pin))
        self.assertEqual((reply["state"], reply["pin"], reply["reason"]), ("AVAILABLE", pin, None))
        expected = json.loads(explicit.read_text(encoding="utf-8"))
        self.assertEqual(reply["draft"], dict(requirements=expected["requirements"], library=asdict(library), checks={}))
        self.assertEqual(reply["check_defaults"], {
            "spice": {"required": False, "default": "AUTO"}, "timing": {"required": True, "default": "MANUAL"}})
        self.assertEqual(reply["sources"][1], asdict(policy) | {"role": "configuration_policy", "locator": "/library"})
        self.assertEqual(self.disk(service), stable)
        trial = service.preview(reply["draft"], expected_pin=pin)
        self.assertTrue(trial["can_confirm"])
        self.assertEqual(trial["configuration"]["checks"]["spice"]["setting_source"], "policy")
        self.assertEqual(trial["configuration"]["verification"]["gate"], "BLOCKED")
        path = db.parent / "exported-initial-draft.json"
        path.write_text(canonical(reply["draft"]), encoding="utf-8")
        self.assertEqual(self.call(db, origin, "preview", "--pin", pin, "--draft", path)["preview_digest"],
                         trial["preview_digest"])
        self.assertEqual(self.disk(service), stable)

    def test_precise_optional_seed_diagnostics_keep_existing_explicit_draft(self):
        reasons = dict(missing="source_missing", ambiguous="source_ambiguous", project="project_mismatch",
                       policy="policy_mismatch", boolean="document_invalid", duplicate="document_invalid",
                       package="device_package_mismatch", resource="requirements_invalid",
                       library="library_unverified", locks="document_invalid", coverage="document_invalid")
        for case, reason in reasons.items():
            with self.subTest(case=case):
                service, legacy, _, _ = self.workspace(case)
                db, origin = service.database_path, service.origin_path
                pin = service.show()["pin"]
                stable = self.disk(service)
                result = self.call(db, origin, "seed", "--pin", pin, code=1)
                self.assertEqual((result["state"], result["reason"], result["draft"], result["sources"],
                                  result["check_defaults"]), ("UNAVAILABLE", "seed_" + reason, None, [], {}))
                if case != "library":
                    self.assertTrue(self.call(db, origin, "preview", "--pin", pin, "--draft", legacy)["can_confirm"])
                self.assertEqual(self.disk(service), stable)
        service, _, _, _ = self.workspace()
        self.assertEqual(self.call(service.database_path, service.origin_path, "seed",
                                   "--pin", "0" * 64, code=2)["status"], "ERROR")

    def drive(self, service, gui, *, tk=False):
        def action(button, method):
            if tk:
                button.invoke()
                gui.root.update()
            else:
                method()

        def select(target, selection, lock):
            gui.port.set(target)
            gui.select_port()
            gui.instances.selection_clear(0, "end")
            for i, value in enumerate(gui.options[target]):
                if value in selection:
                    gui.instances.selection_set(i)
            gui.lock.set(lock)
            gui.form_changed()
            action(gui.apply_button, gui.apply_port)

        self.assertTrue(gui.open_workspace(service.database_path, service.origin_path))
        if tk:
            gui.tabs.select(gui.edit_page)
            gui.root.update_idletasks()
            self.assertGreater(gui.details.winfo_height(), 25)
            self.assertTrue(gui.seed_button.winfo_viewable())
        stable = self.disk(service)
        self.assertIsNone(gui.draft)
        action(getattr(gui, "seed_button", None), gui.start_from_seed)
        self.assertEqual(gui.draft["requirements"]["ports"]["sensor"]["instances"], ["I2C1", "I2C2"])
        self.assertEqual(gui.draft["checks"], {})
        self.assertNotIn("locks", gui.draft)
        gui.refresh()
        self.assertIsNotNone(gui.draft)
        select("sensor", ("I2C1", "I2C2"), "I2C1")
        action(gui.preview_button, gui.preview)
        self.assertEqual(gui.preview_result["status"], "CONFLICT")
        self.assertTrue(any(row["code"] == "pad" for row in gui.preview_result["conflicts"]))
        self.assertIsNone(gui.candidate)
        self.assertEqual(self.disk(service), stable)
        select("sensor", ("I2C2",), "I2C2")
        if tk:
            gui.tabs.select(gui.feature_page)
            gui.root.update()
        gui.check.set("spice")
        gui.select_check()
        gui.policy.set("关闭")
        if tk:
            gui.policy.event_generate("<<ComboboxSelected>>")
            gui.root.update()
            gui.tabs.select(gui.edit_page)
        else:
            gui.apply_policy()
        action(gui.preview_button, gui.preview)
        self.assertEqual(gui.preview_result["configuration"]["checks"]["spice"]["execution"], "DISABLED")
        gui.actor_text.set("合成操作人")
        action(gui.confirm_button, gui.confirm)
        actual = service.show()
        self.assertEqual(len(actual["events"]), 1)
        self.assertEqual(actual["configuration"]["resource_locks"]["sensor"]["instance"], "I2C2")
        self.assertEqual(actual["configuration"]["requirements"]["ports"]["sensor"]["instances"], ["I2C2"])
        self.assertTrue(gui.open_workspace(service.database_path, service.origin_path))
        gui.port.set("sensor")
        gui.select_port()
        self.assertEqual(gui.options["sensor"], ("I2C2", "I2C1"))
        self.assertEqual([gui.instances.get(i) for i in gui.instances.curselection()], ["I2C2"])
        select("sensor", ("I2C1", "I2C2"), "I2C1")
        action(gui.preview_button, gui.preview)
        self.assertIn("resource_lock_replacement", [row["code"] for row in gui.preview_result["conflicts"]])
        self.assertEqual(service.show()["events"], actual["events"])

    def test_controller_with_real_workspace_is_not_graphical_acceptance(self):
        service, _, _, _ = self.workspace()
        self.drive(service, _Window(service))
        legacy, _, _, _ = self.workspace("missing")
        window = _Window(legacy)
        self.assertTrue(window.open_workspace(legacy.database_path, legacy.origin_path))
        self.assertIsNone(window.draft)
        self.assertIn("本任务未登记配置需求原件", window.details.get())
        self.assertIn("载入草稿 JSON", window.details.get())

    def test_clean_seed_tracks_real_task_rebind_but_dirty_edits_require_review(self):
        service, source, _, _ = self.workspace()
        db, origin = service.database_path, service.origin_path
        window = _Window(service)
        self.assertTrue(window.open_workspace(db, origin))
        window.start_from_seed()
        old = service.show()["pin"]
        task = decode(TaskPackage, json.loads((source.parent / "bundle.json").read_text(encoding="utf-8"))["task"])
        seed_source, seed_body = next(item for item in task.sources if item[0].reference == "forgepcb.configuration-seed")
        parsed = json.loads(seed_body)
        parsed["requirements"]["ports"]["sensor"]["instances"] = ["I2C2"]
        latest = canonical(parsed)
        next_source = Source(seed_source.reference, "same-approved-policy-new-declarations",
                             sha256(latest.encode("utf-8")).hexdigest())
        retained = tuple(item for item in task.sources if item[0] != seed_source)
        revised = replace(task, generation=task.generation + 1, sources=retained + ((next_source, latest),))
        saved = db.parent / "replacement-task.json"
        saved.write_text(canonical(encode(revised)), encoding="utf-8")
        self.call(db, origin, "replace-task", "--pin", old, "--task", saved)
        window.refresh()
        self.assertNotEqual(window.snapshot["pin"], old)
        self.assertEqual(window.snapshot["events"], [])
        self.assertFalse(window._draft_needs_choice())
        self.assertEqual(window.options["sensor"], ("I2C2",))
        window.check.set("spice")
        window.policy.set("关闭")
        window.apply_policy()

        withdrawn = replace(revised, generation=revised.generation + 1, sources=retained)
        saved.write_text(canonical(encode(withdrawn)), encoding="utf-8")
        self.call(db, origin, "replace-task", "--pin", window.snapshot["pin"], "--task", saved)
        window.refresh()
        self.assertTrue(window._draft_needs_choice())
        self.assertEqual(window.draft["checks"], {"spice": "DISABLED"})
        window.preview()
        self.assertIsNone(window.candidate)
        self.assertEqual(window.snapshot["events"], [])
        # Current task revoked its only source; Keep must not turn untouched
        # historical requirements into a fresh request with a new pin.
        preserved = deepcopy(window.draft)
        stable = self.disk(service)
        window.keep_draft_intent()
        window.preview()
        self.assertIsNone(window.candidate)
        self.assertTrue(window._draft_needs_choice())
        self.assertEqual(window.draft, preserved)
        self.assertIn("原工程初稿未核", window.details.get())
        self.assertEqual(self.disk(service), stable)

        # A newly and independently registered current source unlocks
        # deliberate rebasing, not reuse of the old withdrawn declaration.
        fresh_source = Source(seed_source.reference, "newly-verified-after-hold",
                              sha256(seed_body.encode("utf-8")).hexdigest())
        fresh = replace(withdrawn, generation=withdrawn.generation + 1,
                        sources=retained + ((fresh_source, seed_body),))
        saved.write_text(canonical(encode(fresh)), encoding="utf-8")
        self.call(db, origin, "replace-task", "--pin", window.snapshot["pin"], "--task", saved)
        window.refresh()
        self.assertTrue(window._draft_needs_choice())
        self.assertIsNone(window.candidate)
        window.keep_draft_intent()
        self.assertEqual(window.draft["requirements"]["ports"]["sensor"]["instances"], ["I2C1", "I2C2"])
        self.assertEqual(window.draft["checks"], {"spice": "DISABLED"})
        window.preview()
        self.assertIsNotNone(window.candidate)

        removed_again = replace(fresh, generation=fresh.generation + 1, sources=retained)
        saved.write_text(canonical(encode(removed_again)), encoding="utf-8")
        self.call(db, origin, "replace-task", "--pin", window.snapshot["pin"], "--task", saved)
        window.refresh()
        self.assertTrue(window._draft_needs_choice())
        self.assertIsNone(window.candidate)
        stable = self.disk(service)
        # Explicit file import is still available, including from this held
        # state. It is a new input, not inferred reuse of the prior seed.
        window.root = None
        window.dialog = SimpleNamespace(askopenfilename=lambda **_: str(source))
        window.load_draft()
        self.assertFalse(window._draft_needs_choice())
        self.assertEqual(window.draft, json.loads(source.read_text(encoding="utf-8")))
        window.preview()
        self.assertIsNotNone(window.candidate)
        self.assertEqual(window.snapshot["events"], [])
        self.assertEqual(self.disk(service), stable)

    def test_seed_edit_rebases_only_actual_intent_on_independently_confirmed_configuration(self):
        service, _, _, _ = self.workspace()
        window = _Window(service)
        self.assertTrue(window.open_workspace(service.database_path, service.origin_path))
        window.start_from_seed()
        original = window.snapshot["pin"]
        window.check.set("spice")
        window.policy.set("关闭")
        window.apply_policy()
        other = deepcopy(service.seed(expected_pin=original)["draft"])
        other["requirements"]["ports"]["sensor"]["instances"] = ["I2C2"]
        other["locks"] = {"sensor": "I2C2"}
        candidate = service.preview(other, expected_pin=original)
        saved = service.confirm(other, expected_pin=original, preview_digest=candidate["preview_digest"],
                                actor="合成另一操作者", operation_id="real-other-confirm")
        newer = service.show()
        window.refresh()
        self.assertTrue(window._draft_needs_choice())
        window.keep_draft_intent()
        self.assertFalse(window._draft_needs_choice())
        self.assertEqual(window.draft["checks"], {"spice": "DISABLED"})
        self.assertEqual(window.draft["requirements"]["ports"]["sensor"]["instances"], ["I2C2"])
        self.assertEqual(window.options["sensor"], ("I2C2", "I2C1"))
        self.assertEqual(window.draft["locks"], {})
        window.preview()
        self.assertEqual(window.candidate.pin, newer["pin"])
        self.assertEqual(window.preview_result["configuration"]["resource_locks"]["sensor"]["instance"], "I2C2")
        self.assertEqual(canonical(service.show()["events"]), canonical([saved["event"]]))

    def test_keep_current_declaration_array_order_when_only_a_port_lock_is_edited(self):
        service, _, _, _ = self.workspace(console="USART2")
        base = service.show()["pin"]
        draft = service.seed(expected_pin=base)["draft"]
        self.assertEqual(draft["requirements"]["ports"]["sensor"]["instances"], ["I2C1", "I2C2"])
        draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C2", "I2C1"]
        trial = service.preview(draft, expected_pin=base)
        self.assertTrue(trial["can_confirm"])
        self.assertEqual(trial["resource_options"]["selected"]["sensor"], "I2C2")
        service.confirm(draft, expected_pin=base, preview_digest=trial["preview_digest"],
                        actor="合成另一操作者", operation_id="ordered-saved-configuration")
        saved = service.show()
        stable = self.disk(service)
        window = _Window(service)
        self.assertTrue(window.open_workspace(service.database_path, service.origin_path))
        window.port.set("sensor")
        window.select_port()
        self.assertEqual(set(window.options["sensor"]), {"I2C1", "I2C2"})
        window.lock.set("I2C2")
        window.form_changed()
        unapplied = window._unapplied_form()
        window.apply_port()
        self.assertEqual(window.draft["requirements"]["ports"]["sensor"]["instances"], ["I2C2", "I2C1"])
        self.assertEqual(unapplied, ("sensor", {"lock": "I2C2"}))
        self.assertEqual(window.draft["locks"], {"sensor": "I2C2"})
        self.assertEqual(window.options["sensor"], ("I2C2", "I2C1"))
        window.preview()
        self.assertTrue(window.preview_result["can_confirm"])

        window.lock.set("")
        window.form_changed()
        window.apply_port()
        window.preview()
        self.assertIsNone(window.candidate)
        self.assertEqual(window.preview_result["resource_options"]["selected"]["sensor"], "I2C2")
        self.assertEqual(service.show()["events"], saved["events"])
        self.assertEqual(self.disk(service), stable)

    def test_real_tk_narrow_window_starts_from_proven_seed_not_external_json(self):
        import tkinter as tk

        try:
            root = tk.Tk()
        except tk.TclError as error:
            if environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
                self.fail(f"真实 Tk 控件未验：{error}")
            self.skipTest(f"真实 Tk 控件未验：{error}")
        self.addCleanup(root.destroy)
        gui = Workbench(root, ConfigurationService.open)
        root.geometry("620x440")
        root.update()
        service, _, _, _ = self.workspace()
        self.drive(service, gui, tk=True)
