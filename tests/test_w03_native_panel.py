"""W03: ordinary empty panel carrier, not retained identity or board proof."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import native_files as native
import test_a22_native_files_entry as fixture


def encoded(x):
    return json.dumps(x, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def declaration(uid="panel-original", title="Panel1"):
    return {uid: {"uuid": uid, "title": title, "zIndex": None}}


def panel_bytes(uid="panel-original", title="Panel1", kind="PANEL", extra=None):
    first = {"type": "DOCHEAD", "ticket": 67}
    body = {"docType": kind, "client": "panel-client", "uuid": uid}
    meta = {"title": title, "zIndex": None}
    if extra is not None:
        body.update(extra)
    # Match public captured grammar: terminated header; complete terminal META.
    return (encoded(first) + b"||" + encoded(body) + b"|\r\n"
            + encoded({"type": "META", "ticket": 67, "id": "META"}) + b"||" + encoded(meta))


class W03NativePanelTests(unittest.TestCase):
    def setUp(self):
        hold = TemporaryDirectory()
        self.addCleanup(hold.cleanup)
        self.root = Path(hold.name)
        self.f = fixture.NativeFilesFixture(self.root / "project")
        self.panel = self.f.root / "Panel1.epan2"
        self.no_panel_entry = self.f.files.entry.read_bytes()
        self.edit_entry(lambda x: x["profile"].update(panels=declaration()))
        self.panel.write_bytes(panel_bytes())

    def edit_entry(self, update):
        x = json.loads(self.f.files.entry.read_bytes())
        update(x)
        self.f.files.entry.write_bytes(encoded(x))

    def args(self, *extra, panel=True, pages=None, pcb=None):
        return self.f.selection(pages=pages, pcb=pcb,
                                extra=((*("--panel", str(self.panel)), *extra) if panel else extra))

    def run_cli(self, *args, exit=0):
        before = self.f.snapshot()
        child = subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", *args],
                               cwd=fixture.ROOT, capture_output=True, timeout=30)
        self.assertEqual(self.f.snapshot(), before)
        self.assertEqual(child.returncode, exit, child.stdout.decode("utf-8", "replace"))
        if exit == 2:
            self.assertEqual(child.stdout, b"")
            return None
        self.assertEqual(child.stderr, b"")
        return json.loads(child.stdout)

    def assert_hold(self, *args, reason):
        out = self.run_cli(*args, exit=1)
        self.assertEqual((out["state"], out["identity_state"]), ("HOLD", "UNBOUND"))
        self.assertIn(reason, [g["reason"] for g in out["gaps"]])
        return out

    def test_explicit_empty_panel_observed_only(self):
        out = self.run_cli(*self.args())
        self.assertEqual((out["state"], out["identity_state"]), ("OBSERVED", "UNBOUND"))
        row, = [x for x in out["files"] if x["role"] == "PANEL"]
        self.assertEqual((row["document_id"], row["relative_path"], row["sha256"]),
                         ("panel-original", "Panel1.epan2",
                          hashlib.sha256(self.panel.read_bytes()).hexdigest()))
        self.assertEqual(set(out["supported_domains"]), {"file_bytes", "declared_document_set"})
        self.assertIsNone(out["expected_project_id"])
        self.assertTrue(any(g["reason"] == "electrical_connectivity_unverified" for g in out["gaps"]))
        files = native.NativeFileSet(self.f.files.entry, self.f.files.pages, self.f.files.pcb, (self.panel,))
        report, snapshot = native._inspect(files)
        self.assertEqual(report.state, "OBSERVED")
        self.assertIsNone(snapshot)  # no retained consumer can omit the panel.

    def test_legacy_calls_and_retained_scope_not_extended(self):
        self.assert_hold(*self.args(panel=False), reason="invalid_folder_profile")
        self.run_cli(*self.args("--identity", str(self.f.retained_path)), exit=2)
        self.run_cli(*self.args("--require", "dual-netlist"), exit=2)
        self.run_cli(*self.args("--diagnose-saved-font"), exit=2)
        self.f.files.entry.write_bytes(self.no_panel_entry)
        cold = self.run_cli(*self.args(panel=False))
        self.assertEqual((cold["state"], cold["identity_state"]), ("OBSERVED", "UNBOUND"))
        self.assertNotIn("PANEL", [r["role"] for r in cold["files"]])
        self.assert_hold(*self.args(), reason="invalid_folder_profile")
        held = native.inspect(native.NativeFileSet(self.f.files.entry, self.f.files.pages,
                                                  self.f.files.pcb, (self.panel,)), expected=self.f.retained)
        self.assertEqual(held.state, "HOLD")
        self.assertEqual(held.gaps[0].reason, "panel_ordinary_observation_only")

    def test_wrong_panel_identity_role_title_shape_and_extra_record(self):
        original = self.panel.read_bytes()
        cases = [
            (panel_bytes(uid="other-panel"), "unexpected_or_duplicate_document"),
            (panel_bytes(kind="PCB"), "invalid_empty_panel_document"),
            (panel_bytes(title="other"), "invalid_empty_panel_document"),
            (panel_bytes(extra={"boardPlacement": None}), "invalid_empty_panel_document"),
            (original + b"|\n" + original, "invalid_empty_panel_document"),
            (original[:-1], "invalid_empty_panel_document"),
            (original.replace(b'"ticket":67', b'"ticket":67,"ticket":68', 1), "invalid_empty_panel_document"),
        ]
        for raw, reason in cases:
            with self.subTest(reason=reason, variant=hashlib.sha256(raw).hexdigest()):
                self.panel.write_bytes(raw)
                held = self.assert_hold(*self.args(), reason=reason)
                self.assertNotIn("declared_document_set", held["supported_domains"])

    def test_duplicate_panel_uid_and_multiple_declaration_still_refused(self):
        uid = "board-id"
        self.edit_entry(lambda x: x["profile"].update(panels=declaration(uid)))
        self.panel.write_bytes(panel_bytes(uid))
        self.assert_hold(*self.args(), reason="duplicate_declared_document_id")
        self.edit_entry(lambda x: x["profile"].update(panels=declaration() | declaration("second")))
        self.panel.write_bytes(panel_bytes())
        self.assert_hold(*self.args(), reason="invalid_folder_profile")
        self.edit_entry(lambda x: x["profile"].update(panels=declaration()))
        self.run_cli(*self.args("--panel", str(self.panel)), exit=2)

    def test_other_required_roles_cannot_be_replaced_or_omitted(self):
        pages = self.f.files.pages
        self.assert_hold(*self.args(pages=pages[:1]), reason="missing_declared_document")
        self.assert_hold(*self.args(pages=(pages[0], pages[0])), reason="duplicate_selected_path")
        self.assert_hold(*self.args(pages=(self.panel, pages[1])), reason="unexpected_file_kind")
        self.assert_hold(*self.args(pcb=self.panel), reason="unexpected_file_kind")
        orig = self.f.files.pcb.read_bytes()
        self.f.files.pcb.write_bytes(orig.replace(b"board-id", b"other-board-id"))
        self.assert_hold(*self.args(), reason="unexpected_or_duplicate_document")
        self.f.files.pcb.write_bytes(orig)
        self.edit_entry(lambda x: x["profile"]["pcbs"].update({"another-board": {}}))
        self.assert_hold(*self.args(), reason="exactly_one_declared_pcb_required")

    def test_missing_explicit_panel_and_outside_folder_refused(self):
        elsewhere = self.root / "foreign.epan2"
        elsewhere.write_bytes(self.panel.read_bytes())
        self.assert_hold(*self.args(panel=False, *("--panel", str(elsewhere))),
                         reason="outside_project_folder")
        self.panel.unlink()
        self.assert_hold(*self.args(), reason="missing_explicit_file")

    def test_panel_read_window_uses_existing_closing_fence(self):
        files = native.NativeFileSet(self.f.files.entry, self.f.files.pages, self.f.files.pcb, (self.panel,))
        physical = native._inspect_captured

        def drift(rows, identity):
            result = physical(rows, identity)
            self.panel.write_bytes(panel_bytes(title="changed-in-window"))
            return result

        with patch.object(native, "_inspect_captured", side_effect=drift):
            held = native.inspect(files)
        self.assertEqual(held.state, "HOLD")
        self.assertEqual(held.files, ())
        self.assertEqual(held.gaps[0].reason, "file_set_drifted")