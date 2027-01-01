"""The native host can observe an explicit empty PANEL, without granting a scope."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import native_files, project, project_host
from test_a22_native_files_entry import NativeFilesFixture, ROOT
from test_w03_native_panel import declaration, encoded, panel_bytes


class PanelReferenceHostTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = NativeFilesFixture(Path(tmp.name) / "project")
        self.root = self.f.root
        self.panel = Path("panel/Panel1.epan2")
        self.selected = self.root / self.panel
        self.selected.parent.mkdir()
        self.selected.write_bytes(panel_bytes())
        self.legacy_entry = self.f.files.entry.read_bytes()
        raw = json.loads(self.legacy_entry)
        raw["profile"]["panels"] = declaration()
        self.f.files.entry.write_bytes(encoded(raw))

    def snapshot(self):
        return {
            p.relative_to(self.root).as_posix(): (sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in self.root.rglob("*") if p.is_file()
        }

    def cli(self, *args, status=0, request=None, root=True):
        before = self.snapshot()
        cmd = [sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", "host"]
        if root:
            cmd += ["--root", str(self.root)]
        result = subprocess.run([*cmd, *args], cwd=ROOT, input=request, capture_output=True, timeout=30)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(result.returncode, status, (result.stdout, result.stderr))
        if status < 2:
            self.assertEqual(result.stderr, b"")
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_ordinary_selected_panel_is_fingerprinted_without_observation_id(self):
        old, = self.cli(status=1)
        self.assertEqual(old["native"]["gaps"][0]["reason"], "invalid_folder_profile")
        actual, = self.cli("--panel", self.panel.as_posix())
        self.assertEqual((actual["status"], actual["scope"], actual["native"]["identity_state"]),
                         ("OBSERVED", "panel_reference_only", "UNBOUND"))
        self.assertFalse(actual["engineering_approval"])
        self.assertNotIn("observation_id", actual)
        first = self.snapshot()
        self.assertEqual(actual["fingerprint"], project.digest({p: row[0] for p, row in first.items()}))
        panel, = [row for row in actual["native"]["files"] if row["role"] == "PANEL"]
        self.assertEqual((panel["document_id"], panel["relative_path"], panel["sha256"]),
                         ("panel-original", self.panel.as_posix(), first[self.panel.as_posix()][0]))
        self.assertEqual(set(actual["native"]["supported_domains"]), {"file_bytes", "declared_document_set"})

    def test_stdio_never_reuses_a_token_or_accepts_paths_on_request_channel(self):
        self.f.files.entry.write_bytes(self.legacy_entry)
        regular, = self.cli()
        self.assertTrue(regular["observation_id"])
        self.assertEqual(regular["scope"], "reference_only")
        raw = json.loads(self.legacy_entry)
        raw["profile"]["panels"] = declaration()
        self.f.files.entry.write_bytes(encoded(raw))
        commands = [
            {"op": "observe"},
            {"op": "check", "observation_id": regular["observation_id"], "required": ["dual-netlist"]},
            {"op": "ref", "designator": "R1", "observation_id": regular["observation_id"]},
            {"op": "observe", "panel": "not-owned.epan2"},
            {"op": "close"},
        ]
        first, *rest = self.cli("--panel", self.panel.as_posix(), "--stdio",
                                request=b"\n".join(map(encoded, commands)) + b"\n")
        self.assertEqual(first["status"], "OBSERVED")
        self.assertNotIn("observation_id", first)
        self.assertEqual(rest, [{"status": "UNVERIFIED", "reason": "panel_ordinary_observation_only"}] * 3
                         + [{"status": "CLOSED"}])

    def test_missing_panel_and_non_observation_invocations_are_refused(self):
        p = self.panel.as_posix()
        for extra, reason in (
            (("--panel", "panel/missing.epan2"), "missing_explicit_file"),
            (("--panel", "../Panel1.epan2"), ".epan2"),
            (("--panel", str(self.selected)), ".epan2"),
            (("--panel", p, "--panel", p), "--root"),
            (("--panel", p, "--sources", "should-not-be-read.json"), "--root"),
            (("--panel", p, "--export-to", "should-not-exist"), "--root"),
            (("--panel", p, "--parent-root", "should-not-be-read"), "--root"),
        ):
            with self.subTest(extra=extra):
                out, = self.cli(*extra, status=2)
                self.assertEqual(set(out), {"status", "reason"})
                self.assertEqual(out["status"], "ERROR")
                self.assertIn(reason, out["reason"])
        out, = self.cli("--db", "should-not-be-opened.sqlite", "--panel", p, status=2, root=False)
        self.assertEqual(set(out), {"status", "reason"})
        self.assertEqual(out["status"], "ERROR")
        self.assertIn("--root", out["reason"])

    def test_wrong_panel_uuid_does_not_disclose_a_verified_cut(self):
        self.selected.write_bytes(panel_bytes(uid="other-panel"))
        out, = self.cli("--panel", self.panel.as_posix(), status=1)
        self.assertEqual((out["status"], out["native"]["identity_state"]), ("HOLD", "UNBOUND"))
        self.assertEqual(out["native"]["gaps"][0]["reason"], "unexpected_or_duplicate_document")
        self.assertFalse(out["engineering_approval"])
        self.assertNotIn("observation_id", out)

    def test_panel_changed_after_observation_withholds_all_native_data(self):
        adapter = project_host._PanelReferenceHost(self.root, self.panel)
        read = native_files.inspect

        def change_after_read(files):
            report = read(files)
            self.selected.write_bytes(panel_bytes(title="Changed"))
            return report

        with patch.object(native_files, "inspect", side_effect=change_after_read):
            self.assertEqual(adapter.request({"op": "observe"}), {"status": "STALE"})

    def test_identical_replacement_after_observation_is_stale(self):
        adapter = project_host._PanelReferenceHost(self.root, self.panel)
        read, original = native_files.inspect, self.selected.read_bytes()

        def replace_after_read(files):
            report = read(files)
            new_path = self.selected.with_name("staging.epan2")
            new_path.write_bytes(original)
            new_path.replace(self.selected)
            return report

        with patch.object(native_files, "inspect", side_effect=replace_after_read):
            self.assertEqual(adapter.request({"op": "observe"}), {"status": "STALE"})
        self.assertEqual(self.selected.read_bytes(), original)
