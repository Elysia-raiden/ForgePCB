"""A22 actual offline read/CLI over existing small synthetic native records."""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files as native, project
import test_jlc_adapter as authored
from test_configuration_cli import ROOT


class NativeFilesFixture:
    """The retained comparison is fixed from independent fixture originals."""
    def __init__(self, root):
        self.root = root
        root.mkdir()
        rows = authored.files(move=True)
        names = ("entry.eprj3", "board.epcb2", "one.esch2", "two.esch2")
        roles = ("ENTRY", "PCB", "SCHEMATIC", "SCHEMATIC")
        ids = (None, "board-id", "p", "added")
        self.originals = {name: row.raw for name, row in zip(names, rows, strict=True)}
        self.retained = native.NativeFileIdentity("independent-project-A", "authored-1", "工程",
            tuple(native.ExpectedNativeFile(name, role, uid, sha256(self.originals[name]).hexdigest())
                  for name, role, uid in zip(names, roles, ids, strict=True)))
        for name, raw in self.originals.items():
            (root / name).write_bytes(raw)
        self.files = native.NativeFileSet(root / names[0], (root / names[2], root / names[3]), root / names[1])
        self.retained_path = root.parent / (root.name + "-retained.json")
        self.retained_raw = project.canonical(asdict(self.retained) | {"format": native.IDENTITY_FORMAT}).encode("utf-8")
        self.retained_path.write_bytes(self.retained_raw)

    def selection(self, *, extra=(), pages=None, entry=None, pcb=None):
        return ("native-files", "inspect", "--entry", str(entry or self.files.entry),
                "--pcb", str(pcb or self.files.pcb),
                *(item for p in (pages if pages is not None else self.files.pages) for item in ("--page", str(p))),
                *extra)

    def snapshot(self):
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns)
                for p in (*self.root.iterdir(), self.retained_path) if p.is_file()}


class A22NativeFilesEntryTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.temp = Path(folder.name)
        self.scene = NativeFilesFixture(self.temp / "合成 # folder")

    def cli(self, *args, code=0):
        child = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", *args],
                               cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual((child.returncode, child.stderr), (code, ""), child.stdout)
        self.assertEqual(len(child.stdout.splitlines()), 1, child.stdout)
        return json.loads(child.stdout), child.stdout

    def test_actual_cli_observes_only_explicit_files_and_can_compare_retained_identity(self):
        f = self.scene
        # An ordinary unrelated file is not a selected input or inspected.
        (f.root / "not-selected.esch2").write_bytes(b"not an admitted native record")
        fixed = f.snapshot()
        unbound, line = self.cli(*f.selection())
        self.assertEqual((unbound["state"], unbound["identity_state"], unbound["project_name"]),
                         ("OBSERVED", "UNBOUND", "工程"))
        self.assertEqual((unbound["expected_project_id"], unbound["expected_revision"]), (None, None))
        names = {row["relative_path"] for row in unbound["files"]}
        self.assertEqual(names, set(f.originals))
        observed = project.digest({name: sha256(raw).hexdigest() for name, raw in f.originals.items()})
        self.assertEqual(unbound["observed_fingerprint"], observed)
        self.assertEqual(set(unbound["supported_domains"]), {"file_bytes", "declared_document_set"})
        self.assertTrue(line.isascii())  # JSON is safe on legacy console codepages.
        self.assertTrue(all(set(row) == {"relative_path", "role", "document_id", "sha256", "size_bytes"}
                            for row in unbound["files"]))
        self.assertNotIn("padNet", line)
        self.assertNotIn(str(f.root), line)
        matched, _ = self.cli(*f.selection(extra=("--identity", str(f.retained_path))))
        self.assertEqual((matched["identity_state"], matched["expected_project_id"], matched["expected_revision"]),
                         ("MATCH", "independent-project-A", "authored-1"))
        self.assertEqual({row["document_id"] for row in matched["files"]}, {None, "p", "added", "board-id"})
        self.assertEqual({row["reason"] for row in matched["gaps"]}, {
            "frame_geometry_unverified", "electrical_connectivity_unverified", "assembly_unverified",
            "drc_unverified", "client_save_unverified"})
        direct, snap = native._inspect(f.files, expected=f.retained)
        self.assertEqual(direct.identity_state, matched["identity_state"])
        self.assertEqual((snap.observed_fingerprint, snap.matched_identity), (observed, f.retained))
        self.assertEqual(snap.pcb.data, f.originals["board.epcb2"])
        self.assertEqual(f.snapshot(), fixed)

    def test_missing_declared_page_is_located_without_opening_an_unselected_available_file(self):
        f = self.scene
        fixed = f.snapshot()
        held, _ = self.cli(*f.selection(pages=f.files.pages[:1]), code=1)
        self.assertEqual((held["state"], held["identity_state"]), ("HOLD", "UNBOUND"))
        known = next(g for g in held["gaps"] if g["reason"] == "missing_declared_document")
        self.assertEqual((known["location"], known["object_id"]), ("entry.eprj3#/profile/sheets", "added"))
        self.assertNotIn("two.esch2", {row["relative_path"] for row in held["files"]})
        self.assertEqual(f.snapshot(), fixed)

    def test_retained_initial_version_and_same_display_name_other_folder_are_not_identity(self):
        f = self.scene
        # Another ordinary version has the very same page UUID and file name,
        # so only independently retained bytes can distinguish the old page.
        f.files.pages[1].write_bytes(authored.files(move=True, ref="R-old")[3].raw)
        held, _ = self.cli(*f.selection(extra=("--identity", str(f.retained_path))), code=1)
        self.assertEqual((held["state"], held["identity_state"], held["expected_revision"]), ("HOLD", "MISMATCH", None))
        self.assertTrue(any(g["reason"] == "retained_file_mismatch" and g["object_id"] == "added"
                            for g in held["gaps"]))
        other = NativeFilesFixture(self.temp / "second-project")
        entry = json.loads(other.files.entry.read_bytes())
        entry["profile"]["pcbs"] = {"different-board": {}}
        other.files.entry.write_text(project.canonical(entry), encoding="utf-8")
        other.files.pcb.write_bytes(other.files.pcb.read_bytes().replace(b'"board-id"', b'"different-board"'))
        wrong, _ = self.cli(*other.selection(extra=("--identity", str(f.retained_path))), code=1)
        self.assertEqual((wrong["project_name"], wrong["state"], wrong["identity_state"]), ("工程", "HOLD", "MISMATCH"))
        self.assertNotEqual(held["observed_fingerprint"], wrong["observed_fingerprint"])

    def test_ordinary_multi_pcb_entry_and_wrong_folder_are_refused(self):
        f = self.scene
        entry = json.loads(f.files.entry.read_bytes())
        entry["profile"]["pcbs"]["another-board"] = {}
        f.files.entry.write_text(project.canonical(entry), encoding="utf-8")
        held, _ = self.cli(*f.selection(), code=1)
        self.assertEqual(held["gaps"][0]["reason"], "exactly_one_declared_pcb_required")
        self.assertEqual(held["gaps"][0]["location"], "entry.eprj3#/profile/pcbs")
        other = NativeFilesFixture(self.temp / "other-folder")
        outside, _ = self.cli(*f.selection(pcb=other.files.pcb), code=1)
        self.assertEqual((outside["state"], outside["files"], outside["gaps"][0]["reason"]),
                         ("HOLD", [], "outside_project_folder"))

    def test_unknown_native_record_is_located_but_never_certifies_other_domains(self):
        f = self.scene
        newer = authored.files(move=True, extra=authored.row("LOCAL_EXTENSION", "x-object", {"value": 0}, 90))
        f.files.pcb.write_bytes(newer[1].raw)
        report, _ = self.cli(*f.selection())
        self.assertEqual((report["state"], report["identity_state"]), ("OBSERVED", "UNBOUND"))
        unknown, = [g for g in report["gaps"] if g["reason"] == "unsupported_primitive"]
        self.assertEqual(unknown["object_id"], "x-object")
        self.assertTrue(unknown["location"].startswith("board.epcb2:"))
        self.assertIn("frame_geometry_unverified", {g["reason"] for g in report["gaps"]})

    def test_read_window_drift_withholds_output_including_partial_material(self):
        f = self.scene
        physical = native._inspect_captured

        def ordinarily_resaved(rows, identity):
            result = physical(rows, identity)
            f.files.pages[1].write_bytes(authored.files(move=True, ref="new-good-ref")[3].raw)
            return result

        with patch.object(native, "_inspect_captured", side_effect=ordinarily_resaved):
            held, snapshot = native._inspect(f.files, expected=f.retained)
        self.assertEqual((held.state, held.identity_state, held.observed_fingerprint, held.files, snapshot),
                         ("HOLD", "UNVERIFIED", None, (), None))
        self.assertEqual((held.gaps[0].reason, held.gaps[0].location), ("file_set_drifted", "two.esch2"))

    def test_independent_identity_replacement_withholds_comparison_even_with_stable_native_bytes(self):
        f = self.scene
        inspect = native._inspect
        replacement_revision = "later-retained-revision"

        def ordinary_record_replacement(files, **kwargs):
            result = inspect(files, **kwargs)
            restated = json.loads(f.retained_raw)
            restated["revision"] = replacement_revision
            f.retained_path.write_text(project.canonical(restated), encoding="utf-8")
            return result

        native_before = {path.name: path.read_bytes() for path in (f.files.entry, *f.files.pages, f.files.pcb)}
        with patch.object(native, "_inspect", side_effect=ordinary_record_replacement) as capture:
            held = native.inspect_retained(f.files, identity_path=f.retained_path)
        capture.assert_called_once()
        self.assertEqual(json.loads(f.retained_path.read_bytes())["revision"], replacement_revision)
        self.assertEqual((held.state, held.identity_state, held.expected_revision, held.files),
                         ("HOLD", "UNVERIFIED", None, ()))
        self.assertEqual(held.gaps[0].reason, "retained_identity_drifted")
        self.assertEqual({path.name: path.read_bytes() for path in (f.files.entry, *f.files.pages, f.files.pcb)},
                         native_before)
