"""A30: report the reason for rejection without changing native admission."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from forgepcb import native_files as native
from test_a22_native_files_entry import NativeFilesFixture
from test_configuration_cli import ROOT
import test_build_binding as top
import test_build_join as mixed
import test_jlc_adapter as authored


_MIXED = ("synthetic.eprj3", ("s-a.esch2", "s-z.esch2"), "b.epcb2")
_TOP = ("stub.eprj3", ("p.esch2",), "b.epcb2")


class A30NativeDocumentDiagnosticsTests(TestCase):
    def temporary(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Path(folder.name)

    def cold(self, folder, names, *, required=(), code=1):
        entry, pages, pcb = names
        args = [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                "--entry", str(folder / entry), "--pcb", str(folder / pcb)]
        for page in pages:
            args.extend(("--page", str(folder / page)))
        for domain in required:
            args.extend(("--require", domain))
        run = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=30)
        self.assertEqual((run.returncode, run.stderr), (code, b""), run.stdout)
        return json.loads(run.stdout), run.stdout

    def hold(self, result, reason, *, strict=False):
        self.assertEqual((result["state"], result["identity_state"]), ("HOLD", "UNBOUND"))
        self.assertNotIn("consumers", result)
        gap = result["gaps"][0]
        self.assertEqual((gap["severity"], gap["reason"]), ("BLOCKING", reason))
        if strict:
            self.assertEqual(result["strict"]["state"], "UNVERIFIED")
            first = result["strict"]["summary"]["first"]
            for key in ("reason", "severity", *(key for key in ("sources", "fields") if key in gap)):
                self.assertEqual(first[key], gap[key])
        return gap

    def original_pair(self, folder, gap, expected):
        sources = gap["sources"]
        self.assertEqual([(row["file"], row["line"], row["document_type"], row["object_id"])
                          for row in sources], expected)
        for row in sources:
            line = (folder / row["file"]).read_bytes().splitlines()[row["line"] - 1]
            head, body = line.split(b"||")
            header, data = json.loads(head), json.loads(body.removesuffix(b"|"))
            self.assertEqual((row["record_type"], row["document_type"], row["object_id"]),
                             (header["type"], data["docType"], data["uuid"]))
        self.assertEqual(gap["location"], f'{sources[1]["file"]}:{sources[1]["line"]}')

    def original_build(self, case, method):
        case.setUp()
        self.addCleanup(case.doCleanups)
        with (patch.object(subprocess, "Popen", side_effect=AssertionError("external fixture process")),
              patch.object(os, "system", side_effect=AssertionError("external fixture shell"))):
            getattr(case, method)()

    def test_both_original_mixed_saves_hold_with_two_sides_default_and_strict(self):
        method = "test_mixed_face_two_pages_consumed_by_existing_assembly"
        case = mixed.BuildJoinTests(method)
        self.original_build(case, method)
        copies = self.temporary()
        for i, folder in enumerate((case.root / "0" / "project", case.out / "project")):
            with self.subTest(rename=bool(i)):
                before = {path.name: path.read_bytes() for path in folder.iterdir()}
                report, _ = self.cold(folder, _MIXED)
                self.assertEqual(report["supported_domains"], ["file_bytes"])
                self.original_pair(folder, self.hold(report, "duplicate_document_uuid"),
                                   [("b.epcb2", 55, "DEVICE", "device:uid-1"),
                                    ("s-a.esch2", 19, "DEVICE", "device:uid-1")])
                meta = next(gap for gap in report["gaps"] if gap["reason"] == "unsupported_device_record")
                self.assertEqual((meta["severity"], meta["location"], meta["object_id"]),
                                 ("ADVISORY", "b.epcb2:56", "m:uid-1"))
                self.assertEqual(sum(g["reason"] == "duplicate_document_uuid" for g in report["gaps"]), 4)
                selected = ("dual-netlist", "embedded-pads")
                report, _ = self.cold(folder, _MIXED, required=selected)
                self.hold(report, "duplicate_document_uuid", strict=True)
                relocated = copies / f"另存 {i}"
                shutil.copytree(folder, relocated)
                entry, pages, pcb = _MIXED
                reopened, _ = self.cold(relocated, (entry, pages[::-1], pcb), required=selected[::-1])
                self.assertEqual(self.hold(reopened, "duplicate_document_uuid", strict=True),
                                 report["gaps"][0])
                self.assertEqual(reopened["strict"]["summary"], report["strict"]["summary"])
                for saved in (folder, relocated):
                    self.assertEqual({path.name: path.read_bytes() for path in saved.iterdir()}, before)

    def test_failed_original_page_keeps_only_dochead_pairs_observed_before_fault(self):
        method = "test_mixed_face_two_pages_consumed_by_existing_assembly"
        original = mixed.BuildJoinTests(method)
        self.original_build(original, method)
        folder = self.temporary() / "合成保存中断"
        shutil.copytree(original.root / "0" / "project", folder)
        page = folder / "s-a.esch2"
        before = page.read_bytes()
        self.assertEqual(len(before.splitlines()), 22)
        bad = b'{"type":"ATTR","id":"partial","ticket":23}||{"parentId":\n'
        cases = (
            ("stop at tail", bad),
            ("ignore later saved line", bad + authored.doc("DEVICE", "device:uid-d").encode()),
        )
        for desc, changes in cases:
            page.write_bytes(before + changes)
            entry, pages, pcb = _MIXED
            views = []
            for order in (pages, pages[::-1]):
                with self.subTest(desc=desc, page_order=order):
                    result, _ = self.cold(folder, (entry, order, pcb), required=("dual-netlist",))
                    self.hold(result, "duplicate_document_uuid", strict=True)
                    pairs = [gap for gap in result["gaps"] if gap["reason"] == "duplicate_document_uuid"]
                    active = [gap for gap in pairs if any(side["file"] == "s-a.esch2" for side in gap["sources"])]
                    self.assertEqual(len(active), 2)
                    self.original_pair(folder, active[0], [("b.epcb2", 55, "DEVICE", "device:uid-1"),
                                                            ("s-a.esch2", 19, "DEVICE", "device:uid-1")])
                    self.original_pair(folder, active[1], [("b.epcb2", 72, "DEVICE", "device:uid-b"),
                                                            ("s-a.esch2", 21, "DEVICE", "device:uid-b")])
                    invalid, = [gap for gap in result["gaps"] if gap["reason"] == "invalid_record"]
                    self.assertEqual((invalid["location"], invalid["severity"]), ("s-a.esch2:23", "BLOCKING"))
                    self.assertIn("missing_declared_document", {gap["reason"] for gap in result["gaps"]})
                    file, = [item for item in result["files"] if item["relative_path"] == "s-a.esch2"]
                    self.assertIsNone(file["document_id"])
                    views.append(result)
            if len(views) == 2:
                self.assertEqual(*views)

    def test_original_all_top_arrays_are_located_not_reinterpreted(self):
        method = "test_matching_positive_counts_preserve_bound_top_and_legacy_delivery"
        case = top.BuildBindingTests(method)
        self.original_build(case, method)
        folder, = (path / "project" for path in case.root.iterdir()
                   if (path / "design.json").is_file() and
                   "assembly" in json.loads((path / "design.json").read_bytes()))
        entry = folder / _TOP[0]
        before = entry.read_bytes()
        fields = [{"pointer": "#/profile/" + name, "expected_type": "object", "actual_type": "array"}
                  for name in ("pcbs", "sheets")]
        for required in ((), ("dual-netlist",)):
            report, _ = self.cold(folder, _TOP, required=required)
            gap = self.hold(report, "invalid_folder_profile", strict=bool(required))
            self.assertEqual(gap["location"], "stub.eprj3#/profile/pcbs")
            self.assertEqual(gap["fields"], fields)
            self.assertEqual((gap["object_id"], report["files"], report["observed_fingerprint"]), (None, [], None))
        self.assertEqual(entry.read_bytes(), before)

    def scene(self):
        f = NativeFilesFixture(self.temporary() / "已存片段")
        names = (f.files.entry.name, tuple(path.name for path in f.files.pages), f.files.pcb.name)
        return f, names

    def test_primary_cross_collision_and_multiple_primaries_have_original_kinds(self):
        f, names = self.scene()
        first, _ = f.files.pages
        # Use the existing saved page and change only its primary DOCHEAD UUID.
        original = first.read_bytes()
        first.write_bytes(original.replace(b'"uuid": "p"', b'"uuid": "board-id"', 1))
        report, _ = self.cold(f.root, names, required=("dual-netlist",))
        self.original_pair(f.root, self.hold(report, "duplicate_document_uuid", strict=True),
                           [("board.epcb2", 1, "PCB", "board-id"),
                            ("one.esch2", 1, "SCH_PAGE", "board-id")])
        self.assertIn("missing_declared_document", {gap["reason"] for gap in report["gaps"]})

        first.write_bytes(original + authored.doc("SCH_PAGE", "other-primary").encode())
        report, _ = self.cold(f.root, names)
        self.original_pair(f.root, self.hold(report, "multiple_primary_documents"),
                           [("one.esch2", 1, "SCH_PAGE", "p"),
                            ("one.esch2", len(original.splitlines()) + 1, "SCH_PAGE", "other-primary")])

    def test_same_file_third_reference_and_different_bodies_remain_visible(self):
        f, names = self.scene()
        copies = (f.files.pcb, *f.files.pages)
        lines = [len(path.read_bytes().splitlines()) + 1 for path in copies]
        for path, payload in zip(copies, ("same", "same", "different"), strict=True):
            block = authored.doc("DEVICE", "shared-device") + authored.row(
                "META", "META", {"attributes": {"Description": payload}})
            path.write_bytes(path.read_bytes() + block.encode())
        # A second header in the same last file must not displace the cross-file source.
        last = copies[-1]
        local_second = lines[-1] + 2
        last.write_bytes(last.read_bytes() + authored.doc("DEVICE", "shared-device").encode())
        report, _ = self.cold(f.root, names)
        self.hold(report, "duplicate_document_uuid")
        collisions = [gap for gap in report["gaps"] if gap["reason"] == "duplicate_document_uuid"]
        self.assertEqual(len(collisions), 3)
        pcb = ("board.epcb2", lines[0], "DEVICE", "shared-device")
        last_first = ("two.esch2", lines[2], "DEVICE", "shared-device")
        for gap, origins in zip(collisions, ([pcb, ("one.esch2", lines[1], "DEVICE", "shared-device")],
                                             [pcb, last_first],
                                             [last_first, ("two.esch2", local_second, "DEVICE", "shared-device")]),
                                strict=True):
            self.original_pair(f.root, gap, origins)
        self.assertNotEqual(copies[0].read_bytes().splitlines()[lines[0]], last.read_bytes().splitlines()[lines[-1]])
        self.assertNotIn("different", json.dumps(collisions))

    def test_late_blocker_survives_bounded_parser_notices_and_counts_omissions(self):
        f, names = self.scene()
        pcb = f.files.pcb
        pcb.write_bytes(pcb.read_bytes() + b"".join(
            authored.row("LOCAL_EXTENSION", f"notice-{n:02}", {"value": n}).encode() for n in range(44)))
        observed, _ = self.cold(f.root, names, code=0)
        self.assertEqual((observed["state"], observed["gaps"][0]["severity"]), ("OBSERVED", "ADVISORY"))
        self.assertEqual(observed["native_gap_counts"], dict(total=44, omitted=4, blocking_total=0,
                                                             blocking_omitted=0))

        page = f.files.pages[-1]
        page.write_bytes(page.read_bytes() + authored.doc("SCH_PAGE", "added").encode() * 42)
        report, _ = self.cold(f.root, names, required=("embedded-pads",))
        self.hold(report, "duplicate_document_uuid", strict=True)
        self.assertEqual(report["native_gap_counts"], dict(total=86, omitted=46, blocking_total=42,
                                                           blocking_omitted=2))
        self.assertEqual(sum(gap.get("severity") == "BLOCKING" for gap in report["gaps"]), 40)
        self.assertEqual(report["gaps"][40]["reason"], "additional_gaps_omitted")

    def test_natural_resave_discards_unreleased_diagnostics_and_never_projects_hold(self):
        f, _ = self.scene()
        page = f.files.pages[-1]
        page.write_bytes(page.read_bytes() + authored.doc("SCH_PAGE", "added").encode())
        project = Mock(side_effect=AssertionError("never project a refused native input"))
        report, snapshot = native._inspect(f.files, _project=project)
        self.assertIsNone(snapshot)
        self.assertEqual(report.gaps[0].reason, "duplicate_document_uuid")

        selected = native._selected_bytes
        reads = 0

        def ordinary_resave(root, name, *args, **kwargs):
            nonlocal reads
            data = selected(root, name, *args, **kwargs)
            if name == page.name:
                reads += 1
                if reads == 2:
                    page.write_bytes(data + b"\n")
            return data

        with patch.object(native, "_selected_bytes", side_effect=ordinary_resave):
            held, snapshot = native._inspect(f.files, _project=project)
        self.assertEqual(reads, 2)
        self.assertIsNone(snapshot)
        projected = held.record()
        self.assertEqual((held.state, held.observed_fingerprint, held.files), ("HOLD", None, ()))
        self.assertEqual([g["reason"] for g in projected["gaps"]], ["file_set_drifted"])
        self.assertNotIn("sources", projected["gaps"][0])
        project.assert_not_called()
