"""Cold-offline native file identity and two narrow consumers, not an EDA save."""

from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.project import digest
from test_jlc_adapter import FRAME, PIN_RECORD, PROJECT, UID, expected_pins, files


_REVISION = "synthetic-frozen-cut-1"
_EDITOR = "4.1.128"


def _json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


class A22NativeFilesCombinedTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.native = self.root / "native file set"
        self.witness = self.root / "independent inputs"
        self.native.mkdir()
        self.witness.mkdir()
        original = files(move=True)
        self.entries = []
        for item in original:
            item_path = self.native / item.location
            item_path.write_bytes(item.raw)
            self.entries.append(item_path)
        entry, pcb, first, second = original
        # Artifact metadata and immutable fixture originals are independently
        # retained by the fixture author; the inspection command cannot mint them.
        self.held = [
            dict(relative_path=item.location, role=role, document_id=document_id, sha256=item.sha256)
            for item, role, document_id in ((entry, "ENTRY", None), (pcb, "PCB", "board-id"),
                                            (first, "SCHEMATIC", "p"), (second, "SCHEMATIC", "added"))
        ]
        self.identity = self.witness / "identity.json"
        self.identity.write_bytes(_json(dict(format="forgepcb.native-files-identity/1",
                                           project_id=PROJECT, revision=_REVISION, project_name="工程",
                                           files=self.held)))
        self.pins = self.witness / "pins.json"
        self.pins.write_bytes(expected_pins(_REVISION).raw)

    def _external_netlists(self):
        # Separate synthetic scope witnesses, not derived by asking the product
        # to export or by reusing a PAD_NET projection as the schematic input.
        sch_pin_info = {"01": {"number": "01", "net": "$3"}, "1": {"number": "1", "net": "$3"}}
        pcb_pin_info = {"1": {"number": "1", "net": "$3"}, "01": {"number": "01", "net": "$3"}}
        known_ref = "β-417"
        docs = [
            dict(version="2.0.0", projectId=PROJECT, components={"sch-symbol": {
                "props": {"Unique ID": UID, "Designator": known_ref, "Footprint": PIN_RECORD["package"]},
                "pinInfoMap": sch_pin_info}}),
            dict(version="2.0.0", projectId=PROJECT, components={"board-instance": {
                "props": {"Designator": known_ref, "Footprint": PIN_RECORD["package"], "Unique ID": UID},
                "pinInfoMap": pcb_pin_info}}),
        ]
        self.netlists = self.witness / "schematic.json", self.witness / "pcb.json"
        for path, document in zip(self.netlists, docs):
            path.write_bytes(_json(document))
        self.intent = self.witness / "assembly-intent.json"
        candidate_fingerprint = self._held_fingerprint()
        # An independently declared assembly intention, not physical assembly
        # evidence and not derived from the renderer or observed pose.
        self.intent.write_bytes(_json(dict(
            revision=candidate_fingerprint, variant="offline-fixture",
            parts=[{"id": known_ref, "object_id": UID, "footprint": {"name": PIN_RECORD["package"]}}],
            pcb={"place": {known_ref: [12.5, -10, 15.625]}},
            assembly=dict(revision=candidate_fingerprint, variant="offline-fixture",
                          coordinates=dict(frame="native_top", length_unit="mil", angle_unit="deg"),
                          items=[dict(object_id=UID, state="DNP", installation=None, layer="B")]),
        )))
        self.evidence = self.witness / "consumers.json"
        self.evidence.write_bytes(_json(dict(
            format="forgepcb.native-files-consumer-evidence/1", project_id=PROJECT, revision=_REVISION,
            native_fingerprint=self._held_fingerprint(),
            editor=_EDITOR, frame=asdict(FRAME),
            pin_inventory=self._ref(self.pins, "retained-pin-inventory"),
            netlists=dict(schematic=self._ref(self.netlists[0], "schematic-holder"),
                          pcb=self._ref(self.netlists[1], "independent-board-holder")),
            assembly_intent=self._ref(self.intent, "assembly-declaration-holder"),
        )))

    @staticmethod
    def _ref(path, source):
        return dict(source_id=source, sha256=sha256(path.read_bytes()).hexdigest())

    def _freeze(self):
        return tuple((p.relative_to(self.root).as_posix(), p.read_bytes(), p.stat().st_mtime_ns)
                     for p in sorted(self.root.rglob("*")) if p.is_file())

    def _cold(self, *extra):
        entry, pcb, page1, page2 = self.entries
        proc = subprocess.run((sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files",
                               "inspect", "--entry", str(entry), "--pcb", str(pcb), "--page", str(page1),
                               "--page", str(page2), *map(str, extra)),
                              cwd=Path(__file__).resolve().parents[1], encoding="utf-8", capture_output=True,
                              check=False, timeout=40)
        self.assertEqual(proc.stderr, "")
        return proc.returncode, json.loads(proc.stdout)

    def _held_fingerprint(self):
        return digest({row["relative_path"]: row["sha256"] for row in self.held})

    def _arguments(self):
        return ("--identity", self.identity, "--evidence", self.evidence, "--pin-inventory", self.pins,
                "--schematic-netlist", self.netlists[0], "--pcb-netlist", self.netlists[1],
                "--assembly-intent", self.intent)

    def test_cold_call_uses_one_explicit_frozen_set_and_withholds_drifted_results(self):
        self._external_netlists()
        before = self._freeze()
        code, answer = self._cold(*self._arguments())
        self.assertEqual((code, answer["state"], answer["identity_state"]), (0, "OBSERVED", "MATCH"))
        self.assertEqual(answer["observed_fingerprint"], self._held_fingerprint())
        self.assertEqual(len(answer["files"]), 4)
        geometry, endpoints = (answer["consumers"][name] for name in ("geometry", "endpoints"))
        self.assertEqual(geometry["outline"]["state"], "OBSERVED")
        self.assertEqual(geometry["thickness"]["state"], "UNVERIFIED")
        self.assertEqual([r["native_thickness_value"] for r in geometry["thickness"]["items"]], ["0.35"] * 3)
        pose, = geometry["file_placements"]["items"]
        self.assertEqual((pose["object_id"], pose["face"], pose["rotation_mdeg"]), (UID, "back", 164375))
        self.assertNotEqual(geometry["pose_check"]["state"], "MATCH")  # No independent pose/lock receipt.
        row, = endpoints["native_endpoints"]["components"]
        self.assertEqual((row["uid"], row["page"]), (UID, "added"))
        self.assertEqual([pin["number"] for pin in row["pins"]], ["01", "1"])
        self.assertEqual((endpoints["dual_netlist"]["state"], endpoints["dual_netlist"]["native_link"]["state"]),
                         ("MATCH", "MATCH"))
        self.assertIn("pcb_pad_net", endpoints["unverified"]["schematic_pin_connectivity"])
        assembly = endpoints["assembly"]
        self.assertEqual((assembly["state"], assembly["intent"]["scope"]), ("UNVERIFIED", "declared_intent_only"))
        intended, = assembly["intent"]["plan"]["items"]
        self.assertEqual((intended["object_id"], intended["state"], intended["pose"]["layer"]), (UID, "DNP", "B"))
        self.assertEqual(self._cold(*self._arguments()), (code, answer))
        self.assertEqual(self._freeze(), before)
        self.assertNotIn(str(self.root), json.dumps(answer))

        # The same file name and source slots, but a genuinely different saved
        # page. Its old held pin/geometry evidence is no longer current.
        old_page = self.entries[-1]
        previous = old_page.read_bytes()
        self.assertIn(b"\xe6\x96\xb0", previous)
        old_page.write_bytes(previous.replace("新 页".encode(), "旧 页".encode()))
        drifted_before = self._freeze()
        code, drifted = self._cold(*self._arguments())
        self.assertEqual((code, drifted["state"], drifted["identity_state"]), (1, "HOLD", "MISMATCH"))
        self.assertEqual(self._freeze(), drifted_before)
        self.assertNotIn("consumers", drifted)

    def test_stale_independently_held_netlist_does_not_erase_known_other_domains(self):
        self._external_netlists()
        board = self.netlists[1]
        first = board.read_bytes()
        board.write_bytes(first.replace(b"board-instance", b"newly-saved-board-instance"))
        self.assertNotEqual(board.read_bytes(), first)
        before = self._freeze()
        code, answer = self._cold(*self._arguments())
        self.assertEqual((code, answer["identity_state"]), (0, "MATCH"))
        geometry, endpoints = (answer["consumers"][name] for name in ("geometry", "endpoints"))
        self.assertEqual(geometry["outline"]["state"], "OBSERVED")
        self.assertEqual(endpoints["native_endpoints"]["state"], "READ")
        self.assertEqual(endpoints["dual_netlist"]["state"], "UNVERIFIED")
        self.assertEqual(endpoints["assembly"]["intent"]["state"], "UNVERIFIED")
        self.assertEqual(self._freeze(), before)

    def test_known_material_is_withheld_if_a_selected_file_is_resaved_during_projection(self):
        from unittest.mock import patch

        from forgepcb import native_file_consumers, native_files

        self._external_netlists()
        entry, pcb, first, second = self.entries
        selected = native_files.NativeFileSet(entry, (first, second), pcb)
        fixed_projection = native_file_consumers.project
        for changed, new_bytes in (
            (second, second.read_bytes().replace("新 页".encode(), "旧 页".encode())),
            (self.netlists[1], self.netlists[1].read_bytes().replace(b"board-instance", b"saved-board-instance")),
        ):
            with self.subTest(file=changed.name):
                previous = changed.read_bytes()
                self.assertNotEqual(previous, new_bytes)

                def project_and_normal_resave(*args, **kwargs):
                    original = fixed_projection(*args, **kwargs)
                    self.assertEqual(original["geometry"]["outline"]["state"], "OBSERVED")
                    self.assertEqual(original["endpoints"]["dual_netlist"]["state"], "MATCH")
                    changed.write_bytes(new_bytes)
                    return original

                with patch.object(native_file_consumers, "project", side_effect=project_and_normal_resave):
                    report = native_files.inspect_retained(
                        selected, identity_path=self.identity, evidence_path=self.evidence,
                        pin_inventory_path=self.pins, schematic_netlist_path=self.netlists[0],
                        pcb_netlist_path=self.netlists[1], assembly_intent_path=self.intent,
                    )
                self.assertEqual((report.state, report.identity_state), ("HOLD", "UNVERIFIED"))
                self.assertIn(report.gaps[0].reason, {"file_set_drifted", "consumer_input_drifted"})
                self.assertFalse(report.files)
                self.assertIsNone(report.observed_fingerprint)
                self.assertNotIn("consumers", report.record())
                changed.write_bytes(previous)
