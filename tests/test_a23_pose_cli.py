"""Cold shared CLI for independently retained pose/lock evidence, synthetic only."""

from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import sys
import unittest

from forgepcb.adapters import Frame
from forgepcb import nets
from forgepcb.project import digest
import test_native_poses as established


_PROJECT = "fixture"
_REV = "mixed-fixture-original-revision"
_EDITOR = "4.1.128"


def _wire(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


class A23PoseCliTests(unittest.TestCase):
    def setUp(self):
        fixture = established.NativePoseTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.native = fixture.root
        self.paths = (("folder.eprj3", None), ("placed.epcb2", "p-b"), ("s.esch2", "s"))
        auxiliary = TemporaryDirectory()
        self.addCleanup(auxiliary.cleanup)
        self.independent = Path(auxiliary.name)
        self.identity = self.independent / "native identity.json"
        self.evidence = self.independent / "evidence.json"
        self.observation = self.independent / "original pose receipt.json"
        self.reference = self.independent / "separately held locks.json"
        rows = [dict(relative_path=name, document_id=uid,
                     role=("ENTRY" if name.endswith(".eprj3") else
                           "PCB" if name.endswith(".epcb2") else "SCHEMATIC"),
                     sha256=sha256((self.native / name).read_bytes()).hexdigest()) for name, uid in self.paths]
        self.fingerprint = digest({row["relative_path"]: row["sha256"] for row in rows})
        self.identity.write_bytes(_wire(dict(format="forgepcb.native-files-identity/1", project_id=_PROJECT,
                                             revision=_REV, project_name="fixture", files=rows)))
        # Reuse the existing fixture's independently authored export rows.
        # Seal the fixture with the supported editor dialect under test, not a real export.
        original = json.loads(fixture.export(self.fingerprint, sealed=False))
        original["forgepcb"] = nets.seal(original, self.fingerprint, _EDITOR)
        self.observation.write_bytes(_wire(original))
        self.reference_payload = {
            "format": "forgepcb.native-files-pose-reference/1",
            "source_id": "independent-placement-owner",
            "project_id": _PROJECT,
            "revision": _REV,
            "native_fingerprint": self.fingerprint,
            "editor": _EDITOR,
            "coordinates": {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            "native_layers": {"T": 1, "B": 2},
            "items": [
                dict(ref="X9", object_id="uid-01", layer="T", locked=False,
                     position_mil_deg=[125, -40.5, 270], lock_mm_deg=None),
                dict(ref="K3", object_id="uid-1", layer="B", locked=True,
                     position_mil_deg=[125, -40.5, 270], lock_mm_deg=[3.175, -1.0287, 270]),
            ],
        }
        self.reference.write_bytes(_wire(self.reference_payload))
        self.evidence_payload = dict(
            format="forgepcb.native-files-consumer-evidence/1", project_id=_PROJECT, revision=_REV,
            native_fingerprint=self.fingerprint, editor=_EDITOR,
            frame=asdict(Frame((0, 0), (1, 0), (0, 1), "front")), pin_inventory=None, netlists=None,
            assembly_intent=None, pose_observation=self._ref(self.observation, "retained-observation-owner"),
            pose_reference=self._ref(self.reference, "independent-placement-owner"),
        )
        self._write_reference()

    @staticmethod
    def _ref(path, owner):
        return {"source_id": owner, "sha256": sha256(path.read_bytes()).hexdigest()}

    def _write_reference(self):
        self.reference.write_bytes(_wire(self.reference_payload))
        self.evidence_payload["pose_reference"] = self._ref(self.reference, "independent-placement-owner")
        self.evidence.write_bytes(_wire(self.evidence_payload))

    def _state(self):
        return [(str(p), p.read_bytes(), p.stat().st_mtime_ns)
                for base in (self.native, self.independent) for p in sorted(base.rglob("*")) if p.is_file()]

    def _read(self, *extra, include_reference=True):
        entry, pcb, first = (self.native / name for name, _ in self.paths)
        reference = ("--pose-reference", str(self.reference)) if include_reference else ()
        run = subprocess.run((sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                              "--entry", str(entry), "--pcb", str(pcb), "--page", str(first),
                              "--identity", str(self.identity), "--evidence", str(self.evidence),
                              "--pose-observation", str(self.observation), *reference, *extra),
                             cwd=Path(__file__).resolve().parents[1], capture_output=True,
                             encoding="utf-8", timeout=45)
        self.assertEqual(run.stderr, "")
        return run.returncode, json.loads(run.stdout)

    def test_explicit_pose_and_lock_at_same_cut_stay_separate_from_layer_gaps(self):
        before = self._state()
        code, report = self._read()
        self.assertEqual((code, report["state"], report["identity_state"]), (0, "OBSERVED", "MATCH"))
        geometry = report["consumers"]["geometry"]
        self.assertEqual(geometry["thickness"]["state"], "UNVERIFIED")
        pose = geometry["pose_check"]
        self.assertEqual((pose["state"], pose["observation_state"]), ("MATCH", "MATCH"))
        self.assertEqual(len(pose["items"]), 2)

        code, strict = self._read("--require", "saved-poses")
        self.assertEqual((code, strict["strict"]["state"]), (0, "MATCH"))
        self.assertEqual(self._state(), before)
        self.assertEqual(self._read("--require", "saved-poses"), (code, strict))

    def test_absent_independent_reference_is_unverified_not_a_self_bound_match(self):
        before = self._state()
        code, report = self._read(include_reference=False)
        self.assertEqual((code, report["identity_state"]), (0, "MATCH"))
        geometry = report["consumers"]["geometry"]
        self.assertEqual(geometry["file_placements"]["state"], "OBSERVED")
        self.assertEqual((geometry["pose_check"]["state"], geometry["pose_check"]["observation_state"]),
                         ("UNVERIFIED", "MATCH"))
        self.assertEqual((lambda pair: (pair[0], pair[1]["strict"]["state"]))(
                         self._read("--require", "saved-poses", include_reference=False)), (1, "UNVERIFIED"))
        self.assertEqual(self._state(), before)

    def test_current_affirmative_lock_disagreement_has_a_saved_object_location(self):
        row, = [p for p in self.reference_payload["items"] if p["ref"] == "K3"]
        row["position_mil_deg"] = [150, -40.5, 270]
        row["lock_mm_deg"] = [3.81, -1.0287, 270]
        self._write_reference()
        before = self._state()
        code, report = self._read("--require", "saved-poses")
        self.assertEqual((code, report["strict"]["state"]), (1, "MISMATCH"))
        first = report["strict"]["summary"]["first"]
        self.assertEqual(first["object_id"], "uid-1")
        self.assertIsNotNone(first["file"])
        self.assertEqual(self._state(), before)

    def test_changed_independent_reference_hash_does_not_invalidate_the_independent_observation(self):
        self.reference.write_bytes(self.reference.read_bytes() + b" ")
        before = self._state()
        code, report = self._read()
        self.assertEqual((code, report["state"], report["identity_state"]), (0, "OBSERVED", "MATCH"))
        geometry = report["consumers"]["geometry"]
        self.assertEqual(geometry["file_placements"]["state"], "OBSERVED")
        self.assertEqual((geometry["pose_check"]["observation_state"], geometry["pose_check"]["state"]),
                         ("MATCH", "UNVERIFIED"))
        code, strict = self._read("--require", "saved-poses")
        self.assertEqual((code, strict["strict"]["state"]), (1, "UNVERIFIED"))
        facts = strict["strict"]["summary"]["first"]
        self.assertEqual(facts["input"], "pose_reference")
        self.assertEqual(self._state(), before)

    def test_missing_one_pose_does_not_hide_another_independently_proven_difference(self):
        sample = json.loads(self.observation.read_bytes())
        retained, = [row for row in sample["value"]["poses"] if row["ref"] == "K3"]
        retained["angle"] = 180
        sample["value"]["poses"] = [retained]  # Independent fixture with a missing X9 row.
        sample["forgepcb"] = nets.seal(sample, self.fingerprint, _EDITOR)
        self.observation.write_bytes(_wire(sample))
        self.evidence_payload["pose_observation"] = self._ref(self.observation, "retained-observation-owner")
        self._write_reference()
        before = self._state()
        code, strict = self._read("--require", "saved-poses")
        self.assertEqual((code, strict["strict"]["state"]), (1, "MISMATCH"))
        summary = strict["strict"]["summary"]
        self.assertEqual(summary["first"]["object_id"], "uid-1")
        self.assertGreaterEqual(summary["by_state"]["UNVERIFIED"], 1)
        self.assertEqual(self._state(), before)

    def test_during_projection_resave_of_explicit_lock_original_withholds_old_results(self):
        from unittest.mock import patch

        from forgepcb import native_file_consumers, native_files

        entry, pcb, page = (self.native / filename for filename, _ in self.paths)
        selected = native_files.NativeFileSet(entry, (page,), pcb)
        renderer = native_file_consumers.project

        def render_and_resave(*args, **kwargs):
            output = renderer(*args, **kwargs)
            self.assertEqual(output["geometry"]["pose_check"]["state"], "MATCH")
            self.reference.write_bytes(self.reference.read_bytes() + b"\n")
            return output

        # An explicit but unrelated option must not be opened by a pose-only
        # run. In contrast, a changed selected lock original revokes the cut.
        code, strict = self._read("--require", "saved-poses",
                                  "--pcb-netlist", str(self.independent / "unsupplied.json"))
        self.assertEqual((code, strict["strict"]["state"]), (0, "MATCH"))
        with patch.object(native_file_consumers, "project", side_effect=render_and_resave):
            report = native_files.inspect_retained(selected, identity_path=self.identity,
                evidence_path=self.evidence, pose_observation_path=self.observation,
                pose_reference_path=self.reference)
        self.assertEqual((report.state, report.identity_state), ("HOLD", "UNVERIFIED"))
        self.assertEqual(report.gaps[0].reason, "consumer_input_drifted")
        self.assertIsNone(report.observed_fingerprint)
        self.assertNotIn("consumers", report.record())

    def test_wrong_shared_revision_does_not_blame_the_valid_pose_originals(self):
        self.evidence_payload["revision"] = "previous-revision"
        self.evidence.write_bytes(_wire(self.evidence_payload))
        before = self._state()
        code, strict = self._read("--require", "saved-poses")
        self.assertEqual((code, strict["strict"]["state"]), (1, "UNVERIFIED"))
        first = strict["strict"]["summary"]["first"]
        self.assertEqual((first["reason"], first["input"], first["next_step"]),
                         ("consumer_evidence_scope_unverified", "evidence", "select_same_cut_evidence"))
        self.assertEqual(self._state(), before)
