"""Use only the published saved PCB fragment; no report, table or pose producer."""

from contextlib import ExitStack
from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_pose_audit as pose, native_files, native_poses, project
import test_native_poses as fixture


class A24AssemblyPoseSnapshotTests(TestCase):
    def setUp(self):
        fragment = fixture.NativePoseTests()
        fragment.setUp()
        self.addCleanup(fragment.doCleanups)
        self.root = fragment.root
        self.paths = native_files.NativeFileSet(fragment.entry, (self.root / "s.esch2",), fragment.board)
        # Fix the published synthetic saved inputs independently, before
        # projection. Never call the fixture's export/pose generator.
        roles = ((fragment.entry, "ENTRY", None), (fragment.board, "PCB", "p-b"),
                 (self.root / "s.esch2", "SCHEMATIC", "s"))
        originals = {p.name: p.read_bytes() for p, _, _ in roles}
        fingerprint = project.digest({path: sha256(raw).hexdigest() for path, raw in originals.items()})
        expected = native_files.NativeFileIdentity("fixture", "held-v1", "fixture", tuple(
            native_files.ExpectedNativeFile(p.name, role, doc, sha256(originals[p.name]).hexdigest())
            for p, role, doc in roles))
        report, self.captured = native_files._inspect(self.paths, expected=expected)
        self.assertEqual((report.identity_state, self.captured.observed_fingerprint), ("MATCH", fingerprint))
        self.assertEqual(self.captured.matched_identity, expected)
        self.design = (Path(__file__).resolve().parent.parent / "examples" / "rc" / "design.json").read_bytes()
        # Negative-only gate. No observations or report exist or are read;
        # the empty markers do not purport to describe any present original.
        no_retained_original = sha256(b"").hexdigest()
        self.anchor = pose.Anchor(fingerprint, sha256(self.design).hexdigest(),
                                  no_retained_original, no_retained_original)

    def no_io(self):
        blocked = ExitStack()
        self.addCleanup(blocked.close)
        denied = AssertionError("must use selected retained bytes only")
        for target in ("builtins.open", "os.scandir", "pathlib.Path.open", "pathlib.Path.read_bytes",
                       "forgepcb.project.snapshot", "forgepcb.native_poses.read_poses"):
            blocked.enter_context(patch(target, side_effect=denied))
        return blocked

    def test_saved_two_face_records_come_from_immutable_bytes_not_live_root(self):
        old_pcb = self.captured.pcb.data
        self.paths.pcb.write_bytes(b"ordinary changed saved PCB after capture")
        with self.no_io():
            self.assertEqual(pose._snapshot_gate(self.captured, self.anchor.fingerprint), (None, None))
            exact_rows, locations = pose._snapshot_saved(self.captured)
            exact = pose._exact_poses(exact_rows)
        self.assertEqual(self.captured.pcb.data, old_pcb)
        self.assertEqual((exact["uid-01"]["layer"], exact["uid-1"]["layer"]), ("T", "B"))
        self.assertEqual((exact["uid-1"]["x_nm"], exact["uid-1"]["y_nm"],
                          exact["uid-1"]["rotation_mdeg"], exact["uid-1"]["locked"]),
                         (Decimal("3175000"), Decimal("-1028700"), 270000, True))
        lines = old_pcb.decode("utf-8-sig").splitlines()
        expected = [i for i, row in enumerate(lines, 1)
                    if '"type": "COMPONENT"' in row and '"id": "board-b"' in row]
        self.assertEqual(locations["uid-1"], f"placed.epcb2:{expected[0]}")
        self.assertEqual(self.paths.pcb.read_bytes(), b"ordinary changed saved PCB after capture")

    def test_missing_report_does_not_load_native_positions_or_invent_a_fallback(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        with self.no_io(), patch.object(pose, "_snapshot_saved", side_effect=AssertionError("missing report")):
            got = pose.audit_snapshot(self.captured, self.design, {}, report=None, observations=None,
                                      anchor=self.anchor, editor="4.1.128")
            old = pose.audit(self.root, self.design, {}, report=None, observations=None, anchor=self.anchor)
        self.assertEqual(got["issues"], ({"reason": "missing_verification_report", "role": "verification_report"},))
        self.assertEqual(got | {"issues": old["issues"]}, old)
        self.assertEqual((got["status"], got["native_status"], got["reconciliation"], got["items"]),
                         ("UNKNOWN", "UNKNOWN", None, ()))
        self.assertFalse(got["write_authorized"] or got["authorizes_manufacturing"])
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_wrong_cut_unbound_scope_and_changed_capture_are_withheld_before_supplements(self):
        other_anchor = replace(self.anchor, fingerprint="f" * 64)
        observed_only = replace(self.captured, matched_identity=None)
        changed_bytes = replace(self.captured, pcb=replace(self.captured.pcb, data=b"different bytes"))
        with self.no_io(), patch.object(pose, "_snapshot_saved", side_effect=AssertionError("unverified cut")):
            for case, anchor, state, issue in (
                (self.captured, None, "UNKNOWN",
                 {"reason": "independent_candidate_binding_required", "role": "anchor"}),
                (observed_only, self.anchor, "UNKNOWN",
                 {"reason": "native_snapshot_identity_unverified", "role": "native_snapshot"}),
                (changed_bytes, self.anchor, "UNKNOWN",
                 {"reason": "native_snapshot_identity_unverified", "role": "native_snapshot"}),
                (self.captured, other_anchor, "MISMATCH",
                 {"reason": "native_snapshot_fingerprint_mismatch", "role": "native_snapshot",
                  "locator": "placed.epcb2"}),
            ):
                with self.subTest(reason=issue["reason"]):
                    result = pose.audit_snapshot(case, self.design, {}, report=None, observations=None, anchor=anchor)
                    self.assertEqual((result["status"], result["issues"], result["items"]), (state, (issue,), ()))
                    self.assertFalse(result["authorizes_manufacturing"])


    def test_independent_editor_gate_refuses_unsupported_before_observations(self):
        with self.no_io(), patch.object(pose.nets, "decode", side_effect=AssertionError("editor unverified")), \
                patch.object(pose, "_snapshot_saved", side_effect=AssertionError("editor unverified")):
            for editor, reason in ((None, "independent_pose_editor_binding_required"),
                                   ("4.2.0", "unsupported_pose_editor")):
                with self.subTest(editor=editor):
                    result = pose.audit_snapshot(self.captured, self.design, {}, report=None, observations=None,
                                                 anchor=self.anchor, editor=editor)
                    self.assertEqual((result["status"], result["items"], result["issues"]),
                                     ("UNKNOWN", (), ({"reason": reason, "role": "observations"},)))
                    with self.assertRaises(pose._SnapshotPoseIssue) as blocked:
                        pose._freeze_snapshot(self.captured, self.anchor.fingerprint, None, editor)
                    self.assertEqual(blocked.exception.reason, reason)

    def test_editor_binding_rejects_observed_mismatch_without_authoring_an_original(self):
        self.assertIsNone(pose._pose_editor_issue("4.1.128", "4.1.128"))
        self.assertEqual(pose._pose_editor_issue("4.1.128", "4.2.0"),
                         "native_pose_observation_editor_mismatch")
        self.assertEqual(pose._pose_editor_issue("4.2.0", "4.2.0"), "unsupported_pose_editor")
        self.assertEqual(pose._pose_editor_issue("4.1.128", None), "native_pose_observation_editor_mismatch")
