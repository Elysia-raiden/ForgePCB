"""Same public mixed file fixture, two distinct independently held input roles."""

from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import json
import unittest

from forgepcb import adapters, native_files, nets, project
from forgepcb.native_file_geometry import (
    POSE_REFERENCE_FORMAT, PoseEvidenceError, PoseEvidenceSource, decode_pose_observation,
    decode_pose_reference, read_geometry,
)
import test_a22_native_file_geometry as fixture
import test_native_poses as poses


def sha(raw):
    return sha256(raw).hexdigest()


class RetainedPoseEvidenceTests(unittest.TestCase):
    def setUp(self):
        original = poses.NativePoseTests()
        original.setUp()
        self.addCleanup(original.doCleanups)
        self.original = original
        self.root = original.root
        self.names = (("folder.eprj3", None), ("placed.epcb2", "p-b"), ("s.esch2", "s"))
        self.snapshot = self.capture()
        self.binding = fixture.bound(self.snapshot, adapters.Frame((0, 0), (1, 0), (0, 1), "front"))

    def capture(self):
        # Hold the exact normal test fixture's bytes in the synthetic host
        # before the production reader runs. Geometry/lock expectations are
        # separate constants from the existing public producer fixture.
        roles = ("ENTRY", "PCB", "SCHEMATIC")
        expected = native_files.NativeFileIdentity("fixture", "file-revision", "fixture", tuple(
            native_files.ExpectedNativeFile(path, role, uid, sha((self.root/path).read_bytes()))
            for (path, uid), role in zip(self.names, roles, strict=True)))
        report, snapshot = native_files._inspect(native_files.NativeFileSet(
            self.root/"folder.eprj3", (self.root/"s.esch2",), self.root/"placed.epcb2"),
            expected=expected)
        self.assertIsNotNone(snapshot, report)
        self.assertEqual(snapshot.matched_identity, expected)
        return snapshot

    def source(self, lane, raw=b"", **kw):
        value = PoseEvidenceSource(
            "retained-" + lane, lane + "/original.json", sha(raw), "fixture", "file-revision",
            self.snapshot.observed_fingerprint, "4.1.128")
        return replace(value, **kw)

    def observation(self, edit=None, **meta):
        # Exactly the existing synthetic observation producer; setting a
        # supported version here does not assert a real EDA save/export.
        v = json.loads(self.original.export(self.snapshot.observed_fingerprint))
        if edit is not None:
            edit(v["value"])
        v["forgepcb"] = nets.seal(v, self.snapshot.observed_fingerprint, "4.1.128")
        blob = project.canonical(v).encode()
        return decode_pose_observation(blob, source=self.source("observation", blob, **meta))

    def reference(self, edit=None, **meta):
        source = self.source("reference", **meta)
        # Independent literal expectations from the existing public two-face
        # check, not loaded from rows(), our report or the original export.
        obj = dict(format=POSE_REFERENCE_FORMAT, source_id=source.source_id, project_id=source.project_id,
                   revision=source.revision, native_fingerprint=source.native_fingerprint, editor=source.editor,
                   coordinates=dict(frame="native_top", length_unit="mil", angle_unit="deg"),
                   native_layers={"T": 1, "B": 2}, items=[
                       dict(ref="X9", object_id="uid-01", layer="T", locked=False,
                            position_mil_deg=(125, -40.5, 270), lock_mm_deg=None),
                       dict(ref="K3", object_id="uid-1", layer="B", locked=True,
                            position_mil_deg=(125, -40.5, 270), lock_mm_deg=(3.175, -1.0287, 270)),
                   ])
        if edit is not None:
            edit(obj)
        data = project.canonical(obj).encode()
        return decode_pose_reference(data, source=replace(source, sha256=sha(data)))

    def read(self, *, observation=None, reference=None):
        previous = project.snapshot(self.root)
        got = read_geometry(self.snapshot, evidence=replace(self.binding, retained_observation=observation,
                                                             retained_reference=reference))
        self.assertEqual(project.snapshot(self.root), previous)
        return got

    def test_actual_reported_pose_matches_two_retained_sources_while_thickness_unverified(self):
        observation, reference = self.observation(), self.reference()
        self.assertIs(type(observation.raw), bytes)
        self.assertIs(type(reference.items), tuple)
        self.assertIs(type(reference.items[0].position), tuple)
        with self.assertRaises(FrozenInstanceError):
            reference.items[0].ref = "edited"
        report = self.read(observation=observation, reference=reference)
        self.assertEqual(report["thickness"]["state"], "UNVERIFIED")
        pose = report["pose_check"]
        self.assertEqual((pose["state"], pose["observation_state"], pose["reference_state"]),
                         ("MATCH", "MATCH", "BOUND"))
        bottom = next(row for row in pose["items"] if row["object_id"] == "uid-1")
        self.assertEqual((bottom["angle"], bottom["layer"], bottom["locked"]), (270, 2, True))
        self.assertTrue(bottom["locator"].startswith("placed.epcb2:"))
        self.assertEqual(pose["sources"]["observation"]["sha256"], observation.source.sha256)
        self.assertEqual(pose["sources"]["reference"]["sha256"], reference.source.sha256)
        self.assertEqual(pose["issues"], [])

    def test_current_arm_survives_missing_or_old_other_arm(self):
        valid_obs, valid_ref = self.observation(), self.reference()
        for invalid_ref in (None, self.reference(revision="old-file-revision"),
                            self.reference(editor="4.2.0"), self.reference(source_id=valid_obs.source.source_id)):
            with self.subTest(ref=invalid_ref):
                report = self.read(observation=valid_obs, reference=invalid_ref)
                pose = report["pose_check"]
                self.assertEqual((pose["state"], pose["observation_state"], pose["reference_state"]),
                                 ("UNVERIFIED", "MATCH", "UNVERIFIED"))
                self.assertFalse(pose["items"])
                self.assertEqual(report["layers"]["state"], "OBSERVED")
                self.assertEqual(list(pose["sources"]), ["observation"])
        for invalid_obs in (None, self.observation(revision="old-file-revision")):
            report = self.read(observation=invalid_obs, reference=valid_ref)
            self.assertEqual(report["pose_check"]["state"], "UNVERIFIED")
            self.assertEqual(report["pose_check"]["reference_state"], "BOUND")
            self.assertEqual(list(report["pose_check"]["sources"]), ["reference"])
            self.assertEqual(report["layers"]["state"], "OBSERVED")

    def test_original_source_hash_editor_fingerprint_and_project_are_independently_checked(self):
        original = self.observation()
        raw, source = original.raw, original.source
        for fields, reason in ((dict(sha256="0"*64), "digest_mismatch"),
                               (dict(editor="4.2.0"), "cut_or_editor_mismatch"),
                               (dict(native_fingerprint="f"*64), "cut_or_editor_mismatch"),
                               (dict(project_id="unrelated"), "project_mismatch")):
            with self.subTest(fields=fields), self.assertRaises(PoseEvidenceError) as caught:
                decode_pose_observation(raw, source=replace(source, **fields))
            self.assertEqual(caught.exception.code, "pose_observation_" + reason)
            self.assertEqual(caught.exception.locator, source.locator)

        with self.assertRaises(PoseEvidenceError) as caught:
            self.reference(lambda value: value.update(revision="not-the-held-revision"))
        self.assertEqual(caught.exception.code, "pose_reference_source_or_cut_mismatch")
        with self.assertRaises(PoseEvidenceError) as caught:
            decode_pose_reference(b"{}", source=self.source("reference"))
        self.assertEqual(caught.exception.code, "pose_reference_digest_mismatch")

    def test_well_formed_independent_position_angle_face_uid_and_lock_disagreements_localize(self):
        observation = self.observation()
        for delta in ({"position_mil_deg": [126, -40.5, 270]}, {"position_mil_deg": [125, -40.5, 90]},
                      {"layer": "T"}, {"object_id": "other-part"}, {"lock_mm_deg": [3.185, -1.0287, 270]}):
            with self.subTest(delta=delta):
                reference = self.reference(lambda data: data["items"][1].update(delta))
                got = self.read(observation=observation, reference=reference)
                self.assertEqual((got["pose_check"]["state"], got["pose_check"]["observation_state"]),
                                 ("MISMATCH", "MATCH"))
                self.assertFalse(got["pose_check"]["items"])
                evidence, = got["pose_check"]["issues"]
                self.assertEqual((evidence["code"], evidence["state"]), ("pose_reference_mismatch", "MISMATCH"))
                self.assertEqual(evidence["native_id"], "uid-1")
                self.assertTrue(evidence["locator"].startswith("placed.epcb2:"))
                self.assertEqual(got["thickness"]["state"], "UNVERIFIED")

    def test_real_shape_vs_missing_pose_are_not_the_same_result(self):
        reference = self.reference()
        aligned_diff = self.observation(lambda body: body["poses"][1].update(angle=90))
        wrong = self.read(observation=aligned_diff, reference=reference)
        self.assertEqual(wrong["pose_check"]["observation_state"], "MISMATCH")
        defect, = wrong["pose_check"]["issues"]
        self.assertEqual((defect["code"], defect["state"], defect["native_id"]),
                         ("pose_observation_mismatch", "MISMATCH", "uid-1"))
        broken = self.observation(lambda body: body["poses"].pop())
        left = self.read(observation=broken, reference=reference)
        self.assertEqual(left["pose_check"]["state"], "UNVERIFIED")
        self.assertEqual(left["pose_check"]["observation_state"], "UNVERIFIED")
        issue, = left["pose_check"]["issues"]
        self.assertEqual((issue["code"], issue["state"], issue["locator"]),
                         ("pose_observation_shape_or_coverage_unverified", "UNVERIFIED",
                          broken.source.locator))
        incomplete = self.reference(lambda obj: obj["items"].pop())
        right = self.read(observation=self.observation(), reference=incomplete)
        self.assertEqual(right["pose_check"]["state"], "UNVERIFIED")
        self.assertIn("pose_reference_coverage_unverified", {gap["code"] for gap in right["gaps"]})
        for change in (lambda obj: obj.update(native_layers={"T": 2, "B": 1}),
                       lambda obj: obj["items"][1].update(locked=False),
                       lambda obj: obj["items"][1].update(position_mil_deg=[True, 60, 270])):
            with self.assertRaises(PoseEvidenceError):
                self.reference(change)

    def test_two_independent_wrong_angles_both_name_their_saved_objects(self):
        def both_export_angles(body):
            for row in body["poses"]:
                row["angle"] = 90

        def both_reference_angles(doc):
            for row in doc["items"]:
                row["position_mil_deg"] = [125, -40.5, 90]

        for lane, observation, reference in (
            ("observation", self.observation(both_export_angles), self.reference()),
            ("reference", self.observation(), self.reference(both_reference_angles)),
        ):
            with self.subTest(lane=lane):
                check = self.read(observation=observation, reference=reference)["pose_check"]
                self.assertEqual(check["state"], "MISMATCH")
                issues = check["issues"]
                self.assertEqual({(issue["code"], issue["state"], issue["native_id"]) for issue in issues},
                                 {(f"pose_{lane}_mismatch", "MISMATCH", uid) for uid in ("uid-1", "uid-01")})
                self.assertEqual(len({issue["locator"] for issue in issues}), 2)
                self.assertTrue(all(issue["locator"].startswith("placed.epcb2:") for issue in issues))
                self.assertFalse(check["items"])

    def test_missing_one_object_does_not_hide_a_proven_other_angle_mismatch(self):
        def exported_missing(body, *, change=False):
            del body["poses"][0]  # X9 missing.
            if change:
                body["poses"][0]["angle"] = 90  # K3 still independently comparable.

        def declared_missing(doc):
            del doc["items"][0]
            doc["items"][0]["position_mil_deg"] = [125, -40.5, 90]

        def declared_angle(doc):
            doc["items"][1]["position_mil_deg"] = [125, -40.5, 90]

        for lane, observation, reference in (
            ("observation", self.observation(lambda body: exported_missing(body, change=True)), self.reference()),
            ("reference", self.observation(), self.reference(declared_missing)),
            ("reference", self.observation(exported_missing), self.reference(declared_angle)),
        ):
            with self.subTest(lane=lane, reference=reference):
                check = self.read(observation=observation, reference=reference)["pose_check"]
                self.assertEqual(check["state"], "MISMATCH")
                issues = check["issues"]
                self.assertEqual([issue["native_id"] for issue in issues if issue["state"] == "UNVERIFIED"],
                                 ["uid-01"])
                mismatch, = [issue for issue in issues if issue["state"] == "MISMATCH"]
                self.assertEqual((mismatch["code"], mismatch["native_id"]), (f"pose_{lane}_mismatch", "uid-1"))
                self.assertTrue(mismatch["locator"].startswith("placed.epcb2:"))
                self.assertFalse(check["items"])

        def extra_export(body):
            body["poses"][1]["angle"] = 90
            body["poses"].append(dict(body["poses"][0], ref="outside", object_id="not-a-proven-saved-id"))

        def extra_reference(doc):
            declared_angle(doc)
            doc["items"].append(dict(doc["items"][0], ref="outside", object_id="independent-extra"))

        for lane, observation, reference, extra_uid in (
            ("observation", self.observation(extra_export), self.reference(), None),
            ("reference", self.observation(), self.reference(extra_reference), "independent-extra"),
        ):
            with self.subTest(extra=lane):
                check = self.read(observation=observation, reference=reference)["pose_check"]
                self.assertEqual(check["state"], "MISMATCH")
                self.assertIn((f"pose_{lane}_extra_row", "UNVERIFIED", extra_uid),
                              {(row["code"], row["state"], row["native_id"]) for row in check["issues"]})

    def test_unsupported_native_mirror_is_not_an_authorized_pose_comparison(self):
        self.original.write_board(poses.rows(bottom={"mirror": True}))
        self.snapshot = self.capture()
        self.binding = fixture.bound(self.snapshot, adapters.Frame((0, 0), (1, 0), (0, 1), "front"))
        got = self.read(observation=self.observation(), reference=self.reference())
        self.assertEqual(got["pose_check"]["state"], "UNVERIFIED")
        self.assertTrue(any(gap["locator"].startswith("placed.epcb2:") and gap["native_id"] == "board-b"
                            for gap in got["gaps"]), got["gaps"])
        self.assertEqual(got["layers"]["state"], "OBSERVED")
