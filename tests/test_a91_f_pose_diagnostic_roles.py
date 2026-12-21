"""Check the published synthetic native-files CLI before any EDA interaction."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.native_file_strict import _saved_poses
import test_a44_f_same_version as originals


_OBSERVATION = "pose_observation"
_REFERENCE = "pose_reference"
_OBSERVATION_MISSING = ("independent_pose_observation_missing", _OBSERVATION)
_LOCK_MISSING = ("independent_pose_lock_reference_missing", _REFERENCE)


class SavedPoseInputRolesTests(TestCase):
    def probe(self, variant="BASE", *, observation="exact", reference="exact", reverse=False):
        fingerprint, raw, paths = originals.inputs(variant)
        evidence = json.loads(raw["evidence.json"])
        omit = set()
        for role, condition in ((_OBSERVATION, observation), (_REFERENCE, reference)):
            if condition == "missing":
                omit.add(role)
            elif condition == "wrong_digest":
                evidence[role]["sha256"] = "70" * 32
        raw["evidence.json"] = originals.wire(evidence)
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            not_supplied = {paths[role] for role in omit}
            for name, data in raw.items():
                if name not in not_supplied:
                    (root / name).write_bytes(data)
            domains = originals.DOMAINS[::-1] if reverse else originals.DOMAINS
            with patch.object(originals, "DOMAINS", domains):
                code, report = originals.A44FSameVersionTests.read(self, root, raw, paths, omit=omit)
        self.assertEqual((report["state"], report["identity_state"], report["observed_fingerprint"]),
                         ("OBSERVED", "MATCH", fingerprint))
        return code, report["strict"]

    def test_actual_cli_observation_and_lock_keep_their_own_roles(self):
        missing_observation = ("missing_explicit_pose_input", _OBSERVATION)
        missing_reference = ("missing_explicit_pose_input", _REFERENCE)
        matrix = (
            ("exact", "exact", ()),
            ("missing", "exact", (_OBSERVATION_MISSING, missing_observation)),
            ("exact", "missing", (_LOCK_MISSING, missing_reference)),
            ("missing", "missing", (missing_observation, missing_reference)),
            ("wrong_digest", "exact",
             (_OBSERVATION_MISSING, ("pose_observation_digest_mismatch", _OBSERVATION))),
            ("exact", "wrong_digest",
             (_LOCK_MISSING, ("pose_reference_digest_mismatch", _REFERENCE))),
            ("exact", "exact", ()),  # Exact restoration in a fresh capture.
        )
        for observation, reference, expected in matrix:
            with self.subTest(observation=observation, reference=reference):
                code, strict = self.probe(observation=observation, reference=reference)
                domains = {row["domain"]: row for row in strict["domains"]}
                pose = domains["saved-poses"]
                expected_state = "UNVERIFIED" if expected else "MATCH"
                self.assertEqual((code, strict["state"], pose["state"], pose["total"], pose["omitted"]),
                                 (int(bool(expected)), expected_state, expected_state, len(expected), 0))
                self.assertEqual(domains["saved-endpoints"]["state"], "MATCH")
                self.assertEqual(domains["assembly"]["state"], "MATCH")
                self.assertEqual([(i["reason"], i["input"]) for i in pose["issues"]], list(expected))
                first = strict["summary"]["first"]
                if expected:
                    self.assertEqual((first["domain"], first["reason"], first["input"]),
                                     ("saved-poses", *expected[0]))
                else:
                    self.assertIsNone(first)

    def test_saved_pin_fault_still_precedes_unverified_pose_in_both_request_orders(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                code, strict = self.probe("SWAP_PINS", observation="missing", reverse=reverse)
                domains = {row["domain"]: row for row in strict["domains"]}
                self.assertEqual((code, strict["state"], domains["saved-poses"]["state"]),
                                 (1, "MISMATCH", "UNVERIFIED"))
                self.assertEqual(domains["saved-endpoints"]["state"], "MISMATCH")
                self.assertEqual(domains["assembly"]["state"], "MATCH")
                self.assertEqual({(i["object_id"], i["pin"]) for i in domains["saved-endpoints"]["issues"]},
                                 {("A44-F-U2", "01"), ("A44-F-U2", "1")})
                first = strict["summary"]["first"]
                self.assertEqual((first["domain"], first["reason"], first["input"],
                                  first["file"], first["object_id"], first["pin"]),
                                 ("saved-endpoints", "pcb_pad_net_mismatch", "saved_endpoint_comparison",
                                  "board.epcb2:18", "A44-F-U2", "01"))
                self.assertIn(_OBSERVATION_MISSING,
                              [(i["reason"], i["input"]) for i in domains["saved-poses"]["issues"]])

    def test_explicit_roles_beat_the_missing_observation_default(self):
        missing = _OBSERVATION_MISSING[0]
        rows = (
            ({"reason": missing, "input": "given-input", "source": "given-source"}, "given-input"),
            ({"reason": missing, "source": "given-source"}, "given-source"),
            ({"code": missing}, _OBSERVATION),
            ({"reason": "other_diagnostic", "code": missing}, _REFERENCE),
        )
        for issue, expected in rows:
            with self.subTest(issue=issue):
                report = SimpleNamespace(state="OBSERVED", identity_state="MATCH", consumers={
                    "geometry": {"pose_check": {"state": "UNVERIFIED", "issues": [issue]}}})
                actual, = _saved_poses(report)["issues"]
                self.assertEqual(actual["input"], expected)
