"""Retained native angle quarantine; no IO beyond module imports."""
from hashlib import sha256
from types import SimpleNamespace
import json
import unittest

from forgepcb import adapters, jlc_adapter, native_file_geometry as geom


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return sha256(canonical(value)).hexdigest()


def row(kind, key, value):
    head = {"type": kind}
    if key is not None:
        head.update(id=json.dumps(key) if type(key) is list else key, ticket=1)
    return canonical(head) + b"||" + canonical(value) + b"|\n"


def fixture(*, bad="missing", hard="observation", bad_observation=None, stale_reference=False):
    top = dict(x=88, y=144, angle=90, layerId=1, locked=False, attrs={"Unique ID": "unit-top"})
    bottom = dict(x=200, y=50, angle=0, layerId=2, locked=True, attrs={"Unique ID": "unit-bottom"})
    if bad in ("missing", "nonangle", "two"):
        del bottom["angle"]
    if bad == "false":
        bottom["angle"] = False
    if bad == "nonangle":
        del bottom["x"]
    if bad == "two":
        del top["angle"]
    board = b"".join((
        row("DOCHEAD", None, {"docType": "PCB", "uuid": "unit-board", "client": "fixture"}),
        row("LAYER", ["LAYER", 1], {"layerId": 1, "layerType": "TOP", "use": True}),
        row("LAYER_PHYS", ["LAYER_PHYS", 1], {"zIndex": 0}),
        row("LAYER", ["LAYER", 2], {"layerId": 2, "layerType": "BOTTOM", "use": True}),
        row("LAYER_PHYS", ["LAYER_PHYS", 2], {"zIndex": 2}),
        row("ATTR", "top-ref", {"parentId": "top-record", "key": "Designator", "value": "N91"}),
        row("COMPONENT", "top-record", top),
        row("ATTR", "bottom-ref", {"parentId": "bottom-record", "key": "Designator", "value": "Y82"}),
        row("COMPONENT", "bottom-record", bottom),
    ))
    raw_files = {"unit-entry.eprj3": b"entry", "unit-board.epcb2": board, "unit-page.esch2": b"page"}
    artifacts = [SimpleNamespace(location=k, sha256=sha256(v).hexdigest(), raw=v) for k, v in raw_files.items()]
    hashes = {k: sha256(v).hexdigest() for k, v in raw_files.items()}
    fp = digest(hashes)
    snapshot = SimpleNamespace(observed_fingerprint=fp,
                               pcb=SimpleNamespace(document_id="unit-board", relative_path="unit-board.epcb2"))
    poses = [dict(ref="N91", object_id="unit-top", x=88, y=144,
                  angle=270 if hard == "observation" else 90, layer=1, locked=False),
             dict(ref="Y82", object_id="unit-bottom", x=200, y=50, angle=0, layer=2, locked=True)]
    if bad_observation == "duplicate":
        poses.append(dict(poses[0]))
    if bad_observation == "uid":
        poses[0]["object_id"] = "other-unit"
    parts = {ref: dict(props={"Designator": ref, "Unique ID": uid},
                       pinInfoMap={"1": {"number": "1", "net": "unit-net"}})
             for ref, uid in (("N91", "unit-top"), ("Y82", "unit-bottom"))}
    side = dict(projectId="unit-project", version="2.0.0", components=parts)
    value = dict(sch=side, pcb=side, poses=poses)
    seal = dict(fingerprint=fp, editor="4.1.128", schema=1)
    obs_raw = canonical(dict(ok=True, value=value, forgepcb=seal | {"sha256": digest([seal, value])}))
    obs_source = geom.PoseEvidenceSource("obs-unit", "unit-observation.json", sha256(obs_raw).hexdigest(),
                                        "unit-project", "unit-rev", fp, "4.1.128")
    obs = geom.decode_pose_observation(obs_raw, source=obs_source)
    ref_rev = "other-rev" if stale_reference else "unit-rev"
    ref_raw = canonical(dict(format=geom.POSE_REFERENCE_FORMAT, source_id="ref-unit", project_id="unit-project",
                             revision=ref_rev, native_fingerprint=fp, editor="4.1.128",
                             coordinates=dict(frame="native_top", length_unit="mil", angle_unit="deg"),
                             native_layers={"T": 1, "B": 2}, items=[
                                 dict(ref="N91", object_id="unit-top", layer="T", locked=False,
                                      position_mil_deg=[88, 144, 270 if hard == "reference" else 90], lock_mm_deg=None),
                                 dict(ref="Y82", object_id="unit-bottom", layer="B", locked=True,
                                      position_mil_deg=[200, 50, 0], lock_mm_deg=[5.08, 1.27, 0]),
                             ]))
    ref_source = geom.PoseEvidenceSource("ref-unit", "unit-reference.json", sha256(ref_raw).hexdigest(),
                                        "unit-project", ref_rev, fp, "4.1.128")
    ref = geom.decode_pose_reference(ref_raw, source=ref_source)
    binding = jlc_adapter.Binding("unit-project", "unit-rev", "4.1.128", tuple(hashes.items()),
                                 adapters.Frame((0, 0), (1, 0), (0, 1), "front"))
    evidence = geom.GeometryEvidence(binding, retained_observation=obs, retained_reference=ref)
    result = {"gaps": [], "pose_check": {"state": "UNVERIFIED", "observation_state": "UNVERIFIED", "items": []}}
    selected, context = geom._select_retained(snapshot, evidence, result)
    return snapshot, selected, artifacts, result, context


class RetainedPartialAngleTests(unittest.TestCase):
    def run_case(self, *, legacy=False, **options):
        snapshot, evidence, artifacts, result, _ = fixture(**options)
        geom._check_poses(result, snapshot, evidence, artifacts, retained=not legacy)
        return result

    def assert_partial(self, result, hard):
        self.assertEqual(result["pose_check"]["state"], "MISMATCH" if hard else "UNVERIFIED")
        self.assertNotEqual(result["pose_check"]["observation_state"], "MATCH")
        self.assertEqual(result["pose_check"]["items"], [])
        codes = {g["code"]: g for g in result["gaps"]}
        self.assertEqual(codes["saved_pose_angle_unverified"],
                         dict(code="saved_pose_angle_unverified", locator="unit-board.epcb2:9",
                              native_id="unit-bottom", input="saved_pose"))
        if hard:
            self.assertEqual(codes[hard], dict(code=hard, locator="unit-board.epcb2:7", native_id="unit-top"))
            self.assertEqual(len(codes), 2)
        else:
            self.assertEqual(len(codes), 1)

    def test_missing_native_angle_keeps_other_observation_hard(self):
        self.assert_partial(self.run_case(bad="missing"), "pose_observation_mismatch")

    def test_missing_native_angle_never_passes_when_other_equal(self):
        self.assert_partial(self.run_case(bad="missing", hard="none"), None)

    def test_invalid_bool_and_reference_hard(self):
        self.assert_partial(self.run_case(bad="false", hard="reference"), "pose_reference_mismatch")

    def test_complete_numeric_zero_still_matches(self):
        got = self.run_case(bad="valid", hard="none")
        self.assertEqual(got["pose_check"]["state"], "MATCH")
        by_uid = {x["object_id"]: x for x in got["pose_check"]["items"]}
        self.assertEqual(by_uid["unit-bottom"]["angle"], 0)
        self.assertEqual(got["gaps"], [])

    def test_unrelated_malformed_and_duplicate_keep_old_gate(self):
        for settings in ({"bad": "nonangle"}, {"bad": "two"}, {"bad_observation": "duplicate"},
                         {"bad_observation": "uid"}, {"stale_reference": True}, {"legacy": True}):
            with self.subTest(settings=settings):
                got = self.run_case(**settings)
                self.assertEqual(got["pose_check"]["state"], "UNVERIFIED")
                self.assertNotIn("saved_pose_angle_unverified", {g["code"] for g in got["gaps"]})
                self.assertNotIn("pose_observation_mismatch", {g["code"] for g in got["gaps"]})
