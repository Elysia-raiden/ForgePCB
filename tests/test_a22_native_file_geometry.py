"""Unchanged public fixture producers, independently specified synthetic checks."""

from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from forgepcb import adapters, emit, jlc_adapter, native_poses, nets, pcb_preflight, project
from forgepcb.native_file_geometry import GeometryEvidence, PoseReference, read_geometry
import test_build_join as mixed
import test_jlc_composite as composite


@dataclass(frozen=True)
class CapturedFile:
    relative_path: str
    document_id: str | None
    data: bytes

    @property
    def sha256(self):
        return sha256(self.data).hexdigest()


def cut(root, names, *, project_id, revision):
    """Standalone companion for the shared service's immutable three-field rows."""
    rows = tuple(CapturedFile(name, uid, (root/name).read_bytes()) for name, uid in names)
    return SimpleNamespace(entry=rows[0], pcb=rows[1], pages=rows[2:],
                           observed_fingerprint=project.digest({r.relative_path: r.sha256 for r in rows}),
                           matched_identity=SimpleNamespace(project_id=project_id, revision=revision))


def bound(snapshot, frame):
    source = snapshot.matched_identity
    files = tuple((row.relative_path, row.sha256) for row in (snapshot.entry, snapshot.pcb, *snapshot.pages))
    return GeometryEvidence(jlc_adapter.Binding(source.project_id, source.revision, "4.1.128", files, frame))


def reference():
    # Known expected case, literate independent inputs: not assembled from
    # saved COMPONENT/ATTR, the implementation output or case.design.
    return PoseReference(
        {"K3": (80, 320, 0), "X9": (440, 320, 0), "Z2": (200, 60, 270), "TP0": (360, 160, 90)},
        {"Z2": (5.08, 1.524, 270)},
        {"coordinates": {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
         "native_layers": {"T": 1, "B": 2},
         "items": [{"ref": "K3", "object_id": "uid-01", "layer": "T", "locked": False},
                   {"ref": "X9", "object_id": "uid-1", "layer": "T", "locked": False},
                   {"ref": "Z2", "object_id": "uid-b", "layer": "B", "locked": True},
                   {"ref": "TP0", "object_id": "uid-d", "layer": "B", "locked": False}]},
    )


class NativeFileGeometryTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def composite_input(self, content=None, encoding="utf-8"):
        raw = composite.items(content if content is not None else composite.device()+composite.board(),
                              encoding=encoding)
        for item in raw:
            (self.root/item.location).write_bytes(item.raw)
        names = tuple((item.location, uid) for item, uid in zip(raw, (None, composite.PCB, composite.SHEET),
                                                               strict=True))
        result = cut(self.root, names, project_id=composite.PROJECT, revision=composite.REV)
        return result, bound(result, composite.FRAME)

    def mixed_input(self):
        # Reuse the frozen input fixture and existing Python materializer
        # only. No generator process, editor/save tool, routing or DRC.
        case = mixed.BuildJoinTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.set_case(library_first=True)
        stage = self.root/"stage"
        stage.mkdir()
        case.make_doc(stage/"s-z.esch2", (3, 0))
        case.make_doc(stage/"s-a.esch2", (1, 2))
        case.make_doc(stage/"b.epcb2", (1, 3, 0, 2))
        builder_root = self.root/"project"
        (stage/"synthetic.eprj3").write_text(emit.encode(dict(
            name="join", format="folder", profile=dict(pcbs={"p-b": {}}, sheets={"s-z": {}, "s-a": {}}))),
            encoding="utf-8")
        emit.materialize_with_pages(stage, builder_root, case.circuit, plan=case.plan)
        specifications = (("synthetic.eprj3", None), ("b.epcb2", "p-b"),
                          ("s-z.esch2", "s-z"), ("s-a.esch2", "s-a"))
        return builder_root, specifications

    def mixed_cut(self, root, names):
        snapshot = cut(root, names, project_id="mixed-fixture", revision="saved-example")
        return snapshot, bound(snapshot, adapters.Frame((0, 0), (1, 0), (0, 1), "front"))

    def held_observation(self, snapshot, *, editor="4.1.128"):
        # Explicit original export fixture from the already separate producer
        # rows in test_build_join, not derived from read_geometry or the saved
        # coordinates; no actual EDA/export/DRC claim.
        components = {
            uid: dict(props={"Designator": mixed.REF[uid], "Unique ID": uid,
                              "Value": "equal", "Footprint": pkg},
                      pinInfoMap={pin: dict(number=pin, net=net) for pin,net in pins.items()})
            for uid,pkg,pins in zip(mixed.UIDS, mixed.PACKAGES, mixed.PINS, strict=True)
        }
        netlist = dict(version="2.0.0", projectId="join", components=components)
        poses = [dict(row, ref=mixed.REF[uid]) for uid,row in zip(mixed.UIDS, mixed.OWNED, strict=True)]
        fixture = dict(ok=True, value=dict(sch=netlist, pcb=netlist, poses=poses))
        fixture["forgepcb"] = nets.seal(fixture, snapshot.observed_fingerprint, editor)
        return project.canonical(fixture).encode()

    def test_back_view_known_sourced_geometry_does_not_establish_locks_or_save(self):
        snapshot, evidence = self.composite_input(encoding="utf-16")
        before = project.snapshot(self.root)
        result = read_geometry(snapshot, evidence=evidence)
        self.assertEqual((result["state"], result["adapter_state"]), ("SCOPED_OBSERVATION", "READ"))
        self.assertEqual(result["frame"]["x_basis"], (-1, 0))
        self.assertEqual({x for x,_ in result["outline"]["items"][0]["outer_nm"]}, {25_400, -2_514_600})
        self.assertEqual([row["native_layer"] for row in result["layers"]["items"]], ["1", "2"])
        self.assertEqual([row["nm"] for row in result["thickness"]["items"]], [None, None])
        self.assertEqual(result["thickness"]["state"], "UNVERIFIED")
        for row in result["thickness"]["items"]:
            self.assertEqual((row["native_thickness_value"], row["state"], row["reason"]),
                             ("0.35", "UNVERIFIED", "independent_thickness_unit_unverified"))
        pose, = result["file_placements"]["items"]
        self.assertEqual((pose["object_id"], pose["x_nm"], pose["y_nm"], pose["rotation_mdeg"], pose["face"]),
                         (composite.UID, -114_300, -50_800, 270_000, "back"))
        self.assertNotIn("locked", pose)
        self.assertEqual(result["pose_check"]["state"], "UNVERIFIED")
        self.assertEqual(project.snapshot(self.root), before)

    def test_negative_thickness_does_not_discard_independently_observed_frame_and_layer_order(self):
        content = composite.device()+composite.board().replace('"thickness": 0.35', '"thickness": -0.35', 1)
        snapshot, evidence = self.composite_input(content)
        result = read_geometry(snapshot, evidence=evidence)
        self.assertEqual(result["adapter_state"], "UNKNOWN")
        self.assertEqual((result["outline"]["state"], result["layers"]["state"]), ("OBSERVED", "OBSERVED"))
        self.assertEqual(result["thickness"]["state"], "UNVERIFIED")
        top, bottom = result["thickness"]["items"]
        self.assertEqual((top["native_layer"], top["nm"], bottom["native_layer"], bottom["nm"]),
                         ("1", None, "2", None))
        self.assertEqual((top["native_thickness_value"], bottom["native_thickness_value"]), ("0.35", None))
        self.assertEqual(bottom["reason"], "invalid_layer_thickness_or_record")
        self.assertTrue(any(gap["native_id"] == '["LAYER_PHYS",2]'
                            and gap["locator"].startswith(snapshot.pcb.relative_path + ":")
                            for gap in result["gaps"]), result["gaps"])

    def test_mixed_fixture_preserves_missing_thickness_and_preflight_declaration_boundary(self):
        root, names = self.mixed_input()
        snapshot, evidence = self.mixed_cut(root, names)
        before = project.snapshot(root)
        prog = pcb_preflight.preflight(root, outline={"width": 600, "height": 450})
        self.assertEqual(prog["status"], "SUPPORTED", prog)
        wrong = pcb_preflight.preflight(root, outline={"width": 601, "height": 450})
        self.assertEqual(wrong["issue"]["code"], "BOARD_OUTLINE")
        result = read_geometry(snapshot, evidence=evidence)
        self.assertEqual(result["outline"]["state"], "OBSERVED")
        self.assertEqual(result["thickness"]["state"], "UNVERIFIED")
        self.assertEqual({row["native_layer"] for row in result["thickness"]["items"]}, {"1", "2"})
        self.assertTrue(all(row["nm"] is None for row in result["thickness"]["items"]))
        bottom = next(row for row in result["file_placements"]["items"] if row["object_id"] == "uid-b")
        self.assertEqual((bottom["native_layer"], bottom["face"], bottom["rotation_mdeg"]),
                         ("2", "back", 270_000))
        self.assertIn("unsupported_document", {row["code"] for row in result["gaps"]})
        self.assertEqual(result["pose_check"]["state"], "UNVERIFIED")
        self.assertEqual(project.snapshot(root), before)

    def test_same_original_independent_pose_and_lock_matches_existing_reader(self):
        root, names = self.mixed_input()
        snapshot, evidence = self.mixed_cut(root, names)
        original = self.held_observation(snapshot)
        supplied = replace(evidence, observations=original, observations_sha256=sha256(original).hexdigest())
        no_reference = read_geometry(snapshot, evidence=supplied)["pose_check"]
        self.assertEqual((no_reference["state"], no_reference["observation_state"]), ("UNVERIFIED", "MATCH"))
        status = read_geometry(snapshot, evidence=replace(supplied, reference=reference()))["pose_check"]
        self.assertEqual((status["state"], status["observation_state"]), ("MATCH", "MATCH"))
        actual = native_poses.read_poses(root, fingerprint=snapshot.observed_fingerprint, observations=original)
        self.assertEqual([{key: val for key,val in row.items() if key != "locator"}
                          for row in status["items"]], actual)
        self.assertEqual(next(row for row in status["items"] if row["object_id"] == "uid-b")["locked"], True)

    def test_unsupported_matching_editor_blocks_pose_while_supported_partial_still_checks(self):
        root, names = self.mixed_input()
        snapshot, evidence = self.mixed_cut(root, names)
        for editor in ("4.2.0", "4.1.128"):
            with self.subTest(editor=editor):
                original = self.held_observation(snapshot, editor=editor)
                reply = read_geometry(snapshot, evidence=replace(
                    evidence, binding=replace(evidence.binding, editor=editor), observations=original,
                    observations_sha256=sha256(original).hexdigest(), reference=reference()))
                pose = reply["pose_check"]
                if editor == "4.2.0":
                    self.assertEqual(reply["adapter_state"], "STALE")
                    self.assertIn("editor_version", {gap["code"] for gap in reply["gaps"]})
                    self.assertEqual((pose["state"], pose["observation_state"]), ("UNVERIFIED", "UNVERIFIED"))
                    self.assertFalse(pose["items"])
                else:
                    self.assertEqual(reply["adapter_state"], "UNKNOWN")
                    self.assertEqual(reply["thickness"]["state"], "UNVERIFIED")
                    self.assertEqual((pose["state"], pose["observation_state"]), ("MATCH", "MATCH"))
                    self.assertEqual(len(pose["items"]), 4)

    def test_independently_held_pose_fails_same_cut_wrong_position_angle_face_uid_or_lock(self):
        root, names = self.mixed_input()
        snapshot, evidence = self.mixed_cut(root, names)
        original = self.held_observation(snapshot)
        valid = replace(evidence, observations=original, observations_sha256=sha256(original).hexdigest())
        for case in ("position", "angle", "face", "uid", "lock", "anchor"):
            with self.subTest(case=case):
                base = reference()
                if case == "position":
                    base.expected["Z2"] = (201, 60, 270)
                elif case == "angle":
                    base.expected["Z2"] = (200, 60, 90)
                elif case == "face":
                    base.sides["items"][2]["layer"] = "T"
                elif case == "uid":
                    base.sides["items"][2]["object_id"] = "some-other-known-id"
                elif case == "lock":
                    base.locks["Z2"] = (5.09, 1.524, 270)
                else:
                    base = replace(base, sides=None)
                result = read_geometry(snapshot, evidence=replace(valid, reference=base))
                self.assertEqual(result["pose_check"]["state"], "UNVERIFIED")
                self.assertFalse(result["pose_check"]["items"])
                if case != "anchor":
                    self.assertTrue(any(g["native_id"] == "uid-b" and g["locator"].startswith("b.epcb2:")
                                        for g in result["gaps"]), result["gaps"])

    def test_wrong_binding_stale_receipt_and_mirrored_or_unknown_rows_stay_unverified(self):
        snapshot, evidence = self.composite_input()
        no_identity = SimpleNamespace(**vars(snapshot) | {"matched_identity": None})
        for unavailable in (None, replace(evidence, binding=replace(evidence.binding, revision="old"))):
            result = read_geometry(snapshot if unavailable is None else no_identity, evidence=unavailable)
            self.assertEqual(result["state"], "UNVERIFIED")
            self.assertFalse(result["file_placements"]["items"])
        before = evidence
        mirror = composite.component().replace('"layerId": 2', '"layerId": 2, "mirror": true')
        other = composite.device()+composite.board().replace(composite.component(), mirror)
        current, evidence = self.composite_input(other)
        self.assertEqual(read_geometry(current, evidence=before)["state"], "UNVERIFIED")
        result = read_geometry(current, evidence=evidence)
        self.assertEqual(result["file_placements"]["state"], "UNVERIFIED")
        self.assertTrue(any(g["code"] == "unsupported_placement" and g["native_id"] == composite.OWNER
                            for g in result["gaps"]))
        unknown = composite.device()+composite.board()+composite.row("ARC", "unknown", {"layerId":1})
        current, evidence = self.composite_input(unknown)
        got = read_geometry(current, evidence=evidence)
        self.assertEqual(got["adapter_state"], "UNKNOWN")
        self.assertTrue(any(g["native_id"] == "unknown" and g["code"] == "unsupported_primitive"
                            for g in got["gaps"]))

    def test_receipt_bytes_from_older_cut_or_wrong_hash_do_not_unlock_pose(self):
        root, names = self.mixed_input()
        old, evidence = self.mixed_cut(root, names)
        original = self.held_observation(old)
        wrong_digest = replace(evidence, observations=original, observations_sha256="0"*64)
        got = read_geometry(old, evidence=wrong_digest)
        self.assertIn("independent_pose_observation_digest_mismatch", {g["code"] for g in got["gaps"]})
        # Another permitted current byte cut, with no geometric difference.
        path = root/"synthetic.eprj3"
        path.write_bytes(path.read_bytes() + b"\n")
        now, current_evidence = self.mixed_cut(root, names)
        request = replace(current_evidence, observations=original, observations_sha256=sha256(original).hexdigest(),
                          reference=reference())
        got = read_geometry(now, evidence=request)
        self.assertEqual(got["pose_check"]["state"], "UNVERIFIED")
        self.assertFalse(got["pose_check"]["items"])
        self.assertIn("pose_observation_cut_or_editor_mismatch", {g["code"] for g in got["gaps"]})
