from dataclasses import replace
from fractions import Fraction
import json
import unittest

from forgepcb import identity
from forgepcb.adapters import (Artifact, Capability, Frame, NativeOutline, NativePlacement,
                               NativeView, Opaque, Profile, Quantity, Scope, mutation_blockers, read)


def xy(x, y, x_unit="mm", y_unit="mm"):
    return Quantity(x, x_unit), Quantity(y, y_unit)


GEOMETRY = Scope("geometry", "zone::∂", "mode@不同")
LOGIC = replace(GEOMETRY, object_kind="logical")
BACK = Frame((2_000_000, 3_000_000), (-1, 0), (0, 1), "back")


class SyntheticAdapter:
    """JSON 合成记录，不含任何真实 EDA 格式或硬件。"""
    def __init__(self, capabilities=None):
        self.profile = Profile("试验格式", "2026.a", "reader-test:1", capabilities
                               if capabilities is not None else (
                                   Capability("read", GEOMETRY, "synthetic-geometry"),
                                   Capability("readback", GEOMETRY, "synthetic-reopen"),
                                   Capability("read", LOGIC, "synthetic-logical"),
                               ))
        self.calls = []

    def extract(self, artifact, scope, *, action):
        self.calls.append((action, scope))
        doc = json.loads(artifact.text())
        base = NativeView(doc["tool"], doc["tool_version"], doc["project"], doc["revision"],
                          artifact.sha256, scope, doc["complete"], opaque=tuple(
                              Opaque(x["id"], x["kind"], x["locator"], "unknown_fixture_token",
                                     None if x["regions"] is None else tuple(x["regions"]))
                              for x in doc.get("opaque", ())))
        if scope.object_kind == "logical":
            parts = [identity.Component(tuple(p["path"]), p["id"], p["page"], p["ref"], p["package"],
                                        {k: identity.Pin(v) for k, v in p["pins"].items()})
                     for p in doc["parts"]]
            return replace(base, logical=identity.Snapshot(base.project_id, doc["pages"], doc["nets"], tuple(parts)))
        f = doc["frame"]
        frame = Frame(tuple(f["origin"]), tuple(f["x"]), tuple(f["y"]), f["face"])
        def ring(rows):
            return tuple(xy(*point) for point in rows)
        outline = NativeOutline(ring(doc["outline"]), tuple(ring(h) for h in doc["holes"]), "record:outline")
        poses = tuple(NativePlacement(tuple(p["instance"]), p["id"], xy(*p["point"]),
                                      Quantity(*p["angle"]), p["face"], p["layer"], p["locator"])
                      for p in doc["poses"])
        return replace(base, frame=frame, layers=tuple(tuple(l) for l in doc["layers"]),
                       outline=outline, placements=poses)


def data():
    return {"tool": "试验格式", "tool_version": "2026.a", "project": "P/非固定名", "revision": "r9",
            "complete": True, "frame": {"origin": [2_000_000, 3_000_000], "x": [-1, 0], "y": [0, 1],
                                       "face": "back"},
            "outline": [["0", "0"], ["8", "0"], ["8", "4"], ["4", "4"], ["4", "8"], ["0", "8"]],
            "holes": [[["1", "1"], ["2", "1"], ["2", "2"], ["1", "2"]]],
            "layers": [["lower::43", 1], ["絶縁ø", 0]],
            "poses": [{"instance": ["階層 α"], "id": "st:4", "point": ["1.234", "12.5", "mm", "mil"],
                       "angle": ["-15.625", "deg"], "face": "back", "layer": "lower::43",
                       "locator": "record:元件-4"}]}


def pack(doc, encoding="utf-16"):
    return Artifact(r"\\工程库\∂ board space\旧项目.txt", json.dumps(doc, ensure_ascii=False).encode(encoding),
                    encoding)


def obtain(adapter, artifact, scope=GEOMETRY, **kwargs):
    return read(adapter, artifact, scope, project_id="P/非固定名", revision="r9", **kwargs)


class AdapterTests(unittest.TestCase):
    def test_nonrectangular_utf16_mixed_units_and_bottom_transform_remain_traceable(self):
        source = pack(data())
        adapter = SyntheticAdapter()
        readback = obtain(adapter, source, action="readback")
        self.assertEqual(readback.status, "READ")
        self.assertIs(readback.artifact, source)
        self.assertEqual(readback.artifact.location, r"\\工程库\∂ board space\旧项目.txt")
        self.assertEqual(readback.capability_evidence, "synthetic-reopen")
        self.assertEqual(readback.frame, BACK)
        self.assertEqual(readback.layers, (("絶縁ø", 0), ("lower::43", 1)))
        self.assertEqual(readback.outline.outer_nm, ((2_000_000, 3_000_000), (-6_000_000, 3_000_000),
                                                     (-6_000_000, 7_000_000), (-2_000_000, 7_000_000),
                                                     (-2_000_000, 11_000_000), (2_000_000, 11_000_000)))
        self.assertEqual(readback.outline.holes_nm[0][0], (1_000_000, 4_000_000))
        self.assertFalse(readback.outline.rectangular)
        row, = readback.placements
        self.assertEqual((row.pose.x_nm, row.pose.y_nm, row.pose.angle_mdeg, row.pose.face, row.physical_layer),
                         (766_000, 3_317_500, 195625, "back", 1))
        back = BACK.native_point((row.pose.x_nm, row.pose.y_nm), "mm", "mil")
        self.assertEqual(back, (Fraction("1.234"), Fraction("12.5")))
        self.assertEqual(BACK.native_angle(row.pose.angle_mdeg, "deg"), Fraction("344.375"))
        self.assertEqual(row.source.orientation.value, "-15.625")
        self.assertEqual((readback.rounding_error_nm, readback.rounding_error_mdeg), (0, 0))
        self.assertIn("unverified_mutation_extent", mutation_blockers(readback, "modify"))
        self.assertEqual(adapter.calls, [("readback", GEOMETRY)])

    def test_observing_face_is_not_mirror_and_axes_can_be_swapped(self):
        front = Frame((0, 100), (0, 1), (-1, 0), "front")
        bottom_view_without_mirror = replace(front, observed_face="back")
        for frame in (front, bottom_view_without_mirror):
            pos = frame.point(xy("1", "2", "nm", "nm"))
            self.assertEqual(pos, (-2, 101))
            ang = frame.angle(Quantity("30", "deg"))
            self.assertEqual(ang, 120000)
            self.assertEqual(frame.native_point(pos, "nm", "nm"), (1, 2))
            self.assertEqual(frame.native_angle(ang, "deg"), 30)
        with self.assertRaises(ValueError):
            Frame((0, 0), (1, 0), (-1, 0), "front")

    def test_relabel_layer_numbers_does_not_rename_physical_index(self):
        doc = data()
        original = obtain(SyntheticAdapter(), pack(doc))
        doc["layers"] = [[27, 0], [3, 1]]  # 隐式数字身份不得被猜测或排序
        self.assertEqual(obtain(SyntheticAdapter(), pack(doc)).status, "UNKNOWN")
        doc["layers"] = [["27", 0], ["3", 1]]
        doc["poses"][0]["layer"] = "3"
        now = obtain(SyntheticAdapter(), pack(doc))
        self.assertEqual(now.status, "READ")
        self.assertEqual(now.placements[0].pose, original.placements[0].pose)
        self.assertEqual(now.placements[0].physical_layer, original.placements[0].physical_layer)

    def test_preferred_capability_is_exact_never_inferred(self):
        adapter = SyntheticAdapter((Capability("read", GEOMETRY, "one exact mode"),))
        source = pack(data())
        requests = ((GEOMETRY, "readback"), (replace(GEOMETRY, mode="mismatch"), "read"),
                    (replace(GEOMETRY, region="outside"), "read"), (LOGIC, "read"))
        for scope, action in requests:
            result = obtain(adapter, source, scope, action=action)
            self.assertEqual(result.reason, ("undeclared_capability",))
            self.assertIs(result.artifact, source)
        self.assertEqual(adapter.calls, [])
        with self.assertRaises(ValueError):
            obtain(adapter, source, action="modify")
        with self.assertRaises(ValueError):
            Profile("x", "version", "reader", (Capability("read", GEOMETRY, "a"),
                                                Capability("read", GEOMETRY, "b")))

    def test_source_identity_binding_and_strict_encoding(self):
        doc = data()
        adapter = SyntheticAdapter()
        for key, bad in (("project", "wrong"), ("revision", "r8"), ("tool_version", "2026.b")):
            result = obtain(adapter, pack(doc | {key: bad}))
            self.assertEqual(result.status, "STALE")
            self.assertEqual(result.reason, ("source_identity_or_scope",))
            self.assertIsNone(result.outline)
        class WrongHash(SyntheticAdapter):
            def extract(self, *args, **kwargs):
                return replace(super().extract(*args, **kwargs), source_hash="another-digest")
        self.assertEqual(obtain(WrongHash(), pack(doc)).status, "STALE")
        raw = json.dumps(doc).encode("utf-16-le")
        no_bom = Artifact("raw", raw, "utf-16")
        result = obtain(adapter, no_bom)
        self.assertEqual(result.status, "ERROR")
        self.assertEqual(result.artifact.raw, raw)
        source = Artifact("raw", b"\xfe\xff" + json.dumps(doc).encode("utf-16-be"), "utf-16")
        self.assertEqual(obtain(adapter, source).status, "READ")

    def test_subnanometer_or_missing_layer_never_guessed(self):
        for key, values in (("point", ["0.0000001", "1", "mm", "nm"]), ("layer", "missing"),
                            ("angle", ["0.0001", "deg"]), ("face", "front")):
            doc = data()
            doc["poses"][0][key] = values
            result = obtain(SyntheticAdapter(), pack(doc))
            self.assertEqual(result.status, "UNKNOWN")
            self.assertIn("invalid_or_unknown_placement", result.reason)
            self.assertEqual(result.gaps[0].locator, "record:元件-4")
            self.assertEqual(result.placements, ())
            self.assertIsNone(result.rounding_error_nm)

    def test_unknown_geometry_is_preserved_and_prevents_mutation(self):
        doc = data()
        doc["opaque"] = [{"id": "custom:77", "kind": "arc-uninterpreted", "locator": "record:✶",
                          "regions": None}]
        source = pack(doc)
        cap = (Capability("read", GEOMETRY, "read"), Capability("readback", GEOMETRY, "reopen"),
               Capability("modify", GEOMETRY, "shape-specific test only"))
        observation = obtain(SyntheticAdapter(cap), source)
        self.assertEqual(observation.status, "UNKNOWN")
        self.assertIn("unsupported_native_objects", observation.reason)
        self.assertEqual(observation.opaque[0].locator, "record:✶")
        self.assertEqual(observation.artifact.raw, source.raw)
        self.assertEqual(observation.artifact.sha256, source.sha256)
        self.assertEqual(set(mutation_blockers(observation, "modify")),
                         {"incomplete_or_stale_observation", "read_only_adapter_port",
                          "unsupported_influence", "unverified_mutation_extent"})
        doc["opaque"][0]["regions"] = ["separate"]
        narrowed = obtain(SyntheticAdapter(cap), pack(doc))
        self.assertEqual(narrowed.status, "READ")
        self.assertIn("read_only_adapter_port", mutation_blockers(narrowed, "modify"))
        self.assertTrue(narrowed.opaque)

    def test_extra_page_display_renames_and_random_ref_leave_identity_intact(self):
        doc = data() | {"pages": {"p3": "首页"}, "nets": {"n7": "代理 A"}, "parts": [
            {"path": ["层::α", "link"], "id": "原id_9", "page": "p3", "ref": "K77",
             "package": "m::p", "pins": {"01": "n7", "1": "n7"}}]}
        adapter = SyntheticAdapter()
        first = obtain(adapter, pack(doc), LOGIC)
        doc["pages"] = {"p3": "带 空格", "new::2": "新页", "unused": "末页"}
        doc["parts"][0].update(ref="5#_∀", page="new::2")
        doc["nets"]["n7"] = ""
        second = obtain(adapter, pack(doc, "utf-8"), LOGIC)
        self.assertEqual((first.status, second.status), ("READ", "READ"))
        diff = identity.compare(first.logical, second.logical)
        self.assertEqual(diff["status"], "PASS")
        self.assertEqual(diff["endpoint_changes"], [])
        self.assertEqual(diff["mappings"][0]["basis"], "native_id")
        self.assertEqual(len(diff["page_changes"]), 1)
        self.assertEqual({row["kind"] for row in diff["name_changes"]}, {"net", "ref", "page"})

    def test_rectangular_shape_or_declared_mutation_never_opens_a_write_port(self):
        doc = data()
        doc["outline"] = [["0", "0"], ["8", "0"], ["8", "8"], ["0", "8"]]
        doc["holes"] = []
        adapter = SyntheticAdapter((Capability("read", GEOMETRY, "test geometry"),
                                    Capability("readback", GEOMETRY, "test reopen"),
                                    Capability("modify", GEOMETRY, "test declaration only")))
        observation = obtain(adapter, pack(doc))
        self.assertTrue(observation.outline.rectangular)
        self.assertEqual(mutation_blockers(observation, "modify"), ("read_only_adapter_port",))

    def test_ambiguous_placement_cannot_be_recovered_by_input_order(self):
        doc = data()
        duplicate = doc["poses"][0] | {"locator": "record:duplicated"}
        doc["poses"].append(duplicate)
        first = obtain(SyntheticAdapter(), pack(doc))
        doc["poses"].reverse()
        reversed_order = obtain(SyntheticAdapter(), pack(doc))
        self.assertEqual(first.status, "UNKNOWN")
        self.assertEqual(first.placements, ())
        self.assertEqual(first.gaps, reversed_order.gaps)
        self.assertEqual({gap.locator for gap in first.gaps}, {"record:duplicated", "record:元件-4"})
