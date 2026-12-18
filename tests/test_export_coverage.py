"""合成回包与现有导出入口；只替换客户端响应，不在本机运行 EDA。"""
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import __main__ as cli, nets

import test_export_snapshot as snapshot_cases


COUNT = {"drc": True, "ground": True}
_MISSING = object()


class GroundExportCoverage(TestCase):
    def setUp(self):
        self.fixture = snapshot_cases.ExportSnapshotTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.out = self.fixture.home / "only-on-release" / "export.json"

    def _run(self, opts, edited):
        def adapter(cmd):
            raw = json.loads(self.fixture.adapter(cmd, opts))
            if cmd[2] == "run":
                edited(raw["value"])
            return json.dumps(raw)
        return patch.object(cli, "run", side_effect=adapter)

    def exported(self, options, edited):
        with self._run(options, edited):
            report = cli.export(self.fixture.options(options))
        source = self.fixture.out.read_bytes()
        _, _, evidence = nets.decode(source)
        self.assertEqual(evidence["fingerprint"], self.fixture.fingerprint)
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)
        self.fixture.out.unlink()
        return report, json.loads(source)["value"]

    def rejected(self, options, edited, location):
        with self._run(options, edited), patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaises(ValueError) as observed:
                cli.export(self.fixture.options(options))
            self.assertIn("UNKNOWN", str(observed.exception))
            self.assertIn(location, str(observed.exception))
            seal.assert_not_called()
        self.assertFalse(self.fixture.out.exists())
        self.assertFalse(self.fixture.out.parent.exists())
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)

    def test_existing_export_does_not_invent_or_require_count_when_not_requested(self):
        for options in ({}, {"drc": True}):
            with self.subTest(options=options):
                result, payload = self.exported(options, lambda _: None)
                self.assertNotIn("ground_fills", result)
                self.assertNotIn("groundFills", payload)
                self.assertEqual(result["connectivity"], "PASS")

    def test_counts_must_be_explicit_positive_integers_before_seal(self):
        for count in (_MISSING, None, 0, -1, True, False, "1", 1.0, 1.5, [], {}):
            def change(value):
                if count is _MISSING:
                    del value["groundFills"]
                else:
                    value["groundFills"] = count
            with self.subTest(count=count):
                self.rejected(COUNT, change, "value.groundFills")

    def test_counts_supported_and_valid_fail_still_has_its_own_receipt(self):
        for count in (1, 3):
            with self.subTest(count=count):
                report, raw = self.exported(COUNT, lambda value: value.update(groundFills=count))
                self.assertEqual((report["status"], report["ground_fills"], raw["groundFills"]),
                                 ("PASS", count, count))
        def drc_fail(value):
            check = {"pass": False, "issues": [{"name": "synthetic-violation"}]}
            value["drc"]["layout"] = check
        def connection_fail(value):
            value["pcb"]["components"]["unit"]["pinInfoMap"]["01"]["net"] = "N2"
        for change, field in ((drc_fail, "native"), (connection_fail, "connectivity")):
            with self.subTest(field=field):
                report, raw = self.exported(COUNT, change)
                failure = report[field]["status"] if field == "native" else report[field]
                self.assertEqual((report["status"], failure, raw["groundFills"]), ("FAIL", "FAIL", 1))

    def test_cannot_silently_downgrade_ground_request_without_drc(self):
        with patch.object(cli, "run") as adapter, patch.object(nets, "seal") as seal:
            with self.assertRaisesRegex(ValueError, "地铜计数.*DRC"):
                cli.export(self.fixture.options({"ground": True}))
            adapter.assert_not_called()
            seal.assert_not_called()
        self.assertFalse(self.fixture.out.exists())

    def test_geometry_payload_shape_presence_version_parent_target_and_count(self):
        opts = COUNT | {"ground_geometry": True}

        def root(values, **changes):
            values["groundGeometry"].update(changes)

        def omit_key(values, key):
            del values["groundGeometry"][key]

        for edit, field in (
                (lambda v: v.pop("groundGeometry"), "groundGeometry"),
                (lambda v: v.update(groundGeometry={}), "groundGeometry.schema"),
                (lambda v: v.update(groundGeometry=None), "groundGeometry"),
                (lambda v: root(v, unknown=True), "groundGeometry"),
                (lambda v: root(v, schema=True), "groundGeometry.schema"),
                (lambda v: root(v, schema=42), "groundGeometry.schema"),
                (lambda v: omit_key(v, "boundary"), "groundGeometry.boundary"),
                (lambda v: root(v, pour_id=" "), "groundGeometry.pour_id"),
                (lambda v: root(v, parent_id="other-parent"), "groundGeometry.parent_id"),
                (lambda v: root(v, net="SENSE"), "groundGeometry.net"),
                (lambda v: root(v, layer=1), "groundGeometry.layer"),
                (lambda v: root(v, layer=2.0), "groundGeometry.layer"),
                (lambda v: root(v, fills=[]), "groundGeometry.fills"),
                (lambda v: v.update(groundFills=2), "value.groundFills"),
                (lambda v: v.update(groundFills=True), "value.groundFills")):
            with self.subTest(field=field):
                self.rejected(opts, edit, field)

    def test_geometry_fill_and_paths_are_indexed_and_no_incomplete_receipt_is_written(self):
        opts = COUNT | {"ground_geometry": True}

        def duplicate(value):
            fills = value["groundGeometry"]["fills"]
            fills.append(fills[0].copy())
            value["groundFills"] = 2

        self.rejected(opts, duplicate, "groundGeometry.fills[1].id")
        for patch_raw, where in (
                ({"id": ""}, ".fills[0].id"),
                ({"fill": 1}, ".fills[0].fill"),
                ({"strokeWidth": -0.5}, ".fills[0].strokeWidth"),
                ({"strokeWidth": True}, ".fills[0].strokeWidth"),
                ({"path": []}, ".fills[0].path"),
                ({"path": [["R", 0, 0, 4, 5, 0, 0], []]}, ".fills[0].path[1]"),
                ({"path": ["R", 2, 3, 4]}, ".fills[0].path"),
                ({"path": [0, 0, "ARC", 180, 8]}, ".fills[0].path[5]"),
                ({"path": [0, 0, "L", 1, 2, "BAD", 3]}, ".fills[0].path[5]"),
                ({"path": ["R", 2, 3, 4, True, 0, 0]}, ".fills[0].path[4]"),
                ({"path": [0, 0, "L", 1, float("inf")]}, ".fills[0].path[4]")):
            def amend(value):
                value["groundGeometry"]["fills"][0].update(patch_raw)
            with self.subTest(path=patch_raw):
                self.rejected(opts, amend, "groundGeometry"+where)

    def test_geometry_preserves_all_flat_nested_rings_arcs_and_strokes_even_on_valid_fail(self):
        opts = COUNT | {"ground_geometry": True}
        rings = [["R", 0, 50, 70, 25, 15, 3],
                 [20, 32, "ARC", 180, 30, 32, "ARC", 180, 20, 32]]
        observed = dict(schema=1, pour_id="G-raw", parent_id="G-raw", net="GND", layer=2,
                        boundary=["R", 0, 99, 100, 99, 0, 0],
                        fills=[
                            dict(id="region+hole", fill=True, strokeWidth=0, path=rings),
                            dict(id="stroke-one", fill=False, strokeWidth=0.125,
                                 path=[0.5, 20, "L", 18, 21.5, 22, 24, "ARC", -90, 35, 29]),
                            dict(id="stroke-two", fill=False, strokeWidth=0.25, path=[[1, 2, "L", 5, 6]]),
                        ])
        for fail in (False, True):
            def edit(values):
                values.update(groundGeometry=observed, groundFills=3)
                if fail:
                    values["pcb"]["components"]["unit"]["pinInfoMap"]["01"]["net"] = "other"
            with self.subTest(fail=fail):
                report, payload = self.exported(opts, edit)
                self.assertEqual(report["status"], "FAIL" if fail else "PASS")
                self.assertEqual(report["ground_fills"], 3)
                self.assertEqual(payload["groundGeometry"], observed)
                self.assertNotIn("physical", report)
