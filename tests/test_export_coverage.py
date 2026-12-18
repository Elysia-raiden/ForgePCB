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
