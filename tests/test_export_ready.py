"""客户端 doctor 的原始证据门禁；不连接实际 EDA。"""
import json
import subprocess
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import __main__ as cli, nets
import test_export_coverage as coverage
import test_export_snapshot as snapshot


_MODES = snapshot.MODES + [("named-ground", {
    "drc": True, "ground": True, "ground_geometry": True,
    "ground_target": {"net": "REF", "object_id": "unit", "pin": "01"},
})]
_VERSION = "桥接 SDK β 4.2 (build 7)"
_GOOD = json.dumps({
    "ok": True,
    "value": {"ok": True, "version": _VERSION, "counter": 11, "meta": {"ok": False}},
    "extra": [{"version": 9}, {"version": "separate object"}],
})
_OLD_PASS = {
    "outer string false": '{"ok":"false","value":{"ok":true,"version":"other"}}',
    "inner numeric": '{"ok":true,"value":{"ok":1,"version":"other"}}',
    "escaped duplicate ok": r'{"ok":false,"o\u006b":true,"value":{"ok":true,"version":"other"}}',
    "duplicate version": '{"ok":true,"value":{"ok":true,"version":"first","version":"second"}}',
    "overflow": '{"ok":true,"value":{"ok":true,"version":"other"},"extra":[1e9999]}',
}
_INVALID = _OLD_PASS | {
    "outer false": '{"ok":false,"value":{"ok":true,"version":"other"}}',
    "inner false": '{"ok":true,"value":{"ok":false,"version":"other"}}',
    "outer integer": '{"ok":1,"value":{"ok":true,"version":"other"}}',
    "outer null": 'null',
    "outer list": '[{"ok":true,"value":{"ok":true,"version":"other"}}]',
    "missing outer ok": '{"value":{"ok":true,"version":"other"}}',
    "missing value": '{"ok":true}',
    "bad value": '{"ok":true,"value":[{"ok":true,"version":"other"}]}',
    "missing inner ok": '{"ok":true,"value":{"version":"other"}}',
    "missing version": '{"ok":true,"value":{"ok":true}}',
    "same value repeated": '{"ok":true,"ok":true,"value":{"ok":true,"version":"other"}}',
    "nested duplicate": _GOOD[:-1] + r',"deep":[{"private-key":2,"private-\u006bey":2}]}',
    "malformed": _GOOD[:-1] + ',"private-key":',
    "trailing version": _GOOD + "private-synthetic-content",
} | {
    "number " + raw: _GOOD[:-1] + ',"extra-numbers":{"x":' + raw + '}}'
    for raw in ("NaN", "Infinity", "-Infinity", "-1e9999")
} | {
    "version " + repr(value): json.dumps({"ok": True, "value": {"ok": True, "version": value}})
    for value in (None, True, 2, {}, [], "", " \t ", " padded ", "tail\x00", "line\nnext",
                  "\u2028", "x\u200bx", "\ud800")
}
_ERROR = "导出工具检查失败：客户端未就绪"
_NODE_DRIVER = r"""
const fs = require("node:fs");
const path = require("node:path");
const mode = process.argv[2];
fs.appendFileSync(path.join(__dirname, "adapter-calls.log"), mode+"\n");
if (mode === "doctor") process.stdout.write(fs.readFileSync(path.join(__dirname, "doctor.json")));
else require("./fixture-export.cjs");
"""


class ExportReadinessTests(TestCase):
    def setUp(self):
        self.work = snapshot.ExportSnapshotTests()
        self.work.setUp()
        self.addCleanup(self.work.doCleanups)

    def assert_stopped(self, opts, reply, *, appeared=False):
        def adapter(cmd):
            self.assertEqual(cmd[2:], ["doctor"])
            if appeared:
                self.work.out.write_bytes(b"concurrent publisher")
            if isinstance(reply, Exception):
                raise reply
            return reply

        with patch.object(cli, "run", side_effect=adapter) as transport, \
                patch.object(nets, "seal", wraps=nets.seal) as seal, \
                patch.object(cli.export_guard, "publish", wraps=cli.export_guard.publish) as publish:
            with self.assertRaises(RuntimeError) as caught:
                cli.export(self.work.options(opts))
            self.assertEqual(str(caught.exception), _ERROR)
            self.assertTrue(caught.exception.__suppress_context__)
            self.assertEqual(transport.call_count, 1)
            seal.assert_not_called()
            publish.assert_not_called()
        self.assertEqual(self.work.bytes_at(self.work.root), self.work.unchanged)
        self.assertFalse(self.work.copy)
        if appeared:
            self.assertEqual(self.work.out.read_bytes(), b"concurrent publisher")
        else:
            self.assertFalse(self.work.out.exists())

    def test_every_mode_requires_unambiguous_authoritative_doctor_response(self):
        for name, opts in _MODES:
            for case, reply in _INVALID.items():
                with self.subTest(mode=name, case=case):
                    self.assert_stopped(opts, reply)

    def test_doctor_transport_failures_and_timeout_never_run_or_disclose_reason(self):
        command = [str(self.work.root), "private-synthetic-content"]
        for name, opts in _MODES:
            for error in (OSError("private-synthetic-content"),
                          RuntimeError("private-synthetic-content"),
                          subprocess.CalledProcessError(2, command, stderr=b"private-synthetic-content"),
                          subprocess.TimeoutExpired(command, 1, output=b"private-synthetic-content")):
                with self.subTest(mode=name, error=type(error).__name__):
                    self.assert_stopped(opts, error)

    def test_preexisting_or_concurrent_output_is_not_touched(self):
        self.work.out.write_bytes(b"prior result")
        with patch.object(cli, "run") as transport, patch.object(nets, "seal") as seal:
            with self.assertRaisesRegex(ValueError, "新文件"):
                cli.export(self.work.options({}))
            transport.assert_not_called()
            seal.assert_not_called()
        self.assertEqual(self.work.out.read_bytes(), b"prior result")
        self.work.out.unlink()
        self.assert_stopped({}, _OLD_PASS["outer string false"], appeared=True)

    def node_args(self, opts, reply, **data):
        suites = self.work.scripts
        (suites / "eda.js").write_text(_NODE_DRIVER, encoding="utf-8")
        (suites / "fixture-export.cjs").write_text(coverage._NODE_CLIENT, encoding="utf-8")
        (suites / "doctor.json").write_text(reply, encoding="utf-8")
        (suites / "adapter-calls.log").unlink(missing_ok=True)
        fields = {
            "fills": [{"id": "actual-fill", "fill": True, "lineWidth": 0}],
            "withGeometry": True, "path": ["R", 22, 50, 48, 28, 0, 0],
            "endpointNet": "REF", "pourNet": "REF" if "ground_target" in opts else "GND",
        } | data
        if opts.get("ground_geometry"):
            self.work.ground_original(net=fields["pourNet"], boundary=fields["path"],
                                      fills=[dict(id=row["id"], fill=row["fill"], strokeWidth=row["lineWidth"],
                                                  path=fields["path"]) for row in fields["fills"]])
        (suites / "node-fixture.json").write_text(json.dumps(fields), encoding="utf-8")
        args = self.work.options(opts)
        args.node = coverage._NODE
        return args

    def calls(self):
        return (self.work.scripts / "adapter-calls.log").read_text(encoding="utf-8").splitlines()

    @skipUnless(coverage._NODE, "需要 Node.js 运行独立合成客户端")
    def test_node_readiness_gates_real_export_and_seal_including_named_ground(self):
        for name, opts in _MODES:
            with self.subTest(mode=name):
                for sample in ("escaped duplicate ok", "duplicate version", "overflow"):
                    with patch.object(nets, "seal", wraps=nets.seal) as seal:
                        with self.assertRaisesRegex(RuntimeError, _ERROR):
                            cli.export(self.node_args(opts, _OLD_PASS[sample]))
                        seal.assert_not_called()
                    self.assertEqual(self.calls(), ["doctor"])
                    self.assertFalse(self.work.out.exists())
                report = cli.export(self.node_args(opts, _GOOD[:-1] + ',"finite":-2.75e+8}'))
                self.assertEqual(self.calls(), ["doctor", "run"])
                sch, pcb, seal = nets.decode(self.work.out.read_bytes())
                self.assertEqual((nets.check(sch, pcb, 2)["connectivity"], seal["editor"]),
                                 ("PASS", _VERSION))
                self.assertEqual((report["editor"], seal["fingerprint"]), (_VERSION, self.work.fingerprint))
                self.work.out.unlink()
        self.assertEqual(self.work.bytes_at(self.work.root), self.work.unchanged)

    @skipUnless(coverage._NODE, "需要 Node.js 运行独立合成客户端")
    def test_ready_does_not_change_real_drc_failure_or_snapshot_drift(self):
        opts = _MODES[-1][1]
        report = cli.export(self.node_args(opts, _GOOD, drcFail=True))
        raw = self.work.out.read_bytes()
        self.assertEqual((report["status"], report["native"]["status"], report["connectivity"]),
                         ("FAIL", "FAIL", "PASS"))
        self.assertEqual(nets.decode(raw)[2]["editor"], _VERSION)
        self.assertEqual(nets.decode(raw)[2]["fingerprint"], self.work.fingerprint)
        self.assertEqual(self.calls(), ["doctor", "run"])
        self.work.out.unlink()
        with patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaisesRegex(ValueError, r"重开副本已变化.*\.ecfg"):
                cli.export(self.node_args(opts, _GOOD, drift=True))
            seal.assert_not_called()
        self.assertEqual(self.calls(), ["doctor", "run"])
        self.assertFalse(self.work.out.exists())
        self.assertEqual(self.work.bytes_at(self.work.root), self.work.unchanged)
