"""实跑原生 JS 与 Python 消费端的原始网表键核验；不连接 EDA。"""
import json
from pathlib import Path
import subprocess
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import __main__ as cli, nets
import test_export_coverage as coverage
import test_export_snapshot as snapshot
import test_ground_pour as pour


_TARGET = {"net": "REF", "object_id": "native-b", "pin": "01"}
_BOARD = {"width": 150, "height": 120, "groundMarginMil": 18}
_EXPLICIT = {"drc": True, "ground": True, "ground_geometry": True, "ground_target": _TARGET}
_DEFAULT = {"drc": True, "ground": True, "ground_geometry": True}
_VALID = (
    '{"version":"2.0.0","projectId":"synthetic","components":{"one":{'
    '"props":{"Unique ID":"native-b","Designator":"U9"},"pinInfoMap":{'
    '"01":{"number":"01","net":"REF"},"1":{"number":"1","net":"GND"}}}}}'
)
_DUPLICATES = {
    "conflicting net": _VALID.replace('"net":"REF"', '"net":"VCC","net":"REF"'),
    "escaped net": _VALID.replace('"net":"REF"', r'"net":"VCC","n\u0065t":"REF"'),
    "same-value net": _VALID.replace('"net":"REF"', '"net":"REF","net":"REF"'),
    "UID": _VALID.replace('"Unique ID":"native-b"', '"Unique ID":"old","Unique ID":"native-b"'),
    "pin key": _VALID.replace('"01":{', '"01":{"number":"01","net":"VCC"},"01":{'),
    "escaped pin key": _VALID.replace('"01":{', r'"01":{"number":"01","net":"VCC"},"\u00301":{'),
    "outside endpoint": _VALID[:-1] + ',"ignored":[{"hidden":"private-key","hidden":"same"}]}',
}
_INVALID = {
    "trailing comma": _VALID[:-1] + ',}',
    "unclosed": _VALID[:-1],
    "not JSON whitespace": _VALID.replace('"net":"REF"', '"net"\u00a0:"REF"'),
    "invalid escape": _VALID.replace('"net":"REF"', r'"net":"\x4A"'),
    "mismatched container": _VALID[:-1] + ']',
    "unexpected primitive": _VALID[:-1] + ',"private": truX}',
    "unescaped quote": _VALID[:-1] + ',"private":"has"quote"}',
    "escaped last quote": _VALID[:-1] + r',"private":"quote\"}',
}
# 两个对象可以有相同键。合法字符串含引号/冒号/括号/反斜杠与 Unicode；
# exact、大小写、普通空白，以及 NFC/NFD 不被误折叠。
_EXTRAS = (r'[{"x":"\"quoted\":{ [ ] } 反斜杠\\","X":"异"," x ":"空白",'
           r'"é":true,"e\u0301":null,"__proto__":-2.5e-3},'
           r'{"x":"\uD83D\uDE00","__proto__":2}, [], {}, "x", 34, false]')
_DEEP = '[' * 200 + _EXTRAS + ']' * 200
_POSITIVE = '\t\n' + _VALID[:-1] + ', "extra" \r\n : ' + _DEEP + '}\r\n'


@skipUnless(pour.NODE, "需要 Node.js 才能运行原生脚本")
class NetlistKeysTests(TestCase):
    def setUp(self):
        self.fixture = snapshot.ExportSnapshotTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.client = self.fixture.scripts / "eda.js"
        self.client.write_text(coverage._NODE_CLIENT, encoding="utf-8")
        self.trace = self.fixture.scripts / "netlist-calls.log"

    def options(self, opts, sch=_VALID, pcb=_VALID, **fixture):
        self.trace.unlink(missing_ok=True)
        data = {
            "rawNetlists": {"sch": sch, "pcb": pcb},
            "fills": [{"id": "fill-1", "fill": False, "lineWidth": 0.125}],
            "withGeometry": True,
            "path": ["R", 22, 50, 48, 28, 0, 0],
            "pourNet": "REF" if "ground_target" in opts else "GND",
        } | fixture
        if opts.get("ground_geometry"):
            self.fixture.ground_original(net=data["pourNet"], boundary=data["path"],
                                         fills=[dict(id=row["id"], fill=row["fill"], strokeWidth=row["lineWidth"],
                                                     path=data["path"]) for row in data["fills"]])
        (self.fixture.scripts / "node-fixture.json").write_text(json.dumps(data), encoding="utf-8")
        args = self.fixture.options(opts)
        args.node = pour.NODE
        return args

    def calls(self):
        return self.trace.read_text(encoding="utf-8").splitlines()

    def assert_export_refused(self, opts, raw, side):
        data = {side: raw}
        with patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaisesRegex(RuntimeError, r"重开副本的客户端导出失败"):
                cli.export(self.options(opts, **data))
            seal.assert_not_called()
        self.assertFalse(self.fixture.out.exists())
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)
        calls = ["sch file", "sch text"]
        if side == "pcb":
            calls += ["pcb file", "pcb text"]
        self.assertEqual(self.calls(), calls)

    def assert_ground_refused(self, opts, text, reason, **fixture):
        got = pour.observe_ground(_BOARD | opts, rawNetlist=text, **fixture)
        self.assertEqual(got, {"error": "PCB 原生网表 " + reason,
                               "calls": [["netlist", ["board", "JLCEDA"]], ["text", []]]})

    def test_duplicate_raw_keys_block_custom_and_default_creation_before_any_mutation(self):
        for label, raw in _DUPLICATES.items():
            for role in ({"ground_target": _TARGET}, {"require_bottom_gnd": True}):
                with self.subTest(duplicate=label, role=role):
                    self.assert_ground_refused(role, raw, "JSON 对象键重复")

    def test_export_does_not_seal_ambiguous_schematic_or_pcb_for_any_existing_mode(self):
        for opts in ({}, {"drc": True}, _DEFAULT, _EXPLICIT):
            for side in ("sch", "pcb"):
                for label, raw in _DUPLICATES.items():
                    with self.subTest(mode=opts, side=side, duplicate=label):
                        self.assert_export_refused(opts, raw, side)

    def test_invalid_json_and_reader_errors_are_fixed_side_specific_messages(self):
        for label, bad in _INVALID.items():
            with self.subTest(case=label):
                self.assert_ground_refused({"ground_target": _TARGET}, bad, "JSON 格式无效")
        for side, prefix in (("sch", "原理图"), ("pcb", "PCB")):
            for raw, reason, extra in (
                    (_DUPLICATES["escaped net"], "JSON 对象键重复", {}),
                    (_INVALID["unescaped quote"], "JSON 格式无效", {}),
                    (_VALID, "读取失败", {"textError": side}),
                    (55, "未返回文本", {})):
                with self.subTest(side=side, reason=reason):
                    self.options({}, **({side: raw} | extra))
                    script = Path(cli.__file__).with_name("export-nets.js")
                    observed = subprocess.run(
                        [pour.NODE, str(self.client), "run", "--file", str(script)],
                        capture_output=True, encoding="utf-8", timeout=10,
                    )
                    self.assertEqual((observed.returncode, observed.stdout, observed.stderr),
                                     (1, "", f"Error: {prefix} 原生网表 {reason}"))
        self.assert_ground_refused({"ground_target": _TARGET}, _VALID, "读取失败", textError=True)

    def test_valid_exact_keys_and_deep_json_keep_normal_outputs_and_legacy_no_read(self):
        for role, net in (({"ground_target": _TARGET}, "REF"), ({"require_bottom_gnd": True}, "GND"), ({}, "GND")):
            with self.subTest(role=role):
                got = pour.observe_ground(_BOARD | role, rawNetlist=_POSITIVE if role else "invalid-unused")
                self.assertEqual(got["value"], {"fills": 2})
                self.assertEqual([name for name, _ in got["calls"]],
                                 (["netlist", "text", "components"] if role else []) +
                                 ["getAll", "polygon", "create", "rebuild", "read", "save"])
                self.assertEqual(next(args[:2] for name, args in got["calls"] if name == "create"),
                                 [net, 2])
        for opts in ({}, {"drc": True}, _DEFAULT, _EXPLICIT):
            with self.subTest(mode=opts):
                report = cli.export(self.options(opts, _POSITIVE, _POSITIVE))
                raw = self.fixture.out.read_bytes()
                sch, pcb, sealed = nets.decode(raw)
                self.assertEqual((report["connectivity"], nets.check(sch, pcb, 2)["connectivity"]),
                                 ("PASS", "PASS"))
                self.assertEqual(pcb["native-b"].pins, {"01": "REF", "1": "GND"})
                self.assertEqual(sealed["fingerprint"], self.fixture.fingerprint)
                self.assertEqual(json.loads(raw)["value"]["pcb"]["extra"], json.loads(_POSITIVE)["extra"])
                self.assertEqual(self.calls(), ["sch file", "sch text", "pcb file", "pcb text"])
                self.fixture.out.unlink()

    def test_existing_single_wrong_net_rejects_without_creation(self):
        raw = _VALID.replace('"net":"REF"', '"net":"VCC"')
        got = pour.observe_ground(_BOARD | {"ground_target": _TARGET}, rawNetlist=raw)
        self.assertIn("原生网表的覆铜目标网络或稳定端点不符", got["error"])
        self.assertEqual([name for name, _ in got["calls"]], ["netlist", "text"])
        self.assert_export_refused(_EXPLICIT, raw, "pcb")
