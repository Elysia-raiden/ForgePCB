"""Generator stdout/file gate through the actual builder with synthetic native edges."""
from contextlib import contextmanager
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import builder, emit, fabrication, grid, probe

if __package__:
    from . import test_build_join as mixed
    from .test_ground_pour import NODE, observe_ground_command
else:
    import test_build_join as mixed
    from test_ground_pour import NODE, observe_ground_command


def alter(section=None, key=None, value=None, *, delete=False):
    def change(raw):
        record = json.loads(raw)
        owner = record if section is None else record[section]
        if delete:
            del owner[key]
        else:
            owner[key] = value
        return json.dumps(record).encode()
    return change


def replace_raw(old, new):
    def change(raw):
        assert old in raw
        return raw.replace(old, new, 1)
    return change


class GeneratorGateTests(unittest.TestCase):
    def setUp(self):
        self.case = mixed.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    @contextmanager
    def producer(self, *, geometry=lambda s: s, report=lambda b: b, node=False):
        case = self.case
        build_js = case.generator
        called = []
        effects = []

        def generator(cmd):
            output = build_js(cmd)
            if "--geometry" in cmd:
                called.append("geometry")
                return geometry(output)
            if "--plan" in cmd:
                called.append("plan")
            if "--report" in cmd:
                called.append("report")
                path = Path(cmd[cmd.index("--report")+1])
                change = report(path.read_bytes())
                if change is None:
                    path.unlink()
                else:
                    path.write_bytes(change)
            if "--file" in cmd and cmd[cmd.index("--file")+1].endswith("ground-pour.js"):
                called.append("pour")
                if node:
                    components = {
                        uid: {"props": {"Unique ID": uid, "Designator": case.ref[uid]},
                              "pinInfoMap": {pin: {"number": pin, "net": net} for pin, net in pins.items()}}
                        for uid, pins in zip(mixed.UIDS, mixed.PINS)
                    }
                    faces = [(case.ref[uid], pose[3]) for uid, pose in zip(mixed.UIDS, mixed.SAVED)]
                    seen = observe_ground_command(cmd, nativeRows=components, faces=faces, fills="one")
                    self.assertEqual(seen["value"], {"fills": 1})
                    effects.extend(name for name, _ in seen["calls"] if name in ("create", "save"))
                else:
                    # The edge marker is enough for a blocked case: native must never be requested.
                    effects.extend(("create", "save"))
            return output

        def wire(design, observed):
            called.append("wire")
            return {}

        with patch.object(case, "generator", side_effect=generator), patch.object(
                grid, "route", wraps=grid.route) as route, patch.object(
                emit, "materialize_with_pages", wraps=emit.materialize_with_pages) as materialize:
            yield wire, called, effects, route, materialize

    def rejected(self, stage, message, *, deferred=False, **inputs):
        case = self.case
        case.set_case(rename=deferred)
        with self.producer(**inputs) as (wire, called, effects, route, materialize):
            with self.assertRaisesRegex(ValueError, message) as error:
                case.run_join(escape=None, wire=wire, defer_ground=deferred)
        self.assertNotIn("SENSITIVE_RAW_MARKER", str(error.exception))
        self.assertTrue(error.exception.__suppress_context__ or error.exception.__context__ is None)
        if stage == "geometry":
            self.assertEqual(called, ["geometry"])
            route.assert_not_called()
        else:
            self.assertEqual(called, ["geometry", "wire", "plan", "report"])
            route.assert_called_once()
        materialize.assert_not_called()
        self.assertEqual(effects, [])
        self.assertEqual(list(case.out.iterdir()), [])

    def test_geometry_bytes_are_rejected_before_wire_route_or_next_generator(self):
        for label, change in (
                ("root null", lambda _: "null"),
                ("root array", lambda _: "[{}]"),
                ("invalid", lambda _: '{"SENSITIVE_RAW_MARKER": '),
                ("direct duplicate", lambda s: '{"footprints":null,' + s[1:]),
                ("escaped duplicate", lambda s: r'{"footpri\u006ets":null,' + s[1:]),
                ("nested duplicate", lambda s: r'{"extra":[{"SENSITIVE_RAW_MARKER":0,"SENSITIVE_RAW_MARK\u0045R":2}],' + s[1:]),
                ("NaN", lambda s: '{"extra":[NaN],' + s[1:]),
                ("Infinity", lambda s: '{"extra":{"value":Infinity},' + s[1:]),
                ("negative Infinity", lambda s: '{"extra":-Infinity,' + s[1:]),
                ("positive exponent overflow", lambda s: '{"extra":{"value":1e500},' + s[1:]),
                ("negative exponent overflow", lambda s: '{"extra":-1e500,' + s[1:]),
                ("integer overflow", lambda s: '{"extra":'+"9"*310+',' + s[1:])):
            for deferred in (False, True):
                with self.subTest(case=label, deferred=deferred):
                    self.rejected("geometry", "生成器 geometry 证据 UNKNOWN", geometry=change, deferred=deferred)

    def test_report_does_not_accept_truthiness_or_numeric_lookalikes(self):
        booleans = (("audit", "ok"), ("netcheck", "match"))
        counts = (("validate", "errors"), ("drc", "errors"), ("lint", "errors"),
                  ("erc", "errors"), ("pcb", "rats"))
        for (section, key), values in [*((pair, ("false", "true", 1, 0, None, [])) for pair in booleans),
                                        *((pair, (False, True, 0.0, "0", None, -1, {})) for pair in counts)]:
            for i, value in enumerate(values):
                with self.subTest(section=section, key=key, value=value):
                    self.rejected("report", rf"生成器 report 证据 UNKNOWN：{section}\.{key}",
                                  report=alter(section, key, value), deferred=bool(i % 2))

    def test_explicit_false_or_positive_integer_is_a_genuine_failed_check(self):
        for i, (section, key, value) in enumerate((
                ("audit", "ok", False), ("netcheck", "match", False),
                ("validate", "errors", 1), ("drc", "errors", 2), ("lint", "errors", 3),
                ("erc", "errors", 4), ("pcb", "rats", 5))):
            with self.subTest(section=section):
                self.rejected("report", rf"生成器审查、连接或静态规则检查失败：{section}\.{key}",
                              report=alter(section, key, value), deferred=bool(i % 2))

    def test_report_missing_fields_and_invalid_diagnostics_never_reach_materialize(self):
        for label, change, diagnostic in (
                ("missing-file", lambda _: None, "报告文件"),
                ("invalid-root", lambda _: b'"SENSITIVE_RAW_MARKER"', "顶层"),
                ("missing-audit", alter(key="audit", delete=True), "audit"),
                ("bad-drc-container", alter(key="drc", value=[]), "drc"),
                ("missing-erc-errors", alter("erc", "errors", delete=True), r"erc\.errors"),
                ("missing-lint-list", alter("lint", "findings", delete=True), r"lint\.findings"),
                ("string-drc-list", alter("drc", "findings", "x"), r"drc\.findings"),
                ("null-validate-list", alter("validate", "warnings", None), r"validate\.warnings"),
                ("bad-lint-row", alter("lint", "findings", [False]), r"lint\.findings\[0\]"),
                ("bad-drc-row", alter("drc", "findings", [{}]), r"drc\.findings\[0\]"),
                ("bad-erc-row", alter("erc", "warnings", ["x"]), r"erc\.warnings\[0\]"),
                ("bad-validator-row", alter("validate", "warnings", [None]), r"validate\.warnings\[0\]")):
            with self.subTest(case=label):
                self.rejected("report", rf"生成器 report 证据 UNKNOWN：.*{diagnostic}", report=change)

    def test_report_raw_nested_duplicates_syntax_and_nonfinite_are_rejected(self):
        for label, change in (
                ("ok overwritten", replace_raw(b'"ok": true', b'"ok": false, "ok": true')),
                ("errors overwritten", replace_raw(b'"errors": 0', b'"errors": 7, "errors": 0')),
                ("escaped ok", replace_raw(b'"ok": true', rb'"ok": false, "\u006fk": true')),
                ("duplicate hashes not enough", lambda s: b'{"audit":null,' + s[1:]),
                ("nested unused duplicate", lambda s: rb'{"x":[{"SENSITIVE_RAW_MARKER":1,"SENSITIVE_RAW_MARK\u0045R":2}],' + s[1:]),
                ("invalid syntax", lambda _: b'{"SENSITIVE_RAW_MARKER":}'),
                ("non-UTF8", lambda _: b'{"SENSITIVE_RAW_MARKER":"\xff"}'),
                ("UTF16 inference disallowed", lambda s: s.decode().encode("utf-16")),
                ("nonfinite", lambda s: b'{"x":[{"name":NaN}],' + s[1:]),
                ("overflow", lambda s: b'{"x":[1e500],' + s[1:])):
            for deferred in (False, True):
                with self.subTest(case=label, deferred=deferred):
                    self.rejected("report", "生成器 report 证据 UNKNOWN", report=change, deferred=deferred)

    @unittest.skipUnless(NODE, "需要 Node.js 验证 stdout UTF-8 和真实覆铜脚本派发")
    def test_valid_bom_utf8_and_warnings_continue_to_immediate_and_deferred_consumers(self):
        warnings = {"drc": [{"code": "near", "level": "warn", "text": "正当提示"}],
                    "lint": [{"code": "style", "level": "warn"}],
                    "erc": [{"id": "known", "message": "只提示"}],
                    "validate": ["只提示", {"code": "format", "message": "详细提示"}]}
        for deferred in (False, True):
            case = self.case
            case.set_case(rename=deferred)

            def stdout(raw):
                # The exact production stdout decoder sees a real UTF-8 BOM from Node.
                extra = json.loads(raw) | {"description": "合法几何附注", "sample": 0.125}
                return probe.run([NODE, "-e", "process.stdout.write('\uFEFF' + process.argv[1])",
                                  json.dumps(extra, ensure_ascii=False)])

            def report(raw):
                data = json.loads(raw)
                for section, rows in warnings.items():
                    data[section]["warnings" if section in ("validate", "erc") else "findings"] = rows
                return json.dumps(data, ensure_ascii=False).encode("utf-8-sig")

            with self.subTest(deferred=deferred), self.producer(
                    geometry=stdout, report=report, node=True) as (wire, called, effects, route, materialize):
                result = case.run_join(escape=None, wire=wire, defer_ground=deferred)
                if deferred:
                    self.assertFalse(case.final.exists())
                    original, receipt = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                    result = result.complete(metrology=original, ground_evidence=receipt)
                route.assert_called_once()
                materialize.assert_called_once()
            self.assertEqual(called, ["geometry", "wire", "plan", "report", "pour"])
            self.assertEqual(effects, ["create", "save"])
            self.assertEqual(result["before_pour"], warnings["drc"] + warnings["lint"])
            self.assertEqual(result["erc_warnings"], warnings["erc"])
            self.assertEqual(result["validation_warnings"], warnings["validate"])
            case.tables()
            self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                             {"assembly-bom.tsv", "assembly-positions.tsv"})

    @unittest.skipUnless(NODE, "需要 Node.js 验证 stdout 解码失败")
    def test_unreadable_geometry_or_failed_subprocess_output_never_reveals_raw(self):
        for program in ("process.stdout.write(Buffer.from([255,254]))",
                        "process.stderr.write('SENSITIVE_RAW_MARKER');process.exit(9)"):
            with self.subTest(program=program):
                self.rejected("geometry", "生成器 geometry 证据 UNKNOWN",
                              geometry=lambda _: probe.run([NODE, "-e", program]))
