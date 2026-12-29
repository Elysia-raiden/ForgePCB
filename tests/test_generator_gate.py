"""Generator stdout/file gate through the actual builder with synthetic native edges."""
from contextlib import contextmanager
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import builder, control, emit, fabrication, grid, nets, probe, project

if __package__:
    from . import test_build_binding as single
    from . import test_build_join as mixed
    from .test_ground_pour import NODE, observe_ground_command
else:
    import test_build_binding as single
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


class GeneratorGateFixture(unittest.TestCase):
    saved_r = ["R", 72, 268, 27, 16, 0, 0]
    equivalent_l = [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268]

    def setUp(self):
        self.case = mixed.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    @contextmanager
    def producer(self, *, geometry=lambda s: s, report=lambda b: b, node=False, wire_fn=lambda d, g: {}):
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
            return wire_fn(design, observed)

        with patch.object(case, "generator", side_effect=generator), patch.object(
                grid, "route", wraps=grid.route) as route, patch.object(
                emit, "materialize_with_pages", wraps=emit.materialize_with_pages) as materialize:
            yield wire, called, effects, route, materialize

    def rejected(self, stage, message, *, deferred=False, setup=lambda case: None, **inputs):
        case = self.case
        case.set_case(rename=deferred)
        setup(case)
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

    def capture_export(self):
        case = self.case
        originals = []

        def export(args):
            board, = args.project.rglob("*.epcb2")
            left, right = args.project.rglob("*.esch2")
            source = {p.relative_to(args.project).as_posix(): p.read_bytes()
                      for p in (board, left, right)}
            poured = []
            for row in source[board.relative_to(args.project).as_posix()].splitlines():
                head, _, data = row.partition(b"||")
                if json.loads(head)["type"] == "POURED":
                    poured.append(json.loads(data.removesuffix(b"|")))
            record, = poured
            fill, = record["pourFill"]
            self.assertEqual(fill["path"], [self.saved_r])
            originals.append(source)
            return case.export(args)

        return originals, export

    def delivered_join(self, **options):
        originals, export = self.capture_export()
        result = self.case.run_join(export=export, **options)
        source, = originals
        root = self.case.out / "project"
        self.assertEqual({name: (root / name).read_bytes() for name in source}, source)
        receipt = (self.case.out / "nets.json").read_bytes()
        self.assertEqual(receipt, self.case.original_receipt)
        self.assertEqual(json.loads(receipt)["value"]["groundGeometry"]["fills"][0]["path"], self.saved_r)
        sch, pcb, sealed = nets.decode(receipt)
        self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
        self.assertEqual(sealed["fingerprint"], project.digest(project.snapshot(root)))
        return result


class GeneratorGateTests(GeneratorGateFixture):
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
            case.set_case(rename=deferred, exact_reopen=True)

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
                result = self.delivered_join(escape=None, wire=wire, defer_ground=deferred)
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

    @unittest.skipUnless(NODE, "需要 Node 验证实际原生脚本的创建和保存")
    def test_geometry_equivalent_but_different_reopened_path_never_seals_or_delivers(self):
        case = self.case
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                # The saved and reopened producers retain their independent R/L literals.
                case.set_case(rename=deferred)
                originals, export = self.capture_export()
                with (self.producer(node=True) as (wire, called, effects, route, materialize),
                      patch.object(case, "client", wraps=case.client) as client,
                      patch.object(case, "independent_ground") as physical,
                      patch.object(nets, "seal", wraps=nets.seal) as seal):
                    with self.assertRaises(ValueError) as stopped:
                        case.run_join(escape=None, wire=wire, export=export, defer_ground=deferred)
                self.assertEqual(str(stopped.exception),
                                 "导出覆盖 UNKNOWN：value.groundGeometry：raw.fills[0].path：saved/reopened values differ")
                self.assertEqual(called, ["geometry", "wire", "plan", "report", "pour"])
                self.assertEqual(effects, ["create", "save"])
                route.assert_called_once()
                materialize.assert_called_once()
                self.assertEqual(client.call_count, 2)
                self.assertEqual(len(originals), 1)
                self.assertEqual(json.loads(case.producer_payload)["value"]["groundGeometry"]["fills"][0]["path"],
                                 self.equivalent_l)
                physical.assert_not_called()
                seal.assert_not_called()
                self.assertIsNone(case.original_receipt)
                self.assertFalse(case.final.exists())
                self.assertEqual(list(case.out.iterdir()), [])


def record_report(raw, *, amend=lambda report: None, warnings=False):
    """A synthetic report in the independently reported RC record-emitter structure."""
    value = json.loads(raw)
    value["validate"] = {"errors": [], "warnings": ["保留格式提示"] if warnings else []}
    value["erc"] = {"errors": [], "warnings": [{"id": "noConnect", "message": "未连接的提示"}] if warnings else []}
    value["drc"] = {"errors": 0, "warnings": int(warnings),
                    "findings": [{"code": "clearanceNote", "level": "warn", "message": "净距提示"}] if warnings else []}
    value["lint"] = {"errors": 0, "warnings": 0, "findings": []}
    value["netcheck"] = {"match": True, "issues": []}
    value["audit"] = {"ok": True, "netcheck": {"match": True, "issues": []}, "diff": {"ok": True},
                      "missingPins": [], "pinTwice": {"spec": [], "built": []}, "ncViolations": []}
    value["schDrc"] = {"passed": True, "counts": {"fatalError": 0, "error": 0, "warning": 1}}
    value["intent"] = {"errors": [], "suggestions": ["无需修改决策"]}
    amend(value)
    return json.dumps(value, ensure_ascii=False).encode()


def geometry_change(raw, amend):
    data = json.loads(raw)
    amend(data)
    return json.dumps(data, ensure_ascii=False)


def add_schematic(data):
    data["units"]["schematic"] = "sheet units"
    data["parts"] = [
        {"ref": "R1", "pins": [{"num": "01", "net": None, "at": [-20, 0]},
                              {"num": "1", "net": "GND", "at": [20, 0], "sheetAt": [400, 540]}]},
        {"ref": "C1", "pins": [{"num": "1", "net": "RTN", "at": [5, 10], "sheetAt": None}]},
    ]


class GeneratorGateR2Tests(GeneratorGateFixture):
    def test_record_emitter_report_warnings_are_preserved_in_both_mixed_consumers(self):
        for deferred in (False, True):
            case = self.case
            case.set_case(rename=deferred, exact_reopen=True)
            with self.subTest(deferred=deferred), self.producer(
                    geometry=lambda raw: geometry_change(raw, add_schematic),
                    report=lambda raw: record_report(raw, warnings=True), node=bool(NODE)) as proof:
                wire, called, effects, route, materialize = proof

                def observe(design, geometry):
                    self.assertEqual(geometry["units"], {"pcb": "mil", "schematic": "sheet units"})
                    self.assertIsNone(geometry["parts"][0]["pins"][0]["net"])
                    self.assertNotIn("sheetAt", geometry["parts"][0]["pins"][0])
                    self.assertIsNone(geometry["parts"][1]["pins"][0]["sheetAt"])
                    return wire(design, geometry)

                result = self.delivered_join(escape=None, wire=observe, defer_ground=deferred)
                if deferred:
                    self.assertFalse(case.final.exists())
                    self.assertEqual(result.report["status"], "UNKNOWN")
                    pinned, receipt = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                    result = result.complete(metrology=pinned, ground_evidence=receipt)
                route.assert_called_once()
                materialize.assert_called_once()
            self.assertEqual(called, ["geometry", "wire", "plan", "report", "pour"])
            self.assertEqual(effects, ["create", "save"])
            self.assertEqual(result["before_pour"], [{"code": "clearanceNote", "level": "warn", "message": "净距提示"}])
            self.assertEqual(result["validation_warnings"], ["保留格式提示"])
            self.assertEqual(result["erc_warnings"], [{"id": "noConnect", "message": "未连接的提示"}])
            case.tables()
            self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                             {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_native_valid_failures_and_inconsistent_counts_are_not_interchangeable(self):
        for change, path in (
                (lambda r: r["validate"].update(errors=["bad record"]), "validate.errors"),
                (lambda r: r["erc"].update(errors=[{"id": "actualEr"}]), "erc.errors"),
                (lambda r: r["drc"].update(errors=1, findings=[{"level": "error", "code": "short"}]), "drc.errors"),
                (lambda r: r["lint"].update(errors=1, findings=[{"level": "error", "code": "spacing"}]), "lint.errors"),
                (lambda r: r.update(schDrc={"passed": False, "counts": {"fatalError": 1}}), "schDrc.passed"),
                (lambda r: r.update(intent={"errors": [{"code": "undriven"}]}), "intent.errors")):
            with self.subTest(path=path):
                self.rejected("report", rf"静态规则检查失败：{path}",
                              report=lambda raw: record_report(raw, amend=change), deferred=True)
        for i, (change, path) in enumerate((
                (lambda r: r["drc"].update(findings=[{"level": "error", "code": "short"}]), r"drc\.errors"),
                (lambda r: r["drc"].update(warnings=1), r"drc\.errors"),
                (lambda r: r["lint"].update(errors=1), r"lint\.errors"),
                (lambda r: r["lint"].update(findings=[{"level": "warn", "code": "hint"}]), r"lint\.errors"),
                (lambda r: r["lint"].update(findings=[{"level": "warning"}]), r"lint\.findings"),
                (lambda r: r["lint"].update(warnings=True), r"lint\.warnings"),
                (lambda r: r["drc"].update(warnings=0.0), r"drc\.warnings"),
                (lambda r: r["validate"].update(errors=0), r"validate\.errors"),
                (lambda r: r["erc"].update(errors=0), r"erc\.errors"),
                (lambda r: r["drc"].update(warnings=[]), r"drc\.warnings"),
                (lambda r: r["validate"].update(errors=[None]), r"validate\.errors"),
                (lambda r: r["erc"].update(errors=["not a diagnostic record"]), r"erc\.errors"),
        )):
            with self.subTest(path=path, item=i):
                self.rejected("report", rf"report 证据 UNKNOWN：.*{path}",
                              report=lambda raw: record_report(raw, amend=change), deferred=bool(i % 2))

    def test_nested_checks_are_consistent_or_block_before_native_effects(self):
        for i, (change, path) in enumerate((
                (lambda r: r["netcheck"].update(issues=[{"code": "missing"}]), r"netcheck\.match"),
                (lambda r: r["netcheck"].update(match=False), r"netcheck\.match"),
                (lambda r: r["audit"]["netcheck"].update(issues=[{"code": "missing"}]), r"audit\.netcheck"),
                (lambda r: r["audit"]["netcheck"].update(match=False, issues=["missing"]), r"audit\.netcheck"),
                (lambda r: r["audit"]["diff"].update(ok=False), r"audit\.diff\.ok"),
                (lambda r: r["audit"].update(missingPins=[["R1", "01"]]), r"audit\.missingPins"),
                (lambda r: r["audit"]["pinTwice"].update(spec=["R1"]), r"audit\.pinTwice\.spec"),
                (lambda r: r["audit"]["pinTwice"].update(built=["R1"]), r"audit\.pinTwice\.built"),
                (lambda r: r["audit"].update(ncViolations=[{"code": "not-nc"}]), r"audit\.ncViolations"),
                (lambda r: r["audit"].update(ncViolations=False), r"audit\.ncViolations"),
                (lambda r: r["schDrc"]["counts"].update(error=2), r"schDrc\.passed"),
                (lambda r: r["schDrc"]["counts"].update(fatalError=True), r"schDrc\.counts\.fatalError"),
                (lambda r: r["schDrc"].update(passed="true"), r"schDrc\.passed"),
                (lambda r: r["intent"].update(errors=False), r"intent\.errors"),
                (lambda r: r.update(intent={}), r"intent\.errors"),
                (lambda r: r.update(schDrc={}), r"schDrc"),
        )):
            with self.subTest(path=path, item=i):
                self.rejected("report", rf"report 证据 UNKNOWN：.*{path}",
                              report=lambda raw: record_report(raw, amend=change), deferred=bool(i % 2))
        self.rejected("report", r"静态规则检查失败：audit\.ok",
                      report=lambda raw: record_report(raw, amend=lambda r: r["audit"].update(
                          ok=False, diff={"ok": False})))
        self.rejected("report", r"静态规则检查失败：netcheck\.match",
                      report=lambda raw: record_report(raw, amend=lambda r: r.update(
                          netcheck={"match": False, "issues": [{"code": "missing"}]},
                          audit={"ok": True})))
        self.rejected("report", r"report 证据 UNKNOWN：drc\.errors / findings",
                      report=alter("drc", "findings", [{"level": "error", "code": "also wrong in legacy"}]))

    def test_geometry_projection_is_checked_before_wire(self):
        for i, (change, path) in enumerate((
                (lambda g: g.update(units=[]), r"units"),
                (lambda g: g["units"].update(pcb="mm"), r"units\.pcb"),
                (lambda g: g["units"].update(schematic="mil"), r"units\.schematic"),
                (lambda g: g.update(parts={}), r"parts"),
                (lambda g: g["parts"][0].update(pins=None), r"parts\[0\]\.pins"),
                (lambda g: g["parts"][0]["pins"][0].update(at=[True, 0]), r"parts\[0\]\.pins\[0\]\.at"),
                (lambda g: g["parts"][0]["pins"][0].update(at=[0]), r"parts\[0\]\.pins\[0\]\.at"),
                (lambda g: g["parts"][0]["pins"][1].update(sheetAt=[1, "2"]), r"parts\[0\]\.pins\[1\]\.sheetAt"),
                (lambda g: g["parts"][0]["pins"][0].update(net=False), r"parts\[0\]\.pins\[0\]\.net"),
                (lambda g: g.update(footprints=None), r"footprints"),
                (lambda g: g["footprints"][0].update(pads={}), r"footprints\[0\]\.pads"),
                (lambda g: g["footprints"][0]["pads"][0].update(at=[False, 1]), r"\.at"),
                (lambda g: g["footprints"][0]["pads"][0].update(boardAt=["360", 160]), r"\.boardAt"),
                (lambda g: g["footprints"][0]["pads"][0].update(width=False), r"\.width"),
                (lambda g: g["footprints"][0]["pads"][0].update(height="30"), r"\.height"),
                (lambda g: g["footprints"][0]["pads"][0].update(layer="2"), r"\.layer"),
        )):
            def change_raw(raw):
                def amend(g):
                    add_schematic(g)
                    change(g)
                return geometry_change(raw, amend)

            with self.subTest(path=path, item=i):
                self.rejected("geometry", rf"geometry 证据 UNKNOWN：.*{path}",
                              geometry=change_raw, deferred=bool(i % 2))

    def test_double_side_independent_native_membership_is_checked_before_wire(self):
        def local_only(pad):
            pad["at"] = [0, 0]
            del pad["boardAt"]

        for i, (edit, diagnostic) in enumerate((
                (local_only, r"\.boardAt"),
                (lambda pad: pad.update(at=[0, 0], boardAt=None), r"\.boardAt"),
                (lambda pad: pad.update(layer=1 if pad["layer"] == 2 else 2), "实际层"),
                (lambda pad: pad.update(num="SENSITIVE_RAW_MARKER"), "焊盘脚号"))):
            def amend(g):
                edit(g["footprints"][0]["pads"][0])
            with self.subTest(item=i):
                self.rejected("geometry", rf"geometry 证据 UNKNOWN：.*{diagnostic}",
                              geometry=lambda raw: geometry_change(raw, amend), deferred=bool(i % 2))
        self.rejected("geometry", "geometry 证据 UNKNOWN：.*稳定身份", deferred=True,
                      geometry=lambda raw: geometry_change(raw, lambda g: g["footprints"][0].update(
                          native_id="SENSITIVE_RAW_MARKER")))

    def test_ordinary_local_coordinates_can_reach_wire_without_claiming_world_placement(self):
        case = single.BuildBindingTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        original = case.generator
        compact = {"units": {"pcb": "mil", "schematic": "sheet units"}, "parts": [
            {"ref": "R1", "pins": [{"num": "01", "net": None, "at": [-10, 0]}]}],
            "footprints": [{"ref": "R1", "pads": [{"num": "01", "net": None, "at": [0, 0],
                                                    "width": 25, "height": 20, "layer": 1}]}]}

        class ReachedWire(ValueError):
            pass

        def generator(cmd):
            return emit.encode(compact) if "--geometry" in cmd else original(cmd)

        def wire(design, observed):
            self.assertEqual(observed, compact)
            self.assertNotIn("boardAt", observed["footprints"][0]["pads"][0])
            raise ReachedWire("ordinary wire accepted the local-only shape")

        with patch.object(case, "generator", side_effect=generator):
            with self.assertRaises(ReachedWire):
                case.build(legacy=True, wire=wire)
        self.assertFalse(case.final.exists())
        self.assertFalse((case.out/"project").exists())


class GeneratorGateR3Tests(GeneratorGateFixture):
    @staticmethod
    def declare(case, *, explicit=True):
        case.design["sch"] = {
            "place": {case.ref[uid]: [200 + 100*i, 200, 0] for i, uid in enumerate(mixed.UIDS)},
            "wires": [], "ports": [], "flags": []}
        if explicit:
            for plan in case.plan.pages:
                for b in plan.bindings:
                    case.circuit["parts"][b.ref]["sheet"] = plan.sheet

    def placed(self, raw, *, alter=lambda data: None, explicit=True, units=False):
        case = self.case
        sheet_of = {b.ref: page.sheet for page in case.plan.pages for b in page.bindings}

        def amend(geometry):
            geometry["units"]["schematic"] = "sheet units"
            parts = []
            for i, (uid, pins) in enumerate(zip(mixed.UIDS, mixed.PINS)):
                row = {"ref": case.ref[uid], "pins": [
                    {"num": num, "at": [-20, 10*j], "sheetAt": [180 + 100*i, 200 + 10*j], "net": net}
                    for j, (num, net) in enumerate(pins.items())]}
                if explicit:
                    row["sheet"] = sheet_of[row["ref"]]
                parts.append(row)
            if units:
                # One device has independent "01", "1", "2" pins. Split
                # it into two disjoint units instead of deriving a new ref.
                base = parts[2]
                pin_rows = base["pins"]
                base["pins"] = pin_rows[::2]
                parts.append(base | {"pins": pin_rows[1::2]})
                parts.reverse()
            geometry["parts"] = parts
            alter(geometry)

        return geometry_change(raw, amend)

    def test_actual_control_wire_consumes_exact_page_and_pin_inventory_in_both_paths(self):
        for deferred in (False, True):
            case = self.case
            case.set_case(rename=deferred, exact_reopen=True)
            self.declare(case)
            with self.subTest(deferred=deferred), self.producer(
                    geometry=lambda raw: self.placed(raw, units=deferred),
                    report=lambda raw: record_report(raw), node=bool(NODE), wire_fn=control.wire) as proof:
                wire, called, effects, route, materialize = proof
                result = self.delivered_join(escape=None, wire=wire, defer_ground=deferred)
                if deferred:
                    self.assertFalse(case.final.exists())
                    original, receipt = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                    result.complete(metrology=original, ground_evidence=receipt)
                route.assert_called_once()
                materialize.assert_called_once()
            self.assertEqual(called, ["geometry", "wire", "plan", "report", "pour"])
            self.assertEqual(effects, ["create", "save"])
            wires = case.result()["sch"]["wires"]
            expected = {}
            for i, (uid, pins) in enumerate(zip(mixed.UIDS, mixed.PINS)):
                sheet = case.circuit["parts"][case.ref[uid]]["sheet"]
                expected.update({(sheet, 180 + 100*i, 200 + 10*j): net
                                 for j, net in enumerate(pins.values())})
            self.assertEqual(len(wires), len(expected))
            self.assertEqual({(r["sheet"], *r["points"][0]): r["net"] for r in wires}, expected)
            case.tables()
            self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                             {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_malformed_or_conflicting_placed_parts_do_not_reach_actual_control_wire(self):
        def replace_first_pin(g):
            items = g["parts"][2]["pins"]
            # Without a network observation, only the exact endpoint
            # inventory can detect the substitution.
            items[0].pop("net")
            items[0]["num"] = items[1]["num"]

        for i, (change, path) in enumerate((
                (lambda g: g.pop("parts"), r"parts"),
                (lambda g: g["parts"].pop(), r"parts\.pins"),
                (lambda g: g["parts"][0].pop("ref"), r"\.ref"),
                (lambda g: g["parts"][0].update(ref="SENSITIVE_RAW_MARKER"), r"\.ref"),
                (lambda g: g["parts"][0].update(sheet={"raw": 1}), r"\.sheet"),
                (lambda g: g["parts"][0].update(sheet=True), r"\.sheet"),
                (lambda g: g["parts"][0].pop("sheet"), r"\.sheet"),
                (lambda g: g["parts"][0].update(sheet="edge"), r"\.sheet"),
                (replace_first_pin, r"\.num"),
                (lambda g: g["parts"][2]["pins"][0].pop("num"), r"\.num"),
                (lambda g: g["parts"][2]["pins"][0].update(num=1), r"\.num"),
                (lambda g: g["parts"][2]["pins"][0].update(num="SENSITIVE_RAW_MARKER"), r"\.num"),
                (lambda g: g["parts"][2]["pins"].pop(), r"parts\.pins"),
                (lambda g: g["parts"][2]["pins"][0].update(net="wrong"), r"\.net"),
                (lambda g: g["parts"][2]["pins"][0].pop("sheetAt"), r"\.sheetAt"),
                (lambda g: g["parts"][2]["pins"][0].update(sheetAt=None), r"\.sheetAt"),
                (lambda g: g["parts"][2]["pins"][0].update(sheetAt=[80, True]), r"\.sheetAt"),
                (lambda g: g["parts"].append(g["parts"][0]), r"\.num"),
        )):
            with self.subTest(case=i):
                self.rejected("geometry", rf"geometry 证据 UNKNOWN：.*{path}", deferred=bool(i % 2),
                              setup=self.declare, geometry=lambda raw: self.placed(raw, alter=change),
                              wire_fn=control.wire)

    def test_implicit_sheet_is_optional_for_a_consumer_without_a_page_claim(self):
        case = self.case
        case.set_case(exact_reopen=True)
        self.declare(case, explicit=False)

        def wire(design, geometry):
            self.assertTrue(all("sheet" not in row for row in geometry["parts"]))
            self.assertTrue(all("sheetAt" in pin for row in geometry["parts"] for pin in row["pins"]))
            return {}

        with self.producer(geometry=lambda raw: self.placed(raw, explicit=False), wire_fn=wire) as proof:
            self.assertEqual(self.delivered_join(escape=None, wire=proof[0])["ground_geometry"]["status"], "PASS")
        self.assertTrue(case.final.exists())

    @staticmethod
    def sch_report(raw, counts, sample, *, passed=True, total=None):
        def amend(record):
            record["schDrc"] = {"passed": passed, "counts": counts, "violations": sample,
                                "total": sum(counts.values()) if total is None else total}
        return record_report(raw, amend=amend)

    def test_schematic_drc_rejects_masked_samples_and_keeps_unseen_real_failure(self):
        warns = [{"type": "warn", "id": i} for i in range(80)]
        clear = {"fatalError": 0, "error": 0, "warn": 1}
        for i, (counts, sample, total, pattern) in enumerate((
                (clear, [{"type": "error"}], None, r"schDrc\.passed / violations"),
                (clear, [{"type": "fatalError"}], None, r"schDrc\.passed / violations"),
                (clear, [{"type": "warn"}, {"type": "warn"}], None, r"schDrc\.violations / total"),
                (clear, [], None, r"schDrc\.violations / total"),
                (clear | {"warn": 81}, warns[:-1], None, r"schDrc\.violations / total"),
                (clear, [{"type": "warn"}], 2, r"schDrc\.total / counts"),
                (clear, [{"type": False}], None, r"schDrc\.violations\[0\]\.type"),
                (clear, [{"type": "other"}], None, r"schDrc\.violations\[0\]\.type"),
                (clear | {"warn": 81}, [*warns, {"type": "warn"}], None, r"schDrc\.violations / total"),
        )):
            with self.subTest(index=i):
                self.rejected("report", rf"report 证据 UNKNOWN：{pattern}", deferred=bool(i % 2),
                              report=lambda raw: self.sch_report(raw, counts, sample, total=total))
        self.rejected("report", r"静态规则检查失败：schDrc\.passed", deferred=True,
                      report=lambda raw: self.sch_report(raw, clear | {"warn": 80, "fatalError": 1},
                                                         warns, passed=False))
        self.rejected("report", r"report 证据 UNKNOWN：schDrc\.passed / counts",
                      report=lambda raw: self.sch_report(raw, clear, [{"type": "warn"}], passed=False))

    @staticmethod
    def lint_children():
        a = {"level": "warn", "sheet": "core", "code": "note"}
        b = {"level": "warn", "sheet": "edge", "code": "note"}
        return [{"sheet": "core", "findings": [a, dict(a)], "errors": 0, "warnings": 2},
                {"sheet": "edge", "findings": [b], "errors": 0, "warnings": 1}]

    def test_sample_truncation_and_ordered_lint_members_preserve_valid_warnings(self):
        case = self.case
        for deferred in (False, True):
            case.set_case(rename=deferred, exact_reopen=True)

            def report(raw):
                def amend(r):
                    r["schDrc"] = {"passed": True, "counts": {"fatalError": 0, "error": 0, "warn": 81},
                                   "total": 81, "violations": [{"type": "warn", "id": i} for i in range(80)]}
                    child = self.lint_children()
                    if deferred:
                        # Unlabeled children are supported; warning multiplicity remains.
                        for sheet in child:
                            del sheet["sheet"]
                            for row in sheet["findings"]:
                                del row["sheet"]
                    r["lint"] = {"sheets": child, "findings": [item for sheet in child for item in sheet["findings"]],
                                 "errors": 0, "warnings": 3}
                return record_report(raw, amend=amend)

            with self.subTest(deferred=deferred), self.producer(report=report) as proof:
                result = self.delivered_join(escape=None, wire=proof[0], defer_ground=deferred)
                if deferred:
                    self.assertFalse(case.final.exists())
                    m, receipt = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                    result = result.complete(metrology=m, ground_evidence=receipt)
                self.assertEqual(proof[2], ["create", "save"])
            self.assertEqual(len(result["before_pour"]), 3)
            self.assertEqual(result["before_pour"][0], result["before_pour"][1])
            self.assertTrue(case.final.exists())

    def test_lint_children_cannot_replace_global_members_multiplicity_order_or_level(self):
        def raw_report(raw, change):
            def amend(r):
                child = self.lint_children()
                r["lint"] = {"sheets": child,
                             "findings": [dict(item) for sheet in child for item in sheet["findings"]],
                             "errors": 0, "warnings": 3}
                change(r["lint"])
            return record_report(raw, amend=amend)

        for i, (change, pattern) in enumerate((
                (lambda r: r.update(sheets={}), r"lint\.sheets"),
                (lambda r: r["sheets"][1].update(findings=False), r"lint\.sheets\[1\]\.findings"),
                (lambda r: r["sheets"][0]["findings"][0].update(level=False), r"lint\.sheets\[0\].*level"),
                (lambda r: r["sheets"][0]["findings"][0].update(level="error"), r"lint\.sheets\[0\].*(errors|warnings)"),
                (lambda r: r["sheets"][1]["findings"][0].update(sheet="core"), r"lint\.sheets\[1\].*sheet"),
                (lambda r: r["sheets"][1].update(warnings=0), r"lint\.sheets\[1\]\.warnings"),
                (lambda r: r["findings"].reverse(), r"lint\.findings / sheets\.findings"),
                (lambda r: r["findings"].pop(0), r"lint\.findings / sheets\.findings"),
                (lambda r: r["findings"][2].update(code="different"), r"lint\.findings / sheets\.findings"),
                (lambda r: r.update(errors=1), r"lint\.errors / warnings / findings"),
        )):
            with self.subTest(index=i):
                self.rejected("report", rf"report 证据 UNKNOWN：{pattern}", deferred=bool(i % 2),
                              report=lambda raw: raw_report(raw, change))


# An independent executable Node analogue for the documented producer math;
# never loads the local build.js or the real editor.
_TIP_ORACLE = r"""
const rows = JSON.parse(process.argv[1]);
const quadrants = new Map([
  [0, (x,y) => [x,y]], [90, (x,y) => [-y,x]], [180, (x,y) => [-x,-y]], [270, (x,y) => [y,-x]]
]);
const result = rows.map(([[ox,oy,angle],[x,y]]) => {
  let q = angle % 360;
  if (q < 0) q += 360;
  let delta;
  if (quadrants.has(q)) delta = quadrants.get(q)(x,y);
  else {
    const a = angle * Math.PI / 180;
    const c = Math.cos(a), s = Math.sin(a);
    delta = [x*c-y*s, x*s+y*c];
  }
  return [ox+delta[0], oy+delta[1]].map(v => Math.round(v*1000)/1000);
});
console.log(JSON.stringify(result));
"""


class GeneratorGateR4Tests(GeneratorGateFixture):
    @staticmethod
    def declare(case, *, explicit=True):
        GeneratorGateR3Tests.declare(case, explicit=explicit)

    def placed(self, raw, *, explicit=True, alter=lambda _: None):
        return GeneratorGateR3Tests.placed(self, raw, explicit=explicit, alter=alter)

    def test_r3_six_physical_wiring_substitutions_have_zero_callbacks_and_outputs(self):
        for mode in ("null", "omission", "world-only", "group-shift", "nearby-tick"):
            for deferred in (False, True):
                def alter(g):
                    row = g["parts"][2]
                    a, b, *_ = row["pins"]
                    if mode in ("null", "omission"):
                        a["num"], b["num"] = b["num"], a["num"]
                        for pin in (a, b):
                            if mode == "null":
                                pin["net"] = None
                            else:
                                pin.pop("net")
                    elif mode == "world-only":
                        a["sheetAt"], b["sheetAt"] = b["sheetAt"], a["sheetAt"]
                    elif mode == "group-shift":
                        # Self-asserted observed place is not the origin.
                        row["place"] = [402, 200, 0]
                        for pin in row["pins"]:
                            pin["sheetAt"][0] += 2
                    else:
                        a["sheetAt"][0] += 0.001

                with self.subTest(mode=mode, deferred=deferred):
                    path = "net" if mode in ("null", "omission") else "sheetAt"
                    self.rejected("geometry", rf"geometry 证据 UNKNOWN：.*\.{path}", deferred=deferred,
                                  setup=self.declare, geometry=lambda raw: self.placed(raw, alter=alter),
                                  wire_fn=control.wire)

    def test_connected_placed_pins_without_explicit_page_cannot_drop_net_evidence(self):
        for missing in (False, True):
            def alter(g):
                pin = g["parts"][2]["pins"][0]
                if missing:
                    del pin["net"]
                else:
                    pin["net"] = None

            with self.subTest(missing=missing):
                self.rejected("geometry", r"geometry 证据 UNKNOWN：.*\.net",
                              setup=lambda case: self.declare(case, explicit=False),
                              geometry=lambda raw: self.placed(raw, explicit=False, alter=alter))

    def test_invalid_independent_pose_and_overflow_are_unknown_before_wire(self):
        for pose, expected in (([400, 200, False], r"design\.sch\.place"),
                               ([1e306, 200, 0], r"\.sheetAt"),
                               ([400, 200], r"design\.sch\.place")):
            def setup(case):
                self.declare(case)
                case.design["sch"]["place"][case.ref["uid-b"]] = pose

            with self.subTest(pose=pose):
                self.rejected("geometry", rf"geometry 证据 UNKNOWN：.*{expected}", setup=setup,
                              geometry=self.placed, wire_fn=control.wire)

    def test_sparse_unconnected_inputs_do_not_require_a_network_name(self):
        case = single.BuildBindingTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.legacy_case(True)
        original = case.generator
        refs = list(case.circuit["parts"])
        case.design["sch"] = {"place": {ref: [0, 20*i, 0] for i, ref in enumerate(refs)}}
        case.design["sheets"] = 3
        rows = []
        for i, part in enumerate(case.design["parts"]):
            ref = part["id"]
            # Explicit independent NC is not an inferred pin exchange.
            part["pins"]["1"] = case.circuit["parts"][ref]["pins"]["1"] = None
            pin = {"num": "1", "at": [3, 5], "sheetAt": [3, 20*i + 5]}
            if i > 0:
                pin["net"] = None if i % 2 else ""
            rows.append({"ref": ref, "sheet": 3, "pins": [pin]})
        geometry = {"units": {"pcb": "mil", "schematic": "sheet units"}, "parts": rows, "footprints": []}

        class ReachedWire(ValueError):
            pass

        def wire(design, observed):
            self.assertEqual(observed, geometry)
            raise ReachedWire("disconnected pins reached the consumer without claiming routes")

        with patch.object(case, "generator", side_effect=lambda cmd: emit.encode(geometry)
                          if "--geometry" in cmd else original(cmd)):
            with self.assertRaises(ReachedWire):
                case.build(legacy=True, wire=wire)
        self.assertFalse(case.final.exists())
        self.assertFalse((case.out/"project").exists())

    @unittest.skipUnless(NODE, "需要实际 Node 作为独立舍入对照")
    def test_rounding_binary64_just_below_half_and_negative_ties_match_node(self):
        values = [0.49999999999999994, 0.5, 0.5000000000000001, 1.5, 2.5,
                  -0.49999999999999994, -0.5, -0.5000000000000001, -1.5, -2.5]
        expected = json.loads(probe.run([
            NODE, "-e", "console.log(JSON.stringify(JSON.parse(process.argv[1]).map(Math.round)))",
            json.dumps(values)]))
        self.assertEqual(expected, [0, 1, 1, 2, 3, 0, 0, -1, -1, -2])
        self.assertEqual([builder._js_round(x) for x in values], expected)

    @unittest.skipUnless(NODE, "需要实际 Node 作为独立坐标对照和合成铺铜边缘")
    def test_node_rotation_quantization_and_row_order_keep_exact_network_per_page_origin(self):
        for deferred in (False, True):
            case = self.case
            case.set_case(rename=deferred, exact_reopen=True)
            self.declare(case)
            poses = dict(zip((case.ref[uid] for uid in mixed.UIDS), (
                [0.0025, -0.0015, 0], [-60.25, -70.375, 33], [400, 200, 90], [1, 2, -90])))
            case.design["sch"]["place"].update(poses)
            known = {}

            def change(g):
                rows = []
                arguments = []
                for part in g["parts"]:
                    for pin in part["pins"]:
                        arguments.append((poses[part["ref"]], pin["at"]))
                        rows.append((part, pin))
                arguments[0] = poses[rows[0][0]["ref"]], [0, 0]
                rows[0][1]["at"] = [0, 0]
                points = json.loads(probe.run([NODE, "-e", _TIP_ORACLE, json.dumps(arguments)]))
                self.assertEqual(points[0], [0.003, -0.001])
                for (row, pin), endpoint in zip(rows, points, strict=True):
                    pin["sheetAt"] = endpoint
                    declared = case.circuit["parts"][row["ref"]]["pins"][pin["num"]]
                    known[row["sheet"], *endpoint] = declared
                # This metadata is not used as the origin or independently
                # promoted into the wire contract.
                g["parts"][2]["place"] = [9999, 9999, 270]
                g["parts"].reverse()
                for part in g["parts"]:
                    part["pins"].reverse()

            with self.subTest(deferred=deferred), self.producer(
                    geometry=lambda raw: self.placed(raw, alter=change), report=record_report,
                    wire_fn=control.wire, node=True) as (wire, called, effects, route, materialize):
                output = self.delivered_join(escape=None, wire=wire, defer_ground=deferred)
                if deferred:
                    self.assertFalse(case.final.exists())
                    measure, receipt = case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
                    output = output.complete(metrology=measure, ground_evidence=receipt)
                route.assert_called_once()
                materialize.assert_called_once()
            self.assertEqual(called, ["geometry", "wire", "plan", "report", "pour"])
            self.assertEqual(effects, ["create", "save"])
            wires = case.result()["sch"]["wires"]
            actual = {(row["sheet"], *row["points"][0]): row["net"] for row in wires}
            self.assertEqual(len(wires), len(known))
            self.assertEqual(actual, known)
            self.assertEqual([actual["edge", x, 180] for x in (400, 390, 380)], ["B", "A", "GND"])
            case.tables()
            self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                             {"assembly-bom.tsv", "assembly-positions.tsv"})
