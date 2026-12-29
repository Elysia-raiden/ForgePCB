"""Explicit page requirements at the actual builder and the control consumer."""
from argparse import Namespace
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import builder, control, fabrication, nets, project

if __package__:
    from . import test_build_join as mixed
    from . import test_generator_gate as gates
    from . import test_symbol_source as symbols
else:
    import test_build_join as mixed
    import test_generator_gate as gates
    import test_symbol_source as symbols


_OMITTED = object()
_CONTROL = Path(__file__).resolve().parents[1]/"examples"/"control"


class WireScopeTests(gates.GeneratorGateFixture):
    def prepare(self, *, rename=False, numbered=False):
        case = self.case
        case.set_case(rename=rename)
        gates.GeneratorGateR3Tests.declare(case, explicit=False)
        if numbered:
            case.plan = replace(case.plan, pages=tuple(replace(page, sheet=1 if page.sheet == "left" else 2)
                                                       for page in case.plan.pages))
        self.assertNotIn("sheets", case.design)
        self.assertNotIn("blocks", case.design)
        self.assertTrue(all("sheet" not in part for part in case.circuit["parts"].values()))
        return case

    def geometry(self, raw, *, sheet=True, split=False, alter=lambda g: None):
        return gates.GeneratorGateR3Tests.placed(self, raw, explicit=sheet, units=split, alter=alter)

    def use_exact_reopen(self):
        self.case.reopened_ground = mixed.reopened_ground(exact_path=True)

    def capture_native_export(self):
        case = self.case
        written = []

        def observe(args):
            board, = args.project.rglob("*.epcb2")
            pages = tuple(args.project.rglob("*.esch2"))
            self.assertEqual(len(pages), 2)
            actual = {path.relative_to(args.project).as_posix(): path.read_bytes() for path in (*pages, board)}
            poured = []
            for line in actual[board.relative_to(args.project).as_posix()].splitlines():
                head, body = line.split(b"||", 1)
                if json.loads(head)["type"] == "POURED":
                    poured.append(json.loads(body.removesuffix(b"|")))
            record, = poured
            fill, = record["pourFill"]
            self.assertEqual(fill["path"], [["R", 72, 268, 27, 16, 0, 0]], "written saved R path drifted")
            written.append(actual)
            return case.export(args)

        return written, observe

    def assert_delivered_export(self, written):
        case = self.case
        original, = written
        root = case.out / "project"
        self.assertEqual({name: (root / name).read_bytes() for name in original}, original)
        raw = (case.out / "nets.json").read_bytes()
        self.assertEqual(raw, case.original_receipt)
        self.assertEqual(json.loads(raw)["value"]["groundGeometry"]["fills"][0]["path"],
                         ["R", 72, 268, 27, 16, 0, 0])
        sch, pcb, seal = nets.decode(raw)
        self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
        self.assertEqual(seal["fingerprint"], project.digest(project.snapshot(root)))

    def assert_polygon_refused(self, build, written):
        case = self.case
        with (patch.object(case, "client", wraps=case.client) as client,
              patch.object(case, "independent_ground") as physical,
              patch.object(nets, "seal", wraps=nets.seal) as seal):
            with self.assertRaises(ValueError) as stopped:
                build()
        self.assertEqual(str(stopped.exception),
                         "导出覆盖 UNKNOWN：value.groundGeometry：raw.fills[0].path：saved/reopened values differ")
        self.assertEqual(client.call_count, 2)  # readiness plus the real synthetic reopen
        seal.assert_not_called()
        physical.assert_not_called()
        self.assertEqual(len(written), 1)  # captured from actual source bytes
        reopened = json.loads(case.producer_payload)["value"]["groundGeometry"]["fills"][0]["path"]
        self.assertEqual(reopened, [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268])
        self.assertIsNone(case.original_receipt)
        self.assertFalse(case.final.exists())
        self.assertEqual(list(case.out.iterdir()), [])

    def build(self, wire, *, deferred=False, required=_OMITTED, review=None, export=None):
        case = self.case
        args = Namespace(out=case.out, scripts=case.root, format_dir=case.root, node="unused")
        options = dict(verify_symbol_source=True, symbol_review=review) if review is not None else {}
        if required is not _OMITTED:
            options["require_wire_sheets"] = required
        meter = case.admit_metrology() if not deferred else None
        with patch.object(builder, "run", case.generator), patch.object(cli, "run", case.client):
            return builder.build(
                args, export or case.export, case.circuit, case.design, mixed.WIDTHS, mixed.RULES, wire,
                lambda sch, pcb, _: nets.check(sch, pcb), emit_plan=case.plan, assembly_intent=case.intent,
                escape=None, two_sided_smd=True, ground_trust=meter,
                ground_evidence_reader=None if deferred else case.independent_ground, defer_ground=deferred,
                **options)

    def reject(self, pattern, *, geometry=None, stage=("geometry",), deferred=False, required=True, review=None):
        with patch.object(self.case, "export", wraps=self.case.export) as export:
            with self.producer(geometry=self.geometry if geometry is None else geometry, report=gates.record_report,
                               node=bool(gates.NODE), wire_fn=control.wire) as proof:
                with self.assertRaisesRegex(ValueError, pattern) as stopped:
                    self.build(proof[0], deferred=deferred, required=required, review=review)
        export.assert_not_called()
        self.assertNotIn("SENSITIVE_RAW_MARKER", str(stopped.exception))
        self.assertEqual(tuple(proof[1]), stage)
        self.assertEqual(proof[2], [])
        proof[3].assert_not_called()
        proof[4].assert_not_called()
        self.assertEqual(list(self.case.out.iterdir()), [])

    def finish(self, got, deferred):
        if deferred:
            self.assertEqual(got.report["status"], "UNKNOWN")
            self.assertFalse(self.case.final.exists())
            evidence, receipt = self.case.late_ground(mixed.WORLD_RECTANGLES["fill_id"])
            got = got.complete(metrology=evidence, ground_evidence=receipt)
        self.assertTrue(self.case.final.is_file())
        return got

    @unittest.skipUnless(gates.NODE, "需要 Node 验证真实脚本触发计数")
    def test_same_missing_sheet_serves_compact_consumer_but_never_reaches_control(self):
        def raw(data):
            return self.geometry(data, sheet=False)

        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case = self.prepare(rename=deferred)
                self.use_exact_reopen()
                written, export = self.capture_native_export()

                def compact_wire(design, observed):
                    tips = [(part["ref"], pin["num"], pin["sheetAt"]) for part in observed["parts"]
                            for pin in part["pins"]]
                    self.assertEqual(len(tips), 8)
                    self.assertTrue(all("sheet" not in row for row in observed["parts"]))
                    return design["sch"]

                with self.producer(geometry=raw, report=gates.record_report, node=True, wire_fn=compact_wire) as proof:
                    report = self.finish(self.build(proof[0], deferred=deferred, export=export), deferred)
                self.assert_delivered_export(written)
                self.assertEqual(proof[1], ["geometry", "wire", "plan", "report", "pour"])
                self.assertEqual(proof[2], ["create", "save"])
                self.assertEqual(report["ground_geometry"]["status"], "PASS")
                self.assertNotIn("require_wire_sheets", case.result())

                self.prepare(rename=deferred)
                self.reject(r"geometry 证据 UNKNOWN：.*\.sheet 缺少逐页布线", geometry=raw, deferred=deferred)

    @unittest.skipUnless(gates.NODE, "需要 Node 验证真实脚本触发计数")
    def test_control_uses_valid_cross_page_rows_with_renumbering_and_split_units(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case = self.prepare(rename=deferred, numbered=deferred)
                self.use_exact_reopen()
                written, export = self.capture_native_export()
                independent = {b.ref: (p.sheet, b.uid) for p in case.plan.pages for b in p.bindings}

                def geometry(raw):
                    def extra(g):
                        for row in g["parts"]:
                            row["native_id"] = independent[row["ref"]][1]
                        # Observation commentary is not the independent policy.
                        g["require_wire_sheets"] = False
                    return self.geometry(raw, split=deferred, alter=extra)

                with self.producer(geometry=geometry, report=gates.record_report,
                                   node=True, wire_fn=control.wire) as proof:
                    self.finish(self.build(proof[0], deferred=deferred, required=True, export=export), deferred)
                self.assert_delivered_export(written)
                self.assertEqual(proof[1], ["geometry", "wire", "plan", "report", "pour"])
                self.assertEqual(proof[2], ["create", "save"])
                self.assertNotIn("require_wire_sheets", proof[3].call_args.kwargs)
                actual = case.result()
                self.assertNotIn("require_wire_sheets", actual)
                wires = actual["sch"]["wires"]
                expected = {(independent[case.ref[uid]][0], 180+100*i, 200+10*j): net
                            for i, (uid, pins) in enumerate(zip(mixed.UIDS, mixed.PINS, strict=True))
                            for j, net in enumerate(pins.values())}
                self.assertEqual(len(wires), len(expected))
                self.assertEqual({(row["sheet"], *row["points"][0]): row["net"] for row in wires}, expected)
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, actual)),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    @unittest.skipUnless(gates.NODE, "需要 Node 验证真实脚本触发计数")
    def test_valid_cross_page_wire_with_equivalent_reopened_polygon_refuses_seal(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                self.prepare(rename=deferred, numbered=True)
                written, export = self.capture_native_export()
                with self.producer(geometry=self.geometry, report=gates.record_report,
                                   node=True, wire_fn=control.wire) as proof:
                    self.assert_polygon_refused(
                        lambda: self.build(proof[0], deferred=deferred, required=True, export=export), written)
                self.assertEqual(proof[1], ["geometry", "wire", "plan", "report", "pour"])
                self.assertEqual(proof[2], ["create", "save"])

    def test_incomplete_independent_scope_and_bad_options_stop_before_geometry(self):
        for deferred in (False, True):
            for label in ("absent", "empty", "partial", "plan", "setting-source", "setting-sch"):
                with self.subTest(deferred=deferred, label=label):
                    case = self.prepare(rename=deferred)
                    pattern = r"design\.sch\.place 缺少.*独立放置"
                    if label == "absent":
                        del case.design["sch"]
                    elif label == "empty":
                        case.design["sch"]["place"] = {}
                    elif label == "partial":
                        case.design["sch"]["place"].pop(case.ref["uid-b"])
                    elif label == "plan":
                        case.plan = replace(case.plan, pages=case.plan.pages[:1])
                        pattern = "清单缺件"
                    else:
                        data = case.design["sch"] if label == "setting-sch" else case.design
                        data["require_wire_sheets"] = False
                        pattern = "只能通过独立构建参数"
                    self.reject(pattern, stage=(), deferred=deferred)
        for value in (0, 1, "true", None, {}, []):
            with self.subTest(nonbool=value):
                self.prepare()
                self.reject("逐页布线投影要求必须为布尔值", stage=(), required=value)

    def test_types_wrong_pages_missing_units_and_provided_uid_are_checked_per_row(self):
        for i, (label, change, reason) in enumerate((
                ("missing row", lambda g: g["parts"].pop(), r"parts\.pins 未齐套"),
                ("missing sheet", lambda g: g["parts"][0].pop("sheet"), r"\.sheet 缺少"),
                ("string instead of int", lambda g: g["parts"][0].update(sheet="1"), r"\.sheet 与独立计划页不符"),
                ("true instead of int", lambda g: g["parts"][0].update(sheet=True), r"\.sheet 必须是明确页标识"),
                ("false instead of int", lambda g: g["parts"][0].update(sheet=False), r"\.sheet 必须是明确页标识"),
                ("numeric not integer", lambda g: g["parts"][0].update(sheet=1.0), r"\.sheet 必须是明确页标识"),
                ("wrong actual", lambda g: g["parts"][0].update(sheet=2), r"\.sheet 与独立计划页不符"),
                ("swapped pages", lambda g: self.swap(g), r"\.sheet 与独立计划页不符"),
                ("one split unit missing sheet", lambda g: g["parts"][0].pop("sheet"), r"\.sheet 缺少"),
                ("one split unit wrong sheet", lambda g: g["parts"][0].update(sheet=1), r"\.sheet 与独立计划页不符"),
                ("wrong provided stable ID", lambda g: g["parts"][0].update(native_id="SENSITIVE_RAW_MARKER"),
                 r"\.native_id 与独立计划的稳定身份不符"),
                ("inconsistent second stable ID", lambda g: g["parts"][0].update(native_id="uid-01",
                                                                                  object_id="uid-d"),
                 r"\.object_id 与独立计划的稳定身份不符"),
        )):
            with self.subTest(label=label):
                self.prepare(rename=bool(i % 2), numbered=True)

                def raw(data):
                    return self.geometry(data, split="split unit" in label, alter=change)

                self.reject(reason, geometry=raw, deferred=bool(i % 2))

    @staticmethod
    def swap(g):
        a, b, *_ = g["parts"]
        a["sheet"], b["sheet"] = b["sheet"], a["sheet"]

    def test_false_keeps_existing_independent_page_declarations(self):
        for label in ("circuit", "sheets", "blocks"):
            for deferred in (False, True):
                with self.subTest(label=label, deferred=deferred):
                    case = self.prepare(rename=deferred)
                    if label == "circuit":
                        rows = {b.ref: page.sheet for page in case.plan.pages for b in page.bindings}
                        case.circuit["parts"][case.ref["uid-01"]]["sheet"] = rows[case.ref["uid-01"]]
                    else:
                        case.design[label] = 2 if label == "sheets" else []
                    self.reject(r"\.sheet 缺少", required=False, deferred=deferred,
                                geometry=lambda raw: self.geometry(raw, sheet=False))

    @unittest.skipUnless(gates.NODE, "需要 Node 验证组合路径的实际脚本")
    def test_wire_scope_and_symbol_source_can_both_pass_but_do_not_substitute(self):
        fixture = symbols.SymbolSourceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with symbols.same_symbol_footprints():
            for label in ("both-pass", "symbol-cannot-supply-sheet", "sheet-cannot-supply-contact"):
                with self.subTest(label=label):
                    self.case = case = fixture.prepare(rename=True)
                    for row in case.circuit["parts"].values():
                        del row["sheet"]  # only the independent Plan and the new opt-in set page demand
                    review = fixture.review()

                    def geometry(raw):
                        def amend(rows):
                            if label == "symbol-cannot-supply-sheet":
                                del rows[0]["sheet"]
                            elif label == "sheet-cannot-supply-contact":
                                fixture.swap(rows)
                        return fixture.geometry(raw, reorder=False, amend=amend)

                    if label == "both-pass":
                        self.use_exact_reopen()
                        written, export = self.capture_native_export()
                        with self.producer(geometry=geometry, report=gates.record_report,
                                           node=True, wire_fn=control.wire) as proof:
                            report = self.finish(self.build(proof[0], deferred=True, required=True,
                                                            review=review, export=export), True)
                        self.assert_delivered_export(written)
                        self.assertEqual(report["symbol_source"]["status"], "PASS")
                        self.assertEqual(proof[2], ["create", "save"])
                    else:
                        pattern = r"\.sheet 缺少" if label == "symbol-cannot-supply-sheet" else "符号来源 FAIL"
                        self.reject(pattern, geometry=geometry, deferred=True, review=review)

    def test_actual_control_build_call_requests_page_projection_without_cli_option(self):
        case = self.case
        args = Namespace(source=_CONTROL/"board.json", library=_CONTROL/"stm32g030f6p6.json",
                         layout=_CONTROL/"layout.json", firmware=_CONTROL/"firmware.json", out=case.root/"control")
        with patch.object(builder, "build", side_effect=ValueError("stop before any generation")) as entry:
            with self.assertRaisesRegex(ValueError, "stop before any generation"):
                control.build(args, None)
        entry.assert_called_once()
        self.assertIs(entry.call_args.args[6], control.wire)
        self.assertIs(entry.call_args.kwargs["require_wire_sheets"], True)
        indexed = entry.call_args.kwargs["emit_plan"].index(entry.call_args.args[2])
        self.assertEqual(indexed.keys(), entry.call_args.args[3]["sch"]["place"].keys())
        self.assertEqual([p.name for p in args.out.iterdir()], ["circuit.json"])
