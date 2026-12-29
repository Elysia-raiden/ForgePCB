"""Exercise the control saved-page callback through the existing offline builder."""
from argparse import Namespace
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from forgepcb import __main__ as cli
from forgepcb import builder, control, emit, nets, project
import test_build_join as edge
import test_generator_gate as gate
from test_sch_scope import PATHS, change, native, wire_records
import test_wire_scope as wire_scope


class A33ControlSavedPagesTests(unittest.TestCase):
    def fixture(self):
        suite = wire_scope.WireScopeTests()
        suite.setUp()
        self.addCleanup(suite.doCleanups)
        return suite

    def test_public_control_selects_new_validation_without_reusing_legacy_callback(self):
        suite = self.fixture()
        args = Namespace(source=wire_scope._CONTROL/"board.json", library=wire_scope._CONTROL/"stm32g030f6p6.json",
                         layout=wire_scope._CONTROL/"layout.json", firmware=wire_scope._CONTROL/"firmware.json",
                         out=suite.case.root/"selected")
        with patch.object(builder, "build", side_effect=ValueError("stop before generation")) as call:
            with self.assertRaisesRegex(ValueError, "stop before generation"):
                control.build(args, None)
        call.assert_called_once()
        self.assertEqual(len(call.call_args.args), 8)
        self.assertIs(call.call_args.kwargs["validate_saved_pages"], control.validate_saved_pages)
        self.assertNotIn("validate_files", call.call_args.kwargs)
        self.assertIs(call.call_args.kwargs["require_wire_sheets"], True)
        self.assertEqual([p.name for p in args.out.iterdir()], ["circuit.json"])

    def session(self, suite, deferred, *, exact_reopen=False):
        case = suite.prepare(rename=deferred, numbered=True)
        if exact_reopen:
            case.reopened_ground = edge.reopened_ground(exact_path=True)
        case.plan = replace(case.plan, pages=tuple(replace(p, path=PATHS[p.sheet]) for p in case.plan.pages))
        for page in case.plan.pages:
            for part in page.bindings:
                case.circuit["parts"][part.ref]["sheet"] = page.sheet
        source_generator = case.generator

        def synthetic_saved_rows(command):
            outcome = source_generator(command)
            if "--report" not in command:
                return outcome
            raw = Path(command[command.index("--report") + 1]).parent / "raw"
            sch = json.loads(Path(command[command.index("--design") + 1]).read_bytes())["sch"]
            for sheet, name in PATHS.items():
                def augment(document, _docs):
                    for i, row in enumerate(w for w in sch["wires"] if w["sheet"] == sheet):
                        document.extend(wire_records(f"wire-{i}", row["net"], row["points"]))
                    marks = (m for kind in ("ports", "flags") for m in sch[kind] if m["sheet"] == sheet)
                    for i, marker in enumerate(marks):
                        key = f"mark-{i}"
                        x, y = marker["at"]
                        document.append(native("COMPONENT", key, dict(x=x, y=y, attrs={})))
                        document.append(native("ATTR", key+"-net", dict(parentId=key, key="Global Net Name",
                                                                        value=marker["net"])))
                change(raw / name, augment)
            return outcome

        return case, synthetic_saved_rows

    def saved_export_files(self, root):
        board, = root.rglob("*.epcb2")
        poured = []
        for line in board.read_bytes().splitlines():
            head, body = line.split(b"||", 1)
            if json.loads(head)["type"] == "POURED":
                poured.append(json.loads(body.removesuffix(b"|")))
        record, = poured
        fill, = record["pourFill"]
        self.assertEqual(fill["path"], [["R", 72, 268, 27, 16, 0, 0]])
        return {name: (root / name).read_bytes() for name in PATHS.values()}

    def run_build(self, case, wire, *, deferred, checker, legacy, export):
        args = Namespace(out=case.out, scripts=case.root, format_dir=case.root, node="unused")
        meter = case.admit_metrology() if not deferred else None
        with patch.object(builder, "run", case.generator), patch.object(cli, "run", case.client):
            return builder.build(args, export, case.circuit, case.design, edge.WIDTHS, edge.RULES, wire,
                lambda sch, pcb, _: nets.check(sch, pcb), legacy,
                emit_plan=case.plan, assembly_intent=case.intent, escape=None,
                two_sided_smd=True, ground_trust=meter, defer_ground=deferred,
                ground_evidence_reader=None if deferred else case.independent_ground,
                require_wire_sheets=True, validate_saved_pages=checker)

    @unittest.skipUnless(gate.NODE, "需要现有合成 API 上的 Node 保存复演")
    def test_real_builder_immediate_and_deferred_validate_exact_saved_landings(self):
        suite = self.fixture()
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case, generate = self.session(suite, deferred, exact_reopen=True)
                captures, written = [], []
                legacy = Mock(return_value={"existing_callback": "preserved"})

                def export(args):
                    written.append(self.saved_export_files(args.project))
                    return case.export(args)

                def checked(root, landings, circuit, geometry, *, native_sha256):
                    self.assertEqual(root.name, "project")
                    self.assertEqual(native_sha256, project.snapshot(root))
                    self.assertEqual(tuple(page.sheet for page in landings), (2, 1) if deferred else (1, 2))
                    for landing in landings:
                        declared = next(page for page in case.plan.pages if page.sheet == landing.sheet)
                        self.assertEqual((landing.path, landing.uuid, landing.bindings),
                                         (declared.path, Path(declared.path).stem, declared.bindings))
                        self.assertIs(type(landing), emit.PageLanding)
                    result = control.validate_saved_pages(root, landings, circuit, geometry,
                                                          native_sha256=native_sha256)
                    captures.append(result)
                    return result

                with patch.object(case, "generator", side_effect=generate):
                    with suite.producer(geometry=suite.geometry, report=gate.record_report,
                                        node=True, wire_fn=control.wire) as proof:
                        got = self.run_build(case, proof[0], deferred=deferred, checker=checked,
                                             legacy=legacy, export=export)
                        report = suite.finish(got, deferred)
                original_pages, = written
                delivered = case.out / "project"
                self.assertEqual(self.saved_export_files(delivered), original_pages)
                raw = (case.out / "nets.json").read_bytes()
                self.assertEqual(raw, case.original_receipt)
                self.assertEqual(json.loads(raw)["value"]["groundGeometry"]["fills"][0]["path"],
                                 ["R", 72, 268, 27, 16, 0, 0])
                sch, pcb, seal = nets.decode(raw)
                self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
                self.assertEqual(seal["fingerprint"], project.digest(project.snapshot(delivered)))
                ports = dict(status="PASS", ends=8, nets=3, sheets=2)
                self.assertEqual(captures, [{"ports": ports}])
                self.assertEqual(report["saved"]["ports"], ports)
                self.assertEqual(report["saved"]["existing_callback"], "preserved")
                self.assertNotIn("_saved_page_snapshot", report)
                self.assertEqual(len(legacy.call_args.args), 3)
                self.assertEqual(legacy.call_count, 1)
                self.assertEqual(proof[2], ["create", "save"])

    @unittest.skipUnless(gate.NODE, "需要现有合成 API 上的 Node 保存复演")
    def test_real_saved_landings_with_reopened_equivalent_polygon_refuse_seal(self):
        suite = self.fixture()
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case, generate = self.session(suite, deferred)
                captures, written = [], []

                def checked(root, landings, circuit, geometry, *, native_sha256):
                    self.assertEqual(project.snapshot(root), native_sha256)
                    result = control.validate_saved_pages(root, landings, circuit, geometry,
                                                          native_sha256=native_sha256)
                    captures.append(result)
                    return result

                def export(args):
                    written.append(self.saved_export_files(args.project))
                    return case.export(args)

                with (patch.object(case, "generator", side_effect=generate),
                      patch.object(case, "client", wraps=case.client) as client,
                      patch.object(case, "independent_ground") as physical,
                      patch.object(nets, "seal", wraps=nets.seal) as seal):
                    with suite.producer(geometry=suite.geometry, report=gate.record_report,
                                        node=True, wire_fn=control.wire) as proof:
                        with self.assertRaises(ValueError) as stopped:
                            self.run_build(case, proof[0], deferred=deferred, checker=checked,
                                           legacy=None, export=export)
                self.assertEqual(str(stopped.exception),
                                 "导出覆盖 UNKNOWN：value.groundGeometry：raw.fills[0].path：saved/reopened values differ")
                self.assertEqual(captures, [{"ports": dict(status="PASS", ends=8, nets=3, sheets=2)}])
                saved, = written
                self.assertEqual(set(saved), set(PATHS.values()))
                self.assertEqual(proof[2], ["create", "save"])
                self.assertEqual(client.call_count, 2)  # readiness and the actual synthetic reopen
                seal.assert_not_called()
                physical.assert_not_called()
                raw = json.loads(case.producer_payload)["value"]
                self.assertEqual(raw["groundGeometry"]["fills"][0]["path"],
                                 [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268])
                self.assertIsNone(case.original_receipt)
                self.assertIsNone(case.checkpoint)
                self.assertFalse(case.final.exists())
                self.assertEqual(list(case.out.iterdir()), [])

    @unittest.skipUnless(gate.NODE, "需要现有合成 API 上的 Node 保存复演")
    def test_real_saved_line_gap_and_post_check_change_never_reach_export(self):
        suite = self.fixture()
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case, generate = self.session(suite, deferred)
                export = Mock(wraps=case.export)
                if not deferred:
                    def interrupt(board):
                        def move_line(document, _):
                            row = next(b for h,b in document if h.get("id") == "wire-0-line")
                            row["endX"] += 3
                        change(board.parent / PATHS[2], move_line)
                    case.after_pour = interrupt

                def checked(root, landings, circuit, geometry, *, native_sha256):
                    report = control.validate_saved_pages(root, landings, circuit, geometry,
                                                          native_sha256=native_sha256)
                    if deferred:
                        saved_page = root / PATHS[2]
                        saved_page.write_bytes(saved_page.read_bytes() + b"\n")
                    return report

                reason = (r"保存原理图页核对后工程版本发生变化" if deferred else
                          r"第 2 页 .*错位的端口.*s-a\.esch2:\d+ wire-0-line")
                with patch.object(case, "generator", side_effect=generate):
                    with suite.producer(geometry=suite.geometry, report=gate.record_report,
                                        node=True, wire_fn=control.wire) as proof:
                        with self.assertRaisesRegex(ValueError, reason):
                            self.run_build(case, proof[0], deferred=deferred, checker=checked,
                                           legacy=None, export=export)
                export.assert_not_called()
                self.assertFalse(case.final.exists())
                self.assertFalse((case.out / "project").exists())
