"""Actual builder phases, through public synthetic generator/client boundaries."""
from contextlib import contextmanager
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from forgepcb import assembly_plan, build_routing, builder, emit, nets, pcb_preflight, project

if __package__:
    from . import test_build_join as join, test_pcb_preflight as native
else:
    import test_build_join as join
    import test_pcb_preflight as native


_UNSET = object()
_EXTRA_COPPER = ("FILL", "unknown-copper", dict(layerId=2, netName="B", fillStyle="SOLID",
                                               path=[60, 160, "L", 200, 160, 200, 60, 60, 60, 60, 160]))


class BuilderPCBPreflightTests(unittest.TestCase):
    def setUp(self):
        self.case = join.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    @contextmanager
    def pipeline(self, *, enabled=_UNSET, after_report=None, after_check=None, after_rename=None):
        case = self.case
        calls, checked = [], {}
        generate, export, run_builder = case.generator, case.export, builder.build
        real_copy, real_promote, real_check = (
            emit.shutil.copytree, builder._promote_preflight, pcb_preflight.preflight)

        def generator(command):
            if "--report" in command:
                out = generate(command)
                stage = Path(command[command.index("--report")+1]).parent/"raw"
                calls.append("generator-stage")
                if after_report:
                    after_report(stage)
                return out
            if "--file" in command and Path(command[command.index("--file")+1]).name == "ground-pour.js":
                path = Path(command[command.index("--dir")+1])
                self.assertEqual(path.name, "project")
                calls.append("external-create-save")
                if enabled is True:
                    snap = project.snapshot(path)
                    self.assertEqual({k: snap[k] for k in checked["preflight-render"]["sources"]},
                                     checked["preflight-render"]["sources"])
            return generate(command)

        def inspect(stage, *, outline):
            calls.append("check:" + stage.name)
            result = real_check(stage, outline=outline)
            checked[stage.name] = result
            if after_check:
                after_check(stage, result)
            return result

        def copytree(src, dest, *args, **kwargs):
            if Path(src).name == "raw":
                calls.append("copy:" + Path(dest).name)
            return real_copy(src, dest, *args, **kwargs)

        def promote(path, dest):
            real_promote(path, dest)
            calls.append("promote:" + dest.name)
            if after_rename:
                after_rename(dest)

        def observe_export(args):
            calls.append("reopen-export")
            return export(args)

        def invoke(*args, **kwargs):
            if enabled is not _UNSET:
                kwargs["verify_pcb_preflight"] = enabled
            return run_builder(*args, **kwargs)

        with patch.object(case, "generator", side_effect=generator), patch.object(
                case, "export", side_effect=observe_export), patch.object(
                builder, "build", side_effect=invoke), patch.object(
                pcb_preflight, "preflight", side_effect=inspect), patch.object(
                emit.shutil, "copytree", side_effect=copytree), patch.object(
                builder, "_promote_preflight", side_effect=promote):
            yield calls, checked

    def no_delivery(self):
        self.assertFalse((self.case.out/"project").exists())
        self.assertFalse((self.case.out/"nets.json").exists())
        self.assertFalse(self.case.final.exists())

    def assert_consumable(self, report):
        design = self.case.result()
        native_id = {part.ref: uid for uid, part in nets.decode(
            (self.case.out/"nets.json").read_bytes())[1].items()}
        plan = assembly_plan.resolve(design, native=native_id, fingerprint=report["fingerprint"])
        self.assertEqual({item["object_id"] for item in plan["items"] if item["included"]}, {"uid-01", "uid-b"})
        self.assertEqual(report["poses"]["status"], "PASS")
        self.assertEqual(report["saved_pads"], 8)
        self.assertEqual(report["ground_geometry"]["status"], "PASS")
        self.assertEqual(report["pcb_preflight"]["generated"]["status"], "SUPPORTED")
        self.assertEqual(report["pcb_preflight"]["materialized"]["status"], "SUPPORTED")
        self.assertIn("write_authority_and_manufacturing", report["pcb_preflight"]["materialized"]["unverified"])
        self.assertNotIn("pcb_preflight", design)

    def test_immediate_and_deferred_both_retain_reopen_world_and_assembly_checks(self):
        for defer in (False, True):
            with self.subTest(defer=defer):
                self.case.set_case(library_first=not defer, rename=defer, exact_reopen=True)
                with self.pipeline(enabled=True) as (calls, checked), patch.object(
                        build_routing, "verify_saved", wraps=build_routing.verify_saved) as saved_gate:
                    if defer:
                        pending, fill_id = self.case.prepare_late_fill()
                        self.assertEqual((pending.report["status"], pending.report["pcb_preflight"]),
                                         ("UNKNOWN", dict(generated=checked["raw"],
                                                          materialized=checked["preflight-render"])))
                        self.assertFalse(self.case.final.exists())
                        pending.report["pcb_preflight"]["generated"]["status"] = "PASS"
                        self.assertEqual(pending.report["pcb_preflight"]["generated"]["status"], "SUPPORTED")
                        before = project.snapshot(self.case.out/"project")
                        metrology, proof = self.case.late_ground(fill_id)
                        report = pending.complete(metrology=metrology, ground_evidence=proof)
                        self.assertEqual(project.snapshot(self.case.out/"project"), before)
                        self.assertEqual(report["pcb_preflight"], pending.report["pcb_preflight"])
                    else:
                        report = self.case.run_join(escape=None)
                self.assertEqual(calls, ["generator-stage", "check:raw", "copy:preflight-render",
                                         "check:preflight-render", "promote:project",
                                         "external-create-save", "reopen-export"])
                self.assertEqual(saved_gate.call_count, 2 if defer else 1)
                self.assertNotEqual(checked["raw"]["sources"]["b.epcb2"],
                                    checked["preflight-render"]["sources"]["b.epcb2"])
                self.assert_consumable(report)

    def test_raw_unknown_copper_and_literal_missing_via_net_never_copy_or_create(self):
        for kind in ("copper", "via"):
            for defer in (False, True):
                with self.subTest(kind=kind, defer=defer):
                    self.case.set_case(library_first=True)

                    def mutate(stage):
                        if kind == "copper":
                            native.edit(stage/"b.epcb2", "PCB", "p-b", lambda doc:
                                        doc.append(native.record(*_EXTRA_COPPER)))
                        else:
                            def drop_net(doc):
                                vias = [body for header, body in doc if header["type"] == "VIA"]
                                self.assertTrue(vias)
                                self.assertTrue(vias[0].pop("netName"))
                            native.edit(stage/"b.epcb2", "PCB", "p-b", drop_net)

                    code = "PCB_OBJECT_UNKNOWN" if kind == "copper" else "COPPER_NET"
                    with self.pipeline(enabled=True, after_report=mutate) as (calls, checked):
                        with self.assertRaisesRegex(ValueError, rf"\[生成原件\] {code} \(b.epcb2:\d+\)"):
                            self.case.run_join(escape=None, defer_ground=defer)
                    self.assertEqual(calls, ["generator-stage", "check:raw"])
                    self.assertEqual(checked["raw"]["issue"]["location"]["kind"], "FILL" if kind == "copper" else "VIA")
                    self.no_delivery()

    def test_drift_after_each_positive_preflight_never_reuses_that_gate(self):
        for phase in ("raw", "preflight-render"):
            for change in ("PCB", "entry", "new-native"):
                with self.subTest(phase=phase, change=change):
                    self.case.set_case(library_first=True)

                    def drift(stage, result):
                        if stage.name == phase:
                            self.assertEqual(result["status"], "SUPPORTED")
                            if change == "new-native":
                                (stage/"late.evar").write_bytes(b"late feed")
                            else:
                                path = stage/("b.epcb2" if change == "PCB" else "synthetic.eprj3")
                                path.write_bytes(path.read_bytes() + b"\n")

                    with self.pipeline(enabled=True, after_check=drift) as (calls, _):
                        with self.assertRaisesRegex(ValueError, "STAGE_DRIFT"):
                            self.case.run_join(escape=None)
                    expected = ["generator-stage", "check:raw"]
                    if phase != "raw":
                        expected += ["copy:preflight-render", "check:preflight-render"]
                    self.assertEqual(calls, expected)
                    self.no_delivery()

    def test_render_changes_in_memory_or_on_source_disk_cannot_reach_project(self):
        for change in ("rendered-copper", "source-disk"):
            with self.subTest(change=change):
                self.case.set_case(library_first=True)
                roots = []

                def render(board, instances, props):
                    if change == "rendered-copper":
                        board.append(native.record(*_EXTRA_COPPER))
                    else:
                        path = roots[0]/"b.epcb2"
                        path.write_bytes(path.read_bytes() + b"\n")

                self.case.plan = replace(self.case.plan, render_silk=render)
                with self.pipeline(enabled=True, after_report=roots.append) as (calls, _):
                    code = "PCB_OBJECT_UNKNOWN" if change == "rendered-copper" else "STAGE_DRIFT"
                    with self.assertRaisesRegex(ValueError, code):
                        self.case.run_join(escape=None, defer_ground=True)
                expected = ["generator-stage", "check:raw", "copy:preflight-render"]
                if change == "rendered-copper":
                    expected.append("check:preflight-render")
                self.assertEqual(calls, expected)
                self.no_delivery()

    def test_legitimate_rendered_silk_is_checked_in_the_bytes_passed_to_the_client(self):
        self.case.set_case(library_first=True, exact_reopen=True)

        def silk(board, instances, props):
            board.extend((native.record("LAYER", ["LAYER", 4], dict(layerId=4, layerType="BOT_SILK", use=True)),
                          native.record("LINE", "silk-note", dict(layerId=4, width=9,
                                                                startX=10, startY=10, endX=30, endY=25))))

        self.case.plan = replace(self.case.plan, render_silk=silk)
        with self.pipeline(enabled=True) as (calls, _):
            result = self.case.run_join(escape=None)
        self.assertEqual(calls.count("external-create-save"), 1)
        project_board = self.case.out/"project"/"b.epcb2"
        pcb, = [doc for doc in emit.sections(project_board, "PCB", saved=True) if doc[0][1]["docType"] == "PCB"]
        body, = [b for h, b in pcb if h["id"] == "silk-note"]
        self.assertEqual(body["layerId"], 4)
        self.assert_consumable(result)

    def test_rename_boundary_drift_is_stopped_before_external_client(self):
        self.case.set_case(library_first=True)

        def after_move(path):
            pdb = path/"b.epcb2"
            pdb.write_bytes(pdb.read_bytes() + b"\n")

        with self.pipeline(enabled=True, after_rename=after_move) as (calls, _):
            with self.assertRaisesRegex(ValueError, r"\[晋级后\] STAGE_DRIFT"):
                self.case.run_join(escape=None)
        self.assertEqual(calls, ["generator-stage", "check:raw", "copy:preflight-render",
                                 "check:preflight-render", "promote:project"])
        self.no_delivery()

    def test_current_stage_is_not_recertified_when_final_rename_guard_sees_drift(self):
        self.case.set_case(library_first=True)
        real_snapshot = builder._assert_preflight_snapshot

        def late_change(path, phase, frozen):
            if phase == "晋级前":
                entry = path/"synthetic.eprj3"
                entry.write_bytes(entry.read_bytes() + b"\n")
            return real_snapshot(path, phase, frozen)

        with self.pipeline(enabled=True) as (calls, _), patch.object(
                builder, "_assert_preflight_snapshot", side_effect=late_change):
            with self.assertRaisesRegex(ValueError, r"\[晋级前\] STAGE_DRIFT"):
                self.case.run_join(escape=None)
        self.assertEqual(calls, ["generator-stage", "check:raw", "copy:preflight-render", "check:preflight-render"])
        self.no_delivery()

    def test_original_saved_postcheck_still_rejects_change_after_two_positive_preflights(self):
        self.case.set_case(library_first=True, exact_reopen=True)

        def after_save(path):
            def wrong_net(rows):
                body, = [b for h, b in rows if h["type"] == "PAD_NET"
                         and json.loads(h["id"])[1:3] == ["local:uid-b", "01"]]
                body["padNet"] = "GND"
            native.edit(path, "PCB", "p-b", wrong_net)

        self.case.after_pour = after_save
        with self.pipeline(enabled=True) as (calls, checked), patch.object(
                build_routing, "verify_saved", wraps=build_routing.verify_saved) as saved_gate:
            with self.assertRaisesRegex(ValueError, "PAD_NET"):
                self.case.run_join(escape=None)
        saved_gate.assert_called_once()
        self.assertEqual([c["status"] for c in checked.values()], ["SUPPORTED", "SUPPORTED"])
        self.assertEqual(calls[-2:], ["external-create-save", "reopen-export"])
        self.assertFalse(self.case.final.exists())

    def test_default_does_not_infer_option_from_design_and_keeps_existing_pipeline(self):
        self.case.set_case(library_first=True, exact_reopen=True)
        self.case.design["board"]["verify_pcb_preflight"] = True
        with self.pipeline() as (calls, checked):
            result = self.case.run_join(escape=None)
        self.assertEqual(calls, ["generator-stage", "copy:project", "external-create-save", "reopen-export"])
        self.assertEqual(checked, {})
        self.assertNotIn("pcb_preflight", result)
        self.assertTrue(self.case.final.exists())

    def test_default_counterfactual_unknown_raw_copper_reaches_existing_late_guard(self):
        self.case.set_case(library_first=True, exact_reopen=True)

        def insert(stage):
            native.edit(stage/"b.epcb2", "PCB", "p-b", lambda doc: doc.append(native.record(*_EXTRA_COPPER)))

        with self.pipeline(after_report=insert) as (calls, checked):
            with self.assertRaisesRegex(ValueError, "PCB 含未核验图元或指令"):
                self.case.run_join(escape=None)
        self.assertEqual(checked, {})
        self.assertEqual(calls, ["generator-stage", "copy:project", "external-create-save", "reopen-export"])
        self.assertFalse(self.case.final.exists())

    def test_emitter_cannot_replace_a_private_promotion_target_created_in_render(self):
        self.case.set_case(library_first=True)
        roots = []
        kept = []

        def occupied(*_):
            path = roots[0].parent/"project"
            path.mkdir()
            (path/"occupant").write_bytes(b"existing private target")

        self.case.plan = replace(self.case.plan, render_silk=occupied)
        materialize = builder._preflight_materialize

        def observe(*args):
            try:
                return materialize(*args)
            except FileExistsError:
                kept.append((roots[0].parent/"project"/"occupant").read_bytes())
                raise

        with self.pipeline(enabled=True, after_report=roots.append) as (calls, _), patch.object(
                builder, "_preflight_materialize", side_effect=observe):
            with self.assertRaisesRegex(FileExistsError, "拒绝覆盖目标工程"):
                self.case.run_join(escape=None)
        self.assertEqual(kept, [b"existing private target"])
        self.assertEqual(calls, ["generator-stage", "check:raw", "copy:preflight-render", "check:preflight-render"])
        self.no_delivery()

    def test_empty_directory_appearing_at_native_promotion_boundary_is_not_replaced(self):
        # Keep the actual native file move. Inject the single competing mkdir
        # immediately before the real call, not before a user-space check.
        for defer in (False, True):
            with self.subTest(defer=defer):
                self.case.set_case(library_first=True)
                roots, occupied = [], []
                materialize = builder._preflight_materialize

                def create_competitor():
                    path = roots[0].parent / "project"
                    path.mkdir()
                    occupied.append((path, path.stat(), tuple(path.iterdir())))

                def observe(*args):
                    try:
                        return materialize(*args)
                    except FileExistsError:
                        # Before the owner cleans its private temporary tree.
                        (path, before, contents), = occupied
                        self.assertTrue(os.path.samestat(before, path.stat()))
                        self.assertEqual(tuple(path.iterdir()), contents)
                        self.assertTrue(path.with_name("preflight-render").is_dir())
                        raise

                with self.at_native_promotion(create_competitor), self.pipeline(enabled=True, after_report=roots.append) as (
                        calls, checked), patch.object(builder, "_preflight_materialize", side_effect=observe):
                    with self.assertRaisesRegex(FileExistsError, "拒绝覆盖目标工程"):
                        self.case.run_join(escape=None, defer_ground=defer)
                self.assertEqual(len(occupied), 1)
                self.assertEqual(calls, ["generator-stage", "check:raw", "copy:preflight-render",
                                         "check:preflight-render"])
                self.assertEqual([c["status"] for c in checked.values()], ["SUPPORTED", "SUPPORTED"])
                self.no_delivery()

    @contextmanager
    def at_native_promotion(self, before_move):
        if sys.platform == "linux":
            actual = builder._linux_renameat2()

            def next_call(old_fd, source, new_fd, dest, flags):
                self.assertEqual((old_fd, source, new_fd, dest, flags),
                                 (new_fd, b"preflight-render", new_fd, b"project", 1))
                before_move()
                return actual(old_fd, source, new_fd, dest, flags)

            with patch.object(builder, "_linux_renameat2", return_value=next_call):
                yield
        elif os.name == "nt":
            actual = os.rename

            def next_call(source, dest, *args, **kwargs):
                if Path(source).name == "preflight-render":
                    before_move()
                return actual(source, dest, *args, **kwargs)

            with patch.object(os, "rename", side_effect=next_call):
                yield
        else:
            self.skipTest("native no-replace availability is only claimed for Linux/Windows")

    @unittest.skipUnless(sys.platform == "linux", "injects Linux no-replace capability errors")
    def test_missing_kernel_or_filesystem_support_never_falls_back_to_posix_rename(self):
        from ctypes import set_errno

        def unsupported(*_):
            set_errno(errno.EOPNOTSUPP)
            return -1

        for error in (AttributeError("missing libc symbol"), None):
            with self.subTest(error=error):
                self.case.set_case(library_first=True)
                with self.pipeline(enabled=True) as (calls, _), patch.object(
                        builder, "_linux_renameat2", return_value=unsupported, side_effect=error):
                    with self.assertRaisesRegex(ValueError, r"\[晋级\] PROMOTION_UNSUPPORTED"):
                        self.case.run_join(escape=None)
                self.assertEqual(calls, ["generator-stage", "check:raw", "copy:preflight-render",
                                         "check:preflight-render"])
                self.no_delivery()

    def test_invalid_option_and_existing_output_do_not_trigger_any_build_side_effects(self):
        self.case.set_case(library_first=True)
        with self.pipeline(enabled=1) as (calls, _):
            with self.assertRaisesRegex(ValueError, "必须为布尔值"):
                self.case.run_join(escape=None)
        self.assertEqual(calls, [])
        self.no_delivery()
        dest = self.case.out/"project"
        dest.mkdir()
        marker = dest/"preserve"
        marker.write_bytes(b"independent incumbent")
        with self.pipeline(enabled=True) as (calls, _):
            with self.assertRaisesRegex(FileExistsError, "拒绝覆盖输出"):
                self.case.run_join(escape=None, defer_ground=True)
        self.assertEqual(calls, [])
        self.assertEqual(marker.read_bytes(), b"independent incumbent")
        self.assertFalse(self.case.final.exists())
