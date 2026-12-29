"""Exact role through real Python build/join (synthetic generator and native client only)."""
from contextlib import contextmanager, nullcontext
import json
import unittest
from unittest.mock import patch

from forgepcb import builder, fabrication, grid, nets, pour_evidence, project

if __package__:
    from . import test_build_join as fixture
    from .test_ground_pour import NODE, observe_ground_command
else:
    import test_build_join as fixture
    from test_ground_pour import NODE, observe_ground_command


class GroundNetRoleTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def matching_export_case(self):
        case = self.case
        case.set_case()
        # Independent reopened producer's literal raw rectangle. Do not copy
        # it from the saved rows: either producer must be able to drift alone.
        case.reopened_ground["fills"][0]["path"] = ["R", 72, 268, 27, 16, 0, 0]
        return case

    @contextmanager
    def board(self, net, *, other_a="GND", other_b=None, anchored_as=None, world_layer=None):
        """Independent synthetic design, saved/runtime, and calibrated world fixture values."""
        case = self.case
        near = other_b or ("RTN_a" if net == "RTN_A" else "GND_iso")
        renamed = {"GND": net, "A": other_a, "B": near}
        if anchored_as is None:
            anchored_as = dict(net=net, object_id="uid-b", pin="2")
        exact = dict(anchored_as)
        pinmaps = tuple({pin: renamed[name] for pin, name in values.items()} for values in fixture.PINS)
        shape = tuple(tuple((pin, renamed[name], *pose) for pin, name, *pose in rows)
                      for rows in fixture.PAD_ROWS)
        saved = tuple({id_: (pin, renamed[name], *pose) for id_, (pin, name, *pose) in rows.items()}
                      for rows in fixture.SAVED_PADS)
        widths = {renamed[name]: width for name, width in fixture.WIDTHS.items()}
        with patch.multiple(fixture, PINS=pinmaps, PAD_ROWS=shape, SAVED_PADS=saved, WIDTHS=widths):
            self.matching_export_case()
            case.ground_rows[0][2]["netName"] = net
            case.reopened_ground["net"] = net
            case.world_pads = [(uid, pin, renamed[name], *world) for uid, pin, name, *world in fixture.WORLD_PADS]
            metrology = case.metrology_original

            def measured(**scope):
                original = json.loads(metrology(**scope)) | {"ground_target": exact}
                if world_layer is not None:
                    original["world_layer"] = world_layer
                return project.canonical(original).encode()

            with patch.object(case, "metrology_original", side_effect=measured):
                yield case, dict(exact)

    def test_exact_new_names_with_nearby_names_preserve_actual_observation_and_assembly(self):
        for net in ("RTN_A", "GND_ISO"):
            with self.subTest(net=net), self.board(net) as (case, target):
                generated = case.generator
                reopened = case.client
                observed = {}

                def generate(cmd):
                    if any(item.endswith("ground-pour.js") for item in cmd):
                        observed["create"] = json.loads(cmd[cmd.index("--args")+1])
                    return generated(cmd)

                def client(cmd):
                    if "--args" in cmd:
                        observed["reopen"] = json.loads(cmd[cmd.index("--args")+1])
                    return reopened(cmd)

                with patch.object(case, "generator", side_effect=generate), patch.object(case, "client", side_effect=client):
                    result = case.run_join(escape=None, ground_target=target)
                self.assertEqual(observed["create"]["ground_target"], target)
                self.assertEqual(observed["create"]["groundMarginMil"], 22)
                self.assertEqual(observed["reopen"]["ground_target"], target)
                raw = (case.out/"nets.json").read_bytes()
                sch, pcb, receipt = nets.decode(raw)
                self.assertEqual(receipt["fingerprint"], result["fingerprint"])
                self.assertEqual(raw, case.original_receipt)
                self.assertEqual(json.loads(raw)["value"]["groundGeometry"]["net"], net)
                self.assertIn("GND", {network for row in pcb.values() for network in row.pins.values()})
                self.assertEqual(sch["uid-b"].pins["2"], net)
                netnames = {network for row in pcb.values() for network in row.pins.values()}
                self.assertIn("RTN_a" if net == "RTN_A" else "GND_iso", netnames)
                self.assertEqual(result["ground_geometry"]["net"], net)
                self.assertEqual(result["ground_target"], target)
                self.assertEqual(result["ground_audit"]["raw"]["status"], "MATCH")
                self.assertEqual(result["ground_audit"]["equivalence"]["status"], "EQUIVALENT")
                self.assertEqual(result["ground_audit"]["physical"]["status"], "PASS")
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    @unittest.skipUnless(NODE, "需要 Node.js 验证实际覆铜下发")
    def test_only_formal_or_default_target_reaches_actual_dual_script_and_delivery(self):
        for net, deferred in ((None, False), ("RTN_A", False), ("GND_ISO", True)):
            if net is None:
                self.matching_export_case()
            with self.subTest(net=net, deferred=deferred), (
                    self.board(net) if net is not None else nullcontext((self.case, None))) as (case, target):
                case.design["board"]["outline_notes"] = "retained in design, not script options"
                values = []
                producer = case.generator
                # Independent native API fixture: reports exact designators, pins and layers; it does not follow args.
                components = {
                    uid: {"props": {"Unique ID": uid, "Designator": case.ref[uid]},
                          "pinInfoMap": {pin: {"number": pin, "net": net_name} for pin, net_name in pins.items()}}
                    for uid, pins in zip(fixture.UIDS, fixture.PINS)
                }
                faces = [(case.ref[uid], pose[3]) for uid, pose in zip(fixture.UIDS, fixture.SAVED)]

                def dispatch(cmd):
                    if "--file" in cmd and cmd[cmd.index("--file")+1].endswith("ground-pour.js"):
                        got = observe_ground_command(cmd, nativeRows=components, faces=faces, fills="one")
                        self.assertNotIn("error", got)
                        self.assertEqual(got["value"], {"fills": 1})
                        values.append((json.loads(cmd[cmd.index("--args")+1]), got["calls"]))
                    return producer(cmd)

                with patch.object(case, "generator", side_effect=dispatch), patch.object(
                        case, "client", wraps=case.client) as reopen:
                    if deferred:
                        pending, fill_id = case.prepare_late_fill(ground_target=target)
                        before = project.snapshot(case.out/"project"), (case.out/"nets.json").read_bytes()
                        reopen_count = reopen.call_count
                        self.assertFalse(case.final.exists())
                        pinned, receipt = case.late_ground(fill_id)
                        result = pending.complete(metrology=pinned, ground_evidence=receipt)
                        self.assertEqual(reopen.call_count, reopen_count)
                        self.assertEqual((project.snapshot(case.out/"project"),
                                          (case.out/"nets.json").read_bytes()), before)
                    else:
                        result = case.run_join(escape=None, ground_target=target)
                self.assertEqual(len(values), 1)
                sent, calls = values[0]
                expected = {"width": 600, "height": 450, "groundMarginMil": 22}
                expected.update({"ground_target": target} if target else {"require_bottom_gnd": True})
                self.assertEqual(sent, expected)
                self.assertEqual([name for name, _ in calls],
                                 ["netlist", "components", "getAll", "polygon", "create", "rebuild", "read", "save"])
                selected = net or "GND"
                self.assertEqual(dict(calls)["create"],
                                 [selected, 2, "synthetic-polygon", "solid", False, selected, 1, 10, False])
                self.assertEqual(result["ground_geometry"]["net"], selected)
                self.assertEqual(case.result()["board"]["outline_notes"], case.design["board"]["outline_notes"])
                self.assertNotIn("ground_target", case.result()["board"])
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_equivalent_reopened_polygon_does_not_seal_or_deliver(self):
        with self.board("RTN_A") as (case, target):
            reopened_path = fixture.reopened_ground()["fills"][0]["path"]
            case.reopened_ground["fills"][0]["path"] = reopened_path
            saved_paths = []

            def observe_export(args):
                # Read the actual saved board at export ingress, not the producer's in-memory rows.
                board, = args.project.rglob("*.epcb2")
                poured = []
                for line in board.read_bytes().splitlines():
                    header, body = line.split(b"||", 1)
                    if json.loads(header)["type"] == "POURED":
                        poured.append(json.loads(body.removesuffix(b"|")))
                record, = poured
                fill, = record["pourFill"]
                saved_paths.append(fill["path"])
                return case.export(args)

            with (patch.object(case, "client", wraps=case.client) as client,
                  patch.object(nets, "seal", wraps=nets.seal) as seal,
                  patch.object(case, "independent_ground") as physical_reader):
                with self.assertRaisesRegex(ValueError, r"^导出覆盖 UNKNOWN：value\.groundGeometry：raw\.fills\[0\]\.path："):
                    case.run_join(escape=None, ground_target=target, export=observe_export)
            self.assertEqual(client.call_count, 2)  # doctor + actual synthetic reopen
            seal.assert_not_called()
            physical_reader.assert_not_called()
            self.assertEqual(saved_paths, [[["R", 72, 268, 27, 16, 0, 0]]], "written saved R path drifted")
            self.assertEqual(json.loads(case.producer_payload)["value"]["groundGeometry"]["fills"][0]["path"],
                             [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268])
            self.assertEqual(list(case.out.iterdir()), [])

    def test_named_dual_build_rejects_conflicting_or_even_identical_board_declaration(self):
        for deferred in (False, True):
            for conflict in (False, True):
                with self.subTest(deferred=deferred, conflict=conflict), self.board("RTN_A") as (case, target):
                    case.design["board"]["ground_target"] = (
                        {"net": "GND", "object_id": "uid-b", "pin": "1"} if conflict else dict(target))
                    with patch.object(case, "generator") as edge, patch.object(case, "client") as client:
                        with self.assertRaisesRegex(ValueError, r"覆铜构建保留选项.*board\.ground_target"):
                            case.run_join(escape=None, ground_target=target, defer_ground=deferred)
                    edge.assert_not_called()
                    client.assert_not_called()
                    self.assertEqual(list(case.out.iterdir()), [])

    def test_invalid_role_is_not_sent_to_generator_and_no_approximation_supplies_default(self):
        for label, change in (
            ("unknown-net", {"net": "RTN-a"}), ("case-fold", {"net": "rtn_a"}),
            ("whitespace", {"net": " RTN_A"}), ("int-pin", {"pin": 2}), ("padded-pin", {"pin": "02"}),
            ("wrong-uid", {"object_id": "Z2"}), ("top-pin", {"object_id": "uid-01", "pin": "01"}),
            ("other-net", {"net": "GND"}), ("too-many", {"second_net": "RTN_a"}),
        ):
            with self.subTest(case=label), self.board("RTN_A") as (case, target), patch.object(
                    case, "generator") as edge:
                with self.assertRaisesRegex(ValueError, "覆铜目标"):
                    case.run_join(escape=None, ground_target=target | change)
                edge.assert_not_called()
                self.assertFalse(case.final.exists())
        with self.board("GND_ISO", other_a="signal") as (case, _), patch.object(case, "generator") as edge:
            with self.assertRaisesRegex(ValueError, "精确默认 GND"):
                case.run_join(escape=None)
            edge.assert_not_called()

    def test_declared_net_and_complete_endpoint_membership_independently_match_saved_and_both_exports(self):
        def anchor_net(rows):
            rows["uid-b"]["pinInfoMap"]["2"]["net"] = "GND"
        def anchor_pin(rows):
            pins = rows["uid-b"]["pinInfoMap"]
            pins["02"] = pins.pop("2") | {"number": "02"}
        def add_consistent_but_wrong_target_endpoint(rows):
            rows["uid-1"]["pinInfoMap"]["007"]["net"] = "RTN_A"

        for mode, change, diagnostic in (
            ("sch", anchor_net, "稳定端点"), ("pcb", anchor_pin, "稳定端点"),
            ("both", add_consistent_but_wrong_target_endpoint, "引脚"),
        ):
            with self.subTest(case=mode), self.board("RTN_A") as (case, target):
                for side in ("sch", "pcb") if mode == "both" else (mode,):
                    case.side_changes[side] = change
                with self.assertRaisesRegex(ValueError, diagnostic):
                    case.run_join(escape=None, ground_target=target)
                self.assertFalse(case.final.exists())
                if mode == "both":
                    raw = (case.out/"nets.json").read_bytes()
                    sch, pcb, _ = nets.decode(raw)
                    self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
                    self.assertEqual(pcb["uid-1"].pins["007"], "RTN_A")
                else:
                    self.assertFalse((case.out/"nets.json").exists())

    def test_wrong_pour_and_nearby_foreign_gnd_do_not_pass_named_role(self):
        for mode in ("raw", "saved", "foreign"):
            with self.subTest(case=mode), self.board("GND_ISO") as (case, target):
                if mode == "raw":
                    case.reopened_ground["net"] = "GND"
                elif mode == "saved":
                    case.ground_rows[0][2]["netName"] = "GND"
                else:
                    # A same-layer pad on the OTHER exact GND now overlaps the selected solid.
                    path = ["R", 59, 270, 40, 106, 0, 0]
                    case.ground_rows[1][2]["pourFill"][0]["path"] = [path]
                    case.reopened_ground["fills"][0]["path"] = path
                    case.world_rectangles["solid"] = [59, 164, 99, 270]
                with self.assertRaisesRegex(ValueError, {
                    "raw": r"^导出覆盖 UNKNOWN：value\.groundGeometry\.net：",
                    "saved": r"^导出覆盖 UNKNOWN：value\.groundGeometry：raw\.net：",
                    "foreign": "异网底面焊盘净距",
                }[mode]):
                    case.run_join(escape=None, ground_target=target)
                self.assertFalse(case.final.exists())
                if mode == "foreign":
                    self.assertEqual((case.out/"nets.json").read_bytes(), case.original_receipt)
                else:
                    self.assertEqual(list(case.out.iterdir()), [])

    def test_wrong_independent_world_layer_is_rejected_after_seal(self):
        with self.board("GND_ISO", world_layer=1) as (case, target):
            with self.assertRaises(pour_evidence.UnprovenGround) as refused:
                case.run_join(escape=None, ground_target=target)
            audit = refused.exception.report
            self.assertEqual(audit["raw"]["status"], "MATCH")
            self.assertEqual(audit["physical"]["location"], "basis.world_layer")
            self.assertEqual((case.out/"nets.json").read_bytes(), case.original_receipt)
            self.assertFalse(case.final.exists())

    def test_contact_with_other_same_net_pad_is_not_contact_with_selected_anchor(self):
        target = dict(net="RTN_A", object_id="uid-d", pin="1")
        with self.board("RTN_A", other_a="RTN_A", anchored_as=target) as (case, _):
            with self.assertRaisesRegex(ValueError, "独立声明的底面网络端点正面积接触"):
                case.run_join(escape=None, ground_target=target)
            self.assertEqual((case.out/"nets.json").read_bytes(), case.original_receipt)
            self.assertFalse(case.final.exists())

    def test_pending_resumes_only_with_original_named_role_does_not_restart_edges(self):
        with self.board("RTN_A") as (case, target):
            pending, fill_id = case.prepare_late_fill(ground_target=target, native_fill="actual-later-target")
            project_before = project.snapshot(case.out/"project")
            original = (case.out/"nets.json").read_bytes()
            old, wrong = case.late_ground(fill_id, label="old-role",
                                          edit=lambda b: b["ground_target"].update(net="GND"))
            with self.assertRaises(pour_evidence.UnprovenGround) as blocked:
                pending.complete(metrology=old, ground_evidence=wrong)
            self.assertEqual(blocked.exception.report["physical"]["location"], "basis.ground_target")
            target["net"] = "GND"  # a new caller request cannot replace the pending target
            metrology, proof = case.late_ground(fill_id, label="correct")
            altered = json.loads(original)
            altered["value"]["groundGeometry"]["net"] = "GND"
            altered["forgepcb"] = nets.seal(altered, pending.fingerprint, altered["forgepcb"]["editor"])
            (case.out/"nets.json").write_bytes(project.canonical(altered).encode())
            with self.assertRaisesRegex(ValueError, "原始工程或网表发生变化"):
                pending.complete(metrology=metrology, ground_evidence=proof)
            self.assertFalse(case.final.exists())
            (case.out/"nets.json").write_bytes(original)
            with patch.object(builder, "generate") as generate, patch.object(
                    builder, "run") as native, patch.object(grid, "route") as route:
                result = pending.complete(metrology=metrology, ground_evidence=proof)
                for edge in (generate, native, route):
                    edge.assert_not_called()
            self.assertEqual(result["ground_geometry"]["net"], "RTN_A")
            self.assertEqual(result["ground_target"], dict(net="RTN_A", object_id="uid-b", pin="2"))
            self.assertEqual(result["ground_audit"]["raw"]["status"], "MATCH")
            self.assertEqual(project.snapshot(case.out/"project"), project_before)
            self.assertEqual((case.out/"nets.json").read_bytes(), original)
            self.assertTrue(case.final.is_file())
            case.tables()
            self.assertTrue(fabrication.assembly(case.out, case.result()))
