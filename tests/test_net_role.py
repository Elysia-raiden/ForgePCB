"""Exact role through real Python build/join (synthetic generator and native client only)."""
from contextlib import contextmanager
import json
import unittest
from unittest.mock import patch

from forgepcb import builder, fabrication, grid, nets, pour_evidence, project

if __package__:
    from . import test_build_join as fixture
else:
    import test_build_join as fixture


class GroundNetRoleTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    @contextmanager
    def board(self, net, *, other_a="GND", other_b=None, anchored_as=None):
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
            case.set_case()
            case.ground_rows[0][2]["netName"] = net
            case.reopened_ground["net"] = net
            case.world_pads = [(uid, pin, renamed[name], *world) for uid, pin, name, *world in fixture.WORLD_PADS]
            metrology = case.metrology_original

            def measured(**scope):
                return project.canonical(json.loads(metrology(**scope)) | {"ground_target": exact}).encode()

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
                self.assertEqual(result["ground_audit"]["raw"]["status"], "MISMATCH")  # actual R versus actual L
                self.assertEqual(result["ground_audit"]["equivalence"]["status"], "EQUIVALENT")
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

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
                with self.assertRaisesRegex(ValueError, {"raw":r"groundGeometry\.net", "saved":"world_layer",
                                                         "foreign":"异网底面焊盘净距"}[mode]):
                    case.run_join(escape=None, ground_target=target)
                self.assertFalse(case.final.exists())

    def test_contact_with_other_same_net_pad_is_not_contact_with_selected_anchor(self):
        target = dict(net="RTN_A", object_id="uid-d", pin="1")
        with self.board("RTN_A", other_a="RTN_A", anchored_as=target) as (case, _):
            with self.assertRaisesRegex(ValueError, "独立声明的底面网络端点正面积接触"):
                case.run_join(escape=None, ground_target=target)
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
