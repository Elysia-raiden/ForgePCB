"""验证原生覆铜实际选择网表的跨条目一致性；不连接 EDA。"""
import json
from unittest import TestCase, skipUnless

from forgepcb import nets
from test_ground_pour import NODE, observe_ground


_BOARD = {"width": 150, "height": 120, "groundMarginMil": 18}
_FACES = [["P42", 2], ["P99", 1]]
_READ = [["netlist", ["board", "JLCEDA"]], ["text", []]]
_PIN_ERROR = "PCB 原生网表的引脚标识或网络格式不符"
_MAP_ERROR = "PCB 原生网表的引脚映射无效"


def roles():
    return (({"ground_target": {"net": "REF", "object_id": "c-42", "pin": "01"}}, "REF"),
            ({"require_bottom_gnd": True}, "GND"))


def native(net):
    return {
        "version": "2.0.0", "projectId": "synthetic",
        "components": {
            "instance": {
                "props": {"Unique ID": "c-42", "Designator": "P42"},
                "pinInfoMap": {"01": {"number": "01", "net": net}, "1": {"number": "1", "net": "VCC"}},
            },
            "non-target": {
                "props": {"Unique ID": "c-99", "Designator": "P99"},
                "pinInfoMap": {"01": {"number": "01", "net": "ref"}, "4": {"number": "4", "net": ""}},
            },
        },
    }


@skipUnless(NODE, "需要 Node.js 才能运行实际覆铜脚本")
class PinConsistencyTests(TestCase):
    def observe(self, role, evidence):
        raw = evidence if isinstance(evidence, str) else json.dumps(evidence)
        return observe_ground(_BOARD | role, rawNetlist=raw, faces=_FACES)

    def assert_refused(self, role, evidence, reason):
        self.assertEqual(self.observe(role, evidence), {"error": reason, "calls": _READ})

    def test_different_map_keys_cannot_claim_the_same_number_or_numeric_number(self):
        for role, net in roles():
            for replacement in ({"number": "01", "net": net},
                                {"number": "01", "net": "VCC"},
                                {"number": 1, "net": "VCC"}):
                with self.subTest(role=role, replacement=replacement):
                    evidence = native(net)
                    evidence["components"]["instance"]["pinInfoMap"]["1"] = replacement
                    # 原文没有任何重复 JSON 键，现有 Python 消费者已经拒绝这个事实冲突。
                    round_trip = json.loads(json.dumps(evidence), object_pairs_hook=nets.unique_object)
                    with self.assertRaisesRegex(ValueError, "引脚标识或网络格式不符"):
                        nets.parse(round_trip)
                    self.assert_refused(role, evidence, _PIN_ERROR)

    def test_bad_unselected_components_or_pins_cannot_fall_back_to_the_correct_endpoint(self):
        for role, net in roles():
            for bad_map in (None, [], "not a map"):
                with self.subTest(role=role, bad_map=bad_map):
                    evidence = native(net)
                    evidence["components"]["non-target"]["pinInfoMap"] = bad_map
                    self.assert_refused(role, evidence, _MAP_ERROR)
            missing = native(net)
            del missing["components"]["non-target"]["pinInfoMap"]
            self.assert_refused(role, missing, _MAP_ERROR)
            for key, bad_pin in (
                    ("4", None), ("4", []), ("4", "not a record"),
                    ("4", {"net": ""}), ("4", {"number": "4"}),
                    ("4", {"number": "4", "net": 0}),
                    ("4", {"number": "04", "net": ""}),
                    ("", {"number": "", "net": ""})):
                with self.subTest(role=role, key=key, bad_pin=bad_pin):
                    evidence = native(net)
                    evidence["components"]["non-target"]["pinInfoMap"][key] = bad_pin
                    self.assert_refused(role, evidence, _PIN_ERROR)
        would_fall_back = native("GND")
        would_fall_back["components"]["instance"]["pinInfoMap"] = {
            "01": {"number": "1", "net": "GND"}, "1": {"number": "1", "net": "GND"},
        }
        self.assert_refused({"require_bottom_gnd": True}, would_fall_back, _PIN_ERROR)

    def test_legal_distinct_literal_pins_case_and_unconnected_pin_allow_creation(self):
        for role, net in (*roles(),
                          ({"ground_target": {"net": "Ref_Case", "object_id": "c-42", "pin": "01"}}, "Ref_Case")):
            with self.subTest(role=role):
                evidence = native(net)
                # 两个器件都可有 01；只有同一器件内的 key/number 必须原样一致。
                parsed = nets.parse(evidence)
                self.assertEqual(parsed["c-42"].pins, {"01": net, "1": "VCC"})
                self.assertEqual(parsed["c-99"].pins, {"01": "ref", "4": ""})
                actual = self.observe(role, evidence)
                self.assertEqual(actual["value"], {"fills": 2})
                self.assertEqual(actual["calls"][:2], _READ)
                self.assertEqual([name for name, _ in actual["calls"][2:]],
                                 ["components", "getAll", "polygon", "create", "rebuild", "read", "save"])
                create = next(args for name, args in actual["calls"] if name == "create")
                self.assertEqual(create[:2], [net, 2])
                self.assertEqual(create[5], net)
        for role, net in roles():
            with self.subTest(empty_map=role):
                evidence = native(net)
                evidence["components"]["non-target"]["pinInfoMap"] = {}
                self.assertEqual(nets.parse(evidence)["c-99"].pins, {})
                self.assertEqual(self.observe(role, evidence)["value"], {"fills": 2})
        wrong = {"ground_target": {"net": "ref_case", "object_id": "c-42", "pin": "01"}}
        self.assert_refused(wrong, native("Ref_Case"), "原生网表的覆铜目标网络或稳定端点不符")

    def test_h24_still_precedes_pin_validation_and_legacy_top_does_not_read(self):
        for role, net in roles():
            with self.subTest(role=role):
                raw = json.dumps(native(net)).replace('"net": "VCC"', '"net":"VCC","n\\u0065t":"VCC"')
                self.assert_refused(role, raw, "PCB 原生网表 JSON 对象键重复")
        legacy = self.observe({}, "unread raw netlist")
        self.assertEqual(legacy["value"], {"fills": 2})
        self.assertEqual([name for name, _ in legacy["calls"]],
                         ["getAll", "polygon", "create", "rebuild", "read", "save"])
