"""Reject blank-only pin identities without trimming literal pins or changing old errors."""
import json
from pathlib import Path
import tempfile
import unittest

from forgepcb import nets, placement

# Raw UTF-8 vectors (including original JSON escapes).
REJECTIONS = (
    ('pure-0',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}}),
    ('pure-1',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\t":{"number":"\\t","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\t":{"number":"\\t","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}}),
    ('pure-2',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\u3000":{"number":"\\u3000","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\u3000":{"number":"\\u3000","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.\u3000 的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.\u3000 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.\u3000 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.\u3000 的引脚标识或网络格式不符'}}),
    ('pure-3',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\n\\r":{"number":"\\n\\r","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\n\\r":{"number":"\\n\\r","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.\n\r 的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.\n\r 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.\n\r 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.\n\r 的引脚标识或网络格式不符'}}),
    ('pure-4',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\u00a0":{"number":"\\u00a0","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\u00a0":{"number":"\\u00a0","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.\xa0 的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.\xa0 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.\xa0 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.\xa0 的引脚标识或网络格式不符'}}),
    ('pure-5',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" \\t\u3000":{"number":" \\t\u3000","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" \\t\u3000":{"number":" \\t\u3000","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1. \t\u3000 的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1. \t\u3000 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1. \t\u3000 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1. \t\u3000 的引脚标识或网络格式不符'}}),
    ('existing-reject-0',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"":{"number":"","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1. 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1. 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1. 的引脚标识或网络格式不符'}}),
    ('existing-reject-1',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"01","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.1 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.1 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.1 的引脚标识或网络格式不符'}}),
    ('existing-reject-2',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":false}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.1 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.1 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.1 的引脚标识或网络格式不符'}}),
    ('blank-before-format',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"},"bad":{"number":"wrong","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}}),
    ('format-before-blank',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"bad":{"number":"wrong","net":"N"}," ":{"number":" ","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.bad 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.bad 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.bad 的引脚标识或网络格式不符'}}),
    ('two-blank-first-tab',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\t":{"number":"\\t","net":"N"}," ":{"number":" ","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\t":{"number":"\\t","net":"N"}," ":{"number":" ","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.\t 的引脚标识或网络格式不符'}}),
    ('two-blank-first-space',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"},"\\t":{"number":"\\t","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"},"\\t":{"number":"\\t","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}}),
    ('pcb-only',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}}}}',
     {'parse_pcb': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'load': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}}),
    ('project-wins',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"Q","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': '原理图与 PCB 不属于同一工程'}, 'load': {'type': 'ValueError', 'message': '原理图与 PCB 不属于同一工程'}}),
    ('no-components',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{}},"pcb":{"version":"2.0.0","projectId":"P","components":{}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'parse_pcb': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'decode': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'load': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'decode_diagnose': {'type': 'EmptyComponents', 'message': '不能用空网表验证连接：器件清单为空 schematic, board'}}),
    ('empty-and-blank-peer',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'parse_pcb': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}, 'decode': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'load': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'decode_diagnose': {'type': 'ValueError', 'message': 'R1.  的引脚标识或网络格式不符'}}),
    ('no-pins',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'parse_pcb': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'decode': {'type': 'ValueError', 'message': '不能用空网表验证连接'}, 'load': {'type': 'ValueError', 'message': '不能用空网表验证连接'}}),
    ('identity-first',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}},"1":{"props":{"Unique ID":"U01","Designator":"C1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":"N"}}},"1":{"props":{"Unique ID":"U01","Designator":"C1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}}}}',
     {'parse_sch': {'type': 'ValueError', 'message': '器件身份重复：C1；不自动合并'}, 'parse_pcb': {'type': 'ValueError', 'message': '器件身份重复：C1；不自动合并'}, 'decode': {'type': 'ValueError', 'message': '器件身份重复：C1；不自动合并'}, 'load': {'type': 'ValueError', 'message': '器件身份重复：C1；不自动合并'}}),
    ('duplicate-net-first',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"BAD","net":"N"}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" ":{"number":" ","net":"N"}}}}}}}',
     {'decode': {'type': 'ValueError', 'message': 'JSON 键重复：net'}, 'load': {'type': 'ValueError', 'message': 'JSON 键重复：net'}}),
)

LITERALS = (
    ('literal-0',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"01":{"number":"01","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"01":{"number":"01","net":""}}}}}}}',
     {'U01': [('01', '')]}),
    ('literal-1',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"1":{"number":"1","net":""}}}}}}}',
     {'U01': [('1', '')]}),
    ('literal-2',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"A 1":{"number":"A 1","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"A 1":{"number":"A 1","net":""}}}}}}}',
     {'U01': [('A 1', '')]}),
    ('literal-3',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" 01 ":{"number":" 01 ","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{" 01 ":{"number":" 01 ","net":""}}}}}}}',
     {'U01': [(' 01 ', '')]}),
    ('literal-4',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\tA\\u3000":{"number":"\\tA\\u3000","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\tA\\u3000":{"number":"\\tA\\u3000","net":""}}}}}}}',
     {'U01': [('\tA\u3000', '')]}),
    ('literal-5',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"脚一":{"number":"脚一","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"脚一":{"number":"脚一","net":""}}}}}}}',
     {'U01': [('脚一', '')]}),
    ('literal-6',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\u200b":{"number":"\\u200b","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{"\\u200b":{"number":"\\u200b","net":""}}}}}}}',
     {'U01': [('\u200b', '')]}),
    ('pinless-valid-peer',
     '{"ok":true,"value":{"sch":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{}},"1":{"props":{"Unique ID":"U02","Designator":"C1","Value":"1k"},"pinInfoMap":{"01":{"number":"01","net":""}}}}},"pcb":{"version":"2.0.0","projectId":"P","components":{"0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},"pinInfoMap":{}},"1":{"props":{"Unique ID":"U02","Designator":"C1","Value":"1k"},"pinInfoMap":{"01":{"number":"01","net":""}}}}}}}',
     {'U01': [], 'U02': [('01', '')]}),
)

PLACEMENT = '{"nets_json":"{\\"ok\\":true,\\"value\\":{\\"sch\\":{\\"version\\":\\"2.0.0\\",\\"projectId\\":\\"P\\",\\"components\\":{\\"0\\":{\\"props\\":{\\"Unique ID\\":\\"U01\\",\\"Designator\\":\\"R1\\",\\"Value\\":\\"1k\\"},\\"pinInfoMap\\":{\\" \\":{\\"number\\":\\" \\",\\"net\\":\\"N\\"}}}}},\\"pcb\\":{\\"version\\":\\"2.0.0\\",\\"projectId\\":\\"P\\",\\"components\\":{\\"0\\":{\\"props\\":{\\"Unique ID\\":\\"U01\\",\\"Designator\\":\\"R1\\",\\"Value\\":\\"1k\\"},\\"pinInfoMap\\":{\\" \\":{\\"number\\":\\" \\",\\"net\\":\\"N\\"}}}}}}}","tsv":"Designator\\tMid X\\tMid Y\\tLayer\\tRotation\\tUnique ID\\nR1\\t1mm\\t2mm\\tT\\t0\\tU01\\n"}'

class BlankPinIdentity(unittest.TestCase):
    def assert_error(self, fn, expected):
        kind = nets.EmptyComponents if expected["type"] == "EmptyComponents" else ValueError
        with self.assertRaises(kind) as cm:
            fn()
        self.assertIs(type(cm.exception), kind)
        self.assertEqual(str(cm.exception), expected["message"])

    def test_blank_and_old_errors_across_direct_decode_and_file_read(self):
        for label, text, errors in REJECTIONS:
            raw = text.encode("utf-8")
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "netlist.json"
                path.write_bytes(raw)
                for method, expected in errors.items():
                    with self.subTest(case=label, method=method):
                        if method.startswith("parse_"):
                            side = json.loads(raw)["value"][method.removeprefix("parse_")]
                            self.assert_error(lambda: nets.parse(side), expected)
                        elif method == "decode":
                            self.assert_error(lambda: nets.decode(raw), expected)
                        elif method == "load":
                            self.assert_error(lambda: nets.load(path), expected)
                        elif method == "decode_diagnose":
                            self.assert_error(lambda: nets.decode(raw, diagnose_empty=True), expected)
                self.assertEqual(path.read_bytes(), raw)

    def test_literal_nonblank_and_empty_nets_are_unchanged(self):
        for label, text, expected in LITERALS:
            raw = text.encode("utf-8")
            sides = json.loads(raw)["value"]
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                path = Path(d) / "netlist.json"
                path.write_bytes(raw)
                a,b,evidence = nets.decode(raw)
                self.assertIsNone(evidence)
                for parsed in (nets.parse(sides["sch"]), nets.parse(sides["pcb"]), a,b,*nets.load(path)):
                    self.assertEqual({uid:list(p.pins.items()) for uid,p in parsed.items()}, expected)
                self.assertEqual(nets.check(a,b,limit=0)["connectivity"], "PASS")

    def test_direct_nonstring_keys_keep_legacy_behavior(self):
        for key in (1, 0, False):
            side = {"version":"2.0.0","projectId":"P","components":{
                "0":{"props":{"Unique ID":"U01","Designator":"R1","Value":"1k"},
                     "pinInfoMap":{key:{"number":key,"net":"N"}}}}}
            with self.subTest(key=key):
                if type(key) is int and key == 1:
                    got = nets.parse(side)["U01"].pins
                    self.assertEqual(list(got.items()), [(1,"N")])
                    self.assertIs(type(next(iter(got))), int)
                else:
                    self.assert_error(lambda: nets.parse(side),
                                      {"type":"ValueError","message":f"R1.{key} 的引脚标识或网络格式不符"})

    def test_dual_blank_export_cannot_underwrite_placement_identity(self):
        original = json.loads(PLACEMENT)
        with tempfile.TemporaryDirectory() as d:
            pos = Path(d) / "positions.tsv"
            net = Path(d) / "netlist.json"
            pos.write_bytes(original["tsv"].encode("utf-8"))
            net.write_bytes(original["nets_json"].encode("utf-8"))
            self.assert_error(lambda: placement.read(pos,net),
                              {"type":"ValueError","message":"R1.  的引脚标识或网络格式不符"})

