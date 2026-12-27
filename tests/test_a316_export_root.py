"""A316: a valid JSON export root must be an object; lower checks remain intact."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import nets


class A316ExportRootTests(TestCase):
    def rejection(self, raw, message, cls=ValueError, diagnose=False):
        with self.assertRaises(cls) as caught:
            nets.decode(raw, diagnose_empty=diagnose)
        self.assertIs(type(caught.exception), cls)
        self.assertEqual(str(caught.exception), message)

    def test_nonobject_roots_both_modes_and_load(self):
        roots = (b"[]", b"[1]", b'[{"ok":true}]', b"null", b"true", b"false",
                 b"0", b"-3", b"0.5", b"0.0", b'""', b'"sentinel"')
        with TemporaryDirectory() as td:
            for i, raw in enumerate(roots):
                for diagnose in (False, True):
                    with self.subTest(raw=raw, diagnose=diagnose):
                        self.rejection(raw, "原生网表导出未成功", diagnose=diagnose)
                with self.subTest(raw=raw, mode="load"):
                    p = Path(td) / ("root-" + str(i) + ".json")
                    p.write_bytes(raw)
                    with self.assertRaises(ValueError) as caught:
                        nets.load(p)
                    self.assertIs(type(caught.exception), ValueError)
                    self.assertEqual(str(caught.exception), "原生网表导出未成功")
                    self.assertEqual(p.read_bytes(), raw)

    def test_syntax_and_duplicate_key_precede_export_guard(self):
        for diagnose in (False, True):
            with self.subTest(diagnose=diagnose, kind="syntax"):
                with self.assertRaises(json.JSONDecodeError):
                    nets.decode(b"[", diagnose_empty=diagnose)
            for raw in (b'{"ok":true,"ok":false}', b'[{"ok":true,"ok":false}]'):
                with self.subTest(diagnose=diagnose, raw=raw):
                    self.rejection(raw, "JSON 键重复：ok", diagnose=diagnose)

    def test_true_boolean_only_and_lower_missing(self):
        for diagnose in (False, True):
            for value in (False, 1, 1.0, None, "true", [], {}):
                with self.subTest(diagnose=diagnose, value=value):
                    self.rejection(json.dumps({"ok": value}), "原生网表导出未成功",
                                   diagnose=diagnose)
            self.rejection(b"{}", "原生网表导出未成功", diagnose=diagnose)
            self.rejection(b'{"ok":true}', "'value'", KeyError, diagnose)

    @staticmethod
    def pair():
        component = dict(props={"Unique ID": "uid-independent-01", "Designator": "R1",
                                "Value": "1k"},
                         pinInfoMap={"01": {"number": "01", "net": "IN"},
                                     "1": {"number": "1", "net": "OUT"}})
        section = dict(version="2.0.0", projectId="fictional",
                       components={"row-01": component})
        return {"ok": True, "value": {"sch": deepcopy(section), "pcb": deepcopy(section)}}

    def test_literal_pin_normal_pair_and_load(self):
        pair = self.pair()
        want = {"uid-independent-01": nets.Part(
            "R1", {"01": "IN", "1": "OUT"},
            {"Device": None, "Footprint": None, "Manufacturer Part": None,
             "Value": "1k", "Add into BOM": None, "Channel ID": None})}
        raw = json.dumps(pair).encode()
        for diagnose in (False, True):
            self.assertEqual(nets.decode(raw, diagnose_empty=diagnose), (want, want, None))
        with TemporaryDirectory() as td:
            p = Path(td) / "ordinary.json"
            p.write_bytes(raw)
            self.assertEqual(nets.load(p), (want, want))

    def test_empty_maps_and_invalid_peer(self):
        pair = self.pair()
        pair["value"]["sch"]["components"] = {}
        raw = json.dumps(pair)
        self.rejection(raw, "不能用空网表验证连接")
        self.rejection(raw, "不能用空网表验证连接：器件清单为空 schematic",
                       nets.EmptyComponents, True)
        pair["value"]["pcb"]["version"] = "bad"
        self.rejection(json.dumps(pair), "不能用空网表验证连接", diagnose=True)
        pair = self.pair()
        pair["value"]["sch"]["components"] = []
        for diagnose in (False, True):
            self.rejection(json.dumps(pair), "'list' object has no attribute 'values'",
                           AttributeError, diagnose)

    def test_project_then_seal_then_version(self):
        pair = self.pair()
        pair["value"]["sch"]["projectId"] = "different"
        pair["value"]["sch"]["version"] = "bad"
        pair["forgepcb"] = {"fingerprint": "saved-cut", "editor": "fixture",
                            "schema": 1, "sha256": "invalid"}
        for diagnose in (False, True):
            self.rejection(json.dumps(pair), "原理图与 PCB 不属于同一工程",
                           diagnose=diagnose)
        pair["value"]["sch"]["projectId"] = "fictional"
        for diagnose in (False, True):
            self.rejection(json.dumps(pair), "导出摘要校验失败，请重新导出",
                           diagnose=diagnose)
        pair["forgepcb"] = nets.seal(pair, "saved-cut", "fixture")
        for diagnose in (False, True):
            self.rejection(json.dumps(pair), "仅支持 JLCEDA 网表 2.0.0",
                           diagnose=diagnose)
