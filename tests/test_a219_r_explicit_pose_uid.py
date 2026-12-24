"""Read explicit literal UID evidence before permitting the existing netlist mapping."""
import json
from pathlib import Path
import tempfile
import unittest
from forgepcb import placement

HEADER = "Designator\tMid X\tMid Y\tLayer\tRotation"


def source(rows):
    components = {
        str(i): {"props": {"Unique ID": uid, "Designator": ref},
                 "pinInfoMap": {"1": {"number": "1", "net": net}}}
        for i, (ref, uid, net) in enumerate(rows)
    }
    return {"projectId": "R-DOT-32", "version": "2.0.0", "components": components}


BASE = [("R1", "U01", "MID"), ("C1", "U02", "MID")]


def dual(sch=BASE, pcb=BASE):
    return json.dumps({"ok": True, "value": {"sch": source(sch), "pcb": source(pcb)}},
                      separators=(",", ":"), ensure_ascii=False).encode()


def table(a="U01", b="U02", col="Unique ID", r="R1", c="C1", y="1mm", layer="B"):
    def suffix(s):
        return "" if col is None else "\t" + s
    return (HEADER + suffix(col or "") + "\n"
            + r + "\t1mm\t1mm\tT\t0" + suffix(a) + "\n"
            + c + "\t2mm\t" + y + "\t" + layer + "\t90" + suffix(b) + "\n")


def load(text, netlist):
    with tempfile.TemporaryDirectory() as directory:
        tsv, nets = Path(directory) / "positions.tsv", Path(directory) / "nets.json"
        tsv.write_bytes(text.encode())
        if netlist is not None:
            nets.write_bytes(netlist)
        return placement.read(tsv, nets if netlist is not None else None)


class ExplicitPoseUID(unittest.TestCase):
    def assert_uid_error(self, text, line, ref, netlist=None):
        with self.assertRaises(ValueError) as cm:
            load(text, dual() if netlist is None else netlist)
        self.assertEqual(str(cm.exception),
                         f"坐标表第 {line} 行 {ref}：明示 Unique ID 与 PCB 网表身份不一致")

    def test_literal_uid_conflicts(self):
        for a, b, line, ref in (
            ("U02", "U02", 2, "R1"), ("", "U02", 2, "R1"),
            ("u01", "U02", 2, "R1"), (" U01", "U02", 2, "R1"),
            ("U01", "U02 ", 3, "C1"), ("U02", "U01", 2, "R1"),
            ("U01", "", 3, "C1"), ("U01", "U01", 3, "C1"),
        ):
            with self.subTest(a=a, b=b):
                self.assert_uid_error(table(a, b), line, ref)

    def test_leading_zero_are_distinct(self):
        pair = [("R1", "01", "MID"), ("C1", "1", "MID")]
        raw = dual(pair, pair)
        self.assertEqual(set(load(table("01", "1"), raw)), {"01", "1"})
        self.assert_uid_error(table("1", "1"), 2, "R1", raw)

    def test_old_error_order_is_unchanged(self):
        old = (
            (table("U02", layer="X"), dual(), "坐标表第 3 行 C1：未知贴装面"),
            (table("", c="R1"), dual(), "坐标表第 3 行 R1：位号为空、重复或列数不符"),
            (table("", y="1"), dual(), "坐标表第 3 行 C1：坐标缺少单位或无法识别：'1'"),
            (table("U02").replace("Unique ID\n", "Unique ID\tUnique ID\n"),
             dual(), "贴装表缺少必需列或存在重复列"),
            (table("", c="C2"), dual(), "坐标表与网表的位号集合不一致"),
            (table("U02"), dual(BASE, [BASE[0], ("C1", "U02", "OTHER")]),
             "网表两侧不一致，不能用于身份映射"),
            (table("U02").replace("\t90\tU02\n", "\t90\n"),
             dual(), "坐标表第 3 行 C1：位号为空、重复或列数不符"),
        )
        for tsv, raw, expected in old:
            with self.subTest(expected=expected):
                with self.assertRaises(ValueError) as cm:
                    load(tsv, raw)
                self.assertEqual(str(cm.exception), expected)

    def test_actual_reader_line_number(self):
        self.assert_uid_error(table("U02").replace("\n", "\n\n", 1), 3, "R1")
        self.assert_uid_error(table('"U\n01"'), 3, "R1")

    def test_unchanged_legacy_and_correct_uid(self):
        raw = dual()
        valid = load(table(), raw)
        self.assertEqual(valid["U01"], placement.Pose("R1", 1000000, 1000000, "T", 0))
        self.assertEqual(valid["U02"], placement.Pose("C1", 2000000, 1000000, "B", 90000))
        for text in (table(), table(col=None), table("U02", "U01", col="Unique ID ")):
            self.assertEqual(placement.compare(valid, load(text, raw), by_uid=True),
                             {"identity": "Unique ID", "frame": "native", "before": 2,
                              "after": 2, "count": 0, "offset": 0, "changes": []})
        ref = load(table(), None)
        self.assertEqual(set(ref), {"R1", "C1"})
        self.assertEqual(placement.compare(ref, load(table("U02", ""), None)),
                         {"identity": "Designator", "frame": "native", "before": 2,
                          "after": 2, "count": 0, "offset": 0, "changes": []})
