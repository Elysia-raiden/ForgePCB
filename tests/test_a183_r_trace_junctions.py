"""Reading paths cannot borrow unselected or same-coordinate disjoint junction members."""

import ast
from dataclasses import asdict
import json
from pathlib import Path
from unittest import TestCase

from forgepcb import schematic_review as sr
from forgepcb.project import digest


_P = (9000, 2000)
_START = (4000, 2000)
_END = (9000, 5000)
_TRUNK = sr.Stroke("trunk", _START, (15000, 2000))
_BRANCH = sr.Stroke("branch", _P, _END)
_INTERIOR_BRANCH = sr.Stroke("branch", (9000, 500), _END)
_AUX = sr.Stroke("aux", (9000, 1000), _P)
_SIDE = sr.Stroke("side", (7500, 2000), _P)
_J1 = sr.Junction("J1", _P, ("trunk", "aux"))
_J2 = sr.Junction("J2", _P, ("branch", "side"))
_J3 = sr.Junction("J3", _P, ("trunk", "branch"))
_X = ("trunk", "branch")
_XA = ("trunk", "aux")
_XS = ("side", "branch")


def _fixture():
    # Only read the actual public synthetic page constructors and their literals.
    statements = []
    for node in ast.parse(Path(__file__).with_name("test_schematic_review.py").read_bytes()).body:
        if isinstance(node, ast.FunctionDef) and node.name in {"page", "pages"}:
            statements.append(node)
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in {"SHEET", "BOUNDARY"}):
            statements.append(node)
    assert len(statements) == 4
    namespace = {"Sheet": sr.Sheet, "Page": sr.Page, "Box": sr.Box, "Symbol": sr.Symbol, "digest": digest}
    exec(compile(ast.Module(body=statements, type_ignores=[]), "public page fixtures", "exec"), namespace)
    return namespace["SHEET"], namespace["page"], namespace["pages"]


class TraceJunctionTests(TestCase):
    def checked(self, wires, joins, crossings, attr_crossings, broken,
                *, group=("trunk", "branch"), members=None, start=_START, end=_END):
        sheet, page, pages = _fixture()
        trace = sr.Trace("fb", start, end, group if members is None else members)
        region = sr.Region("amp", "analog", group, traces=(trace,))
        originals = pages(page(wires=wires, junctions=joins, regions=(region,)))
        before = [asdict(sheet), [asdict(original) for original in originals]]
        report, metrics = sr.geometry(sheet, originals)
        self.assertEqual([asdict(sheet), [asdict(original) for original in originals]], before)
        self.assertEqual(report.input_hash, digest(before))
        self.assertEqual(report.gap, "")
        crossed = [f for f in report.findings if f.rule == "SCHEM.GEOM.CROSSING"]
        self.assertEqual(sorted(f.objects for f in crossed),
                         sorted(tuple(sorted(f"logic/{name}" for name in pair)) for pair in crossings))
        self.assertTrue(all(json.loads(f.observed) == list(_P) for f in crossed))
        gaps = [f for f in report.findings if f.rule == "SCHEM.GEOM.TRACE_GAP"]
        self.assertEqual((len(gaps), len(report.findings)), (broken, len(crossed) + broken))
        for finding in gaps:
            self.assertEqual(finding.objects, ("logic/amp", "logic/fb"))
            self.assertEqual(json.loads(finding.observed), [list(start), list(end)])
        self.assertEqual(metrics, {"logic/amp": {"style": "analog", "crossings": attr_crossings,
                                                  "broken_paths": broken, "excess_lead_nm": None}})
        self.assertEqual(report.verdict, "FAIL" if crossed or broken else "PASS")

    def test_unselected_aux_cannot_attach_an_aliasing_endpoint(self):
        wires = (_TRUNK, _BRANCH, _AUX)
        for joints, crossed, count, broken in (
                ((), (_X, _XA), 1, 1),
                ((_J1,), (_X,), 1, 1),
                ((_J1, _J3), (), 0, 0),
                ((_J3,), (_XA,), 0, 0)):
            with self.subTest(joints=joints):
                self.checked(wires, joints, crossed, count, broken)

    def test_disjoint_records_at_same_coordinate_remain_disjoint(self):
        wires = (_TRUNK, _INTERIOR_BRANCH, _AUX, _SIDE)
        self.checked(wires, (), (_X, _XA, _XS), 1, 1)
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                if reverse:
                    self.checked(wires[::-1], (_J2, _J1), (_X,), 1, 1,
                                 group=("branch", "trunk"), start=_END, end=_START)
                else:
                    self.checked(wires, (_J1, _J2), (_X,), 1, 1)
        self.checked(wires, (_J1, _J2, _J3), (), 0, 0)
        self.checked(wires, (_J3,), (_XA, _XS), 0, 0)

    def test_actual_endpoint_and_regular_T_paths_remain(self):
        self.checked((_TRUNK,), (), (), 0, 0, group=("trunk",), end=_TRUNK.b)
        short_trunk = sr.Stroke("trunk", _START, _P)
        self.checked((short_trunk, _BRANCH), (), (), 0, 0)
        self.checked((_TRUNK, _BRANCH), (_J3,), (), 0, 0)

    def test_start_and_end_at_a_declared_selected_contact_remain(self):
        self.checked((_TRUNK, _AUX), (_J1,), (), 0, 0, group=("trunk",), start=_P, end=_TRUNK.b)
        self.checked((_TRUNK, _AUX), (_J1,), (), 0, 0, group=("trunk",), end=_P)
        self.checked((_TRUNK, _AUX), (), (_XA,), 0, 1, group=("trunk",), start=_P, end=_TRUNK.b)

    def test_real_selected_transit_works_despite_unsuppressed_crossing(self):
        wires = (_TRUNK, _INTERIOR_BRANCH, _AUX)
        both = (_J1, sr.Junction("J2", _P, ("branch", "aux")))
        group = ("trunk", "aux", "branch")
        self.checked(wires, both, (_X,), 1, 0, group=group)
        self.checked(wires, both, (_X,), 1, 1, group=group, members=("trunk", "branch"))
