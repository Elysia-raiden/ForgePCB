"""Unresolved firmware aliases are invalid muxes, not known bonded pads."""

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from forgepcb import resources
from forgepcb.project import digest


def _fixture():
    # Take only the public synthetic PriorityTests.setUp, not other tests or CLI.
    source = Path(__file__).with_name("test_resources.py")
    suite, = (node for node in ast.parse(source.read_bytes()).body
              if isinstance(node, ast.ClassDef) and node.name == "PriorityTests")
    setup, = (node for node in suite.body if isinstance(node, ast.FunctionDef) and node.name == "setUp")
    namespace = {"__builtins__": {"dict": dict}}
    exec(compile(ast.Module(body=[setup], type_ignores=[]), "public PriorityTests.setUp", "exec"), namespace)
    holder = SimpleNamespace()
    namespace["setUp"](holder)
    holder.lib["pads"]["p1"].append("x2")
    holder.spec["modes"]["idle"] = ["b"]
    return holder.spec, holder.lib


def _profile(*extra):
    # Independently declared from the source fixture, not the solver result.
    pins = {"x": [0, "out"], "z": [0, "out"]}
    for alias in extra:
        pins[alias] = [0, "out"]
    return {"run": {"enabled": ["A1", "B2"], "pins": pins, "inactive": "high_z"},
            "idle": {"enabled": ["B2"], "pins": {"z": [0, "out"]}, "inactive": "high_z"}}


def _mux(alias, pad=None):
    return dict(mode="run", code="mux", pin=alias, pad=pad, expected=None, observed=[0, "out"])


def _known_issue():
    return dict(mode="run", code="bonded", pad="p1", pins=["x", "x2"])


def _canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class UnknownPadTests(TestCase):
    def solve_fixture(self, *, port_name_on_other_pad=False):
        spec, library = _fixture()
        if port_name_on_other_pad:
            library["pads"]["p2"].append("a")
        report = resources.solve(spec, library)
        self.assertEqual({k: (row["instance"], row["signals"]["TX"]["gpio"])
                          for k, row in report["assignments"].items()},
                         {"a": ("A1", "x"), "b": ("B2", "z")})
        return library, report

    def expect(self, library, report, profile, issues):
        before = _canonical((library, report, profile))
        result = resources.check_modes(report, library, profile)
        self.assertEqual(result, dict(status="FAIL" if issues else "PASS", scope="declared_modes",
                                     input=digest(profile), issues=issues, hardware_test="UNKNOWN"))
        self.assertEqual(_canonical((library, report, profile)), before)
        return result

    def test_zero_through_three_unknown_aliases_are_only_mux_issues(self):
        lib, report = self.solve_fixture()
        names = ("oldA", "oldB", "oldC")
        for count in range(4):
            with self.subTest(count=count):
                self.expect(lib, report, _profile(*names[:count]), [_mux(a) for a in names[:count]])

    def test_true_pad_conflict_stays_after_progressive_old_names_cleanup(self):
        lib, report = self.solve_fixture()
        declared = _profile("oldA", "oldB", "x2")
        known = [_known_issue(), _mux("x2", "p1")]
        self.expect(lib, report, declared, [_mux("oldA"), _mux("oldB"), *known])
        del declared["run"]["pins"]["oldA"]
        self.expect(lib, report, declared, [_mux("oldB"), *known])
        del declared["run"]["pins"]["oldB"]
        self.expect(lib, report, declared, known)
        del declared["run"]["pins"]["x2"]
        self.expect(lib, report, declared, [])

    def test_order_permutation_keeps_muxes_and_known_bonded_locations(self):
        lib, report = self.solve_fixture()
        first = _profile("oldA", "oldB", "x2")
        second = dict(reversed(first.items()))
        second["run"] = dict(first["run"], pins=dict(reversed(first["run"]["pins"].items())))
        self.assertNotEqual(list(first["run"]["pins"]), list(second["run"]["pins"]))
        expected = [_mux("oldA"), _mux("oldB"), _known_issue(), _mux("x2", "p1")]
        self.assertEqual(self.expect(lib, report, first, expected), self.expect(lib, report, second, expected))

    def test_port_label_is_not_a_pin_alias_even_on_different_known_pad(self):
        for pad in (None, "p2"):
            with self.subTest(declared_pad=pad):
                lib, report = self.solve_fixture(port_name_on_other_pad=pad is not None)
                self.expect(lib, report, _profile("a", "oldA", "oldB"),
                            [_mux("a", pad), _mux("oldA"), _mux("oldB")])

    def test_known_alias_conflict_uses_original_pad_and_order(self):
        lib, report = self.solve_fixture()
        self.expect(lib, report, _profile("x2"), [_known_issue(), _mux("x2", "p1")])
