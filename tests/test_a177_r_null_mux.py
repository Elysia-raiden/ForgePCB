"""Explicit extra null mux declarations fail without dropping the mode report."""

import ast
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from forgepcb import resources


def _fixture():
    # Do not import the public test module: run only PriorityTests.setUp.
    fixture, = (n for n in ast.parse(Path(__file__).with_name("test_resources.py").read_bytes()).body
                if isinstance(n, ast.ClassDef) and n.name == "PriorityTests")
    setup, = (n for n in fixture.body if isinstance(n, ast.FunctionDef) and n.name == "setUp")
    namespace = {"__builtins__": {"dict": dict}}
    exec(compile(ast.Module(body=[setup], type_ignores=[]), "public PriorityTests.setUp", "exec"), namespace)
    holder = SimpleNamespace()
    namespace["setUp"](holder)
    holder.lib["pads"]["p1"].append("x2")
    holder.spec["modes"]["idle"] = ["b"]
    return holder.spec, holder.lib


def _profile():
    # Independently declared firmware inputs, not read from solve.
    return {
        "run": {"enabled": ["A1", "B2"], "pins": {"x": [0, "out"], "z": [0, "out"]}, "inactive": "high_z"},
        "idle": {"enabled": ["B2"], "pins": {"z": [0, "out"]}, "inactive": "high_z"},
    }


def _mux(mode, pin, pad, expected, observed):
    return dict(mode=mode, code="mux", pin=pin, pad=pad, expected=expected, observed=observed)


def _canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class ExplicitNullMuxTests(TestCase):
    def setUp(self):
        self.spec, self.lib = _fixture()
        self.report = resources.solve(self.spec, self.lib)
        self.assertEqual({key: row["instance"] for key, row in self.report["assignments"].items()},
                         {"a": "A1", "b": "B2"})

    def expect(self, declaration, issues, *, report=None):
        report = self.report if report is None else report
        before = _canonical((report, self.lib, declaration))
        result = resources.check_modes(report, self.lib, declaration)
        self.assertEqual(_canonical(result["issues"]), _canonical(issues))
        self.assertEqual((result["status"], result["scope"], result["hardware_test"]),
                         ("FAIL" if issues else "PASS", "declared_modes", "UNKNOWN"))
        self.assertEqual(_canonical((report, self.lib, declaration)), before)

    def test_extra_null_in_each_mode_is_mux_and_deletion_restores(self):
        for mode, pin, pad in (("run", "y", "p2"), ("idle", "x", "p1")):
            with self.subTest(mode=mode, pin=pin):
                declared = _profile()
                self.assertNotIn(pin, declared[mode]["pins"])
                declared[mode]["pins"][pin] = None
                self.expect(declared, [_mux(mode, pin, pad, None, None)])
                del declared[mode]["pins"][pin]
                self.expect(declared, [])

    def test_extra_null_bonded_alias_keeps_bonded_and_mux(self):
        declared = _profile()
        declared["run"]["pins"]["x2"] = None
        self.expect(declared, [
            {"mode": "run", "code": "bonded", "pad": "p1", "pins": ["x", "x2"]},
            _mux("run", "x2", "p1", None, None),
        ])

    def test_required_null_and_required_missing_have_existing_mux(self):
        for mode, pin, pad in (("run", "x", "p1"), ("idle", "z", "p3")):
            with self.subTest(mode=mode, pin=pin):
                declared = _profile()
                declared[mode]["pins"][pin] = None
                expected = [_mux(mode, pin, pad, [0, "out"], None)]
                self.expect(declared, expected)
                del declared[mode]["pins"][pin]
                self.expect(declared, expected)

    def test_normal_inactive_omission_and_bad_inactive_value_are_distinct(self):
        self.assertEqual(self.report["modes"]["idle"], {"a": "high_z_required", "b": "B2"})
        self.expect(_profile(), [])
        bad = _profile()
        bad["idle"]["inactive"] = "low"
        self.expect(bad, [{"mode": "idle", "code": "unused_state"}])

    def test_extra_nonnull_and_boolean_af_keep_original_values(self):
        declared = _profile()
        declared["run"]["pins"]["y"] = [0, "out"]
        self.expect(declared, [_mux("run", "y", "p2", None, [0, "out"])])
        declared = _profile()
        declared["run"]["pins"]["x"] = [False, "out"]
        self.expect(declared, [_mux("run", "x", "p1", [0, "out"], [False, "out"])])

    def test_parent_budget_and_reserved_instance_guards(self):
        report = resources.solve(self.spec, self.lib, budget=3)
        self.assertEqual(report["attempts"], 3)
        self.expect(_profile(), [], report=report)
        with self.assertRaisesRegex(RuntimeError, "预算"):
            resources.solve(self.spec, self.lib, budget=2)
        spec, lib = deepcopy((self.spec, self.lib))
        lib["functions"]["high_z_required"] = lib["functions"].pop("A1")
        spec["ports"]["a"]["instances"][0] = "high_z_required"
        with self.assertRaisesRegex(ValueError, "high_z_required"):
            resources.solve(spec, lib)
