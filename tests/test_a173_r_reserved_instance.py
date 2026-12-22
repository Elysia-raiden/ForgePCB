"""Pin-assignment and historical mode-check regression on public PriorityTests.setUp."""

import ast
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from forgepcb import resources


_RESERVED = "high_z_required"
_FULL = {"enabled": ["A1", "B2"], "pins": {"x": [0, "out"], "z": [0, "out"]}, "inactive": "high_z"}
_ONLY_B = {"enabled": ["B2"], "pins": {"z": [0, "out"]}, "inactive": "high_z"}
_COLLISION_FULL = {"enabled": ["high_z_required", "B2"],
                   "pins": {"x": [0, "out"], "z": [0, "out"]}, "inactive": "high_z"}
_NEAR_FULL = {"enabled": ["High_Z_Required", "B2"],
              "pins": {"x": [0, "out"], "z": [0, "out"]}, "inactive": "high_z"}


# Exact unedited reports returned by the fixed public parent 2136b00f.
# Generated before the fix using this same setUp + _selected/_unselected;
# canonical sort_keys=True JSON, no profile values are sourced from these.
_PICKED_SHA = 'a7c4d4cf3ccf0f57aca9d44e7e97f6c09e66569b0b614bed08f92237edff2090'
_PICKED_REPORT = (
    b'{"assignments":{"a":{"instance":"high_z_required","signals":{"TX":{"af":0,"drive":"'
    b'out","gpio":"x","net":"a","pad":"p1","peer":"in"}}},"b":{"instance":"B2","signals":'
    b'{"TX":{"af":0,"drive":"out","gpio":"z","net":"b","pad":"p3","peer":"in"}}}},"attemp'
    b'ts":3,"execution":{"budget":10000,"library":"f502fb856c2e25392d4b94f6419d82e6b8eb88'
    b'6a88e4f9faf9147b4f80a10dc2","ordering_policy":"role_id_ascii_v1","port_priority":["'
    b'a","b"],"requirements":"2216eb66aa7c9bbde6523b17c4700e6bc0fee90cf16586bd2ae3ea84a3c'
    b'69b2e","solver_version":"pin_assignment_v2"},"execution_digest":"37e2ff5d9d9d0ff9ef'
    b'5cbc96b38ee070c48fbc305059a4c5e419691f687c005a","firmware":{"other_aliases":"high_z'
    b'_required","status":"UNKNOWN","turnaround":"protocol_required"},"library":"f502fb85'
    b'6c2e25392d4b94f6419d82e6b8eb886a88e4f9faf9147b4f80a10dc2","modes":{"run":{"a":"high'
    b'_z_required","b":"B2"}},"rejected":[{"code":"pad","count":1,"first":"a:high_z_requi'
    b'red.TX@x","resource":"p1","second":"b:B1.TX@x"}],"requirements":"2216eb66aa7c9bbde6'
    b'523b17c4700e6bc0fee90cf16586bd2ae3ea84a3c69b2e","scope":"pin_assignment","status":"'
    b'PASS"}\n'
)

_UNPICKED_SHA = '3620f9517881f1c2b9b183e5bbe4958d75cf4e4eeb55b70e271c4ea1e644f71f'
_UNPICKED_REPORT = (
    b'{"assignments":{"a":{"instance":"A1","signals":{"TX":{"af":0,"drive":"out","gpio":"'
    b'x","net":"a","pad":"p1","peer":"in"}}},"b":{"instance":"B2","signals":{"TX":{"af":0'
    b',"drive":"out","gpio":"z","net":"b","pad":"p3","peer":"in"}}}},"attempts":3,"execut'
    b'ion":{"budget":10000,"library":"e60730804313871584b51406570e4510e547abf70db51f24bd9'
    b'e763c811194a3","ordering_policy":"role_id_ascii_v1","port_priority":["a","b"],"requ'
    b'irements":"0e643f534508ca236c6e4bab022d71ade0e39f45e083e1af83df14452e195f47","solve'
    b'r_version":"pin_assignment_v2"},"execution_digest":"a02445031bf0415edde7d49a5a854e2'
    b'9a0d7a0a5461d51aaa5898de0d0d03b50","firmware":{"other_aliases":"high_z_required","s'
    b'tatus":"UNKNOWN","turnaround":"protocol_required"},"library":"e60730804313871584b51'
    b'406570e4510e547abf70db51f24bd9e763c811194a3","modes":{"run":{"a":"A1","b":"B2"}},"r'
    b'ejected":[{"code":"pad","count":1,"first":"a:A1.TX@x","resource":"p1","second":"b:B'
    b'1.TX@x"}],"requirements":"0e643f534508ca236c6e4bab022d71ade0e39f45e083e1af83df14452'
    b'e195f47","scope":"pin_assignment","status":"PASS"}\n'
)



def _fixture():
    filename = Path(__file__).with_name("test_resources.py")
    fixture, = (node for node in ast.parse(filename.read_bytes()).body
                if isinstance(node, ast.ClassDef) and node.name == "PriorityTests")
    setup, = (node for node in fixture.body if isinstance(node, ast.FunctionDef) and node.name == "setUp")
    namespace = {"__builtins__": {"dict": dict}}
    exec(compile(ast.Module(body=[setup], type_ignores=[]), "PriorityTests.setUp", "exec"), namespace)
    holder = SimpleNamespace()
    namespace["setUp"](holder)
    return holder.spec, holder.lib


def _selected(instance):
    spec, lib = _fixture()
    lib["functions"][instance] = lib["functions"].pop("A1")
    spec["ports"]["a"]["instances"][0] = instance
    return spec, lib


def _unselected(*, requested):
    spec, lib = _fixture()
    lib["functions"][_RESERVED] = {"TX": ["x", 0, "out"]}
    if requested:
        spec["ports"]["a"]["instances"].append(_RESERVED)
    return spec, lib


class ReservedInstanceTests(TestCase):
    def verdict(self, report, lib, declared, expected):
        before = deepcopy((report, lib, declared))
        actual = resources.check_modes(report, lib, declared)
        self.assertEqual((actual["status"], actual["hardware_test"]), (expected, "UNKNOWN"))
        self.assertEqual((report, lib, declared), before)
        return actual["issues"]

    def test_selected_or_late_requested_candidate_is_rejected(self):
        for spec, lib in (_selected(_RESERVED), _unselected(requested=True)):
            with self.subTest(request=spec["ports"]["a"]["instances"]):
                with self.assertRaisesRegex(ValueError, r"high_z_required.*保留"):
                    resources.solve(spec, lib)

    def test_actual_parent_report_with_selected_collision_rejects_both_profiles(self):
        _, lib = _selected(_RESERVED)
        self.assertEqual(sha256(_PICKED_REPORT).hexdigest(), _PICKED_SHA)
        report = json.loads(_PICKED_REPORT)
        self.assertEqual(report["assignments"]["a"]["instance"], _RESERVED)
        for profile in (_ONLY_B, _COLLISION_FULL):
            with self.subTest(enabled=profile["enabled"]):
                with self.assertRaisesRegex(ValueError, r"high_z_required.*停用"):
                    resources.check_modes(report, lib, {"run": profile})

    def test_actual_parent_report_with_unselected_collision_is_not_rejected(self):
        _, lib = _unselected(requested=True)
        self.assertEqual(sha256(_UNPICKED_REPORT).hexdigest(), _UNPICKED_SHA)
        report = json.loads(_UNPICKED_REPORT)
        self.assertEqual(report["assignments"]["a"]["instance"], "A1")
        self.verdict(report, lib, {"run": _FULL}, "PASS")
        self.verdict(report, lib, {"run": _ONLY_B}, "FAIL")

    def test_unreferenced_library_name_remains_legal(self):
        spec, lib = _unselected(requested=False)
        report = resources.solve(spec, lib, budget=3)
        self.assertEqual((report["status"], report["attempts"]), ("PASS", 3))
        self.verdict(report, lib, {"run": _FULL}, "PASS")
        with self.assertRaisesRegex(RuntimeError, "预算"):
            resources.solve(spec, lib, budget=2)

    def test_legitimate_inactive_marker_and_missing_active_pin_are_distinct(self):
        spec, lib = _fixture()
        spec["modes"]["idle"] = ["b"]
        report = resources.solve(spec, lib)
        self.assertEqual(report["modes"], {"run": {"a": "A1", "b": "B2"},
                                          "idle": {"a": _RESERVED, "b": "B2"}})
        self.verdict(report, lib, {"run": _FULL, "idle": _ONLY_B}, "PASS")
        issues = self.verdict(report, lib, {"run": _ONLY_B, "idle": _ONLY_B}, "FAIL")
        self.assertEqual([(row["mode"], row["code"]) for row in issues],
                         [("run", "peripherals"), ("run", "mux")])

    def test_case_neighbor_is_an_actual_active_peripheral(self):
        spec, lib = _selected("High_Z_Required")
        report = resources.solve(spec, lib)
        self.assertEqual(report["assignments"]["a"]["instance"], "High_Z_Required")
        self.verdict(report, lib, {"run": _NEAR_FULL}, "PASS")
        self.verdict(report, lib, {"run": _ONLY_B}, "FAIL")

    def test_same_text_in_label_signal_or_mode_is_not_an_instance(self):
        for kind in ("port-label", "signal-net", "signal-role", "mode"):
            with self.subTest(kind=kind):
                spec, lib = _fixture()
                declared = {"run": _FULL}
                if kind == "port-label":
                    spec["ports"][_RESERVED] = spec["ports"].pop("a")
                    spec["modes"]["run"] = [_RESERVED, "b"]
                    spec["port_priority"] = [_RESERVED, "b"]
                elif kind == "signal-net":
                    spec["ports"]["a"]["signals"]["TX"] = _RESERVED
                elif kind == "signal-role":
                    for instance in ("A1", "A2"):
                        group = lib["functions"][instance]
                        group[_RESERVED] = group.pop("TX")
                    for field in ("signals", "peer"):
                        group = spec["ports"]["a"][field]
                        group[_RESERVED] = group.pop("TX")
                else:
                    spec["modes"][_RESERVED] = spec["modes"].pop("run")
                    declared = {_RESERVED: _FULL}
                report = resources.solve(spec, lib)
                self.assertEqual(set(row["instance"] for row in report["assignments"].values()), {"A1", "B2"})
                self.verdict(report, lib, declared, "PASS")

    def test_existing_duplicate_missing_and_invalid_name_guards_remain(self):
        for candidates, message in ((["A1", "A1"], "无重复"), (["Missing"], "器件库未提供"),
                                    (["A1", "bad-name"], "资源标识符无效")):
            with self.subTest(candidates=candidates):
                spec, lib = _fixture()
                spec["ports"]["a"]["instances"] = candidates
                with self.assertRaisesRegex(ValueError, message):
                    resources.solve(spec, lib)
