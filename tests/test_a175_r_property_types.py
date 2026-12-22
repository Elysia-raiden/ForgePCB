"""Keep the existing property review type-aware for direct JSON bool/number values."""

import ast
import json
from pathlib import Path
from unittest import TestCase

from forgepcb import nets


_BOM = "Add into BOM"
_MISSING = object()


def _public_fixture():
    # The public test module imports CLI helpers. Reuse only its two literal
    # constructors, without importing or running the rest of that module.
    path = Path(__file__).with_name("test_nets.py")
    nodes = [node for node in ast.parse(path.read_bytes()).body
             if isinstance(node, ast.FunctionDef) and node.name in ("item", "fixture")]
    assert [node.name for node in nodes] == ["item", "fixture"]
    namespace = {"__builtins__": {}}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "public test_nets item/fixture", "exec"), namespace)
    return namespace["fixture"]()


def _canonical(value):
    # JSON spelling distinguishes true, 1, 1.0 and -0.0; Python equality alone does not.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _two(left, right):
    a, b = _public_fixture(), _public_fixture()
    for side, props in ((a, left), (b, right)):
        side["components"]["id2"]["props"].update({key: value for key, value in props.items()
                                                  if value is not _MISSING})
    return a, b


class PropertyTypeTests(TestCase):
    def expect(self, left, right, expected):
        data = _canonical({"ok": True, "value": {"sch": left, "pcb": right}}).encode("utf-8")
        a, b, evidence = nets.decode(data)
        self.assertIsNone(evidence)
        for key in a["B"].attrs:
            for parsed, original in ((a, left), (b, right)):
                orig = original["components"]["id2"]["props"].get(key)
                self.assertIs(type(parsed["B"].attrs[key]), type(orig))
        for uid in a:
            self.assertEqual(a[uid].pins, b[uid].pins)
        self.assertEqual(a["A"], b["A"])
        self.assertEqual(a["C"], b["C"])
        self.assertEqual(_canonical(list(nets.changes(a, b))),
                         _canonical([["property", row] for row in expected]))
        count = len(expected)
        for limit in (0, 1, 5):
            report = nets.check(a, b, limit=limit)
            comparison = nets.compare(a, b, limit=limit)
            self.assertEqual(report["counts"], {"property": count} if count else {})
            self.assertEqual(_canonical(report["sample"]),
                             _canonical({"property": expected[:limit]} if count else {}))
            self.assertEqual(report["omitted"], max(0, count - limit))
            self.assertEqual((report["properties"], report["connectivity"]),
                             ("REVIEW" if count else "MATCH", "PASS"))
            self.assertEqual(_canonical(comparison),
                             _canonical({k: v for k, v in report.items() if k not in ("properties", "connectivity")}))

    def one_field(self, a, b, changed):
        left, right = _two({_BOM: a}, {_BOM: b})
        va = None if a is _MISSING else a
        vb = None if b is _MISSING else b
        self.expect(left, right, [["R1", _BOM, va, vb]] if changed else [])
        self.expect(right, left, [["R1", _BOM, vb, va]] if changed else [])
        self.expect(left, left, [])

    def test_direct_equal_boolean_and_numeric_spelling_still_requires_review(self):
        for a, b in ((True, 1), (False, 0), (True, 1.0), (False, 0.0), (False, -0.0)):
            with self.subTest(a=a, b=b):
                self.one_field(a, b, True)

    def test_all_and_only_original_five_properties_keep_order_and_literals(self):
        fields = ("Device", "Footprint", "Manufacturer Part", "Value", _BOM)
        pairs = ((True, 1), (False, 0), (True, 1.0), (False, -0.0), (False, 0.0))
        left, right = _two(dict(zip(fields, (a for a, _ in pairs), strict=True)),
                          dict(zip(fields, (b for _, b in pairs), strict=True)))
        self.expect(left, right, [["R1", field, a, b] for field, (a, b) in zip(fields, pairs, strict=True)])
        self.expect(right, left, [["R1", field, b, a] for field, (a, b) in zip(fields, pairs, strict=True)])
        self.expect(left, left, [])
        self.expect(*_two({"Name": True, "outside": False}, {"Name": 1, "outside": 0}), [])

    def test_unequal_literals_still_produce_exactly_one_property_issue(self):
        for a, b in ((False, 1), (True, 2.0), (True, False), (0, 2.0), ("one", "two"),
                     (True, "true"), (1, "1"), (_MISSING, 1), (None, True)):
            with self.subTest(a=a, b=b):
                self.one_field(a, b, True)

    def test_compatibility_of_numeric_string_missing_and_nested_values(self):
        for a, b, changed in ((0, 0.0, False), (1, 1.0, False), (True, True, False),
                              ("1", "1", False), (None, _MISSING, False),
                              ({"items": [True]}, {"items": [1]}, False),
                              ([False], [0.0], False), ({"value": True}, {"value": 2}, True)):
            with self.subTest(a=a, b=b):
                self.one_field(a, b, changed)
