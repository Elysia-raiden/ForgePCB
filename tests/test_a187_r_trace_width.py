import decimal
import json
import unittest

from forgepcb import board, routing
import test_routes as fixtures


class SavedTraceWidthTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.Routes()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.path = fixture.path
        self.stack = fixture.stack
        self.second_line = fixture.lines.splitlines(keepends=True)[1]
        self.rules = self.path.with_name("routing.json")

    def capture(self, literal, lo, hi=None, *, other_layer_error=False):
        line = fixtures.row("a", "LINE", fixtures.track("A"))
        raw = self.stack + line.replace('"width": 10,', f'"width": {literal},', 1)
        bounds = {"min": lo}
        if hi is not None:
            bounds["max"] = hi
        items = [fixtures.rule(nets=["A"], **bounds)]
        if other_layer_error:
            raw += self.second_line + fixtures.row("v", "VIA", {})
            items.append(fixtures.rule("b", ["B"], allow=[1]))
        spec = {"version": 1, "layers": 4, "rules": items}
        self.path.write_bytes(raw.encode("utf-8"))
        self.rules.write_bytes(json.dumps(spec, ensure_ascii=False).encode("utf-8"))
        return spec

    @staticmethod
    def context_state(ctx):
        return (ctx.prec, ctx.rounding, ctx.Emin, ctx.Emax, ctx.capitals, ctx.clamp,
                dict(ctx.flags), dict(ctx.traps))

    def observe(self, literal, lo, hi=None, **options):
        spec = self.capture(literal, lo, hi, **options)
        ctx = decimal.getcontext()
        before = self.context_state(ctx)
        model = board.load(self.path)
        self.assertEqual(self.context_state(ctx), before)
        self.assertEqual(model.copper, [1, 16, 15, 2])
        self.assertEqual((model.traces[0].key, model.traces[0].line, model.traces[0].layer), ("a", 10, 1))
        width = model.traces[0].width_nm
        self.assertIs(type(width), decimal.Decimal)
        report = routing.audit(model, spec)
        self.assertEqual(routing.check(self.path, self.rules, 5), report)
        self.assertEqual(self.context_state(ctx), before)
        return width, report

    def test_saved_literal_either_side_of_closed_rule_not_rounded_into_it(self):
        with decimal.localcontext(decimal.Context(prec=28)):
            for literal, key, exact in (
                ("9." + "9" * 28, "too_narrow", "253999." + "9" * 23 + "74600"),
                ("10." + "0" * 27 + "1", "too_wide", "254000." + "0" * 23 + "25400"),
                ("9." + "9" * 129, "too_narrow", "253999." + "9" * 124 + "74600"),
                ("10." + "0" * 128 + "1", "too_wide", "254000." + "0" * 124 + "25400"),
            ):
                with self.subTest(literal=literal):
                    width, report = self.observe(literal, "0.254mm", "10mil")
                    self.assertEqual(str(width), exact)
                    self.assertEqual(report["status"], "FAIL")
                    self.assertEqual(report["violations"], {key: 1})
                    sample = report["sample"][key][0]
                    self.assertEqual((sample["id"], sample["line"], sample["physical_layer"], sample["width_nm"]),
                                     ("a", 10, 1, exact))

    def test_context_rounding_exponent_traps_and_existing_flags_do_not_change(self):
        for rounding in (decimal.ROUND_DOWN, decimal.ROUND_UP, decimal.ROUND_HALF_EVEN):
            for trapped in (False, True):
                with self.subTest(rounding=rounding, trapped=trapped):
                    with decimal.localcontext(decimal.Context(prec=5, rounding=rounding)) as ctx:
                        ctx.flags[decimal.Clamped] = True
                        ctx.traps[decimal.Inexact] = trapped
                        ctx.traps[decimal.Rounded] = trapped
                        width, report = self.observe("3.55748", "90360nm")
                        self.assertEqual(str(width), "90359.99200")
                        self.assertEqual(report["violations"], {"too_narrow": 1})
        with decimal.localcontext(decimal.Context(prec=5, Emin=-9, Emax=3)) as ctx:
            ctx.flags[decimal.Subnormal] = True
            for signal in (decimal.Inexact, decimal.Rounded, decimal.Overflow, decimal.Underflow):
                ctx.traps[signal] = True
            width, report = self.observe("27e-1000000000", "1nm")
            self.assertEqual(width.as_tuple(), (0, (6, 8, 5, 8, 0, 0), -1000000000))
            self.assertEqual(report["violations"], {"too_narrow": 1})
            width, report = self.observe("10", "254000nm", "254000nm")
            self.assertEqual(str(width), "254000")
            self.assertEqual(report["status"], "PASS")

    def test_equal_integer_fraction_and_exponents_preserve_scale(self):
        with decimal.localcontext(decimal.Context(prec=28)):
            for literal, exact in (("10", "254000"), ("10.00", "254000.00"),
                                   ("1e1", "2.5400E+5"), ("1000e-2", "254000.00"),
                                   ("10." + "0" * 44, "254000." + "0" * 44)):
                with self.subTest(literal=literal):
                    width, report = self.observe(literal, "10mil", "254000nm")
                    self.assertEqual(str(width), exact)
                    self.assertEqual(report["status"], "PASS")

    def test_invalid_widths_and_independent_layer_finding_remain(self):
        with decimal.localcontext(decimal.Context(prec=28)):
            for literal in ("0", "-0.0", "-1", "1000000", "1.000001e6", "true", "null", '"10"', "NaN", "Infinity"):
                with self.subTest(literal=literal):
                    self.capture(literal, "10mil")
                    with self.assertRaisesRegex(ValueError, "第 10 行线宽无效"):
                        board.load(self.path)
            _, report = self.observe("9." + "9" * 28, "10mil", "10mil", other_layer_error=True)
            self.assertEqual((report["status"], report["checked_lines"], report["vias_not_checked"]), ("FAIL", 2, 1))
            self.assertEqual(report["violations"], {"too_narrow": 1, "layer": 1})
            layer = report["sample"]["layer"][0]
            self.assertEqual((layer["id"], layer["net"], layer["line"], layer["physical_layer"], layer["width_nm"]),
                             ("b", "B", 11, 2, "254000"))
