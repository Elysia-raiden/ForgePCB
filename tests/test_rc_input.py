"""Synthetic tests; can also run after copying into the repo's tests/."""
from hashlib import sha256
import unittest

from forgepcb._rc_reference.rc_input import Refused, ac_capture, step_capture
from forgepcb._rc_reference import rc_measure as rc


AC = b" frequency \tv(y_out) v(y_out) \r\n 1e0 1.0 -0.25 \r\n2E+0 +.5 -.5"
STEP = b"time v(in_a) v(y_out)\n0 0 0\n.1 1 5.e-1\n"
AC_OPTIONS = dict(output_vector="v(y_out)", axis_unit="Hz", transfer_unit="V/V")
STEP_OPTIONS = dict(source_vector="v(in_a)", output_vector="v(y_out)", axis_unit="s", voltage_unit="V")


def pin(payload, ref="retained/synthetic/ac"):
    return rc.Source(ref, sha256(payload).hexdigest())


class AdapterTests(unittest.TestCase):
    def test_nonzero_samples_must_not_round_to_zero(self):
        for column in range(3):
            for tiny in (b"-1e-9999", b"0.1E-500"):
                fields = [b"0"] * 3
                fields[column] = tiny
                raw = STEP.replace(b"0 0 0", b" ".join(fields))
                with self.subTest(column=column, tiny=tiny), self.assertRaisesRegex(
                        Refused, "^invalid_sample_number$"):
                    step_capture(raw, source=pin(raw, "retained/synthetic/step"), **STEP_OPTIONS)
        raw = STEP.replace(b"0 0 0", b"-0e-9999 0.0E12 5e-324")
        data = step_capture(raw, source=pin(raw, "retained/synthetic/step"), **STEP_OPTIONS)
        self.assertEqual(data.points[0], (0.0, 0.0, 5e-324))

    def test_ac_and_step_product_types_and_lexical_order(self):
        ap, sp = pin(AC), pin(STEP, "retained/synthetic/step")
        self.assertEqual(ac_capture(AC, source=ap, **AC_OPTIONS),
                         rc.ACCapture(ap, ((1.0, 1.0, -.25), (2.0, .5, -.5)), "Hz", "V/V"))
        self.assertEqual(step_capture(STEP, source=sp, **STEP_OPTIONS),
                         rc.StepCapture(sp, ((0.0, 0.0, 0.0), (.1, 1.0, .5)), "s", "V"))

    def test_role_swaps_and_changed_bytes_with_independent_pins(self):
        for parser, options, good, other in (
            (ac_capture, AC_OPTIONS, AC, STEP), (step_capture, STEP_OPTIONS, STEP, AC),
        ):
            for blob in (other, good + b" "):
                with self.subTest(parser=parser.__name__, blob=blob):
                    with self.assertRaisesRegex(Refused, "^digest_mismatch$"):
                        parser(blob, source=pin(good), **options)
            with self.assertRaisesRegex(Refused, "^header_mismatch$"):
                parser(other, source=pin(other), **options)

    def test_exact_headers_and_vector_contract(self):
        for old, new in (
            (b"frequency", b"frequency[Hz]"),
            (b"v(y_out) v(y_out)", b"magnitude phase"),
            (b"v(y_out) v(y_out)", b"v(y_out) v(other)"),
            (b"frequency", b"Frequency"),
        ):
            data = AC.replace(old, new)
            with self.subTest(new=new), self.assertRaisesRegex(Refused, "^header_mismatch$"):
                ac_capture(data, source=pin(data), **AC_OPTIONS)
        reverse = STEP.replace(b"v(in_a) v(y_out)", b"v(y_out) v(in_a)")
        with self.assertRaisesRegex(Refused, "^header_mismatch$"):
            step_capture(reverse, source=pin(reverse), **STEP_OPTIONS)
        for aliased in ("v(y_out)", "v(Y_OUT)"):
            with self.subTest(aliased=aliased), self.assertRaisesRegex(Refused, "^vector_unverified$"):
                step_capture(STEP, source=pin(STEP), **(STEP_OPTIONS | {"source_vector": aliased}))

    def test_units_are_explicit_and_no_conversion(self):
        for parser, options, data, bad in (
            (ac_capture, AC_OPTIONS, AC, {"axis_unit": "kHz"}),
            (ac_capture, AC_OPTIONS, AC, {"transfer_unit": "dB"}),
            (step_capture, STEP_OPTIONS, STEP, {"axis_unit": "ms"}),
            (step_capture, STEP_OPTIONS, STEP, {"voltage_unit": "mV"}),
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(Refused, "^units_mismatch$"):
                parser(data, source=pin(data), **(options | bad))

    def test_non_decimal_and_nonfinite_samples(self):
        for val in (b"NaN", b"-inf", b"+1e9999", b"0x1p0", b"1_0", b"1,2", b"."):
            data = STEP.replace(b".1 1 ", b".1 " + val + b" ")
            with self.subTest(val=val), self.assertRaisesRegex(Refused, "^invalid_sample_number$"):
                step_capture(data, source=pin(data), **STEP_OPTIONS)

    def test_shape_and_nonprintable_data(self):
        for suffix, reason in (
            (b".1 2\n", "column_count_mismatch"), (b".1 2 3 4\n", "column_count_mismatch"),
            (b".1 2 3\r", "invalid_table_line"), (b".1 2 3\x0b\n", "invalid_table_line"),
            (b".1 2 3\x00\n", "invalid_table_line"), (b".1 2 \xc2\xa03\n", "invalid_table_line"),
            (b".1 2 3\n\n", "invalid_table_line"),
        ):
            data = STEP.split(b".1")[0] + suffix
            with self.subTest(suffix=suffix), self.assertRaisesRegex(Refused, "^" + reason + "$"):
                step_capture(data, source=pin(data), **STEP_OPTIONS)

    def test_row_envelope_includes_100k_but_not_100001(self):
        table_header = b"time v(in_a) v(y_out)\n"
        for count in (0, 1, 100_001):
            data = table_header + b"0 0 0\n" * count
            with self.subTest(count=count), self.assertRaisesRegex(Refused, "^sample_count_out_of_range$"):
                step_capture(data, source=pin(data), **STEP_OPTIONS)
        max_rows = table_header + b"0 0 0\n" * 100_000
        self.assertEqual(len(step_capture(max_rows, source=pin(max_rows), **STEP_OPTIONS).points), 100_000)

    def test_invalid_source_and_non_bytes(self):
        for src in (None, pin(AC, "with space"), rc.Source("ac", "bad")):
            with self.subTest(src=src), self.assertRaisesRegex(Refused, "^source_unverified$"):
                ac_capture(AC, source=src, **AC_OPTIONS)
        for value in (bytearray(AC), memoryview(AC), "not bytes", b" " * (16 * 1024 * 1024 + 1)):
            with self.assertRaisesRegex(Refused, "^invalid_payload$"):
                ac_capture(value, source=pin(AC), **AC_OPTIONS)

    def test_product_measurement_owns_axis_and_window_checks(self):
        data = b"frequency v(y_out) v(y_out)\n10 1 0\n2 0 -1"
        capture = ac_capture(data, source=pin(data), **AC_OPTIONS)
        result = rc.measure(rc.IdealRC(100, 1e-6, 0, "open"), ac=capture,
                            ac_window=rc.ACWindow(2, 10, 1.1))
        self.assertEqual(result.ac.gap, "ac_frequency_axis_non_increasing_or_nonpositive")
