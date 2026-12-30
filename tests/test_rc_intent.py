from dataclasses import replace
from decimal import Decimal
from unittest import TestCase

from forgepcb.rc_bracketed_endpoint import review_bracketed_rc
from test_rc_bracketed_endpoint_portable import synthetic_cut


class RCIntentTests(TestCase):
    def test_pre_and_post_have_distinct_expected_values(self):
        before = synthetic_cut(values=("3.3kΩ", "1uF"))
        after = synthetic_cut(values=("6.8kΩ", "1uF"))
        for cut, value in ((before, "3300"), (after, "6800")):
            for expected in ("3300", "6800"):
                selection = replace(cut["selection"], expected_resistance_ohm=Decimal(expected))
                result = review_bracketed_rc(**(cut | {"selection": selection}))
                if expected == value:
                    self.assertEqual(result["status"], "REFERENCE_ONLY", result)
                    self.assertEqual(result["declared_nominal_si"]["resistance_ohm"], int(value))
                    self.assertEqual(result["actual_calculation"]["status"], "MISSING_EVIDENCE")
                else:
                    self.assertEqual(result["reason"], "UNEXPECTED_COMPONENT_QUANTITY")
                    self.assertNotIn("endpoints", result)

    def test_independent_capacitance_and_invalid_expectations(self):
        data = synthetic_cut(values=("6.8kΩ", "470nF"))
        for value in (Decimal("470e-9"), Decimal("1e-6"), Decimal("NaN"),
                      Decimal("Infinity"), Decimal("-1"), True, None, 470e-9):
            selected = replace(data["selection"], expected_capacitance_f=value)
            result = review_bracketed_rc(**(data | {"selection": selected}))
            self.assertEqual(result["status"], "REFERENCE_ONLY" if value == Decimal("470e-9")
                             and type(value) is Decimal else "UNVERIFIED", result)
