"""Wire-level regression of the public evaluate strict numeric display contract."""

from hashlib import sha256
import json
import unittest

from test_targeted_persistence import Synthetic


_PROPERTY = "/components/u1/props/NativeExtra"
_VALUE = "/components/u1/props/Value"
_ABSENT = object()
_A = "1.00000000000000000000001"
_B = "1.00000000000000000000002"


def _native_with_literal(fixture, role, token):
    """Place an exact synthetic input token without float-rounding on test setup."""
    if token is _ABSENT:
        return
    before = fixture.raw[role]
    marker = b'"props":{'
    if before.count(marker) != 1:
        raise AssertionError("synthetic native props shape changed")
    after = before.replace(marker, marker + b'"NativeExtra":' + token.encode("ascii") + b",", 1)
    envelope = fixture.by("EXPORT_" + role)
    digest = sha256(after).hexdigest()
    envelope["payload"].update(size=len(after), sha256=digest)
    fixture.transfer[role] = {"bytes": len(after), "sha256": digest, "event_id": envelope["event_id"]}
    fixture.raw[role] = after


class TargetedLiteralContract(unittest.TestCase):
    def _wire(self, before, after):
        fixture = Synthetic()
        for role, token in (("PRE_PCB", before), ("POST_PCB", after), ("REOPEN_PCB", after)):
            _native_with_literal(fixture, role, token)
        result = json.loads(json.dumps(fixture.run(), allow_nan=False))
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["no_product_or_hardware_release"])
        strict = result["strict_single_value"]
        self.assertTrue(strict["not_a_persistence_verdict"])
        self.assertEqual(strict["changes"]["sch"], [])
        changes = strict["changes"]["pcb"]
        keyed = {row["path"]: row for row in changes}
        self.assertEqual(len(keyed), len(changes))
        self.assertEqual((keyed[_VALUE]["before"], keyed[_VALUE]["after"]), ("2k", "3k"))
        self.assertNotIn("before_literal", keyed[_VALUE])
        self.assertNotIn("after_literal", keyed[_VALUE])
        return strict, keyed

    def _change(self, before, after, *, before_literal=_ABSENT, after_literal=_ABSENT):
        strict, rows = self._wire(before, after)
        self.assertEqual((strict["status"], strict["reason"]), ("REJECT", "NOT_STRICT_SINGLE_VALUE"))
        self.assertEqual(set(rows), {_VALUE, _PROPERTY})
        row = rows[_PROPERTY]
        for side, raw, expected in (("before", before, before_literal), ("after", after, after_literal)):
            with self.subTest(side=side):
                self.assertIs(row[side + "_present"], raw is not _ABSENT)
                field = side + "_literal"
                if expected is _ABSENT:
                    self.assertNotIn(field, row)
                else:
                    self.assertIn(field, row)
                    self.assertEqual(row[field], expected)
                if raw is _ABSENT or raw == "null":
                    self.assertIsNone(row[side])

    def test_missing_to_decimal_keeps_only_after_literal(self):
        self._change(_ABSENT, _B, after_literal=_B)

    def test_decimal_to_missing_keeps_only_before_literal(self):
        self._change(_A, _ABSENT, before_literal=_A)

    def test_different_list_lengths_keep_all_nested_numeric_tokens(self):
        before = f'[ {_A}, {{ "n": 1e-999 }} ]'
        after = f'[ {_B}, {{ "n": 2e-999 }}, -0 ]'
        self._change(before, after, before_literal=f'[{_A},{{"n":1e-999}}]',
                     after_literal=f'[{_B},{{"n":2e-999}},-0]')

    def test_object_to_scalar_preserves_both_sides(self):
        before = f'{{ "nested": [ {_A}, 9007199254740993 ] }}'
        self._change(before, _B, before_literal=f'{{"nested":[{_A},9007199254740993]}}', after_literal=_B)

    def test_scalar_to_object_preserves_both_sides(self):
        after = f'{{"nested":[{_B},-0]}}'
        self._change(_A, after, before_literal=_A, after_literal=after)

    def test_nonnumeric_container_omits_literal(self):
        self._change('{"nested":[true,null,"2"]}', "3", after_literal="3")

    def test_integer_signed_zero_is_a_literal_change(self):
        self._change("-0", "0", before_literal="-0", after_literal="0")

    def test_adjacent_integers_outside_exact_float_precision_keep_tokens(self):
        self._change("9007199254740992", "9007199254740993",
                     before_literal="9007199254740992", after_literal="9007199254740993")

    def test_explicit_null_present_and_integer_literal_not_omitted(self):
        self._change("null", "17", after_literal="17")

    def test_direct_precise_decimals_keep_distinct_literal_fields(self):
        self._change(_A, _B, before_literal=_A, after_literal=_B)

    def test_strings_that_look_numeric_are_not_numeric_literals(self):
        self._change('"17"', '"18"')

    def test_identical_precise_numeric_token_remains_unchanged(self):
        strict, rows = self._wire(_B, _B)
        self.assertEqual((strict["status"], strict["reason"]), ("PASS", None))
        self.assertEqual(set(rows), {_VALUE})


if __name__ == "__main__":
    unittest.main()
