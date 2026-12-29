"""Compound native IDs stay exact across record-ticket arbitration."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import board


class RecordIdentityTests(TestCase):
    def test_fractional_key_is_a_number_not_a_string(self):
        raw = '[ "FONT", "等宽 \\"字体\\"", 4.5, 10, {"nested": [0.125, true, null]} ]'
        expected = '["FONT","等宽 \\"字体\\"",4.5,10,{"nested":[0.125,true,null]}]'
        self.assertEqual(board.normalized(raw), expected)
        self.assertEqual(board.normalized(expected), expected)
        self.assertNotEqual(board.normalized('["FONT","4.5"]'), board.normalized('["FONT",4.5]'))

    def test_exact_fractional_keys_do_not_collide_and_integer_keys_keep_shape(self):
        a = board.normalized('["FONT", 4.50000000000000001]')
        b = board.normalized('["FONT", 4.50000000000000002]')
        self.assertEqual((a, b), ('["FONT",4.50000000000000001]', '["FONT",4.50000000000000002]'))
        self.assertNotEqual(a, b)
        self.assertEqual(board.normalized('[ "PAD_NET", "01", 1 ]'), '["PAD_NET","01",1]')
        self.assertEqual(board.normalized("wire-01"), "wire-01")

    def test_later_ticket_only_retires_the_exact_compound_key(self):
        def row(head, body):
            return json.dumps(head, ensure_ascii=False) + "||" + json.dumps(body) + "|\n"

        def version(kind, key, ticket, layer):
            return row({"type": kind, "id": key, "ticket": ticket}, {"layer": layer})

        cut = row({"type":"DOCHEAD"}, {"docType":"PCB","uuid":"test-board","client":"editor"})
        cut += version("LAYER", '["kept", 4.50000000000000001]', 1, 1)
        cut += version("LAYER", '["kept", 4.50000000000000002]', 1, 2)
        cut += version("FONT", '[ "kept",4.50000000000000001 ]', 2, 3)
        with TemporaryDirectory() as folder:
            path = Path(folder, "board.epcb2")
            path.write_bytes(cut.encode("utf-8"))
            [active] = list(board.records(path))
            self.assertEqual(active, ("LAYER", '["kept",4.50000000000000002]', {"layer":2}, 3))
            self.assertEqual(path.read_bytes(), cut.encode("utf-8"))

    def test_non_json_numeric_constants_are_not_identifiers(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                board.normalized('["FONT",'+token+']')

    def test_exact_decimals_are_idempotent_without_becoming_integer_tokens(self):
        groups = (("4.5", "4.50", "45e-1"), ("5.0", "5e0", "50e-1"),
                  ("0.0", "-0e0", "0e-18"), ("-3.0", "-30e-1", "-3.00"))
        for terms in groups:
            with self.subTest(terms=terms):
                ids = {board.normalized('["FONT",'+part+']') for part in terms}
                self.assertEqual(ids, {'["FONT",'+terms[0]+']'})
                (key,) = ids
                self.assertEqual(board.normalized(key), key)
        self.assertNotEqual(board.normalized('["LAYER",5e0]'), board.normalized('["LAYER",5]'))
        self.assertIsNot(type(board.decode(board.normalized('["LAYER",5e0]'))[1]), int)

    def test_huge_exponents_do_not_expand_and_equivalent_decimal_tickets_overlap(self):
        self.assertEqual(board.normalized('["FONT",1.0e1000000000]'), '["FONT",1E+1000000000]')
        self.assertEqual(board.normalized('["FONT",1.0e-1000000000]'), '["FONT",1E-1000000000]')

        def row(head, body):
            return json.dumps(head) + "||" + json.dumps(body) + "|" + chr(10)
        cut = row({"type":"DOCHEAD"}, {"docType":"PCB","uuid":"board","client":"editor"})
        cut += row({"type":"LAYER","id":'["font",4.50]',"ticket":1}, {"layer":2})
        cut += row({"type":"LAYER","id":'["font",45e-1]',"ticket":2}, {"layer":1})
        with TemporaryDirectory() as folder:
            path = Path(folder, "native.epcb2")
            path.write_bytes(cut.encode())
            self.assertEqual(list(board.records(path)), [("LAYER", '["font",4.5]', {"layer":1}, 3)])

    def test_context_precision_and_capitals_do_not_change_keys(self):
        from decimal import localcontext
        terms = {"1.0e1000000000": "1E+1000000000", "1.0e-1000000000": "1E-1000000000",
                 "10.0": "1E+1", "4.50000000000000001": "4.50000000000000001"}
        with localcontext() as ctx:
            ctx.capitals = 0
            ctx.prec = 1
            for old, expected in terms.items():
                with self.subTest(old=old):
                    normalized = board.normalized('["FONT",'+old+']')
                    self.assertEqual(normalized, '["FONT",'+expected+']')
                    self.assertEqual(board.normalized(normalized), normalized)
