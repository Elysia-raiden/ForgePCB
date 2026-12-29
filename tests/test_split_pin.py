"""Portable synthetic checks for the pure partition; standard library only."""
from dataclasses import replace
import unittest

from forgepcb.split_pin import (BoardScope, BoundBoard, DirectEntity, LocalSymbol, PcbEntity, PinAtom, Rejected,
                       SymbolUnit, UnitPlacement, partition_pins)


def uuid(n):
    return f"{n:032x}"


class Example:
    def __init__(self):
        scope = BoardScope("frozen-cut", uuid(1), uuid(2), uuid(3))
        self.bound = BoundBoard(scope, (uuid(4), uuid(5), uuid(6)))
        units = (SymbolUnit("M.1", (PinAtom("01", "a1"), PinAtom("1", "a2"))),
                 SymbolUnit("M.2", (PinAtom("B1", "b1"), PinAtom("A1", "b2"))))
        self.placements = tuple(UnitPlacement(scope, "physical-uid", page, "e7", unit.unit, "device", uuid(7))
                                for page, unit in zip(self.bound.pages, units))
        self.local = tuple(LocalSymbol(scope, p.page, p.device, p.symbol, "a" * 64, units)
                           for p in self.placements)
        pins = ("B1", "01", "A1", "1")
        self.direct = DirectEntity(scope, "physical-uid", "device", uuid(7), pins)
        self.pcb = PcbEntity(scope, "physical-uid", "device", pins[::-1])

    def partition(self, **overrides):
        return partition_pins(bound=overrides.pop("bound", self.bound),
                              **(dict(uid=self.direct.uid, placements=self.placements, declarations=self.local,
                                      direct=self.direct, pcb=self.pcb) | overrides))


class SplitTests(unittest.TestCase):
    def rejects(self, x, why, **overrides):
        with self.assertRaisesRegex(Rejected, "^" + why + "$"):
            x.partition(**overrides)

    def test_partition_by_page_instance_unit_and_literal_number(self):
        x = Example()
        outcome = x.partition()
        self.assertEqual([(r.page, r.instance, r.unit, [p.number for p in r.pins]) for r in outcome.units],
                         [(uuid(4), "e7", "M.1", ["01", "1"]), (uuid(5), "e7", "M.2", ["A1", "B1"])])
        self.assertFalse(outcome.pcb_symbol_observed)
        self.assertTrue(x.partition(pcb=replace(x.pcb, symbol=x.direct.symbol)).pcb_symbol_observed)
        permuted = tuple(replace(d, units=tuple(replace(u, pins=u.pins[::-1]) for u in d.units[::-1]))
                         for d in x.local[::-1])
        self.assertEqual(outcome, x.partition(placements=x.placements[::-1], declarations=permuted))

    def test_board_page_scope_and_same_bare_uid_are_independent(self):
        x = Example()
        a, b = x.placements
        altered = replace(x.bound.scope, board=uuid(77))
        self.rejects(x, "physical_side_scope_mismatch", pcb=replace(x.pcb, scope=altered))
        self.rejects(x, "placement_scope_mismatch", placements=(a, replace(b, scope=altered)))
        self.rejects(x, "placement_scope_mismatch", placements=(a, replace(b, page=uuid(77))))
        self.rejects(x, "local_symbol_scope_mismatch",
                     declarations=(x.local[0], replace(x.local[1], scope=replace(x.bound.scope, cut="older-cut"))))
        self.rejects(x, "single_board_pages_unverified", bound=replace(x.bound, pages=("a title", uuid(4))))

    def test_device_symbol_uid_keys_are_exact_in_each_role(self):
        x = Example()
        a, b = x.placements
        for change in ({"device": "other"}, {"symbol": uuid(8)}, {"uid": "other"}):
            self.rejects(x, "placement_identity_mismatch", placements=(a, replace(b, **change)))
        self.rejects(x, "physical_side_identity_mismatch", pcb=replace(x.pcb, symbol=uuid(8)))
        self.rejects(x, "physical_side_identity_mismatch", direct=replace(x.direct, device="other"))
        self.rejects(x, "local_symbol_identity_mismatch", declarations=(x.local[0], replace(x.local[1], device="other")))

    def test_cannot_borrow_missing_local_symbol_or_replace_part(self):
        x = Example()
        self.rejects(x, "missing_or_extra_local_symbol", declarations=x.local[:1])
        self.rejects(x, "local_symbol_scope_mismatch", declarations=(x.local[0], x.local[0]))
        a, b = x.placements
        self.rejects(x, "repeated_symbol_unit", placements=(a, replace(b, unit=a.unit)))
        self.rejects(x, "repeated_page_instance", placements=(a, replace(b, page=a.page, instance=a.instance)))
        self.rejects(x, "declared_units_not_exactly_placed", placements=(a, replace(b, unit="missing unit")))

    def test_full_local_definition_and_its_source_digest_must_agree(self):
        x = Example()
        a, b = x.local
        self.rejects(x, "local_symbol_declarations_disagree",
                     declarations=(a, replace(b, section_sha256="b" * 64)))
        u, v = b.units
        changed = replace(v, pins=(replace(v.pins[0], atom="other"), v.pins[1]))
        self.rejects(x, "local_symbol_declarations_disagree", declarations=(a, replace(b, units=(u, changed))))
        extra = SymbolUnit("M.3", (PinAtom("77", "new"),))
        self.rejects(x, "declared_units_not_exactly_placed",
                     declarations=tuple(replace(d, units=d.units + (extra,)) for d in x.local))

    def test_symbol_overlap_rejects_even_when_both_sides_look_complete(self):
        x = Example()
        for atom, number, reason in (("new", "1", "physical_pin_repeated_in_symbol"),
                                     ("a1", "77", "symbol_pin_atom_repeated")):
            local = tuple(replace(d, units=(d.units[0], replace(d.units[1], pins=d.units[1].pins +
                                                                 (PinAtom(number, atom),)))) for d in x.local)
            self.rejects(x, reason, declarations=local)

    def test_both_physical_sides_full_literal_equality(self):
        x = Example()
        self.rejects(x, "physical_pin_sets_disagree", direct=replace(x.direct, pins=x.direct.pins[:-1]))
        self.rejects(x, "physical_pin_sets_disagree", pcb=replace(x.pcb, pins=x.pcb.pins[:-1] + ("extra",)))
        self.rejects(x, "invalid_direct_physical_pins", direct=replace(x.direct, pins=x.direct.pins + ("1",)))
        self.rejects(x, "invalid_pcb_physical_pins", pcb=replace(x.pcb, pins=(" 1",) + x.pcb.pins[1:]))


if __name__ == "__main__":
    unittest.main()
