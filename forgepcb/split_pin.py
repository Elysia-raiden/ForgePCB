"""Partition one already-bound physical UID using independently evidenced rows."""
from dataclasses import dataclass
import re


_HASH = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{16}|[0-9a-f]{32}")


class Rejected(ValueError):
    """The supplied evidence cannot establish one exact physical partition."""


@dataclass(frozen=True)
class BoardScope:
    cut: str
    board: str
    schematic: str
    pcb: str


@dataclass(frozen=True)
class BoundBoard:
    scope: BoardScope
    pages: tuple[str, ...]


@dataclass(frozen=True)
class PinAtom:
    number: str
    atom: str


@dataclass(frozen=True)
class SymbolUnit:
    unit: str
    pins: tuple[PinAtom, ...]


@dataclass(frozen=True)
class LocalSymbol:
    scope: BoardScope
    page: str
    device: str
    symbol: str
    section_sha256: str
    units: tuple[SymbolUnit, ...]


@dataclass(frozen=True)
class UnitPlacement:
    scope: BoardScope
    uid: str
    page: str
    instance: str
    unit: str
    device: str
    symbol: str


@dataclass(frozen=True)
class DirectEntity:
    scope: BoardScope
    uid: str
    device: str
    symbol: str
    pins: tuple[str, ...]


@dataclass(frozen=True)
class PcbEntity:
    scope: BoardScope
    uid: str
    device: str
    pins: tuple[str, ...]
    symbol: str | None = None


@dataclass(frozen=True)
class UnitPartition:
    page: str
    instance: str
    unit: str
    pins: tuple[PinAtom, ...]


@dataclass(frozen=True)
class Partition:
    scope: BoardScope
    uid: str
    device: str
    symbol: str
    units: tuple[UnitPartition, ...]
    pcb_symbol_observed: bool


def _need(ok, reason):
    if not ok:
        raise Rejected(reason)


def _text(value):
    return type(value) is str and 0 < len(value) <= 256 and value.isprintable() and value.strip() == value


def _text_set(rows, reason):
    _need(type(rows) is tuple and 0 < len(rows) <= 4096 and all(map(_text, rows)), reason)
    values = set(rows)
    _need(len(values) == len(rows), reason)
    return values


def _scope(scope):
    if type(scope) is not BoardScope:
        return False
    ids = (scope.board, scope.schematic, scope.pcb)
    return _text(scope.cut) and all(map(_uuid, ids)) and len(set(ids)) == len(ids)


def _uuid(value):
    return type(value) is str and _UUID.fullmatch(value) is not None


def _on_board(actual, expected):
    return _scope(actual) and actual == expected


def _symbol_shape(decl):
    reason = "invalid_local_symbol_declaration"
    _need(type(decl.section_sha256) is str and _HASH.fullmatch(decl.section_sha256) is not None, reason)
    _need(type(decl.units) is tuple and 2 <= len(decl.units) <= 64, reason)
    atoms, numbers, units = set(), set(), {}
    for unit in decl.units:
        _need(type(unit) is SymbolUnit and _text(unit.unit) and unit.unit not in units and type(unit.pins) is tuple
              and 0 < len(unit.pins) <= 4096, reason)
        mapping = {}
        for pin in unit.pins:
            _need(type(pin) is PinAtom and _text(pin.number) and _text(pin.atom), reason)
            _need(pin.number not in numbers, "physical_pin_repeated_in_symbol")
            _need(pin.atom not in atoms, "symbol_pin_atom_repeated")
            numbers.add(pin.number)
            atoms.add(pin.atom)
            mapping[pin.number] = pin.atom
        units[unit.unit] = mapping
    return units


def partition_pins(bound, *, uid, placements, declarations, direct, pcb):
    """Return an exact immutable partition or reject. No authority is inferred.

    Each declaration is the caller's attested full local symbol for that page.
    The board/cut binding is an upstream input, not reissued here. The direct
    entity declares its symbol; a saved PCB may only expose its device.
    """
    _need(type(bound) is BoundBoard and _scope(bound.scope) and _text(uid), "single_board_scope_unverified")
    pages = _text_set(bound.pages, "single_board_pages_unverified")
    _need(all(map(_uuid, pages)) and not pages.intersection((bound.scope.board, bound.scope.schematic, bound.scope.pcb)),
          "single_board_pages_unverified")
    scope = bound.scope
    _need(type(direct) is DirectEntity and type(pcb) is PcbEntity
          and _on_board(direct.scope, scope) and _on_board(pcb.scope, scope), "physical_side_scope_mismatch")
    _need(_text(direct.uid) and _text(pcb.uid) and direct.uid == pcb.uid == uid
          and _text(direct.device) and _text(pcb.device) and direct.device == pcb.device
          and _uuid(direct.symbol) and (pcb.symbol is None or _uuid(pcb.symbol) and pcb.symbol == direct.symbol),
          "physical_side_identity_mismatch")
    direct_pins = _text_set(direct.pins, "invalid_direct_physical_pins")
    pcb_pins = _text_set(pcb.pins, "invalid_pcb_physical_pins")

    _need(type(placements) is tuple and 2 <= len(placements) <= 64, "placements_unverified")
    seen_owners, seen_units = set(), set()
    for placement in placements:
        _need(type(placement) is UnitPlacement and _on_board(placement.scope, scope)
              and _text(placement.page) and placement.page in pages, "placement_scope_mismatch")
        _need(all(map(_text, (placement.uid, placement.instance, placement.unit, placement.device, placement.symbol)))
              and (placement.uid, placement.device, placement.symbol) == (uid, direct.device, direct.symbol),
              "placement_identity_mismatch")
        local_owner = placement.page, placement.instance
        _need(local_owner not in seen_owners, "repeated_page_instance")
        _need(placement.unit not in seen_units, "repeated_symbol_unit")
        seen_owners.add(local_owner)
        seen_units.add(placement.unit)

    used_pages = {p.page for p in placements}
    _need(type(declarations) is tuple and len(declarations) == len(used_pages), "missing_or_extra_local_symbol")
    local, reference = {}, None
    for decl in declarations:
        _need(type(decl) is LocalSymbol and _on_board(decl.scope, scope)
              and _text(decl.page) and decl.page in used_pages and decl.page not in local,
              "local_symbol_scope_mismatch")
        _need(_text(decl.device) and _text(decl.symbol)
              and (decl.device, decl.symbol) == (direct.device, direct.symbol), "local_symbol_identity_mismatch")
        shape = _symbol_shape(decl)
        sealed = decl.section_sha256, shape
        if reference is None:
            reference = sealed
        _need(sealed == reference, "local_symbol_declarations_disagree")
        local[decl.page] = shape
    _need(set(local) == used_pages and reference is not None, "missing_or_extra_local_symbol")
    _need(seen_units == set(reference[1]), "declared_units_not_exactly_placed")

    result, claimed = [], set()
    for position in sorted(placements, key=lambda p: (p.page, p.instance, p.unit)):
        pins = local[position.page][position.unit]
        _need(not claimed.intersection(pins), "physical_pin_repeated_in_placement")
        claimed.update(pins)
        result.append(UnitPartition(position.page, position.instance, position.unit,
                                    tuple(PinAtom(number, pins[number]) for number in sorted(pins))))
    _need(claimed == direct_pins == pcb_pins, "physical_pin_sets_disagree")
    return Partition(scope, uid, direct.device, direct.symbol, tuple(result), pcb.symbol is not None)
