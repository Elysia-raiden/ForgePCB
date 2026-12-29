"""Derive split-pin claims from independently pinned, same-carrier saved bytes.

Caller-retained pins are provenance inputs, not minted by this adapter. There
is deliberately no pin-number/atom list or symbol shape in a request. Reading
the projection does not authenticate a pin issuer or grant project approval.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import re

from . import board, jlc_adapter, native_files
from .split_pin import BoardScope, BoundBoard, LocalSymbol, PinAtom, SymbolUnit, UnitPlacement, partition_pins


_HASH = re.compile(r"[0-9a-f]{64}")
_NOTE = {"UID": "Unique ID", "DEVICE": "Device", "SYMBOL": "Symbol"}


class SourceError(ValueError):
    """Bounded reasons; no input payload, no partial evidence."""


@dataclass(frozen=True)
class SectionPin:
    role: str
    uuid: str
    head_line: int
    end_line: int
    sha256: str


@dataclass(frozen=True)
class PagePin:
    relative_path: str
    page_uuid: str
    sha256: str
    embedded: tuple[SectionPin, ...]


@dataclass(frozen=True)
class RetainedSources:
    """Independently pinned source set, scoped to one already-bound cut."""

    scope: BoardScope
    pages: tuple[PagePin, ...]


@dataclass(frozen=True)
class SavedCarrier:
    relative_path: str
    data: bytes


@dataclass(frozen=True)
class LocalObject:
    page_uuid: str
    component: str


@dataclass(frozen=True)
class PinOrigin:
    unit: str
    number: str
    atom: str
    pin_line: int
    number_line: int


@dataclass(frozen=True)
class CarrierWitness:
    carrier: str
    page_uuid: str
    page_sha256: str
    page_dochead_line: int
    component: str
    component_line: int
    uid_line: int
    device_line: int
    symbol_line: int
    device: SectionPin
    symbol: SectionPin
    device_meta_line: int
    symbol_meta_line: int
    pins: tuple[PinOrigin, ...]


@dataclass(frozen=True)
class SourceBindings:
    placements: tuple[UnitPlacement, ...]
    declarations: tuple[LocalSymbol, ...]
    witnesses: tuple[CarrierWitness, ...]


@dataclass(frozen=True)
class _Section:
    role: str
    uuid: str
    first: int
    last: int
    start: int
    end: int


def _need(condition, reason):
    if not condition:
        raise SourceError(reason)


def _label(x):
    return native_files._label(x)


def _sha(x):
    return type(x) is str and _HASH.fullmatch(x) is not None


def _line_head(physical, first):
    line = physical.decode("utf-8-sig" if first else "utf-8").removesuffix("\n").removesuffix("\r")
    if not line.strip():
        return None
    head, sep, tail = board._partition_record(line)
    _need(sep and (tail.endswith("|") or
          not physical.endswith((b"\r", b"\n")) and tail.endswith("}")), "invalid_native_envelope")
    return jlc_adapter._object(head), tail.removesuffix("|")


def _frame(data):
    """Preserve exact raw offsets and physical line numbers; no reserialization."""
    sections, uuids, active = {}, set(), None
    offset = 0
    for line, physical in enumerate(BytesIO(data), 1):
        current = offset
        offset += len(physical)
        parsed = _line_head(physical, line == 1)
        if not parsed:
            continue
        head, tail = parsed
        if head.get("type") != "DOCHEAD":
            _need(active is not None, "row_without_document")
            continue
        _need(not {"id", "pend", "revoke"} & head.keys(), "invalid_document_header")
        if active is not None:
            role, uid, first, start = active
            sections[role, uid] = _Section(role, uid, first, line-1, start, current)
        body = jlc_adapter._object(tail)
        role, uid = body.get("docType"), body.get("uuid")
        _need(_label(role) and _label(uid) and uid not in uuids, "ambiguous_local_document")
        uuids.add(uid)
        active = (role, uid, line, current)
    _need(active is not None, "missing_local_document")
    role, uid, first, start = active
    sections[role, uid] = _Section(role, uid, first, line, start, offset)
    return sections


def _records(data, section):
    """Only current unambiguous rows. Histories or tombstones need another reader."""
    out = {}
    for line, physical in enumerate(BytesIO(data[section.start:section.end]), section.first):
        if line == section.first:
            continue
        parsed = _line_head(physical, False)
        if not parsed:
            continue
        h, tail = parsed
        rid, kind, ticket = h.get("id"), h.get("type"), h.get("ticket")
        _need(kind != "DOCHEAD" and _label(kind) and _label(rid) and rid not in out
              and tail and type(ticket) is int and ticket >= 0 and not {"pend", "revoke"} & h.keys(),
              "ambiguous_or_historical_local_records")
        out[rid] = (kind, line, jlc_adapter._object(tail))
    return out


def _direct(body):
    return (native_files._local_page_row(body)
            and not {"documentUuid", "documentId", "pageUuid", "sheetUuid", "docUuid",
                     "schematicPageUuid"} & body.keys())


def _checked_section(data, sections, pin):
    section = sections.get((pin.role, pin.uuid))
    _need(section is not None, "missing_required_same_carrier_section")
    _need((section.first, section.last) == (pin.head_line, pin.end_line)
          and sha256(data[section.start:section.end]).hexdigest() == pin.sha256,
          "same_carrier_section_pin_mismatch")
    return section


def _meta(records):
    matches = [r for k, r in records.items() if r[0] == "META" and k == "META"]
    _need(len(matches) == 1 and sum(r[0] == "META" for r in records.values()) == 1,
          "ambiguous_local_meta")
    return matches[0]


def _owner_props(records, request):
    owner = records.get(request.component)
    _need(owner is not None and owner[0] == "COMPONENT", "missing_local_component")
    _, line, body = owner
    embedded = body.get("attrs", {})
    _need(type(embedded) is dict and _direct(body) and not body.get("parentId")
          and not embedded.get("Reuse Block"), "unscoped_local_component")
    props = defaultdict(list)
    for kind, attr_line, item in records.values():
        if kind != "ATTR" or item.get("parentId") != request.component:
            continue
        key = item.get("key")
        if key in ("Unique ID", "Device", "Symbol", "Reuse Block"):
            _need(_direct(item), "unscoped_local_component_attribute")
            props[key].append((attr_line, item.get("value")))
    _need(not any(v for _, v in props["Reuse Block"]), "unscoped_local_component")
    for key in _NOTE.values():
        if key in embedded:
            props[key].append((line, embedded[key]))
        _need(len(props[key]) == 1 and _label(props[key][0][1]), "missing_or_ambiguous_local_identity")
    _need(_label(body.get("partId")), "missing_component_part")
    return line, body["partId"], props


def _symbol_units(records):
    _, meta_line, meta = _meta(records)
    _need(type(meta.get("docType")) is int and meta["docType"] == 2, "nonphysical_local_symbol")
    units = {atom: [] for atom, (kind, _, _) in records.items() if kind == "PART"}
    _need(2 <= len(units) <= 64, "invalid_symbol_parts")
    pins = {atom: (line, body) for atom, (kind, line, body) in records.items() if kind == "PIN"}
    attrs = defaultdict(list)
    for kind, line, body in records.values():
        if kind == "ATTR" and body.get("key") == "Pin Number":
            parent = body.get("parentId")
            _need(_label(parent) and parent in pins and _direct(body), "unscoped_physical_pin_number")
            attrs[parent].append((line, body))
    origins, numbers = [], set()
    for atom, (line, pin) in pins.items():
        part = pin.get("partId")
        _need(_label(part) and part in units and _direct(pin), "unscoped_symbol_pin")
        rows = attrs[atom]
        _need(len(rows) == 1, "missing_or_duplicate_pin_number_attribute")
        number_line, body = rows[0]
        number = body.get("value")
        _need(body.get("partId") == part and _label(number), "pin_number_unit_mismatch")
        _need(number not in numbers, "physical_pin_repeated_in_symbol")
        numbers.add(number)
        units[part].append(PinAtom(number, atom))
        origins.append(PinOrigin(part, number, atom, line, number_line))
    _need(all(units.values()), "missing_unit_pins")
    return tuple(SymbolUnit(k, tuple(v)) for k, v in sorted(units.items())), tuple(origins), meta_line


def _read(bound, retained, carriers, *, uid, requested):
    _need(type(bound) is BoundBoard and type(bound.scope) is BoardScope
          and _label(bound.scope.cut) and all(_label(x) for x in (bound.scope.board, bound.scope.schematic, bound.scope.pcb))
          and type(bound.pages) is tuple and all(map(_label, bound.pages)) and len(set(bound.pages)) == len(bound.pages)
          and type(retained) is RetainedSources and retained.scope == bound.scope and _label(uid),
          "retained_cut_scope_mismatch")
    _need(type(requested) is tuple and 2 <= len(requested) <= 64
          and all(type(r) is LocalObject and _label(r.page_uuid) and _label(r.component) for r in requested)
          and len(set(requested)) == len(requested), "invalid_local_object_request")
    pages = {r.page_uuid for r in requested}
    _need(pages <= set(bound.pages), "unbound_schematic_page")
    # The register covers the whole independently bound board page set. Do
    # not let an omitted page hide another placement of the same UID.
    bound_pages = set(bound.pages)
    _need(type(retained.pages) is tuple and len(retained.pages) == len(bound_pages)
          and type(carriers) is tuple and len(carriers) == len(bound_pages), "retained_carrier_set_mismatch")
    pins, paths, raw = {}, set(), {}
    for page in retained.pages:
        _need(type(page) is PagePin and native_files._relative(page.relative_path)
              and page.relative_path.lower().endswith(".esch2") and _label(page.page_uuid)
              and page.page_uuid in bound_pages and page.relative_path.casefold() not in paths
              and page.page_uuid not in pins and _sha(page.sha256), "ambiguous_page_pin")
        _need(type(page.embedded) is tuple and len(page.embedded) <= 128, "invalid_embedded_pin_set")
        roles = set()
        for pin in page.embedded:
            _need(type(pin) is SectionPin and pin.role in ("DEVICE", "SYMBOL") and _label(pin.uuid)
                  and type(pin.head_line) is int and type(pin.end_line) is int and 1 <= pin.head_line < pin.end_line
                  and (pin.role, pin.uuid) not in roles and _sha(pin.sha256), "invalid_embedded_section_pin")
            roles.add((pin.role, pin.uuid))
        pins[page.page_uuid] = page
        paths.add(page.relative_path.casefold())
    total = 0
    for carrier in carriers:
        _need(type(carrier) is SavedCarrier and native_files._relative(carrier.relative_path)
              and type(carrier.data) is bytes and 0 < len(carrier.data) <= native_files._FILE_LIMIT
              and carrier.relative_path not in raw, "invalid_carrier_bytes")
        total += len(carrier.data)
        _need(total <= native_files._SET_LIMIT, "retained_carrier_set_mismatch")
        raw[carrier.relative_path] = carrier.data
    _need(set(raw) == {pin.relative_path for pin in pins.values()}, "retained_carrier_set_mismatch")

    positions, declarations, facts = [], {}, []
    by_page = defaultdict(list)
    for r in requested:
        by_page[r.page_uuid].append(r)
    for page_uuid, page_pin in pins.items():
        requests = by_page[page_uuid]
        data = raw[page_pin.relative_path]
        _need(sha256(data).hexdigest() == page_pin.sha256, "retained_page_digest_mismatch")
        sections = _frame(data)
        primary = [s for s in sections.values() if s.role in ("SCH_PAGE", "PCB")]
        _need(len(primary) == 1 and (primary[0].role, primary[0].uuid) == ("SCH_PAGE", page_uuid),
              "same_carrier_page_scope_mismatch")
        page = primary[0]
        pinned = {(p.role, p.uuid): (p, _checked_section(data, sections, p)) for p in page_pin.embedded}
        source = _records(data, page)
        _, _, page_meta = _meta(source)
        _need(page_meta.get("schematic") == bound.scope.schematic, "local_schematic_parent_mismatch")
        claimed = set()
        for atom, (kind, _, body) in source.items():
            if kind == "COMPONENT":
                embedded = body.get("attrs", {})
                _need(type(embedded) is dict, "invalid_component_attrs")
                if embedded.get("Unique ID") == uid:
                    claimed.add(atom)
            elif kind == "ATTR" and body.get("key") == "Unique ID" and body.get("value") == uid:
                parent = body.get("parentId")
                _need(_label(parent) and parent in source and source[parent][0] == "COMPONENT" and _direct(body),
                      "unscoped_uid_claim")
                claimed.add(parent)
        _need(claimed == {request.component for request in requests}, "saved_uid_placement_set_mismatch")
        for request in requests:
            line, unit, props = _owner_props(source, request)
            uid_line, observed_uid = props["Unique ID"][0]
            device_line, device = props["Device"][0]
            symbol_line, symbol = props["Symbol"][0]
            _need(observed_uid == uid, "local_uid_mismatch")
            _need(("DEVICE", device) in pinned and ("SYMBOL", symbol) in pinned,
                  "missing_same_carrier_attested_symbol_or_device")
            device_pin, device_section = pinned["DEVICE", device]
            symbol_pin, symbol_section = pinned["SYMBOL", symbol]
            _, device_meta_line, device_meta = _meta(_records(data, device_section))
            attrs = device_meta.get("attributes")
            _need(type(attrs) is dict and attrs.get("Symbol") == symbol, "local_device_symbol_relation_mismatch")
            units, pin_origins, symbol_meta_line = _symbol_units(_records(data, symbol_section))
            _need(unit in {u.unit for u in units}, "missing_placed_part")
            local = LocalSymbol(bound.scope, page_uuid, device, symbol, symbol_pin.sha256, units)
            _need(page_uuid not in declarations or declarations[page_uuid] == local, "inconsistent_page_symbol")
            declarations[page_uuid] = local
            positions.append(UnitPlacement(bound.scope, uid, page_uuid, request.component, unit, device, symbol))
            facts.append(CarrierWitness(page_pin.relative_path, page_uuid, page_pin.sha256,
                         page.first, request.component, line, uid_line, device_line, symbol_line,
                         device_pin, symbol_pin, device_meta_line, symbol_meta_line, pin_origins))
    return SourceBindings(tuple(positions), tuple(declarations.values()), tuple(facts))


def read_split_sources(bound, retained, carriers, *, uid, requested):
    """From selected pinned saved bytes, return original-derived claims or fail closed.

    Pinned source identities and their trust are supplied independently by the
    caller. No fallback to another page, UID roster, export or pin declaration.
    """
    try:
        return _read(bound, retained, carriers, uid=uid, requested=requested)
    except SourceError:
        raise
    except (TypeError, ValueError, KeyError, ArithmeticError, RecursionError):
        raise SourceError("invalid_native_evidence") from None


def partition_from_saved(bound, retained, carriers, *, uid, requested, direct, pcb):
    """Couple source derivation and the trusted-input partitioner without pin injection."""
    source = read_split_sources(bound, retained, carriers, uid=uid, requested=requested)
    result = partition_pins(bound, uid=uid, placements=source.placements,
                            declarations=source.declarations, direct=direct, pcb=pcb)
    return result, source.witnesses
