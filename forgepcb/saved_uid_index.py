"""Read-only UID locations from an independently pinned saved schematic cohort.

No project lookup, native netlist, traversal-order/Channel matching, or grant.
The caller holds the page set and component roster independently of these
bytes. An indexed UID is evidence of a local declaration, not an admission
decision or a stable identity across revisions.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

from . import jlc_adapter, native_files


@dataclass(frozen=True)
class PageRegistration:
    """One retained page pin and exact local COMPONENT ids in the cohort."""

    original: native_files.ExpectedNativeFile
    component_ids: tuple[str, ...]


@dataclass(frozen=True)
class SavedUidLocation:
    uid: str
    page_uuid: str
    component_id: str
    relative_path: str
    source_sha256: str
    component_line: int
    uid_line: int
    uid_source: str


class SavedUidIndexError(ValueError):
    """A bounded reason; no partial results, original payload or permissions."""


def _need(ok, reason):
    if not ok:
        raise SavedUidIndexError(reason)


def _line(locator, path):
    prefix, separator, number = locator.rpartition(":")
    _need(prefix == path and separator and number.isascii() and number.isdecimal(),
          "unverified_record_locator")
    _need(int(number) > 0, "unverified_record_locator")
    return int(number)


def _read_page(pin, data):
    raw = jlc_adapter.artifact(data, location=pin.relative_path)
    evidence, headers = jlc_adapter._Evidence(), {}
    document = jlc_adapter._records(raw, evidence, read_pad_nets=False,
                                    composite=True, observed_headers=headers)
    _need(document is not None and document[0] == ("SCH_PAGE", pin.document_id),
          "saved_page_role_or_uuid_mismatch")
    _need(not evidence.document_conflicts, "ambiguous_document_scope")
    _need(not any(gap.reason in {"invalid_record", "unsupported_edit_state", "conflicting_ticket"} for gap in evidence.gaps),
          "unverified_native_record")

    # _records scopes companion library/BLOB sections separately. Use the
    # existing strict primary-page guard so coalescence cannot hide a second
    # generation/tombstone in the identity-bearing source. Opaque geometry
    # and separately framed library data cannot create UID declarations.
    starts = {_line(locator, pin.relative_path) for _, locator in headers.values()}
    first_header = min(starts)
    _need(not any(gap.reason == "unscoped_native_record" and
                  _line(gap.locator, pin.relative_path) < first_header for gap in evidence.gaps),
          "unverified_native_record")
    kind, location = headers[pin.document_id]
    _need(kind == "SCH_PAGE", "saved_page_role_or_uuid_mismatch")
    start = _line(location, pin.relative_path)
    end = min((n for n in starts if n > start), default=None)
    _need(native_files._pristine_page(raw, start, end),
          "saved_page_history_or_ambiguity")
    # Only this carrier may supply a Device or Symbol declaration.
    lines = raw.text().replace("\r\n", "\n").replace("\r", "\n").split("\n")
    sections = sorted((_line(loc, pin.relative_path), kind, uid)
                      for uid, (kind, loc) in headers.items())
    metadata = {}
    for i, (line, kind, uid) in enumerate(sections):
        if kind not in ("DEVICE", "SYMBOL"):
            continue
        stop = sections[i+1][0]-1 if i+1 < len(sections) else len(lines)
        for record in lines[line:stop]:
            if not record.strip():
                continue
            header, _, payload = record.partition("||")
            if jlc_adapter._object(header)["type"] == "META":
                _need(uid not in metadata and payload not in ("", "|"), "ambiguous_library_meta")
                metadata[uid] = (kind, jlc_adapter._object(payload.removesuffix("|")))
    return document[1], metadata


def _check_excluded(attrs, embedded, metadata):
    def single(key):
        values = [row.body.get("value") for row in attrs[key]]
        if key in embedded:
            values.append(embedded[key])
        _need(len(values) == 1 and native_files._reference_key(values[0]), "missing_exclusion_link")
        return values[0]

    device, symbol = single("Device"), single("Symbol")
    dkind, info = metadata.get(device, (None, {}))
    skind, shape = metadata.get(symbol, (None, {}))
    props = info.get("attributes")
    _need(dkind == "DEVICE" and skind == "SYMBOL" and type(props) is dict
          and props.get("Symbol") == symbol and props.get("Footprint", "") == ""
          and shape.get("Footprint", "") == ""
          and type(shape.get("attributes", {})) is dict
          and shape.get("attributes", {}).get("Footprint", "") == ""
          and type(shape.get("docType")) is int and shape["docType"] in (18, 20, 22),
          "unverified_nonphysical_component")


def _same_local(row):
    # Only original page-local, nonpartitioned declarations may participate.
    # An explicit extra scope pointer is not interpreted by this reader.
    return (native_files._local_page_row(row.body)
            and not {"documentUuid", "documentId", "docUuid", "pageUuid",
                     "sheetUuid", "schematicPageUuid"} & row.body.keys())


def _page_bindings(reg, data):
    pin = reg.original
    rows, metadata = _read_page(pin, data)
    components = {row.header["id"]: row for row in rows.get("COMPONENT", ())}
    wanted = set(reg.component_ids)
    _need(len(components) == len(rows.get("COMPONENT", ())) and
          all(native_files._reference_key(key) for key in components),
          "ambiguous_component_owner")
    _need(wanted <= components.keys(), "registered_component_missing")

    owners = defaultdict(lambda: defaultdict(list))
    for row in rows.get("ATTR", ()):
        key = row.body.get("key")
        _need(type(key) is str and bool(key), "invalid_attribute_key")
        if key not in {"Unique ID", "Designator", "Convert to PCB", "Reuse Block", "Footprint", "Device", "Symbol"}:
            continue
        parent = row.body.get("parentId")
        if key == "Unique ID":
            _need(native_files._reference_key(parent) and parent in components,
                  "unscoped_uid_declaration")
            _need(_same_local(row), "unscoped_uid_declaration")
        if type(parent) is str and parent in components:
            owners[parent][key].append(row)

    for key, part in components.items():
        body = part.body
        embedded = body.get("attrs", {})
        _need(type(embedded) is dict, "invalid_component_attrs")
        attrs = owners[key]
        claims = [(row.body.get("value"), row.source.locator, "ATTR")
                  for row in attrs["Unique ID"]]
        if "Unique ID" in embedded:
            claims.append((embedded["Unique ID"], part.source.locator, "COMPONENT.attrs"))

        if key not in wanted:
            # Some ADC annotation COMPONENTs have an explicit empty UID.
            # They are outside the independent roster. Do not silently
            # ignore an unregistered instance/UID or use a ref to bind one.
            _need(_same_local(part) and body.get("parentId") in (None, "")
                  and not embedded.get("Reuse Block")
                  and not any(row.body.get("value") for row in attrs["Reuse Block"])
                  and all(_same_local(row) and "value" in row.body
                          for group in attrs.values() for row in group),
                  "unscoped_exclusion_claim")
            ref_claims = [row.body.get("value") for row in attrs["Designator"]]
            declared_to_pcb = [row.body.get("value") for row in attrs["Convert to PCB"]]
            footprints = [row.body.get("value") for row in attrs["Footprint"]]
            _need(all(value in (None, "") for value in
                      (*footprints, embedded.get("Footprint"), body.get("footprint"))),
                  "unregistered_footprint")
            _need(len(claims) <= 1 and all(value == "" for value, _, _ in claims)
                  and all(ref in (None, "") for ref in (*ref_claims, embedded.get("Designator")))
                  and all((flag is None or flag is False or flag in ("", "no")) for flag in
                          (*declared_to_pcb, embedded.get("Convert to PCB"))),
                  "unregistered_component_claim")
            _check_excluded(attrs, embedded, metadata)
            continue

        _need(_same_local(part) and body.get("parentId") in (None, "")
              and not embedded.get("Reuse Block")
              and not any(row.body.get("value") for row in attrs["Reuse Block"]),
              "unscoped_component")
        _need(bool(claims), "missing_uid")
        _need(len(claims) == 1, "ambiguous_uid_declaration")
        uid, uid_location, source = claims[0]
        _need(native_files._label(uid), "empty_or_invalid_uid")
        yield SavedUidLocation(
            uid, pin.document_id, key, pin.relative_path, pin.sha256,
            _line(part.source.locator, pin.relative_path),
            _line(uid_location, pin.relative_path), source,
        )


def build_saved_uid_index(
    scope: tuple[PageRegistration, ...],
    originals: tuple[tuple[str, bytes], ...],
) -> tuple[SavedUidLocation, ...]:
    """Resolve only the exact retained cohort; reject ambiguity as a whole.

    Relative positions and SHA-256 pins are matched before decoding. This
    never makes those declarations trusted; the caller must verify custody,
    completeness, and revision separately. Local object IDs may repeat
    across different pages; the UID cannot.
    """
    _need(type(scope) is tuple and 1 <= len(scope) <= native_files._PAGE_LIMIT,
          "invalid_page_scope")
    paths, pages = {}, set()
    objects_total = 0
    for reg in scope:
        _need(type(reg) is PageRegistration, "invalid_page_scope")
        pin = reg.original
        _need(native_files._valid_expected(pin) and pin.role == "SCHEMATIC",
              "invalid_page_pin")
        _need(pin.relative_path.casefold() not in paths and pin.document_id not in pages,
              "ambiguous_page_scope")
        ids = reg.component_ids
        _need(type(ids) is tuple and len(ids) <= native_files._RECORD_LIMIT and
              all(native_files._reference_key(key) for key in ids) and len(set(ids)) == len(ids),
              "invalid_component_roster")
        objects_total += len(ids)
        paths[pin.relative_path.casefold()] = reg
        pages.add(pin.document_id)
    _need(1 <= objects_total <= native_files._RECORD_LIMIT, "invalid_component_roster")

    _need(type(originals) is tuple and len(originals) == len(scope), "saved_page_set_mismatch")
    raw, total = {}, 0
    for row in originals:
        _need(type(row) is tuple and len(row) == 2, "invalid_page_bytes")
        path, data = row
        _need(native_files._relative(path) and path not in raw and type(data) is bytes and
              0 < len(data) <= native_files._FILE_LIMIT, "invalid_page_bytes")
        total += len(data)
        _need(total <= native_files._SET_LIMIT, "invalid_page_bytes")
        raw[path] = data
    _need(set(raw) == {r.original.relative_path for r in scope}, "saved_page_set_mismatch")
    for reg in scope:
        pin = reg.original
        _need(sha256(raw[pin.relative_path]).hexdigest() == pin.sha256, "saved_page_digest_mismatch")

    found = {}
    for reg in scope:
        for loc in _page_bindings(reg, raw[reg.original.relative_path]):
            _need(loc.uid not in found, "duplicate_uid")
            found[loc.uid] = loc
    return tuple(found[k] for k in sorted(found))
