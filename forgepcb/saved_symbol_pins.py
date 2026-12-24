"""Literal pin labels common to every matching saved symbol, never a library choice."""

from hashlib import sha256

from . import jlc_adapter as jlc, native_files as nf


class _Gap(ValueError):
    pass


def _need(value, reason):
    if not value:
        raise _Gap(reason)


def _sections(documents, declared):
    """Use the adapter's boundaries, including embedded libraries in the PCB."""
    primary = set()
    for key, raw in documents:
        artifact = jlc.artifact(raw, location=key)
        evidence, headers = jlc._Evidence(), {}
        parsed = jlc._records(artifact, evidence, read_pad_nets=False, composite=True,
                              observed_headers=headers)
        _need(parsed and not evidence.document_conflicts, "ambiguous_document")
        kind, uid = parsed[0]
        expected = "PCB" if key.lower().endswith(".epcb2") else "SCH_PAGE"
        _need(kind == expected and uid in declared and uid not in primary, "ambiguous_primary")
        _need(declared[uid] == kind, "unexpected_document_kind")
        primary.add(uid)
        indexes = {int(loc.rpartition(":")[2]): (dom, ident) for ident, (dom, loc) in headers.items()}
        sections = nf._original_sections(artifact, indexes)
        _need(indexes and sections.keys() == indexes.keys(), "incomplete_sections")
        for line, (dom, ident) in indexes.items():
            yield dom, ident, key, line, sections[line]
    _need(primary == declared.keys(), "incomplete_document_scope")


def _rows(section):
    _, _, _, first, raw = section
    lines = bytes(raw).decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    seen = set()
    for number, text in enumerate(lines, first):
        if not text.strip():
            continue
        header, _, data = text.partition("||")
        head = jlc._object(header)
        body = data.removesuffix("|")
        if number != first:
            key = head["id"]
            _need(key not in seen, "multiple_record_versions")
            seen.add(key)
        yield number, head, jlc._object(body) if body else None


def _reference(section, component):
    parts, attrs = [], []
    for line, head, row in _rows(section):
        if not row:
            continue
        if head["type"] == "COMPONENT" and head["id"] == component:
            embedded = row.get("attrs", {})
            _need(nf._local_page_row(row) and row.get("parentId") in (None, "")
                  and type(embedded) is dict and not embedded.get("Reuse Block")
                  and "Symbol" not in embedded and embedded.get("Symbols") in (None, "[]"),
                  "indirect_component")
            parts.append((line, row.get("partId")))
        if head["type"] == "ATTR" and row.get("key") == "Symbol" and row.get("parentId") == component:
            _need(nf._local_page_row(row) and nf._reference_key(row.get("value")), "invalid_symbol_reference")
            attrs.append((row["value"], line))
    _need(len(parts) == len(attrs) == 1, "missing_or_ambiguous_reference")
    line, part_key = parts[0]
    return attrs[0][0], part_key, dict(file=section[2], component_line=line, symbol_line=attrs[0][1])


def _pin_map(section):
    return project_pin_rows(_rows(section), section[2], section[3])


def project_pin_rows(records, file, header_line):
    """Project a single PART from a validated iterator of uniquely identified rows."""
    version = next(records)[2].get("version")
    _need(nf._reference_key(version), "missing_symbol_version")
    parts, pins, labels, metadata = [], {}, {}, []
    for line, head, row in records:
        kind, key = head["type"], head["id"]
        if kind == "META" and row is not None:
            metadata.append((key, line, row.get("docType")))
        elif kind == "PART":
            _need(row is not None and nf._label(key), "invalid_part")
            parts.append((key, line))
        elif kind == "PIN":
            _need(row is not None and nf._reference_key(key), "invalid_pin")
            pins[key] = row["partId"], line
        elif kind == "ATTR" and row and row.get("key") == "Pin Number":
            parent = row["parentId"]
            _need(parent not in labels and nf._reference_key(row.get("value")), "ambiguous_pin_number")
            labels[parent] = row["partId"], row["value"], line
    _need(len(parts) == 1 and pins and pins.keys() == labels.keys(), "pin_coverage_unverified")
    part, part_line = parts[0]
    _need(all(pins[k][0] == labels[k][0] == part for k in pins), "part_mismatch")
    _need(len({item[1] for item in labels.values()}) == len(pins), "duplicate_pin_number")
    _need(len(pins) <= 256, "pin_count_outside_scope")
    ids = sorted(pins)
    # Keep metadata local to each source. It cannot select a library or
    # invalidate the common literal labels merely because declarations differ.
    meta_line = code = None
    if len(metadata) == 1 and metadata[0][0] == "META":
        _, meta_line, value = metadata[0]
        if type(value) is int and 0 <= value <= 255:
            code = value
    return ((version, part, [(k, labels[k][1]) for k in ids]),
            dict(file=file, header_line=header_line, part_line=part_line,
                 meta_line=meta_line, meta_doc_type=code,
                 lines=[(pins[k][1], labels[k][2]) for k in ids]))


def observe(entry_name, entry_bytes, documents, document, component):
    """Compare only the saved projection in the caller's bounded file observation."""
    base = dict(scope="saved_symbol_pin_labels_only", selected_library=None,
                connectivity="UNVERIFIED", engineering_approval=False)
    try:
        _need(nf._reference_key(document) and nf._reference_key(component), "invalid_target")
        entry = nf.NativeFile(entry_name, "ENTRY", None, sha256(entry_bytes).hexdigest(), entry_bytes)
        _, expected = nf._profile(entry)
        declared = {uid: "SCH_PAGE" if kind == "SCHEMATIC" else kind for kind, uid in expected}
        sections = list(_sections(documents, declared))
        pages = [s for s in sections if s[1] == document]
        _need(len(pages) == 1 and pages[0][0] == "SCH_PAGE", "ambiguous_page")
        symbol, part_key, origin = _reference(pages[0], component)
        candidates = [s for s in sections if s[1] == symbol]
        _need(len(candidates) >= 2 and all(s[0] == "SYMBOL" for s in candidates),
              "shared_symbol_unverified")
        _need(any(s[2] == pages[0][2] for s in candidates), "page_definition_missing")
        maps, sources = zip(*(_pin_map(s) for s in candidates))
        _need(all(m == maps[0] for m in maps), "symbol_pin_projection_disagrees")
        version, part, values = maps[0]
        # Live instances can expose pins even when the saved keys differ.
        origin["part_key_equal"] = (part_key == part) if nf._label(part_key) else None
        _need(len(values) * len(sources) <= 512, "projection_outside_scope")
        return base | dict(status="REFERENCE_ONLY", document=document, local_id=component,
                           symbol=symbol, version=version,
                           reference=origin, pins=values, sources=sources)
    except _Gap as error:
        return base | dict(status="UNVERIFIED", reason=str(error))
    except (StopIteration, *nf._ERRORS):
        return base | dict(status="UNVERIFIED", reason="unreadable_symbol_scope")
