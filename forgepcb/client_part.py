"""Compare a retained page observation with *all* matching saved PART keys.

The reported subpart is a name, not a proof of the library that was used.
No pin geometry, net or electrical identity is derived from these comparisons.
"""

from . import native_files as nf, saved_symbol_pins as saved


def _require(condition):
    if not condition:
        raise ValueError("不能唯一绑定页实例和保存的符号声明")


def _instance(reply, scope, original, uid, props):
    _require(reply["ok"] is True)
    capture = reply["value"]
    # The parent export must name the independently bound page, not just the project.
    tab = capture.get("tab")
    _require(capture["project"] == scope.project_id and type(tab) is str
             and tab.count("@") == 1 and tab == f"{scope.page}@{scope.project_id}"
             and capture["text"].encode("utf-8") == original)
    rows = capture["rows"]
    _require(type(rows) is list)
    for key in ("id", "uid", "ref"):
        _require(all(nf._label(row[key]) for row in rows)
                 and len({row[key] for row in rows}) == len(rows))
    item, = (row for row in rows if row["uid"] == uid)
    _require(nf._reference_key(item["id"]) and item["ref"] == props["Designator"])
    for key in ("Device", "Footprint", "Symbol"):
        raw = item[key.lower()]
        _require(nf._reference_key(raw["uuid"]) and raw["uuid"] == props[key])
    return item


def _compatible_names(attrs, props):
    return all(nf._compatible_device_label(attrs.get(k + "Name"), props[k])
               for k in ("Device", "Symbol", "Footprint"))


def _value_relation(source, key, export):
    """Report a literal relation only. Never expose a new value or infer precedence."""
    if key not in source:
        return "MISSING"
    raw = source[key]
    if raw is None:
        return "NULL"
    if raw == "":
        return "EMPTY"
    if not nf._label(raw):
        return "UNVERIFIED"
    if not nf._label(export.get("Value")):
        return "NO_EXPORT_LITERAL"
    return "SAME_AS_EXPORT" if raw == export["Value"] else "DIFFERS_FROM_EXPORT"


def _external_value(values, line, body, props, local):
    # An ambiguous parent or a second declaration cannot identify a single row.
    if not local or values["external"] != "NO_ROW":
        values.pop("external_line", None)
        values["external"] = "UNVERIFIED"
    else:
        values.update(external_line=line, external=_value_relation(body, "value", props))


def _owner_marker(markers, body, local):
    key = body["key"]
    value = body.get("value")
    clear = _ungrouped(value) if key == "Group ID" else value in (None, "")
    markers[key] = key not in markers and local and "value" in body and clear


def _owned_values(values, markers):
    # A marker may precede or follow both the component and the Value ATTR.
    if all(markers.values()):
        return values
    external = "NO_ROW" if values["external"] == "NO_ROW" else "UNVERIFIED"
    return dict(inline="UNVERIFIED", external=external)


def _links(page, local, props):
    # Only a direct page instance. Inline alternatives or duplicate ownership
    # cannot be resolved by choosing the first matching ATTR.
    expected = ("Unique ID", "Designator", "Device", "Footprint", "Symbol")
    found, values = {}, dict(external="NO_ROW")
    markers = {}
    for line, head, body in saved._rows(page):
        if not body:
            continue
        if head["type"] == "COMPONENT":
            attrs = body.get("attrs", {})
            if head["id"] == local:
                markers["component"] = (_local_value_page(body) and attrs.get("Reuse Block") in (None, "")
                                        and _ungrouped(attrs.get("Group ID")))
                values["inline"] = _value_relation(attrs, "Value", props)
                _require(not set(expected).intersection(attrs)
                         and attrs.get("Devices") in (None, "[]")
                         and attrs.get("Footprints") in (None, "[]")
                         and _compatible_names(attrs, props))
            else:
                _require(all(attrs.get(k) != props[k] for k in ("Unique ID", "Designator")))
        elif head["type"] == "ATTR":
            key = body.get("key")
            if body.get("parentId") == local and key == "Value":
                _external_value(values, line, body, props, _local_value_page(body))
            elif body.get("parentId") == local and key in ("Reuse Block", "Group ID"):
                _owner_marker(markers, body, _local_value_page(body))
            elif body.get("parentId") == local and key in expected:
                _require(nf._local_page_row(body) and key not in found and body.get("value") == props[key])
                markers[key] = _local_value_page(body)
                found[key] = line
            elif key in ("Unique ID", "Designator"):
                _require(body.get("value") != props[key])
    _require(len(found) == len(expected))
    return found, _owned_values(values, markers)


def _ungrouped(value):
    # Both spellings occur in saved PCB rows. False and 0.0 are not IDs.
    return value in (None, "") or type(value) is int and value == 0


def _local_value_page(body):
    return (nf._local_page_row(body) and body.get("partitionId") in (None, "")
            and _ungrouped(body.get("groupID")))


def _local_board_row(body):
    return (body.get("docType", "PCB") == "PCB"
            and body.get("partitionId") in (None, "")
            and body.get("lineGroup") in (None, "")
            and _ungrouped(body.get("groupId")) and _ungrouped(body.get("groupID")))


def _board_reference(board, props, board_props):
    """Only a flat placement with one inline UID and direct, local ATTR links."""
    fields = ("Designator", "Device", "Footprint")
    _require(type(board_props) is dict and all(board_props[k] == props[k] for k in ("Unique ID", *fields))
             and board_props.get("Symbol", props["Symbol"]) == props["Symbol"])
    matches = []
    for line, head, body in saved._rows(board):
        if head["type"] != "COMPONENT" or not body:
            continue
        attrs = body.get("attrs", {})
        _require(attrs.get("Designator") != props["Designator"])
        if attrs.get("Unique ID") == props["Unique ID"]:
            _require(nf._reference_key(head["id"]) and _local_board_row(body)
                     and body.get("parentId") in (None, "") and attrs.get("Reuse Block") in (None, "")
                     and _ungrouped(attrs.get("Group ID"))
                     and not set((*fields, "Symbol")).intersection(attrs)
                     and all(attrs.get(k) in (None, "[]") for k in ("Devices", "Footprints", "Symbols"))
                     and _compatible_names(attrs, props))
            _require(not matches)
            matches.append((line, head["id"], _value_relation(attrs, "Value", board_props)))
    (component_line, local, inline), = matches
    values = dict(inline=inline, external="NO_ROW")
    found, markers = {}, {}
    # ATTR rows can precede the placement. Rescan the captured slice rather
    # than retaining every decoded board primitive while looking up its UID.
    for line, head, body in saved._rows(board):
        if head["type"] != "ATTR" or not body:
            continue
        key = body.get("key")
        if body.get("parentId") == local and key == "Value":
            _external_value(values, line, body, board_props, _local_board_row(body))
        elif body.get("parentId") == local and key in ("Reuse Block", "Group ID"):
            _owner_marker(markers, body, _local_board_row(body))
        elif body.get("parentId") == local and key in (*fields, "Unique ID", "Symbol"):
            _require(key in fields and key not in found and _local_board_row(body)
                     and body.get("value") == props[key])
            found[key] = line
        elif key in ("Unique ID", "Designator"):
            _require(body.get("value") != props[key])
    _require(len(found) == len(fields))
    return component_line, found["Device"], _owned_values(values, markers)


def _material_review(definition, exported):
    """Literal warning only: a changed value never confirms a substitute part."""
    if _value_relation(definition, "Value", exported) != "DIFFERS_FROM_EXPORT":
        return None

    def relation(key):
        if key not in exported:
            return "MISSING"
        value = exported[key]
        if value is None:
            return "NULL"
        if value == "":
            return "EMPTY"
        if not nf._label(value) or not nf._label(definition.get(key)):
            return "UNVERIFIED"
        return "SAME_AS_DEFINITION" if definition[key] == value else "DIFFERS_FROM_DEFINITION"

    return dict(state="REVIEW", reason="value_differs_from_device",
                supplier_part=relation("Supplier Part"),
                manufacturer_part=relation("Manufacturer Part"),
                procurement_identity="UNVERIFIED")


def _device_references(sections, page, board, props, board_props, origin, links, page_values):
    candidates = [s for s in sections if s[1] == props["Device"]]
    device, = (s for s in candidates if s[2] == page[2])
    _require(device[0] == "DEVICE")
    rows = list(saved._rows(device))
    (line, header, meta), = (r for r in rows if r[1]["type"] == "META")
    attrs = meta["attributes"]
    _require(header["id"] == "META" and _compatible_names(attrs, props)
             and all(attrs[k] == props[k] for k in ("Symbol", "Footprint")))
    if len(candidates) == 1:
        return line, {}

    # Compare raw slices, including the header and line endings. Never select
    # a library, reorder tickets or treat equal bytes as an instance binding.
    other, = (s for s in candidates if s[2] == board[2])
    _require(len(candidates) == 2 and other[0] == "DEVICE" and device[4] == other[4]
             and len(rows) == 2 and nf._label(meta.get("source"))
             and nf._reference_key(rows[0][2].get("version")))
    (other_line, other_meta), = ((n, r) for n, h, r in saved._rows(other) if h["type"] == "META")
    component, attr, board_values = _board_reference(board, props, board_props)
    page_values["definition"] = _value_relation(attrs, "Value", props)
    board_values["definition"] = _value_relation(other_meta["attributes"], "Value", board_props)
    references = dict(
        page=dict(component_line=origin["component_line"], device_attr_line=links["Device"], device_meta_line=line),
        board=dict(component_line=component, device_attr_line=attr, device_meta_line=other_line))
    details = dict(device_references=references, value_sources=dict(
        page=page_values, board=board_values, effective_value="UNVERIFIED"))
    reviews = {}
    for side, definition, exported in (("page", attrs, props),
                                       ("board", other_meta["attributes"], board_props)):
        review = _material_review(definition, exported)
        if review is not None:
            reviews[side] = review
    if reviews:
        details["material_review"] = reviews
    return line, details


def compare(scope, documents, reply, original, uid, props, board_props=None):
    """Single-page, single-part, shared symbol; never elect a winning copy."""
    item = _instance(reply, scope, original, uid, props)
    sections = list(saved._sections(documents, {scope.page: "SCH_PAGE", scope.document: "PCB"}))
    page, = (s for s in sections if s[1] == scope.page)
    board, = (s for s in sections if s[1] == scope.document)
    local = item["id"]
    symbol, instance_key, origin = saved._reference(page, local)
    links, page_values = _links(page, local, props)
    line, details = _device_references(sections, page, board, props, board_props, origin, links, page_values)
    capture = reply["value"]
    if details and ("before" in capture or "after" in capture):
        before = capture["before"]
        _require(before == capture["after"] and before["project"] == scope.project_id
                 and before["doc"] == scope.page and before["tab"] == capture["tab"])
    sources = [s for s in sections if s[1] == symbol]
    _require(len(sources) == 2 and all(s[0] == "SYMBOL" for s in sources)
             and {s[2] for s in sources} == {page[2], board[2]})
    observed_name = item.get("sub")
    keys, projection, candidates = [], [], {}
    for source in sources:
        descriptor, location = saved._pin_map(source)
        key = descriptor[1]
        keys.append(key)
        projection.append(descriptor)
        candidates["page" if source[2] == page[2] else "board"] = dict(
            header_line=location["header_line"], part_line=location["part_line"],
            instance_key_equal=instance_key == key if nf._label(instance_key) else None,
            runtime_name_equal=observed_name == key if nf._label(observed_name) else None)
    return dict(status="REFERENCE_ONLY", local_id=local, component_line=origin["component_line"],
                device_attr_line=links["Device"], device_meta_line=line, symbol_attr_line=links["Symbol"],
                part_keys_equal=keys[0] == keys[1], saved_projection_equal=projection[0] == projection[1],
                candidates=candidates, effective_part="UNVERIFIED", library_provenance="UNVERIFIED", selected_library=None,
                **details)
