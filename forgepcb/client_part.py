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


def _links(page, local, props):
    # Only a direct page instance. Inline alternatives or duplicate ownership
    # cannot be resolved by choosing the first matching ATTR.
    expected = ("Unique ID", "Designator", "Device", "Footprint", "Symbol")
    found = {}
    for line, head, body in saved._rows(page):
        if not body:
            continue
        if head["type"] == "COMPONENT":
            attrs = body.get("attrs", {})
            if head["id"] == local:
                _require(not set(expected).intersection(attrs)
                         and attrs.get("Devices") in (None, "[]")
                         and attrs.get("Footprints") in (None, "[]")
                         and _compatible_names(attrs, props))
            else:
                _require(all(attrs.get(k) != props[k] for k in ("Unique ID", "Designator")))
        elif head["type"] == "ATTR":
            key = body.get("key")
            if body.get("parentId") == local and key in expected:
                _require(nf._local_page_row(body) and key not in found and body.get("value") == props[key])
                found[key] = line
            elif key in ("Unique ID", "Designator"):
                _require(body.get("value") != props[key])
    _require(len(found) == len(expected))
    return found


def compare(scope, documents, reply, original, uid, props):
    """Single-page, single-part, shared symbol; never elect a winning copy."""
    item = _instance(reply, scope, original, uid, props)
    sections = list(saved._sections(documents, {scope.page: "SCH_PAGE", scope.document: "PCB"}))
    page, = (s for s in sections if s[1] == scope.page)
    board, = (s for s in sections if s[1] == scope.document)
    local = item["id"]
    symbol, instance_key, origin = saved._reference(page, local)
    links = _links(page, local, props)
    device, = (s for s in sections if s[1] == props["Device"])
    _require(device[0] == "DEVICE" and device[2] == page[2])
    (line, header, meta), = (r for r in saved._rows(device) if r[1]["type"] == "META")
    attrs = meta["attributes"]
    _require(header["id"] == "META" and _compatible_names(attrs, props)
             and all(attrs[k] == props[k] for k in ("Symbol", "Footprint")))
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
                candidates=candidates, effective_part="UNVERIFIED", library_provenance="UNVERIFIED", selected_library=None)
