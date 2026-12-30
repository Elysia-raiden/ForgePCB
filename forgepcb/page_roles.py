"""Read-only role census for one retained, independently selected native page."""
from . import native_files as nf

_TYPES = {
    "COMPONENT": "part", "NET_FLAG": "netflag", "NET_PORT": "netport", "DRAWING": "sheet",
    "NON_ELECTRICAL_FLAG": "nonElectrical_symbol", "SHORT_CIRCUIT_FLAG": "short_symbol",
    "OFF_PAGE_CONNECTOR": "offPageConnector", "DIFFERENTIAL_PAIRS_FLAG": "diffPairsFlag",
    "CBB_SYMBOL": "block_symbol",
}


def _need(condition):
    if not condition:
        raise ValueError("inconsistent native page census")


def census(capture, requested, project, saved_ids, schematic, pcb, *, exclusions=None):
    """No library inference. Only witnessed part, flag, port and sheet forms supported."""
    tab = f"{requested.page}@{project}"
    focus = dict(doc=requested.page, project=project, tab=tab, board=requested.board,
                 pcb=requested.pcb, schematic=requested.sch)
    _need(capture["before"] == capture["after"] == focus and capture["project"] == project
          and capture["tab"] == tab and capture["barrier"] is True)
    rows = capture["rows"]
    _need(type(rows) is list and rows and type(capture["rosterCount"]) is int
          and len(rows) == capture["rosterCount"] == len(saved_ids) == len(set(saved_ids)))
    groups = capture["roleCatalog"]["groupQueries"]
    _need(set(groups) == set(_TYPES))
    indexed = {}
    for key, enum in _TYPES.items():
        group = groups[key]
        _need(group["enumValue"] == enum and type(group["ids"]) is list)
        for local in group["ids"]:
            _need(nf._reference_key(local) and local not in indexed)
            indexed[local] = key
    _need(set(indexed) == set(saved_ids))
    parts, refs = {}, set()
    for row in rows:
        local, uid, ref = row["id"], row["uid"], row["ref"]
        key = indexed.pop(local, None)
        evidence = row["roleEvidence"]
        _need(key is not None and evidence["filteredTypes"] == [key])
        _need(evidence["getterMap"]["getState_ComponentType"] == dict(kind="string", value=_TYPES[key]))
        source = evidence["source"]
        _need(source["ok"] is True and source["primitiveId"] == local and source["uid"] == uid)
        if key == "COMPONENT":
            _need(nf._label(uid) and nf._label(ref) and uid not in parts and ref not in refs
                  and source["designator"] == ref)
            if exclusions is not None:
                props = source["propertyFields"]
                transfer = props["Convert to PCB"]
                _need(transfer in ("yes", "no") and props["Add into BOM"] == transfer)
                for field in ("getState_AddIntoBom", "getState_AddIntoPcb"):
                    flag = evidence["getterMap"][field]
                    _need(flag["kind"] == "boolean" and flag["value"] is (transfer == "yes"))
                if transfer == "no":
                    _need(uid not in schematic and uid not in pcb and uid not in exclusions)
                    exclusions[uid] = row
                    refs.add(ref)
                    continue
            for table in (schematic, pcb):
                props = table[uid]["props"]
                _need(props["Designator"] == ref and props["Unique ID"] == uid)
            parts[uid] = row
            refs.add(ref)
        elif key == "SHORT_CIRCUIT_FLAG" and exclusions is not None:
            _need(uid == "" and ref is None and source["designator"] == "" and source["propertyFields"] == {})
        else:
            _need(key in ("NET_FLAG", "NET_PORT", "DRAWING") and uid is None and ref is None
                  and source["designator"] == "" and source["propertyFields"] == {})
    _need(not indexed)
    return parts


def _bound_page(capture, requested, project, page, sch, pcb, exclusions=None):
    from . import saved_symbol_pins as saved
    identities = {}
    keys = {"Unique ID", "Designator"}
    if exclusions is not None:
        keys.update(("Add into BOM", "Convert to PCB"))
    attrs = []
    for line, head, body in saved._rows(page):
        if body is None:
            continue
        if head["type"] == "COMPONENT":
            local = head["id"]
            _need(nf._reference_key(local) and local not in identities and nf._local_page_row(body)
                  and not keys.intersection(body.get("attrs", {})))
            identities[local] = {}
        elif head["type"] == "ATTR" and body["key"] in keys:
            attrs.append(body)
    for body in attrs:
        owner = identities[body["parentId"]]
        key = body["key"]
        _need(key not in owner and nf._local_page_row(body))
        owner[key] = body["value"]
    physical = census(capture, requested, project, tuple(identities), sch, pcb, exclusions=exclusions)
    for row in capture["rows"]:
        expected = {} if row["uid"] is None else {"Unique ID": row["uid"], "Designator": row["ref"]}
        if row["uid"] == "":
            expected = {"Unique ID": ""}
        declared = identities[row["id"]]
        for field in ("Add into BOM", "Convert to PCB"):
            if field in declared:
                value = declared.pop(field)
                if value != "":
                    _need(value in ("yes", "no")
                          and row["roleEvidence"]["source"]["propertyFields"][field] == value)
        _need(declared == expected)
    return physical


def review_page(registration, *, requested, members, session, originals, page_raw, page_digest, uid):
    """Retained, independently witnessed export triple; not a live grant."""
    from hashlib import sha256
    import json
    from . import board_netlists, client_netlists, saved_symbol_pins as saved, nets

    try:
        _need(type(members) is dict and type(page_raw) is bytes and 0 < len(page_raw) <= nf._FILE_LIMIT
              and sha256(page_raw).hexdigest() == page_digest and nf._label(uid))
        frozen = members.copy()
        report = board_netlists.compare_pair(registration, requested=requested, members=frozen,
                                             session=session, originals=originals)
        project = registration.project_id
        reply = json.loads(page_raw.decode("utf-8"), object_pairs_hook=nets.unique_object,
                           parse_constant=client_netlists._invalid, parse_float=client_netlists._finite)
        capture = reply["value"]
        _need(reply["ok"] is True and capture["text"].encode("utf-8") == originals[0])
        pages = {d.uid: d.path for d in registration.inventory.documents
                 if d.role == "page" and d.parent == requested.sch}
        ready = capture["ready"]
        _need(type(ready) is list and len(ready) == len(pages) and set(ready) == set(pages))
        path = pages[requested.page]
        page, = (s for s in saved._sections(((path, frozen[path]),), {requested.page: "SCH_PAGE"})
                 if s[1] == requested.page)
        sch, pcb = ({key: {"props": props} for key, props in client_netlists._read(raw, project)[2].items()}
                    for raw in originals)
        physical = _bound_page(capture, requested, project, page, sch, pcb)
        target = physical[uid]
        report["page_census"] = dict(page=requested.page, total=len(capture["rows"]), parts=len(physical),
                                     local_id=target["id"], uid=uid, ref=target["ref"],
                                     procurement_identity="UNVERIFIED")
        return report
    except (LookupError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
        raise ValueError("incomplete page observation") from exc


def review_board(registration, requested, members, session, originals, page_raws, page_digests):
    """One retained export set; repeated declarations are reported, not merged."""
    import json
    from hashlib import sha256
    from dataclasses import replace
    from . import board_netlists, client_netlists, saved_symbol_pins as saved, nets

    try:
        _need(all(type(v) is dict for v in (members, page_raws, page_digests)))
        frozen, frames, hashes = members.copy(), page_raws.copy(), page_digests.copy()
        report = board_netlists.compare_pair(registration, requested=requested, members=frozen,
                                              session=session, originals=originals)
        project = registration.project_id
        pages = {d.uid: d.path for d in registration.inventory.documents
                 if d.role == "page" and d.parent == requested.sch}
        _need(set(pages) == set(frames) == set(hashes))
        sch, pcb = ({key: {"props": props} for key, props in client_netlists._read(raw, project)[2].items()}
                    for raw in originals)
        counts, occurrences, omitted = {}, {}, {}
        refs, uids = {}, {}
        for page_id, path in sorted(pages.items()):
            raw = frames[page_id]
            _need(type(raw) is bytes and 0 < len(raw) <= nf._FILE_LIMIT
                  and sha256(raw).hexdigest() == hashes[page_id])
            reply = json.loads(raw.decode("utf-8"), object_pairs_hook=nets.unique_object,
                               parse_constant=client_netlists._invalid, parse_float=client_netlists._finite)
            capture = reply["value"]
            _need(reply["ok"] is True and capture["text"].encode("utf-8") == originals[0])
            if "ready" in capture:
                ready = capture["ready"]
                _need(type(ready) is list and len(ready) == len(pages) and set(ready) == set(pages))
            page, = (s for s in saved._sections(((path, frozen[path]),), {page_id: "SCH_PAGE"})
                     if s[1] == page_id)
            excluded = {}
            parts = _bound_page(capture, replace(requested, page=page_id), project, page, sch, pcb, excluded)
            counts[page_id] = dict(rows=len(capture["rows"]), transferred=len(parts), excluded=len(excluded))
            for bucket, mapping in ((occurrences, parts), (omitted, excluded)):
                for key, item in mapping.items():
                    ref = item["ref"]
                    _need(refs.setdefault(key, ref) == ref and uids.setdefault(ref, key) == key)
                    bucket.setdefault(key, []).append((page_id, item["id"]))
        _need(set(occurrences) == set(sch) == set(pcb))
        report["board_census"] = dict(pages=counts, covered=len(occurrences),
                                      repeated={k: v for k, v in occurrences.items() if len(v) > 1},
                                      excluded=omitted, attribution="UNVERIFIED")
        return report
    except (LookupError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
        raise ValueError("incomplete board observation") from exc
