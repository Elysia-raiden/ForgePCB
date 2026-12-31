"""Compare two scoped projections of one independently retained saved PCB.

The caller supplies the output of the current embedded-pad reader on the
same immutable captured file set. The left side independently reads literal
current PCB PAD_NET records, never obtains them from the embedded projection.
This is neither an independent physical witness nor a schematic/netlist,
electrical, geometry, assembly or manufacturing check.
"""

from collections import Counter, defaultdict
from dataclasses import asdict

from . import board, native_poses, pcb_preflight
from .native_file_endpoints import read_saved_pcb_endpoints


_SCOPE = "same_saved_pcb_endpoint_vs_embedded_pad_assignments"
_OUTSIDE = ("schematic_wiring", "independent_netlists", "electrical_connectivity", "geometry", "assembly",
            "drc", "manufacturing")
_FIELDS = ("uid", "local_pad_id", "pcb_pad_net")
_TOP = ("owner_id", "uid", "pin", "local_pad_id", "pcb_pad_net")
_SOURCES = ("component_source", "pad_net_source", "pad_source", "footprint_source")
_LOCATOR_FIELDS = ("path", "line", "domain", "document", "kind", "object_id")


def _label(value, length=230):
    return value if type(value) is str and 0 < len(value) <= length and value.isprintable() else None


def _location(row):
    return {key: (_label(row.get(key), 400) if key != "line" else (
        row[key] if type(row.get(key)) is int and row[key] > 0 else None)) for key in _LOCATOR_FIELDS}


def _operand(row):
    if row is None:
        return None
    values = {key: ("" if key == "pcb_pad_net" and row.get(key) == "" else _label(row.get(key), 180))
              for key in _TOP}
    return values | {key: _location(row[key]) for key in _SOURCES if type(row.get(key)) is dict}


def _issue(state, reason, *, field=None, saved=None, embedded=None, original=None):
    side = saved or embedded or {}
    loc = (side.get("pad_net_source") or original or {})
    uid = side.get("uid") if (not saved or not embedded or saved.get("uid") == embedded.get("uid")) else None
    return dict(state=state, reason=reason, field=field,
                owner_id=_label(side.get("owner_id") or (original or {}).get("owner_id")),
                object_id=_label(uid or (original or {}).get("object_id")),
                native_object_id=_label(loc.get("object_id") or (original or {}).get("native_object_id"), 400),
                pin=_label(side.get("pin") or (original or {}).get("pin")),
                file=_label(loc.get("path") or loc.get("file")),
                line=loc.get("line") if type(loc.get("line")) is int else None,
                comparison=dict(saved_endpoint=_operand(saved), embedded_pad=_operand(embedded)))


def _record_source(row, *, kind, domain, path, document=None, object_id=None):
    return (type(row) is dict and row.get("path") == path and row.get("kind") == kind
            and row.get("domain") == domain and _label(row.get("document"), 400) is not None
            and (document is None or row["document"] == document)
            and type(row.get("line")) is int and row["line"] > 0
            and _label(row.get("object_id"), 400) is not None
            and (object_id is None or row["object_id"] == object_id))


def _row_keys(row):
    if type(row) is not dict:
        return None
    owner, pin, local = (row.get(key) for key in ("owner_id", "pin", "local_pad_id"))
    if not all(_label(value, 400) is not None for value in (owner, pin, local)):
        return None
    return (owner, pin), (owner, local)


def _index(rows, *, embedded, path, pcb, issues):
    result, unlocalized = {}, False
    candidates = tuple(_row_keys(row) for row in rows)
    pins = Counter(keys[0] for keys in candidates if keys)
    locals_ = Counter(keys[1] for keys in candidates if keys)
    for row, keys in zip(rows, candidates, strict=True):
        if keys is None:
            issues.append(_issue("UNVERIFIED", "endpoint_projection_row_unverified"))
            unlocalized = True
            continue
        key, local_key = keys
        owner, _ = key
        _, local = local_key
        if pins[key] > 1 or locals_[local_key] > 1:
            issues.append(_issue("UNVERIFIED", "duplicate_embedded_endpoint_key" if embedded else
                                 "duplicate_saved_endpoint_key",
                                 embedded=row if embedded else None, saved=None if embedded else row))
            continue
        net = row.get("pcb_pad_net")
        if (type(net) is not str or not (net == "" or _label(net, 400) is not None)
                or not _record_source(row.get("component_source"), kind="COMPONENT", domain="PCB",
                                      path=path, document=pcb, object_id=owner)
                or not _record_source(row.get("pad_net_source"), kind="PAD_NET", domain="PCB",
                                      path=path, document=pcb)
                or embedded and (not _label(row.get("footprint"), 400)
                    or not _record_source(row.get("pad_source"), kind="PAD", domain="FOOTPRINT",
                                          path=path, document=row["footprint"], object_id=local)
                    or not _record_source(row.get("footprint_source"), kind="DOCHEAD", domain="FOOTPRINT",
                                          path=path, document=row["footprint"], object_id=row["footprint"]))):
            issues.append(_issue("UNVERIFIED", "embedded_endpoint_row_unverified" if embedded else
                                 "saved_endpoint_row_unverified", original={"file": path}))
            continue
        result[key] = row
    return result, unlocalized


def _same_locator(a, b):
    return (type(a) is dict and type(b) is dict and type(a.get("line")) is int and a["line"] > 0
            and all(a.get(key) is not None and a[key] == b.get(key) for key in _LOCATOR_FIELDS))


def _pad_net_key(value):
    try:
        literal = board.decode(value)
    except (ValueError, TypeError, RecursionError):
        return None
    if type(literal) is not list or len(literal) != 4:
        return None
    tag, owner, pin, local = literal
    if tag == "PAD_NET" and all(_label(part, 400) is not None for part in (owner, pin, local)):
        return (owner, pin), (owner, local)
    return None


def _narrow_blockers(saved, projected, left, right, issues):
    """Quarantine only witnessed endpoint scope; unlocated blockers stay global."""
    blocked_keys, blocked_owners, blocked_locals, broad = set(), set(), set(), False
    for item in saved["issues"]:
        reason = item["reason"]
        if reason in {"duplicate_saved_endpoint_key", "no_saved_endpoints_observed",
                      "saved_endpoint_native_record_unverified", "saved_endpoint_uid_inventory_unverified"}:
            # Duplicate participants are handled by _index; the other lanes
            # cannot emit a matched row (no rows or no verified UIDs).
            continue
        if reason == "saved_endpoint_owner_coverage_missing" and item.get("owner_id") is not None:
            blocked_owners.add(item["owner_id"])
            continue
        endpoint = _pad_net_key(item.get("native_object_id"))
        if reason == "saved_endpoint_literal_unverified" and endpoint is not None:
            pin, local = endpoint
            blocked_keys.add(pin)
            blocked_locals.add(local)
            continue
        broad = True

    for gap in projected.get("gaps", ()):
        if gap.get("scope") != "assignments" or gap.get("blocks_scope") is False:
            continue
        loc = gap.get("location") or {}
        issues.append(_issue("UNVERIFIED", gap.get("code", "embedded_endpoint_assignments_unverified"),
                             original={"file": loc.get("path"), "line": loc.get("line"),
                                       "native_object_id": loc.get("object_id")}))
        hits = False
        for key, row in (*left.items(), *right.items()):
            if _same_locator(loc, row["component_source"]):
                blocked_owners.add(row["owner_id"])
            elif (any(_same_locator(loc, row.get(origin)) for origin in
                      ("pad_net_source", "pad_source", "footprint_source"))):
                blocked_keys.add(key)
            else:
                continue
            hits = True
        if not hits:
            broad = True
    return blocked_keys, blocked_owners, blocked_locals, broad


def _witnessed_pad_owner_gap(snapshot, saved, location):
    # An assignment refusal must not erase a separately verified, exact
    # saved endpoint. A library locator is evidence of its literal only,
    # not a replacement embedded assignment or a guessed net.
    if saved["state"] != "READ" or type(location) is not dict:
        return None
    path, pcb = snapshot.pcb.relative_path, snapshot.pcb.document_id
    pair = _pad_net_key(location.get("object_id"))
    if pair is None or not _record_source(location, kind="PAD_NET", domain="PCB", path=path, document=pcb):
        return None
    candidates = [row for row in saved["items"] if _row_keys(row) == pair]
    if len(candidates) != 1:
        return None
    row = candidates[0]
    owner, pin = pair[0]
    if (not _same_locator(location, row.get("pad_net_source"))
            or not _record_source(row.get("component_source"), kind="COMPONENT", domain="PCB",
                                  path=path, document=pcb, object_id=owner)
            or not _label(row.get("uid"), 400)):
        return None
    issue = _issue("UNVERIFIED", "PAD_NET_OWNER", saved=row)
    try:
        document, origins, records = pcb_preflight._captured_native_records(
            snapshot.pcb.data, snapshot.entry.data, path, snapshot.entry.relative_path)
        if document != pcb:
            return issue
        component = records["COMPONENT"][owner]
        origin = asdict(origins.on(pcb, owner))
        if not _same_locator(origin, row["component_source"]):
            return issue
        attrs = [attr["value"] for attr in records["ATTR"].values()
                 if attr.get("key") == "Footprint"
                 and board.normalized(native_poses._text(attr["parentId"])) == owner]
        if len(attrs) > 1:
            return issue
        footprint = native_poses._saved_field(
            component["attrs"], {"Footprint": attrs[0]} if attrs else {}, "Footprint")
        libraries = pcb_preflight._captured_footprints(snapshot.pcb.data, pcb, origins)
        roster = pcb_preflight._embedded_pad_roster(libraries[footprint], component["layerId"], footprint, origins)
        if pin in roster:
            local, _ = roster[pin]
            if local == pair[1][1]:
                # This is not a witnessed missing or conflicting literal.
                return None
            pad_origin = asdict(origins.on(footprint, local))
            if _record_source(pad_origin, kind="PAD", domain="FOOTPRINT", path=path,
                              document=footprint, object_id=local):
                issue["related_locator"] = _location(pad_origin)
    except pcb_preflight._NATIVE_ERRORS:
        # The left endpoint was independently read, but no library original
        # is claimed if the participating footprint cannot be established.
        pass
    return issue


def _witnessed_missing(snapshot, reported, left, right):
    """Bind explicit partial-coverage issues to actual current native rows.

    COMPONENT and related FOOTPRINT PAD provide the missing owner/pin/local
    identity, not a replacement PAD_NET. Any unlocated issue withholds the
    partial projection; an unrelated geometry comparison is not consulted.
    """
    if type(reported) not in (list, tuple) or not reported:
        return None
    path = snapshot.pcb.relative_path
    try:
        pcb, origins, records = pcb_preflight._captured_native_records(
            snapshot.pcb.data, snapshot.entry.data, path, snapshot.entry.relative_path)
        if pcb != snapshot.pcb.document_id:
            return None
        libraries = pcb_preflight._captured_footprints(snapshot.pcb.data, pcb, origins)
        attrs, observed = defaultdict(list), defaultdict(list)
        for row in records["ATTR"].values():
            if row.get("key") == "Footprint":
                attrs[board.normalized(native_poses._text(row["parentId"]))].append(row["value"])
        for row in (*left.values(), *right.values()):
            observed[row["owner_id"]].append(row)
        live_keys, live_locals = set(), set()
        for key in records["PAD_NET"]:
            pair = _pad_net_key(key)
            if pair is None:
                return None
            live_keys.add(pair[0])
            live_locals.add(pair[1])

        scopes, keys, locals_, issues = {}, set(), set(), []
        for report in reported:
            if (type(report) is not dict or report.get("state") != "UNVERIFIED"
                    or report.get("code") != "PAD_NET_COVERAGE"):
                return None
            owner, pin = report.get("owner_id"), report.get("pin")
            location, related = report.get("location"), report.get("related")
            if (not _label(owner, 400) or not _label(pin, 400)
                    or type(related) not in (list, tuple) or len(related) != 1):
                return None
            if owner not in scopes:
                component = records["COMPONENT"][owner]
                copies = attrs[owner]
                if len(copies) > 1:
                    return None
                footprint = native_poses._saved_field(
                    component["attrs"], {"Footprint": copies[0]} if copies else {}, "Footprint")
                origin = asdict(origins.on(pcb, owner))
                if (not _record_source(origin, kind="COMPONENT", domain="PCB", path=path,
                                       document=pcb, object_id=owner)
                        or any(not _same_locator(origin, row["component_source"])
                               or ("footprint" in row and row["footprint"] != footprint)
                               for row in observed[owner])):
                    return None
                pins = pcb_preflight._embedded_pad_roster(
                    libraries[footprint], component["layerId"], footprint, origins)
                scopes[owner] = footprint, origin, pins
            footprint, origin, pins = scopes[owner]
            local, _ = pins[pin]
            pad_origin = asdict(origins.on(footprint, local))
            key, local_key = (owner, pin), (owner, local)
            if (key in keys or local_key in locals_ or key in live_keys or local_key in live_locals
                    or not _same_locator(origin, location) or not _same_locator(pad_origin, related[0])
                    or not _record_source(pad_origin, kind="PAD", domain="FOOTPRINT", path=path,
                                          document=footprint, object_id=local)):
                return None
            keys.add(key)
            locals_.add(local_key)
            issues.append(_issue("UNVERIFIED", "PAD_NET_COVERAGE",
                                 original=origin | {"owner_id": owner, "pin": pin})
                          | {"related_locator": _location(pad_origin)})
    except pcb_preflight._NATIVE_ERRORS:
        return None
    return keys, locals_, issues


def compare(snapshot, projected: dict) -> dict:
    """Consume a production embedded-pad projection over this exact snapshot.

    projected must come from native_file_pads.inspect for this captured
    file set, not from a user-provided summary. Both readers must establish
    current nonempty coverage before their values can be compared.
    """
    saved = read_saved_pcb_endpoints(snapshot)
    fingerprint = saved["observed_fingerprint"]
    counts = dict(saved=len(saved["items"]), embedded=0, common=0, matched=0, mismatched=0,
                  unverified=0, saved_only=0, embedded_only=0)
    result = dict(state="UNVERIFIED", scope=_SCOPE, outside_scope=_OUTSIDE, observed_fingerprint=fingerprint,
                  counts=counts, issues=(), matched_example=None)

    def finish(issues, state="UNVERIFIED", *, example=None):
        return dict(result, state=state, issues=tuple(issues), matched_example=example)

    issues = [_issue("UNVERIFIED", issue["reason"], original=issue) for issue in saved["issues"]]
    if (type(projected) is not dict or fingerprint is None or projected.get("observed_fingerprint") != fingerprint
            or projected.get("scope") != "selected_native_pcb_embedded_pads"):
        issues.append(_issue("UNVERIFIED", "embedded_endpoint_cut_unverified"))
        return finish(issues)
    assignments = projected.get("assignments")
    if type(assignments) is not dict or type(assignments.get("items")) not in (tuple, list):
        return finish([*issues, _issue("UNVERIFIED", "embedded_endpoint_assignments_unverified")])
    embedded = assignments["items"]
    counts["embedded"] = len(embedded)
    state = assignments.get("state")
    if state not in ("OBSERVED", "UNVERIFIED") or not embedded:
        for gap in projected.get("gaps", ()):
            if gap.get("scope") == "assignments":
                loc = gap.get("location") or {}
                if gap.get("code") == "PAD_NET_OWNER":
                    witnessed = _witnessed_pad_owner_gap(snapshot, saved, loc)
                    if witnessed is not None:
                        issues.append(witnessed)
                        continue
                issues.append(_issue("UNVERIFIED", gap.get("code", "embedded_endpoint_assignments_unverified"),
                                     original={"file": loc.get("path"), "line": loc.get("line"),
                                               "native_object_id": loc.get("object_id"),
                                               "owner_id": loc.get("object_id") if loc.get("kind") == "COMPONENT"
                                               else None}))
        if not any(gap.get("scope") == "assignments" for gap in projected.get("gaps", ())):
            issues.append(_issue("UNVERIFIED", "embedded_endpoint_assignments_unverified"))
        return finish(issues)

    path, pcb = snapshot.pcb.relative_path, snapshot.pcb.document_id
    left, left_unlocalized = _index(saved["items"], embedded=False, path=path, pcb=pcb, issues=issues)
    right, right_unlocalized = _index(embedded, embedded=True, path=path, pcb=pcb, issues=issues)
    blockers, owners, locals_, broad = _narrow_blockers(saved, projected, left, right, issues)
    if state == "UNVERIFIED":
        partial = _witnessed_missing(snapshot, assignments.get("issues"), left, right)
        if partial is None or broad or left_unlocalized or right_unlocalized:
            return finish([*issues, _issue("UNVERIFIED", "embedded_endpoint_assignments_unverified")])
        keys, local_keys, missing_issues = partial
        blockers.update(keys)
        locals_.update(local_keys)
        issues.extend(missing_issues)

    def eligible(rows):
        return {key: row for key, row in rows.items() if key not in blockers and row["owner_id"] not in owners
                and (row["owner_id"], row["local_pad_id"]) not in locals_}

    left, right = eligible(left), eligible(right)
    common = left.keys() & right.keys()
    counts.update(common=len(common), saved_only=len(left.keys() - right.keys()),
                  embedded_only=len(right.keys() - left.keys()))
    if not common:
        issues.append(_issue("UNVERIFIED", "no_common_saved_endpoint_coverage"))
    for key in sorted(left.keys() - right.keys()):
        issues.append(_issue("UNVERIFIED", "embedded_endpoint_coverage_missing", saved=left[key]))
    for key in sorted(right.keys() - left.keys()):
        issues.append(_issue("UNVERIFIED", "saved_endpoint_coverage_missing", embedded=right[key]))
    if broad or left_unlocalized or right_unlocalized:
        counts["unverified"] = len(common)
        return finish(issues)

    example = None
    for key in sorted(common):
        a, b = left[key], right[key]
        if not all(_label(row.get("uid"), 400) is not None for row in (a, b)):
            counts["unverified"] += 1
            issues.append(_issue("UNVERIFIED", "endpoint_uid_unverified", field="uid", saved=a, embedded=b))
            continue
        # No comparison with an unrelated source row in either projection.
        if any(a[source] != b[source] for source in ("component_source", "pad_net_source")):
            counts["unverified"] += 1
            issues.append(_issue("UNVERIFIED", "endpoint_original_locator_mismatch",
                                 field="source", saved=a, embedded=b))
            continue
        differences = tuple(field for field in _FIELDS if a[field] != b[field])
        if differences:
            counts["mismatched"] += 1
            issues.extend(_issue("MISMATCH", "saved_endpoint_literal_mismatch", field=field, saved=a, embedded=b)
                          for field in differences)
        else:
            counts["matched"] += 1
            if example is None:
                example = dict(saved_endpoint=_operand(a), embedded_pad=_operand(b))
    if counts["mismatched"]:
        return finish(issues, "MISMATCH", example=example)
    if (issues or saved["state"] != "READ" or not counts["matched"]
            or counts["matched"] != counts["saved"] or counts["matched"] != counts["embedded"]):
        return finish(issues, example=example)
    return finish((), "MATCH", example=example)
