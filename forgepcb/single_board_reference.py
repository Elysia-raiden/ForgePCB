"""Read a retained single-board EasyEDA capture; never mint a write or source grant.

The expected hashes select independently kept evidence. Matching them proves
which bytes were read, not who issued a library, a runtime lease, or a BOM.
"""

from argparse import ArgumentParser
from base64 import b64decode
from binascii import Error as Base64Error
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unicodedata

from . import client_netlists, client_part, native_board_selection as board, native_files as native, nets
from . import saved_symbol_pins as saved


_MEMBERS = {"entry": ".eprj3", "schematic": ".esch2", "pcb": ".epcb2", "panel": ".epan2", "config": ".ecfg"}
_CAPTURE = {"result.json", "sch-native-original.reply.json", "pcb-native-original.reply.json",
            "sch-native-raw.json", "pcb-native-raw.json"}
_OPS = ("open-path", "sch-bind", "sch-native-original", "pcb-bind", "pcb-native-original", "close")
_NETLIST_MAX = 350_000
_CAPTURE_MAX = 1_500_000


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _label(x):
    return type(x) is str and 0 < len(x) <= 160 and x == x.strip() and x.isprintable()


def _hash(data):
    return sha256(data).hexdigest()


def _pinned(blob, pin, maximum, role):
    _need(type(pin) is dict and set(pin) == {"sha256", "bytes"} and type(blob) is bytes
          and type(pin["bytes"]) is int and 0 < len(blob) == pin["bytes"] <= maximum
          and pin["sha256"] == _hash(blob), f"pinned_bytes_mismatch:{role}")


def _selection(pin, members, captures):
    _need(type(pin) is dict and set(pin) == {"schema", "files", "captures", "target_uid"}
          and pin["schema"] == "forgepcb.single-board-reference/1" and _label(pin["target_uid"]), "reference_pin_shape")
    return _cut_originals(pin, members, captures)


def _cut_originals(pin, members, captures):
    _need(type(pin["files"]) is dict and set(pin["files"]) == set(_MEMBERS)
          and type(pin["captures"]) is dict and set(pin["captures"]) == _CAPTURE, "reference_roles_incomplete")
    paths = {}
    for role, suffix in _MEMBERS.items():
        p = pin["files"][role]
        _need(type(p) is dict and set(p) == {"path", "sha256", "bytes"}, "reference_member_pin_shape")
        paths[role] = board.rel(p["path"], suffix).as_posix()
    _need(len(Path(paths["entry"]).parts) == 1 and
          len({unicodedata.normalize("NFC", x).casefold() for x in paths.values()}) == len(_MEMBERS),
          "reference_member_path_ambiguous")
    _need(type(members) is dict and set(members) == set(paths.values()) and type(captures) is dict
          and set(captures) == _CAPTURE, "exact_original_inventory_required")
    originals = {role: members[p] for role, p in paths.items()}
    for name, b in originals.items():
        p = pin["files"][name]
        _pinned(b, {k: p[k] for k in ("sha256", "bytes")}, board.LIMIT, name)
    for name, b in captures.items():
        _pinned(b, pin["captures"][name], _CAPTURE_MAX, name)
    return paths, originals


def _config(raw, schematic, title, pcb_board):
    lines = raw.splitlines()
    _need(len(lines) == 2, "unsupported_schematic_config_records")
    decoded = []
    for line in lines:
        h, sep, b = line.partition(b"||")
        _need(sep and (b.endswith(b"|") or b.endswith(b"}")), "invalid_schematic_config_record")
        decoded.append((board.parsed(h), board.parsed(b.removesuffix(b"|"))))
    (hh, head), (mh, meta) = decoded
    _need(type(hh) is dict and set(hh) == {"type", "ticket"} and hh["type"] == "DOCHEAD"
          and type(hh["ticket"]) is int and hh["ticket"] >= 0
          and mh == {"type": "META", "ticket": hh["ticket"], "id": "META"} and type(mh["ticket"]) is int
          and type(head) is dict and head.get("docType") == "SCH" and head.get("uuid") == schematic
          and type(meta) is dict and meta.get("title") == title and meta.get("board") == pcb_board,
          "schematic_config_role_mismatch")


def _role_tree(paths, raw):
    entry = SimpleNamespace(data=raw["entry"], relative_path=paths["entry"])
    panel = SimpleNamespace(data=raw["panel"], relative_path=paths["panel"])
    try:
        _, declared, panels = native._profile_with_selected_panel(entry, explicit_panel=True)
        panel_id, _ = native._empty_panel(panel, panels)
    except native._Stop as exc:
        raise ValueError("not_evidenced_empty_panel_folder") from exc
    profile = board.parsed(raw["entry"])["profile"]

    def record(group, label):
        items = profile.get(group)
        _need(type(items) is dict and len(items) == 1, "single_board_role_count:" + group)
        (uid, body), = items.items()
        _need(board.matches(board.ID, uid) and type(body) is dict and body.get("uuid") == uid
              and _label(body.get(label)), "single_board_role_identity:" + group)
        return uid, body

    b, _ = record("boards", "title")
    s, doc = record("schematics", "name")
    p, page = record("sheets", "title")
    k, pcb = record("pcbs", "title")
    _need(len({b, s, p, k, panel_id}) == 5 and doc.get("board") == pcb.get("board") == b
          and page.get("schematic_uuid") == s and declared == {("SCHEMATIC", p), ("PCB", k), ("PANEL", panel_id)},
          "single_board_parent_chain_mismatch")
    ids = {b, s, p, k, panel_id}
    board.native(raw["schematic"], board.Document("page", p, page["title"], s, paths["schematic"], _hash(raw["schematic"])), ids)
    board.native(raw["pcb"], board.Document("pcb", k, pcb["title"], b, paths["pcb"], _hash(raw["pcb"])), ids)
    _config(raw["config"], s, doc["name"], b)
    return {"board": b, "schematic": {"id": s, "name": doc["name"]},
            "pages": [{"id": p, "name": page["title"], "file": paths["schematic"]}],
            "pcb": {"id": k, "name": pcb["title"], "file": paths["pcb"]}}, panel_id


def _recording(blobs, role, paths, raw):
    capture = board.parsed(blobs["result.json"])
    _need(type(capture) is dict and capture.get("state") == "ACTUAL_ONE_WINDOW_DUAL_ORIGINALS_AND_SCH_CENSUS_ONLY"
          and type(capture.get("exports")) is int and capture["exports"] == 2
          and all(type(capture.get(k)) is int and capture[k] == 0 for k in ("modelWrites", "saves", "imports"))
          and capture.get("role") == role and _label(capture.get("project")) and _label(capture.get("session"))
          and type(capture.get("renderer")) is int and capture["renderer"] >= 1, "unknown_recorded_window")
    _need(capture.get("preserved") == {path: {"sha256": _hash(raw[k]), "bytes": len(raw[k])} for k, path in paths.items()},
          "capture_cut_mismatch")
    clean = capture.get("cleanup")
    _need(type(clean) is dict and clean.get("protectedUnchanged") is True and clean.get("globalUnchanged") is True
          and type(clean.get("newAlive")) is int and clean["newAlive"] == 0 and clean.get("pending") == [], "unknown_recorded_closure")
    evs = capture.get("events")
    _need(type(evs) is list and len(evs) == len(_OPS) and all(type(x) is dict for x in evs), "recorded_event_chain")
    job = evs[0].get("job")
    end = -1
    for expected, e in zip(_OPS, evs):
        _need(_label(job) and e.get("job") == job and e.get("kind") == "operation" and e.get("op") == expected
              and type(e.get("exit")) is int and e["exit"] == 0 and e.get("ok") is True
              and type(e.get("started")) is int and type(e.get("finished")) is int and 0 <= e["started"] <= e["finished"]
              and end <= e["started"], "recorded_event_chain")
        end = e["finished"]
    return capture, {e["op"]: e for e in evs}


def _read_original(name, kind, document, project, manifest, event, blobs):
    reply = board.parsed(blobs[name+"-native-original.reply.json"])
    _need(type(reply) is dict and set(reply) == {"transport", "value"}, "role_reply_shape:" + name)
    transport = reply["transport"]
    event_proof = {k: v for k, v in event.items() if k not in {"kind", "job", "op"}}
    _need(type(transport) is dict and transport == event_proof
          and all(type(transport[k]) is type(v) for k, v in event_proof.items()), "role_reply_does_not_match_recorded_event:" + name)
    cap = reply["value"]
    where = {"doc": document, "project": project, "tab": f"{document}@{project}"}
    _need(type(cap) is dict and cap.get("before") == cap.get("after") == where and cap.get("tab") == where["tab"]
          and cap.get("project") == project and type(cap.get("kind")) is int and cap["kind"] == kind,
          "role_focus_mismatch:" + name)
    persist = cap.get("persist", {})
    _need(type(persist) is dict and persist.get("ok") is True and type(persist.get("value")) is dict
          and persist["value"].get("isFolder") is True and persist["value"].get("pendingDocs") == []
          and persist["value"].get("pendingManifest") is False, "role_capture_not_settled:" + name)
    file = cap.get("file")
    raw = blobs[name+"-native-raw.json"]
    _need(type(file) is dict and type(file.get("data")) is str and 0 < len(file["data"]) <= 4 * _NETLIST_MAX // 3 + 4
          and type(file.get("size")) is int and 0 < file["size"] == len(raw) <= _NETLIST_MAX
          and manifest == {"bytes": len(raw), "sha256": _hash(raw)}, "role_original_size_or_digest:" + name)
    try:
        received = b64decode(file["data"], validate=True)
    except (Base64Error, ValueError) as exc:
        raise ValueError("role_original_base64:" + name) from exc
    _need(raw == received, "role_original_not_received:" + name)
    doc, components, props = client_netlists._read(raw, project)
    _need(all(key == row["props"]["Unique ID"] for key, row in doc["components"].items()), "noncanonical_raw_uid:" + name)
    return (doc, components, props), cap.get("rows")


def _census(rows, props):
    _need(type(rows) is list and 1 <= len(rows) <= 300
          and all(type(x) is dict and {"id", "uid", "ref"} <= x.keys() and _label(x.get("id")) for x in rows)
          and len({x["id"] for x in rows}) == len(rows), "ambiguous_native_census")
    found, outside = {}, []
    for item in rows:
        uid, ref = item.get("uid"), item.get("ref")
        if uid is None and ref is None:
            outside.append(item["id"])
            continue
        _need(_label(uid) and uid in props and uid not in found and _label(ref) and props[uid]["Designator"] == ref,
              "native_census_does_not_match_export_uid")
        found[uid] = item
    _need(found.keys() == props.keys(), "native_census_uid_coverage_incomplete")
    return found, outside


def _literal(value, *, present=True):
    if not present:
        return {"state": "MISSING"}
    if value is None:
        return {"state": "NULL"}
    if value == "":
        return {"state": "EMPTY"}
    if not _label(value):
        return {"state": "UNVERIFIED"}
    return {"state": "LITERAL", "value": value}


def _direct_relation(inline, external, effective):
    literals = {v["value"] for v in (inline, external) if v["state"] == "LITERAL"}
    if len(literals) > 1:
        return "DIRECT_DECLARATIONS_CONFLICT"
    if (inline["state"] == "UNVERIFIED" or external["state"] == "UNVERIFIED"
            or effective["state"] != "LITERAL"):
        return "EFFECTIVE_UNVERIFIED"
    if not literals:
        return "EFFECTIVE_AGREEMENT_WITHOUT_DIRECT_LITERAL"
    return "DIRECT_AND_EFFECTIVE_AGREE" if effective["value"] in literals else "DIRECT_EFFECTIVE_CONFLICT"


def _target(paths, raw, role, chosen, sch, pcb):
    doc = role["pages"][0]["id"]
    scope = {doc: "SCH_PAGE", role["pcb"]["id"]: "PCB"}
    sections = list(saved._sections([(paths[k], raw[k]) for k in ("schematic", "pcb")], scope))
    page, = (s for s in sections if s[1] == doc and s[0] == "SCH_PAGE")
    owner, uid = chosen["id"], chosen["uid"]
    rows = list(saved._rows(page))
    hit = [(line, body) for line, head, body in rows
           if head["type"] == "COMPONENT" and head.get("id") == owner and body is not None]
    _need(len(hit) == 1 and client_part._local_value_page(hit[0][1])
          and hit[0][1].get("parentId") in (None, ""), "target_page_instance_not_unique_or_local")
    inline = hit[0][1].get("attrs", {})
    identity_keys = ("Unique ID", "Designator", "Device", "Symbol")
    _need(type(inline) is dict and not set(identity_keys) & inline.keys()
          and all(inline.get(k) in (None, "[]") for k in ("Devices", "Symbols", "Footprints"))
          and inline.get("Reuse Block") in (None, ""), "inline_target_identity_ambiguous")
    # The live census alone cannot disprove a second raw owner on the sheet.
    identity_literals = {"Unique ID": uid, "Designator": chosen["ref"]}
    for _, h, body in rows:
        if not body:
            continue
        if h["type"] == "ATTR" and body.get("parentId") != owner and body.get("key") in identity_literals:
            _need(body.get("value") != identity_literals[body["key"]], "target_saved_identity_reused")
        elif h["type"] == "COMPONENT" and h.get("id") != owner:
            attrs = body.get("attrs", {})
            _need(type(attrs) is dict and all(attrs.get(k) != v for k, v in identity_literals.items()),
                  "target_saved_identity_reused")
    fields = {}
    for name in ("Unique ID", "Designator", "Device", "Symbol", "Footprint", "Value"):
        found = [(n, v) for n, head, v in rows if head["type"] == "ATTR" and v is not None
                 and v.get("parentId") == owner and v.get("key") == name]
        _need(len(found) <= 1 and (not found or client_part._local_value_page(found[0][1])), "ambiguous_target_attr:" + name)
        fields[name] = dict(_literal(found[0][1].get("value"), present="value" in found[0][1]), line=found[0][0]) if found else _literal(None, present=False)
    _need(all(fields[key].get("value") == sch.get(key) and _label(sch.get(key))
              for key in identity_keys) and pcb.get("Unique ID") == sch["Unique ID"] == uid
          and pcb.get("Designator") == sch["Designator"] and pcb.get("Device") == sch["Device"], "target_identity_lost")
    for key in ("device", "symbol"):
        live = chosen.get(key)
        _need(type(live) is dict and live.get("uuid") == sch[key.capitalize()], "target_runtime_identity:" + key)
    live = chosen.get("footprint")
    if type(live) is dict:
        runtime = _literal(live.get("uuid"), present="uuid" in live)
    elif live is None:
        runtime = _literal(None, present="footprint" in chosen)
    else:
        runtime = {"state": "UNVERIFIED"}
    exported = _literal(sch.get("Footprint"), present="Footprint" in sch)
    board_export = _literal(pcb.get("Footprint"), present="Footprint" in pcb)
    direct = fields["Footprint"]
    inline_footprint = _literal(inline.get("Footprint"), present="Footprint" in inline)
    effective_footprint = runtime if runtime == exported == board_export else {"state": "UNVERIFIED"}
    footprint_state = _direct_relation(inline_footprint, direct, effective_footprint)
    inline_value = _literal(inline.get("Value"), present="Value" in inline)
    sch_value = _literal(sch.get("Value"), present="Value" in sch)
    value_state = _direct_relation(inline_value, fields["Value"], sch_value)

    # Equal embedded bytes support a diagnostic comparison, not an issuer or procurement claim.
    group = [s for s in sections if s[1] == sch["Device"]]
    material = {"state": "UNVERIFIED", "procurement_identity": "UNVERIFIED"}
    if (len(group) == 2 and {s[2] for s in group} == {paths["schematic"], paths["pcb"]}
            and all(s[0] == "DEVICE" for s in group) and group[0][4] == group[1][4]):
        meta = [v for _, k, v in saved._rows(group[0]) if k["type"] == "META"]
        if (len(meta) == 1 and type(meta[0]) is dict and _label(meta[0].get("source"))
                and type(meta[0].get("attributes")) is dict):
            attrs = meta[0]["attributes"]
            if all(_label(attrs.get(k)) and attrs[k] == sch.get(k) for k in ("Symbol", "Footprint")):
                warning = client_part._material_review(attrs, sch)
                material = {"state": "EMBEDDED_LITERALS_ONLY", "definition_value": _literal(attrs.get("Value"), present="Value" in attrs),
                            "retained_code_warning": warning, "procurement_identity": "UNVERIFIED"}
    return {"uid": uid, "ref": chosen["ref"], "saved_instance_line": hit[0][0],
            "footprint": {"state": footprint_state, "saved_direct": direct, "saved_inline": inline_footprint, "observed_runtime": runtime,
                          "schematic_export": exported, "pcb_export": board_export, "provenance": "UNVERIFIED"},
            "values": {"state": value_state, "saved_direct": fields["Value"], "saved_inline": inline_value, "schematic_export": sch_value,
                       "pcb_export": _literal(pcb.get("Value"), present="Value" in pcb)}, "material": material}


def _cut_exports(paths, raw, captures):
    role, panel_id = _role_tree(paths, raw)
    rec, events = _recording(captures, role, paths, raw)
    project = rec["project"]
    manifest = rec.get("netlists")
    _need(type(manifest) is dict and set(manifest) == {"SCH", "PCB"} and
          captures["sch-native-raw.json"] != captures["pcb-native-raw.json"], "distinct_raw_role_originals_required")
    sch, rows = _read_original("sch", 1, role["pages"][0]["id"], project, manifest["SCH"],
                               events["sch-native-original"], captures)
    pcb, other = _read_original("pcb", 3, role["pcb"]["id"], project, manifest["PCB"],
                                events["pcb-native-original"], captures)
    _need(other == [], "unexpected_pcb_census")
    return role, panel_id, rec, sch, pcb, rows


def inspect(*, members, captures, pin):
    """Compare local immutable evidence, not a live execution grant."""
    try:
        paths, raw = _selection(pin, members, captures)
        role, panel_id, rec, (_, sch, sp), (_, pcb, bp), rows = _cut_exports(paths, raw, captures)
        by_uid, outside = _census(rows, sp)
        uid = pin["target_uid"]
        _need(uid in by_uid and uid in bp, "target_uid_missing_in_raw_role")
        selected = _target(paths, raw, role, by_uid[uid], sp[uid], bp[uid])
    except (AttributeError, KeyError, TypeError, RecursionError, saved._Gap, UnicodeError) as exc:
        raise ValueError("invalid_single_board_reference_evidence") from exc
    return {"status": "REFERENCE_ONLY", "scope": "single_board_empty_panel_archived_observation", "identity": "UNBOUND",
            "sources": "UNVERIFIED", "engineering_approval": False, "authorizes_write": False, "authorizes_dispatch": False,
            "authorizes_release": False, "recorded_renderer": rec["renderer"], "panel": {"id": panel_id, "state": "EMPTY"},
            "preserved": pin["files"], "census": {"native": len(rows), "raw_netlist": len(by_uid), "outside_raw_netlist": outside},
            "netlist_literal_comparison": nets.check(sch, pcb, 8), "target": selected}


def _local_read(folder, child, limit):
    root = folder.resolve(strict=True)
    path = (root / child).resolve(strict=True)
    _need(path.is_relative_to(root) and path.is_file(), "original_file_not_within_selected_root")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    _need(0 < len(data) <= limit, "original_file_size")
    return data


def main(argv=None):
    p = ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--capture", type=Path, required=True)
    p.add_argument("--expect", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        with a.expect.open("rb") as f:
            payload = f.read(65_537)
        _need(len(payload) <= 65_536, "observation_pin_size")
        pin = board.parsed(payload)
        paths = [board.rel(pin["files"][k]["path"], ext).as_posix() for k, ext in _MEMBERS.items()]
        files = {n: _local_read(a.root, n, board.LIMIT) for n in paths}
        caps = {n: _local_read(a.capture, n, _CAPTURE_MAX) for n in _CAPTURE}
        result = inspect(members=files, captures=caps, pin=pin)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        p.exit(2, f"Single-board reference unavailable: {exc}\n")
    # ASCII JSON preserves every literal under a legacy Windows console code page.
    print(json.dumps(result, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
