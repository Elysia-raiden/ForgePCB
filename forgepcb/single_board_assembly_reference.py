"""Reconcile an archived single-board assembly capture without a write grant."""

from argparse import ArgumentParser
from base64 import b64decode
from binascii import Error as Base64Error
import json
from pathlib import Path
import unicodedata

from . import assembly_cut, assembly_workbook as books, client_netlists
from . import single_board_reference as sb


_ROLES = sb._MEMBERS
_EXPORTS = {"sch-netlist": "sch-netlist.json", "pcb-netlist": "pcb-netlist.json", "bom": "bom.xlsx", "pnp": "pnp.xlsx"}
_CAPTURE = {"result.json", "sch-read.reply.json", "pcb-read.reply.json", *_EXPORTS.values()}
_OPS = ("open-path", "sch-bind", "sch-read", "pcb-bind", "pcb-read", "close")
_MAX = sb._CAPTURE_MAX
_SCHEMA = "forgepcb.single-board-assembly-reference/1"


def _paths(pin):
    sb._need(type(pin) is dict and set(pin) == {"schema", "files", "captures"} and pin["schema"] == _SCHEMA,
             "assembly_reference_pin_shape")
    sb._need(type(pin["files"]) is dict and set(pin["files"]) == _ROLES.keys() and
             type(pin["captures"]) is dict and set(pin["captures"]) == _CAPTURE, "assembly_reference_roles_incomplete")
    paths = {}
    for role, ext in _ROLES.items():
        row = pin["files"][role]
        sb._need(type(row) is dict and set(row) == {"path", "sha256", "bytes"}, "assembly_member_pin_shape")
        paths[role] = sb.board.rel(row["path"], ext).as_posix()
    sb._need(len(Path(paths["entry"]).parts) == 1 and
             len({unicodedata.normalize("NFC", n).casefold() for n in paths.values()}) == len(_ROLES),
             "assembly_member_path_ambiguous")
    return paths


def _recorded_window(raw, paths, role, captures):
    r = sb.board.parsed(captures["result.json"])
    sb._need(r["state"] == "ACTUAL_RESTORED_NATIVE_ASSEMBLY_RAW_ONLY" and r["role"] == role and
             sb._label(r["project"]) and sb._label(r["session"]) and type(r["renderer"]) is int and r["renderer"] > 0 and
             all(type(r[k]) is int and r[k] == 0 for k in ("saves", "modelWrites", "imports")), "assembly_window_not_read_only")
    cut = {paths[k]: {"bytes": len(b), "sha256": sb._hash(b)} for k, b in raw.items()}
    sb._need(r["before"] == r["after"] == r["closed"] == cut, "assembly_capture_cut_mismatch")
    cleanup = r["cleanup"]
    sb._need(cleanup["protectedUnchanged"] is True and cleanup["globalUnchanged"] is True and
             type(cleanup["newAlive"]) is int and cleanup["newAlive"] == 0 and cleanup["pending"] == [], "assembly_window_not_closed")
    evs = r["events"]
    sb._need(type(evs) is list and len(evs) == len(_OPS), "assembly_recorded_event_chain")
    job, end = evs[0]["job"], -1
    for event, name in zip(evs, _OPS, strict=True):
        sb._need(sb._label(job) and event["job"] == job and event["op"] == name and event["kind"] == "operation" and
                 type(event["exit"]) is int and event["exit"] == 0 and event["ok"] is True and
                 all(type(event[k]) is int for k in ("started", "finished")) and
                 end <= event["started"] <= event["finished"] and event["started"] >= 0, "assembly_recorded_event_chain")
        end = event["finished"]
    sb._need(type(r["exports"]) is dict and set(r["exports"]) == _EXPORTS.keys(), "assembly_exports_incomplete")
    return r, {e["op"]: e for e in evs}


def _reply(r, event, captures, *, role, document, keys):
    reply = sb.board.parsed(captures[role + "-read.reply.json"])
    proof = {k: v for k, v in event.items() if k not in {"kind", "job", "op"}}
    sb._need(set(reply) == {"transport", "value"} and reply["transport"] == proof and
             all(type(reply["transport"][k]) is type(v) for k, v in proof.items()), "assembly_reply_event_mismatch:" + role)
    value = reply["value"]
    where = dict(doc=document, project=r["project"], tab=f"{document}@{r['project']}")
    saved = r[role]
    sb._need(all(value[k] == saved[k] for k in ("before", "after", "rows", "statuses", "errors")) and
             value["before"] == value["after"] == where and value["errors"] == {}, "assembly_reply_scope_mismatch:" + role)
    persist = value["persist"]
    sb._need(persist["ok"] is True and persist["value"]["isFolder"] is True and
             persist["value"]["pendingManifest"] is False and persist["value"]["pendingDocs"] == [], "assembly_reply_unsettled:" + role)
    sb._need(type(value["files"]) is dict and set(value["files"]) == set(keys) and
             type(value["statuses"]) is list and [s["k"] for s in value["statuses"]] == list(keys), "assembly_reply_files_mismatch:" + role)
    end = event["started"]
    for item in value["statuses"]:
        k = item["k"]
        a, b = item["start"], item["finish"]
        sb._need(item["ok"] is True and type(a) is int and type(b) is int and end <= a <= b <= event["finished"],
                 "assembly_export_order_mismatch:" + k)
        end = b
        f, raw = value["files"][k], captures[_EXPORTS[k]]
        sb._need(type(f["size"]) is int and f["size"] == len(raw) <= sb._NETLIST_MAX and
                 r["exports"][k] == {"path": _EXPORTS[k], "bytes": len(raw), "sha256": sb._hash(raw), "name": f["name"], "mime": f["type"]} and
                 type(f["data"]) is str and len(f["data"]) <= 4 * sb._NETLIST_MAX // 3 + 4,
                 "assembly_export_digest_mismatch:" + k)
        sb._need(b64decode(f["data"], validate=True) == raw, "assembly_export_not_received:" + k)
    return value["rows"]


def _saved_schematic_owners(path, raw, doc, census):
    """Bind literal UID/designator to the exact unique saved SCH owner."""
    page, = (s for s in sb.saved._sections(((path, raw),), {doc: "SCH_PAGE"})
             if s[0] == "SCH_PAGE" and s[1] == doc)
    why = "assembly_saved_schematic_owner_mismatch"
    expected = {row["id"]: {"Unique ID": uid, "Designator": row["ref"]} for uid, row in census.items()}
    identities = {field: {values[field]: owner for owner, values in expected.items()}
                  for field in ("Unique ID", "Designator")}
    present, linked = set(), set()
    for _, head, body in sb.saved._rows(page):
        if body is None:
            continue
        if head["type"] == "COMPONENT":
            owner, attrs = head["id"], body.get("attrs", {})
            sb._need(type(attrs) is dict and not any(attrs.get(k) in aliases for k, aliases in identities.items()), why)
            if owner in expected:
                sb._need(not identities.keys() & attrs.keys() and sb.client_part._local_value_page(body) and
                         body.get("parentId") in (None, "") and attrs.get("Reuse Block") in (None, "") and
                         sb.client_part._ungrouped(attrs.get("Group ID")), why)
                present.add(owner)
        elif head["type"] == "ATTR" and body.get("key") in identities:
            k, owner, v = body["key"], body.get("parentId"), body.get("value")
            alias = identities[k].get(v)
            if owner in expected or alias is not None:
                sb._need(alias is not None and alias == owner and (owner, k) not in linked and
                         sb.client_part._local_value_page(body), why)
                linked.add((owner, k))
    sb._need(present == expected.keys() and linked == {(o, k) for o in expected for k in identities}, why)


def inspect(*, members, captures, pin):
    """Compare literal BOM fields and saved placement on a recorded read cut."""
    try:
        paths = _paths(pin)
        sb._need(type(members) is dict and set(members) == set(paths.values()) and type(captures) is dict and
                 set(captures) == _CAPTURE, "assembly_original_inventory_required")
        raw = {k: members[n] for k, n in paths.items()}
        for k, b in raw.items():
            sb._pinned(b, {f: pin["files"][k][f] for f in ("sha256", "bytes")}, sb.board.LIMIT, k)
        for k, b in captures.items():
            sb._pinned(b, pin["captures"][k], _MAX, k)
        role, panel = sb._role_tree(paths, raw)
        r, events = _recorded_window(raw, paths, role, captures)
        sch = _reply(r, events["sch-read"], captures, role="sch", document=role["pages"][0]["id"], keys=("sch-netlist",))
        pcb = _reply(r, events["pcb-read"], captures, role="pcb", document=role["pcb"]["id"], keys=("pcb-netlist", "bom", "pnp"))
        sb._need(captures["sch-netlist.json"] != captures["pcb-netlist.json"], "assembly_distinct_role_originals_required")
        views = [client_netlists._read(captures[_EXPORTS[k]], r["project"]) for k in ("sch-netlist", "pcb-netlist")]
        sb._need(all(u == v["props"]["Unique ID"] for a, _, _ in views for u, v in a["components"].items()), "assembly_noncanonical_export_uid")
        left, right = (entry[2] for entry in views)
        sch_ids, outside = sb._census(sch, left)
        pcb_ids, outside_pcb = sb._census(pcb, right)
        sb._need(not outside_pcb and len(sch_ids) == len({x["ref"] for x in sch_ids.values()}), "assembly_duplicate_or_unbound_instance")
        _saved_schematic_owners(paths["schematic"], raw["schematic"], role["pages"][0]["id"], sch_ids)
        saved = assembly_cut._saved_positions(paths["pcb"], raw["pcb"], role["pcb"]["id"])
        roster = {row["ref"]: (u, row["id"]) for u, row in pcb_ids.items()}
        sb._need(roster == {ref: (q["uid"], q["primitive"]) for ref, q in saved.items()} and
                 {row["ref"]: u for u, row in sch_ids.items()} == {ref: q["uid"] for ref, q in saved.items()}, "assembly_saved_roster_mismatch")
        number = assembly_cut.poses._number
        for u, live in pcb_ids.items():
            q = saved[live["ref"]]
            sb._need(tuple(number(live[k]) * assembly_cut.MIL_MM for k in ("xMil", "yMil")) == q["ref_mm"] and
                     type(live["layer"]) is int and {1:"T", 2:"B"}.get(live["layer"]) == q["face"] and
                     (number(live["rotation"]) % 360 + 360) % 360 == q["angle_deg"], "assembly_saved_pose_mismatch:" + live["ref"])
            sb._need(live["mpn"] == right[u].get("Manufacturer Part") and live["sku"] == right[u].get("Supplier Part"),
                     "assembly_live_part_literal_mismatch:" + live["ref"])
        bom, pnp = books.parse_bom(captures["bom.xlsx"]), books.parse_pick_place(captures["pnp.xlsx"])
        bom_refs = {ref: g for g in bom.groups for ref in g.refs}
        by_ref = ({v["Designator"]: (u, v) for u, v in obj.items()} for obj in (left, right))
        coverage = {"missing_bom_refs": sorted(saved.keys() - bom_refs.keys()), "extra_bom_refs": sorted(bom_refs.keys() - saved.keys())}
        return {"status": "REFERENCE_ONLY", "scope": "single_board_archived_assembly_literals", "identity": "UNBOUND",
                "recorded_renderer": r["renderer"], "panel": {"id": panel, "state": "EMPTY"},
                "retained_files": len(raw), "counts": {"saved": len(saved), "bom_groups": len(bom.groups), "bom_quantity": sum(g.quantity for g in bom.groups),
                    "pick_place": len(pnp.placements), "schematic_non_instances": len(outside)},
                "coverage": coverage, "placement": assembly_cut._placement(saved, pnp),
                "part_numbers": assembly_cut._part_numbers(bom, *by_ref), "bom_sha256": bom.sha256, "pnp_sha256": pnp.sha256,
                "physical_identity": "UNVERIFIED", "procurement_identity": "UNVERIFIED", "sources": "UNVERIFIED",
                "engineering_approval": False, "authorizes_write": False, "authorizes_dispatch": False, "authorizes_release": False}
    except (AttributeError, KeyError, IndexError, TypeError, RecursionError, UnicodeError, Base64Error, sb.saved._Gap) as exc:
        raise ValueError("invalid_single_board_assembly_reference_evidence") from exc


def main(argv=None):
    command = ArgumentParser(description=__doc__)
    command.add_argument("--root", type=Path, required=True)
    command.add_argument("--capture", type=Path, required=True)
    command.add_argument("--expect", type=Path, required=True)
    args = command.parse_args(argv)
    try:
        with args.expect.open("rb") as stream:
            payload = stream.read(65_537)
        sb._need(len(payload) <= 65_536, "assembly_expect_size")
        pin = sb.board.parsed(payload)
        members = {n: sb._local_read(args.root, n, sb.board.LIMIT) for n in _paths(pin).values()}
        caps = {n: sb._local_read(args.capture, n, _MAX) for n in _CAPTURE}
        report = inspect(members=members, captures=caps, pin=pin)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        command.exit(2, f"Single-board assembly reference unavailable: {exc}\n")
    print(json.dumps(report, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
