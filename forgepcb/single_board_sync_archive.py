"""Local deny-only diagnosis of an archived Value attempt and its backup comparison."""

from argparse import ArgumentParser
from itertools import islice
from pathlib import Path
import json

from . import board, single_board_reference as ref, value_sync_preflight as preflight


_BASELINE_SCHEMA = "forgepcb.single-board-sync-baseline/1"
_MAX_DETAILS = 64
_MATERIAL = ("Value", "Manufacturer Part", "Supplier Part")
_MISSING = object()


def _require(ok, why):
    if not ok:
        raise ValueError(why)


def _tree_change(old, new, *, path=()):
    if type(old) is dict and type(new) is dict:
        _require(len(path) < 32, "saved_json_nesting_exceeds_review_scope")
        for k in sorted(old.keys() | new.keys()):
            yield from _tree_change(old.get(k, _MISSING), new.get(k, _MISSING), path=path + (k,))
        return
    if type(old) is list and type(new) is list and len(old) == len(new):
        _require(len(path) < 32, "saved_json_nesting_exceeds_review_scope")
        for i, (x, y) in enumerate(zip(old, new, strict=True)):
            yield from _tree_change(x, y, path=path + (str(i),))
        return
    # bool and int must not be allowed to stand in for each other.
    if type(old) is not type(new) or old != new:
        yield path


def _pointer(path):
    return "".join("/" + label.replace("~", "~0").replace("/", "~1") for label in path)


def _saved_line(raw):
    text = raw.decode("utf-8")
    source = text.rstrip("\r\n")
    h, ok, body = board._partition_record(source)
    _require(bool(ok), "unsupported_saved_row_framing")
    header = board.decode(h)
    body = board.decode(body.removesuffix("|")) if body.removesuffix("|") else None
    _require(type(header) is dict and (body is None or type(body) is dict), "unsupported_saved_row_shape")
    return header, body, h, (source.endswith("|"), text[len(source):])


def _owner(raw, number):
    rows = raw.splitlines(keepends=True)
    _require(type(number) is int and 0 < number <= len(rows), "saved_owner_line_missing")
    h, _, _, _ = _saved_line(rows[number-1])
    _require(h.get("type") == "COMPONENT" and ref._label(h.get("id")), "saved_owner_identity_missing")
    return h["id"]


def _board_cut(archive, pin):
    members, captures = archive
    _require(type(members) is dict and type(captures) is dict, "archive_members_required")
    # Take a stable set of exact byte objects before admission and comparison.
    members, captures = members.copy(), captures.copy()
    paths, raw = ref._selection(pin, members, captures)
    report = ref.inspect(members=members, captures=captures, pin=pin)
    recorded = ref.board.parsed(captures["result.json"])
    owner = _owner(raw["schematic"], report["target"]["saved_instance_line"])
    return paths, raw, members, captures, report, recorded, owner


def _backup(paths, backup, pin):
    _require(type(pin) is dict and set(pin) == {"schema", "files"} and pin["schema"] == _BASELINE_SCHEMA
             and type(pin["files"]) is dict and set(pin["files"]) == paths.keys(), "independent_backup_pin_required")
    _require(type(backup) is dict and set(backup) == set(paths.values()), "all_five_backup_members_required")
    raw = {}
    for role, path in paths.items():
        row = pin["files"][role]
        _require(type(row) is dict and set(row) == {"path", "sha256", "bytes"} and row["path"] == path,
                 "backup_role_path_mismatch")
        raw[role] = backup[path]
        ref._pinned(raw[role], {k: row[k] for k in ("sha256", "bytes")}, ref.board.LIMIT, "backup:" + role)
    return raw


def _entry_diff(old, new, role):
    unchanged = old == new
    old, new = ref.board.parsed(old), ref.board.parsed(new)
    authorized_metadata = {("profile", group, document, key)
        for group, document in (("schematics", role["schematic"]["id"]), ("sheets", role["pages"][0]["id"]))
        for key in ("updateTime", "version")}
    changes = []
    for p in _tree_change(old, new):
        _require(len(changes) < _MAX_DETAILS, "too_many_entry_changes_for_this_review")
        changes.append({"field": _pointer(p), "classification": "DECLARED_TIMESTAMP_OR_VERSION" if p in authorized_metadata else "OTHER"})
    if not unchanged and not changes:
        changes.append({"field": "", "classification": "UNCLASSIFIED_SERIALIZATION"})
    return changes


def _schematic_diff(old, new, *, page, owner, intended, target_line):
    a, b = (blob.splitlines(keepends=True) for blob in (old, new))
    if len(a) != len(b):
        return [{"classification": "ROW_COUNT_CHANGED", "before_count": len(a), "after_count": len(b)}]
    out = []
    for i, (x, y) in enumerate(zip(a, b, strict=True), 1):
        if x == y:
            continue
        _require(len(out) < _MAX_DETAILS, "too_many_schematic_changes_for_this_review")
        hx, ox, header_x, end_x = _saved_line(x)
        hy, oy, header_y, end_y = _saved_line(y)
        fields = list(islice(_tree_change(ox, oy), _MAX_DETAILS + 1))
        _require(len(fields) <= _MAX_DETAILS, "too_many_fields_in_a_schematic_row")
        kind, rid = hx.get("type"), hx.get("id")
        classification = "OTHER_SAVED_ROW_CHANGE"
        issue = {"line": i, "record_type": kind, "record_id": rid, "fields": [_pointer(p) for p in fields]}
        if header_x == header_y and end_x == end_y and hx == hy and fields:
            if (kind == "DOCHEAD" and type(ox) is dict and type(oy) is dict and ox.get("docType") == "SCH_PAGE"
                    and ox.get("uuid") == page and set(fields) <= {("client",), ("updateTime",), ("version",)}):
                classification = "PAGE_HEADER_METADATA"
            elif (i == target_line and kind == "ATTR" and type(ox) is dict and type(oy) is dict and ox.get("parentId") == oy.get("parentId") == owner
                    and ox.get("key") == oy.get("key") == "Value" and ("value",) in fields and oy.get("value") == intended):
                issue["before_literal"] = ref._literal(ox.get("value"), present="value" in ox)
                issue["after_literal"] = ref._literal(oy.get("value"), present=True)
                issue["additional_fields"] = [_pointer(p) for p in fields if p != ("value",)]
                classification = "TARGET_VALUE_WITH_ADDITIONAL_FIELDS" if issue["additional_fields"] else "TARGET_VALUE"
        issue["classification"] = classification
        out.append(issue)
    return out


def _material(captures, uid):
    answer = {}
    for role in ("sch", "pcb"):
        props = ref.board.parsed(captures[role + "-native-raw.json"])["components"][uid]["props"]
        answer[role] = {k: ref._literal(props.get(k), present=k in props) for k in _MATERIAL}
    return answer


def _netlist_changes(first, second, role):
    views = [ref.board.parsed(c[role + "-native-raw.json"]) for c in (first, second)]
    # The runtime project UUID is already checked within each recording. It
    # necessarily changes when we compare the separate cold archive roots.
    # Every other property/array/role is included, even outside the target.
    for view in views:
        view.pop("projectId")
    fields = list(islice(_tree_change(*views), _MAX_DETAILS + 1))
    _require(len(fields) <= _MAX_DETAILS, "too_many_archived_netlist_changes")
    return fields


def inspect(intent, *, attempt, attempt_pin, recovered, recovered_pin, backup, backup_pin):
    """Diagnose saved evidence only; no authority or editor action is produced."""
    _require(type(intent) is preflight.ValueIntent and all(preflight._literal(x) for x in (
        intent.uid, intent.pcb_before, intent.schematic_expected)) and intent.pcb_before != intent.schematic_expected,
        "explicit_distinct_value_intent_required")
    ap, ar, am, ac, aa, arun, ao = _board_cut(attempt, attempt_pin)
    bp, br, _, bc, ba, brun, bo = _board_cut(recovered, recovered_pin)
    _require(ap == bp and arun["role"] == brun["role"] and aa["panel"] == ba["panel"] and ao == bo
             and aa["target"]["uid"] == ba["target"]["uid"] == intent.uid
             and aa["target"]["ref"] == ba["target"]["ref"], "archive_subject_mismatch")
    _require(arun["session"] != brun["session"] and arun["project"] != brun["project"], "independent_recorded_cuts_required")
    baseline = _backup(ap, backup, backup_pin)
    brole, panel = ref._role_tree(ap, baseline)
    _require(brole == arun["role"] and panel == aa["panel"]["id"], "backup_declared_subject_mismatch")

    gate = preflight.review(intent, members=am, captures=ac, pin=attempt_pin)
    attempt_material, recovered_material = (_material(c, intent.uid) for c in (ac, bc))
    changed_roles = [k for k in ap if ar[k] != baseline[k]]
    restored_mismatch = [k for k in ap if br[k] != baseline[k]]
    entry_changes = _entry_diff(baseline["entry"], ar["entry"], brole)
    # A parent ID is not chapter-scoped by itself: a raw embedded section
    # could reuse it. The row must be the direct Value line authenticated by
    # both saved-page readers, and the backup must preserve that exact page.
    a_line, b_line = [report["target"]["values"]["saved_direct"].get("line") for report in (aa, ba)]
    target_line = a_line if a_line == b_line and br["schematic"] == baseline["schematic"] else None
    sch_changes = _schematic_diff(baseline["schematic"], ar["schematic"], page=brole["pages"][0]["id"],
                                  owner=ao, intended=intent.schematic_expected, target_line=target_line)
    classifications = [row["classification"] for row in sch_changes]
    old = {"state": "LITERAL", "value": intent.pcb_before}
    intended = {"state": "LITERAL", "value": intent.schematic_expected}
    attempt_matches = attempt_material["sch"]["Value"] == intended and attempt_material["pcb"]["Value"] == old
    single = (attempt_matches and set(changed_roles) <= {"entry", "schematic"} and classifications.count("TARGET_VALUE") == 1
              and set(classifications) <= {"TARGET_VALUE", "PAGE_HEADER_METADATA"}
              and all(c["classification"] == "DECLARED_TIMESTAMP_OR_VERSION" for c in entry_changes))
    raw_sch, raw_pcb = (_netlist_changes(ac, bc, role) for role in ("sch", "pcb"))
    recovered_nets = ba["netlist_literal_comparison"]
    recovered_baseline = (all(v["Value"] == old for v in recovered_material.values()) and
                          recovered_nets["connectivity"] == "PASS" and recovered_nets["properties"] == "MATCH" and
                          not raw_pcb and raw_sch == [("components", intent.uid, "props", "Value")])
    observed = attempt_matches and not restored_mismatch and recovered_baseline
    return {
        "status": "WITHHELD", "scope": "archived_value_attempt_and_backup_comparison",
        "target": {"uid": intent.uid, "ref": aa["target"]["ref"], "saved_owner": ao},
        "attempt": {"renderer": arun["renderer"], "deny_only_preflight": gate, "changed_saved_roles": changed_roles,
                    "entry_changes": entry_changes, "schematic_rows": sch_changes, "only_target_value_on_saved_payload": single,
                    "observed_intent": attempt_matches, "material_literals": attempt_material},
        "recovery": {"state": "BACKUP_BYTES_AND_RECORDED_BASELINE_MATCH" if observed else "HOLD", "renderer": brun["renderer"],
                     "same_backup_bytes": not restored_mismatch, "mismatched_roles": restored_mismatch,
                     "baseline_values_and_netlist_literals_match": recovered_baseline, "material_literals": recovered_material,
                     "netlist_changes_excluding_runtime_project_id": {"sch": list(map(_pointer, raw_sch)), "pcb": list(map(_pointer, raw_pcb))},
                     "in_place_rollback": "NOT_ASSERTED"},
        "sources": "UNVERIFIED", "procurement_identity": "UNVERIFIED", "engineering_approval": False,
        "authorizes_sync": False, "authorizes_dispatch": False, "authorizes_write": False, "authorizes_release": False,
    }


def _read_pin(path):
    with path.open("rb") as stream:
        raw = stream.read(65_537)
    _require(0 < len(raw) <= 65_536, "expectation_size")
    return ref.board.parsed(raw)


def _open(paths, root, capture):
    return ({n: ref._local_read(root, n, ref.board.LIMIT) for n in paths},
            {n: ref._local_read(capture, n, ref._CAPTURE_MAX) for n in ref._CAPTURE})


def main(argv=None):
    cli = ArgumentParser(description=__doc__)
    for role in ("attempt", "recovered", "backup"):
        cli.add_argument(f"--{role}-root", type=Path, required=True)
        cli.add_argument(f"--{role}-expect", type=Path, required=True)
        if role != "backup":
            cli.add_argument(f"--{role}-capture", type=Path, required=True)
    cli.add_argument("--uid", required=True)
    cli.add_argument("--before-value", required=True)
    cli.add_argument("--attempted-value", required=True)
    opt = cli.parse_args(argv)
    try:
        a, b, c = map(_read_pin, (opt.attempt_expect, opt.recovered_expect, opt.backup_expect))
        paths_a, paths_b = [{v["path"] for v in p["files"].values()} for p in (a, b)]
        # All document paths pass the existing contained local reader; a PIN
        # never licenses reading outside one user-selected archive root.
        attempt = _open(paths_a, opt.attempt_root, opt.attempt_capture)
        recovered = _open(paths_b, opt.recovered_root, opt.recovered_capture)
        backup = {n: ref._local_read(opt.backup_root, n, ref.board.LIMIT) for n in paths_a}
        out = inspect(preflight.ValueIntent(opt.uid, opt.before_value, opt.attempted_value), attempt=attempt, attempt_pin=a,
                      recovered=recovered, recovered_pin=b, backup=backup, backup_pin=c)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        cli.exit(2, f"Sync archive reference unavailable: {exc}\n")
    print(json.dumps(out, ensure_ascii=True))
    return 0 if out["recovery"]["state"] == "BACKUP_BYTES_AND_RECORDED_BASELINE_MATCH" else 1


if __name__ == "__main__":
    raise SystemExit(main())
