"""Optional, stateless JSON representation of port_candidate_resume replies.

Only the selected target's source list is encoded. No reads, grants, cursor
issuance or caching occur here. Decoding is not evidence of authorization.
"""
from hashlib import sha256
import json
import re

from .configuration_changes import CURSOR, ChangeCursor
from .configuration_query import LOCK_INTENT
from .nets import unique_object
from .port_candidate_dependencies import _LIMITATIONS, _valid_selection
from .project import canonical, digest


_VERSION = 1
_MAX_ROWS = 256
_MAX_METABYTES = 16384
_HEX = re.compile("[0-9a-f]{64}")


def _wire(value):
    return (canonical(value) + "\n").encode("utf-8")


def _require(condition):
    if not condition:
        raise ValueError("incomplete or inconsistent port reply")


def _fields(obj, names):
    _require(type(obj) is dict and obj.keys() == set(names.split()))


def _text(*values):
    _require(all(type(s) is str and s.strip() for s in values))


def _hashes(*values):
    _require(all(type(s) is str and _HEX.fullmatch(s) for s in values))


def _names(values):
    _require(type(values) is list and values)
    _text(*values)


def _check_cursor(cursor, cut, target_id):
    _require(type(cursor) is dict and cursor.keys() == ChangeCursor.__required_keys__)
    _fields(cut, "project_id pin revision generation mode event_checkpoint")
    _text(cut["project_id"], cut["revision"], cut["mode"])
    _hashes(cursor["origin"], cursor["workspace_pin"], cursor["task_basis"], cursor["event_checkpoint"])
    _require(cursor["format"] == CURSOR and cursor["scope"] == [target_id]
             and type(cursor["sequence"]) is int and type(cursor["generation"]) is int
             and 0 < cursor["sequence"] < cursor["generation"] and type(cut["generation"]) is int
             and cursor["workspace_pin"] == cut["pin"]
             and all(cursor[k] == cut[k] for k in ("project_id", "generation", "revision", "event_checkpoint")))
    _require(cursor["cursor_sha256"] == digest({k: v for k, v in cursor.items() if k != "cursor_sha256"}))


def _check_pin(pin, *, assigned=False):
    extra = "net peer" if assigned else "function_locator pad_locator"
    _fields(pin, "gpio pad drive af " + extra)
    _text(pin["gpio"], pin["pad"], pin["drive"], *(pin[k] for k in extra.split()))
    _require(type(pin["af"]) is int)


def _check_dependency(dependency, selected):
    _fields(dependency, "state mode intersections")
    hits = dependency["intersections"]
    _require(type(hits) is list and dependency["mode"] == selected["cut"]["mode"])
    _require(dependency["state"] == ("DIRECT_OVERLAP" if hits else "NO_DIRECT_OVERLAP_IN_SCOPE"))
    candidate = selected["candidate"]
    for hit in hits:
        _require(type(hit) is dict)
        if "pad" in hit:
            _fields(hit, "object_id pad candidate_role declared_net locator")
            _text(hit["pad"], hit["candidate_role"], hit["declared_net"], hit["locator"])
            _require(hit["object_id"] == "fixed-pad/" + hit["pad"]
                     and hit["candidate_role"] in candidate["signals"]
                     and candidate["signals"][hit["candidate_role"]]["pad"] == hit["pad"])
        else:
            _fields(hit, "object_id instance same_controller_id instance_locator pad_matches")
            _text(hit["object_id"], hit["instance"], hit["instance_locator"])
            _require(hit["object_id"].startswith("port/") and hit["object_id"] != selected["target"]["id"]
                     and hit["same_controller_id"] is (hit["instance"] == candidate["instance"])
                     and type(hit["pad_matches"]) is list and (hit["pad_matches"] or hit["same_controller_id"]))
            for match in hit["pad_matches"]:
                _fields(match, "role candidate_role pin")
                _text(match["role"], match["candidate_role"])
                _check_pin(match["pin"])
                _require(match["candidate_role"] in candidate["signals"]
                         and candidate["signals"][match["candidate_role"]]["pad"] == match["pin"]["pad"])


def _check_selection(selected, cursor):
    _fields(selected, "state reason cut target candidate dependency limitations read_only")
    _require(selected["state"] == "VERIFIED" and selected["reason"] is None and selected["read_only"] is True)
    _require(type(selected["limitations"]) in (list, tuple)
             and tuple(selected["limitations"]) == _LIMITATIONS)
    target, alternative = selected["target"], selected["candidate"]
    _fields(target, "id declared_candidates effective_candidates assignment mode_state lock lock_effect "
            "sources public_query_gaps pullups_ohm")
    _fields(alternative, "device package instance instance_locator signals source")
    _require(_valid_selection(target["id"], alternative["instance"]))
    _check_cursor(cursor, selected["cut"], target["id"])
    _text(alternative["device"], alternative["package"], alternative["instance_locator"])
    _identity(alternative["source"])
    _names(target["declared_candidates"])
    _names(target["effective_candidates"])
    _names(target["public_query_gaps"])
    _require(type(target["pullups_ohm"]) is dict
             and all(type(v) is int for v in target["pullups_ohm"].values()))
    assignment = target["assignment"]
    _fields(assignment, "instance signals")
    _fields(target["mode_state"], "resource_state")
    _require(target["mode_state"]["resource_state"] == assignment["instance"]
             and assignment["instance"] in target["effective_candidates"]
             and alternative["instance"] in target["declared_candidates"]
             and alternative["instance"] != assignment["instance"])
    signals = assignment["signals"]
    _require(type(signals) is dict and signals and type(alternative["signals"]) is dict
             and signals.keys() == alternative["signals"].keys())
    for role, pin in signals.items():
        _text(role)
        _check_pin(pin, assigned=True)
        _check_pin(alternative["signals"][role])
    lock = target["lock"]
    if lock is None:
        _require(target["lock_effect"] in ("NO_RECORDED_LOCK", "UNVERIFIED"))
    else:
        _fields(lock, "instance source")
        source = lock["source"]
        _identity(source)
        _text(source.get("locator"))
        if source["reference"] == LOCK_INTENT:
            _require(source.get("basis") == "workspace_confirmation")
            _hashes(source.get("event_id"))
        _require(lock["instance"] == assignment["instance"] and target["lock_effect"] == "EXCLUDED_BY_CURRENT_LOCK")
    _check_dependency(selected["dependency"], selected)
    return target


def _check_snapshot(snapshot, *, current=None):
    _fields(snapshot, "state value_sha256 summary")
    if snapshot["state"] in ("UNCONFIGURED", "NOT_PRESENT"):
        _require(current is None and snapshot["value_sha256"] is None and snapshot["summary"] is None)
        return
    _require(snapshot["state"] in ("CONFIRMED", "HISTORICAL"))
    _hashes(snapshot["value_sha256"])
    summary = snapshot["summary"]
    _fields(summary, "instance locked_instance lock_reference requested_instances effective_instances")
    _text(summary["instance"])
    _names(summary["requested_instances"])
    _names(summary["effective_instances"])
    if summary["locked_instance"] is None:
        _require(summary["lock_reference"] is None)
    else:
        _text(summary["locked_instance"], summary["lock_reference"])
    if current is not None:
        _require(snapshot["state"] == "CONFIRMED"
                 and summary["instance"] == current["assignment"]["instance"]
                 and summary["requested_instances"] == current["declared_candidates"]
                 and summary["effective_instances"] == current["effective_candidates"])
        lock = current["lock"]
        if current["lock_effect"] != "UNVERIFIED":
            _require(summary["locked_instance"] == (lock["instance"] if lock else None)
                     and summary["lock_reference"] == (lock["source"]["reference"] if lock else None))


def _check_context(reply, target):
    cursor, events, reasons = reply["cursor"], reply["changes"], reply["reasons"]
    _require(type(events) is list and type(reasons) is list)
    if events:
        _require(reasons == ["confirmed_target_changes_since_cursor",
                             "candidate_direct_occupancy_rechecked_at_new_cut"])
    else:
        _require(reasons in ([], ["candidate_direct_occupancy_rechecked_at_new_cut"]))
    _require(reply["next_action"] in ("keep_confirmed_lock_review_direct_occupancy",
                                      "review_direct_occupancy_without_modification",
                                      "review_unknowns_without_modification"))
    sequence = generation = 0
    previous = None
    for event in events:
        _fields(event, "sequence event_id parent_revision revision generation changes")
        _hashes(event["event_id"])
        _text(event["parent_revision"], event["revision"])
        _require(type(event["sequence"]) is int and sequence < event["sequence"] <= cursor["sequence"]
                 and type(event["generation"]) is int and generation < event["generation"] <= cursor["generation"]
                 and event["generation"] - event["sequence"] == cursor["generation"] - cursor["sequence"]
                 and type(event["changes"]) is list and len(event["changes"]) == 1)
        sequence, generation = event["sequence"], event["generation"]
        if sequence == cursor["sequence"] or generation == cursor["generation"]:
            _require(sequence == cursor["sequence"] and generation == cursor["generation"]
                     and event["revision"] == cursor["revision"])
        change = event["changes"][0]
        _fields(change, "scope before after invalidates_prior_view")
        _require(change["scope"] == target["id"])
        _check_snapshot(change["before"])
        _check_snapshot(change["after"])
        _require(change["invalidates_prior_view"] is (change["before"]["state"] == "CONFIRMED")
                 and (previous is None or previous == change["before"]))
        previous = change["after"]
    if previous is not None:
        _check_snapshot(previous, current=target)


def _target(reply):
    if type(reply) is not dict:
        raise ValueError("expected a port reader reply")
    state = reply.get("state")
    if state in ("HOLD", "REBUILD"):
        if (reply.keys() != {"state", "reason", "cursor"} or reply["cursor"] is not None
                or type(reply["reason"]) is not str or not reply["reason"].strip()):
            raise ValueError("malformed refusal")
        return None
    fields = {"state", "cursor", "selected"}
    if state == "BASELINE":
        fields.add("baseline")
    elif state == "CONTEXT":
        fields.update(("changes", "reasons", "next_action"))
    else:
        raise ValueError("unknown port reply")
    _require(reply.keys() == fields)
    target = _check_selection(reply["selected"], reply["cursor"])
    if state == "BASELINE":
        baseline = reply["baseline"]
        _require(type(baseline) is dict and baseline.keys() == {target["id"]})
        _check_snapshot(baseline[target["id"]], current=target)
    else:
        _check_context(reply, target)
    return target


def _identity(row):
    if (type(row) is not dict
            or not all(type(row.get(k)) is str and row[k] for k in ("reference", "revision", "sha256"))
            or not _HEX.fullmatch(row["sha256"])
            or (row.get("locator") is not None and type(row["locator"]) is not str)):
        raise ValueError("incomplete source metadata")
    return {k: v for k, v in row.items() if k != "locator"}


def encode(reply):
    """Return canonical UTF-8 JSON + LF; keep the old bytes unless smaller."""
    target = _target(reply)
    original = _wire(reply)
    if target is None:
        return original
    rows = target["sources"]
    if type(rows) is not list:
        raise ValueError("expected native source rows")
    identities = [_identity(row) for row in rows]
    if len(rows) > _MAX_ROWS:
        return original

    indices, entries, pointers = {}, [], []
    for row, entry in zip(rows, identities):
        # Include every non-locator field, including confirmation provenance.
        key = canonical(entry).encode("utf-8")
        if len(key) > _MAX_METABYTES:
            return original
        if key not in indices:
            indices[key] = len(entries)
            entries.append(entry)
        pointer = [indices[key]]
        if "locator" in row:
            pointer.append(row["locator"])
        pointers.append(pointer)
    if len(entries) == len(rows):
        return original
    # Bind references to the entire original, including sequence and cut.
    # This detects accidental corruption, not an untrusted sender.
    table = dict(v=_VERSION, meta=entries, rows=pointers, check=sha256(original).hexdigest())
    selected = reply["selected"] | {"target": target | {"sources": table}}
    compact = _wire(reply | {"selected": selected})
    return compact if len(compact) < len(original) else original


def _expand(table):
    if (type(table) is not dict or table.keys() != {"v", "meta", "rows", "check"}
            or type(table["v"]) is not int or table["v"] != _VERSION
            or type(table["check"]) is not str or not _HEX.fullmatch(table["check"])):
        raise ValueError("unknown or incomplete source table")
    entries, pointers = table["meta"], table["rows"]
    if (type(entries) is not list or type(pointers) is not list
            or not 0 < len(entries) < len(pointers) <= _MAX_ROWS):
        raise ValueError("invalid source table dimensions")
    seen = set()
    for entry in entries:
        key = canonical(_identity(entry)).encode("utf-8")
        if "locator" in entry or len(key) > _MAX_METABYTES or key in seen:
            raise ValueError("invalid or duplicate source identity")
        seen.add(key)

    restored = []
    next_index = 0
    for pointer in pointers:
        if (type(pointer) is not list or len(pointer) not in (1, 2)
                or type(pointer[0]) is not int or not 0 <= pointer[0] < len(entries)
                or pointer[0] > next_index):
            raise ValueError("invalid source index")
        index = pointer[0]
        if index == next_index:
            next_index += 1
        row = dict(entries[index])
        if len(pointer) == 2:
            if pointer[1] is not None and type(pointer[1]) is not str:
                raise ValueError("invalid source locator")
            row["locator"] = pointer[1]
        restored.append(row)
    if next_index != len(entries):
        raise ValueError("unreferenced source metadata")
    return restored


def decode(packet):
    """Atomically decode one packet to JSON data, never an authority object."""
    if type(packet) is not bytes:
        raise ValueError("expected UTF-8 packet bytes")
    reply = json.loads(packet.decode("utf-8"), object_pairs_hook=unique_object)
    target = _target(reply)
    if target is None:
        return reply
    table = target["sources"]
    if type(table) is list:
        for row in table:
            _identity(row)
        return reply
    target["sources"] = _expand(table)
    if sha256(_wire(reply)).hexdigest() != table["check"]:
        raise ValueError("source table does not restore the complete packet")
    return reply
