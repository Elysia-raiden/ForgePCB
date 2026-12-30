"""Read-only binding of an already identified editor session to native exports."""
from hashlib import sha256
import json
import math


def _invalid_number(token):
    raise ValueError("non-finite native number")


def _finite(token):
    value = float(token)
    if not math.isfinite(value):
        _invalid_number(token)
    return value


def decode_native(raw, unique, *, parse_float=_finite, parse_int=int):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=_invalid_number,
                      parse_float=parse_float, parse_int=parse_int)



class Refused(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def native_fields(raw):
    def unique(rows):
        need(len(rows)==len(dict(rows)),"DUPLICATE_NATIVE_KEY")
        return dict(rows)
    try:
        return decode_native(raw, unique)
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError) as exc:
        if isinstance(exc,Refused):
            raise
        raise Refused("INVALID_NATIVE_JSON") from exc


def bind_open(plan,captured_open,bridge,remembered_session):
    need(captured_open["path"]==plan["runtime_entry"],"PROJECT_PATH_MISMATCH")
    need(bridge["version"]==plan["bridge_build"],"RUNTIME_FORMULA_NOT_IN_SCOPE")
    need(captured_open["mode"]==bridge["mode"]=="OFFLINE","MODE_MISMATCH")
    need(remembered_session and captured_open["session"]==remembered_session,"OPEN_SESSION_MISMATCH")


def bind_views(plan,captured_open,witnesses,exports):
    """Caller supplies a plan pinned outside the candidate exports."""
    sid=captured_open["session"]
    root_id=plan["expected_runtime_token"]
    selection=plan["document_scope"]
    for side in ("sch","pcb"):
        observed=witnesses[side]
        need(observed["session"]==sid,"READ_SESSION_MISMATCH")
        active=selection["page" if side=="sch" else "pcb"]
        expected={"board":selection["board"],"doc":active,"pcb":selection["pcb"],
                 "schematic":selection["sch"],"project":root_id,"tab":f"{active}@{root_id}"}
        for position in ("before","after"):
            row=observed[position]
            need(row["project"]==root_id,"RUNTIME_PROJECT_TOKEN_MISMATCH")
            need(row["doc"]==active and row["tab"]==expected["tab"],"ACTIVE_DOCUMENT_MISMATCH")
            need(row==expected,"ACTIVE_BOARD_OR_SCHEMATIC_MISMATCH")
        keeper,raw=exports[side]
        need(keeper["bytes"]==len(raw) and keeper["sha256"]==sha256(raw).hexdigest(),"EXPORT_CUSTODY_MISMATCH")
        view=native_fields(raw)
        need(isinstance(view,dict) and view.get("projectId")==root_id,"NATIVE_TOKEN_MISMATCH")
    return {"project_snapshot_id":plan["project_snapshot_id"],"runtime_related_token":root_id,
            "opened_session_id":sid,"exact_entry_path":captured_open["path"],
            "board":selection["board"],"schematic_container":selection["sch"],
            "sch_active_page":selection["page"],"pcb":selection["pcb"]}
