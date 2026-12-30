"""Decode a held ordinary cold-open transcript for evaluate_recovery.

This is a transport decoder; it neither issues pins nor independently admits a
cold open. Recovery binds the exact wire hash, fresh session and receipt/exports
against independently held evidence. There is no inferred opened.path.
"""
from base64 import b64decode, b64encode
from binascii import Error as Base64Error

from ..emit import unique_object
from ._identity import decode_native
from .recovery import ColdObservation, HeldR3Path, cold_wire_order, need, sha, word

_HEADERS={"CLIENT","API"}
_SERVER_DIAGNOSTIC=b"_XSERVTransmkdir: ERROR: euid != 0,directory /tmp/.X11-unix will not be created."
_RAW={"RAW_SCH","RAW_PCB"}
_R3_OPEN=("OPEN_REQUEST","OPEN_CLI_WIRE")
_R3_CLOSE=("CLOSE_CLI_WIRE",)
_R3_RECORDS=frozenset((*_R3_OPEN,*_R3_CLOSE))


def decode_cold_wire(wire: bytes, *, getter_event: str = "NATIVE_GET",
                     getter_separately_recorded: bool = False) -> ColdObservation:
    """Parse original bytes and preserve the caller's held summary layout.

    Use only as the decode_cold callback to evaluate_recovery. Select the
    separately-recorded getter mode from the known capture format, not from
    the submitted contents. It moves an actual event, never fills in one.
    """
    observed,_=_decode(wire,getter_event,getter_separately_recorded,r3=False)
    return observed


def _decode(wire,getter_event,getter_separately_recorded,*,r3):
    normal=cold_wire_order(getter_event)
    want=tuple(record for tag in normal
        for record in ((*_R3_OPEN,tag) if r3 and tag=="SESSION"
                       else (*_R3_CLOSE,tag) if r3 and tag=="CLOSED" else (tag,)))
    need(word(getter_event) and getter_event.isascii() and getter_event.isidentifier()
         and len(set(want))==len(want) and getter_event not in (_HEADERS|_R3_RECORDS)
         and type(getter_separately_recorded) is bool,"COLD_WIRE_DIALECT_INVALID")
    need(type(wire) is bytes and bool(wire),"COLD_WIRE_EMPTY_OR_INVALID")
    events,native,separate,api,extra={},{},{},set(),{}
    prefix_diagnostic=False
    index=0
    lines=wire.split(b"\n")
    for row,line in enumerate(lines,1):
        if not line and row==len(lines):
            break
        if line.endswith(b"\r") and row<len(lines):
            line=line[:-1]
        need(bool(line) and b"\r" not in line,"COLD_WIRE_FRAMING_INVALID",line=row)
        if line==_SERVER_DIAGNOSTIC and not (prefix_diagnostic or index or events or api):
            prefix_diagnostic=True
            continue
        tag,space,payload=line.partition(b" ")
        need(bool(space and payload) and tag.isascii(),"COLD_WIRE_FRAMING_INVALID",line=row)
        label=tag.decode("ascii")
        auxiliary=(not index and label in _HEADERS)
        if not auxiliary:
            need(index<len(want) and want[index]==label,"COLD_WIRE_ORDER_MISMATCH",line=row)
            index+=1
        if label in _RAW:
            try:
                raw=b64decode(payload,validate=True)
            except Base64Error:
                need(False,"COLD_WIRE_RAW_INVALID",line=row)
            need(bool(raw) and b64encode(raw)==payload,"COLD_WIRE_RAW_INVALID",line=row)
            native[label[4:]]=raw
            continue
        try:
            data=decode_native(payload.decode("utf-8"),unique_object)
        except (ValueError,RecursionError,OverflowError):
            need(False,"COLD_WIRE_JSON_INVALID",line=row)
        if auxiliary and label=="CLIENT":
            need(not (api or label in events) and word(data),"COLD_WIRE_CLIENT_INVALID",line=row)
        else:
            need(type(data) is dict,"COLD_WIRE_RECORD_INVALID",line=row)
        if auxiliary and label=="API":
            key=data.get("cls"),data.get("method")
            need(all(word(part) for part in key) and key not in api,"COLD_WIRE_API_INVALID",line=row)
            api.add(key)
        elif label==getter_event and getter_separately_recorded:
            separate[label]=data
        elif label in _R3_RECORDS:
            extra[label]=data
        else:
            events[label]=data
    need(index==len(want),"COLD_WIRE_ORDER_MISMATCH")
    return ColdObservation(events,normal,native,separate),extra


def _original_response(event,label,raw_sha):
    need(set(event)=={"returncode","stdout_b64","stderr_b64"} and type(event["returncode"]) is int and
         event["returncode"]==0,"R3_CLI_PROCESS_NOT_SUCCESSFUL")
    raw={}
    for stream in ("stdout","stderr"):
        encoded=event[stream+"_b64"]
        try:
            bits=b64decode(encoded,validate=True)
            valid=isinstance(encoded,str) and b64encode(bits).decode("ascii")==encoded
        except (Base64Error,ValueError,TypeError):
            valid=False
        need(valid,"R3_CLI_WIRE_INVALID")
        raw[stream]=bits
        need(sha(bits)==raw_sha[label+"-"+stream],"R3_CLI_RECEIVER_DIGEST_MISMATCH")
    try:
        response=decode_native(raw["stdout"].decode("utf-8-sig"),unique_object)
    except (ValueError,RecursionError,OverflowError):
        need(False,"R3_CLI_WIRE_INVALID")
    need(type(response) is dict and response.get("ok") is True and type(response.get("value")) is dict,
         "R3_CLI_RESPONSE_NOT_SUCCESSFUL")
    return response["value"]


def decode_r3_cold_wire(wire: bytes, *, path_pin: HeldR3Path, session: str, receiver_cli_sha256,
                        getter_event: str = "NATIVE_GET", getter_separately_recorded: bool = False) -> ColdObservation:
    """Validate R3's explicit request and raw CLI replies; never infer a path."""
    need(type(path_pin) is HeldR3Path,"R3_INDEPENDENT_PATH_PIN_REQUIRED")
    observed,original=_decode(wire,getter_event,getter_separately_recorded,r3=True)
    need(original["OPEN_REQUEST"]=={"argv":list(path_pin.open_argv)},"R3_HELD_OPEN_REQUEST_MISMATCH")
    need(receiver_cli_sha256["OPEN_CLI_WIRE-stdout"]==path_pin.open_stdout_sha256 and
         receiver_cli_sha256["CLOSE_CLI_WIRE-stdout"]==path_pin.close_stdout_sha256,
         "R3_HELD_CLI_REPLY_MISMATCH")
    opened=_original_response(original["OPEN_CLI_WIRE"],"OPEN_CLI_WIRE",receiver_cli_sha256)
    closed=_original_response(original["CLOSE_CLI_WIRE"],"CLOSE_CLI_WIRE",receiver_cli_sha256)
    open_event=observed.events["SESSION"]
    need(open_event.get("opened")=={"path":path_pin.expected_path} and opened.get("path")==path_pin.expected_path,
         "R3_OPENED_PATH_MISMATCH")
    need(word(session) and opened.get("sessionId")==open_event.get("session")==session and
         opened.get("mode")=="OFFLINE" and opened.get("headless") is False,
         "R3_OPENED_SESSION_MISMATCH")
    need(closed.get("sessionId")==session and closed.get("status")=="closed" and closed.get("headless") is False and
         observed.events["CLOSED"]=={"session":session,"status":"closed"},"R3_CLOSED_SESSION_MISMATCH")
    return observed
