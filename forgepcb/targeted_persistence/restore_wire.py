"""Decode a held ordinary cold-open transcript for evaluate_recovery.

This is a transport decoder; it neither issues pins nor independently admits a
cold open. Recovery binds the exact wire hash, fresh session and receipt/exports
against independently held evidence. There is no inferred opened.path.
"""
from base64 import b64decode, b64encode
from binascii import Error as Base64Error

from ..emit import unique_object
from ._identity import decode_native
from .recovery import ColdObservation, cold_wire_order, need, word

_HEADERS={"CLIENT","API"}
_SERVER_DIAGNOSTIC=b"_XSERVTransmkdir: ERROR: euid != 0,directory /tmp/.X11-unix will not be created."
_RAW={"RAW_SCH","RAW_PCB"}


def decode_cold_wire(wire: bytes, *, getter_event: str = "NATIVE_GET",
                     getter_separately_recorded: bool = False) -> ColdObservation:
    """Parse original bytes and preserve the caller's held summary layout.

    Use only as the decode_cold callback to evaluate_recovery. Select the
    separately-recorded getter mode from the known capture format, not from
    the submitted contents. It moves an actual event, never fills in one.
    """
    want=cold_wire_order(getter_event)
    need(word(getter_event) and getter_event.isascii() and getter_event.isidentifier()
         and len(set(want))==len(want) and getter_event not in _HEADERS
         and type(getter_separately_recorded) is bool,"COLD_WIRE_DIALECT_INVALID")
    need(type(wire) is bytes and bool(wire),"COLD_WIRE_EMPTY_OR_INVALID")
    events,native,separate,api={},{},{},set()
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
        else:
            events[label]=data
    need(index==len(want),"COLD_WIRE_ORDER_MISMATCH")
    return ColdObservation(events,want,native,separate)
