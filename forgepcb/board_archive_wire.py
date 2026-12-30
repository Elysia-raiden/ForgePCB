"""Pure bounded receiver for the two-window slot stdout. Never launches EDA."""
from base64 import b64decode,b64encode
from dataclasses import dataclass
from hashlib import sha256
import json
import re

SIDES=("FIRST","SECOND")
PAGES=("POWER","CORE","DAC","OUTPUT","MISC")
LOCAL_ROLES=(
    "PRE_SCH_TRANSPORT","PRE_SCH","PRE_PCB_TRANSPORT","PRE_PCB",
    *(role+"_"+page for page in PAGES for role in ("PAGE_TRANSPORT","PAGE_REPLY","SCH")),
    "PCB_TRANSPORT","PCB","ROSTER_TRANSPORT","BOM_TRANSPORT","BOM",
    "PNP_TRANSPORT","PNP","POST_SCH_TRANSPORT","POST_SCH","POST_PCB_TRANSPORT","POST_PCB",
)
ROLES=tuple(side+"_"+role for side in SIDES for role in LOCAL_ROLES)
MAX_ROLE=4_000_000
MAX_LINE=5_400_000
MAX_BYTES=100_000_000
MAX_LINES=600
MAX_JOURNAL=2_000_000
EXPORT=re.compile(rb"(FIRST|SECOND)_EXPORT_([A-Z0-9_]+)\Z")
TAG=re.compile(rb"[A-Z][A-Z0-9_]{0,127}\Z")
HEX=re.compile(r"[0-9a-f]{64}\Z")
BOUNDARY=(
    "FIRST_SESSION","FIRST_CLOSED","FIRST_SESSIONS_AFTER","BETWEEN_WINDOWS",
    "SECOND_SESSION","SECOND_CLOSED","SECOND_SESSIONS_AFTER","BOTH_CLOSED",
)

class CaptureRejected(ValueError):
    """The original wire could not produce a completed two-window capture."""

def need(ok,why):
    if not ok:
        raise CaptureRejected(why)

def sha(raw):
    return sha256(raw).hexdigest()

def unique_pairs(pairs):
    result={}
    for k,v in pairs:
        need(k not in result,"duplicate JSON field: "+k)
        result[k]=v
    return result

def reject_constant(v):
    raise CaptureRejected("non-finite JSON constant: "+v)

def jread(raw):
    try:
        return json.loads(raw.decode("utf-8","strict"),object_pairs_hook=unique_pairs,parse_constant=reject_constant)
    except (ValueError,RecursionError,OverflowError) as e:
        raise CaptureRejected("malformed observation JSON: "+str(e)) from e

def wire(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")

@dataclass(frozen=True,slots=True)
class Delivery:
    role: str
    session: str
    bytes: int
    sha256: str
    metadata_line: int
    payload_line: int

@dataclass(frozen=True,slots=True)
class Capture:
    stream_sha256: str
    stream_bytes: int
    observations_sha256: str
    observation_lines: tuple[tuple[str,int],...]
    sessions: tuple[str,str]
    path: str
    deliveries: tuple[Delivery,...]

def _session(value):
    need(type(value) is dict and set(value)=={"session","path","mode"} and value["mode"]=="OFFLINE",
         "invalid offline session witness")
    sid,path=value["session"],value["path"]
    need(type(sid) is str and sid.isprintable() and 0<len(sid)<=128 and type(path) is str and
         0<len(path)<=600 and path.startswith("/") and path.isprintable() and
         "\\" not in path and all(x not in ("",".","..") for x in path[1:].split("/")),
         "invalid offline session path or identity")
    return sid,path

def receive(stream, *, quarantine=None, journal=None):
    """Read until actual EOF; no return, completion, or guessed suffix on truncation.

    Both callbacks are staging sinks only. A receiver can verify the wire and
    quarantine its bytes, but it cannot issue an externally held receipt.
    """
    exact=sha256()
    clean=sha256()
    size=clean_size=0
    index=0
    events={}
    markers={}
    ordered=[]
    waiting=None
    sessions={}
    path=None
    while True:
        line=stream.readline(MAX_LINE+1)
        if not line:
            break
        index+=1
        size+=len(line)
        need(index<=MAX_LINES and size<=MAX_BYTES and len(line)<=MAX_LINE and line.endswith(b"\n"),
             f"stream limit or truncated physical line {index}")
        exact.update(line)
        header,sep,value=line[:-1].partition(b" ")
        if waiting is not None:
            side,role,meta,original=waiting
            need(sep==b" " and header==b"RAW_"+role.encode("ascii"),
                 f"missing adjacent raw payload for {role} at line {index}")
            need(len(value)==4*((meta["bytes"]+2)//3),f"encoded length mismatch: {role}")
            try:
                b=b64decode(value,validate=True)
            except ValueError as e:
                raise CaptureRejected(f"invalid base64 payload: {role}") from e
            need(b64encode(b)==value and len(b)==meta["bytes"] and sha(b)==meta["sha256"],
                 f"raw payload digest/length mismatch: {role}")
            entry=Delivery(role,sessions[side],len(b),meta["sha256"],original,index)
            if quarantine is not None:
                quarantine(entry,b)
            ordered.append(entry)
            waiting=None
            continue
        need(not header.startswith(b"RAW_"),f"unsolicited raw payload at line {index}")
        need("BOTH_CLOSED" not in markers,f"unexpected stdout after final close at line {index}")
        clean_size+=len(line)
        need(clean_size<=MAX_JOURNAL,"observation journal size limit")
        clean.update(line)
        if journal is not None:
            journal(line)
        if not sep or not TAG.fullmatch(header):
            continue
        tag=header.decode("ascii")
        need(tag not in events,"duplicate observation tag: "+tag)
        obj=jread(value)
        events[tag]=obj
        match=EXPORT.fullmatch(header)
        if match:
            side,key=[k.decode("ascii") for k in match.groups()]
            role=side+"_"+key
            need(len(ordered)<len(ROLES) and ROLES[len(ordered)]==role and side in sessions and
                 side+"_CLOSED" not in markers, "unexpected in-window export role: "+role)
            need(type(obj) is dict and set(obj)=={"bytes","sha256"} and type(obj["bytes"]) is int and
                 0<obj["bytes"]<=MAX_ROLE and type(obj["sha256"]) is str and HEX.fullmatch(obj["sha256"]),
                 "malformed export metadata: "+role)
            waiting=(side,role,obj,index)
        elif "_EXPORT_" in tag and tag.startswith(("FIRST_","SECOND_")) and not tag.endswith("_STATUS"):
            # No undeclared export channel or prefix spelling may enter the capture.
            raise CaptureRejected("unknown export metadata tag: "+tag)
        if tag in BOUNDARY:
            need(tag==BOUNDARY[len(markers)],"unexpected reopen boundary: "+tag)
            markers[tag]=index
            if tag.endswith("_SESSION"):
                side=tag.removesuffix("_SESSION")
                sid,here=_session(obj)
                need(side=="FIRST" or (sid!=sessions["FIRST"] and path==here),
                     "second session does not independently reopen the same path")
                sessions[side]=sid
                path=here
            elif tag.endswith("_CLOSED") and tag!="BOTH_CLOSED":
                side=tag.removesuffix("_CLOSED")
                need(type(obj) is dict and obj.get("headless") is False and obj==dict(
                    headless=False,sessionId=sessions[side],status="closed") and
                    len(ordered)==len(LOCAL_ROLES)*(1 if side=="FIRST" else 2), "close is outside a complete role window")
            elif tag.endswith("_SESSIONS_AFTER"):
                side=tag.removesuffix("_SESSIONS_AFTER")
                need(type(obj) is list and all(type(x) is dict and x.get("status")=="closed" for x in obj) and
                    sum(x.get("sessionId")==sessions[side] and x.get("path")==path and x.get("mode")=="OFFLINE" and
                        x.get("headless") is False for x in obj)==1, "runtime session list did not confirm closure")
            elif tag=="BETWEEN_WINDOWS":
                need(type(obj) is dict and obj.get("expected_same_copy") is True and obj.get("path")==path and
                    obj.get("first_closed")==sessions["FIRST"] and type(obj.get("member_stamps")) is dict,
                    "invalid first-close bridge observation")
            else:
                need(type(obj) is dict and obj.get("distinct") is True and obj.get("path")==path and
                    obj.get("first")==sessions["FIRST"] and obj.get("second")==sessions["SECOND"],
                    "invalid final closure observation")
    need(waiting is None,"stream closed before raw payload for "+(waiting[1] if waiting else ""))
    need(len(ordered)==len(ROLES) and tuple(markers)==BOUNDARY,"stream closed before complete roles and two closures")
    return Capture(exact.hexdigest(),size,clean.hexdigest(),tuple(markers.items()),
                   (sessions["FIRST"],sessions["SECOND"]),path,tuple(ordered))
