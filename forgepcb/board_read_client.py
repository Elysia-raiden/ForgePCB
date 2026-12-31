"""Read-only BoardHost protocol over two exclusively owned prebuilt binary pipes.

Does not launch a process, accept a path/scope/authorization, or hold the owner
socket. The launcher owns deadlines and the subprocess lifetime.
"""
from dataclasses import dataclass
import io
import json
import re
from threading import Lock

_MAX_FRAME = 8192
_KEY = re.compile(r"[0-9a-f]{32}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_COUNTS = ("pages", "covered", "rows", "transferred", "excluded", "repeated_uids")
_FALSE = ("engineering_approval", "authorizes_write", "authorizes_release")
_CENSUS_FIELDS = {"status","scope","board","pcb","attribution","connectivity",*_COUNTS,*_FALSE}
_ERROR = "invalid_request_or_unavailable_input"


class BoardClientStateError(RuntimeError):
    """Operation not available in the current local client state."""


class BoardClientProtocolError(RuntimeError):
    """The BoardHost channel is no longer safe to use."""


@dataclass(frozen=True, slots=True)
class BoardCensus:
    board: str
    pcb: str
    pages: int
    covered: int
    rows: int
    transferred: int
    excluded: int
    repeated_uids: int
    attribution: str
    connectivity: str


@dataclass(frozen=True, slots=True)
class BoardReply:
    status: str
    census: BoardCensus | None = None
    reason: str | None = None


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate reply field")
        result[name] = value
    return result


def _nonfinite(_):
    raise ValueError("non-finite reply value")


def _reply(data, op):
    val = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite)
    if type(val) is not dict:
        raise ValueError("reply is not an object")
    status = val.get("status")
    if status == "ERROR" and val == {"status": status, "reason": _ERROR}:
        return BoardReply(status, reason=_ERROR), None
    if status == "STALE" and op in ("observe", "board-observation") and val == {"status": status}:
        return BoardReply(status), None
    if op == "close" and val == {"status": "CLOSED"}:
        return BoardReply("CLOSED"), None
    if status == "REGISTERED" and op == "observe" and val.keys() == {"status","observation_id"}:
        key = val["observation_id"]
        if type(key) is str and _KEY.fullmatch(key):
            return BoardReply(status), key
    if status == "REFERENCE_ONLY" and op == "board-observation" and val.keys() == _CENSUS_FIELDS:
        if (val["scope"] == "retained_board_census"
                and all(val[k] is False for k in _FALSE)
                and all(type(val[k]) is str and _LABEL.fullmatch(val[k]) for k in ("board","pcb"))
                and all(type(val[k]) is int and 0<=val[k]<=2**31-1 for k in _COUNTS)
                and val["attribution"] == val["connectivity"] == "UNVERIFIED"):
            census = BoardCensus(**{k:val[k] for k in ("board","pcb",*_COUNTS,"attribution","connectivity")})
            return BoardReply(status,census), None
    raise ValueError("unexpected board reply")


class BoardReadClient:
    """Serialize requests. A wire fault closes both pipes; no rebind or retry.

    After STALE/ERROR the opaque service key is forgotten. The caller may
    explicitly observe again; no read will be sent using the forgotten key.
    An exact CLOSED response is the only positive remote close acknowledgement.
    """
    def __init__(self, requests, responses):
        if (requests is responses or isinstance(requests,io.TextIOBase) or isinstance(responses,io.TextIOBase)
                or not all(callable(getattr(requests,k,None)) for k in ("write","flush","close"))
                or not all(callable(getattr(responses,k,None)) for k in ("readline","close"))):
            raise TypeError("separate prebuilt binary request and response pipes required")
        self._out = requests
        self._in = responses
        self._lock = Lock()
        self._key = None
        self._closed = False

    def _drop(self):
        self._key = None
        if not self._closed:
            self._closed = True
            for stream in (self._out,self._in):
                try:
                    stream.close()
                except (OSError,ValueError):
                    pass

    def _exchange(self, request):
        if self._closed:
            raise BoardClientStateError("board channel is closed")
        try:
            outgoing=json.dumps(request,separators=(",",":")).encode("ascii")+b"\n"
            while outgoing:
                n=self._out.write(outgoing)
                if type(n) is not int or not 0<n<=len(outgoing):
                    raise OSError("short request write")
                outgoing=outgoing[n:]
            self._out.flush()
            response=self._in.readline(_MAX_FRAME+1)
            if type(response) is bytes and response == b"":
                self._drop()
                raise BoardClientProtocolError(
                    "invalid board host response or broken pipe: response stream ended before a reply") from None
            if type(response) is not bytes or len(response)>_MAX_FRAME or not response.endswith(b"\n"):
                raise ValueError("missing or oversized board reply frame")
            result,key=_reply(response,request["op"])
        except (OSError,ValueError,TypeError,RecursionError,OverflowError):
            self._drop()
            # Do not copy malformed host bytes, paths, or keys into UI errors.
            raise BoardClientProtocolError("invalid board host response or broken pipe") from None
        if result.status in ("STALE","ERROR","CLOSED"):
            self._key=None
        if request["op"]=="observe" and result.status=="REGISTERED":
            self._key=key
        if request["op"]=="close":
            self._drop()
        return result

    def observe(self):
        with self._lock:
            return self._exchange({"op":"observe"})

    def read(self):
        with self._lock:
            if self._closed:
                raise BoardClientStateError("board channel is closed")
            if self._key is None:
                raise BoardClientStateError("board channel has no registration")
            return self._exchange({"op":"board-observation","observation_id":self._key})

    def close(self):
        with self._lock:
            return self._exchange({"op":"close"})

    def disconnect(self):
        """Drop data pipes without claiming owner withdrawal or confirmed close."""
        with self._lock:
            self._drop()
