"""A two-sample owner pipe without revision authority. Never issues a grant."""
from contextlib import nullcontext
from hashlib import sha256
from secrets import token_hex
from threading import Lock

from .live_page_revoke import CheckedRead, ReaderPin, VetoState, Outcome
from .live_page_sample import ReadScope, _object, from_capture


class PageObservation:
    """The caller owns a single transport, supplies scope, and reports EOF or timeout."""

    def __init__(self, link, scope):
        if (type(link) is not object or type(scope) is not ReadScope
                or not all(type(s) is str and s.strip() for s in (
                    scope.session, scope.project, scope.schematic, scope.page, scope.tab, scope.target))):
            raise ValueError("missing owner scope")
        self._pin = ReaderPin(link, scope.session, scope.project, scope.page, scope.tab, scope.target)
        self._scope = scope
        self._lock = Lock()
        self._state = None
        self._pending = None
        self._closed = False
        self._last_nonce = None
        self._veto = None

    def _guard(self):
        veto = self._veto
        return nullcontext() if veto is None else veto[0]._delivery.hold()

    def _retire(self):
        # The owner installs a negative-only binding before either request.
        if self._veto is not None:
            authority, grant = self._veto
            authority.revoke(grant)
            self._veto = None
        self._pending = None
        self._closed = True

    def request(self):
        with self._guard(), self._lock:
            if self._closed or self._pending is not None:
                return None
            seq = 1 if self._state is None else 2
            # Keep the stream retired if constructing this challenge fails.
            self._closed = True
            try:
                nonce = token_hex(16)
            except Exception:
                self._retire()
                raise
            if (type(nonce) is not str or len(nonce) != 32 or nonce == self._last_nonce
                    or any(c not in "0123456789abcdef" for c in nonce)):
                self._retire()
                return None
            command = dict(seq=seq, nonce=nonce, session=self._scope.session)
            self._last_nonce = nonce
            self._pending = (seq, nonce)
            self._closed = False
            return command

    def close(self):
        with self._guard(), self._lock:
            self._retire()

    def receive(self, link, header, raw):
        """Consume a complete length-delimited frame, or retire on any mismatch."""
        with self._guard(), self._lock:
            pending = self._pending
            if self._closed or type(pending) is not tuple or link is not self._pin.link:
                self._retire()
                return Outcome.MISSING_SAMPLE
            seq, nonce = pending
            parsing = self._pending = object()
        read = None
        try:
            if (type(header) is dict and type(raw) is bytes and 0 < len(raw) <= 12_000_000
                    and header["sessionId"] == self._scope.session and header["stage"] == "same_read"
                    and type(header["rc"]) is int and header["rc"] == 0
                    and type(header["seq"]) is int and header["seq"] == seq
                    and header["captureId"] == nonce and type(header["bytes"]) is int
                    and header["bytes"] == len(raw) and header["sha256"] == sha256(raw).hexdigest()):
                inner_seq = _object(raw)["value"]["seq"]
                if type(inner_seq) is int and inner_seq == seq:
                    sample = from_capture(raw, expected=self._scope, session=self._scope.session,
                                          capture_id=nonce)
                    read = CheckedRead(self._pin, seq, sample)
        except (LookupError, TypeError, ValueError, RecursionError, OverflowError):
            pass
        with self._guard(), self._lock:
            if self._pending is not parsing or read is None:
                self._retire()
                return Outcome.MISSING_SAMPLE
            self._pending = None
            self._state = VetoState.start(read) if seq == 1 else self._state.apply(read)
            self._closed = seq == 2
            if self._state.outcome is not Outcome.NO_OBSERVED_CHANGE:
                self._retire()
            return self._state.outcome
