"""Owner-local session control. No transport, process, file, or authorization discovery."""
from dataclasses import dataclass
from enum import Enum
from math import isfinite
from threading import RLock
from time import monotonic
from typing import Callable


@dataclass(frozen=True, slots=True)
class Cut:
    client: str
    session: str
    project: str
    page: str
    target: str
    epoch: str
    revision: str

    def valid(self):
        return all(type(s) is str and 0 < len(s) <= 128 and s.isprintable() and s == s.strip()
                   for s in (self.client, self.session, self.project, self.page, self.target, self.epoch, self.revision))


@dataclass(frozen=True, eq=False, slots=True)
class ReadRequest:
    cut: Cut


@dataclass(frozen=True, slots=True)
class Reply:
    request: ReadRequest
    cut: Cut
    value: bytes


@dataclass(frozen=True, slots=True)
class Intent:
    target: str
    action: str


@dataclass(frozen=True, slots=True)
class OwnerPort:
    """Trusted local seam; a transport/device self-description supplies no permission.

    link is a canonical opaque owner handle; aliases must already map to that handle.
    A codec must only map a matching wire correlation to the specific ReadRequest.
    """
    observe: Callable[[object], Cut | None]
    allow_read: Callable[[object, object, Cut, str], bool]
    read_current: Callable[[object, ReadRequest], Reply | None]
    allow_write: Callable[[object, Intent], bool]
    write: Callable[[Intent], bool]
    # Mandatory owner lock. Every grant mutation must use this same lock.
    # No transport or device callback runs inside the commit section.
    authority: "Authority"


class Authority:
    """In-process owner only. Advancing the observed cut invalidates all grants."""
    def __init__(self):
        from .logical_candidate_review import DisclosureGate
        self._delivery = DisclosureGate()
        self._lock = RLock()
        self._cut = None
        self._baseline = None
        self._ledger = None
        self._dispatch = None
        self._grants = {}

    def advance(self, cut):
        with self._delivery.hold(), self._lock:
            self._baseline = None
            self._grants.clear()
            self._cut = None
            if self._dispatch is None and type(cut) is Cut and cut.valid():
                self._cut = cut

    def _issue(self, payload, ttl):
        if type(ttl) is not int or not 1 <= ttl <= 300:
            return None
        grant = object()
        self._grants[grant] = (monotonic() + ttl, payload)
        return grant

    def _active(self, grant):
        # Caller holds the authority lock. Ticket rotation never extends a grant.
        item = self._grants.get(grant)
        if item is None:
            return None
        deadline, payload = item
        if monotonic() < deadline:
            return payload
        del self._grants[grant]
        return None

    def issue_read(self, link, cut, operator, *, ttl=30):
        if type(cut) is not Cut or not cut.valid() or type(operator) is not str or link is None:
            return None
        with self._lock:
            if cut != self._cut:
                return None
            return self._issue((link, cut, operator), ttl)

    def begin_baseline(self, link, cut, operator, scope, *, ttl=30):
        """Register a single pending owner read before transport dispatch."""
        from .live_page_sample import ReadScope
        from secrets import token_hex
        if (type(link) is not object or type(cut) is not Cut or not cut.valid()
                or type(operator) is not str or not operator.strip()
                or type(ttl) is not int or not 1 <= ttl <= 300 or type(scope) is not ReadScope
                or not all(type(x) is str and x.strip() for x in
                           (scope.tab, scope.schematic, scope.project, scope.session, scope.page, scope.target))
                or (scope.session, scope.project, scope.page, scope.target) !=
                   (cut.session, cut.project, cut.page, cut.target)):
            return None
        nonce = token_hex(16)
        with self._lock:
            if cut != self._cut:
                return None
            self._baseline = (nonce, link, cut, operator, scope, monotonic()+ttl)
            return nonce

    def finish_baseline(self, link, nonce, session, raw):
        """Only the owner transport may submit the original reply on this link."""
        from .live_page_sample import from_capture
        from .live_page_revoke import ReaderPin, CheckedRead, VetoState, _OwnerWatch
        with self._lock:
            pending = self._baseline
            if (pending is None or link is not pending[1] or type(nonce) is not str
                    or nonce != pending[0]):
                return None
            _, _, cut, operator, scope, expires = pending
            if monotonic() >= expires:
                self._baseline = None
                return None
        try:
            observation = from_capture(raw, expected=scope, session=session, capture_id=nonce)
            pin = ReaderPin(link, cut.session, cut.project, cut.page, scope.tab, cut.target)
            initial = VetoState.start(CheckedRead(pin, 1, observation))
        except (ValueError, TypeError, RecursionError):
            initial = None
        with self._lock:
            if self._baseline is not pending:
                return None
            self._baseline = None
            if initial is None or self._cut != cut or monotonic() >= expires:
                return None
            grant = object()
            self._grants[grant] = (expires, (link, cut, operator))
            return grant, _OwnerWatch(self, grant, initial, scope)

    def issue_write(self, intent, *, ttl=30):
        if type(intent) is not Intent or type(intent.target) is not str or type(intent.action) is not str:
            return None
        with self._lock:
            if self._cut is None or intent.target != self._cut.target:
                return None
            return self._issue(intent, ttl)

    def revoke(self, grant):
        if type(grant) is not object:
            return False
        with self._delivery.hold(), self._lock:
            return self._grants.pop(grant, None) is not None

    def _read(self, b):
        if type(b.grant) is not object:
            return False
        row = self._active(b.grant)
        return (type(row) is tuple and row[0] is b.link and row[1] == self._cut == b.cut
                and row[2] == b.operator)


class Ticket:
    __slots__ = ()


class Notice:
    """Data-free, owner-local readiness marker, not an authorization or a delivery receipt."""
    __slots__ = ()


class WriteResult(Enum):
    COMPLETED = 'write_completed'
    FAILED = 'write_failed'
    UNAPPROVED = 'write_unapproved'
    DRAINING = 'read_draining'
    BUSY = 'busy_or_closed'


class OwnerLedger:
    """In-memory ownership/retirement domain shared by compatible controller rotations."""
    def __init__(self):
        self._mutex = RLock()
        self._owner = None
        self._links = {}
        self._grants = {}  # strong references preserve identity, including across controller rotation

    def _claim_owner(self, token):
        with self._mutex:
            if self._owner is not None:
                return False
            self._owner = token
            return True

    def _release(self, token):
        with self._mutex:
            if self._owner is token:
                self._owner = None

    def _fresh(self, link, permit):
        with self._mutex:
            return link is not permit and id(link) not in self._links and id(permit) not in self._grants

    def _bind(self, owner, link, permit):
        with self._mutex:
            if self._owner is not owner or not self._fresh(link, permit):
                return False
            self._links[id(link)] = link
            self._grants[id(permit)] = permit
            return True

    def _use_write(self, owner, permit):
        with self._mutex:
            if self._owner is not owner or id(permit) in self._grants:
                return False
            self._grants[id(permit)] = permit
            return True


@dataclass(frozen=True, slots=True)
class _Binding:
    ticket: Ticket
    link: object
    grant: object
    operator: str
    cut: Cut
    issued: float
    expires: float


class SessionCore:
    """One active read binding, one event at a time, one take per notice.

    State is committed under a lock, but external observation/read/write callbacks
    never run under it. A closing controller retains its owner slot through drain.
    """
    @classmethod
    def start(cls, ledger, port, *, clock=monotonic):
        if (type(ledger) is not OwnerLedger or type(port) is not OwnerPort or type(port.authority) is not Authority or clock is not monotonic
                or not all(callable(x) for x in (port.observe, port.allow_read, port.read_current, port.allow_write, port.write))):
            return None
        token = object()
        # A rotation must preserve retirement history for the entire authority lifetime.
        authority = port.authority
        with authority._lock:
            if authority._ledger is not None and authority._ledger is not ledger:
                return None
            if not ledger._claim_owner(token):
                return None
            authority._ledger = ledger
        return cls(ledger, token, port, clock)

    def __init__(self, ledger, token, port, clock):
        self._ledger, self._owner, self._port, self._clock = ledger, token, port, clock
        self._mutex = RLock()
        self._binding = self._pending = self._turn = None
        self._closed = self._write_barrier = self._writing = False

    def _now(self):
        t = self._clock()
        if type(t) not in (int, float) or not isfinite(t) or t < 0:
            raise ValueError('clock_unverified')
        return t

    def _observe(self, link):
        cut = self._port.observe(link)
        return cut if type(cut) is Cut and cut.valid() else None

    def _snapshot_current(self, binding):
        with self._mutex:
            return not self._closed and self._binding is binding

    def _live(self, binding, guard):
        if not guard() or not binding.issued <= self._now() < binding.expires:
            return False
        if self._observe(binding.link) != binding.cut or not guard():
            return False
        if self._port.allow_read(binding.grant, binding.link, binding.cut, binding.operator) is not True or not guard():
            return False
        return (self._observe(binding.link) == binding.cut and guard()
                and binding.issued <= self._now() < binding.expires)

    def attach(self, link, grant, operator, ttl=10):
        if (link is None or grant is None or type(operator) is not str or not (0 < len(operator) <= 128)
                or not operator.isprintable() or operator != operator.strip() or type(ttl) is not int or not 1 <= ttl <= 300):
            return None
        turn = object()
        with self._mutex:
            if (self._closed or self._binding is not None or self._turn is not None
                    or self._write_barrier or not self._ledger._fresh(link, grant)):
                return None
            self._turn = turn

        def still_attaching():
            with self._mutex:
                return not self._closed and not self._write_barrier and self._turn is turn

        try:
            issued, cut = self._now(), self._observe(link)
            if cut is None:
                return None
            current = _Binding(Ticket(), link, grant, operator, cut, issued, issued + ttl)
            if not self._live(current, still_attaching):
                return None
            with self._port.authority._lock, self._mutex:
                if not self._commit_allowed(current, still_attaching) or not self._ledger._bind(self._owner, link, grant):
                    return None
                self._binding = current
                return current.ticket
        except Exception:
            return None
        finally:
            self._finish(turn)

    def _drop(self):
        self._binding = self._pending = None

    def _finish(self, turn):
        with self._mutex:
            if self._turn is turn:
                self._turn = None
            if self._closed and self._turn is None:
                self._ledger._release(self._owner)

    def _begin(self, ticket, consume):
        with self._mutex:
            b = self._binding
            if (self._closed or b is None or b.ticket is not ticket or self._turn is not None
                    or (self._pending is not None) != consume):
                return None
            self._turn = object()
            state = b, self._turn, self._pending
            if consume:
                self._pending = None
            return state

    def _failed(self, b):
        with self._mutex:
            if self._binding is b:
                self._drop()

    def offer(self, ticket):
        """Read, revalidate, and produce one opaque marker; no external send here."""
        started = self._begin(ticket, consume=False)
        if started is None:
            return None
        b, turn, _ = started
        guard = lambda: self._snapshot_current(b)
        try:
            if self._live(b, guard):
                with self._port.authority._lock, self._mutex:
                    if not self._commit_allowed(b, guard):
                        return None
                request = ReadRequest(b.cut)
                response = self._port.read_current(b.link, request)
                if (type(response) is Reply and response.request is request and type(response.cut) is Cut
                        and response.cut == b.cut and type(response.value) is bytes and 0 < len(response.value) <= 4096
                        and self._live(b, guard)):
                    with self._port.authority._lock, self._mutex:
                        if self._commit_allowed(b, guard):
                            marker = Notice()
                            self._pending = marker, response.value
                            return marker
        except Exception:
            pass
        finally:
            with self._mutex:
                if self._pending is None:
                    self._failed(b)
                self._finish(turn)
        return None

    def _commit_allowed(self, b, guard):
        # Under owner lock then core lock. Final predicates are local only.
        return (guard() and b.issued <= self._now() < b.expires
                and self._port.authority._read(b)
                and guard())

    def _registered(self, ticket):
        """Local registration check only, under the caller's disclosure gate."""
        with self._port.authority._lock, self._mutex:
            b = self._binding
            return (not self._closed and b is not None and b.ticket is ticket
                    and b.issued <= self._now() < b.expires and self._port.authority._read(b))

    def take(self, ticket, notice, *, delivery=None):
        """Consume one matching marker with a fresh Cut and independent live permission."""
        started = self._begin(ticket, consume=True)
        if started is None:
            return None
        b, turn, (expected, value) = started
        guard = lambda: self._snapshot_current(b)
        success = False
        try:
            if notice is expected and self._live(b, guard):
                if delivery is not None:
                    delivery.enter_context(self._port.authority._delivery.hold(disclose=True))
                with self._port.authority._lock, self._mutex:
                    if self._commit_allowed(b, guard):
                        success = True
                        return value
        except Exception:
            pass
        finally:
            with self._mutex:
                if not success:
                    self._failed(b)
                self._finish(turn)
        return None

    def retire(self, ticket):
        with self._port.authority._delivery.hold(), self._mutex:
            if self._binding is None or self._binding.ticket is not ticket:
                return False
            self._drop()
            return True

    def controlled_write(self, intent, grant):
        if self._port.authority._lock._is_owned():
            return WriteResult.BUSY
        if (type(intent) is not Intent or grant is None or type(intent.target) is not str or not intent.target
                or type(intent.action) is not str or not intent.action):
            return WriteResult.UNAPPROVED
        with self._mutex:
            if self._closed or self._writing:
                return WriteResult.BUSY
        try:
            if self._port.allow_write(grant, intent) is not True:
                return WriteResult.UNAPPROVED
        except Exception:
            return WriteResult.UNAPPROVED
        # A cached preflight result cannot consume a grant or retire any read.
        with self._port.authority._delivery.hold():
            with self._port.authority._lock, self._mutex:
                if self._closed or self._writing:
                    return WriteResult.BUSY
                if type(grant) is not object or self._port.authority._active(grant) != intent:
                    return WriteResult.UNAPPROVED
                if not self._ledger._use_write(self._owner, grant):
                    return WriteResult.UNAPPROVED
                self._write_barrier = True
                self._drop()  # all pending values revoked before an approved write can run
                if self._turn is not None:
                    return WriteResult.DRAINING  # never queues the side effect; subsequent attempt needs fresh approval
                turn = self._turn = object()
                self._writing = True
        try:
            if self._port.allow_write(grant, intent) is not True:
                return WriteResult.UNAPPROVED
            with self._port.authority._lock, self._mutex:
                if self._closed:
                    return WriteResult.BUSY
                if (type(grant) is not object
                        or self._port.authority._active(grant) != intent):
                    return WriteResult.UNAPPROVED
                self._port.authority._dispatch = turn
                self._port.authority._baseline = None
                self._port.authority._grants.clear()
                self._port.authority._cut = None
                # This is the local dispatch point; close after dispatch waits for the writer.
            return WriteResult.COMPLETED if self._port.write(intent) is True else WriteResult.FAILED
        except Exception:
            return WriteResult.FAILED
        finally:
            self._finish_dispatch(turn)

    def _finish_dispatch(self, turn):
        with self._port.authority._lock, self._mutex:
            # A cut observed before the write returned cannot authorize the next read.
            authority = self._port.authority
            if authority._dispatch is turn:
                authority._cut = None
                authority._baseline = None
                authority._grants.clear()
                authority._dispatch = None
            self._writing = self._write_barrier = False
            self._finish(turn)

    def close(self):
        with self._port.authority._delivery.hold(), self._mutex:
            self._closed = True
            self._drop()
            if self._turn is not None:
                return False
            self._ledger._release(self._owner)
            return True
