"""One dedicated owner channel per private board host; no public bind operation."""
from contextlib import suppress
from socket import socket
from time import monotonic
from select import select
from threading import Event, Lock, Thread
from copy import deepcopy

from .board_observation import retained_reader
from .session_core import Authority, OwnerPort

from .board_host import BoardHost
from .project_host import serve


def _watch(host, control, stopping):
    # No input on this channel can issue, refresh or select a grant. Any traffic
    # or transport loss withdraws exactly the grant installed by this owner.
    signal = None
    try:
        with suppress(OSError):
            while not stopping.is_set():
                try:
                    signal = control.recv(1)
                    break
                except TimeoutError:
                    continue
    finally:
        host._authority.revoke(host._grant)
    if signal == b"R":
        # The grant is absent and any earlier disclosure has finished flushing.
        with suppress(OSError):
            control.sendall(b"K")


def serve_owned(host, source, sink, control):
    """Serve a pre-bound host with a private socketpair end from its launcher.

    Takes ownership of the host and socket. The trusted launcher keeps the
    peer separate from the client pipes. Only the ACK proves completion;
    neither a queued byte nor loss of the channel proves when delivery stopped.
    """
    if type(host) is not BoardHost:
        raise TypeError("bound board host required")
    try:
        if type(control) is not socket:
            raise TypeError("dedicated owner socket required")
        with control:
            if control.gettimeout() is not None:
                raise ValueError("blocking owner channel required")
            control.getpeername()
            # Windows shared sockets can stay blocked across a local shutdown.
            # Bound the wait independently of the owner keeping its peer open.
            control.settimeout(0.1)
            stopping = Event()
            worker = Thread(target=_watch, args=(host, control, stopping), name="board-owner-revoke")
            worker.start()
            try:
                return serve(host, source, sink)
            finally:
                stopping.set()
                worker.join()
    finally:
        if not host.closed:
            host.close()

class BoardReadRoot:
    """Owner-local, single-install registration. No ticket is accepted on stdio.

    The owner supplies the independently pinned observation before issue. The
    ticket is deliberately *not* the underlying Authority grant. Each read is
    still checked by retained_reader and the ordinary final delivery gate.
    """
    def __init__(self, link, observation):
        retained_reader(link, observation, lambda *_: None)
        self._link = link
        self._observation = deepcopy(observation)
        self._lock = Lock()
        self._issued = None
        self._spent = False

    def __copy__(self):
        raise TypeError("board registration cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("board registration cannot be copied")

    def issue(self, authority, operator, ttl=30):
        if type(authority) is not Authority:
            return None
        with self._lock:
            if self._issued is not None:
                return None
            grant = authority.issue_read(self._link, self._observation.cut, operator, ttl=ttl)
            if grant is None:
                return None
            ticket = object()
            self._issued = (ticket, authority, grant, operator)
            return ticket

    def revoke(self):
        with self._lock:
            if self._issued is None:
                return False
            self._spent = True
            _, authority, grant, _ = self._issued
        return authority.revoke(grant)

    def install(self, ledger, port, ticket, capture):
        with self._lock:
            if self._issued is None or self._spent or ticket is not self._issued[0]:
                raise ValueError("unknown or spent board ticket")
            _, authority, grant, operator = self._issued
            self._spent = True
        try:
            if type(port) is not OwnerPort or port.authority is not authority:
                raise ValueError("different board authority")
            return BoardHost(ledger, port, self._link, self._observation, capture, grant, operator)
        except BaseException:
            authority.revoke(grant)
            raise

def withdraw_before_change(control, *, timeout=2.0):
    """Consume the owner's private peer before dispatching a potential change.

    True means this host committed withdrawal, not that a write is permitted.
    Failure, including an uncertain response after sending, requires stopping
    dispatch. Closing this peer also signals withdrawal to a surviving watcher.
    The dedicated socket must have a single owner and no previous traffic.
    """
    if type(control) is not socket:
        return False
    try:
        with control:
            if type(timeout) not in (int, float) or not 0 < timeout <= 60:
                return False
            if control.fileno() < 0 or select([control], [], [], 0)[0]:
                return False
            deadline = monotonic() + timeout
            control.settimeout(timeout)
            control.sendall(b"R")
            remaining = deadline - monotonic()
            if remaining <= 0:
                return False
            control.settimeout(remaining)
            return control.recv(2) == b"K" and monotonic() <= deadline
    except (OSError, ValueError):
        return False
