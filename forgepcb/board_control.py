"""One dedicated owner channel per private board host; no public bind operation."""
from contextlib import suppress
from socket import socket
from threading import Event, Thread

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
