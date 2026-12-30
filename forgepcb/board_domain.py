"""An exclusive directory owner for cooperating Windows launchers in one login session.

This does not prevent other applications from editing members of the directory.
No marker file is written into the project. Observe the cut independently.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import ctypes as ct
import os
from pathlib import Path
from threading import Lock


def _kernel():
    if os.name != "nt":
        raise OSError("local Windows board ownership required")
    from ctypes import wintypes as wt
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.argtypes = (wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID,
                                 wt.DWORD, wt.DWORD, wt.HANDLE)
    api.CreateFileW.restype = wt.HANDLE
    api.GetFileInformationByHandleEx.argtypes = (wt.HANDLE, ct.c_int, wt.LPVOID, wt.DWORD)
    api.GetFileInformationByHandleEx.restype = wt.BOOL
    api.CreateEventW.argtypes = (wt.LPVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR)
    api.CreateEventW.restype = wt.HANDLE
    api.CloseHandle.argtypes = (wt.HANDLE,)
    api.CloseHandle.restype = wt.BOOL
    return api


@contextmanager
def _identity(api, path):
    # FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY, share read/write but not delete, OPEN_EXISTING,
    # FILE_FLAG_BACKUP_SEMANTICS for opening the live directory itself.
    handle = api.CreateFileW(str(path), 0x81, 3, None, 3, 0x02000000, None)
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        data = ct.create_string_buffer(24)  # FILE_ID_INFO: volume serial + 128-bit ID
        if not api.GetFileInformationByHandleEx(handle, 18, data, len(data)):
            raise ct.WinError(ct.get_last_error())
        if not path.is_dir() or not any(data.raw[8:]):
            raise OSError("board directory identity unavailable")
        yield data.raw
    finally:
        api.CloseHandle(handle)


class _Lease:
    def __init__(self, api, path, identity):
        self._lock = Lock()
        self._api = api
        self._path = path
        self._identity = identity
        self._cleanup = ExitStack()
        self._registry = None
        self._host = None

    def hold_member(self, path):
        """Pin an owner-selected ordinary member until after host cleanup.

        The installer verifies the opened identity against its selected file.
        Keep a separate shared-read handle so reads still check path identity.
        """
        import msvcrt

        path = Path(path)
        if (self._registry is not None or not self.current()
                or not path.is_relative_to(self._path) or ".." in path.parts):
            raise OSError("invalid member reservation")
        # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT
        handle = self._api.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        if handle == ct.c_void_p(-1).value:
            raise ct.WinError(ct.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            self._api.CloseHandle(handle)
            raise
        self._cleanup.callback(os.close, fd)
        return os.fstat(fd)

    def issue(self, registry, authority, operator, ttl=30):
        """Called synchronously by the installer, before exposing any ticket."""
        from .board_control import BoardReadRoot
        if type(registry) is not BoardReadRoot or self._registry is not None or not self.current():
            raise ValueError("fresh board registration required")
        self._registry = registry
        ticket = registry.issue(authority, operator, ttl)
        if ticket is None:
            raise ValueError("directory issue rejected")
        self._cleanup.callback(registry.revoke)
        return ticket

    def install(self, ledger, port, ticket, capture):
        if self._registry is None or self._host is not None or not self.current():
            raise ValueError("pending board registration required")
        from .session_core import OwnerPort
        if type(port) is not OwnerPort or not callable(capture):
            raise ValueError("invalid owner reader")

        def still_bound():
            if self.current():
                return True
            self._registry.revoke()
            return False

        def observe(link):
            if not still_bound():
                return None
            cut = port.observe(link)
            return cut if still_bound() else None

        def read(link, request):
            if not still_bound():
                return None
            try:
                result = capture(link, request)
            finally:
                valid = still_bound()
            return result if valid else None

        # SessionCore also calls observe during its final independent read check.
        # These are path identity samples, not a claim of filesystem atomicity.
        host = self._registry.install(ledger, replace(port, observe=observe), ticket, read)
        host._check_root = still_bound
        self._host = host
        self._cleanup.callback(self._close_host)
        return host

    def _close_host(self):
        if not self._host.closed:
            self._host.close()

    def __copy__(self):
        raise TypeError("board lease is not transferable")

    def __deepcopy__(self, memo):
        raise TypeError("board lease is not transferable")

    def current(self):
        with self._lock:
            if self._identity is None:
                return False
            try:
                with _identity(self._api, self._path) as observed:
                    if observed == self._identity:
                        return True
            except OSError:
                pass
            self._identity = None
            return False

    def _retire(self):
        with self._lock:
            self._identity = None


@contextmanager
def exclusive_root(path):
    """Keep the directory handle and identity event alive through final delivery."""
    api = _kernel()
    path = Path(path)
    if not path.is_absolute() or path.drive.startswith("\\") or "\x00" in str(path):
        raise OSError("absolute local project root required")
    with _identity(api, path) as identity:
        name = "Local\\ForgePCB.Board." + identity.hex()
        ct.set_last_error(0)
        event = api.CreateEventW(None, True, False, name)
        error = ct.get_last_error()
        if not event:
            raise ct.WinError(error)
        try:
            if error == 183:  # ERROR_ALREADY_EXISTS
                raise OSError("board root already held")
            lease = _Lease(api, path, identity)
            try:
                if not lease.current():
                    raise OSError("board root changed before acquisition")
                yield lease
            finally:
                lease._retire()
                lease._cleanup.close()
        finally:
            api.CloseHandle(event)

def serve_directory(path, install, source, sink, control):
    """Run one trusted, root-specific installer under the directory lease.

    The trusted synchronous installer must bind capture to the directory
    and use lease.issue(registry, authority, operator) and lease.install(...)
    for rollback. Resources created outside those methods are not owned here.
    No root selection, installation or authority passes through the client wire.
    Failure to acquire the domain must occur before the installer issues a grant.
    """
    from .board_control import BoardHost, serve_owned

    with control, exclusive_root(path) as lease:
        host = install(lease._path, lease)
        if type(host) is not BoardHost:
            raise TypeError("expected an owner-installed board host")
        try:
            if host is not lease._host or not lease.current():
                raise OSError("unbound board installation or changed directory")
            return serve_owned(host, source, sink, control)
        finally:
            if not host.closed:
                host.close()
