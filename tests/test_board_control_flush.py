"""Real process + pipe backpressure for private BoardHost owner revocation."""
import io
import json
import os
from pathlib import Path
from queue import Queue
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest

WAIT = 10
REPORT = struct.Struct("!cQ")
OPERATOR = "synthetic-owner-flush"


def pipe_capacity(stream):
    if os.name != "nt":
        import fcntl
        return fcntl.fcntl(stream, fcntl.F_GETPIPE_SZ)
    import ctypes
    import msvcrt
    from ctypes import wintypes as w

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = msvcrt.get_osfhandle(stream.fileno())
    get_type = kernel.GetFileType
    get_type.argtypes = [w.HANDLE]
    get_type.restype = w.DWORD
    assert get_type(handle) == 3, "the standard stream is not a Windows native pipe"
    get_info = kernel.GetNamedPipeInfo
    get_info.argtypes = [w.HANDLE, *([ctypes.POINTER(w.DWORD)] * 4)]
    get_info.restype = w.BOOL
    outbound, inbound = w.DWORD(), w.DWORD()
    if not get_info(handle, None, ctypes.byref(outbound), ctypes.byref(inbound), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return max(outbound.value, inbound.value)


def pipe_waiting(stream):
    if os.name != "nt":
        from array import array
        import fcntl
        from termios import FIONREAD

        count = array("i", [0])
        fcntl.ioctl(stream, FIONREAD, count, True)
        return count[0]
    import ctypes
    import msvcrt
    from ctypes import wintypes as w

    peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    peek.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, *([ctypes.POINTER(w.DWORD)] * 3)]
    peek.restype = w.BOOL
    count = w.DWORD()
    if not peek(msvcrt.get_osfhandle(stream.fileno()), None, 0, None, ctypes.byref(count), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return count.value


def exact(read, count):
    out = bytearray()
    while len(out) < count:
        part = read(count - len(out))
        if not part:
            raise EOFError("short pipe or witness read")
        out.extend(part)
    return bytes(out)


class PipeWriter(io.RawIOBase):
    def __init__(self, stream, witness, ready, pad):
        self.fd = stream.fileno()
        self.witness = witness
        self.ready = ready
        self.pad = pad
        self.armed = False
        self.used = False

    def writable(self):
        return True

    def write(self, b):
        hit = self.armed and not self.used
        if hit:
            # Fill the real OS pipe before the very first protected flush.
            # No reader can run yet: the parent waits for F before reading.
            self.used = True
            size = self.pad
            assert os.write(self.fd, b"~" * size) == size
            self.witness(b"P", size)
            assert self.ready() == b"A"
            self.witness(b"F", time.perf_counter_ns())
        # This is the actual OS write of the real product response, executing
        # within TextIOWrapper.flush -> BufferedWriter.flush while the pipe is full.
        n = os.write(self.fd, b)
        if hit:
            self.witness(b"E", time.perf_counter_ns())
        return n


class RealBufferedSink:
    def __init__(self, stream, report, ready, *, block):
        cap = pipe_capacity(stream)
        assert 512 <= cap <= 1_048_576
        self.os_pipe = PipeWriter(stream, report, ready, cap)
        self.stream = io.TextIOWrapper(io.BufferedWriter(self.os_pipe, buffer_size=8192),
                                       encoding="ascii", newline="\n", line_buffering=False)
        self.block = block

    def write(self, wire):
        # Keep the product's actual JSON bytes. Arm exactly one actual response.
        assert len(wire) < 8192
        self.os_pipe.armed = self.block and '"status":"REFERENCE_ONLY"' in wire
        return self.stream.write(wire)

    def flush(self):
        self.stream.flush()


def child(mode, inherited):
    from forgepcb import board_control, session_core
    from forgepcb.board_host import BoardHost
    from forgepcb.board_observation import BoardObservation
    from test_board_observation import FivePageBoard, SyntheticOwner

    if os.name == "nt":
        info = json.loads(sys.stdin.buffer.readline())
        control, witness = (socket.fromshare(bytes.fromhex(value)) for value in info)
        for stream in (sys.stdin, sys.stdout, sys.stderr):
            pipe_capacity(stream)
    else:
        control, witness = (socket.socket(fileno=int(fd)) for fd in inherited)
    guard = threading.Lock()

    def report(tag, value):
        with guard:
            witness.sendall(REPORT.pack(tag, value))

    fixture = SyntheticOwner(*FivePageBoard().archive())
    a, cut, link = fixture.authority, fixture.cut, object()
    assert cut.session == "frozen-synthetic-session"
    grant = a.issue_read(link, cut, OPERATOR, ttl=60)
    assert grant is not None
    port = session_core.OwnerPort(lambda current: cut if current is link else None,
                                  lambda g, current, c, op: (g is grant and current is link and c == cut and op == OPERATOR),
                                  lambda *_: None, lambda *_: False, fixture.unexpected_write, a)

    def capture(current, request):
        assert current is link and request.cut == cut
        return fixture.capture(current, request)

    host = BoardHost(fixture.ledger, port, link, BoardObservation(cut, fixture.pair, fixture.hashes),
                     capture, grant, OPERATOR)
    original_threads = set(threading.enumerate())
    sink = RealBufferedSink(sys.stdout, report, lambda: witness.recv(1), block=mode in ("flush", "queued-diagnostic"))
    revoke_code = session_core.Authority.revoke.__code__
    watch_code = board_control._watch.__code__

    def trace(frame, event, arg):
        if event == "call" and frame.f_code == revoke_code:
            report(b"R", time.perf_counter_ns())
            return trace_revoke
        if event == "call" and frame.f_code == watch_code and mode == "idle":
            return trace_timeout
        return None

    def trace_revoke(_frame, event, earned):
        if event == "return":
            report(b"V", time.perf_counter_ns() if earned is True else 0)
        return trace_revoke

    def trace_timeout(_frame, event, value):
        if event == "exception" and value[0] is TimeoutError:
            report(b"T", time.perf_counter_ns())
        return trace_timeout

    with witness:
        threading.settrace(trace)  # passive timing witnesses; no product method is replaced
        try:
            board_control.serve_owned(host, sys.stdin.buffer, sink, control)
        finally:
            threading.settrace(None)
        assert host.closed and control.fileno() == -1
        assert set(threading.enumerate()) == original_threads
        with a._lock:
            assert a._active(grant) is None
        print(json.dumps({"reads": len(fixture.reads), "closed": True}), file=sys.stderr, flush=True)


@unittest.skipUnless(sys.platform.startswith(("win", "linux")), "requires Win32 or Linux native pipe counters")
class BoardControlFlushTests(unittest.TestCase):
    def run_arm(self, mode):
        import forgepcb
        from test_board_observation import FivePageBoard, expected

        package = Path(forgepcb.__file__).resolve().parent.parent
        env = os.environ | {"PYTHONPATH": os.pathsep.join(map(str, (package, package / "tests")))}
        args = [sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()), "--child", mode]
        controller, child_control = socket.socketpair()
        witness, child_witness = socket.socketpair()
        options = {}
        with controller, child_control, witness, child_witness:
            for conn in (controller, witness):
                conn.settimeout(WAIT)
            if os.name != "nt":
                fds = child_control.fileno(), child_witness.fileno()
                args.extend(map(str, fds))
                options["pass_fds"] = fds
            with subprocess.Popen(args, cwd=package, env=env, bufsize=0, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options) as p:
                def send_raw(data):
                    self.assertEqual(p.stdin.write(data), len(data))
                    p.stdin.flush()

                def send(op, **kw):
                    send_raw(json.dumps(dict(op=op, **kw)).encode("ascii") + b"\n")

                def timed(read, *args):
                    results = Queue()
                    def work():
                        try:
                            results.put((True, read(*args)))
                        except BaseException as e:
                            results.put((False, e))
                    threading.Thread(target=work, daemon=True).start()
                    ok, v = results.get(timeout=WAIT)
                    if not ok:
                        raise v
                    return v

                def recv_result():
                    return json.loads(timed(p.stdout.readline))

                def mark(tag, *, skip_timeouts=False):
                    obs, value = REPORT.unpack(exact(witness.recv, REPORT.size))
                    while skip_timeouts and obs == b"T":
                        obs, value = REPORT.unpack(exact(witness.recv, REPORT.size))
                    self.assertEqual(obs, tag)
                    self.assertGreater(value, 0)
                    return value

                markers = {}
                want = expected(FivePageBoard().archive()[0])
                try:
                    if os.name == "nt":
                        send_raw(json.dumps([conn.share(p.pid).hex() for conn in (child_control, child_witness)]).encode() + b"\n")
                    child_control.close()
                    child_witness.close()
                    send("observe")
                    registered = recv_result()
                    self.assertEqual(registered["status"], "REGISTERED")
                    key = registered["observation_id"]
                    if mode == "idle":
                        begin = time.perf_counter_ns()
                        ticks = [mark(b"T") for _ in range(10)]
                        self.assertTrue(all(a < b for a, b in zip(ticks, ticks[1:])))
                        self.assertGreaterEqual(ticks[-1] - ticks[0], 800_000_000)
                        self.assertGreaterEqual(time.perf_counter_ns() - begin, 800_000_000)
                        self.assertFalse(select.select([controller], [], [], 0)[0])
                        send("observe")
                        self.assertEqual(recv_result(), registered)
                        send("board-observation", observation_id=key)
                        self.assertEqual(recv_result(), want)
                        controller.sendall(b"R")
                        markers["revoke_received"] = mark(b"R", skip_timeouts=True)
                        markers["revocation_committed"] = mark(b"V")
                        markers["timeout_count"] = len(ticks)
                        markers["first_last_timeout_delta_ns"] = ticks[-1] - ticks[0]
                    else:
                        send("board-observation", observation_id=key)
                        size = mark(b"P")
                        markers["native_pipe_padding_bytes"] = size
                        self.assertEqual(pipe_waiting(p.stdout), size)
                        witness.sendall(b"A")
                        markers["flush_enter_os_write"] = mark(b"F")
                        controller.sendall(b"R")
                        markers["revoke_received"] = mark(b"R")
                        self.assertGreater(markers["revoke_received"], markers["flush_enter_os_write"])
                        if mode == "queued-diagnostic":
                            for _ in range(4):
                                send("board-observation", observation_id=key)
                        start = time.perf_counter_ns()
                        self.assertFalse(select.select([controller, witness], [], [], .35)[0],
                                         "owner ACK, revoke completion or flush completion arrived while pipe full")
                        markers["full_pipe_without_ack_ns"] = time.perf_counter_ns() - start
                        # Windows may show a quota-overflow write as readable before
                        # it completes; absence of E, not Peek alone, proves block.
                        markers["readable_before_drain"] = pipe_waiting(p.stdout)
                        self.assertGreaterEqual(markers["readable_before_drain"], size)
                        markers["pipe_drain_started"] = time.perf_counter_ns()
                        self.assertEqual(timed(exact, p.stdout.read, size), b"~" * size)
                        self.assertEqual(recv_result(), want)
                        markers["flush_os_write_returned"] = mark(b"E")
                        markers["revocation_committed"] = mark(b"V")
                        self.assertLess(markers["pipe_drain_started"], markers["flush_os_write_returned"])
                        self.assertLess(markers["flush_os_write_returned"], markers["revocation_committed"])
                    self.assertEqual(controller.recv(1), b"K")
                    markers["ack_seen"] = time.perf_counter_ns()
                    self.assertLessEqual(markers["revocation_committed"], markers["ack_seen"])
                    if mode == "queued-diagnostic":
                        markers["pre_ack_queued_results"] = [recv_result()["status"] for _ in range(4)]
                    for op, kwargs in (("board-observation", {"observation_id": key}), ("observe", {}),
                                       ("board-observation", {"observation_id": key})):
                        send(op, **kwargs)
                        self.assertEqual(recv_result(), {"status": "STALE"})
                    send("close")
                    self.assertEqual(recv_result(), {"status": "CLOSED"})
                    self.assertEqual(p.wait(timeout=WAIT), 0)
                    self.assertEqual(timed(p.stdout.read), b"")
                    self.assertEqual(controller.recv(1), b"")
                    cleanup = json.loads(timed(p.stderr.readline))
                    if mode != "queued-diagnostic":
                        self.assertEqual(cleanup, {"reads": 1, "closed": True})
                    if os.getenv("FORGEPCB_OWNER_WITNESS") == "1":
                        print(json.dumps(dict(mode=mode, pid=p.pid, cleanup=cleanup, **markers)), flush=True)
                except BaseException as exc:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=WAIT)
                    data = p.stderr.read().decode("utf8", "replace")
                    if data:
                        exc.add_note("child stderr:\n" + data)
                    raise

    def test_revoke_during_native_blocked_flush_acknowledges_after_delivery(self):
        self.run_arm("flush")

    def test_idle_survives_ten_real_owner_socket_timeouts_without_revoke(self):
        self.run_arm("idle")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        child(sys.argv[2], sys.argv[3:])
    elif sys.argv[1:2] == ["--queued-diagnostic"]:
        for _ in range(int(sys.argv[2])):
            BoardControlFlushTests().run_arm("queued-diagnostic")
    else:
        unittest.main()
