"""Real process/socketpair tests for the private BoardHost owner channel.

Only the fixture barrier is added by the test. The authority, control watcher,
BoardHost, stdio routing and stdout are the original product implementations.
"""
import faulthandler
import hashlib
import json
import os
from pathlib import Path
from queue import Empty, Queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

WAIT = 10
OPERATOR = "synthetic-owner-control-test"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def windows_pipe(stream):
    import ctypes
    import msvcrt
    from ctypes import wintypes

    get_type = ctypes.WinDLL("kernel32", use_last_error=True).GetFileType
    get_type.argtypes = [wintypes.HANDLE]
    get_type.restype = wintypes.DWORD
    return get_type(msvcrt.get_osfhandle(stream.fileno())) == 3


def child(root, bootstrap, inherited):
    from forgepcb import board_control, session_core
    from forgepcb.board_host import BoardHost
    from forgepcb.board_observation import BoardObservation, BoardOriginals
    from test_board_observation import FivePageBoard, SyntheticOwner

    if os.name == "nt":
        control, barrier = (socket.fromshare(bytes.fromhex(s)) for s in bootstrap)
        for stream in (sys.stdin, sys.stdout, sys.stderr):
            assert windows_pipe(stream)
    else:
        control, barrier = (socket.socket(fileno=int(fd)) for fd in inherited)
    assert control.gettimeout() is None
    original_threads = set(threading.enumerate())
    fixture = SyntheticOwner(*FivePageBoard().archive())
    a, cut = fixture.authority, fixture.cut
    link = object()
    grant = a.issue_read(link, cut, OPERATOR, ttl=60)
    assert grant is not None and cut.session == "frozen-synthetic-session"

    original = fixture.originals
    members = {name: root / "members" / name for name in original.members}
    pages = {uid: root / "pages" / uid for uid in original.pages}
    sch, pcb = root / "SCH.enet", root / "PCB.enet"
    raw_paths = {str(path): original.members[name] for name, path in members.items()}
    raw_paths.update({str(path): original.pages[uid] for uid, path in pages.items()})
    raw_paths.update({str(sch): original.exports[0], str(pcb): original.exports[1]})
    for name, value in raw_paths.items():
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
    before = {name: (digest(Path(name)), Path(name).stat().st_mtime_ns) for name in raw_paths}
    reads = 0

    def capture(remote, request):
        nonlocal reads
        assert remote is link and request.cut == cut
        reads += 1
        barrier.sendall(b"B")  # product capture is inside the original read
        revoked_observed = False
        deadline = time.monotonic() + WAIT
        barrier.settimeout(.02)
        while time.monotonic() < deadline:
            # Read the real Authority state without altering it. This enables
            # deterministic EOF/bad-frame controls, for which ACK is forbidden.
            with a._lock:
                revoked = a._active(grant) is None
            if revoked and not revoked_observed:
                barrier.sendall(b"V")
                revoked_observed = True
            try:
                release = barrier.recv(1)
            except TimeoutError:
                continue
            assert release == b"C"
            break
        else:
            raise AssertionError("original read was never released")
        pcb_bytes = pcb.read_bytes()
        assert digest(pcb) == before[str(pcb)][0]
        barrier.sendall(b"D")
        return BoardOriginals(cut.session, {name: path.read_bytes() for name, path in members.items()},
                              (sch.read_bytes(), pcb_bytes), {uid: path.read_bytes() for uid, path in pages.items()})

    port = session_core.OwnerPort(lambda x: cut if x is link else None,
                                  lambda *_: True, lambda *_: None,
                                  lambda *_: False, lambda *_: False, a)
    obs = BoardObservation(cut, fixture.pair, fixture.hashes)
    host = BoardHost(fixture.ledger, port, link, obs, capture, grant, OPERATOR)
    with barrier:
        if os.environ.get("FORGEPCB_CONTROL_TEST_DUMP") == "1":
            faulthandler.dump_traceback_later(3)
        try:
            board_control.serve_owned(host, sys.stdin.buffer, sys.stdout, control)
        finally:
            faulthandler.cancel_dump_traceback_later()
        assert host.closed and control.fileno() == -1
        assert not (set(threading.enumerate()) - original_threads), "owner watcher leaked"
        with a._lock:
            assert a._active(grant) is None
        assert before == {name: (digest(Path(name)), Path(name).stat().st_mtime_ns) for name in raw_paths}
        print(json.dumps(dict(reads=reads, cleaned_up=True, pid=os.getpid())), file=sys.stderr, flush=True)


def pipe_queue(stream):
    q = Queue()

    def drain():
        for line in stream:
            q.put(line)
        q.put(None)

    threading.Thread(target=drain, daemon=True).start()
    return q


class BoardControlPipeTests(unittest.TestCase):
    def arm(self, mode):
        import forgepcb
        package = Path(forgepcb.__file__).resolve().parent.parent
        tests = package / "tests"
        env = os.environ | {"PYTHONPATH": os.pathsep.join((str(package), str(tests)))}
        env["FORGEPCB_CONTROL_TEST_DUMP"] = str(int(mode.startswith("normal-")))
        with tempfile.TemporaryDirectory(prefix="board-owner-control-") as temp, \
             _pair() as (controller, host_control), \
             _pair() as (gate, host_gate):
            controller.settimeout(WAIT)
            gate.settimeout(WAIT)
            args = [sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()), "--child", temp]
            extras = {}
            if os.name != "nt":
                inherited = host_control.fileno(), host_gate.fileno()
                args.extend(map(str, inherited))
                extras["pass_fds"] = inherited
            with subprocess.Popen(args, cwd=package, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, **extras) as proc:
                stdout, stderr = pipe_queue(proc.stdout), pipe_queue(proc.stderr)

                def send(raw):
                    proc.stdin.write(raw)
                    proc.stdin.flush()

                def send_op(op, **kw):
                    send(json.dumps(dict(op=op, **kw)).encode() + b"\n")

                def result():
                    line = stdout.get(timeout=WAIT)
                    self.assertIsNotNone(line, "unexpected stdout EOF")
                    return json.loads(line)

                def pending():
                    with self.assertRaises(Empty):
                        stdout.get_nowait()

                try:
                    if os.name == "nt":
                        shares = [x.share(proc.pid).hex() for x in (host_control, host_gate)]
                        send(json.dumps(shares).encode() + b"\n")
                    host_control.close()
                    host_gate.close()
                    send_op("observe")
                    registered = result()
                    self.assertEqual(registered.get("status"), "REGISTERED")
                    key = registered["observation_id"]
                    if mode == "normal-stdin-eof":
                        proc.stdin.close()  # owner socket peer intentionally stays open
                    else:
                        send_op("board-observation", observation_id=key)
                        self.assertEqual(gate.recv(1), b"B")
                        pending()
                        if mode == "owner-revoke":
                            controller.sendall(b"R")
                            self.assertEqual(controller.recv(1), b"K")
                        elif mode == "owner-eof":
                            # Deliver genuine EOF to the host, but still receive
                            # anything illegally sent by a bad implementation.
                            controller.shutdown(socket.SHUT_WR)
                        elif mode == "owner-bad":
                            controller.sendall(b"!")
                        elif mode != "normal-close":
                            self.fail("unknown scenario")
                        if mode.startswith("owner-"):
                            self.assertEqual(gate.recv(1), b"V")
                            pending()
                        gate.sendall(b"C")
                        self.assertEqual(gate.recv(1), b"D")
                        out = result()
                        if mode.startswith("owner-"):
                            self.assertEqual(out, {"status": "STALE"})
                            send_op("board-observation", observation_id=key)
                            self.assertEqual(result(), {"status": "STALE"})
                            send_op("observe")
                            self.assertEqual(result(), {"status": "STALE"})
                        else:
                            self.assertEqual(out.get("status"), "REFERENCE_ONLY")
                            self.assertEqual(out.get("pages"), 5)
                            self.assertFalse(out["authorizes_write"])
                        send_op("close")
                        self.assertEqual(result(), {"status": "CLOSED"})
                    try:
                        self.assertEqual(proc.wait(timeout=WAIT), 0)
                    except subprocess.TimeoutExpired as e:
                        if mode.startswith("normal-"):
                            controller.shutdown(socket.SHUT_WR)
                            try:
                                code = proc.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                e.add_note("Controller write-half-close did not unblock child")
                            else:
                                e.add_note(f"Controller write-half-close unblocked child (exit {code})")
                        raise
                    self.assertIsNone(stdout.get(timeout=WAIT))
                    self.assertEqual(controller.recv(1), b"", "unexpected owner-channel bytes or open socket")
                    last = json.loads(stderr.get(timeout=WAIT))
                    self.assertEqual(last, {"reads": int(mode != "normal-stdin-eof"),
                                            "cleaned_up": True, "pid": proc.pid})
                    self.assertIsNone(stderr.get(timeout=WAIT))
                except BaseException as e:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=WAIT)
                    errors = []
                    try:
                        while (line := stderr.get(timeout=1)) is not None:
                            errors.append(line.decode("utf8", "replace"))
                    except Empty:
                        pass
                    if errors:
                        e.add_note("child stderr:\n" + "".join(errors))
                    raise

    def test_independent_owner_revoke_acks_while_original_read_is_blocked(self):
        self.arm("owner-revoke")

    def test_owner_half_close_revokes_blocked_read_and_no_ack(self):
        self.arm("owner-eof")

    def test_bad_control_byte_revokes_blocked_read_and_no_ack(self):
        self.arm("owner-bad")

    def test_normal_close_releases_owner_thread_with_peer_open(self):
        self.arm("normal-close")

    def test_normal_stdin_eof_releases_owner_thread_with_peer_open(self):
        self.arm("normal-stdin-eof")


class _pair:
    def __enter__(self):
        self.sockets = socket.socketpair()
        return self.sockets

    def __exit__(self, *_):
        for endpoint in self.sockets:
            endpoint.close()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        bootstrap = json.loads(sys.stdin.buffer.readline()) if os.name == "nt" else None
        child(Path(sys.argv[2]), bootstrap, sys.argv[3:])
    else:
        unittest.main()
