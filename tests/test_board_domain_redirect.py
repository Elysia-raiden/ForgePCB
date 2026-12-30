"""Windows regression for root identity changing during an installed board read."""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Queue
import shutil
from socket import socketpair
import subprocess
import sys
from tempfile import mkdtemp
from threading import Event, Thread
import unittest

from forgepcb.board_control import BoardReadRoot
from forgepcb.board_domain import serve_directory
from forgepcb.board_observation import BoardObservation
from forgepcb.session_core import Authority, Cut, OwnerLedger, OwnerPort
from test_board_observation import FivePageBoard, OPERATOR, expected, reopen_fixture, stage_fixture


JUNCTION_COMMAND = r"""
$ErrorActionPreference = 'Stop'
$arena = (Resolve-Path -LiteralPath $env:FORGEPCB_TEST_ARENA).ProviderPath
$target = (Resolve-Path -LiteralPath $env:FORGEPCB_TEST_TARGET).ProviderPath
$alias = [IO.Path]::GetFullPath($env:FORGEPCB_TEST_ALIAS)
if ((Split-Path -Parent $target) -ine $arena -or (Split-Path -Parent $alias) -ine $arena) {
    throw 'The junction and target must be direct entries in the disposable test directory.'
}
if ($env:FORGEPCB_TEST_REPLACE -eq '1') {
    $old = Get-Item -Force -LiteralPath $alias
    if ($old.LinkType -ne 'Junction') { throw 'Only the test junction may be replaced.' }
    [IO.Directory]::Delete($alias, $false)
} elseif (Test-Path -LiteralPath $alias) {
    throw 'The test junction already exists.'
}
New-Item -ItemType Junction -Path $alias -Target $target | Out-Null
Write-Output $PID
"""


class _Stdio:
    """Local, bounded line stream; exercise the real serve_directory output flush."""

    def __init__(self, alias, install):
        self.peer, self.control = socketpair()
        self.inbound = Queue()
        self.outbound = Queue()
        self.errors = Queue()
        self.buffer = ""
        self.thread = Thread(target=self._run, args=(alias, install), daemon=True)

    def _lines(self):
        while (line := self.inbound.get(timeout=20)) is not None:
            yield line

    def _run(self, alias, install):
        try:
            serve_directory(alias, install, self._lines(), self, self.control)
        except BaseException as exc:
            self.errors.put(exc)

    def write(self, data):
        self.buffer += data
        return len(data)

    def flush(self):
        self.outbound.put(json.loads(self.buffer))
        self.buffer = ""

    def send(self, op, **payload):
        self.inbound.put((json.dumps({"op": op, **payload}) + "\n").encode("ascii"))

    def response(self):
        return self.outbound.get(timeout=12)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, kind, error, traceback):
        self.inbound.put(None)
        try:
            self.thread.join(7)
            if self.thread.is_alive():
                raise AssertionError("serve_directory did not stop on stdin EOF")
            if not self.errors.empty():
                raise self.errors.get_nowait()
        finally:
            self.peer.close()


@unittest.skipUnless(sys.platform == "win32", "requires real Windows junctions and directory handles")
class DomainRedirectTests(unittest.TestCase):
    def setUp(self):
        system_pwsh = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "PowerShell/7/pwsh.exe"
        self.pwsh = str(system_pwsh) if system_pwsh.is_file() else shutil.which("pwsh.exe")
        if self.pwsh is None:
            self.skipTest("PowerShell 7 unavailable for the independent junction process")
        self.root = Path(mkdtemp(prefix="forgepcb-redirect-")).resolve(strict=True)
        self.old = self.root / "Original"
        self.new = self.root / "Alternate"
        self.alias = self.root / "LogicalRoot"
        self.old.mkdir()
        self.new.mkdir()
        self.files = [self.old / "witness.json", self.old / "capture.json", self.new / "alternate.txt"]
        self.addCleanup(self._cleanup)
        self.new.joinpath("alternate.txt").write_bytes(b"Different synthetic physical root.")
        self.pair, original, self.hashes = FivePageBoard().archive()
        self.assertEqual(self.pair.session, "frozen-synthetic-session")
        stage_fixture(self.old, self.pair, original, self.hashes)
        self.initial_files = self._files()
        request = self.pair.inventory.request
        self.cut = Cut("synthetic-root-redirect", self.pair.session, self.pair.project_id,
                       request.page, request.pcb, "synthetic-epoch", "synthetic-old")
        self.authority = Authority()
        self.authority.advance(self.cut)
        self.link = object()
        self.armed, self.paused, self.resume, self.capture_returned = Event(), Event(), Event(), Event()
        self.capture_calls = []
        self._junction(self.old, replace=False)

    def _files(self):
        result = {}
        for path in self.files:
            st = path.stat()
            result[path] = (sha256(path.read_bytes()).digest(), st.st_dev, st.st_ino, st.st_mtime_ns)
        return result

    def _cleanup(self):
        if self.alias.is_junction():
            self.assertEqual(self.alias.parent, self.root)
            self.alias.rmdir()
        for path in self.files:
            if path.is_file():
                self.assertTrue(path.resolve(strict=True).is_relative_to(self.root))
                path.unlink()
        self.old.rmdir()
        self.new.rmdir()
        self.root.rmdir()

    def _junction(self, target, *, replace=True):
        code = base64.b64encode(JUNCTION_COMMAND.encode("utf-16-le")).decode("ascii")
        env = {
            **os.environ,
            "FORGEPCB_TEST_ARENA": str(self.root),
            "FORGEPCB_TEST_TARGET": str(target),
            "FORGEPCB_TEST_ALIAS": str(self.alias),
            "FORGEPCB_TEST_REPLACE": "1" if replace else "0",
        }
        result = subprocess.run(
            [self.pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", code],
            env=env, capture_output=True, encoding="utf-8", timeout=10,
        )
        self.assertEqual(result.returncode, 0, f"junction process failed: {result.stderr}")
        self.assertNotEqual(int(result.stdout.strip()), os.getpid())
        self.assertTrue(self.alias.is_junction() and os.path.samefile(self.alias, target))

    def _hold(self):
        self.paused.set()
        if not self.resume.wait(15):
            raise AssertionError("junction test did not resume the held read")

    def _install(self, pause_at):
        def install(path, lease):
            self.assertEqual(path.resolve(strict=True), self.old)
            observation = BoardObservation(self.cut, self.pair, self.hashes)
            registry = BoardReadRoot(self.link, observation)
            ticket = lease.issue(registry, self.authority, OPERATOR)

            def observe(link):
                if link is not self.link:
                    return None
                if pause_at == "observe" and self.armed.is_set() and not self.paused.is_set():
                    self._hold()
                # This intentionally passive installer does not call lease.current().
                return self.cut

            def capture(link, request):
                self.capture_calls.append(request)
                self.assertIs(link, self.link)
                self.assertEqual(request.cut, self.cut)
                directory = path.resolve(strict=True)
                self.assertEqual(directory, self.old)
                pair, bytes_read, hashes = reopen_fixture(directory)
                self.assertEqual((pair, hashes), (self.pair, self.hashes))
                if pause_at == "capture":
                    self._hold()
                self.capture_returned.set()
                return bytes_read

            def unused(*_):
                raise AssertionError("not a managed writer or legacy reader")

            port = OwnerPort(
                observe,
                lambda _grant, link, cut, op: link is self.link and cut == self.cut and op == OPERATOR,
                unused, unused, unused, self.authority,
            )
            return lease.install(OwnerLedger(), port, ticket, capture)

        return install

    def _read_while(self, pause_at, *, redirect):
        with _Stdio(self.alias, self._install(pause_at)) as pipe:
            pipe.send("observe")
            claim = pipe.response()
            self.assertEqual(claim["status"], "REGISTERED")
            key = claim["observation_id"]
            self.armed.set()
            pipe.send("board-observation", observation_id=key)
            try:
                self.assertTrue(self.paused.wait(8), f"did not enter {pause_at}")
                if redirect:
                    self._junction(self.new)
            finally:
                self.resume.set()
            first = pipe.response()
            self.assertEqual(self.capture_returned.is_set(), pause_at == "capture")
            if redirect:
                self.assertEqual(first, {"status": "STALE"})
                self.assertEqual(len(self.capture_calls), int(pause_at == "capture"))
                # The lease is still held; confirm revocation was not just the stdin EOF cleanup.
                with self.authority._lock:
                    self.assertFalse(self.authority._grants)
                self._junction(self.old)
                pipe.send("observe")
                self.assertEqual(pipe.response(), {"status": "STALE"})
                pipe.send("board-observation", observation_id=key)
                self.assertEqual(pipe.response(), {"status": "STALE"})
                self.assertEqual(len(self.capture_calls), int(pause_at == "capture"))
            else:
                self.assertEqual(first, expected(self.pair))
                self.assertEqual(len(self.capture_calls), 1)
                with self.authority._lock:
                    self.assertEqual(len(self.authority._grants), 1)
        self.assertEqual(self._files(), self.initial_files)

    def test_permanent_redirect_during_capture_rejects_and_original_path_does_not_revive_key(self):
        self._read_while("capture", redirect=True)

    def test_permanent_redirect_during_observe_stops_before_capture(self):
        self._read_while("observe", redirect=True)

    def test_unchanged_junction_delivers_exact_reference(self):
        self._read_while("capture", redirect=False)
