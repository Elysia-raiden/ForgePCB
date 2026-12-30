"""Registration-only checks of a Windows directory lease after junction drift."""
from contextlib import ExitStack
from pathlib import Path
from threading import Event
import sys
import unittest
from unittest.mock import patch

from forgepcb import board_domain
from forgepcb.board_host import BoardHost
from forgepcb.board_observation import BoardObservation
from forgepcb.session_core import OwnerPort
from test_board_observation import FivePageBoard, OPERATOR, SyntheticOwner

import test_board_domain_redirect as redirect


class _ListeningStdio(redirect._Stdio):
    def __init__(self, alias, install):
        self.listening = Event()
        super().__init__(alias, install)

    def _lines(self):
        # The installer's startup current() check is over: serve is now
        # actually waiting for (possibly its first) public request.
        self.listening.set()
        yield from super()._lines()


class InMemoryBoardObserveTests(unittest.TestCase):
    def test_ordinary_board_host_observe_has_no_directory_io_or_capture(self):
        owner = SyntheticOwner(*FivePageBoard().archive())
        owner.link = link = object()

        def forbidden(*_):
            raise AssertionError("observe accessed directory or board bytes")

        port = OwnerPort(
            lambda value: owner.cut if value is link else None,
            lambda _grant, value, cut, op: value is link and cut == owner.cut and op == OPERATOR,
            forbidden, forbidden, forbidden, owner.authority,
        )
        observation = BoardObservation(owner.cut, owner.pair, owner.hashes)
        grant = owner.authority.issue_read(link, owner.cut, OPERATOR)
        host = BoardHost(owner.ledger, port, link, observation, forbidden, grant, OPERATOR)
        self.addCleanup(host.close)
        with (
            patch.object(board_domain, "_identity", side_effect=forbidden) as identity,
            patch.object(Path, "stat", side_effect=forbidden) as stat,
            ExitStack() as delivery,
        ):
            response = host.deliver({"op": "observe"}, delivery)
            identity.assert_not_called()
            stat.assert_not_called()
        self.assertEqual(response["status"], "REGISTERED")


@unittest.skipUnless(sys.platform == "win32", "requires Windows junctions and directory handles")
class ObserveDirectoryLeaseTests(unittest.TestCase):
    # Reuse only the fixture and isolated Windows junction worker, not its tests.
    setUp = redirect.DomainRedirectTests.setUp
    _files = redirect.DomainRedirectTests._files
    _cleanup = redirect.DomainRedirectTests._cleanup
    _junction = redirect.DomainRedirectTests._junction
    _install = redirect.DomainRedirectTests._install

    def _serve(self):
        return _ListeningStdio(self.alias, self._install("no-capture-expected"))

    def _observe(self, pipe):
        pipe.send("observe")
        reply = pipe.response()
        self.assertEqual(len(self.capture_calls), 0, "observe must not acquire board bytes")
        return reply

    def test_observe_repeated_without_drift_keeps_same_key_without_board_read(self):
        with self._serve() as pipe:
            self.assertTrue(pipe.listening.wait(8))
            first = self._observe(pipe)
            self.assertEqual(first["status"], "REGISTERED")
            self.assertEqual(self._observe(pipe), first)
        self.assertEqual(self._files(), self.initial_files)

    def test_observe_after_persistent_redirect_rejects_existing_key_and_does_not_revive(self):
        self.maxDiff = None
        with self._serve() as pipe:
            self.assertTrue(pipe.listening.wait(8))
            before = self._observe(pipe)
            self.assertEqual(before["status"], "REGISTERED")
            self._junction(self.new)
            drifted = self._observe(pipe)
            # Nothing else (including any actual read or a diagnostic current()
            # call) may trigger the veto before observing the old registration.
            with self.authority._lock:
                retained = len(self.authority._grants)
            self._junction(self.old)
            returned = self._observe(pipe)
            seen = {
                "drifted_status": drifted["status"],
                "drifted_key_is_old": drifted.get("observation_id") == before["observation_id"],
                "remaining_grants_before_eof": retained,
                "restored_status": returned["status"],
                "restored_key_is_old": returned.get("observation_id") == before["observation_id"],
            }
            self.assertEqual(seen, {
                "drifted_status": "STALE",
                "drifted_key_is_old": False,
                "remaining_grants_before_eof": 0,
                "restored_status": "STALE",
                "restored_key_is_old": False,
            })
        self.assertEqual(self._files(), self.initial_files)

    def test_first_observe_after_startup_and_persistent_redirect_returns_no_key(self):
        with self._serve() as pipe:
            self.assertTrue(pipe.listening.wait(8))
            self._junction(self.new)
            response = self._observe(pipe)
            self.assertEqual(response, {"status": "STALE"})
            with self.authority._lock:
                self.assertFalse(self.authority._grants)
        self.assertEqual(self._files(), self.initial_files)
