"""Joint disclosure for two separate hosted read authorities."""
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
import os
import sqlite3

from .configuration_service import _anchor
from .logical_requested_status import RequestStatusSelection
from .logical_object_facts import read_fragment


@dataclass(frozen=True)
class RequestedOriginalSelection:
    request: RequestStatusSelection
    target: str
    source_id: str
    first_line: int
    last_line: int


class RequestedOriginalFence:
    """Coordinate both owners, without possessing or creating either permission.

    A host may opt in only if every change to the corresponding presentation
    grant passes through change_request and every change to the mapping or
    byte grant passes through change_fragment. Keep one fence for that exact
    pair of consumers; modifying and then restoring a grant advances its
    epoch. Reading either grant is still the independent owner's job.
    """

    def __init__(self):
        from .logical_candidate_review import DisclosureGate

        self._gate = DisclosureGate()
        self._epochs = [0, 0]
        self._changing = 0

    @contextmanager
    def _change(self, owner):
        with self._gate.hold():
            self._epochs[owner] += 1
            self._changing += 1
            try:
                yield
            finally:
                self._changing -= 1

    def change_request(self):
        return self._change(0)

    def change_fragment(self):
        return self._change(1)

    def _sample(self):
        with self._gate.hold():
            return None if self._changing else tuple(self._epochs)

    @contextmanager
    def _disclosure(self, sampled):
        with self._gate.hold(disclose=True):
            yield sampled is not None and not self._changing and sampled == tuple(self._epochs)


@dataclass(frozen=True, repr=False)
class _RequestedOriginalReader:
    lookup: Callable
    authorize: Callable
    fence: RequestedOriginalFence

    def deliver(self, service, expected, *, current, live, receive):
        if (type(self.fence) is not RequestedOriginalFence
                or type(expected) is not RequestStatusSelection or not live()):
            return False
        try:
            fence = self.fence
            stamp = fence._sample()
            if stamp is None:
                return False
            opened = service.database_path.stat()
            origin = service.origin_path.stat()
            chosen = self.lookup(expected)
            if type(chosen) is not RequestedOriginalSelection or chosen.request != expected:
                return False

            def authorize(workspace, cut, target, source_id):
                if (not live() or fence._sample() != stamp or (target, source_id) != (chosen.target, chosen.source_id)
                        or not current() or not live() or self.lookup(expected) != chosen):
                    return None
                grant = self.authorize(workspace, cut, chosen)
                # The independent byte owner can withdraw or rotate the request
                # during authorization. Re-observe it after that external call;
                # the fence catches coordinated changes in the opposite direction
                # and prevents an unchanged-looking pair from surviving ABA.
                if (grant is None or not live() or self.lookup(expected) != chosen
                        or not current() or not live() or fence._sample() != stamp):
                    return None
                return grant

            result = read_fragment(service, chosen.target, expected_pin=expected.cut.pin,
                                   source_id=chosen.source_id, first_line=chosen.first_line,
                                   last_line=chosen.last_line, authorize=authorize)
            if result.status != "AVAILABLE" or type(result.content) is not bytes or result.location is None:
                return False
            raw = result.content.decode("utf-8")

            # No external permission provider runs inside this final lock.
            # The joint epoch and the exact, guarded Workspace cut must both
            # survive from independent authorization through the GUI handoff.
            with fence._disclosure(stamp) as admitted:
                if not admitted or not live():
                    return False
                with service._workspace(write=True) as guard:
                    guard._db.execute("PRAGMA busy_timeout=0")
                    state = guard.recover(expected=expected.cut.pin)
                    if (state["task"].generation != expected.cut.generation
                            or state["checkpoint"] != expected.cut.event_checkpoint):
                        return False
                    with guard._delivery_guard(expected.cut.pin, expected.cut.generation,
                                               fixed_pin=True, require_clear=False):
                        if (not live() or not os.path.samestat(opened, service.database_path.stat())
                                or not os.path.samestat(origin, service.origin_path.stat())
                                or _anchor(service.origin_path) != service.workspace_origin):
                            return False
                        receive(raw)
                        return True
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, sqlite3.Error):
            return False


def hosted_requested_original_reader(*, lookup, authorize, fence):
    """Bind an exact association and a separate live byte owner under a shared fence."""
    if not callable(lookup) or not callable(authorize) or type(fence) is not RequestedOriginalFence:
        raise TypeError("independent fragment authorization and a shared disclosure fence are required")
    return _RequestedOriginalReader(lookup, authorize, fence)
