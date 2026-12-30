"""One trusted, already registered board observation per stdio connection."""
from dataclasses import replace
import json
from secrets import token_hex

from .board_observation import retained_reader
from .session_core import SessionCore, OwnerPort


class BoardHost:
    """Only a local owner can construct this host. The wire cannot bind a source."""

    def __init__(self, ledger, port, link, observation, capture, grant, operator):
        if type(port) is not OwnerPort:
            raise ValueError("board owner port required")
        reader = retained_reader(link, observation, capture)
        def observed(current):
            cut = port.observe(current)
            return cut if current is link and cut == observation.cut else None

        bound = replace(port, observe=observed, read_current=reader, allow_write=lambda *_: False, write=lambda *_: False)
        self._key = token_hex(16)
        self._core = SessionCore.start(ledger, bound)
        if self._core is None:
            raise ValueError("board owner unavailable")
        self._ticket = self._core.attach(link, grant, operator)
        if self._ticket is None:
            self._core.close()
            raise ValueError("board observation unavailable")
        self._link = link
        self._observation = observation
        self._authority = port.authority
        self._grant = grant
        self._check_root = None
        self.closed = False

    def watch_page(self, scope):
        """Bind a negative-only channel to this holder, never to a caller-supplied pin."""
        from .live_page_sample import ReadScope
        from .page_observation import PageObservation

        if type(scope) is not ReadScope:
            return None
        pin = self._observation.pair.inventory
        chain = pin.request
        cut = self._observation.cut
        if ((scope.session, scope.project, scope.schematic) != (cut.session, cut.project, chain.sch)
                or scope.tab != f"{scope.page}@{cut.project}"
                or scope.page not in dict(self._observation.page_hashes)
                or [d.parent for d in pin.documents if d.role == "page" and d.uid == scope.page] != [chain.sch]
                or [d.parent for d in pin.documents if d.role == "pcb" and d.uid == cut.target] != [chain.board]
                or [r[2] for r in pin.schematics if r[0] == chain.sch] != [chain.board]):
            return None
        with self._authority._delivery.hold(), self._authority._lock:
            if self.closed or not self._core._registered(self._ticket):
                return None
            channel = PageObservation(self._link, scope)
            channel._veto = self._authority, self._grant
            return channel

    def close(self):
        with self._authority._delivery.hold():
            self._core.close()
            self._authority.revoke(self._grant)
            self.closed = True

    def deliver(self, message, delivery):
        # Reject nested sink callbacks before offer can consume a turn.
        # Never hold the delivery gate during a capture or device callback.
        with self._authority._delivery.hold():
            if self.closed:
                return {"status": "STALE"}
        if message == {"op": "close"}:
            self.close()
            return {"status": "CLOSED"}
        if message == {"op": "observe"}:
            # Directory I/O must happen before the final disclosure lock.
            # A stale root revokes this grant, including any pending notice.
            if self._check_root is not None and not self._check_root():
                return {"status": "STALE"}
            delivery.enter_context(self._authority._delivery.hold(disclose=True))
            if not self._core._registered(self._ticket):
                return {"status": "STALE"}
            return {"status": "REGISTERED", "observation_id": self._key}
        if (type(message) is not dict or set(message) != {"op", "observation_id"}
                or message["op"] != "board-observation"):
            raise ValueError("invalid board operation")
        if message["observation_id"] != self._key:
            return {"status": "STALE"}
        notice = self._core.offer(self._ticket)
        if notice is not None:
            raw = self._core.take(self._ticket, notice, delivery=delivery)
            if raw is not None:
                return json.loads(raw)
        return {"status": "STALE"}
