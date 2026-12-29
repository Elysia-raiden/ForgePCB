"""Once per run on a trusted in-process Owner. No IPC, file lock or sign-off.

A run must be finished before binding. Only the holder constructs this port.
The commit point is consumption under the lock, not later transport or use.
"""
from threading import Lock


_registration = Lock()


class _Issued:
    def __init__(self):
        self.lock = Lock()
        self.used = set()


class RunPort:
    def __init__(self, owner):
        self._owner = owner
        self._identity = owner.identity
        # Keep spent run IDs for the Owner lifetime, even if the issuing
        # port goes away. Other ports never acquire its tickets.
        with _registration:
            state = getattr(owner, "_issued_rc_runs", None)
            if state is None:
                state = _Issued()
                owner._issued_rc_runs = state
            if type(state) is not _Issued or owner._issued_rc_runs is not state:
                raise ValueError("unavailable issuer")
        self._lock = state.lock
        self._used = state.used
        self._tickets = {}
        self._reading = set()

    def _pair(self, key):
        record = self._owner.runs[key]
        ac, step = self._owner.parts(key)
        if not (record["phase"] == "COMPLETE"
                and self._owner.identity == record["owner_id"] == self._identity
                and record["run_id"] == key == ac.run_id == step.run_id
                and (ac.role, step.role) == ("ac", "step")
                and ac.launch_id and step.launch_id and ac.launch_id != step.launch_id):
            raise ValueError("unbound pair")
        return ac, step

    def bind(self, key):
        if type(key) is not str or not key:
            return None
        try:
            pair = self._pair(key)
        except Exception:
            return None
        with self._lock:
            if key in self._used:
                return None
            self._used.add(key)
            ticket = object()
            self._tickets[ticket] = (key, *pair)
            return ticket

    def revoke(self, ticket):
        if type(ticket) is not object:
            return False
        with self._lock:
            return self._tickets.pop(ticket, None) is not None

    def take(self, ticket):
        if type(ticket) is not object:
            return None
        with self._lock:
            record = self._tickets.get(ticket)
            if record is None or ticket in self._reading:
                return None
            self._reading.add(ticket)
        key, ac, step = record
        value = None
        try:
            candidate, reason = self._owner.observe(key, ac, step)
            left, right = self._pair(key)
            if left is ac and right is step and reason == "gate_read":
                value = candidate
        except Exception:
            value = None
        finally:
            with self._lock:
                self._reading.remove(ticket)
                committed = self._tickets.pop(ticket, None) is record
        return value if committed else None
