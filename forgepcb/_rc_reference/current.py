"""Local historical RC measurements. One active registration per workbench.
The trusted capture producer owns the cut, not the model or a JSON caller.
"""
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock

from .run_port import RunPort


@dataclass(frozen=True)
class Reading:
    revision: str
    board: str
    page: str
    source_sha256: str
    run: str
    measurement: object


class CurrentSlice:
    def __init__(self):
        self._mutex = Lock()
        self._binding = None

    def activate(self, owner, profile):
        if owner.profile is not profile or type(profile.source) is not bytes or not profile.source:
            raise ValueError("expected owner's immutable source")
        stamp = object()
        record = (stamp, owner, profile, RunPort(owner))
        with self._mutex:
            self._binding = record
        return stamp

    def withdraw(self, stamp):
        with self._mutex:
            if self._binding is None or self._binding[0] is not stamp:
                return False
            self._binding = None
            return True

    def read(self, stamp, run):
        with self._mutex:
            record = self._binding
            if record is None or record[0] is not stamp:
                return None
        _, owner, profile, port = record
        if owner.profile is not profile:
            return None
        ticket = port.bind(run)
        if ticket is None:
            return None
        result = port.take(ticket)
        if result is None:
            return None
        response = Reading(profile.revision, profile.board, profile.page,
                           sha256(profile.source).hexdigest(), run, result)
        with self._mutex:
            if self._binding is record and owner.profile is profile:
                return response
            return None
