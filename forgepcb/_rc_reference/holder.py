"""Local display only. Trusted operator registers each frozen cut; no public inputs."""
from threading import Lock
from .current import CurrentSlice
from .reference_view import Selection, project


class CardHolder:
    def __init__(self):
        self._lock = Lock()
        self._current = None
        self._reader = CurrentSlice()

    def select(self, owner, selection, ac_digest, step_digest):
        if type(selection) is not Selection or not all(type(x) is str for x in (ac_digest, step_digest)):
            raise ValueError("invalid reference")
        profile = owner.profile
        with self._lock:
            stamp = self._reader.activate(owner, profile)
            self._current = (stamp, selection, ac_digest, step_digest, owner, profile)
            return stamp

    def withdraw(self, stamp):
        with self._lock:
            if not self._reader.withdraw(stamp):
                return False
            self._current = None
            return True

    def card(self, stamp):
        with self._lock:
            active = self._current
            if not active or stamp is not active[0]:
                return None
        _, selection, ac, step, owner, profile = active
        reading = self._reader.read(stamp, selection.run)
        card = project(reading, selected=selection)
        if card is None:
            return None
        rows = card["measurements"]
        if any(rows[k]["retained_samples_sha256"] != v for k,v in (("ac",ac),("step",step))):
            return None
        with self._lock:
            return card if self._current is active and owner.profile is profile else None
