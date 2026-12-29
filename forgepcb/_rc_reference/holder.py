"""Private in-process display. The trusted caller supplies independent saved-run pins."""
from dataclasses import dataclass
from hashlib import sha256
import re
from threading import Lock

from .current import CurrentSlice
from .reference_view import Phase, Selection, project


class SavedOwner:
    """A saved-source owner implements the run protocol and is born into this lane.

    This is a private type boundary for trusted Python code, not a grant or a
    substitute for authenticating capture evidence at the composition root.
    """
    __slots__ = ()


@dataclass(frozen=True, slots=True)
class SavedRun:
    """Independent registration supplied by the trusted holder caller."""
    owner_id: str
    selection: Selection
    ac_sha256: str
    step_sha256: str


_SHA256 = re.compile(r"[0-9a-f]{64}")
_SAVED_PHASES = (Phase.NOMINAL, Phase.SAVED_EDIT, Phase.RESTORE)


def _is_saved(owner):
    # The actual class is authoritative, not an owner-provided marker property.
    return issubclass(type(owner), SavedOwner)


def _bound(owner, pin, selection, ac, step):
    if pin is None:
        return (not _is_saved(owner) and selection.phase is not Phase.SAVED_EDIT
                and getattr(owner, "saved_registration", None) is None)
    if (not _is_saved(owner) or type(pin) is not SavedRun
            or type(pin.selection) is not Selection or pin.selection != selection
            or type(pin.owner_id) is not str or not pin.owner_id or pin.owner_id != owner.identity
            or selection.phase not in _SAVED_PHASES
            or (ac, step) != (pin.ac_sha256, pin.step_sha256)
            or ac == step or not all(_SHA256.fullmatch(v) for v in (ac, step))):
        return False
    p = owner.profile
    return (type(p.source) is bytes and sha256(p.source).hexdigest() == selection.source_sha256
            and (p.revision, p.board, p.page) == (selection.revision, selection.board, selection.page))


class CardHolder:
    def __init__(self):
        self._lock = Lock()
        self._current = None
        self._reader = CurrentSlice()

    def select(self, owner, selection, ac_digest, step_digest):
        """Legacy selection; never accepts a saved-source owner or a claimed pin."""
        return self._select(owner, None, selection, ac_digest, step_digest)

    def select_saved(self, owner, pin, selection, ac_digest, step_digest):
        """Trusted composition root only; pins must not come from the read request."""
        if type(pin) is not SavedRun:
            raise ValueError("saved run registration mismatch")
        return self._select(owner, pin, selection, ac_digest, step_digest)

    def _select(self, owner, pin, selection, ac_digest, step_digest):
        if type(selection) is not Selection or not all(type(x) is str for x in (ac_digest, step_digest)):
            raise ValueError("invalid reference")
        with self._lock:
            profile = owner.profile
            if not _bound(owner, pin, selection, ac_digest, step_digest) or owner.profile is not profile:
                raise ValueError("saved run registration mismatch")
            stamp = self._reader.activate(owner, profile)
            self._current = (stamp, selection, ac_digest, step_digest, owner, profile, pin)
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
        _, selection, ac, step, owner, profile, pin = active
        if owner.profile is not profile or not _bound(owner, pin, selection, ac, step):
            return None
        reading = self._reader.read(stamp, selection.run)
        card = project(reading, selected=selection)
        if card is None:
            return None
        rows = card["measurements"]
        if any(rows[k]["retained_samples_sha256"] != v for k, v in (("ac", ac), ("step", step))):
            return None
        with self._lock:
            if self._current is not active or owner.profile is not profile:
                return None
            return card if _bound(owner, pin, selection, ac, step) else None
