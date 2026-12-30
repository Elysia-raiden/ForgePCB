"""Owner-local, one-way veto; this module cannot grant, attach or deliver."""
from dataclasses import dataclass, replace
from enum import Enum
from string import hexdigits
from threading import Lock

from .live_page_sample import PageSample, observed_change


@dataclass(frozen=True, slots=True)
class ReaderPin:
    """Canonical owner handle and scope pinned independently of the payload."""
    link: object
    session: str
    project: str
    page: str
    tab: str
    target: str


@dataclass(frozen=True, slots=True)
class CheckedRead:
    """Trusted reader output; ordinal belongs to its requests, not the source revision."""
    pin: ReaderPin
    ordinal: int
    sample: PageSample


class Outcome(Enum):
    NO_OBSERVED_CHANGE = "no_observed_change"  # Never authorization or freshness.
    MISSING_SAMPLE = "missing_or_unchecked_sample"
    SCOPE_CHANGED = "owner_or_scope_changed"
    SEQUENCE_GAP = "missing_or_repeated_request_ordinal"
    BODY_CHANGED = "observed_body_changed"


def _checked(read):
    if type(read) is not CheckedRead or type(read.pin) is not ReaderPin or type(read.sample) is not PageSample:
        return False
    pin, sample = read.pin, read.sample
    return (
        type(pin.link) is object
        and type(read.ordinal) is int and read.ordinal >= 1
        and all(type(x) is str and bool(x.strip()) for x in (pin.session, pin.project, pin.page, pin.tab, pin.target))
        and all(type(x) is str and len(x) == 64 and all(c in hexdigits for c in x)
                for x in (sample.body_digest, sample.capture_digest))
        and type(sample.page) is str and type(sample.target) is str
        and (sample.page, sample.target) == (pin.page, pin.target)
    )


@dataclass(frozen=True, slots=True)
class VetoState:
    baseline: CheckedRead
    last_ordinal: int
    outcome: Outcome

    @classmethod
    def start(cls, baseline):
        if not _checked(baseline):
            raise ValueError("verified baseline required")
        return cls(baseline, baseline.ordinal, Outcome.NO_OBSERVED_CHANGE)

    def apply(self, read):
        if self.outcome is not Outcome.NO_OBSERVED_CHANGE:
            return self
        if not _checked(read):
            outcome = Outcome.MISSING_SAMPLE
        elif read.pin != self.baseline.pin:  # Exact object sentinel makes link comparison identity-only.
            outcome = Outcome.SCOPE_CHANGED
        elif read.ordinal != self.last_ordinal + 1:
            outcome = Outcome.SEQUENCE_GAP
        elif observed_change(self.baseline.sample, (read.sample,)):
            outcome = Outcome.BODY_CHANGED
        else:
            return replace(self, last_ordinal=read.ordinal)
        return replace(self, outcome=outcome)


class _OwnerWatch:
    """Internal to the issuer; a grant cannot be rebound by the consumer."""
    def __init__(self, authority, grant, initial, scope):
        self._mutex = Lock()
        self._authority = authority
        self._grant = grant
        self._state = initial
        self._scope = scope
        self._pending = None

    def request(self):
        """Only one in-flight read; a lost reply must be reported via observe(None)."""
        from secrets import token_hex
        with self._authority._delivery.hold(), self._mutex:
            if self._pending is not None or self._state.outcome is not Outcome.NO_OBSERVED_CHANGE:
                return None
            with self._authority._lock:
                if self._authority._active(self._grant) is None:
                    return None
            self._pending = token_hex(16)
            return self._pending

    def receive(self, link, session, raw):
        """Consume one actual owner-pipe response. Any correlation gap revokes."""
        from .live_page_sample import from_capture
        with self._authority._delivery.hold(), self._mutex:
            nonce = self._pending
            pin = self._state.baseline.pin
            if type(nonce) is not str or link is not pin.link:
                self._pending = None
                return self._apply(None)
            # Reserve the request without blocking timeout/EOF behind frame parsing.
            parsing = self._pending = object()
        try:
            sample = from_capture(raw, expected=self._scope, session=session, capture_id=nonce)
        except (ValueError, TypeError, RecursionError):
            sample = None
        with self._authority._delivery.hold(), self._mutex:
            if self._pending is not parsing:
                return self._apply(None)
            self._pending = None
            if sample is None:
                return self._apply(None)
            return self._apply(CheckedRead(pin, self._state.last_ordinal + 1, sample))

    def observe(self, checked_read):
        """Trusted adapter only. Do not substitute a sample for a pending pipe response."""
        with self._authority._delivery.hold(), self._mutex:
            if self._pending is not None:
                self._pending = None
                checked_read = None
            return self._apply(checked_read)

    def _apply(self, checked_read):
        prior = self._state
        if prior is None:
            return Outcome.MISSING_SAMPLE
        moved = prior.apply(checked_read)
        if prior.outcome is Outcome.NO_OBSERVED_CHANGE and moved.outcome is not prior.outcome:
            self._authority.revoke(self._grant)
        self._state = moved
        return moved.outcome
