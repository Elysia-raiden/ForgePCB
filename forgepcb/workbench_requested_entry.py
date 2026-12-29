"""Opt-in, process-owned source wiring for one pinned Workbench open."""

from dataclasses import dataclass

from .workbench_decisions import hosted_requested_direction_reader
from .workbench_requested_original import RequestedOriginalFence, hosted_requested_original_reader
from .workbench_requested_status import hosted_requested_status_reader


@dataclass(frozen=True, repr=False)
class RequestedProviders:
    """Live callbacks supplied by independent owners, never by CLI or data files."""

    request_observe: object
    original_lookup: object = None
    fragment_authorize: object = None
    fence: RequestedOriginalFence | None = None
    status_lookup: object = None
    status_observe: object = None


class PinnedRequestedSources:
    def __init__(self, providers, pin):
        if type(pin) is not str or not pin:
            raise ValueError("an exact initial Workspace pin is required")
        if type(providers) is not RequestedProviders or not callable(providers.request_observe):
            raise TypeError("a live request owner is required")
        original = (providers.original_lookup, providers.fragment_authorize, providers.fence)
        has_original = any(value is not None for value in original)
        if has_original and (not all(callable(value) for value in original[:2])
                             or type(providers.fence) is not RequestedOriginalFence):
            raise TypeError("original delivery requires both owners and their shared fence")
        status = (providers.status_lookup, providers.status_observe)
        has_status = any(value is not None for value in status)
        if has_status and not all(callable(value) for value in status):
            raise TypeError("status needs its own retained reference and live owner")

        self._active = True
        self._pin = pin
        self._fence = providers.fence

        def during_open(callback):
            def read(*args):
                if not self._active:
                    return None
                observed = callback(*args)
                return observed if self._active else None
            return read

        self.readers = {
            "current_request_reader": hosted_requested_direction_reader(
                observe=during_open(providers.request_observe), original_fence=providers.fence)}
        if has_original:
            self.readers["current_request_original_reader"] = hosted_requested_original_reader(
                lookup=during_open(providers.original_lookup),
                authorize=during_open(providers.fragment_authorize), fence=providers.fence)
        if has_status:
            self.readers["current_request_status_reader"] = hosted_requested_status_reader(
                lookup=during_open(providers.status_lookup), observe=during_open(providers.status_observe))

    def keep_for(self, pin):
        """Missing or different snapshots permanently end this exact binding."""
        if pin != self._pin:
            self.retire()
        return self._active

    def retire(self):
        """Never reuse callbacks after a switch, same-workspace reopen or close."""
        if self._active:
            self._active = False
            if self._fence is not None:
                with self._fence.change_request():
                    pass


def attach(provider, service, pin):
    """Consult only the explicitly injected owner for the actual opened service."""
    if not callable(provider):
        return None
    try:
        providers = provider(service, pin)
        return PinnedRequestedSources(providers, pin) if providers is not None else None
    except Exception:
        # A malformed/unavailable host must not grant partial access or extract
        # provider error details into the Workbench output.
        return None
