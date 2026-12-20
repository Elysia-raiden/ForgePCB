"""Explicit host-only status lookup; this panel has no processing actions."""
from collections.abc import Callable
from dataclasses import dataclass

from . import logical_requested_status as status
from .logical_requested import RequestedSubject
from .transactions import Workspace


@dataclass(frozen=True, repr=False)
class _StatusReader:
    lookup: Callable[[status.RequestStatusSelection], status.RequestStatusPermission | None]
    observe: Callable[[Workspace], status.RequestStatusAccess | None]

    def __call__(self, service, *, expected):
        denied = status.RequestedStatus("UNVERIFIED", "requested_status_unverified")
        if type(expected) is not status.RequestStatusSelection:
            return denied
        try:
            retained = self.lookup(expected)
            if type(retained) is not status.RequestStatusPermission or retained.selection != expected:
                return denied
            return status.read_status(service, binding=retained.binding, ledger=retained.ledger,
                                      expected=expected, observe=self.observe)
        except Exception:
            return denied


def hosted_requested_status_reader(*, lookup, observe):
    """Use a host's retained exact ledger/ref and its distinct live read consent.

    Lookup accepts an exact non-actionable selection. It locates independent
    inputs; only the service's fresh coherent observation grants disclosure.
    """
    if not callable(lookup) or not callable(observe):
        raise TypeError("independent REQUESTED status reference and observer required")
    return _StatusReader(lookup, observe)


@dataclass(frozen=True, repr=False)
class RequestedAdvice:
    text: str
    notice: str
    subject: RequestedSubject | None = None
    selection: status.RequestStatusSelection | None = None


_LABEL = {"PENDING": "待处理", "HANDLED": "已处理"}


class RequestedStatusControls:
    def __init__(self, page, shelf, reader):
        self.page, self.shelf, self.reader = page, shelf, reader
        self._bound = None
        self.state = "UNVERIFIED"
        self.button = page.app.ttk.Button(shelf.frame, name="verify_requested_processing_status",
                                          text="核对处理状态", state="disabled", command=self.verify)
        self.button.grid(row=2, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.button.grid_remove()

    @classmethod
    def connect(cls, page, shelf, reader):
        return cls(page, shelf, reader) if type(reader) is _StatusReader else None

    def clear(self):
        if self._bound is not None:
            self.shelf.items.item("requested", values=("未核", ""))
        self._bound = None
        self.state = "UNVERIFIED"
        self.button.configure(state="disabled")
        self.button.grid_remove()

    def bind(self, service, snapshot, advice):
        if advice.selection is not None and self._selected():
            self._bound = (service, snapshot, advice)
            self.state = "UNVERIFIED"
            self.button.grid()
            self.button.configure(state="normal")

    def _selected(self):
        return (self.shelf.selected == "requested" and self.shelf.items.selection() == ("requested",)
                and getattr(self.page, "_detail_kind", None) == "requested")

    def _still_current(self, binding):
        return (self._bound is binding and self._selected()
                and self.page._window_is(binding[0], binding[1]))

    def _show(self, advice, state, *, reading=False):
        self.state = state
        label = _LABEL.get(state, "未核")
        display = f"{label}（本次只读核对，不表示工程问题已解决）" if state in _LABEL else label
        if reading:
            display = "未核（正在核对）"
        self.page._set_requested_detail(advice, display)
        self.shelf.items.item("requested", values=(f"已核只读建议；处理{label}", ""))

    def verify(self):
        binding = self._bound
        if binding is None or not self._still_current(binding):
            return False
        service, snapshot, advice = binding
        self._show(advice, "UNVERIFIED", reading=True)
        if not self.page._check_window_pin(service, snapshot) or not self._still_current(binding):
            return False
        report = self.reader(service, expected=advice.selection)
        if not self._still_current(binding):
            return False
        if (type(report) is status.RequestedStatus and report.state == "CURRENT"
                and report.reason == "requested_status_verified" and report.item_state in _LABEL):
            # The real paired read is the final external authority on success.
            self._show(advice, report.item_state)
            return True

        # The status service intentionally withholds why a read failed.
        # Only independently re-read REQUESTED on this failure branch, never
        # look at another reason's permit, infer a status, or keep revoked text.
        current = self.page._request_advice(service, snapshot)
        if not self._still_current(binding):
            return False
        if current is not None and current.subject == advice.subject:
            if current.selection != advice.selection:
                # A changed comparison basis is not a status for the old
                # selection. Do not automatically bind it to this button.
                self.clear()
            self._show(current, "UNVERIFIED")
            return False
        if not self.page._check_window_pin(service, snapshot) or not self._still_current(binding):
            return False
        self.clear()
        self.page._set_requested_detail(None, "未核")
        return False
