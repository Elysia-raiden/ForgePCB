"""Explicit presentation and processing of a trusted periodic matter only."""

from dataclasses import replace
from uuid import uuid4

from .logical_direction_matters import PeriodicBasisEvidence, PeriodicCoverage, PeriodicRead, PeriodicSubject
from .logical_direction_triggers import PeriodicProgress
from .logical_periodic_consumption import (
    PeriodicActionResult, PeriodicConsumption, PeriodicItemView, PeriodicReceipt, PeriodicTicket, PeriodicView,
)
from .workbench_decisions import _decision_projection, _stamp
from .workbench_processing_display import ProcessingDisplayState, _ProcessingDisplay, _action_outcome


_STATES = {
    "PENDING": "待提示", "PROMPTED": "已提示，未读",
    "VIEWED": "已读，未处理", "DEFERRED": "已延期，条件变化时重评",
    "HANDLED": "已处理（不等于已解决）", "REASSESS": "前提有变或不可比，待重评",
}
_ACTIONS = {
    "PROMPT": ("记已提示", {"PENDING"}),
    "VIEW": ("记已读", {"PENDING", "PROMPTED", "REASSESS"}),
    "DEFER": ("延期到重评", {"PENDING", "PROMPTED", "VIEWED", "REASSESS"}),
    "HANDLE": ("记已处理", {"PENDING", "PROMPTED", "VIEWED", "DEFERRED", "REASSESS"}),
    "REOPEN": ("取消延期，回到待提示", {"DEFERRED"}),
}


_AUTHORITY_UNAVAILABLE = frozenset({
    "no_independent_periodic_store", "no_coherent_periodic_delivery_authority",
    "current_periodic_processing_permission_unavailable",
})
_NATIVE_AUTHORITY_UNAVAILABLE = {"current_matter_authority_unavailable", "current_review_authority_unavailable"}
_REFUSALS = _AUTHORITY_UNAVAILABLE | {
    "invalid_explicit_periodic_action", "unrecognized_periodic_ledger_reference", "periodic_workspace_binding_unavailable",
    "cross_ledger_periodic_ticket", "native_periodic_reader_unavailable", "current_verified_periodic_item_unavailable",
    "periodic_ticket_not_current", "periodic_delivery_authority_or_cut_changed", "periodic_operation_id_conflict",
    "periodic_transition_or_capacity_unavailable", "unrecognized_periodic_ledger_version",
}


def _project(view, snapshot):
    if type(view) is not PeriodicView or view.state != "CURRENT":
        return None
    item = view.item
    if type(item) is not PeriodicItemView or item.state not in _STATES or type(item.ticket) is not PeriodicTicket:
        return None
    ticket, review = item.ticket, view.review
    cut = ticket.cut
    if (cut is None or review is None or cut != review.cut or ticket.round_id != review.round_id
            or type(cut.generation) is not int
            or (cut.project_id, cut.pin, cut.revision, cut.generation, cut.event_checkpoint) != _stamp(snapshot)):
        return None
    if not review.causes or any(row.kinds != ("PERIODIC",) for row in review.causes):
        return None
    rendered, scoped = _decision_projection("direction", review, snapshot)
    if not scoped:
        return None
    coverage = view.coverage
    if coverage is None or coverage.state not in ("COMPLETE", "TRUNCATED"):
        return None
    count, first, missing = (coverage.completed_windows, coverage.first_returned_number,
                             coverage.omitted_before)
    if (any(type(number) is not int for number in (count, first, missing))
            or not 1 <= first <= count or first != missing + 1
            or (coverage.state == "TRUNCATED") != (missing > 0)):
        return None
    summary = f"累计完成 {count} 个周期窗口；当前只可处理最新窗口。"
    if missing:
        summary += f" 有 {missing} 个较早窗口未展开，不表示已处理。"
    elif count > 1:
        summary += " 较早窗口的处理状态未核。"
    progress = view.progress
    if progress is not None:
        counted = _count_projection(progress, coverage)
        if counted is None:
            return None
        summary = counted + "\n" + summary
    evidence = _basis_note(view.basis_evidence)
    if evidence:
        summary += "\n" + evidence
    return item, summary, rendered


def periodic_direction_reader(*, authorize):
    """Adapt an explicit independent direction host; does not supply processing."""
    from .logical_direction_matters import read_periodic

    if not callable(authorize):
        raise TypeError("periodic direction reads require an independent host")
    return lambda service: read_periodic(service, authorize=authorize)


def _progress_projection(value, snapshot):
    if type(value) is not PeriodicRead or value.state != "CURRENT":
        return None
    progress, subject, coverage = value.progress, value.subject, value.coverage
    if (type(progress) is not PeriodicProgress or type(subject) is not PeriodicSubject
            or type(coverage) is not PeriodicCoverage or subject.coverage != coverage):
        return None
    cut = subject.cut
    if (type(cut.generation) is not int
            or (cut.project_id, cut.pin, cut.revision, cut.generation, cut.event_checkpoint) != _stamp(snapshot)):
        return None
    text = _count_projection(progress, coverage)
    evidence = _basis_note(value.basis_evidence)
    return text + "\n" + evidence if text and evidence else text


def _basis_note(evidence):
    if type(evidence) is not PeriodicBasisEvidence:
        return None
    return {
        ("CONSERVATIVE", "source_reference_ambiguous"):
            "来源范围不能证实：同一引用存在多个版本，需要复核其是否参与比较。",
        ("CONSERVATIVE", "source_dependency_scope_not_closed"):
            "相关依赖范围没有核齐，不能假定旧处理适用于当前版本。",
        ("CONSERVATIVE", "source_membership_unverified"):
            "关联资料的取用范围未核清，暂不能排除对比较的影响。",
        ("UNVERIFIED", "related_fact_or_lock_unverified"):
            "相关事实或锁的依据未核齐，不沿用旧的比较结论。",
        ("UNVERIFIED", "current_comparison_unverified"):
            "当前比较依据未核齐，需要重新读取或补证。",
    }.get((evidence.state, evidence.reason))


def _count_projection(progress, coverage):
    if type(progress) is not PeriodicProgress:
        return None
    n, threshold, windows = progress.effective_commits, progress.threshold, progress.completed_windows
    if (any(type(count) is not int for count in (n, threshold, windows))
            or n < 0 or threshold < 1 or windows != n // threshold
            or coverage.completed_windows != windows
            or progress.state != ("DUE" if windows else "WAITING")):
        return None
    return (f"周期进度：同范围已核 {n} 次有效确认，完成 {windows} 窗；"
            f"下一窗 {n % threshold}/{threshold}。")


class PeriodicActions(_ProcessingDisplay):
    """Do not infer periodic permission from ordinary direction or milestone reads."""

    def __init__(self, page, pane, controller, *, reader=None):
        if controller is not None and type(controller) is not PeriodicConsumption:
            raise TypeError("must use the independent host periodic processing controller")
        if reader is not None and not callable(reader):
            raise TypeError("periodic reader must be an explicit host callback")
        self.page, self.controller, self.reader = page, controller, reader
        self._initialize_display()
        app = page.app
        panel = self.panel = app.ttk.Frame(pane, padding=(8, 2))
        panel.grid(row=3, column=0, sticky="ew")
        panel.columnconfigure(0, weight=1)
        self.label = app.tk.StringVar()
        label = app.ttk.Label(panel, textvariable=self.label, wraplength=355)
        label.grid(row=0, column=0, sticky="w")
        self.read_button = app.ttk.Button(panel, name="read_periodic_processing",
                                          text="读取周期处理状态", command=self.read)
        self.read_button.grid(row=0, column=1, sticky="e")
        actions = app.ttk.Frame(panel)
        actions.grid(row=1, column=0, columnspan=2, sticky="w")
        app.ttk.Label(actions, text="周期动作：").pack(side="left")
        self.command = app.tk.StringVar()
        self.picker = app.ttk.Combobox(actions, name="periodic_action", textvariable=self.command,
                                      width=19, state="disabled")
        self.picker.pack(side="left")
        self.picker.bind("<<ComboboxSelected>>", self._selected)
        self.record_button = app.ttk.Button(actions, name="record_periodic_processing",
                                            text="记录周期操作", command=self.act, state="disabled")
        self.record_button.pack(side="left", padx=(4, 0))
        self.reset()

    def _clear_controls(self):
        self._display_epoch += 1
        self.bound = self.pending = None
        self.command.set("")
        self.picker.configure(values=(), state="disabled")
        self.record_button.configure(state="disabled")
        app = self.page.app
        self.read_button.configure(state="normal" if app.snapshot is not None and app.service is not None
                                   else "disabled")
        self.label.set("周期处理：未核。")

    def _selection(self):
        if self.bound is None:
            return None
        item = self.bound[-1]
        selection = next((key for key, (label, states) in _ACTIONS.items()
                          if self.command.get() == label and item.state in states), None)
        return selection if self.pending is None or self.pending[0] == selection else None

    def _selected(self, _event=None):
        self.record_button.configure(state="normal" if self._selection() else "disabled")

    def read(self):
        app = self.page.app
        service, snapshot = app.service, app.snapshot
        epoch = self._begin_read()
        # Clear the previous periodic advice before any external call. No
        # other cause's history can authorize or suppress this explicit read.
        self.page._write("周期处理：正在读取当前独立宿主授权与记录。")
        if service is None or snapshot is None or not self.page._check_window_pin(service, snapshot):
            return
        view = independent = None
        try:
            view = self.controller.read(service) if self.controller is not None else None
            projection = _project(view, snapshot)
            if not self._display_is(epoch, service, snapshot):
                return
            independent = self.reader(service) if projection is None and self.reader is not None else None
            progress = _progress_projection(independent, snapshot)
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            projection = progress = None
        if not self._display_is(epoch, service, snapshot):
            return
        if projection is None:
            waiting = (progress is not None and independent.reason == "periodic_threshold_not_reached"
                       and independent.progress.state == "WAITING" and independent.windows == ()
                       and independent.coverage == PeriodicCoverage("COMPLETE", 0, None, 0)
                       and independent.subject.round_id is None and independent.subject.item_seal is None)
            if waiting:
                text = "周期处理：当前没有达到阈值的待处理事项。"
                self.label.set(text)
                self.page._write(progress + "\n\n" + text)
                # An independent count is not a current processing grant
                # and does not acknowledge an earlier operation.
                self._present(ProcessingDisplayState("CURRENT", reason="NO_CURRENT_ITEM"))
                return
            reason = "READ_UNVERIFIED"
            if (self.controller is None or type(view) is PeriodicView and view.reason in _AUTHORITY_UNAVAILABLE
                    or type(independent) is PeriodicRead and independent.reason in _NATIVE_AUTHORITY_UNAVAILABLE):
                reason = "AUTHORITY_UNAVAILABLE"
            self._not_verified(reason=reason)
            self.page._write((progress + "\n\n" if progress else "")
                             + "周期处理：未核，或当前没有可处理的已核窗口。")
            return
        item, summary, rendered = projection
        self.bound = (service, snapshot, item)
        self.label.set("周期处理：" + _STATES[item.state])
        self.page._write(rendered + "\n\n" + summary + "\n处理记录不表示解决或采用建议。")
        labels = tuple(label for label, states in _ACTIONS.values() if item.state in states)
        self.picker.configure(values=labels, state="readonly" if labels else "disabled")
        self._present_current(service, item.ticket, item.state)

    def act(self):
        selection = self._selection()
        if selection is None:
            return
        service, snapshot, item = self.bound
        if not self.page._window_is(service, snapshot):
            self.reset()
            return
        if self.pending is None:
            self.pending = (selection, "workbench-periodic-" + uuid4().hex)
        epoch, operation_id = self._display_epoch, self.pending[1]
        operation = self._operation(service, item.ticket, selection, operation_id)
        try:
            reply = self.controller.act(service, expected=item.ticket, action=selection, operation_id=operation_id)
        except (OSError, RuntimeError):
            reply = None
        outcome = _action_outcome(reply, PeriodicActionResult, PeriodicReceipt, _REFUSALS,
                                  item.ticket, selection, operation_id)
        already_pending = self._observe_outcome(operation, outcome)
        if not self._display_is(epoch, service, snapshot):
            return
        if outcome == "RECORDED":
            self.read()
        elif outcome == "RECORD_NOT_WRITTEN":
            self._clear_controls()
            self.page._write("周期处理：未核，请重读当前授权与记录。" if already_pending
                             else "周期操作未记入。请重读当前授权与记录。")
            reason = "AUTHORITY_UNAVAILABLE" if reply.reason in _AUTHORITY_UNAVAILABLE else "READ_UNVERIFIED"
            self._not_verified(reason=reason, outcome="NONE" if already_pending else outcome)
        else:
            self.label.set("周期处理结果未核：可重试同一操作，或重读。")
            self._present(replace(self.display_state, freshness="LAST_READ", pending_reply=True))
