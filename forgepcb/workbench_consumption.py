"""Explicit, host-only processing controls for the verified milestone lane."""
from dataclasses import replace
from uuid import uuid4

from .logical_continuation import Cut
from .logical_direction_consumption import (
    ActionResult, Consumption, MilestoneReceiptClue, MilestoneReceiptRead, Receipt, Ticket, View,
)
from .workbench_processing_display import ProcessingDisplayState, _ProcessingDisplay, _RECEIPT_STATES, _action_outcome


_STATES = {"PENDING": "待提示", "PROMPTED": "已提示", "VIEWED": "已读",
           "DEFERRED": "延期", "HANDLED": "已处理（不等于已解决）"}
_ACTIONS = {
    "PROMPT": ("记已提示", {"PENDING"}),
    "VIEW": ("记已读", {"PENDING", "PROMPTED"}),
    "DEFER": ("延期到重评", {"PENDING", "PROMPTED", "VIEWED"}),
    "HANDLE": ("记已处理", {"PENDING", "PROMPTED", "VIEWED", "DEFERRED"}),
    "REOPEN": ("取消延期，回到待提示", {"DEFERRED"}),
}


_AUTHORITY_UNAVAILABLE = frozenset({
    "no_independent_processing_store", "no_coherent_delivery_authority", "current_processing_authority_unavailable",
})
_REFUSALS = _AUTHORITY_UNAVAILABLE | {
    "invalid_explicit_processing_action", "workspace_binding_unavailable", "cross_ledger_processing_ticket",
    "current_direction_or_scope_unverified", "processing_ticket_not_current", "delivery_authority_or_cut_changed",
    "processing_operation_conflict", "processing_transition_or_capacity_unavailable",
}


def _same_cut(ticket, snapshot):
    return (type(ticket) is Ticket and type(ticket.cut) is Cut and type(ticket.cut.generation) is int and all(
        getattr(ticket.cut, field) == snapshot[field]
        for field in ("project_id", "pin", "revision", "generation", "event_checkpoint")))


class MilestoneActions(_ProcessingDisplay):
    """Dedicated controls: a direction read never marks, handles, or prompts."""
    def __init__(self, page, pane, controller):
        if type(controller) is not Consumption:
            raise TypeError("must use the independent host milestone processing controller")
        self.page, self.controller = page, controller
        self._initialize_display()
        self._receipt_clues = {}
        app = page.app
        panel = self.panel = app.ttk.Frame(pane, padding=(8, 2))
        panel.grid(row=2, column=0, sticky="ew")
        panel.columnconfigure(0, weight=1)
        self.label = app.tk.StringVar(value="")
        app.ttk.Label(panel, textvariable=self.label).grid(row=0, column=0, sticky="w")
        self.read_button = app.ttk.Button(panel, name="read_milestone_processing",
                                           text="读取里程碑处理状态", command=self.read)
        self.read_button.grid(row=0, column=1, sticky="e")
        self.command = app.tk.StringVar(value="")
        actions = app.ttk.Frame(panel)
        actions.grid(row=1, column=0, columnspan=2, sticky="w")
        app.ttk.Label(actions, text="处理动作：").pack(side="left")
        self.picker = app.ttk.Combobox(actions, name="milestone_action", textvariable=self.command,
                                      width=19, state="disabled")
        self.picker.pack(side="left")
        self.picker.bind("<<ComboboxSelected>>", self._selected)
        self.record_button = app.ttk.Button(actions, name="record_milestone_processing",
                                            text="记录所选操作", command=self.act, state="disabled")
        self.record_button.pack(side="left", padx=(4, 0))
        self.receipt_message = app.tk.StringVar(value="")
        app.ttk.Label(panel, textvariable=self.receipt_message, wraplength=360).grid(row=2, column=0, sticky="w")
        self.receipt_button = app.ttk.Button(panel, name="verify_milestone_original_receipt",
                                             text="只读核对一笔原回执", command=self.verify_receipt, state="disabled")
        self.receipt_button.grid(row=2, column=1, sticky="e")
        self.reset()

    def _clear_controls(self):
        self._display_epoch += 1
        self.bound = self.pending = None
        self.command.set("")
        self.picker.configure(values=(), state="disabled")
        self.record_button.configure(state="disabled")
        self.receipt_button.configure(state="disabled")
        self.receipt_message.set("")
        linked = self.page.app.snapshot is not None and self.page.app.service is not None
        self.read_button.configure(state="normal" if linked else "disabled")
        self.label.set("里程碑处理：未核（不适用于其它触发）")

    def _sync(self, service, snapshot, view, epoch):
        if not self._display_is(epoch, service, snapshot):
            return
        if type(view) is not View or view.state not in _STATES or not _same_cut(view.ticket, snapshot):
            reason = ("AUTHORITY_UNAVAILABLE" if type(view) is View and view.reason in _AUTHORITY_UNAVAILABLE
                      else "READ_UNVERIFIED")
            self._not_verified(reason=reason)
            self.label.set("里程碑处理：未核。请重读当前授权、记录与工程。")
            return
        self.bound = (service, snapshot, view.ticket, view.state)
        text = "里程碑处理：" + _STATES[view.state]
        if view.state == "DEFERRED":
            text += "；条件变化时重评。"
        self.label.set(text)
        labels = tuple(label for label, start in _ACTIONS.values() if view.state in start)
        self.picker.configure(values=labels, state="readonly" if labels else "disabled")
        self.command.set("")
        self.record_button.configure(state="disabled")
        self._present_current(service, view.ticket, view.state)
        self._sync_receipt_control()

    def _selection(self):
        if self.bound is None:
            return None
        state = self.bound[-1]
        key = next((key for key, (label, states) in _ACTIONS.items()
                    if self.command.get() == label and state in states), None)
        return key if self.pending is None or self.pending[0] == key else None

    def _selected(self, _event=None):
        self.record_button.configure(state="normal" if self._selection() else "disabled")

    def read(self):
        app = self.page.app
        snapshot, service = app.snapshot, app.service
        epoch = self._begin_read()
        if snapshot is None or service is None or not self.page._check_window_pin(service, snapshot):
            return
        try:
            view = self.controller.read(service)
        except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
            view = None
        self._sync(service, snapshot, view, epoch)

    def _receipt_for_visible_item(self):
        if self.bound is None:
            return None
        service, snapshot, ticket, _state = self.bound
        if not self.page._window_is(service, snapshot):
            return None
        group = self._operation_context(service, ticket)
        return next(((op, clue) for op, clue in self._receipt_clues.items()
                     if op in self._unconfirmed and op.context == group
                     and (clue.cut, clue.item_sha, clue.ledger_id) == (ticket.cut, ticket.item_sha, ticket.ledger_id)
                     and (clue.ticket_sha, clue.action, clue.operation_id)
                     == (op.ticket_sha, op.action, op.operation_id)), None)

    def _sync_receipt_control(self):
        candidate = self._receipt_for_visible_item()
        self.receipt_button.configure(state="normal" if candidate else "disabled")
        if candidate is not None:
            self.receipt_message.set("待核原回执：" + _ACTIONS[candidate[1].action][0] + "。")
        return candidate

    def verify_receipt(self):
        candidate = self._receipt_for_visible_item()
        if candidate is None:
            return False
        operation, clue = candidate
        service, snapshot, _ticket, _state = self.bound
        if not self.page._check_window_pin(service, snapshot):
            return False
        epoch = self._display_epoch
        try:
            result = self.controller.read_receipt(service, clue=clue)
        except (OSError, RuntimeError):
            result = None
        if not self._display_is(epoch, service, snapshot) or self._receipt_for_visible_item() != candidate:
            return False
        receipt = result.receipt if type(result) is MilestoneReceiptRead else None
        if not (type(receipt) is Receipt and result.state == "VERIFIED" and result.read_only is True
                and result.clue == clue and (receipt.operation_id, receipt.item_sha, receipt.state)
                == (clue.operation_id, clue.item_sha, _RECEIPT_STATES[clue.action])
                and type(receipt.version) is int and receipt.version > clue.version):
            self.receipt_message.set("原回执未核；不表示未记入。没有重送。")
            return False

        self._receipt_clues.pop(operation, None)
        self._unconfirmed.discard(operation)
        if self.pending == (clue.action, clue.operation_id):
            # This is the pre-action binding. The historical receipt does not
            # tell us the current item state or give us authority to act again.
            self.bound = self.pending = None
            self.command.set("")
            self.picker.configure(values=(), state="disabled")
            self.record_button.configure(state="disabled")
            self.label.set("里程碑处理：请显式重读当前状态。")
        another = any(other.context == operation.context for other in self._unconfirmed)
        message = "原回执已核：原操作已记入，不等于工程问题已解决。"
        if self._sync_receipt_control() is not None:
            message += " 另有原回执待核。"
        self.receipt_message.set(message)
        self._present(replace(self.display_state, pending_reply=another))
        return True

    def act(self):
        if self.bound is None:
            return
        service, snapshot, ticket, _state = self.bound
        if not self.page._window_is(service, snapshot):
            self.reset()
            return
        action = self._selection()
        if action is None:
            return
        if self.pending is None:
            self.pending = (action, "workbench-" + uuid4().hex)
        epoch, operation_id = self._display_epoch, self.pending[1]
        operation = self._operation(service, ticket, action, operation_id)
        clue = self.controller.receipt_clue(ticket, action=action, operation_id=operation_id)
        try:
            reply = self.controller.act(service, expected=ticket, action=action, operation_id=operation_id)
        except (OSError, RuntimeError):
            reply = None
        outcome = _action_outcome(reply, ActionResult, Receipt, _REFUSALS, ticket, action, operation_id)
        already_pending = self._observe_outcome(operation, outcome)
        if outcome == "REPLY_UNCERTAIN" and type(clue) is MilestoneReceiptClue:
            self._receipt_clues[operation] = clue
        elif outcome == "RECORDED":
            self._receipt_clues.pop(operation, None)
        if not self._display_is(epoch, service, snapshot):
            return
        if outcome == "RECORDED":
            self.read()
        elif outcome == "RECORD_NOT_WRITTEN":
            self._clear_controls()
            if already_pending:
                # Today's refusal is not an answer to the earlier submission.
                self.label.set("里程碑处理：未核，请重读当前授权与状态。")
            else:
                self.label.set("里程碑处理未记入：请先重新读取当前授权与状态。")
            reason = "AUTHORITY_UNAVAILABLE" if reply.reason in _AUTHORITY_UNAVAILABLE else "READ_UNVERIFIED"
            self._not_verified(reason=reason, outcome="NONE" if already_pending else outcome)
        else:
            self.label.set("里程碑处理：上次读取为" + _STATES[_state] + "。")
            if self._sync_receipt_control() is None:
                self.receipt_message.set("原回执未核；请重读当前授权。")
            self._present(replace(self.display_state, freshness="LAST_READ", pending_reply=True))
