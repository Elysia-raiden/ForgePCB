"""Explicit, host-only processing controls for the verified milestone lane."""
from uuid import uuid4

from .logical_direction_consumption import Consumption, Ticket


_STATES = {"PENDING": "待提示", "PROMPTED": "已提示", "VIEWED": "已读",
           "DEFERRED": "延期", "HANDLED": "已处理（不等于已解决）"}
_ACTIONS = {
    "PROMPT": ("记已提示", {"PENDING"}),
    "VIEW": ("记已读", {"PENDING", "PROMPTED"}),
    "DEFER": ("延期到重评", {"PENDING", "PROMPTED", "VIEWED"}),
    "HANDLE": ("记已处理", {"PENDING", "PROMPTED", "VIEWED", "DEFERRED"}),
    "REOPEN": ("取消延期，回到待提示", {"DEFERRED"}),
}


def _same_cut(ticket, snapshot):
    return (type(ticket) is Ticket and type(ticket.cut.generation) is int and all(
        getattr(ticket.cut, field) == snapshot[field]
        for field in ("project_id", "pin", "revision", "generation", "event_checkpoint")))


class MilestoneActions:
    """Dedicated controls: a direction read never marks, handles, or prompts."""
    def __init__(self, page, pane, controller):
        if type(controller) is not Consumption:
            raise TypeError("must use the independent host milestone processing controller")
        self.page, self.controller = page, controller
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
        self.reset()

    def reset(self):
        self.bound = self.pending = None
        self.command.set("")
        self.picker.configure(values=(), state="disabled")
        self.record_button.configure(state="disabled")
        linked = self.page.app.snapshot is not None and self.page.app.service is not None
        self.read_button.configure(state="normal" if linked else "disabled")
        self.label.set("里程碑处理：未核（不适用于其它触发）")

    def _sync(self, service, snapshot, view):
        if not self.page._window_is(service, snapshot):
            return
        if view.state not in _STATES or not _same_cut(view.ticket, snapshot):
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
        self.reset()
        if snapshot is None or service is None or not self.page._check_window_pin(service, snapshot):
            return
        self._sync(service, snapshot, self.controller.read(service))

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
        try:
            reply = self.controller.act(service, expected=ticket, action=action, operation_id=self.pending[1])
        except (OSError, RuntimeError):
            # A failure after recording is not proof of failure; retain this
            # same explicit operation ID for a retry on this window and subject.
            self.label.set("里程碑处理结果未核：重试同一动作，或重新读取记录。")
            return
        if not self.page._window_is(service, snapshot):
            self.reset()
            return
        if reply.state == "RECORDED" and reply.receipt is not None:
            self.read()
        else:
            self.reset()
            self.label.set("里程碑处理未记入：请先重新读取当前授权与状态。")
