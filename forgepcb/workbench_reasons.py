"""One explicit, keyboard-reachable reason selector; it owns no host authority."""

_LABELS = {
    "milestone": "里程碑",
    "periodic": "周期",
    "requested": "主动请求",
    "anomaly": "反复失败",
}

_ITEM_STATES = {
    "PENDING": "待提示", "PROMPTED": "已提示", "VIEWED": "已查看",
    "DEFERRED": "已延期", "HANDLED": "已处理", "REASSESS": "待重评",
}
_UNVERIFIED_REASONS = {
    "AUTHORITY_UNAVAILABLE": "未核：当前处理入口不可用",
    "READ_UNVERIFIED": "未核：未能核对当前记录",
}


def _processing_summary(state):
    if state.reason == "NO_CURRENT_ITEM" and state.freshness in ("CURRENT", "LAST_READ"):
        summary = "当前无待处理事项" if state.freshness == "CURRENT" else "无待处理事项"
    elif state.reason == "VERIFIED" and state.freshness in ("CURRENT", "LAST_READ"):
        summary = _ITEM_STATES.get(state.item_state, "未核")
    else:
        summary = _UNVERIFIED_REASONS.get(state.reason, "未核")
    return f"上次读取：{summary}" if state.freshness == "LAST_READ" else summary


def _receipt_summary(state):
    if state.outcome == "RECORD_NOT_WRITTEN":
        return "本次未记入；仍有回执未核" if state.pending_reply else "本次操作未记入"
    return "有操作回执未核" if state.pending_reply else ""


class ReasonShelf:
    def __init__(self, page, pane, *, readers, processing, read_only):
        self.page = page
        self.readers = dict(readers)
        self.processing = dict(processing)
        self.read_only = dict(read_only)
        self.selected = None
        app = page.app
        self.frame = app.ttk.Frame(pane, padding=(8, 2))
        self.frame.grid(row=4, column=0, sticky="ew")
        self.frame.columnconfigure(0, weight=1)
        self.items = app.ttk.Treeview(self.frame, name="decision_reasons", columns=("state", "receipt"),
                                      height=len(_LABELS), selectmode="browse")
        self.items.heading("#0", text="原因")
        self.items.heading("state", text="事项状态")
        self.items.heading("receipt", text="操作回执")
        self.items.column("#0", width=105, minwidth=85, stretch=False)
        self.items.column("state", width=210, minwidth=155)
        self.items.column("receipt", width=170, minwidth=140)
        for key, label in _LABELS.items():
            self.items.insert("", "end", iid=key, text=label, values=("未核", ""))
        self.items.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.items.bind("<<TreeviewSelect>>", self._selected)
        self.read_button = app.ttk.Button(self.frame, name="read_selected_reason", text="读取所选原因",
                                          command=self.read, state="disabled")
        self.read_button.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.help = app.tk.StringVar(value="")
        app.ttk.Label(self.frame, textvariable=self.help, wraplength=265).grid(row=1, column=1, sticky="e")
        for key, controller in self.processing.items():
            controller.observe_display(lambda state, reason=key: self._sync_processing(reason, state))
            controller.read_button.grid_remove()
        self.reset()

    def _sync_processing(self, reason, state):
        if self.items.exists(reason):
            self.items.item(reason, values=(_processing_summary(state), _receipt_summary(state)))

    def _valid_to_read(self):
        app = self.page.app
        return (app.snapshot is not None and app.service is not None
                and self.selected in self.readers and callable(self.readers[self.selected]))

    def _controls(self):
        for key, controller in self.processing.items():
            if key == self.selected:
                controller.panel.grid()
            else:
                controller.panel.grid_remove()
        enabled = self._valid_to_read()
        self.read_button.configure(state="normal" if enabled else "disabled")
        self.help.set("选择原因不会查询或记账。" if enabled else "没有选中可读取的独立入口。")

    def reset(self):
        self.selected = None
        active = self.items.selection()
        if active:
            self.items.selection_remove(*active)
        for reason in _LABELS:
            self.items.item(reason, values=("未核", ""))
        self._controls()

    def keep_requested(self):
        """Retain a revalidated row, leaving its content and actions unread."""
        self.selected = "requested"
        self.items.selection_set("requested")
        self._controls()

    def _selected(self, _event=None):
        selection = self.items.selection()
        selected = selection[0] if len(selection) == 1 and selection[0] in _LABELS else None
        if selected == self.selected:
            return
        self._clear_binding()
        self.selected = selected
        self._controls()
        if selected is None:
            self.page._write("请选择一个原因。")
        else:
            self.page._write(f"{_LABELS[selected]}：请显式读取当前切点。")

    def _clear_binding(self):
        old = self.processing.get(self.selected)
        if old is not None:
            old.deactivate()

    def leave(self):
        """Outside the list, previous reason controls are no longer active."""
        self._clear_binding()
        self.selected = None
        active = self.items.selection()
        if active:
            self.items.selection_remove(*active)
        self._controls()

    def read(self):
        self._selected()
        if not self._valid_to_read():
            return
        reason = self.selected
        if reason not in self.read_only:
            self.readers[reason]()
            return
        # The read-only row cannot adopt a processing state from a reader.
        self.items.item(reason, values=("未核", ""))
        state = self.read_only[reason]()
        if reason == self.selected and state is True:
            self.items.item(reason, values=("已核只读建议；处理未核", ""))
