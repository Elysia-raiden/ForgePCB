"""One explicit, keyboard-reachable reason selector; it owns no host authority."""

_LABELS = {
    "milestone": "里程碑",
    "periodic": "周期",
    "requested": "主动请求",
    "anomaly": "反复失败",
}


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
        self.items = app.ttk.Treeview(self.frame, name="decision_reasons", columns=("state",),
                                      height=len(_LABELS), selectmode="browse")
        self.items.heading("#0", text="原因")
        self.items.heading("state", text="处理状态（上次显式读取）")
        self.items.column("#0", width=105, minwidth=85, stretch=False)
        self.items.column("state", width=240, minwidth=180)
        for key, label in _LABELS.items():
            self.items.insert("", "end", iid=key, text=label, values=("未核",))
        self.items.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.items.bind("<<TreeviewSelect>>", self._selected)
        self.read_button = app.ttk.Button(self.frame, name="read_selected_reason", text="读取所选原因",
                                          command=self.read, state="disabled")
        self.read_button.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.help = app.tk.StringVar(value="")
        app.ttk.Label(self.frame, textvariable=self.help, wraplength=265).grid(row=1, column=1, sticky="e")
        for key, controller in self.processing.items():
            controller.label.trace_add("write", lambda *_, reason=key: self._sync_processing(reason))
            controller.read_button.grid_remove()
        self.reset()

    def _sync_processing(self, reason):
        if not self.items.exists(reason):
            return
        text = self.processing[reason].label.get()
        self.items.item(reason, values=(text.rsplit("：", 1)[-1] or "未核",))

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
            self.items.item(reason, values=("未核",))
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
            # Keep the last visible summary, not an actionable ticket.
            summary = self.items.item(self.selected, "values")
            old.reset()
            self.items.item(self.selected, values=summary)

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
        self.items.item(reason, values=("未核",))
        state = self.read_only[reason]()
        if reason == self.selected and state is True:
            self.items.item(reason, values=("已核只读建议；处理未核",))
