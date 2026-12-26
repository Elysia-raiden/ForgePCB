"""Shared continuation overview and explicit detail reads, without storing advice."""

from dataclasses import asdict

from .logical_continuation_view import DetailRequest, ViewCut
from .workbench_continuation_entry import encode_anchor, parse_selection, read_exact


def expected_cut(snapshot):
    return ViewCut(**{field: snapshot[field] for field in (
        "project_id", "pin", "revision", "generation", "event_checkpoint")})


def command(args, *, authorize=None):
    from .configuration_service import ConfigurationService

    display = read_exact(None, None)
    if callable(authorize):
        try:
            selected = parse_selection(section=args.section, anchor=args.view_anchor, page=args.page)
            service = ConfigurationService._locate(args.db, args.origin)
            snapshot = service.show(expected_pin=args.pin)
            display = read_exact(service, expected_cut(snapshot), authorize=authorize, selection=selected)
        except Exception:
            # A missing or unusable source does not carry any old facts forward.
            pass
    header = {"status": display.state, "reason": display.reason, "text": display.text, "read_only": True,
              "metrics": asdict(display.metrics)}
    if display.anchor is not None:
        try:
            header["view_anchor"] = encode_anchor(display.anchor)
        except ValueError:
            # The view may still be readable while no bounded wire selection is available.
            header["details_unavailable"] = True
        else:
            header.update(sections=[asdict(item) for item in display.sections],
                          next_page=None if display.next_request is None else display.next_request.page)
    return header


class ContinuationControls:
    """One current summary; each expansion does a new trusted P04 read."""

    def __init__(self, page, pane, authorize):
        if not callable(authorize):
            raise TypeError("an independent continuation host is required")
        self.page, self.authorize = page, authorize
        app = page.app
        self.frame = app.ttk.Frame(pane, padding=(8, 3))
        self.frame.grid(row=5, column=0, sticky="ew")
        self.section = app.tk.StringVar(value="")
        self.picker = app.ttk.Combobox(self.frame, name="continuation_section", width=16,
                                      textvariable=self.section, state="disabled")
        self.picker.grid(row=0, column=0, sticky="w")
        self.picker.bind("<<ComboboxSelected>>", self._chosen)
        self.expand = app.ttk.Button(self.frame, name="expand_continuation", text="展开所选内容",
                                     command=self.read_selected, state="disabled")
        self.expand.grid(row=0, column=1, padx=(5, 0), sticky="w")
        self.more = app.ttk.Button(self.frame, name="read_continuation_next", text="下一页",
                                   command=self.read_next, state="disabled")
        self.more.grid(row=0, column=2, padx=(5, 0), sticky="w")
        self.metrics = app.tk.StringVar(value="")
        app.ttk.Label(self.frame, textvariable=self.metrics, wraplength=370).grid(
            row=1, column=0, columnspan=3, sticky="w")
        self.hide()

    def hide(self):
        self.anchor = self.follow = None
        self._detail_section = None
        self.sections = {}
        self.section.set("")
        self.metrics.set("")
        self.picker.configure(values=(), state="disabled")
        self.expand.configure(state="disabled")
        self.more.configure(state="disabled")
        self.frame.grid_remove()

    def _owns_detail(self):
        return self.anchor is not None and getattr(self.page, "_detail_kind", None) == "continuation"

    def _chosen(self, _event=None):
        if not self._owns_detail():
            self.hide()
            return
        section = self.sections.get(self.section.get())
        self.expand.configure(state="normal" if section is not None else "disabled")
        if section is not None and section == self._detail_section:
            return
        self.follow = None
        self.more.configure(state="disabled")
        if self._detail_section is not None:
            self._detail_section = None
            self.metrics.set("")
            self.page._set_detail("任务接续：上一栏目详情已清除。请显式展开所选栏目。", kind="continuation")

    def summary(self):
        self._read()

    def read_selected(self):
        section = self.sections.get(self.section.get())
        if self._owns_detail() and section is not None:
            self._read(DetailRequest(self.anchor, section, 0))

    def read_next(self):
        if (self._owns_detail() and self.follow is not None
                and self.sections.get(self.section.get()) == self._detail_section == self.follow.section):
            self._read(self.follow)

    def _read(self, selected=None):
        app = self.page.app
        snapshot, service = app.snapshot, app.service
        self.page._set_detail("任务接续：正在读取当前切点。", kind="continuation")
        if snapshot is None or service is None or not self.page._check_window_pin(service, snapshot):
            self.hide()
            return
        try:
            expected = expected_cut(snapshot)
            report = read_exact(service, expected, authorize=self.authorize, selection=selected)
        except Exception:
            report = read_exact(None, None)
        if not self.page._window_is(service, snapshot):
            self.hide()
            return
        self.page._set_detail(report.text, kind="continuation")
        if report.anchor is None or report.state not in ("CURRENT", "REASSESS"):
            self.hide()
            return
        self.anchor = report.anchor
        self._detail_section = selected.section if selected is not None else None
        if selected is None:
            self.sections = {part.title: part.key for part in report.sections if part.rows > 0}
            self.section.set("")
            self.picker.configure(values=tuple(self.sections), state="readonly" if self.sections else "disabled")
            self.expand.configure(state="disabled")
        self.follow = report.next_request
        self.more.configure(state="normal" if self.follow is not None else "disabled")
        metrics = report.metrics
        self.metrics.set(f"本次正文 UTF-8：{metrics.utf8_bytes} 字节 · "
                         f"显示 {metrics.shown_rows} 条 · 未显示 {metrics.omitted_rows} 条")
        self.frame.grid()
