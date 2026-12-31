"""Read-only P04/P05 presentation, with no authority construction or adoption."""

from dataclasses import dataclass
import sqlite3

from .transactions import WorkspacePinMismatch


_NAMES = {"continuation": "任务接续", "direction": "方向建议"}
_ADVISORY = "只读。接续与建议均不授权采用、派发或送审。"
_CONSUMPTION = "处理状态：未核。没有可验证的处理台账，不能判断是否已读、待处理或已解决。"
_STATES = {
    "CONTEXT": "已取得接续上下文", "REASSESS": "需要重新评估", "HOLD": "待核",
    "RECONSIDER": "建议重新比较", "RETAIN": "建议保留现状",
    "CURRENT": "本版已核", "UNVERIFIED": "未核", "NO_LOCK_IN_CURRENT_CONFIGURATION": "本版未记录锁",
    "FEASIBLE_IN_SCOPE": "本范围内可行", "BLOCKED": "阻断", "UNKNOWN": "未知",
}
_REASONS = {
    "alternative_meets_registered_pad_objective": "备选达到已登记的空闲焊盘目标",
    "alternative_blocked": "备选受保护边界阻断",
    "no_verified_improvement": "未核得改善",
    "partial_pad_objective_improvement_only": "仅部分达到空闲焊盘目标",
    "review_basis_not_current": "比较依据已不是当前切点",
    "current_review_authority_unavailable": "当前独立审查授权不可用",
    "authorization_unavailable": "当前独立读取授权不可用",
    "workspace_binding_unavailable": "独立工作区绑定不可用",
    "related_input_changed": "相关输入已变化",
    "task_generation_changed": "任务代次已推进",
    "assignment_found": "已找到分配",
}
_UNBOUND_REASONS = frozenset((
    "authorization_unavailable", "workspace_unverified", "logical_only_required", "workspace_binding_unavailable",
    "current_review_authority_unavailable", "review_inputs_unverified", "review_basis_not_current",
    "trigger_evidence_unverified", "current_logical_context_unverified",
))


def _reason(code):
    return f"{_REASONS[code]}（{code}）" if code in _REASONS else code


def _stamp(snapshot):
    return (snapshot["project_id"], snapshot["pin"], snapshot["revision"], snapshot["generation"],
            snapshot["event_checkpoint"])


def _format_continuation(report):
    lines = [f"任务接续：{_STATES[report.state]}", *("原因：" + _reason(reason) for reason in report.reasons)]
    lines += [f"目标 {row.requirement_id}：{row.text}" for row in report.goals]
    lines += [f"受保护对象 {row.object_id}：{row.reason}" for row in report.object_locks]
    for row in report.resource_locks:
        lines.append(f"接口锁 {row.port}：{_STATES.get(row.state, row.state)}" +
                     (f" · {row.instance}" if row.instance else ""))
        if row.source:
            source = row.source
            lines.append(f"  来源：{source.reference} @ {source.revision} · {source.locator} · SHA-256 {source.sha256}")
    for row in report.targets:
        lines.append(f"相关对象 {row.name}：{_STATES.get(row.state, row.state)}")
        lines += ["  缺口：" + _reason(gap) for gap in row.gaps]
        if row.changed_ids is not None:
            lines.append("  已核变化：" + ("、".join(row.changed_ids) or "无"))
        lines += [f"  事件 {event.event_id}：{'、'.join(event.changed_ids)}" for event in row.events or ()]
    if report.next_action:
        lines.append("建议下一步（不执行）：" + _reason(report.next_action))
    return lines


def _format_direction(report):
    lines = [f"方向建议：{_STATES[report.state]}", "原因：" + _reason(report.reason)]
    if report.goal_id:
        lines.append("已登记目标：" + report.goal_id)
    if report.objective_pads:
        lines.append("目标焊盘：" + "、".join(report.objective_pads))
    if report.round_id:
        lines.append("审查轮次：" + report.round_id)
    for row in report.causes:
        lines.append(f"触发依据 {row.fact_id} · {' / '.join(row.kinds)} · SHA-256 {row.evidence_sha256}")
    for row in report.options:
        pads = row.free_requested_pads
        free = "未核" if pads is None else "、".join(pads) or "无"
        lines.append(f"{row.candidate_id}：{_STATES.get(row.state, row.state)} · "
                     f"{_reason(row.resource_reason)} · 空闲目标焊盘：{free}")
    return lines


def milestone_direction_reader(*, authorize):
    """Adapt an existing independent host to Workbench's explicit-read lane.

    This does not construct a grant, consult GUI input, or mark anything read.
    Do not install it in a workbench without that independent host.
    """
    from .logical_direction_followup import read_milestone

    if not callable(authorize):
        raise TypeError("milestone direction reader requires an independent host callback")

    def read(service):
        return read_milestone(service, authorize=authorize)

    return read


def hosted_trigger_direction_reader(*, authorize):
    """Read registered trigger originals through the same trusted direction service."""
    from .logical_direction_triggers import read_triggers

    if not callable(authorize):
        raise TypeError("triggered direction reader requires an independent host callback")
    return lambda service: read_triggers(service, authorize=authorize)


@dataclass(frozen=True, repr=False)
class _HostedRequestedReader:
    observe: object
    original_fence: object = None

    def __call__(self, service):
        from .logical_requested import read_requested

        return read_requested(service, observe=self.observe)


def hosted_requested_direction_reader(*, observe, original_fence=None):
    """Bind the optional disclosure fence only if this owner participates in it."""
    if not callable(observe):
        raise TypeError("requested direction reader requires an independent host callback")
    if original_fence is not None:
        from .workbench_requested_original import RequestedOriginalFence

        if type(original_fence) is not RequestedOriginalFence:
            raise TypeError("requested direction disclosure requires the paired host fence")
    return _HostedRequestedReader(observe, original_fence)


def _trigger_projection(report, snapshot):
    # Import locally so using the basic workbench does not require a trigger host.
    try:
        from .logical_direction_triggers import PeriodicProgress, TriggerFollowup
    except ImportError:
        return None
    from .logical_continuation import Cut
    from .logical_direction_review import Review

    if type(report) is not TriggerFollowup:
        return None
    unknown = ("方向建议：未核 · 触发来源或当前授权未核。", False)
    if (report.consumption_state != "UNVERIFIED_NO_CONSUMER_LEDGER"
            or type(report.review) is not Review):
        return unknown
    progress, cut = report.periodic, report.progress_cut
    review = report.review
    progress_text = None
    if progress is not None or cut is not None:
        if (type(progress) is not PeriodicProgress or type(cut) is not Cut
                or type(cut.generation) is not int
                or (cut.project_id, cut.pin, cut.revision, cut.generation, cut.event_checkpoint) != _stamp(snapshot)
                or progress.state not in ("WAITING", "DUE")
                or any(type(x) is not int or x < 0 for x in
                       (progress.effective_commits, progress.threshold, progress.completed_windows))
                or progress.threshold == 0
                or progress.completed_windows != progress.effective_commits // progress.threshold
                or (progress.state == "DUE") != (progress.completed_windows > 0)):
            return unknown
        progress_text = (f"周期依据：同范围已核提交 {progress.effective_commits}，"
                         f"阈值 {progress.threshold}，已达轮数 {progress.completed_windows}。")
    if (report.state == "CURRENT" and report.reason == "verified_direction_triggers_recomputed"
            and review.state in ("RECONSIDER", "RETAIN") and review.cut is not None):
        rendered, scoped = _decision_projection("direction", review, snapshot)
        if not scoped or cut is not None and cut != review.cut:
            return unknown
        return (rendered + "\n\n" + progress_text if progress_text else rendered, True)
    if (report.state == "HOLD" and review.state == "HOLD" and review.cut is None
            and progress_text and progress.state == "WAITING"
            and report.reason == review.reason == "periodic_threshold_not_reached"
            and all(flag is False for flag in (review.authorizes_adoption, review.authorizes_dispatch,
                                                review.authorizes_release))
            and not (review.goal_id or review.round_id or review.causes or review.options)):
        return "方向建议：本轮尚未达到周期触发条件。\n" + progress_text, True
    return unknown


def _direction_review(report):
    from .logical_direction_review import Review

    if type(report) is Review:
        return report
    from .logical_direction_followup import Followup

    if (type(report) is not Followup or report.consumption_state != "UNVERIFIED_NO_CONSUMER_LEDGER"
            or type(review := report.review) is not Review):
        return None
    if report.state == "CURRENT":
        if (report.reason == "verified_milestone_recomputed" and review.cut is not None
                and review.state in ("RECONSIDER", "RETAIN")):
            return review
    elif report.state in ("HOLD", "REASSESS"):
        if review.state == report.state and review.cut is None:
            return review  # Only the existing unbound diagnostic can be rendered.
    return None


def _decision_projection(kind, report, snapshot):
    """Return display text and whether it contains verified, scoped host material."""
    from .logical_continuation import Cut

    name = _NAMES[kind]
    if kind == "continuation":
        from .logical_continuation import Continuation
        if type(report) is not Continuation or report.state not in ("CONTEXT", "REASSESS", "UNAVAILABLE"):
            return f"{name}：未核 · 宿主未返回有效的接续结果。", False
        formatter, reasons = _format_continuation, report.reasons
    else:
        trigger = _trigger_projection(report, snapshot)
        if trigger is not None:
            return trigger
        report = _direction_review(report)
        if (report is None or report.state not in ("RECONSIDER", "RETAIN", "REASSESS", "HOLD")
                or any(flag is not False for flag in (report.authorizes_adoption, report.authorizes_dispatch,
                                                       report.authorizes_release))):
            return f"{name}：未核 · 宿主未返回有效的只读建议。", False
        formatter, reasons = _format_direction, (report.reason,)
    cut = report.cut
    if cut is None:
        diagnostic = "、".join(_reason(reason) for reason in reasons if reason in _UNBOUND_REASONS)
        return f"{name}：未核" + (f" · {diagnostic}" if diagnostic else "。"), False
    if (type(cut) is not Cut or type(cut.generation) is not int
            or (cut.project_id, cut.pin, cut.revision, cut.generation, cut.event_checkpoint) != _stamp(snapshot)):
        return f"{name}：未核 · 结果与窗口当前工程、版本或切点不一致。", False
    # A matching cut identifies the window, not present review authority.
    # Explicit denial cannot carry prior direction material into a current view.
    if kind == "direction" and type(report.reason) is str and report.reason == "current_review_authority_unavailable":
        return f"{name}：未核 · {_reason(report.reason)}", False
    if report.state == "UNAVAILABLE":
        return f"{name}：未核 · 接续不可用。", False
    lines = [f"{cut.project_id} · 逻辑版 {cut.revision} · 任务代 {cut.generation}", "尾针：" + cut.pin]
    return "\n\n".join([*lines, *formatter(report)]), True


class DecisionPage:
    """Scoped optional host readers. Opening or changing a tab never calls one."""

    milestone_actions = None
    periodic_actions = None
    reason_shelf = None
    continuation_controls = None
    requested_status = None
    _retained_request = None
    _request_original_binding = None
    requested_original_button = None
    requested_original_reader = None

    def __init__(self, app, pane, *, continuation_reader, direction_reader,
                 milestone_processing=None, periodic_processing=None, periodic_reader=None,
                 reason_shelf=False, anomaly_reader=None, continuation_authorize=None,
                 current_request_reader=None, current_request_status_reader=None, current_request_original_reader=None):
        self.app = app
        self.anomaly_reader = anomaly_reader
        self.current_request_reader = current_request_reader
        self.readers = {"continuation": continuation_reader, "direction": direction_reader}
        pane.rowconfigure(0, weight=0)
        pane.rowconfigure(1, weight=1)
        controls = app.ttk.Frame(pane, padding=(8, 6))
        controls.grid(row=0, column=0, sticky="ew")
        self.buttons = {}
        for key, name in _NAMES.items():
            button = app.ttk.Button(controls, name=f"read_{key}", text=f"读取{name}",
                                    command=lambda key=key: self.read(key))
            button.pack(side="left", padx=(0, 6))
            self.buttons[key] = button
        self.detail = app._text(pane, "decision_detail", row=1)
        self.milestone_actions = None
        if milestone_processing is not None:
            from .workbench_consumption import MilestoneActions

            self.milestone_actions = MilestoneActions(self, pane, milestone_processing)
        self.periodic_actions = None
        if periodic_processing is not None or periodic_reader is not None:
            from .workbench_periodic import PeriodicActions

            self.periodic_actions = PeriodicActions(self, pane, periodic_processing, reader=periodic_reader)
        if callable(continuation_authorize):
            from .workbench_continuation_controls import ContinuationControls

            self.continuation_controls = ContinuationControls(self, pane, continuation_authorize)
        if reason_shelf or callable(anomaly_reader) or callable(current_request_reader):
            from .workbench_reasons import ReasonShelf

            processing = {kind: actions for kind, actions in (
                ("milestone", self.milestone_actions), ("periodic", self.periodic_actions))
                if actions is not None}
            readers = {k: actions.read for k, actions in processing.items()}
            read_only = {}
            if callable(anomaly_reader):
                readers["anomaly"] = read_only["anomaly"] = self.read_anomaly
            if callable(current_request_reader):
                readers["requested"] = read_only["requested"] = self.read_current_request
            self.reason_shelf = ReasonShelf(self, pane, readers=readers, processing=processing, read_only=read_only)
            if callable(current_request_reader) and current_request_status_reader is not None:
                from .workbench_requested_status import RequestedStatusControls

                self.requested_status = RequestedStatusControls.connect(
                    self, self.reason_shelf, current_request_status_reader)
            if self._paired_original(current_request_reader, current_request_original_reader):
                self.requested_original_reader = current_request_original_reader
                self.requested_original_button = app.ttk.Button(
                    self.reason_shelf.frame, name="read_requested_original", text="读取获准原文",
                    state="disabled", command=self.read_requested_original)
                self.requested_original_button.grid(row=3, column=0, sticky="w")
                self.requested_original_button.grid_remove()
        self.reset()

    def _write(self, message, *, kind=None):
        if self.continuation_controls is not None:
            self.continuation_controls.hide()
        notice = f"\n\n{_CONSUMPTION}" if kind == "direction" else ""
        self._set_detail(f"{_ADVISORY}{notice}\n\n{message}", kind=kind)

    def _set_detail(self, text, *, kind):
        self._detail_epoch = object()
        if kind != "requested":
            self._retained_request = None
            self._clear_requested_original()
            if self.requested_status is not None:
                self.requested_status.clear()
        self._detail_kind = kind
        self.app._write(self.detail, text)

    def show_result_navigation(self, report):
        """Display a separately rechecked historical selection, never bind an action."""
        from .workbench_anomaly import describe

        if self.reason_shelf is not None:
            self.reason_shelf.leave()
        self._write("从所选原作业定位的只读建议\n\n" + describe(report), kind="result_navigation")

    def clear_result_navigation(self):
        if getattr(self, "_detail_kind", None) == "result_navigation":
            self._write("原作业的定位已清除。请在检查结果页重新显式选择。")

    def _reader_configured(self, kind):
        return callable(self.readers[kind]) or (kind == "continuation" and self.continuation_controls is not None)

    def reset(self):
        if self.milestone_actions is not None:
            self.milestone_actions.reset()
        if self.periodic_actions is not None:
            self.periodic_actions.reset()
        if self.reason_shelf is not None:
            self.reason_shelf.reset()
        snapshot = self.app.snapshot
        for key, button in self.buttons.items():
            button.configure(state="normal" if snapshot is not None and self.app.service is not None
                             and self._reader_configured(key) else "disabled")
        title = self.app.snapshot_unavailable or ("请从可信宿主显式读取本版接续或建议。" if snapshot
                                                  else "先打开逻辑工作区。")
        lines = [title]
        lines.extend(f"{name}：{'已接读取入口；尚未读取' if self._reader_configured(key) else '未接独立来源 · 未核'}"
                     for key, name in _NAMES.items())
        self._write("\n".join(lines))

    def _clear_requested_original(self):
        self._request_original_binding = None
        if self.requested_original_button is not None:
            self.requested_original_button.configure(state="disabled")
            self.requested_original_button.grid_remove()

    @staticmethod
    def _paired_original(direction, original):
        from .workbench_requested_original import RequestedOriginalFence, _RequestedOriginalReader

        return (type(direction) is _HostedRequestedReader and type(original) is _RequestedOriginalReader
                and type(original.fence) is RequestedOriginalFence and direction.original_fence is original.fence)

    def read_requested_original(self):
        binding, reader = self._request_original_binding, self.requested_original_reader
        direction = self.current_request_reader
        if (binding is None or not self._paired_original(direction, reader) or not self._requested_selected()
                or not self._window_is(binding[0], binding[1])):
            return False
        service, snapshot, expected = binding
        self._set_detail("主动请求原文：正在核对，旧原文已清除。", kind="requested")
        marker = self._detail_epoch

        def live():
            return (self._detail_epoch is marker and self._request_original_binding is binding
                    and self.requested_original_reader is reader and self.current_request_reader is direction
                    and self._requested_selected()
                    and self._window_is(service, snapshot))

        def current():
            advice = self._request_advice(service, snapshot)
            return live() and advice is not None and advice.selection == expected

        if not self._check_window_pin(service, snapshot) or not live():
            return False
        def receive(text):
            self._set_detail("主动请求 · 获准的原文行段\n\n" + text, kind="requested")

        if reader.deliver(service, expected, current=current, live=live, receive=receive):
            return True
        if live():
            self._clear_requested_original()
            self._set_detail("主动请求原文：未核。请重新显式读取当前请求。", kind="requested")
        return False

    def _requested_selected(self):
        shelf = self.reason_shelf
        return shelf is not None and shelf.selected == "requested" and shelf.items.selection() == ("requested",)

    def refresh_requested_selection(self):
        """Revalidate only the selected identity. Do not restore advice, status or bytes."""
        previous = self._retained_request if self._requested_selected() else None
        self.reset()
        snapshot, service, shelf = self.app.snapshot, self.app.service, self.reason_shelf
        if (previous is None or snapshot is None or service is not previous[0] or shelf is None
                or type(self.current_request_reader) is not _HostedRequestedReader):
            return
        marker = self._detail_epoch
        if not self._check_window_pin(service, snapshot):
            return
        current = self._request_advice(service, snapshot)
        if (self._detail_epoch is not marker or not self._window_is(service, snapshot)
                or shelf.selected is not None or shelf.items.selection() or current is None
                or current.selection is None):
            return
        old, now = previous[1], current.selection
        if ((old.item_sha, old.basis_sha, old.cut.project_id, old.cut.scope_sha256) !=
                (now.item_sha, now.basis_sha, now.cut.project_id, now.cut.scope_sha256)
                or old.cut.generation > now.cut.generation
                or (old.cut.generation == now.cut.generation and old != now)):
            return
        shelf.keep_requested()
        self._retained_request = service, now
        self._set_requested_detail(None, "未核")

    def _window_is(self, service, snapshot):
        return self.app.service is service and self.app.snapshot is snapshot

    def _stale(self, service, snapshot):
        if self._window_is(service, snapshot):
            self.app._invalidate_snapshot("读取设计决策时窗口尾针已失效；请先重读已存版本。",
                                          rejected_pin=snapshot["pin"])

    def _check_window_pin(self, service, snapshot):
        if not self._window_is(service, snapshot):
            return False
        try:
            observed = service.show(expected_pin=snapshot["pin"])
            if _stamp(observed) != _stamp(snapshot) or type(observed["generation"]) is not int:
                raise ValueError("工作区切点读回不符")
        except WorkspacePinMismatch:
            self._stale(service, snapshot)
            return False
        except (AttributeError, KeyError, OSError, TypeError, ValueError, sqlite3.Error):
            if self._window_is(service, snapshot):
                self.app._invalidate_snapshot("不能重读设计决策对应的工作区切点。请重读已存版本。")
            return False
        return self._window_is(service, snapshot)

    def read(self, kind):
        if self.reason_shelf is not None:
            self.reason_shelf.leave()
        if kind == "continuation" and self.continuation_controls is not None:
            self.continuation_controls.summary()
            return
        app = self.app
        snapshot, service = app.snapshot, app.service
        reader = self.readers[kind]
        name = _NAMES[kind]
        if snapshot is None or service is None or not callable(reader):
            self.reset()
            return
        self._write(f"{name}：读取中 · 尚未核。", kind=kind)
        if not self._check_window_pin(service, snapshot):
            return
        # The provider, not show(), rechecks this lane's independent current
        # authorization at its read boundary. On success it must be the last
        # external read; only exact, in-memory projection follows.
        try:
            report = reader(service)
        except WorkspacePinMismatch:
            self._stale(service, snapshot)
            return
        except Exception:
            # A host failure is not a new recommendation, nor proof the Workspace moved.
            report = None

        if not self._window_is(service, snapshot):
            return  # Do not write a report over a new Workspace or refreshed view.
        try:
            text, scoped = (_decision_projection(kind, report, snapshot) if report is not None
                            else (f"{name}：独立来源未返回可用结果 · 未核。", False))
        except (AttributeError, ImportError, KeyError, TypeError, ValueError):
            text, scoped = f"{name}：未核 · 独立读取结果无法识别。", False
        if not scoped and not self._check_window_pin(service, snapshot):
            # No material will be displayed. Diagnose a known moved window
            # even when a fail-closed provider returned no cut or raised.
            return
        self._write(text, kind=kind)

    def read_anomaly(self):
        from .workbench_anomaly_entry import direct, render

        snapshot, service = self.app.snapshot, self.app.service
        self._write("异常复核：读取中 · 尚未核。")
        if snapshot is None or service is None or not self._check_window_pin(service, snapshot):
            return False
        view = direct(service, snapshot, reader=self.anomaly_reader)
        if not self._window_is(service, snapshot):
            return False
        if view.state != "VERIFIED" and not self._check_window_pin(service, snapshot):
            return False
        self._write(render(view))
        return view.state == "VERIFIED"

    def _request_advice(self, service, snapshot):
        from .logical_direction_triggers import TriggerFollowup
        from .logical_requested import RequestedRead, RequestedSubject
        from .logical_requested_status import selection_from
        from .workbench_requested_status import RequestedAdvice

        notice = "仍只读，不支持续签或记录处理。"
        try:
            observed = self.current_request_reader(service)
            versioned = type(observed) is RequestedRead
            subject = observed.subject if versioned else None
            report = observed.followup if versioned else observed
            exact = (type(report) is TriggerFollowup and report.state == "CURRENT"
                     and report.periodic is None and report.progress_cut is None
                     and type(report.review.causes) is tuple and bool(report.review.causes)
                     and all(row.kinds == ("REQUESTED",) for row in report.review.causes))
            if versioned:
                exact = (exact and type(subject) is RequestedSubject and subject.cut == report.review.cut
                         and subject.round_id == report.review.round_id and len(report.review.causes) == 1
                         and type(subject.issued_generations) is int
                         and ((subject.state == "INITIAL" and subject.issued_generations == 1)
                              or (subject.state == "CONTINUED" and subject.issued_generations > 1)))
                if exact:
                    notice = ("宿主独立续签已核，按当前切点重算建议。"
                              if subject.state == "CONTINUED" else "宿主独立登记的新请求已核。")
                    notice += " 此入口只读，不记录处理。"
            if exact and versioned:
                exact = (report.reason == "verified_requested_recomputed"
                         and report.consumption_state == "UNVERIFIED_NO_CONSUMER_LEDGER")
                text, visible = _decision_projection("direction", report.review, snapshot) if exact else ("", False)
            else:
                text, visible = _trigger_projection(report, snapshot) if exact else ("", False)
            if visible:
                return RequestedAdvice(text, notice, subject, selection_from(observed) if versioned else None)
        except Exception:
            pass
        return None

    def _set_requested_detail(self, advice, status):
        original = self._request_original_binding
        if original is not None and (advice is None or advice.selection != original[2]):
            self._clear_requested_original()
        if advice is None:
            message = "主动请求：未核。处理未核；请显式重读当前请求。"
        else:
            message = advice.text + "\n主动请求处理：" + status + "。" + advice.notice
        self._set_detail(f"{_ADVISORY}\n\n{message}", kind="requested")

    def read_current_request(self):
        snapshot, service = self.app.snapshot, self.app.service
        selected = self._requested_selected()
        self._write("主动请求：读取中 · 尚未核。")
        marker = self._detail_epoch
        if snapshot is None or service is None or not self._check_window_pin(service, snapshot):
            return False
        advice = self._request_advice(service, snapshot)
        if (not self._window_is(service, snapshot) or self._detail_epoch is not marker
                or (selected and not self._requested_selected())):
            return False
        if advice is None:
            if not self._check_window_pin(service, snapshot):
                return False
            self._write("主动请求：未核。处理未核；请单独核对当前宿主。")
            return False
        self._set_requested_detail(advice, "未核")
        if selected and advice.selection is not None:
            self._retained_request = service, advice.selection
            if (self._paired_original(self.current_request_reader, self.requested_original_reader)
                    and self.requested_original_button is not None):
                self._request_original_binding = service, snapshot, advice.selection
                self.requested_original_button.grid()
                self.requested_original_button.configure(state="normal")
        if self.requested_status is not None:
            self.requested_status.bind(service, snapshot, advice)
        return True
