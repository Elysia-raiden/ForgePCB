"""Q43-C01：对已核 EventLog 的定版、分域、限权变化读取。

由调用方独立提供 EventLog 原有 checkpoint、版本窗口及当前有效读取范围。
本模块不签发授权、不推进日志、不确认领取或消费。游标只分页固定窗口；
新提交、范围变化或历史漂移时，用已核快照和当前许可重新开启窗口。
"""
from dataclasses import dataclass
import re

from . import events
from .project import digest


def _label(value):
    if type(value) is not str or not value.strip():
        raise ValueError("需要明确的标识")


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Anchor:
    project_id: str
    domain: str
    revision: str
    fingerprint: str

    def __post_init__(self):
        _label(self.project_id)
        _label(self.revision)
        if self.domain not in ("logical", "native") or not _sha(self.fingerprint):
            raise ValueError("版本锚需要明确的快照域及 SHA-256")

    @classmethod
    def of(cls, snapshot):
        if type(snapshot) is not events.Snapshot:
            raise ValueError("版本锚须来自已核快照")
        return cls(snapshot.project_id, snapshot.snapshot_kind, snapshot.revision, snapshot.fingerprint)

    @property
    def key(self):
        return self.project_id, self.domain, self.revision, self.fingerprint


@dataclass(frozen=True)
class Window:
    since: Anchor
    through: Anchor

    def __post_init__(self):
        if (type(self.since) is not Anchor or type(self.through) is not Anchor
                or self.since.key[:2] != self.through.key[:2]):
            raise ValueError("历史窗口不能跨工程或快照域")


@dataclass(frozen=True)
class Access:
    """上游当前读取许可的投影，不是认证。

    每次调用须重新取得；撤销用 None，重新授权用新代次。不能从游标取许可。
    """
    reader_id: str
    generation: int
    window: Window
    object_ids: tuple[str, ...]

    def __post_init__(self):
        _label(self.reader_id)
        if (type(self.generation) is not int or self.generation < 1
                or type(self.window) is not Window or type(self.object_ids) is not tuple):
            raise ValueError("读取许可需要独立窗口、代次及显式对象范围")
        for uid in self.object_ids:
            _label(uid)
        if len(set(self.object_ids)) != len(self.object_ids):
            raise ValueError("授权范围不能重复")
        object.__setattr__(self, "object_ids", tuple(sorted(self.object_ids)))


@dataclass(frozen=True)
class Cursor:
    """固定查询的继续位置，不是许可或消费凭证；不会复用为新版查询。"""
    binding: str
    offset: int
    position: str


@dataclass(frozen=True)
class Change:
    object_id: str
    event_id: str
    parent_revision: str
    revision: str
    kind: str  # added / updated / deleted


@dataclass(frozen=True)
class Page:
    status: str  # READ / BLOCKED / STALE
    reason: str
    changes: tuple[Change, ...] = ()
    next_cursor: Cursor | None = None
    # 只在读到窗口结尾时给后续窗口的已核起点；不证明外部已消费。
    complete_through: Anchor | None = None


def _selection(log, window):
    domain = window.through.domain
    current = log.head(domain)
    if Anchor.of(current) != window.through:
        return None
    stream = tuple(event for event in log.events if event.after.snapshot_kind == domain)
    initial = stream[0].before if stream else current
    if Anchor.of(initial) == window.since:
        return stream
    for index, event in enumerate(stream):
        if event.after.revision == window.since.revision:
            return stream[index+1:] if Anchor.of(event.after) == window.since else None
    return None


def _rows(stream, allowed):
    if not allowed:
        return
    for event in stream:
        before, after = event.before.index(), event.after.index()
        for uid in event.record()["changed_ids"]:
            if uid in allowed:
                kind = "added" if uid not in before else "deleted" if uid not in after else "updated"
                yield Change(uid, event.event_id, event.before.revision, event.after.revision, kind)


def _position(binding, offset, row):
    # 损坏的 offset 不可默默越过一页；此摘要不是签名或消费证明。
    return digest([binding, offset, row.event_id, row.revision, row.object_id, row.kind])


def read(log: events.EventLog, window: Window, *, current_access: Access | None,
         trusted_checkpoint: str, limit: int = 64, cursor: Cursor | None = None) -> Page:
    """读取实际签收日志中的获准对象变化，不包含原始事实、未授权条目和总序号。

    trusted_checkpoint 来自调用方独立来源，不可用待验日志自证。当前头必须匹配
    through；since 为同域真实祖先（含自身）。页限额按对象变化计，同一多对象
    事件可分多页；同一对象反复变化不合并。来源发生变化后重新声明窗口即可读，
    不自动前进，未完成的旧窗口绝不能拿最后一页的锚充作消费证明。
    """
    if type(log) is not events.EventLog or type(window) is not Window or type(limit) is not int or limit < 1:
        raise ValueError("需要签收日志、版本窗口及正整数限额")
    if current_access is None:
        return Page("BLOCKED", "access_revoked_or_missing")
    if type(current_access) is not Access or current_access.window != window:
        return Page("BLOCKED", "access_window_mismatch")
    if not _sha(trusted_checkpoint):
        return Page("STALE", "untrusted_checkpoint")
    scope = current_access
    binding = digest(["forgepcb.event-delta/1", trusted_checkpoint, window.since.key, window.through.key,
                      scope.reader_id, scope.generation, scope.object_ids, limit])
    if cursor is not None and (type(cursor) is not Cursor or cursor.binding != binding
                               or type(cursor.offset) is not int or cursor.offset < limit
                               or cursor.offset % limit or not _sha(cursor.position)):
        return Page("STALE", "cursor_binding_mismatch")

    try:
        # 使用已有公共检查点，真实登记缺号时即便 head 未变也不得返回片段。
        if log.checkpoint != trusted_checkpoint:
            return Page("STALE", "history_checkpoint_mismatch")
        stream = _selection(log, window)
        if stream is None:
            return Page("STALE", "snapshot_window_mismatch")
        start = cursor.offset if cursor is not None else 0
        rows = []
        more = False
        allowed = set(scope.object_ids)
        for index, change in enumerate(_rows(stream, allowed)):
            if index < start:
                if index == start - 1 and cursor.position != _position(binding, start, change):
                    return Page("STALE", "cursor_position_mismatch")
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(change)
        if cursor is not None and not rows:
            return Page("STALE", "cursor_position_unavailable")
        if log.checkpoint != trusted_checkpoint:
            return Page("STALE", "history_checkpoint_changed")
    except ValueError:
        return Page("BLOCKED", "history_not_replayable")
    except KeyError:
        return Page("STALE", "snapshot_window_mismatch")

    if more:
        end = start + len(rows)
        return Page("READ", "more", tuple(rows), Cursor(binding, end, _position(binding, end, rows[-1])))
    return Page("READ", "complete", tuple(rows), complete_through=window.through)
