"""P03 的部署边界和有限 JSON 解码；不接收请求者自报的身份、授权或采集锚。

启动器控制 FORGEPCB_CONTEXT_HOST 和 FORGEPCB_CONTEXT_HOST_SHA256；普通请求只
选择已配置操作/任务。信任目录须位于启动器控制的本地文件系统。不要将任意
shell/环境变量权限和受信启动器授给同一个不受信请求者；这里不是 OS 隔离器。
"""
from dataclasses import MISSING, fields, is_dataclass
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from types import UnionType
from typing import get_args, get_origin, get_type_hints

from . import events, task_context as tc
from .event_inputs import NativeReadback
from .event_native import PhysicalReadback
from .identity_history import Head, History
from .interface_locks import Intent, LockSet
from .nets import unique_object
from .task_context_access import Access, Version, labels, sha
from .task_context_original import Manifest, OriginalRequest


def document(raw):
    def bad_number(_):
        raise ValueError("JSON 不支持非有限数值")
    value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=bad_number)
    if type(value) is not dict:
        raise ValueError("需要 JSON 对象")
    return value


def shape(value, required, optional=()):
    if (type(value) is not dict or set(required) - value.keys()
            or value.keys() - set(required) - set(optional)):
        raise ValueError("JSON 字段不符合声明")
    return value


@lru_cache
def hints(cls):
    return get_type_hints(cls)


def typed(cls, value):
    """仅用于此模块固定调用点指定的 schema，不按文档选择任意类。"""
    origin, args = get_origin(cls), get_args(cls)
    if origin is UnionType:
        for option in args:
            try:
                return typed(option, value)
            except ValueError:
                pass
        raise ValueError("声明的联合类型不符")
    if origin is tuple and type(value) is list:
        if args and args[-1] is Ellipsis:
            return tuple(typed(args[0], item) for item in value)
        if len(args) == len(value):
            return tuple(typed(t, x) for t, x in zip(args, value, strict=True))
    if origin is dict:
        key, member = args
        if key is str and type(value) is dict:
            return {k: typed(member, v) for k, v in value.items()}
        if key is not str and type(value) is list:
            rows = dict(typed(tuple[key, member], pair) for pair in value)
            if len(rows) == len(value):
                return rows
    if is_dataclass(cls):
        declaration = fields(cls)
        mandatory = [f.name for f in declaration if f.default is MISSING and f.default_factory is MISSING]
        shape(value, mandatory, [f.name for f in declaration])
        return cls(**{k: typed(hints(cls)[k], v) for k, v in value.items()})
    if cls is object:
        return value
    if cls in (str, int, bool, type(None)) and type(value) is cls:
        return value
    raise ValueError("JSON 值的类型与声明不符")


def read_limited(path, maximum):
    # 文件输入仍是普通请求：不能因设备、FIFO 或符号链接改变读取方式。
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("只支持普通输入文件")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("只支持普通输入文件")
        value = file.read(maximum + 1)
    if len(value) > maximum:
        raise ValueError("超出输入字节上限")
    return value


def local_file(root, name):
    if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
            or name in (".", "..")):
        raise ValueError("需要目录内已登记的普通文件名")
    path = root / name
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022
            or (hasattr(os, "geteuid") and info.st_uid not in (0, os.geteuid()))):
        raise ValueError("不信任可被替换的部署文件")
    return path


class Host:
    """与每个操作的 JSON 输入分开，只有部署配置可以指定项目文件和授信。"""
    def __init__(self):
        path = Path(os.environ.get("FORGEPCB_CONTEXT_HOST", ""))
        expected = os.environ.get("FORGEPCB_CONTEXT_HOST_SHA256")
        if not path.is_absolute():
            raise ValueError("缺受信启动器配置")
        sha(expected)
        self.root = path.parent
        owner = self.root.stat()
        if (self.root.resolve() != self.root or not stat.S_ISDIR(owner.st_mode)
                or owner.st_mode & 0o022
                or (hasattr(os, "geteuid") and owner.st_uid not in (0, os.geteuid()))):
            raise ValueError("启动器目录必须由部署人控制")
        raw = read_limited(local_file(self.root, path.name), 512 * 1024)
        if sha256(raw).hexdigest() != expected:
            raise ValueError("启动器配置与受信摘要不符")
        self.data = shape(document(raw), ("format", "project", "configuration", "actor",
                                         "configuration_read", "edit_keys", "approvals",
                                         "capture", "tasks", "originals"), ("renders",))
        if self.data["format"] != "forgepcb.context-host/1":
            raise ValueError("未知启动器契约")
        labels(self.data["project"])
        if (type(self.data["configuration_read"]) is not bool or
                any(type(self.data[k]) is not dict for k in ("approvals", "tasks", "originals")) or
                type(self.data.get("renders", {})) is not dict):
            raise ValueError("缺少明确的受信授权范围")

    def file(self, name):
        return local_file(self.root, name)

    def pinned(self, ref, maximum):
        shape(ref, ("file", "sha256"))
        sha(ref["sha256"])
        raw = read_limited(self.file(ref["file"]), maximum)
        if sha256(raw).hexdigest() != ref["sha256"]:
            raise ValueError("文件与受信来源摘要不符")
        return raw

    def capture_ref(self):
        spec = shape(self.data["capture"], ("file", "sha256", "version", "stamp",
                                            "configuration_pin", "frame"))
        current = typed(Version, spec["version"])
        sha(spec["stamp"])
        sha(spec["configuration_pin"])
        return current, spec

    def capture(self, spec):
        d = shape(document(self.pinned({k: spec[k] for k in ("file", "sha256")}, 16 * 1024 * 1024)),
                  ("format", "history", "identity", "physical", "physical_sha256", "coordinate_ref",
                   "classification", "routes", "relations", "origins", "locks", "events"))
        if d["format"] != "forgepcb.context-capture/1":
            raise ValueError("未知采集格式")
        head = typed(Head, d["identity"])
        history = History.loads(d["history"], expected=head)
        readback = NativeReadback(history, head, typed(PhysicalReadback, d["physical"]), d["physical_sha256"])
        event_log = None
        if d["events"] is not None:
            event = shape(d["events"], ("payload", "checkpoint"))
            event_log = events.EventLog.loads(event["payload"], expected=event["checkpoint"])
        cap = tc.Capture(readback, d["coordinate_ref"], d["classification"],
                         typed(tuple[tc.RouteContext, ...], d["routes"]),
                         typed(tuple[tc.RelationFact, ...], d["relations"]),
                         typed(tuple[tc.Origin, ...], d["origins"]),
                         typed(LockSet | None, d["locks"]), event_log)
        return cap

    def original(self, name):
        row = self.data["originals"].get(name)
        if row is None:
            return None
        shape(row, ("request", "manifest", "manifest_sha256", "access", "file"))
        return (typed(OriginalRequest, row["request"]), typed(Manifest, row["manifest"]),
                row["manifest_sha256"], typed(Access, row["access"]), row["file"])
