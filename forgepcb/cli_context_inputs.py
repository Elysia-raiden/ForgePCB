"""P03 的部署边界和有限 JSON 解码；不接收请求者自报的身份、授权或采集锚。

启动器控制 FORGEPCB_CONTEXT_HOST 和 FORGEPCB_CONTEXT_HOST_SHA256；普通请求只
选择已配置操作/任务。信任目录须位于启动器控制的本地文件系统；POSIX 检查属主和权限位，Windows
检查实际属主和 DACL（含可替换目录的祖先）。不要将任意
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

def ordinary(info, kind):
    return (kind(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


@lru_cache(maxsize=1)
def windows_acl():
    """返回 Win32 DACL 检查器；只缓存进程身份和 API，不缓存任何权限结果。"""
    from ctypes import (POINTER, WinDLL, WinError, byref, c_void_p, cast, create_string_buffer,
                        string_at, wstring_at)
    from ctypes.wintypes import BOOL, DWORD, HANDLE, LPCWSTR
    from struct import unpack

    security = WinDLL("advapi32", use_last_error=True)
    kernel = WinDLL("kernel32", use_last_error=True)
    pointer = POINTER(c_void_p)

    def api(dll, name, result, *arguments):
        fn = getattr(dll, name)
        fn.restype, fn.argtypes = result, arguments
        return fn

    current_process = api(kernel, "GetCurrentProcess", HANDLE)
    free = api(kernel, "LocalFree", c_void_p, c_void_p)
    close = api(kernel, "CloseHandle", BOOL, HANDLE)
    drive_type = api(kernel, "GetDriveTypeW", DWORD, LPCWSTR)
    dword_pointer = POINTER(DWORD)
    volume_info = api(kernel, "GetVolumeInformationW", BOOL, LPCWSTR, c_void_p, DWORD,
                      dword_pointer, dword_pointer, dword_pointer, c_void_p, DWORD)
    token_for = api(security, "OpenProcessToken", BOOL, HANDLE, DWORD, POINTER(HANDLE))
    token_info = api(security, "GetTokenInformation", BOOL, HANDLE, DWORD, c_void_p,
                     DWORD, POINTER(DWORD))
    sid_to_string = api(security, "ConvertSidToStringSidW", BOOL, c_void_p, pointer)
    security_info = api(security, "GetNamedSecurityInfoW", DWORD, LPCWSTR, DWORD, DWORD,
                        pointer, pointer, pointer, pointer, pointer)
    get_ace = api(security, "GetAce", BOOL, c_void_p, DWORD, pointer)

    def sid(value):
        address = c_void_p()
        if not value or not sid_to_string(value, byref(address)):
            raise ValueError("缺少有效的 Windows 部署身份")
        try:
            return wstring_at(address.value)
        finally:
            free(address)

    token = HANDLE()
    if not token_for(current_process(), 0x0008, byref(token)):  # TOKEN_QUERY
        raise WinError()
    try:
        length = DWORD()
        token_info(token, 1, None, 0, byref(length))  # TokenUser
        user = create_string_buffer(length.value)
        if not length.value or not token_info(token, 1, user, length, byref(length)):
            raise WinError()
        trusted = {sid(cast(user, pointer)[0]), "S-1-5-18", "S-1-5-32-544",
                   "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
        # 当前启动账号、SYSTEM、Administrators 及 Windows 维护服务 TrustedInstaller。
    finally:
        close(token)

    def check(path, *, ancestor=False):
        if drive_type(path.anchor) != 3:  # DRIVE_FIXED；不把映射盘或 UNC 当成本地信任锚。
            return False
        flags = DWORD()
        if not volume_info(path.anchor, None, 0, None, None, byref(flags), None, 0):
            raise WinError()
        if not flags.value & 0x00000008:  # FILE_PERSISTENT_ACLS
            return False
        owner, acl, descriptor = c_void_p(), c_void_p(), c_void_p()
        error = security_info(str(path), 1, 5, byref(owner), None, byref(acl), None,
                              byref(descriptor))  # SE_FILE_OBJECT，OWNER | DACL
        try:
            if error:
                raise WinError(error)
            if not acl.value or sid(owner) not in trusted:
                return False
            # OWNER RIGHTS 按内核语义只代表刚刚核过的此对象属主。
            permitted = trusted | {"S-1-3-4"}
            # DELETE、DELETE_CHILD、WRITE_DAC、WRITE_OWNER 和 GENERIC_ALL 都可以
            # 破坏绑定。根目录和部署文件另外不允他人写内容、添加目录项或改属性。
            mutation = 0x100d0040
            if not ancestor:
                mutation |= 0x40000116
            _, _, _, count, _ = unpack("<BBHHH", string_at(acl.value, 8))  # ACL
            entry = c_void_p()
            for i in range(count):
                if not get_ace(acl, i, byref(entry)):
                    raise WinError()
                kind, flags, size = unpack("<BBH", string_at(entry.value, 4))
                if flags & 0x08 or kind in (1, 6, 10, 12):  # INHERIT_ONLY 或拒绝项
                    continue
                if kind != 0 or size < 16:  # 未实现的允许项不推测权限。
                    return False
                mask, = unpack("<I", string_at(entry.value + 4, 4))
                if mask & mutation and sid(entry.value + 8) not in permitted:
                    return False
            return True
        finally:
            if descriptor.value:
                free(descriptor)

    return check


def deployment_controlled(path, info):
    if os.name == "nt":
        return windows_acl()(path)
    return (not info.st_mode & 0o022
            and (not hasattr(os, "geteuid") or info.st_uid in (0, os.geteuid())))


def read_limited(path, maximum):
    # 文件输入仍是普通请求：不能因设备、FIFO 或符号链接改变读取方式。
    before = path.lstat()
    if not ordinary(before, stat.S_ISREG):
        raise ValueError("只支持普通输入文件")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as file:
        opened = os.fstat(file.fileno())
        if not ordinary(opened, stat.S_ISREG) or not os.path.samestat(before, opened):
            raise ValueError("打开的普通输入文件与检查时不符")
        value = file.read(maximum + 1)
    if len(value) > maximum:
        raise ValueError("超出输入字节上限")
    return value


def local_file(root, name):
    if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
            or name in (".", "..")):
        raise ValueError("需要目录内已登记的普通文件名")
    path = root / name
    if os.name == "nt" and (name.endswith(".") or path.is_reserved()):
        raise ValueError("需要目录内已登记的普通文件名")
    info = path.lstat()
    if not ordinary(info, stat.S_ISREG) or not deployment_controlled(path, info):
        raise ValueError("不信任可被替换的部署文件")
    return path


class Host:
    """与每个操作的 JSON 输入分开，只有部署配置可以指定项目文件和授信。"""
    def __init__(self):
        path = Path(os.environ.get("FORGEPCB_CONTEXT_HOST", ""))
        expected = os.environ.get("FORGEPCB_CONTEXT_HOST_SHA256")
        if not path.is_absolute() or (os.name == "nt" and not re.fullmatch(r"[A-Za-z]:", path.drive)):
            raise ValueError("缺受信启动器配置")
        sha(expected)
        self.root = path.parent
        owner = self.root.lstat()
        if (self.root.resolve(strict=True) != self.root or not ordinary(owner, stat.S_ISDIR)
                or not deployment_controlled(self.root, owner)
                or (os.name == "nt" and any(not ordinary(p.lstat(), stat.S_ISDIR)
                                            or not windows_acl()(p, ancestor=True)
                                            for p in self.root.parents))):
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
