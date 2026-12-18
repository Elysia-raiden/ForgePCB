"""P02 内部读边界：外部调用、原生写入及调用方自报权限均不在本契约内。"""
from dataclasses import asdict, dataclass
from hmac import compare_digest
import re

from . import context_budget as projection
from .project import canonical, digest


def labels(*values):
    if any(type(v) is not str or not v or v.strip() != v or len(v) > 512 for v in values):
        raise ValueError("需要有界、规范的标识")


def keys(values, *, empty=True):
    if type(values) is not tuple or (not empty and not values):
        raise ValueError("需要明确的标识序列")
    labels(*values)
    if len(set(values)) != len(values):
        raise ValueError("重复标识")
    return tuple(sorted(values))


def sha(value):
    if type(value) is not str or re.fullmatch("[0-9a-f]{64}", value) is None:
        raise ValueError("需要摘要标识，不能使用显示名")


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


@dataclass(frozen=True)
class Version:
    """当前只读观察的工程、模式、父身份和 R04a 原生快照摘要。"""

    project: str
    revision: str
    fingerprint: str
    mode: str
    parent_revision: str | None = None
    parent_identity_sha256: str | None = None

    def __post_init__(self):
        labels(self.project, self.revision, self.mode)
        sha(self.fingerprint)
        if (self.parent_revision is None) != (self.parent_identity_sha256 is None):
            raise ValueError("父版及父身份摘要须同时声明")
        if self.parent_revision is not None:
            labels(self.parent_revision)
            sha(self.parent_identity_sha256)
            if self.parent_revision == self.revision:
                raise ValueError("父版不能等于当前版")

    def scope(self, selector):
        return projection.Scope(self.project, self.revision, self.fingerprint, selector,
                                digest(["P02.version/1", asdict(self)]))


@dataclass(frozen=True)
class SelectionApproval:
    """独立签发记录。记录摘要不是签名；必须与受信权限服务的当前签发锚核对。"""

    issuer: str
    issuance: str
    grant_sha256: str
    selection_sha256: str
    starts: int
    expires: int
    withdrawn: bool

    @property
    def fingerprint(self):
        return digest(["P02.selection-approval/1", asdict(self)])


@dataclass(frozen=True, repr=False)
class Access:
    """来自可信权限服务的长期范围，以及独立审核当前选择后签发的读权。

    输入采集摘要、长期范围、签发记录分别证明不同事实。authorization_sha256
    必须来自可信签发者的当前记录，不能从待验证的 approval 现算或从捕获/查询
    获取。受信调用方负责当前时钟与撤回状态；这里不信任同进程任意代码。
    原件访问沿用其独立的授权与清单边界，不使用此选择签发记录。
    """

    grant: projection.Grant
    starts: int
    expires: int
    withdrawn: bool
    approval: SelectionApproval | None = None
    authorization_sha256: str | None = None

    @property
    def grant_fingerprint(self):
        row = asdict(self.grant)
        for name in ("objects", "facts", "classifications"):
            row[name] = keys(row[name], empty=False)
        return digest(["P02.long-term-grant/1", row, self.starts, self.expires, self.withdrawn])


def guard(access, scope, now):
    if (type(access) is not Access or type(access.grant) is not projection.Grant
            or type(access.withdrawn) is not bool or not integer(now)
            or not integer(access.starts) or not integer(access.expires, 1)
            or access.withdrawn or not access.starts <= now < access.expires):
        return "inactive_read_grant"
    grant = access.grant
    if (grant.scope != scope or type(grant.target) is not projection.Target
            or (grant.target.role, grant.target.channel) != ("parser", "local_parser")):
        return "read_scope"
    if not integer(grant.max_bytes, 1) or not integer(grant.max_cost_micros):
        return "read_budget"
    try:
        keys(grant.objects, empty=False)
        keys(grant.facts, empty=False)
        if not set(keys(grant.classifications, empty=False)) <= set(projection.SENSITIVITY):
            return "read_scope"
    except ValueError:
        return "read_scope"
    return None


def selection_guard(access, now):
    """在任何选择内容返回之前核对独立签发、有效期及完整长期范围。"""
    if type(access) is not Access or type(access.approval) is not SelectionApproval:
        return "selection_authorization_required"
    record = access.approval
    try:
        sha(access.authorization_sha256)
        sha(record.grant_sha256)
        sha(record.selection_sha256)
        labels(record.issuer, record.issuance)
        if (not integer(now) or not integer(record.starts) or not integer(record.expires, 1)
                or record.withdrawn is not False or not record.starts <= now < record.expires):
            return "selection_authorization_inactive"
        if not compare_digest(record.fingerprint, access.authorization_sha256):
            return "selection_authorization_binding"
        if not compare_digest(record.grant_sha256, access.grant_fingerprint):
            return "selection_authorization_scope"
    except (TypeError, ValueError):
        return "selection_authorization_binding"
    return None


def bounded(value, grant):
    return len(canonical(value).encode("utf-8")) <= grant.max_bytes


def assess(grant, fragments):
    """额度由 R10c 实际预检；只做进程内零费用的数据投影，不调用模型或解析器。"""
    objects = tuple(sorted({obj for item in fragments for obj in item.objects}))
    facts = tuple(sorted(item.fact_id for item in fragments))
    req = projection.Request(grant.scope, grant.target, objects, facts, facts,
                             available=True, cost_upper_micros=0)
    return projection.assess(req, grant, tuple(fragments), limit=len(facts))
