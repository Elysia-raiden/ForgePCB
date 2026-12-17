"""P02 内部读边界：外部调用、原生写入及调用方自报权限均不在本契约内。"""
from dataclasses import asdict, dataclass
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
class Access:
    """独立权限服务的当前读授权；与任务输入和资料内容分开。

    本层不验证签名。受信调用方必须提供可信当前时钟、撤回状态和读权限；
    本地权限不因主体、用法、模式、父版或选择器变化而自动继承。
    """

    grant: projection.Grant
    starts: int
    expires: int
    withdrawn: bool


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


def bounded(value, grant):
    return len(canonical(value).encode("utf-8")) <= grant.max_bytes


def assess(grant, fragments):
    """额度由 R10c 实际预检；只做进程内零费用的数据投影，不调用模型或解析器。"""
    objects = tuple(sorted({obj for item in fragments for obj in item.objects}))
    facts = tuple(sorted(item.fact_id for item in fragments))
    req = projection.Request(grant.scope, grant.target, objects, facts, facts,
                             available=True, cost_upper_micros=0)
    return projection.assess(req, grant, tuple(fragments), limit=len(facts))
