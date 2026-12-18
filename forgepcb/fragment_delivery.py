"""Z05/R10c：把已定位的原件片段变成单目标、有限预算的预检载荷。

不读取路径、解析 locator、发送载荷或执行原文。调用方提供可信的实时授权查询
和（模型目标需要的）纯本地计量器。仅 Assessment.payload 是可交付内容；预检
不签发许可、预留费用或代替实际发送前的权限和版本复核。
"""
from dataclasses import dataclass

from . import context_budget as budget, original_index as index
from .adapters import Artifact
from .source_checks import Source


@dataclass(frozen=True, repr=False)
class CurrentPermission:
    """可信上游对这一精确片段的当前封签；不是用于向调用方签发权限的表单。

    原件许可负责字节及行额度；投影许可绑定当前快照、真实接收端和线上预算。
    分类覆盖原文和所有可见定位/身份字段，不从内容、路径或请求猜测。
    """
    location: index.OriginalLocation
    original: index.OriginalGrant
    outbound: budget.Grant
    fact_id: str
    objects: tuple[str, ...]
    kind: str
    classification: str
    encoding: str


def _denied(reason):
    return budget.Assessment(False, reason)


def _resolve(resolver, request, location):
    try:
        return resolver(request.scope, request.target, location)
    except Exception:
        return None


def _compatible(permission, request, location):
    if (type(permission) is not CurrentPermission or type(permission.location) is not index.OriginalLocation
            or permission.location != location or type(permission.original) is not index.OriginalGrant
            or permission.original.binding != location.binding or permission.original.allow_bytes is not True
            or type(permission.outbound) is not budget.Grant):
        return False
    grant = permission.outbound
    if (grant.scope != request.scope or grant.target != request.target
            or (location.binding.project_id, location.binding.revision) != (request.scope.project, request.scope.revision)
            or type(permission.kind) is not str or permission.kind not in ("document", "native")
            or permission.kind not in budget.ROLES[request.target.role][1]
            or type(permission.classification) is not str or permission.classification not in budget.SENSITIVITY
            or (request.target.channel.startswith("external_") and permission.classification != "public")
            or type(permission.encoding) is not str or permission.encoding not in ("utf-8", "utf-8-sig", "utf-16")):
        return False
    # 不先材料化正文再发现对象、片段或分类根本不获准；R10c 仍完整验证并计量。
    try:
        budget._label(permission.fact_id)
        fact = {permission.fact_id}
        objects = budget._set(request.objects)
        return (fact == budget._set(request.facts) and fact <= budget._set(grant.facts)
                and budget._set(permission.objects) <= objects <= budget._set(grant.objects)
                and permission.classification in budget._set(grant.classifications))
    except ValueError:
        return False


def prepare(artifact: Artifact, location: index.OriginalLocation, request: budget.Request, *,
            current_authorization, token_count=None, limits: index.IndexLimits = index.IndexLimits()):
    """重新定位、核准并返回一个 R10c Assessment，失败只给常量原因。

    ``current_authorization(scope, target, location)`` 是进程内可信授权读取器，
    可返回当期 CurrentPermission 或 None，不接收正文；禁止用历史定位许可或
    调用者提交的固定旧许可代替。读取前、定位后及交回前比对同一现行许可；调用端负责真实
    发送边界上的版本串行与撤权。编码固定在许可中，正文只解码、不修剪或补行。
    ``token_count`` 必须是指定模型的本地无副作用计量器，不是模型调用。
    """
    if (type(request) is not budget.Request or type(request.scope) is not budget.Scope
            or type(request.target) is not budget.Target or type(location) is not index.OriginalLocation
            or type(location.binding) is not index.OriginalBinding or not callable(current_authorization)):
        return _denied("缺精确定位、请求或现行授权查询")
    if (not all(type(value) is int for value in (location.first_line, location.last_line, location.offset, location.length))
            or not budget._hex(location.fragment_sha256)):
        return _denied("原件定位不完整")
    permitted = _resolve(current_authorization, request, location)
    if not _compatible(permitted, request, location):
        return _denied("无当前片段、范围、级别或接收方许可")
    if type(artifact) is not Artifact or artifact.encoding != permitted.encoding:
        return _denied("缺获准的原件或编码不符")

    found = index.locate_original(artifact, binding=location.binding, first_line=location.first_line,
                                  last_line=location.last_line, authorization=permitted.original,
                                  include_bytes=True, limits=limits)
    if _resolve(current_authorization, request, location) != permitted:
        return _denied("原件片段许可已变化")
    if found.gap is not None:
        return _denied("原件复核未通过：" + found.gap)
    if found.location != location or found.content is None:
        return _denied("当前原件与精确定位不符")
    codec, start, _, _ = index._layout(artifact.raw, permitted.encoding)
    if location.offset == start and location.offset + location.length == len(artifact.raw):
        return _denied("只允许片段，不交付整件")
    # 原件定位不借用 Artifact.location 或工件原名（其值可能是私有路径）。
    source = Source("sha256:" + location.binding.sha256, location.binding.revision, location.binding.sha256)
    locator = (f"lines:{location.first_line}-{location.last_line};offset:{location.offset};"
               f"length:{location.length};sha256:{location.fragment_sha256}")
    fragment = budget.Fragment(permitted.fact_id, request.scope, permitted.objects, permitted.kind,
                               permitted.classification, source, locator, found.content.decode(codec, errors="strict"),
                               current=True, coverage="complete")
    try:
        assessment = budget.assess(request, permitted.outbound, (fragment,), token_count=token_count)
    except (TypeError, ValueError, OverflowError):
        assessment = _denied("片段投影无法规范编码")
    if _resolve(current_authorization, request, location) != permitted:
        return _denied("原件片段许可已变化")
    return assessment
