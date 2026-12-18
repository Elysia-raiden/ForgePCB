"""Z05：串接原生观测的定位与片段预检，不打开路径、签发许可或实际外发。"""

from dataclasses import dataclass, field

from . import adapters, context_budget, fragment_delivery, original_index, source_locator


@dataclass(frozen=True)
class LocationSummary:
    """已获准原件的精确定位，不包含原件标签、内部工件键或字节。"""

    first_line: int
    last_line: int
    offset: int
    length: int
    fragment_sha256: str
    artifact_sha256: str


@dataclass(frozen=True)
class Result:
    """只返回对应模式的值。失败无摘要、原文或内部诊断。"""

    status: str
    location: LocationSummary | None = None
    payload: str | None = field(default=None, repr=False)


@dataclass(frozen=True, repr=False)
class JointPermission:
    """可信授权端在同一次原子读取中取得的两侧许可；不是可自签的票据。"""

    locator: original_index.OriginalGrant
    fragment: fragment_delivery.CurrentPermission


_UNAVAILABLE = Result("UNAVAILABLE")


def _query(resolver, *args):
    try:
        return resolver(*args)
    except Exception:
        # 授权服务内部错误、缺项和拒绝均不向下游暴露细节。
        return None


def _select_artifact(observation, manifest, binding):
    # 仅用已经核实的绑定从同一观测取工件。标签只用于字面内存匹配，
    # 既不解析来源记录，也不从其他工件重建或查找同名文件的字节。
    entries = tuple(e for e in manifest.entries if e.binding == binding)
    if len(entries) != 1:
        return None
    found = tuple(a for a in (observation.artifact, *observation.related)
                  if type(a) is adapters.Artifact and a.location == entries[0].location)
    return found[0] if len(found) == 1 else None


def prepare(observation: adapters.Observation,
            first: adapters.RecordSource | adapters.Gap | adapters.Opaque, *,
            manifest: source_locator.Manifest, mode: str, current_location_grants,
            last: adapters.RecordSource | adapters.Gap | adapters.Opaque | None = None,
            request: context_budget.Request | None = None, current_authorization=None,
            current_joint_authorization=None, token_count=None, limits: original_index.IndexLimits = original_index.IndexLimits()) -> Result:
    """显式选择 location（仅定位）或 fragment（仅预检载荷）。

    current_location_grants(project_id, revision) 返回可信上游针对当前调用者的
    原件定位许可表，仅用于定位。载荷还要求调用方独立配置可信的
    current_joint_authorization(scope, target, location)：授权端须在同一事务快照
    或等价的原子读取内核实两侧当前许可，返回 JointPermission 或 None。不可在
    桥外顺序拼接旧查询、缓存历史决定或从待验输入签发。桥无法给两个独立授权端
    补出共同事务；旧 current_authorization 参数仅保留为失败关闭的兼容入口。

    最后一次联合授权读取是本地预检的判定时点，此后不调用其它查询或计量器。
    它不是跨时点有效的租约，也不代替实际发送时的权限与版本串行验证。计量器
    只能是可信的纯本地函数。
    """
    if (type(observation) is not adapters.Observation
            or type(manifest) is not source_locator.Manifest
            or not callable(current_location_grants)
            or type(limits) is not original_index.IndexLimits
            or type(mode) is not str or mode not in ("location", "fragment")):
        return _UNAVAILABLE
    domain = (manifest.project_id, manifest.revision)
    if mode == "location":
        if (request is not None or current_authorization is not None
                or current_joint_authorization is not None or token_count is not None):
            return _UNAVAILABLE
    elif (type(request) is not context_budget.Request or type(request.scope) is not context_budget.Scope
          or type(request.target) is not context_budget.Target or current_authorization is not None
          or not callable(current_joint_authorization)
          or (request.scope.project, request.scope.revision) != domain):
        return _UNAVAILABLE

    def location_grants():
        grants = _query(current_location_grants, *domain)
        return grants.copy() if type(grants) is dict else {}

    initial = location_grants()
    if not initial:
        return _UNAVAILABLE
    found = source_locator.locate(observation, first, last=last, manifest=manifest,
                                  grants=initial, include_bytes=False, limits=limits)
    location = found.location
    if found.gap is not None or location is None or found.content is not None:
        return _UNAVAILABLE
    key = location.binding.artifact_id
    selected = initial.get(key)

    def still_located():
        fresh = location_grants().get(key)
        return (type(fresh) is original_index.OriginalGrant
                and fresh == selected and fresh.binding == location.binding)

    if not still_located():
        return _UNAVAILABLE
    if mode == "location":
        return Result("LOCATED", LocationSummary(location.first_line, location.last_line,
                       location.offset, location.length, location.fragment_sha256, location.binding.sha256))

    artifact = _select_artifact(observation, manifest, location.binding)
    if artifact is None:
        return _UNAVAILABLE
    permission = None
    lost = False

    def resolve(scope, target, site):
        nonlocal permission, lost
        if lost or (scope, target, site) != (request.scope, request.target, location):
            lost = True
            return None
        joint = _query(current_joint_authorization, scope, target, site)
        if (type(joint) is not JointPermission
                or type(joint.locator) is not original_index.OriginalGrant
                or joint.locator != selected or joint.locator.binding != site.binding
                or type(joint.fragment) is not fragment_delivery.CurrentPermission
                or (permission is not None and joint.fragment != permission)):
            lost = True
            return None
        permission = joint.fragment
        return permission

    def count(target, payload):
        # 拒绝前不把正文传给计量方；计量期间发生的撤权由后续 resolve 丢弃结果。
        if resolve(request.scope, target, location) is None:
            raise ValueError("片段许可已变化")
        return token_count(target, payload)

    assessment = fragment_delivery.prepare(artifact, location, request, current_authorization=resolve,
                                           token_count=count if callable(token_count) else None, limits=limits)
    if (not assessment.admitted or assessment.payload is None
            or resolve(request.scope, request.target, location) is None):
        return _UNAVAILABLE
    return Result("PREPARED", payload=assessment.payload)
