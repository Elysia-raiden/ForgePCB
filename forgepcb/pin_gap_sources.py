"""X05/Z05：将真实缺脚宿主与本次独立获准的原生行对账，不返回字节。"""

from dataclasses import dataclass

from . import adapters, jlc_adapter, original_index, pin_gap_evidence, source_locator


@dataclass(frozen=True)
class Result:
    """本次定位结果，不是完整脚序、物理证明或再次读取许可。"""

    status: str
    host_line: original_index.OriginalLocation | None = None
    inventory_pointer: pin_gap_evidence.InventoryItem | None = None


@dataclass(frozen=True, repr=False)
class PointerAuthorization:
    """可信授权读取器从同一快照/串行边界取得的现行权限，不是签发接口。"""

    host_line: original_index.OriginalLocation
    inventory_pointer: pin_gap_evidence.InventoryItem
    line: original_index.OriginalGrant
    whole: tuple[pin_gap_evidence.WholeArtifactGrant, ...]


_UNKNOWN = Result("UNKNOWN")


def _query(reader, *args):
    try:
        return reader(*args)
    except Exception:
        return None


def _whole_snapshot(reader, domain):
    permits = _query(reader, *domain)
    if type(permits) is not tuple or any(type(p) is not pin_gap_evidence.WholeArtifactGrant for p in permits):
        return ()
    return permits


def _component_record(record):
    return (type(record) is adapters.RecordSource
            and all(type(v) is str and v.strip()
                    for v in (record.kind, record.native_id, record.locator, record.client))
            and record.kind == "COMPONENT" and type(record.ticket) is int and record.ticket >= 0)


def _covers_whole(permits, required):
    return (type(permits) is tuple and all(type(p) is pin_gap_evidence.WholeArtifactGrant for p in permits)
            and all(tuple(g.binding for g in permits if g.binding.artifact_id == ref.artifact_id) == (ref,)
                    for ref in required))


def _pointer_current(proof, site, expected, selected, used):
    if type(proof) is not PointerAuthorization:
        return False
    location, pointer = proof.host_line, proof.inventory_pointer
    return (type(location) is original_index.OriginalLocation
            and type(location.binding) is original_index.OriginalBinding
            and all(type(v) is int for v in (location.first_line, location.last_line, location.offset, location.length))
            and type(location.fragment_sha256) is str and location == site
            and type(pointer) is pin_gap_evidence.InventoryItem
            and type(pointer.artifact) is original_index.OriginalBinding
            and type(pointer.pointer) is str and pointer == expected
            and type(proof.line) is original_index.OriginalGrant and proof.line == selected
            and _covers_whole(proof.whole, used))


def _matches_host(observed, site, manifest, target, proven):
    if (proven.status != "MISSING" or proven.subject != target or proven.host is None
            or proven.expected is None):
        return False
    host = proven.host
    rows = tuple(entry for entry in manifest.entries if entry.binding == site.binding)
    if len(rows) != 1:
        return False
    # 厂商生产者的 artifact_id 是它独立固定的原标签；行索引的 manifest
    # 可用另一稳定键，但必须明确指向完全相同的标签和整件摘要。
    artifact = host.artifact
    bound = site.binding
    return (host.document_kind == "PCB" and host.document_id == target.document_id
            and (artifact.project_id, artifact.revision, artifact.sha256)
            == (bound.project_id, bound.revision, bound.sha256)
            and rows[0].location == artifact.artifact_id
            and site.first_line == site.last_line == host.line
            and observed.locator == f"{rows[0].location}:{host.line}"
            and observed.native_id == host.native_key
            and observed.ticket == host.ticket and observed.client == host.client)


def locate(target: pin_gap_evidence.Target, observation: adapters.Observation, source: adapters.RecordSource, *,
           manifest: source_locator.Manifest, binding: jlc_adapter.Binding, entry_id: str, inventory_id: str,
           read_artifact, current_whole_grants, current_line_grants, allow_inventory_pointer=None,
           limits: original_index.IndexLimits = original_index.IndexLimits()) -> Result:
    """仅在实际缺脚证据和独立选择的 RecordSource 精确相合时返回元数据。

    两个实时查询均以 (project_id, revision) 为入参，在可信当前调用者的上下文中
    提供独立整件分析许可、以及逐条定位许可。read_artifact 只按整件生产者已核的
    OriginalBinding 读取，不按 locator 打开路径。若准备披露预期项，可信
    allow_inventory_pointer(OriginalLocation, InventoryItem) 须从同一授权快照或
    串行读取边界返回三项均在当时获准的 PointerAuthorization：精确 Pointer、
    该原生定位行、用过的整件。仅布尔同意或分次读到的许可不能证明同时有效。
    不接受 Pointer 作物理行或读回依据。该查询是成对返回前最后一次授权读取；
    未得到同刻证据则重新确认后至多返回物理行。本桥接不签发许可、不提供跨调用令牌，
    不承诺检测未观察到的撤回或在真实外发时替代授权。
    UNKNOWN 不泄露缺脚、许可、定位失败或未获准原件的信息。
    """
    if (type(target) is not pin_gap_evidence.Target or type(observation) is not adapters.Observation
            or not _component_record(source)
            or type(manifest) is not source_locator.Manifest or type(binding) is not jlc_adapter.Binding
            or type(limits) is not original_index.IndexLimits or not callable(read_artifact)
            or not callable(current_whole_grants) or not callable(current_line_grants)
            or (allow_inventory_pointer is not None and not callable(allow_inventory_pointer))):
        return _UNKNOWN
    domain = (binding.project_id, binding.revision)
    if ((manifest.project_id, manifest.revision) != domain
            or (observation.project_id, observation.revision) != domain):
        return _UNKNOWN

    # Dataclass membership on its own equates True, 1.0 and Decimal(1)
    # with native ticket 1. Demand a canonical record on BOTH sides.
    if (type(observation.records) is not tuple
            or not any(_component_record(record) and record == source for record in observation.records)):
        return _UNKNOWN

    def line_snapshot():
        permits = _query(current_line_grants, *domain)
        return permits.copy() if type(permits) is dict else {}

    initial_lines = line_snapshot()
    if not initial_lines:
        return _UNKNOWN
    whole = _whole_snapshot(current_whole_grants, domain)
    if not whole:
        return _UNKNOWN
    # 不拿 Gap 试探；也不从生产者结果合成 RecordSource 给索引。
    found = source_locator.locate(observation, source, manifest=manifest, grants=initial_lines,
                                  include_bytes=False, limits=limits)
    site = found.location
    if found.gap is not None or site is None or found.content is not None:
        return _UNKNOWN
    key = site.binding.artifact_id
    selected = initial_lines.get(key)

    def line_current():
        actual = line_snapshot().get(key)
        return (type(actual) is original_index.OriginalGrant
                and actual == selected and actual.binding == site.binding)

    def whole_current(required):
        return _covers_whole(_whole_snapshot(current_whole_grants, domain), required)

    used = set()

    def checked_read(ref):
        # 每次只读 producer 真正向可信加载器请求的、当前仍获准的整件。
        if not line_current() or not whole_current(used | {ref}) or not line_current():
            return None
        item = _query(read_artifact, ref)
        used.add(ref)
        return item if line_current() and whole_current(used) and line_current() else None

    if not line_current():
        return _UNKNOWN
    proven = pin_gap_evidence.inspect(target, binding=binding, entry_id=entry_id, inventory_id=inventory_id,
                                      read_artifact=checked_read, authorization=whole)
    if not _matches_host(source, site, manifest, target, proven):
        return _UNKNOWN

    def still_current():
        return line_current() and whole_current(used) and line_current()

    if not still_current():
        return _UNKNOWN
    if allow_inventory_pointer is not None:
        joint = _query(allow_inventory_pointer, site, proven.expected)
        if _pointer_current(joint, site, proven.expected, selected, used):
            return Result("LOCATED", host_line=site, inventory_pointer=proven.expected)
        if not still_current():
            return _UNKNOWN
    return Result("LOCATED", host_line=site)
