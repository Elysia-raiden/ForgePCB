"""Q43-C02：把适配观察的源行定位交给已有 original_index，只处理原件内的行。

调用者独立固定项目、修订、完整定位标签、工件稳定 ID 与完整摘要；当前授权
另由调用者传入。观察（包括不完整的诊断）只提供来源约束和原字节，不授读权。
本模块不解析文件系统路径、不打开文件、不给不确定的位置补造记录或空白。
"""
from dataclasses import dataclass
import re

from . import adapters, original_index


def _label(text):
    return type(text) is str and bool(text.strip())


@dataclass(frozen=True)
class Entry:
    """完整定位标签，逐字匹配；不是文件名、磁盘路径或能被跟随的 URI。"""
    location: str
    binding: original_index.OriginalBinding

    def __post_init__(self):
        if not _label(self.location) or type(self.binding) is not original_index.OriginalBinding:
            raise ValueError("来源清单需要完整定位标签与独立工件绑定")


@dataclass(frozen=True)
class Manifest:
    """独立核实的来源清单，包括未被当前请求授权或缺件的同名候选。"""
    project_id: str
    revision: str
    entries: tuple[Entry, ...]

    def __post_init__(self):
        if (not _label(self.project_id) or not _label(self.revision)
                or type(self.entries) is not tuple or any(type(e) is not Entry for e in self.entries)):
            raise ValueError("需要独立来源清单")
        ids = set()
        for entry in self.entries:
            binding = entry.binding
            if (binding.artifact_id in ids
                    or (binding.project_id, binding.revision) != (self.project_id, self.revision)):
                raise ValueError("来源清单工件重复或混版")
            ids.add(binding.artifact_id)


def _observed(observation, source):
    if type(source) is adapters.RecordSource:
        return source in observation.records
    if type(source) is adapters.Gap:
        return source in observation.gaps
    if type(source) is adapters.Opaque:
        return source in observation.opaque
    return False


# Gap.locator 并不保证是行地址。只接受已有适配入口明确从源行产生的
# 诊断，或同一观察以对应 RecordSource/Opaque 确证的记录诊断。
_UNPAIRED_LINE_GAPS = {"invalid_record", "unsupported_edit_state", "unsupported_document"}
_NON_LINE_GAPS = {"missing_artifact", "missing_pin_inventory_artifact", "invalid_encoding",
                  "missing_dochead", "invalid_folder_profile", "unexpected_or_duplicate_document",
                  "missing_document", "incomplete_stack", "missing_outline", "missing_placements",
                  "source_identity_or_scope", "editor_version", "unbound_or_changed_bytes",
                  "missing_pin_inventory_evidence", "pin_inventory_not_independent",
                  # 此诊断的 native_id 只是脚号，不能独立确证原生宿主。
                  "missing_native_pin",
                  "untrusted_pin_inventory_bytes", "invalid_pin_inventory",
                  # StaticJLC emits these pin-inventory diagnostics at JSON
                  # pointers only, even if a different label makes one look like a line.
                  "pin_inventory_binding_mismatch", "invalid_pin_inventory_entry",
                  "invalid_schematic_generation_evidence", "invalid_schematic_wire_generation_evidence",
                  "schematic_generation_binding_mismatch", "schematic_wire_generation_binding_mismatch",
                  "unused_schematic_generation_evidence", "unused_schematic_wire_generation_evidence",
                  "missing_native_component"}


def _line_evidence(observation, source):
    if type(source) is adapters.RecordSource:
        return True  # canonical RecordSource is documented as an original record line
    if source.reason in _NON_LINE_GAPS:
        return False
    if type(source) is adapters.Opaque:
        return True  # observed opaque native record under the original bridge contract
    if (source.reason in _UNPAIRED_LINE_GAPS
            and type(observation.profile) is adapters.Profile
            and observation.profile.tool == "JLCEDA Pro"):
        return True
    return any(r.locator == source.locator and (not source.native_id or r.native_id == source.native_id)
               for rows in (observation.records, observation.opaque) for r in rows)


# 适配器行号是 1 起的 ASCII 正整数。保留冒号、空格、大小写等标签字面。
_LINE = re.compile(r"[1-9][0-9]{0,8}")


def _line(locator, by_label, complete_labels):
    if not _label(locator):
        return None, None, "invalid_locator"
    label, sep, number = locator.rpartition(":")
    is_line = bool(sep and _LINE.fullmatch(number))
    candidates = by_label.get(label, ()) if is_line else ()
    if locator in complete_labels:
        # Even a currently ungranted observed artifact is a whole-label
        # collision. Never redirect its label into another artifact's line.
        return None, None, "ambiguous_locator" if is_line and label in complete_labels else "not_line_locator"
    if not candidates:
        if not (is_line and label in complete_labels) and any(
                locator.startswith(base + "#/") or locator.startswith(base + ":byte:")
                for base in complete_labels):
            # A diagnostic suffix is only relative to a known *complete* label.
            # A typed row with an exact declared label never parses its label text.
            return None, None, "not_line_locator"
        return None, None, "unknown_artifact" if is_line else "invalid_locator"
    if len(candidates) != 1:
        return None, None, "ambiguous_locator"
    return candidates[0], int(number), None


def locate(observation: adapters.Observation,
           first: adapters.RecordSource | adapters.Gap | adapters.Opaque, *,
           manifest: Manifest, grants: dict[str, original_index.OriginalGrant] | None,
           last: adapters.RecordSource | adapters.Gap | adapters.Opaque | None = None,
           include_bytes: bool = False,
           limits: original_index.IndexLimits = original_index.IndexLimits()) -> original_index.OriginalResult:
    """定位并核验单行或含端点的连续行区间；不解释两端之间的原生语义。

    两端必须属于同一观察和同一原件。UNKNOWN 的诊断须有明确行证据，不能因
    整件标签恰好形似「另一件:行号」而读取另一件。STALE 不从同名位置回退。
    缺脚诊断的脚号不能确证宿主，不定位或读回；同地址的真实 RecordSource
    仍可作为独立行请求。摘要可单独返回；原字节仅在 include_bytes=True 且
    本次同绑定 OriginalGrant 允许时返回。
    """
    Result = original_index.OriginalResult
    if type(grants) is not dict or not grants or type(include_bytes) is not bool:
        return Result(gap="not_authorized")
    if type(observation) is not adapters.Observation or type(manifest) is not Manifest:
        return Result(gap="unbound_observation")
    if ((observation.project_id, observation.revision) != (manifest.project_id, manifest.revision)
            or observation.status not in ("READ", "UNKNOWN")):
        return Result(gap="observation_scope_mismatch")
    if not _observed(observation, first) or (last is not None and not _observed(observation, last)):
        return Result(gap="unobserved_locator")

    if not _line_evidence(observation, first) or (last is not None and not _line_evidence(observation, last)):
        return Result(gap="not_line_locator")

    labels = {}
    for entry in manifest.entries:
        labels.setdefault(entry.location, []).append(entry)
    artifacts = (observation.artifact, *observation.related)
    complete_labels = labels.keys() | {a.location for a in artifacts if type(a) is adapters.Artifact}
    entry, first_line, gap = _line(first.locator, labels, complete_labels)
    if gap is not None:
        return Result(gap=gap)
    if last is None:
        last_line = first_line
    else:
        tail, last_line, gap = _line(last.locator, labels, complete_labels)
        if gap is not None:
            return Result(gap=gap)
        if tail != entry:
            return Result(gap="cross_artifact_range")
    binding = entry.binding
    authorization = grants.get(binding.artifact_id)
    if type(authorization) is not original_index.OriginalGrant:
        return Result(gap="not_authorized")
    if authorization.binding != binding:
        return Result(gap="scope_mismatch")
    if include_bytes and not authorization.allow_bytes:
        return Result(gap="not_authorized")

    matches = tuple(artifact for artifact in artifacts
                    if type(artifact) is adapters.Artifact and artifact.location == entry.location)
    if not matches:
        return Result(gap="missing_artifact")
    if len(matches) != 1:
        return Result(gap="ambiguous_locator")
    return original_index.locate_original(matches[0], binding=binding, first_line=first_line,
                                          last_line=last_line, authorization=authorization,
                                          include_bytes=include_bytes, limits=limits)
