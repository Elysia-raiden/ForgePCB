"""按可信调用者当前授权定位原生字节；不解释原生记录，也不访问路径。

业务调用者独立固定工件 ID、版本和完整 SHA-256，并在每次请求传入现行许可。
本模块不签发或缓存许可，也无法知道调用者重传的旧许可是否已被撤销。
"""
from codecs import BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE, getincrementaldecoder
from dataclasses import dataclass, field
from hashlib import sha256
import re

from .adapters import Artifact


_MAX_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_SOURCE_LINES = 100_000
_DECODE_CHUNK = 64 * 1024


def _positive(*values):
    return all(type(value) is int and value > 0 for value in values)


@dataclass(frozen=True)
class OriginalBinding:
    project_id: str
    revision: str
    artifact_id: str
    sha256: str

    def __post_init__(self):
        if (any(type(text) is not str or not text.strip()
                for text in (self.project_id, self.revision, self.artifact_id))
                or type(self.sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.sha256)):
            raise ValueError("需要明确项目、版本、工件身份及独立固定的摘要")


@dataclass(frozen=True)
class OriginalGrant:
    """此调用允许的含端点行范围与响应预算；默认仅可取得定位和摘要。"""
    binding: OriginalBinding
    first_line: int
    last_line: int
    max_lines: int
    max_bytes: int
    allow_bytes: bool = False

    def __post_init__(self):
        if (type(self.binding) is not OriginalBinding
                or not _positive(self.first_line, self.last_line, self.max_lines, self.max_bytes)
                or self.first_line > self.last_line or type(self.allow_bytes) is not bool):
            raise ValueError("需要明确原件的行范围及读回预算")


@dataclass(frozen=True)
class IndexLimits:
    """单次建索引的扫描上限；调用者可进一步缩小。"""
    max_source_bytes: int = _MAX_SOURCE_BYTES
    max_source_lines: int = _MAX_SOURCE_LINES

    def __post_init__(self):
        if (not _positive(self.max_source_bytes, self.max_source_lines)
                or self.max_source_bytes > _MAX_SOURCE_BYTES
                or self.max_source_lines > _MAX_SOURCE_LINES):
            raise ValueError("需要有界的原件索引预算")


@dataclass(frozen=True)
class OriginalLocation:
    """1 起始行号，0 起始绝对字节偏移；区间包含原行尾，排除文件起始 BOM。"""
    binding: OriginalBinding
    first_line: int
    last_line: int
    offset: int
    length: int
    fragment_sha256: str


@dataclass(frozen=True)
class OriginalResult:
    location: OriginalLocation | None = None
    gap: str | None = None
    content: bytes | None = field(default=None, repr=False)


def _layout(raw, encoding):
    if encoding in ("utf-8", "utf-8-sig"):
        return "utf-8", len(BOM_UTF8) if raw.startswith(BOM_UTF8) else 0, 1, 0
    if encoding == "utf-16":
        if raw.startswith(BOM_UTF16_LE):
            return "utf-16-le", 2, 2, 0
        if raw.startswith(BOM_UTF16_BE):
            return "utf-16-be", 2, 2, 1
    return None


def _line_bounds(raw, start, width, low, max_lines):
    # UTF-16 只查看对齐的码元，不能在字符中间把单字节 0a/0d 当作行尾。
    size, pos = len(raw), start
    bounds = [start]

    def separator(at):
        if width == 1:
            return raw[at]
        return raw[at + low] if raw[at + 1 - low] == 0 else 0

    while pos < size:
        char = separator(pos)
        pos += width
        if char == 13 and pos < size and separator(pos) == 10:
            pos += width
        if char in (10, 13) or pos == size:
            if len(bounds) > max_lines:
                return None
            bounds.append(pos)
    return bounds


def _valid_encoding(raw, start, codec):
    try:
        decode = getincrementaldecoder(codec)(errors="strict")
        data = memoryview(raw)
        for offset in range(start, len(raw), _DECODE_CHUNK):
            end = min(offset + _DECODE_CHUNK, len(raw))
            decode.decode(data[offset:end], final=end == len(raw))
        return True
    except UnicodeError:
        return False


def locate_original(artifact: Artifact, *, binding: OriginalBinding, first_line: int, last_line: int,
                    authorization: OriginalGrant | None = None, include_bytes: bool = False,
                    limits: IndexLimits = IndexLimits()) -> OriginalResult:
    """返回单一连续行区间。失败仅有缺口，不返回路径、部分定位、摘要或字节。

    仅识别 CRLF、CR、LF，不补末尾换行或虚构空行；完整件摘要包括 BOM，
    片段摘要仅覆盖原件上 [offset, offset+length)。不读 Artifact.location。
    内容须调用方显式申请且当前同绑定许可允许；撤权时改传 None 或较窄许可。
    """
    if type(binding) is not OriginalBinding or type(authorization) is not OriginalGrant:
        return OriginalResult(gap="not_authorized")
    if authorization.binding != binding:
        return OriginalResult(gap="scope_mismatch")
    if type(include_bytes) is not bool or (include_bytes and not authorization.allow_bytes):
        return OriginalResult(gap="not_authorized")
    if not _positive(first_line, last_line) or first_line > last_line:
        return OriginalResult(gap="invalid_range")
    if first_line < authorization.first_line or last_line > authorization.last_line:
        return OriginalResult(gap="outside_scope")
    if last_line - first_line + 1 > authorization.max_lines:
        return OriginalResult(gap="response_budget")
    if type(artifact) is not Artifact:
        return OriginalResult(gap="missing_artifact")
    if type(limits) is not IndexLimits or len(artifact.raw) > limits.max_source_bytes:
        return OriginalResult(gap="index_budget")
    if artifact.sha256 != binding.sha256:
        return OriginalResult(gap="digest_mismatch")

    raw = artifact.raw
    layout = _layout(raw, artifact.encoding)
    if layout is None:
        return OriginalResult(gap="invalid_encoding")
    codec, start, width, low = layout
    if (len(raw) - start) % width:
        return OriginalResult(gap="invalid_encoding")
    bounds = _line_bounds(raw, start, width, low, limits.max_source_lines)
    if bounds is None:
        return OriginalResult(gap="index_budget")
    if not _valid_encoding(raw, start, codec):
        return OriginalResult(gap="invalid_encoding")
    if last_line >= len(bounds):
        return OriginalResult(gap="out_of_range")
    offset, end = bounds[first_line - 1], bounds[last_line]
    length = end - offset
    if length > authorization.max_bytes:
        return OriginalResult(gap="response_budget")

    view = memoryview(raw)[offset:end]
    location = OriginalLocation(binding, first_line, last_line, offset, length, sha256(view).hexdigest())
    return OriginalResult(location=location, content=bytes(view) if include_bytes else None)
