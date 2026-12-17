"""独立于原生适配器的限界原件回读，按已核实清单和字节摘要查找，不进行路径 I/O。"""
from base64 import b64encode
from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from . import context_budget as projection
from .project import digest
from .source_checks import Source
from .task_context_access import Version, assess, bounded, guard, integer, labels, sha


_MAX_ARTIFACT = 64 * 1024 * 1024
_MAX_FRAGMENT = 64 * 1024


def _artifact(value):
    if (type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value)
            or value in {".", ".."}):
        raise ValueError("需要原件清单中的稳定键，不接受文件路径")


@dataclass(frozen=True)
class Location:
    """独立确定的物件定位；page 为稳定页键，None 表示文件级记录。"""

    key: str
    page: str | None
    byte_offset: int
    byte_length: int

    def __post_init__(self):
        labels(self.key)
        if self.page is not None:
            labels(self.page)
        if (not integer(self.byte_offset) or not integer(self.byte_length, 1)
                or self.byte_length > _MAX_FRAGMENT
                or self.byte_offset + self.byte_length > _MAX_ARTIFACT):
            raise ValueError("原件定位须为有界字节区间")


@dataclass(frozen=True)
class OriginalFile:
    """source.reference 是来源标签，不是可打开的路径；唯一定位不依赖图元解析。"""

    artifact_id: str
    region: str
    source: Source
    locations: tuple[Location, ...]
    classification: str
    valid_from: int
    expires: int
    withdrawn: bool = False

    def __post_init__(self):
        _artifact(self.artifact_id)
        labels(self.region)
        if (type(self.source) is not Source or self.classification not in projection.SENSITIVITY
                or not integer(self.valid_from) or not integer(self.expires, 1)
                or self.valid_from >= self.expires or type(self.withdrawn) is not bool
                or type(self.locations) is not tuple or not self.locations
                or any(type(row) is not Location for row in self.locations)):
            raise ValueError("缺可核实原件来源、期限、分类或定位")
        object.__setattr__(self, "locations", tuple(sorted(
            self.locations, key=lambda row: (row.key, row.page or "", row.byte_offset, row.byte_length))))


@dataclass(frozen=True)
class Manifest:
    """由可信来源单独提供预期摘要，不以读取请求或原件内容充当授权。"""

    version: Version
    files: tuple[OriginalFile, ...]

    def __post_init__(self):
        if (type(self.version) is not Version or type(self.files) is not tuple or not self.files
                or any(type(row) is not OriginalFile for row in self.files)):
            raise ValueError("缺少已编目的同版原件")
        object.__setattr__(self, "files", tuple(sorted(
            self.files, key=lambda row: (row.artifact_id, row.region, row.source.sha256))))

    @property
    def fingerprint(self):
        return digest(["P02.original-manifest/1", asdict(self)])


@dataclass(frozen=True)
class OriginalRequest:
    version: Version
    artifact_id: str
    region: str
    sha256: str
    location: Location

    def __post_init__(self):
        _artifact(self.artifact_id)
        labels(self.region)
        sha(self.sha256)
        if type(self.version) is not Version or type(self.location) is not Location:
            raise ValueError("需要明确的版本父链和原件定位")

    @property
    def selector(self):
        return digest(["P02.original/1", asdict(self)])

    @property
    def object_id(self):
        return "original/" + self.artifact_id

    @property
    def fact_id(self):
        return "location/" + self.selector


def read_original(request, *, current, manifest, expected_manifest, blobs, access, now):
    """只收 bytes 映射，不接受打开文件的函数、路径、软链接或同名模糊匹配。

    请求、可信当前检查点、清单摘要、字节与权限是独立输入。读取失败不返回字节。
    目标页/对象键来源于授权原件索引；此函数证明原件和位置，不解释未知图元。
    """
    def deny(reason):
        return dict(status="DENIED", reason=reason, data=None, writes=0)

    if (type(request) is not OriginalRequest or type(current) is not Version or request.version != current
            or type(manifest) is not Manifest or manifest.version != current):
        return deny("original_version")
    if reason := guard(access, current.scope(request.selector), now):
        return deny(reason)
    if expected_manifest != manifest.fingerprint:
        return deny("manifest_digest")
    grant = access.grant
    if request.object_id not in grant.objects or request.fact_id not in grant.facts:
        return deny("original_read_scope")
    candidates = [row for row in manifest.files if row.artifact_id == request.artifact_id]
    if len(candidates) != 1:
        return deny("original_key_not_unique")
    row = candidates[0]
    if (row.region != request.region or row.source.sha256 != request.sha256
            or row.source.revision != current.revision):
        return deny("original_source_scope")
    if row.withdrawn or not row.valid_from <= now < row.expires:
        return deny("inactive_original")
    if row.classification not in grant.classifications:
        return deny("original_read_scope")
    loc = request.location
    matches = [x for x in row.locations if x.key == loc.key and x.page == loc.page]
    if len(matches) != 1 or matches[0] != loc:
        return deny("original_location")
    # 先用编码下界拦住必然超限请求，再接触字节。最终包络也需要通过 R10c 上限。
    if 4 * ((loc.byte_length + 2) // 3) > grant.max_bytes:
        return deny("read_budget")
    if type(blobs) is not dict:
        return deny("immutable_original_required")
    raw = blobs.get(row.source.sha256)
    if (type(raw) is not bytes or not 0 < len(raw) <= _MAX_ARTIFACT
            or sha256(raw).hexdigest() != row.source.sha256):
        return deny("original_bytes_digest")
    end = loc.byte_offset + loc.byte_length
    if end > len(raw):
        return deny("original_location")
    data = raw[loc.byte_offset:end]
    encoded = b64encode(data).decode("ascii")
    fragment = projection.Fragment(request.fact_id, grant.scope, (request.object_id,),
                                   "document", row.classification, row.source,
                                   f"bytes:{loc.byte_offset}:{end}", encoded,
                                   current=True, coverage="complete")
    adm = assess(grant, (fragment,))
    body = dict(status="READ", reason=None, data_encoding="base64", data=encoded,
                version=asdict(current), source=asdict(row.source), location=asdict(loc),
                region=row.region, writes=0, parse_status="NOT_EVALUATED",
                authority="original_location_only")
    if not adm.admitted or not bounded(body, grant):
        return deny("read_budget")
    return body
