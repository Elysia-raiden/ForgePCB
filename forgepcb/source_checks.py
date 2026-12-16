"""R03a：仅核实规范化的完整型号、封装和物理脚序，不读写原生工程。

原件可共用；抽取和独立断言必须分别产生。调用方从可信复核记录提供断言摘要、
来源撤销状态和如实声明的派生链。本层不鉴别签名、不解析手册，也不从网表反推预期。
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from .project import canonical, digest
from .receipts import CheckResult, Finding


def _text(*items):
    if any(type(s) is not str or not s.strip() or s != s.strip() for s in items):
        raise ValueError("标识、版本、定位和脚号必须是规范化非空字符串")


@dataclass(frozen=True)
class Source:
    reference: str
    revision: str
    sha256: str

    def __post_init__(self):
        _text(self.reference, self.revision, self.sha256)
        if not re.fullmatch("[0-9a-f]{64}", self.sha256):
            raise ValueError("原件摘要无效")


@dataclass(frozen=True)
class PinTable:
    """单器件、单范围。pins 是 (物理脚号, 功能标识) 对；不把脚号转为整数。

    version 标识本次抽取或复核版本，locator 指向原件中的依据。
    lineage 列出本记录及除共同原件外全部生成来源的稳定 ID，不能仅列最后的导出步骤。
    complete 显式说明是否覆盖全部物理脚。部分表不能单独证明通过。
    """
    source: Source
    scope: str
    version: str
    locator: str
    lineage: tuple[str, ...]
    model: str
    package: str
    pins: tuple[tuple[str, str], ...]
    complete: bool

    def __post_init__(self):
        if not isinstance(self.source, Source) or type(self.complete) is not bool:
            raise ValueError("缺少资料来源或覆盖声明")
        _text(self.scope, self.version, self.locator, self.model, self.package)
        if not isinstance(self.lineage, tuple) or not self.lineage:
            raise ValueError("需要声明派生链")
        _text(*self.lineage)
        if len(set(self.lineage)) != len(self.lineage):
            raise ValueError("派生链重复或存在循环")
        if not isinstance(self.pins, tuple) or not self.pins:
            raise ValueError("脚序表不能为空")
        for row in self.pins:
            if not isinstance(row, tuple) or len(row) != 2:
                raise ValueError("脚序记录必须是二元组")
            _text(*row)
        if len(dict(self.pins)) != len(self.pins):
            raise ValueError("物理脚号重复")
        object.__setattr__(self, "lineage", tuple(sorted(self.lineage)))
        object.__setattr__(self, "pins", tuple(sorted(self.pins)))

    @property
    def fingerprint(self):
        return digest(asdict(self))


def verify(revision, scope, *, artifact: bytes | None, extraction: PinTable | None,
           assertion: PinTable | None, reviewed_hash: str | None, withdrawn: bool):
    """对照已复核的独立断言。reviewed_hash 必须从外部固定，不能用待检内容现场生成。

    范围或来源不适用时不认领矛盾；有效范围内已证实的错误优先于其余覆盖缺口。
    """
    _text(revision, scope)
    if type(withdrawn) is not bool or (artifact is not None and type(artifact) is not bytes):
        raise ValueError("要求原件字节和明确的撤销状态")
    if any(t is not None and not isinstance(t, PinTable) for t in (extraction, assertion)):
        raise ValueError("要求规范脚序表")
    if reviewed_hash is not None and not isinstance(reviewed_hash, str):
        raise ValueError("复核摘要必须是字符串")
    raw = sha256(artifact).hexdigest() if artifact else None
    hashes = dict(artifact=raw, extraction=extraction.fingerprint if extraction else None,
                  assertion=assertion.fingerprint if assertion else None, review=reviewed_hash)
    evidence = tuple(f"{k}:{v}" for k, v in hashes.items() if v)
    inputs = digest([revision, scope, withdrawn, hashes])
    findings = []

    def result(gap=""):
        verdict = "FAIL" if findings else "UNKNOWN" if gap else "PASS"
        output = digest([verdict, gap, [asdict(f) for f in findings], evidence])
        return CheckResult(revision, "source.pinout", scope, "COMPLETED", verdict,
                           evidence, tuple(findings), gap=gap, input_hash=inputs, output_hash=output)

    if withdrawn:
        return result("独立来源已撤销")
    if not raw or not assertion or not extraction or not reviewed_hash:
        return result("缺少原件、抽取表、独立断言或复核记录")
    if reviewed_hash != assertion.fingerprint:
        return result("断言与已复核版本不一致")
    if scope != assertion.scope or scope != extraction.scope:
        return result("核实范围不符")
    if extraction.source != assertion.source or raw != assertion.source.sha256:
        return result("原件、资料版本或来源不符")
    if (set(assertion.lineage).intersection(extraction.lineage)
            or extraction.fingerprint in assertion.lineage
            or assertion.fingerprint in extraction.lineage):
        return result("抽取表与断言共用派生来源，不能自证")

    def compare(field, expected, observed):
        if expected != observed:
            findings.append(Finding("SOURCE.PINOUT", (scope,), "all", field, "blocking",
                                    expected_ref=f"assertion:{reviewed_hash} {canonical(expected)}",
                                    observed=canonical(observed)))

    compare("model", assertion.model, extraction.model)
    compare("package", assertion.package, extraction.package)
    expected, observed = dict(assertion.pins), dict(extraction.pins)
    for pin in sorted(expected.keys() | observed.keys()):
        if pin not in expected and not assertion.complete:
            continue
        if pin not in observed and not extraction.complete:
            continue
        compare("pin:" + pin, expected.get(pin), observed.get(pin))
    return result("" if assertion.complete and extraction.complete else "物理脚序覆盖不全")
