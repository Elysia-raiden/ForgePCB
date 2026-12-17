"""R03a：分别核实物理脚序及实际选型库的引脚复用，不读写原生工程。

原件可共用；抽取和独立断言必须分别产生。调用方从可信复核记录提供断言摘要、
来源撤销状态和如实声明的派生链。本层不鉴别签名、不解析手册，也不从网表反推预期。
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from . import resources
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


LIBRARY_VERIFIER = "source.library.v1"
PINOUT_VERIFIER = "source.pinout.current_library.v1"


def _chain(lineage):
    if type(lineage) is not tuple or not lineage:
        raise ValueError("需要完整派生链")
    _text(*lineage)
    if len(set(lineage)) != len(lineage):
        raise ValueError("派生链重复或存在循环")
    return tuple(sorted(lineage))


@dataclass(frozen=True)
class LibraryAssertion:
    """独立复核的有限库范围，非所有芯片能力。不得从待验库或求解结果生成。

    pads 每行是物理脚号及该脚全部别名；functions 每行是实例、角色、物理脚、
    GPIO、AF、驱动。同一脚可在不同实例出现。complete 不能替代逐项覆盖。
    """
    source: Source
    revision: str
    scope: str
    version: str
    locator: str
    lineage: tuple[str, ...]
    model: str
    package: str
    pads: tuple[tuple[str, tuple[str, ...]], ...]
    functions: tuple[tuple[str, str, str, str, int, str], ...]
    complete: bool

    def __post_init__(self):
        if type(self.source) is not Source or type(self.complete) is not bool:
            raise ValueError("缺少资料来源或覆盖声明")
        _text(self.revision, self.scope, self.version, self.locator, self.model, self.package)
        object.__setattr__(self, "lineage", _chain(self.lineage))
        if type(self.pads) is not tuple or type(self.functions) is not tuple:
            raise ValueError("需要不可变的物理脚及复用表")
        owners, pads, roles = {}, {}, set()
        for row in self.pads:
            if type(row) is not tuple or len(row) != 2:
                raise ValueError("需要物理脚和别名表")
            pad, aliases = row
            resources.named(pad)
            if pad in pads or type(aliases) is not tuple or not aliases:
                raise ValueError("物理脚重复或缺少别名")
            for alias in aliases:
                if resources.named(alias) in owners:
                    raise ValueError("别名重复或对应多个物理脚")
                owners[alias] = pad
            pads[pad] = tuple(sorted(aliases))
        for row in self.functions:
            if type(row) is not tuple or len(row) != 6:
                raise ValueError("需要实例、角色、物理脚、GPIO、AF、驱动")
            instance, role, pad, gpio, af, drive = row
            key = (resources.named(instance), resources.named(role))
            if (key in roles or owners.get(resources.named(gpio)) != resources.named(pad)
                    or type(af) is not int or not 0 <= af <= 15
                    or drive not in ("in", "out", "od", "turnaround")):
                raise ValueError("复用断言重复、无效或与独立脚表不符")
            roles.add(key)
        object.__setattr__(self, "pads", tuple(sorted(pads.items())))
        object.__setattr__(self, "functions", tuple(sorted(self.functions)))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class LibraryReview:
    """来自可信登记的原件、独立断言及外部固定摘要、抽取元数据与当前撤回状态。

    同 PinTable，lineage 须列出除共同原件外全部祖先。层内不验证签名或隐瞒的祖先。
    """
    artifact: bytes | None
    assertion: LibraryAssertion | None
    reviewed_hash: str | None
    extraction_version: str
    lineage: tuple[str, ...]
    withdrawn: bool
    verifier: str = LIBRARY_VERIFIER

    def __post_init__(self):
        if (self.artifact is not None and type(self.artifact) is not bytes
                or self.assertion is not None and type(self.assertion) is not LibraryAssertion
                or self.reviewed_hash is not None and type(self.reviewed_hash) is not str
                or type(self.withdrawn) is not bool):
            raise ValueError("复核输入或撤回状态无效")
        _text(self.extraction_version, self.verifier)
        object.__setattr__(self, "lineage", _chain(self.lineage))


@dataclass(frozen=True)
class LibraryPinoutReview(LibraryReview):
    """仅认证物理脚及脚别名，重新与当前求解库比对；不以独立的旧 PASS/FAIL 代替。"""
    verifier: str = PINOUT_VERIFIER

    def __post_init__(self):
        super().__post_init__()
        if self.assertion and self.assertion.functions:
            raise ValueError("脚序证据不得包含功能复用断言")


def _library_facts(library, *, pinout_only):
    # 共用求解器的脚别名解析器；脚序核实不依赖另一份证据或复用表有效。
    if pinout_only:
        resources.pad_owners(library["pads"])
        functions, gaps = {}, ()
    else:
        functions, gaps = resources.inspect_capabilities(library)
    _text(library["device"], library["package"])
    facts = dict(model=library["device"], package=library["package"])
    for pad, aliases in sorted(library["pads"].items()):
        facts["pad:" + pad] = tuple(sorted(aliases))
    for instance, group in sorted(functions.items()):
        for role, mux in group.items():
            facts[f"mux:{instance}.{role}"] = mux
    return facts, gaps


def verify_library(revision, scope, *, library, review: LibraryReview | None):
    """每次从当前求解库重建观察值。返回公共回执、来源登记及实际比较范围。"""
    if review is not None and type(review) is not LibraryReview:
        raise ValueError("不能用旧回执或脚序断言充当完整库复核输入")
    return _verify_current(revision, scope, library=library, review=review, pinout_only=False)


def verify_library_pinout(revision, scope, *, library, review: LibraryPinoutReview):
    """把独立脚序断言与当前库重验。结果仅用于物理脚范围，不授权完整选型。"""
    if type(review) is not LibraryPinoutReview:
        raise ValueError("须用可重验的脚序断言而非旧回执")
    return _verify_current(revision, scope, library=library, review=review, pinout_only=True)


def _verify_current(revision, scope, *, library, review, pinout_only):
    _text(revision, scope)
    check_id, verifier, rule = (("source.pinout", PINOUT_VERIFIER, "SOURCE.PINOUT") if pinout_only
                                else ("source.library", LIBRARY_VERIFIER, "SOURCE.LIBRARY"))
    assertion = review.assertion if review else None
    raw = sha256(review.artifact).hexdigest() if review and review.artifact else None
    trace = dict(revision=revision, scope=scope, verifier=verifier, artifact=raw)
    if review:
        trace.update(extraction_version=review.extraction_version, lineage=review.lineage,
                     review=review.reviewed_hash, reviewed_verifier=review.verifier,
                     withdrawn=review.withdrawn)
    expected, observed, checked, findings = {}, {}, [], []
    if assertion:
        trace.update(assertion=assertion.fingerprint, assertion_version=assertion.version,
                     assertion_source=asdict(assertion.source), assertion_locator=assertion.locator,
                     assertion_lineage=assertion.lineage, assertion_revision=assertion.revision,
                     assertion_scope=assertion.scope, complete=assertion.complete)
        expected.update(model=assertion.model, package=assertion.package)
        for pad, aliases in assertion.pads:
            expected["pad:" + pad] = aliases
        for instance, role, pad, gpio, af, drive in assertion.functions:
            expected[f"mux:{instance}.{role}"] = dict(pad=pad, gpio=gpio, af=af, drive=drive)

    def done(gap="", *, stale=False):
        missing = tuple(sorted(observed.keys() - expected.keys()))
        extra = tuple(sorted(expected.keys() - observed.keys()))
        coverage = dict(required=observed, asserted=expected, compared=tuple(checked),
                        unasserted=missing, absent_from_library=extra)
        verdict = "STALE" if stale else "FAIL" if findings else "UNKNOWN" if gap else "PASS"
        refs = tuple(f"{key}:{trace[key]}" for key in
                     ("artifact", "library", "assertion", "review", "verifier") if trace.get(key))
        inputs = digest(trace)
        outputs = digest([inputs, verdict, gap, coverage, [asdict(f) for f in findings]])
        receipt = CheckResult(revision, check_id, scope, "COMPLETED", verdict,
                              refs, tuple(findings), gap=gap, input_hash=inputs, output_hash=outputs)
        return dict(receipt=receipt, provenance=trace, coverage=coverage)

    try:
        trace["library"] = digest(library)
        source = library["source"]
        current = Source(source["url"], source["revision"], source["sha256"])
        _text(source["pinout"])
        trace.update(source=asdict(current), locator=source["pinout"])
        observed, gaps = _library_facts(library, pinout_only=pinout_only)
    except (KeyError, TypeError, ValueError, AttributeError):
        return done("当前库缺少有效的来源、物理脚或复用记录")
    if not assertion or not raw or not review.reviewed_hash:
        return done("缺少原件、独立库断言或复核摘要")
    if review.withdrawn:
        return done("独立来源已撤销")
    if (set(assertion.lineage).intersection(review.lineage)
            or trace["library"] in assertion.lineage or assertion.fingerprint in review.lineage):
        return done("库与断言共用派生来源，不能自证")
    if (assertion.revision != revision or assertion.scope != scope
            or assertion.fingerprint != review.reviewed_hash or review.verifier != verifier
            or assertion.source != current or raw != current.sha256 or assertion.locator != source["pinout"]):
        return done("修订、范围、断言、核实器、原件或定位与复核登记不符", stale=True)

    # 未列入独立断言的新增对象不推定正确，也不凭空认定违规。
    for key, wanted in sorted(expected.items()):
        checked.append(key)
        actual = observed.get(key)
        if actual != wanted:
            cause = "pin:" + key[4:] if pinout_only and key.startswith("pad:") else key
            objects = (scope,) if pinout_only else (scope, key)
            findings.append(Finding(rule, objects, "all", cause, "blocking",
                                    expected_ref=f"assertion:{review.reviewed_hash} {canonical(wanted)}",
                                    observed=canonical(actual)))
    incomplete = (not assertion.complete or observed.keys() - expected.keys()
                  or not pinout_only and not assertion.functions)
    if incomplete:
        gaps += ("物理脚覆盖不全" if pinout_only else "物理脚或功能复用覆盖不全",)
    return done("；".join(gaps))
