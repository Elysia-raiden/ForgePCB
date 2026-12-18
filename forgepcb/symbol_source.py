"""Optional pre-wire evidence of single-unit schematic symbol contacts.

The caller independently reviews the origin and applicability, fixes the
assertion byte digest, and supplies the current project and symbol versions.
The assertion is not a signature or the library bytes; this module neither
discovers nor authenticates a library. It never uses physical pin/pad checks.
"""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import stat

from . import emit, nets, project


FRAME = "symbol_local_single_unit"
UNIT = "sheet units"
_RESERVED = frozenset(("verify_symbol_source", "symbol_review", "symbol_source"))


class UnknownSymbolSource(ValueError):
    """The independent evidence was unavailable or not applicable."""


class SymbolContactMismatch(ValueError):
    """Known valid evidence conflicts with the observed contact."""


@dataclass(frozen=True)
class Origin:
    source_id: str
    revision: str
    sha256: str
    locator: str
    status: str
    valid_until: str  # UTC YYYY-MM-DDTHH:MM:SSZ, checked at first admission


@dataclass(frozen=True)
class SymbolVersion:
    object_id: str
    symbol_id: str
    revision: str


@dataclass(frozen=True)
class SymbolReview:
    path: Path
    sha256: str  # Independently pre-fixed raw assertion-file digest.
    project_id: str
    project_revision: str
    symbols: tuple[SymbolVersion, ...]
    origin: Origin


@dataclass(frozen=True)
class _Binding:
    ref: str
    uid: str
    sheet: int | str
    symbol_id: str
    revision: str
    definition_sha256: str
    pins: tuple[tuple[str, str | None], ...]
    pose: tuple[int | float, ...]


@dataclass(frozen=True)
class _Admitted:
    bindings: tuple[_Binding, ...]
    contacts: tuple[tuple[tuple[str, tuple[Decimal, Decimal]], ...], ...]
    scope_sha256: str
    assertion_sha256: str
    source_version_sha256: str

    def report(self):
        return {
            "status": "PASS", "scope": "pre_wire_schematic_symbol_contacts",
            "scope_sha256": self.scope_sha256, "assertion_sha256": self.assertion_sha256,
            "source_version_sha256": self.source_version_sha256,
            "instances": len(self.bindings), "contacts": sum(map(len, self.contacts)),
        }


def _require(value, reason):
    if not value:
        raise UnknownSymbolSource("符号来源证据 UNKNOWN：" + reason)


def _text(value):
    return type(value) is str and bool(value) and value.strip() == value and value.isprintable()


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _strict_object(raw):
    # Decimal throughout so an observed sub-binary64 difference cannot be
    # approved just because the later wire path would round it to a float.
    def constant(_):
        raise ValueError("non-finite JSON value")
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8-sig")
        value = json.loads(raw, parse_float=Decimal, parse_constant=constant, object_pairs_hook=nets.unique_object)
    except (ValueError, TypeError, ArithmeticError, RecursionError):
        raise UnknownSymbolSource("符号来源证据 UNKNOWN：不能读取严格的原始证据对象") from None
    _require(type(value) is dict, "不能读取严格的原始证据对象")
    return value


def _items(value, message):
    _require(type(value) is list and all(type(item) is dict for item in value), message)
    return value


def _point(at):
    _require(type(at) is list and len(at) == 2 and all(type(n) in (int, Decimal) for n in at),
             "局部接点须为原生有限数值坐标对")
    p = tuple(Decimal(n) for n in at)
    _require(all(n.is_finite() and _finite(n) for n in p), "局部接点超出有限数值域")
    return p


def _definition(symbol):
    _require(_text(symbol) or (type(symbol) is dict and bool(symbol)), "缺少精确符号定义")
    try:
        raw = json.dumps(symbol, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        return sha256(raw.encode()).hexdigest()
    except (ValueError, TypeError, RecursionError):
        raise UnknownSymbolSource("符号来源证据 UNKNOWN：符号定义不可冻结") from None


def _request(design, circuit, emit_plan, indexed, project_id, project_revision, symbols):
    _require(_text(project_id) and _text(project_revision), "缺少独立当前项目身份或修订")
    _require(type(symbols) is tuple and bool(symbols), "缺少独立逐 UID 符号版本")
    versions = {}
    for symbol in symbols:
        _require(type(symbol) is SymbolVersion and all(_text(getattr(symbol, name))
                 for name in ("object_id", "symbol_id", "revision")), "独立符号版本不完整")
        _require(symbol.object_id not in versions, "独立符号版本的 UID 重复")
        versions[symbol.object_id] = symbol

    place = design.get("sch", {})
    place = place.get("place") if type(place) is dict else None
    parts = _items(design.get("parts"), "缺少独立设计器件")
    _require(type(place) is dict and place.keys() == indexed.keys() and len(parts) == len(indexed),
             "符号来源模式需要完整的单投影放置和独立器件")
    _require(versions.keys() == {binding.uid for binding in indexed.values()}, "独立符号版本未完整覆盖 UID")
    pages = {b.ref: page.sheet for page in emit_plan.pages for b in page.bindings}
    definitions, bindings = {}, []
    remaining = set(indexed)
    for part in parts:
        ref = part.get("id")
        _require(_text(ref) and ref in remaining, "独立器件缺失、未知或重复")
        remaining.remove(ref)
        uid = indexed[ref].uid
        _require(part.get("object_id") == uid and circuit["parts"][ref].get("object_id", uid) == uid,
                 "独立设计 UID 与计划不符")
        version = versions[uid]
        definition = _definition(part.get("symbol"))
        _require(definitions.setdefault((version.symbol_id, version.revision), definition) == definition,
                 "同一独立符号版本对应多个设计定义")
        pins = part.get("pins")
        _require(type(pins) is dict and pins and pins == circuit["parts"][ref].get("pins")
                 and all(_text(num) and (net is None or type(net) is str) for num, net in pins.items()),
                 "独立脚号或网络与电路不符")
        at = place[ref]
        _require(type(at) in (list, tuple) and len(at) == 3
                 and all(type(n) in (int, float) and _finite(n) for n in at), "独立放置原点和角度无效")
        bindings.append(_Binding(ref, uid, pages[ref], version.symbol_id, version.revision,
                                 definition, tuple(sorted(pins.items())), tuple(at)))
    bindings = tuple(sorted(bindings, key=lambda item: item.uid))
    scope = project.digest({
        "schema": 1, "project": project_id, "revision": project_revision, "frame": FRAME, "unit": UNIT,
        "items": [(b.uid, b.sheet, b.symbol_id, b.revision, b.definition_sha256, b.pins) for b in bindings],
    })
    return bindings, scope


def _finite(value):
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def scope(design, circuit, emit_plan, *, project_id, project_revision, symbols):
    """Project scope for external review; refs, ordering and placement can change."""
    plan = emit.freeze_plan(emit_plan)
    return _request(design, circuit, plan, plan.index(circuit), project_id, project_revision, symbols)[1]


def validate_option(enabled, review):
    _require(type(enabled) is bool and enabled == (review is not None),
             "符号核验开关必须为布尔值且与独立复核参数同时声明")


def check_input(design):
    # Only the explicit build arguments govern verification. Do not serialize
    # names reserved for this evidence or confuse them with project metadata.
    for values in (design, design.get("board"), design.get("sch")):
        _require(type(values) is not dict or not (_RESERVED & values.keys()),
                 "符号来源核验不能由设计或回调声明")


def _source(origin):
    _require(type(origin) is Origin and all(_text(v) for v in (origin.source_id, origin.revision, origin.locator))
             and _digest(origin.sha256), "独立来源身份、版本、原件摘要或定位无效")
    _require(type(origin.status) is str and origin.status == "active", "独立来源未生效或已撤回")
    try:
        expiry = datetime.strptime(origin.valid_until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        _require(expiry.strftime("%Y-%m-%dT%H:%M:%SZ") == origin.valid_until, "独立来源有效期无效")
    except (ValueError, TypeError):
        raise UnknownSymbolSource("符号来源证据 UNKNOWN：独立来源有效期无效") from None
    _require(datetime.now(timezone.utc) < expiry, "独立来源已过期")
    return asdict(origin)


def admit(review, design, circuit, emit_plan, indexed, *, out):
    """Read and freeze the review once, before any generation or callbacks."""
    _require(type(review) is SymbolReview and isinstance(review.path, Path) and _digest(review.sha256),
             "缺少本地独立断言或外部预固定摘要")
    origin = _source(review.origin)
    bindings, expected_scope = _request(design, circuit, emit_plan, indexed, review.project_id,
                                        review.project_revision, review.symbols)
    try:
        path = review.path.resolve(strict=True)
        _require(not path.is_relative_to(out.resolve()) and stat.S_ISREG(path.stat().st_mode),
                 "独立断言必须是交付目录外的当地文件")
        raw = path.read_bytes()
    except (OSError, RuntimeError):
        raise UnknownSymbolSource("符号来源证据 UNKNOWN：独立断言不可读取") from None
    _require(sha256(raw).hexdigest() == review.sha256, "独立断言原始字节与预固定摘要不符")
    claim = _strict_object(raw)
    _require(claim.keys() == {"schema", "scope_sha256", "source", "frame", "unit", "items"}
             and type(claim["schema"]) is int and claim["schema"] == 1
             and claim["frame"] == FRAME and claim["unit"] == UNIT, "不支持的符号局部框架、单位或断言格式")
    _require(claim["source"] == origin, "断言和独立当前来源、版本、定位或有效性不符")
    _require(claim["scope_sha256"] == expected_scope, "断言的项目修订、UID、页或符号范围不符")

    expected = {item.uid: item for item in bindings}
    verified, definitions = {}, {}
    for row in _items(claim["items"], "缺少逐 UID 符号断言"):
        _require(row.keys() == {"object_id", "symbol_id", "revision", "definition_sha256", "contacts"},
                 "逐 UID 符号断言字段不符")
        uid = row["object_id"]
        _require(_text(uid) and uid in expected and uid not in verified, "断言 UID 缺失、未知或重复")
        item = expected[uid]
        _require((row["symbol_id"], row["revision"], row["definition_sha256"]) ==
                 (item.symbol_id, item.revision, item.definition_sha256), "逐 UID 符号定义或版本不符")
        pins = dict(item.pins)
        contacts = {}
        for contact in _items(row["contacts"], "缺少逐脚符号接点"):
            _require(contact.keys() == {"pin", "at"}, "符号接点字段不符")
            num = contact["pin"]
            _require(_text(num) and num in pins and num not in contacts, "断言原始脚号缺失、未知或重复")
            contacts[num] = _point(contact["at"])
        _require(contacts.keys() == pins.keys(), "断言未覆盖全部原始脚号")
        validated = tuple(sorted(contacts.items()))
        _require(definitions.setdefault((item.symbol_id, item.revision), validated) == validated,
                 "同一单元符号版本的独立断言互相矛盾")
        verified[uid] = validated
    _require(verified.keys() == expected.keys(), "断言未完整覆盖独立 UID")
    return _Admitted(bindings, tuple(verified[b.uid] for b in bindings), expected_scope, review.sha256,
                     project.digest(origin))


def verify(admitted, raw):
    """Compare actual pre-wire raw local contacts; no independent placement backfill."""
    geometry = _strict_object(raw)
    remaining = {b.ref: (b.uid, dict(pins)) for b, pins in zip(admitted.bindings, admitted.contacts, strict=True)}
    rows = _items(geometry.get("parts"), "缺少实际符号投影")
    refs = [row.get("ref") for row in rows]
    _require(all(_text(ref) for ref in refs) and len(set(refs)) == len(refs) and set(refs) == remaining.keys(),
             "只支持逐 UID 完整的唯一单元符号投影")
    for row in rows:
        uid, contacts = remaining[row["ref"]]
        # Ref is just the locator for the independent binding. A native ID
        # present in the observation cannot replace or contradict that binding.
        if any(name in row and row[name] != uid for name in ("native_id", "object_id")):
            raise SymbolContactMismatch("符号来源 FAIL：实读符号 UID 与独立绑定不符")
        for pin in _items(row.get("pins"), "缺少实际符号接点"):
            num = pin.get("num")
            _require(_text(num) and num in contacts, "实读原字符串脚号缺失、未知或重复")
            if _point(pin.get("at")) != contacts.pop(num):
                raise SymbolContactMismatch("符号来源 FAIL：实读局部符号接点与冻结原件不符")
        _require(not contacts, "实读接点未覆盖全部原始脚号")


def guard_design(admitted, design, *, stripped):
    """Do not let callbacks or the producer replace the already checked scope."""
    by_ref = {item.ref: item for item in admitted.bindings}
    sch = design.get("sch")
    place = sch.get("place") if type(sch) is dict else None
    _require(type(place) is dict and place.keys() == by_ref.keys(),
             "布线后独立定位范围发生变化")
    parts = _items(design.get("parts"), "布线后独立器件范围发生变化")
    for part in parts:
        ref = part.get("id")
        _require(_text(ref) and ref in by_ref, "布线后独立器件范围发生变化")
        item = by_ref.pop(ref)
        at = place[ref]
        _require((("object_id" not in part) if stripped else part.get("object_id") == item.uid)
                 and part.get("pins") == dict(item.pins) and _definition(part.get("symbol")) == item.definition_sha256
                 and type(at) in (list, tuple) and all(type(n) in (int, float) for n in at)
                 and tuple(at) == item.pose, "布线后独立身份、脚号、符号或位姿发生变化")
    _require(not by_ref, "布线后独立器件范围发生变化")
