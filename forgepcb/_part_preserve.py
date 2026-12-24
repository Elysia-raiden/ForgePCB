"""Optional literal single-unit contract for the writer, not a library selector."""
from dataclasses import dataclass


@dataclass(frozen=True)
class SinglePart:
    """Independent expected symbol and local pin ID → number, bound to one UID."""
    symbol: str
    version: str
    part: str
    pins: tuple[tuple[str, str], ...]

    def __post_init__(self):
        from . import native_files as nf

        if (not nf._reference_key(self.symbol) or not nf._reference_key(self.version)
                or not nf._label(self.part) or type(self.pins) is not tuple
                or not 0 < len(self.pins) <= 256
                or any(type(p) is not tuple or len(p) != 2
                       or not all(nf._reference_key(x) for x in p) for p in self.pins)
                or any(len(set(col)) != len(self.pins) for col in zip(*self.pins))):
            raise ValueError("单 PART 计划需要明确的符号、版本、部件和一一对应的字面脚号")


def require_snapshot(docs, source):
    """Even a marker on the enclosing DOCHEAD invalidates a child assertion."""
    for doc in docs:
        for header, _ in doc:
            if "pend" in header or "revoke" in header or header["type"] == "DELETE_DOC":
                raise ValueError(f"单 PART（{source}） UNKNOWN：不支持协同或文档删除状态")


def _symbol_rows(doc):
    seen = set()
    for i, (header, body) in enumerate(doc):
        if i:
            key = header["id"]
            if type(key) is not str or not key.strip() or key in seen:
                raise ValueError("符号行标识缺失或重复")
            seen.add(key)
        yield i, header, body


def verify_part(binding, domain, instance, attrs, meta, docs):
    """Check each side against the plan, not against the other side's output."""
    from . import native_files as nf

    expected = binding.single_part
    prefix = f"单 PART（{domain}，位号 {binding.ref}）"
    if type(expected) is not SinglePart:
        raise ValueError(prefix + " UNKNOWN：未提供有效的独立声明")
    native = instance.get("attrs")
    if type(native) is not dict or native.get("Symbols") not in (None, "[]"):
        raise ValueError(prefix + " UNKNOWN：不支持间接符号")
    if domain == "SCH_PAGE":
        if (not nf._local_page_row(instance) or instance.get("parentId") not in (None, "")
                or native.get("Reuse Block") or "Symbol" in native or "Symbol" not in attrs
                or not nf._local_page_row(attrs["Symbol"])):
            raise ValueError(prefix + " UNKNOWN：缺少唯一直接符号引用")
        if not nf._label(instance.get("partId")):
            raise ValueError(prefix + " UNKNOWN：缺少实例 partId")
        if instance["partId"] != expected.part:
            raise ValueError(prefix + " MISMATCH：实例 partId 与计划不符")
    symbol = expected.symbol
    if (meta["attributes"].get("Symbol") != symbol
            or "Symbol" in attrs and attrs["Symbol"].get("value") != symbol
            or "Symbol" in native and native["Symbol"] != symbol
            or not nf._compatible_device_label(native.get("SymbolName"), symbol)):
        raise ValueError(prefix + " MISMATCH：符号引用与计划不符")

    verify_symbol(binding, domain, docs)


def verify_symbol(binding, domain, docs):
    from . import saved_symbol_pins

    prefix = f"单 PART（{domain}，位号 {binding.ref}）"
    expected = binding.single_part
    copies = [doc for doc in docs if doc[0][1].get("uuid") == expected.symbol]
    if len(copies) != 1 or copies[0][0][1]["docType"] != "SYMBOL":
        raise ValueError(prefix + " UNKNOWN：缺少唯一的本侧 SYMBOL")
    try:
        actual, _ = saved_symbol_pins.project_pin_rows(_symbol_rows(copies[0]), domain, 0)
    except (KeyError, TypeError, ValueError, AttributeError, StopIteration) as exc:
        raise ValueError(prefix + " UNKNOWN：无法还原唯一部件及脚号") from exc
    if actual != (expected.version, expected.part, sorted(expected.pins)):
        raise ValueError(prefix + " MISMATCH：符号版本、部件或引脚映射与计划不符")
