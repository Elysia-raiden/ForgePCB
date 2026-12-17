"""R03b：在可信上游已提供的规范化记录中查找知识、物料及历史决定。

纯查询，无网络或发布能力。本地持久化与事件重评见 knowledge_store。授权与证据状态来自可信适配器，
不能从用户查询、相似文本、候选记录或仅格式正确的摘要推断。
所有时间均为 UTC Unix 整秒，有效期右端不含。
"""
from dataclasses import asdict, dataclass

from .project import digest
from .source_checks import Source


def _text(*items):
    if any(type(s) is not str or not s or s != s.strip() for s in items):
        raise ValueError("标识、标签、版本及说明须是规范化非空字符串")


def _number(value, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError("时间、数量和金额须为指定范围的整数")


def _interval(start, end):
    _number(start)
    _number(end, start + 1)


def _labels(values):
    if type(values) is not tuple or not values:
        raise ValueError("须明确列出非空标识")
    _text(*values)
    if len(set(values)) != len(values):
        raise ValueError("标识不得重复")


@dataclass(frozen=True)
class Context:
    project: str
    revision: str
    scope: str
    scenario: str
    process: str
    model: str
    assembly: str

    def __post_init__(self):
        _text(self.project, self.revision, self.scope, self.scenario,
              self.process, self.model, self.assembly)


@dataclass(frozen=True)
class Access:
    """仅由已认证并核对授权的上游提供；不是用于认证的用户可提交表单。

    授权绑定到准确的查询上下文和允许读取的记录摘要，不提供通配或外发许可。
    """
    principal: str
    context: Context
    record_hashes: tuple[str, ...]
    granted_at: int
    expires_at: int

    def __post_init__(self):
        _text(self.principal)
        _labels(self.record_hashes)
        _interval(self.granted_at, self.expires_at)
        if type(self.context) is not Context:
            raise ValueError("缺少授权上下文")


@dataclass(frozen=True)
class Evidence:
    """上游以 Record.fingerprint 为键提供当前证据状态；旧证据不自动替代新记录。"""
    source: Source
    locator: str
    reviewed_at: int
    expires_at: int
    withdrawn: bool

    def __post_init__(self):
        _text(self.locator)
        _interval(self.reviewed_at, self.expires_at)
        if type(self.source) is not Source or type(self.withdrawn) is not bool:
            raise ValueError("缺少资料来源或明确的撤销状态")


@dataclass(frozen=True)
class Fact:
    """仅传版本化引用，不附送资料原件或完整实测日志。"""
    layer: str
    ref: str

    def __post_init__(self):
        if self.layer not in ("original", "fact", "measurement", "experience"):
            raise ValueError("知识层类型不符")
        _text(self.ref)


@dataclass(frozen=True)
class Quote:
    """币种最小单位，按起购数量查整批阶梯；本模块不算采购支出。"""
    currency: str
    as_of: int
    expires_at: int
    minimum: int
    tiers: tuple[tuple[int, int], ...]

    def __post_init__(self):
        _text(self.currency)
        _interval(self.as_of, self.expires_at)
        _number(self.minimum, 1)
        if type(self.tiers) is not tuple or not self.tiers:
            raise ValueError("须明确列出报价阶梯")
        if any(type(row) is not tuple or len(row) != 2 for row in self.tiers):
            raise ValueError("每个报价阶梯须有起购数量和单价")
        for quantity, price in self.tiers:
            _number(quantity, 1)
            _number(price)
        if len(dict(self.tiers)) != len(self.tiers) or min(dict(self.tiers)) > self.minimum:
            raise ValueError("报价阶梯重复或未覆盖最小采购量")
        object.__setattr__(self, "tiers", tuple(sorted(self.tiers)))


@dataclass(frozen=True)
class Material:
    stock: int | None
    stock_at: int
    quote: Quote | None
    substitutes: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if self.stock is not None:
            _number(self.stock)
        _number(self.stock_at)
        if self.quote is not None and type(self.quote) is not Quote:
            raise ValueError("无有效结构化报价")
        if type(self.substitutes) is not tuple:
            raise ValueError("替代项须限定条件")
        for row in self.substitutes:
            if type(row) is not tuple or len(row) != 2:
                raise ValueError("替代料须有完整型号及适用条件")
            _text(*row)
        if len(dict(self.substitutes)) != len(self.substitutes):
            raise ValueError("替代料重复")
        object.__setattr__(self, "substitutes", tuple(sorted(self.substitutes)))


@dataclass(frozen=True)
class Decision:
    state: str
    reason: str
    retain_if: str
    reconsider_if: str

    def __post_init__(self):
        if self.state not in ("retained", "rejected"):
            raise ValueError("未知历史决定状态")
        _text(self.reason, self.retain_if, self.reconsider_if)


@dataclass(frozen=True)
class Record:
    id: str
    subject: str
    context: Context
    source: Source
    locator: str
    value: Fact | Material | Decision
    private: bool = True

    def __post_init__(self):
        _text(self.id, self.subject, self.locator)
        if (type(self.context) is not Context or type(self.source) is not Source
                or type(self.value) not in (Fact, Material, Decision)
                or type(self.private) is not bool):
            raise ValueError("缺少明确上下文、来源或记录分类")
        if type(self.value) is Material and not self.private:
            raise ValueError("库存、报价及替代料仅属私有范围")

    @property
    def fingerprint(self):
        return digest(asdict(self))


def lookup(context: Context, subjects: tuple[str, ...], *, now: int, channel: str,
           records: tuple[Record, ...], evidence: dict[str, Evidence],
           access: Access | None = None):
    """按指定主题做本地有界查询；未获授权的记录不留任何明细、计数或摘要。

    精确场景匹配才返回知识或物料候选；历史提醒可跨版本或工况，但只限同
    工程、同作用域及同一目标。提醒不是规则、选型或许可。外部通道不读取私有投影。
    """
    if type(context) is not Context or type(channel) is not str or channel not in ("local", "external"):
        raise ValueError("缺少精确上下文或通道")
    _labels(subjects)
    _number(now)
    if access is not None and type(access) is not Access:
        raise ValueError("授权必须来自已认证的上游")
    allowed = frozenset(access.record_hashes) if (
        channel == "local" and access and access.context == context
        and access.granted_at <= now < access.expires_at) else frozenset()
    wanted = frozenset(subjects)
    items, reminders, filtered = [], [], []
    seen = set()
    for record in records:
        if record.private and not allowed:
            continue
        where = record.context
        if ((where.project, where.scope) != (context.project, context.scope)
                or record.subject not in wanted):
            continue
        fingerprint = record.fingerprint
        if record.private and fingerprint not in allowed:
            continue
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        entry = dict(record_id=record.id, fingerprint=fingerprint, subject=record.subject)
        entry.update(source=asdict(record.source), locator=record.locator)
        proof = evidence.get(fingerprint)
        if type(proof) is not Evidence or (proof.source, proof.locator) != (record.source, record.locator):
            filtered.append(entry | dict(reason="unverified"))
            continue
        if proof.withdrawn or not proof.reviewed_at <= now < proof.expires_at:
            filtered.append(entry | dict(reason="withdrawn" if proof.withdrawn else "out_of_date"))
            continue
        diff = tuple(field for field in ("revision", "scenario", "process", "model", "assembly")
                     if getattr(where, field) != getattr(context, field))
        report = entry | dict(context=asdict(where), evidence=asdict(proof), private=record.private)
        value = record.value
        if type(value) is Decision:
            reminders.append(report | dict(**asdict(value), authority="advisory",
                                           changed=diff, action="REEVALUATE"
                                           if diff or value.state == "rejected" else "RETAIN_REASON"))
        elif diff:
            filtered.append(entry | dict(reason="inapplicable", changed=diff))
        elif type(value) is Material:
            stock_known = value.stock is not None and value.stock_at <= now
            quote_valid = value.quote is not None and value.quote.as_of <= now < value.quote.expires_at
            issues = []
            if not stock_known:
                issues.append("stock_missing" if value.stock is None else "stock_not_yet_valid")
            if not quote_valid:
                issues.append("quote_missing" if value.quote is None else "quote_out_of_date")
            items.append(report | dict(kind="material", issues=tuple(issues),
                                       stock=value.stock if stock_known else None,
                                       stock_at=value.stock_at if stock_known else None,
                                       quote=asdict(value.quote) if quote_valid else None,
                                       substitutes=value.substitutes,
                                       status="RECORDED" if stock_known and quote_valid else "UNKNOWN"))
        else:
            items.append(report | dict(kind=value.layer, ref=value.ref, status="CANDIDATE",
                                       authority="advisory" if value.layer == "experience" else "candidate"))

    def order(row):
        return row["subject"], row["record_id"], row["fingerprint"]

    return dict(context=asdict(context), channel=channel, now=now,
                items=tuple(sorted(items, key=order)),
                reminders=tuple(sorted(reminders, key=lambda r: (r["state"] != "rejected", order(r)))),
                filtered=tuple(sorted(filtered, key=order)))
