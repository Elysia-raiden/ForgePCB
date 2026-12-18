"""Y02：从当前获授权知识读回装配 R00 成本输入，不进行选料、换汇或采购。

可信本地控制端提供工程边界、需求、每料的精确查询上下文/授权、原始
记录与当前证据状态。本层不接收客户端自报的 lookup 结果或读取私库。
这里的本地结果可能含获准使用的汇总成本，不能转发到外部通道。
"""
from dataclasses import dataclass, replace

from . import boundary, knowledge


@dataclass(frozen=True)
class MaterialQuery:
    context: knowledge.Context
    subject: str
    access: knowledge.Access | None = None

    def __post_init__(self):
        if (type(self.context) is not knowledge.Context
                or type(self.subject) is not str or not self.subject or self.subject.strip() != self.subject
                or (self.access is not None and type(self.access) is not knowledge.Access)):
            raise ValueError("需要明确的当前料号、主题及可信查询授权")


def _source(item):
    """只留已使用记录的可复核标识，不复制库存/单价/替代料或原件位置。"""
    return dict(record_id=item["record_id"], fingerprint=item["fingerprint"],
                source_sha256=item["source"]["sha256"], source_revision=item["source"]["revision"])


def _stock_fact(item):
    # lookup 已按准确料号/工况/版本和当前授权核对这条记录的原件及定位。
    # 同一库存观测必须保留原件身份、行位置和时点，不能从报价条目名或数量推断。
    source = item["source"]
    return (source["reference"], source["revision"], source["sha256"], item["locator"], item["stock_at"])


def _without_quote_details(result):
    # R00 使用完整阶梯；本层返回分账和缺口，不转送原始阶梯或逐件单价。
    return result | dict(items=[
        {name: value for name, value in item.items() if name not in ("quote", "unit_price")}
        for item in result["items"]
    ])


def estimate(limits, mode, demands, fees, *, queries, records, evidence, now, channel):
    """按每个完整料号查一次固定上下文，再调用真实 boundary.estimate。

    同料的库存不是多库求和。多个已授权条目只有原件、定位、时点
    与库存量均一致时才表示同一可用库存；不同或冲突的观测不能择一。
    唯一可用库存与唯一有效同币报价可以分别取自授权记录。
    异币报价既不参与估值或支出，也不是同币候选，不遮住同币已知下界。
    """
    if (type(limits) is not boundary.Boundary or type(fees) is not boundary.Fees
            or type(demands) is not tuple or not demands or any(type(d) is not boundary.Demand for d in demands)
            or type(queries) is not dict or type(records) is not tuple
            or any(type(row) is not knowledge.Record for row in records) or type(evidence) is not dict
            or type(now) is not int or now < 0 or type(channel) is not str or channel not in ("local", "external")):
        raise ValueError("需要明确项目、物料需求、费用和本次查询参数")
    materials = {d.material for d in demands}
    if queries.keys() != materials or any(type(query) is not MaterialQuery for query in queries.values()):
        raise ValueError("每个完整料号须恰有一个明确的查询")
    for material, query in queries.items():
        context = query.context
        if (context.project, context.revision, context.scenario, context.model) != (
                limits.project_id, limits.revision, mode, material):
            raise ValueError("成本查询与项目、版本、工况或精确料号不符")

    cash = boundary.evaluate(limits, mode, (("economic", "currency"), ("economic", "quantity")))
    economic = cash["dimensions"]["economic"]
    if cash["pending"]:
        # 无项目币种或数量时不需获取任何私有金额。R00 保留原缺口。
        result = boundary.estimate(limits, mode, demands, {}, {}, fees)
        return _without_quote_details(result) | dict(channel=channel, reconciliation=(), fee_gap=None)
    currency = economic["currency"]["value"]
    if type(currency) is not str or not currency.strip():
        raise ValueError("确认的项目币种无效")
    charge_fees = fees
    fee_gap = None
    if fees.currency != currency:
        # 这里不是把另一币种换算成项目费用，四项金额全部留空。
        charge_fees = replace(fees, currency=currency, board=None, assembly=None, stencil=None, one_off=None)
        fee_gap = "fee_currency_mismatch"

    inventory, quotes, provenance = {}, {}, []
    for material, query in sorted(queries.items()):
        rows = knowledge.lookup(query.context, (query.subject,), now=now, channel=channel,
                                records=records, evidence=evidence, access=query.access)
        items = [item for item in rows["items"] if item["kind"] == "material"]
        stocks = [item for item in items if item["stock"] is not None]
        priced = [item for item in items if item["quote"] is not None]
        offers = [item for item in priced if item["quote"]["currency"] == currency]
        unavailable = {reason for item in items for reason in item["issues"]}
        stock_source = quote_source = None
        stock_sources = ()
        gaps = []
        claims = {(_stock_fact(item), item["stock"]) for item in stocks}
        if len(claims) == 1:
            (_, quantity), = claims
            inventory[material] = quantity
            stock_sources = tuple(_source(item) | dict(as_of=item["stock_at"]) for item in stocks)
            # 兼容单条来源视图；lookup 的稳定顺序只选展示代表，不选库存数值。
            stock_source = stock_sources[0]
        else:
            gaps.append("ambiguous_stock" if stocks else
                        "stock_not_yet_valid" if "stock_not_yet_valid" in unavailable else "stock_unavailable")
        if len(offers) == 1:
            offer, = offers
            quote = offer["quote"]
            quotes[material] = boundary.Quote(currency, str(quote["as_of"]), quote["minimum"], quote["tiers"])
            quote_source = _source(offer) | dict(as_of=quote["as_of"], expires_at=quote["expires_at"])
        elif offers:
            gaps.append("ambiguous_quote")
        elif priced:
            gaps.append("quote_currency_mismatch")
        else:
            gaps.append("quote_out_of_date" if "quote_out_of_date" in unavailable else "quote_unavailable")
        # lookup 对未授权记录不返回任何细节。这里只说明调用方可见的拒绝原因，
        # 不外发私有 locator、价格、条目数量，也不将旧决定当材料依据。
        provenance.append(dict(material=material, stock_source=stock_source, stock_sources=stock_sources,
                               quote_source=quote_source,
                               gaps=tuple(gaps), visible_source_issues=tuple(sorted(
                                   {item["reason"] for item in rows["filtered"] if channel == "local"}))))
    result = boundary.estimate(limits, mode, demands, inventory, quotes, charge_fees)
    return _without_quote_details(result) | dict(channel=channel, reconciliation=tuple(provenance), fee_gap=fee_gap)
