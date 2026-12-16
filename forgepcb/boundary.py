"""选型前的只读工程边界与整单估算。仅接受已规范化输入；可比较不等于可下单。"""
from collections import defaultdict
from dataclasses import asdict, dataclass

DIMENSIONS = ("function", "environment", "electrical", "protection",
              "mechanical", "manufacturing", "economic")


@dataclass(frozen=True)
class Fact:
    """有效范围由场景限定。permissions 是独立权限表，不能由其他许可推导。"""
    group: str
    key: str
    value: str | int | bool | None
    state: str
    source: str
    decider: str
    modes: tuple[str, ...]
    trigger: str
    confirm_by: str


@dataclass(frozen=True)
class Boundary:
    project_id: str
    revision: str
    facts: tuple[Fact, ...]


def _text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("标识和来源信息应为非空字符串")


def _number(value, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"数量或最小货币单位金额必须是至少 {minimum} 的整数")
    return value


def _facts(boundary, mode):
    for field in (boundary.project_id, boundary.revision, mode):
        _text(field)
    active = {}
    for f in boundary.facts:
        if f.group not in (*DIMENSIONS, "permissions") or f.state not in (
                "confirmed", "derived", "proposed", "pending"):
            raise ValueError("未知维度或确认状态")
        if not isinstance(f.modes, tuple) or not f.modes:
            raise ValueError("需显式列出适用场景")
        for field in (f.key, f.source, f.decider, f.trigger, f.confirm_by, *f.modes):
            _text(field)
        if f.value is None:
            if f.state != "pending":
                raise ValueError("非待确认项必须给出值")
        elif type(f.value) not in (int, str, bool) or isinstance(f.value, str) and not f.value.strip():
            raise ValueError("边界值必须是规范化的标量")
        if _permission(f.group, f.key) and f.value not in ("allowed", "forbidden", None):
            raise ValueError("工艺与操作权限必须为 allowed、forbidden 或待确认")
        if mode in f.modes:
            key = f.group, f.key
            if key in active:
                raise ValueError(f"同一场景重复边界：{key}")
            active[key] = f
    return active


def _permission(group, key):
    return group == "permissions" or (group == "manufacturing" and key.startswith("process:"))


def evaluate(boundary, mode, required, *, previous=None):
    """仅判定指定动作的依赖项 (group, key)，一项不满足即不能比较。

    工艺键为 manufacturing / process:<名称>，接口暴露键为 protection /
    exposure:<接口>。多个工艺硬限制分别列为依赖，推荐值不替代许可。
    """
    facts = _facts(boundary, mode)
    dimensions = {group: {} for group in DIMENSIONS}
    permissions, pending, denied = {}, [], []
    for (group, key), f in sorted(facts.items()):
        table = permissions if group == "permissions" else dimensions[group]
        table[key] = asdict(f)
    needs = set(required)
    if not needs:
        raise ValueError("未声明待比较动作的依赖")
    for group, key in sorted(needs):
        _text(key)
        if group not in (*DIMENSIONS, "permissions"):
            raise ValueError("未知依赖维度")
        f = facts.get((group, key))
        if not f or f.state != "confirmed":
            pending.append((group, key))
        elif _permission(group, key) and f.value == "forbidden":
            denied.append((group, key))
    recheck = {}
    if previous is not None:
        if previous.project_id != boundary.project_id:
            raise ValueError("不能跨工程比较边界")
        old = _facts(previous, mode)
        for group, key in sorted(facts.keys() | old.keys()):
            if group == "protection" and key.startswith("exposure:"):
                if old.get((group, key)) != facts.get((group, key)):
                    recheck[key] = ["protection", "grounding", "signal"]
    return dict(project_id=boundary.project_id, revision=boundary.revision, mode=mode,
                status="REJECT" if denied else "HOLD" if pending else "COMPARABLE",
                dimensions=dimensions, permissions=permissions, pending=pending,
                denied=denied, recheck=recheck)


@dataclass(frozen=True)
class Demand:
    """每模块同一物料一个条目。损耗以本项目额外件数列出，不计入单板物耗。"""
    module: str
    material: str
    per_board: int
    loss: int = 0


@dataclass(frozen=True)
class Quote:
    """阶梯为 (起购数量, 单价)；按实际采购批量整批计价。"""
    currency: str
    as_of: str
    minimum: int
    tiers: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class Fees:
    """同一项目整批费用，显式零表示确定无费用，None 表示缺价。"""
    currency: str
    as_of: str
    board: int | None
    assembly: int | None
    stencil: int | None
    one_off: int | None


def estimate(boundary, mode, demands, inventory, quotes, fees):
    """给出单板材料估值和实际整单支出，金额均为指定币种最小单位。

    economic 的 quantity、currency、hard_limit 要求已确认。target 是软目标；
    reserve 与 allocation:* 仅作分配记录，不作为支出。库存为可用件数，
    必须显式给出；别名、料号归一和汇率转换不属于此入口。
    """
    facts = _facts(boundary, mode)
    cash = {key: f for (group, key), f in facts.items() if group == "economic"}
    missing = [k for k in ("quantity", "currency", "hard_limit")
               if k not in cash or cash[k].state != "confirmed"]
    result = dict(project_id=boundary.project_id, revision=boundary.revision, mode=mode,
                  status="UNKNOWN", pending=missing, per_board_material=None,
                  procurement=None, total=None, target_exceeded=None, items=[])
    if "quantity" in missing or "currency" in missing:
        return result
    currency = cash["currency"].value
    _text(currency)
    quantity = _number(cash["quantity"].value, 1)
    limit = None if "hard_limit" in missing else _number(cash["hard_limit"].value)
    target = cash.get("target")
    goal = _number(target.value) if target and target.state == "confirmed" else None
    result.update(currency=currency, quantity=quantity, hard_limit=limit, target=goal,
                  fees=asdict(fees))
    if fees.currency != currency:
        raise ValueError("整批费用币种不一致")
    _text(fees.as_of)
    known = 0
    for key in ("board", "assembly", "stencil", "one_off"):
        amount = getattr(fees, key)
        if amount is None:
            missing.append("fees:" + key)
        else:
            known += _number(amount)

    merged = defaultdict(dict)
    for line in demands:
        _text(line.module)
        _text(line.material)
        _number(line.per_board, 1)
        _number(line.loss)
        if line.module in merged[line.material]:
            raise ValueError("同一模块重复计费，请先归并物料")
        merged[line.material][line.module] = line
    if not merged:
        raise ValueError("物料清单不能为空")
    spend = value = 0
    for material, modules in sorted(merged.items()):
        total = sum(line.per_board for line in modules.values())
        lost = sum(line.loss for line in modules.values())
        needed = total * quantity + lost
        stock = inventory.get(material)
        reused = min(_number(stock), needed) if stock is not None else None
        quote = quotes.get(material)
        row = dict(material=material, modules=sorted(modules), per_board=total, loss=lost,
                   required=needed, stock=stock, reused=reused, buy=None, unit_price=None,
                   payment=None, quote=asdict(quote) if quote else None)
        result["items"].append(row)
        if stock is None:
            missing.append("stock:" + material)
        if quote is None:
            missing.append("quote:" + material)
            continue
        if quote.currency != currency:
            raise ValueError("报价币种不一致")
        _text(quote.as_of)
        minimum = _number(quote.minimum, 1)
        tiers = {}
        for threshold, price in quote.tiers:
            if _number(threshold, 1) in tiers:
                raise ValueError("重复报价阶梯")
            tiers[threshold] = _number(price)
        if reused is None:
            continue
        buy = max(needed - reused, minimum) if reused < needed else 0
        row["buy"] = buy
        # 全部复用时用最小采购批量估算物耗，实际采购支出仍为零。
        eligible = [threshold for threshold in tiers if threshold <= (buy or minimum)]
        if not eligible:
            missing.append("price:" + material)
            continue
        unit_price = tiers[max(eligible)]
        row.update(unit_price=unit_price, payment=unit_price * buy)
        spend += unit_price * buy
        value += unit_price * total

    known += spend
    result["known_spend"] = known
    if not any(k.startswith(("stock:", "quote:", "price:")) for k in missing):
        result.update(per_board_material=value, procurement=spend)
    if not any(k.startswith("fees:") for k in missing) and result["procurement"] is not None:
        result["total"] = known
        if goal is not None:
            result["target_exceeded"] = known > goal
    if limit is not None and known > limit:
        result["status"] = "REJECT"
    elif not missing:
        result["status"] = "COMPARABLE"
    return result
