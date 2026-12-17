"""选型前的只读工程边界与整单估算。仅接受已规范化输入；可比较不等于可下单。"""
from collections import defaultdict
from dataclasses import asdict, dataclass
from enum import Enum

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


@dataclass(frozen=True)
class ActionScope:
    """一次预检固定在某工程修订和一个具体工况，不从其他工况继承。"""
    project_id: str
    revision: str
    mode: str


class DrillSpan(Enum):
    THROUGH = "through"
    BLIND = "blind"
    BURIED = "buried"


@dataclass(frozen=True)
class ProcessDrill:
    """候选来源中已规范化的钻孔事实，不是调用者所选的权限键。"""
    name: str
    span: DrillSpan
    plated: bool
    in_pad: bool
    slot: bool


@dataclass(frozen=True)
class ProcessCandidate:
    """来源须覆盖全部钻孔与附加工艺；空元组表示来源明确没有相应项目。

    extra_features 仅补充几何不能推导的工艺（如填孔、特定表面处理）。
    本预检不解析原生文件或证明规范化来源本身正确。
    """
    name: str
    source: str
    drills: tuple[ProcessDrill, ...]
    extra_features: tuple[str, ...]


@dataclass(frozen=True)
class ComparePackage:
    scope: ActionScope
    position: str
    candidate: ProcessCandidate


@dataclass(frozen=True)
class ReviewInterface:
    scope: ActionScope
    interface: str


@dataclass(frozen=True)
class ReviewOperatingPoint:
    scope: ActionScope
    subject: str


class Operation(Enum):
    REUSE = "reuse"
    PUBLISH = "publish"
    WRITE = "write"


@dataclass(frozen=True)
class CheckPermission:
    scope: ActionScope
    operation: Operation


@dataclass(frozen=True)
class CostBasis:
    """当前费用/报价适用的范围；quantity 指计划生产的总板数，不是起购量。"""
    scope: ActionScope
    candidate: ProcessCandidate
    quantity: int
    currency: str
    source: str


@dataclass(frozen=True)
class CompareCost:
    scope: ActionScope
    candidate: ProcessCandidate
    basis: CostBasis | None
    demands: tuple[Demand, ...]
    inventory: dict[str, int]
    quotes: dict[str, Quote]
    fees: Fees


Action = ComparePackage | ReviewInterface | ReviewOperatingPoint | CheckPermission | CompareCost


@dataclass(frozen=True)
class PriorAction:
    boundary: Boundary
    action: Action


def _processes(candidate):
    if type(candidate) is not ProcessCandidate:
        raise ValueError("需提供有来源且完整的候选工艺事实")
    _text(candidate.name)
    _text(candidate.source)
    if type(candidate.drills) is not tuple or type(candidate.extra_features) is not tuple:
        raise ValueError("钻孔与附加工艺必须显式给出，无项目使用空元组")
    features = defaultdict(set)
    drills = {}
    for drill in candidate.drills:
        if type(drill) is not ProcessDrill or type(drill.span) is not DrillSpan or any(
                type(flag) is not bool for flag in (drill.plated, drill.in_pad, drill.slot)):
            raise ValueError("钻孔须给出孔跨、镀层、是否盘中、是否槽孔")
        _text(drill.name)
        if drill.name in drills:
            raise ValueError("钻孔标识重复")
        drills[drill.name] = drill
        reasons = []
        if drill.span is not DrillSpan.THROUGH:
            reasons.append(drill.span.value)
        if drill.plated and drill.in_pad:
            reasons.append("via_in_pad")
        if drill.plated and drill.slot:
            reasons.append("plated_slot")
        for feature in reasons:
            features[feature].add("drill:" + drill.name)
    for feature in candidate.extra_features:
        _text(feature)
        features[feature].add("candidate.extra_features")
    normalized = dict(name=candidate.name, source=candidate.source,
                      drills=[asdict(drill) | dict(span=drill.span.value)
                              for _, drill in sorted(drills.items())],
                      extra_features=sorted(set(candidate.extra_features)))
    return features, normalized


def _action_inputs(boundary, action):
    if type(action) not in (ComparePackage, ReviewInterface, ReviewOperatingPoint,
                            CheckPermission, CompareCost):
        raise ValueError("需要已知的工程动作类型")
    scope = action.scope
    if type(scope) is not ActionScope or (scope.project_id, scope.revision) != (
            boundary.project_id, boundary.revision):
        raise ValueError("动作必须绑定到相同工程及修订")
    active = _facts(boundary, scope.mode)
    needs = defaultdict(set)
    scope_key = None
    candidate = None
    exposure = None
    exposure_reviews = ()
    if type(action) is ComparePackage:
        _text(action.position)
        scope_key = action.position
        needs["mechanical", "envelope:" + action.position].add("package_fit")
    if type(action) in (ComparePackage, CompareCost):
        processes, candidate = _processes(action.candidate)
        for feature, reasons in processes.items():
            needs["manufacturing", "process:" + feature].update(reasons)
        candidate["required_processes"] = sorted(processes)
    if type(action) is ReviewInterface:
        _text(action.interface)
        scope_key = action.interface
        exposure_key = "protection", "exposure:" + action.interface
        needs[exposure_key].add("interface_exposure")
        exposure = active.get(exposure_key)
        if exposure is not None and exposure.value not in ("internal", "external", None):
            raise ValueError("接口暴露须为 internal、external 或待确认")
        if exposure is not None and exposure.value == "external":
            # 专属于外露接口；不能把内置接口的确认当作外露复核。
            suffix = ":" + action.interface + ":external"
            exposure_reviews = (("protection", "responsibility" + suffix),
                                ("electrical", "grounding" + suffix),
                                ("electrical", "signal" + suffix))
            for key in exposure_reviews:
                needs[key].add("external_interface:" + action.interface)
    if type(action) is ReviewOperatingPoint:
        _text(action.subject)
        scope_key = action.subject
        for group, prefix in (("function", "target"), ("environment", "profile"),
                              ("electrical", "limits")):
            needs[group, prefix + ":" + action.subject].add("operating_point")
    if type(action) is CheckPermission:
        if type(action.operation) is not Operation:
            raise ValueError("需要具体权限操作")
        scope_key = action.operation
        needs["permissions", action.operation.value].add("explicit_permission")
    if type(action) is CompareCost:
        for key in ("quantity", "currency", "hard_limit"):
            needs["economic", key].add("lot_cost")
        if (type(action.demands) is not tuple or any(type(d) is not Demand for d in action.demands)
                or type(action.inventory) is not dict or type(action.quotes) is not dict
                or any(type(q) is not Quote for q in action.quotes.values())
                or type(action.fees) is not Fees):
            raise ValueError("整批成本须提供规范化的物料、库存、报价和费用")
    return active, needs, scope_key, candidate, exposure, exposure_reviews


def _recalculations(old, new, old_facts, facts, old_candidate, candidate):
    changes = []

    def add(key, before, after, *affects):
        if before != after:
            changes.append(dict(key=key, before=before, after=after, affects=list(affects)))

    for key, affected in (
        ("quantity", ("lot_demand", "stock", "moq", "tier", "lot_fees", "total")),
        ("currency", ("quotes", "lot_fees", "total")),
        ("hard_limit", ("hard_budget",)),
        ("target", ("soft_target",)),
    ):
        a, b = old_facts.get(("economic", key)), facts.get(("economic", key))
        add("economic:" + key, asdict(a) if a else None, asdict(b) if b else None, *affected)
    add("manufacturing:candidate", old_candidate, candidate, "process_permissions", "quote_basis",
        "lot_fees", "total")
    for feature in sorted(set(old_candidate["required_processes"]) | set(candidate["required_processes"])):
        key = "manufacturing", "process:" + feature
        a, b = old_facts.get(key), facts.get(key)
        add("manufacturing:" + key[1], asdict(a) if a else None, asdict(b) if b else None,
            "process_permissions")
    old_demands = sorted(old.demands, key=lambda d: (d.material, d.module))
    new_demands = sorted(new.demands, key=lambda d: (d.material, d.module))
    add("demands", [asdict(d) for d in old_demands], [asdict(d) for d in new_demands],
        "lot_demand", "stock", "moq", "tier", "total")
    for material in sorted(old.inventory.keys() | new.inventory.keys()):
        add("stock:" + material, old.inventory.get(material), new.inventory.get(material),
            "moq", "tier", "total")
    for material in sorted(old.quotes.keys() | new.quotes.keys()):
        a, b = old.quotes.get(material), new.quotes.get(material)
        add("quote:" + material, asdict(a) if a else None, asdict(b) if b else None,
            "moq", "tier", "per_board_material", "total")
    def basis_source(item):
        if item is None:
            return None
        if type(item) is not CostBasis or type(item.scope) is not ActionScope:
            raise ValueError("报价和整批费用需要版本化成本依据")
        return dict(source=item.source, scope=asdict(item.scope),
                    quantity=item.quantity, currency=item.currency)

    add("cost_basis", basis_source(old.basis), basis_source(new.basis), "quotes", "lot_fees")
    a, b = asdict(old.fees), asdict(new.fees)
    for key in sorted(a):
        add("fees:" + key, a[key], b[key], "lot_fees", "total")
    return changes


def preflight(boundary: Boundary, action: Action, *, require=(), previous: PriorAction | None = None):
    """对有类型的动作推导、核对必要边界；require 只能加严，不能删去自动依赖。

    输出 COMPARABLE 只可进入比较，不授权写入、采购、发布或投板。需要比对同一
    工况/对象的上一动作时传入 previous；CostBasis 明确给出报价及整批费适用的
    工况、修订、候选及数量，缺失或不匹配时不把旧价格算为当前价格。
    """
    if type(boundary) is not Boundary:
        raise ValueError("需要工程边界")
    facts, needs, subject, candidate, exposure, exposure_reviews = _action_inputs(boundary, action)
    for item in require:
        if type(item) is not tuple or len(item) != 2 or item[0] not in (*DIMENSIONS, "permissions"):
            raise ValueError("额外依赖必须是 (group, key)")
        _text(item[1])
        needs[item].add("additional_requirement")
    report = evaluate(boundary, action.scope.mode, needs)
    report.update(action=type(action).__name__, candidate=candidate, authorizes_execution=False,
                  dependencies=[
                      dict(group=group, key=key, reasons=sorted(reasons),
                           fact=asdict(facts[group, key]) if (group, key) in facts else None,
                           status=("REJECT" if (group, key) in report["denied"] else
                                   "HOLD" if (group, key) in report["pending"] else "CONFIRMED"))
                      for (group, key), reasons in sorted(needs.items())],
                  pending_inputs=[], cost=None, cost_basis=None, recalculations=[])
    if previous is not None:
        if (type(previous) is not PriorAction or type(previous.action) is not type(action)
                or type(previous.boundary) is not Boundary or previous.boundary.project_id != boundary.project_id):
            raise ValueError("仅能与同工程同动作类型的上一版比较")
        old, _, old_subject, old_candidate, old_exposure, _ = _action_inputs(
            previous.boundary, previous.action)
        if old_subject != subject or previous.action.scope.mode != action.scope.mode:
            raise ValueError("不能跨动作对象或工况比较")
        if type(action) is ReviewInterface and old_exposure != exposure:
            report["recheck"]["exposure:" + subject] = ["protection", "grounding", "signal"]
            report["exposure_change"] = dict(
                before=asdict(old_exposure) if old_exposure else None,
                after=asdict(exposure) if exposure else None,
                active_reviews=exposure_reviews)
        if type(action) is CompareCost:
            report["recalculations"] = _recalculations(
                previous.action, action, old, facts, old_candidate, candidate)
    if type(action) is CompareCost:
        basis = action.basis
        quantity = facts.get(("economic", "quantity"))
        currency = facts.get(("economic", "currency"))
        if basis is None:
            report["pending_inputs"].append("cost_basis")
        else:
            if type(basis) is not CostBasis or type(basis.scope) is not ActionScope:
                raise ValueError("报价和整批费用需要版本化成本依据")
            _text(basis.source)
            _text(basis.currency)
            _number(basis.quantity, 1)
            processes, bound_candidate = _processes(basis.candidate)
            bound_candidate["required_processes"] = sorted(processes)
            report["cost_basis"] = dict(scope=asdict(basis.scope), candidate=bound_candidate,
                                        quantity=basis.quantity, currency=basis.currency, source=basis.source)
            if basis.scope != action.scope:
                report["pending_inputs"].append("cost_basis:scope")
            if bound_candidate != candidate:
                report["pending_inputs"].append("cost_basis:process")
            if quantity is not None and quantity.state == "confirmed" and (
                    _number(quantity.value, 1) != basis.quantity):
                report["pending_inputs"].append("cost_basis:quantity")
            if currency is not None and currency.state == "confirmed" and currency.value != basis.currency:
                report["pending_inputs"].append("cost_basis:currency")
        if not report["pending_inputs"]:
            report["cost"] = estimate(boundary, action.scope.mode, action.demands,
                                      action.inventory, action.quotes, action.fees)
            report["pending_inputs"].extend(
                key for key in report["cost"]["pending"] if ("economic", key) not in needs)
            if report["cost"]["status"] == "REJECT":
                report["status"] = "REJECT"
        if report["pending_inputs"] and report["status"] != "REJECT":
            report["status"] = "HOLD"
    return report
