"""R05d：整组候选的只读筛选，只接受规范化、受版本约束的输入。

调用方须在本地按许可提供独立复核回执及当期成本输入；不请求厂商 API，
不生成/执行固件，不读写 EDA，不采购。候选、初始化声明和实测分开。
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from . import boundary, resources, source_checks
from .nets import unique_object
from .project import digest
from .receipts import CheckResult, assess_evidence


@dataclass(frozen=True)
class ReviewedHardware:
    """整体摘要绑定能力表；脚序必须通过独立断言重验，旧回执仅归档。"""
    fingerprint: str
    pinout: source_checks.LibraryPinoutReview | CheckResult | None = None
    library_review: source_checks.LibraryReview | None = None


@dataclass(frozen=True)
class FirmwareExport:
    """本地有版本的、已规范化的非可执行 JSON；原导出摘要由调用方固定。"""
    source: str
    sha256: str
    data: bytes


@dataclass(frozen=True)
class CostInputs:
    """R03b 或等价可信本地范围之内取得的当期库存与报价，不自动补零。"""
    project: str
    revision: str
    candidate: str
    mode: str
    checked_at: int
    expires_at: int
    demands: tuple[boundary.Demand, ...]
    inventory: dict[str, int]
    quotes: dict[str, boundary.Quote]
    fees: boundary.Fees


def _ids(values, *, allow_empty=False):
    if type(values) not in (list, tuple) or (not values and not allow_empty):
        raise ValueError("需要显式的版本或标识集合")
    for value in values:
        resources.named(value)
    if len(set(values)) != len(values):
        raise ValueError("标识不得重复")
    return set(values)


def _rows(table, fields):
    if type(table) is not dict:
        raise ValueError("需要按标识索引的表")
    for key, row in table.items():
        resources.named(key)
        resources.exact(row, fields)


def _check_profiles(profiles, assignment):
    if type(profiles) is not dict or profiles.keys() != assignment["modes"].keys():
        raise ValueError("声明未完整覆盖工况")
    for state in profiles.values():
        resources.exact(state, "enabled pins inactive")
        _ids(state["enabled"])
        if type(state["pins"]) is not dict:
            raise ValueError("缺少引脚复用表")
        for gpio, item in state["pins"].items():
            resources.named(gpio)
            if (type(item) is not list or len(item) != 2 or type(item[0]) is not int
                    or item[1] not in ("in", "out", "od", "turnaround")):
                raise ValueError("引脚复用声明无效")


def _check_features(features, spec):
    _rows(features, "startup ports")
    if features.keys() != spec["modes"].keys():
        raise ValueError("需要所有工况的启动及端口契约")
    for mode, state in features.items():
        resources.named(state["startup"])
        ports = state["ports"]
        _rows(ports, "dma clock hz")
        if ports.keys() != set(spec["modes"][mode]):
            raise ValueError("端口资源契约未覆盖活动接口")
        for use in ports.values():
            if use["dma"] is not None:
                resources.named(use["dma"])
            resources.named(use["clock"])
            if type(use["hz"]) is not int or use["hz"] < 1:
                raise ValueError("时钟频率须用正整数 Hz")


def _check_caps(auxiliary):
    resources.exact(auxiliary, "startups peripherals")
    _ids(auxiliary["startups"])
    _rows(auxiliary["peripherals"], "dma clocks")
    for cap in auxiliary["peripherals"].values():
        _ids(cap["dma"], allow_empty=True)
        if type(cap["clocks"]) is not dict or not cap["clocks"]:
            raise ValueError("缺少外设时钟能力")
        for clock, rates in cap["clocks"].items():
            resources.named(clock)
            if (type(rates) is not list or not rates
                    or any(type(hz) is not int or hz < 1 for hz in rates)
                    or len(set(rates)) != len(rates)):
                raise ValueError("需要明确支持的整数时钟频率")


def _resource_issues(features, auxiliary, assignment):
    """对预期与声明分别核对能力、共享时钟和同工况 DMA 排他占用。"""
    issues = []
    for mode, state in sorted(features.items()):
        if state["startup"] not in auxiliary["startups"]:
            issues.append(dict(mode=mode, code="startup_capability", resource=state["startup"]))
        dma, clocks, peripherals = {}, {}, {}
        for port, use in sorted(state["ports"].items()):
            inst = assignment["assignments"][port]["instance"]
            cap = auxiliary["peripherals"].get(inst)
            clock, hz, channel = use["clock"], use["hz"], use["dma"]
            if inst in peripherals:
                issues.append(dict(mode=mode, code="peripheral_conflict", resource=inst,
                                   port=port, other_port=peripherals[inst]))
            peripherals[inst] = port
            if cap is None:
                issues.append(dict(mode=mode, code="missing_capability", resource=inst, port=port))
            else:
                if hz not in cap["clocks"].get(clock, ()):
                    issues.append(dict(mode=mode, code="clock_capability", resource=clock, port=port, hz=hz))
                if channel is not None and channel not in cap["dma"]:
                    issues.append(dict(mode=mode, code="dma_capability", resource=channel, port=port))
            if clock in clocks and clocks[clock][0] != hz:
                issues.append(dict(mode=mode, code="shared_clock", resource=clock, port=port,
                                   other_port=clocks[clock][1], observed=hz, expected=clocks[clock][0]))
            clocks.setdefault(clock, (hz, port))
            if channel is not None:
                if channel in dma:
                    issues.append(dict(mode=mode, code="dma_conflict", resource=channel,
                                       port=port, other_port=dma[channel]))
                dma.setdefault(channel, port)
    return issues


def _differences(expected, observed):
    issues = []
    for mode, need in sorted(expected.items()):
        have = observed[mode]
        if need["startup"] != have["startup"]:
            issues.append(dict(mode=mode, code="startup", resource="startup",
                               expected=need["startup"], observed=have["startup"]))
        for port, use in sorted(need["ports"].items()):
            for resource, value in sorted(use.items()):
                other = have["ports"][port][resource]
                if value != other:
                    issues.append(dict(mode=mode, port=port, code="binding", resource=resource,
                                       expected=value, observed=other))
    return issues


def _review_report(check, revision, candidate, check_id):
    proof = check["receipt"]
    evidence = assess_evidence(proof, revision=revision, key=(check_id, candidate))
    return dict(review=asdict(proof), assessment=asdict(evidence),
                provenance=check["provenance"], coverage=check["coverage"])


def _unbound_pinout(proof, check, revision, candidate):
    """旧回执仅留作复核线索，修订、范围和原件都相同也不证明绑定当前库事实。"""
    archive = None
    stale = False
    if type(proof) is CheckResult:
        archive = asdict(proof)
        artifact = check["provenance"].get("source", {}).get("sha256")
        stale = (proof.revision != revision or proof.key != ("source.pinout", candidate)
                 or proof.verdict == "STALE"
                 or bool(artifact and proof.evidence and "artifact:" + artifact not in proof.evidence))
    gap = "旧脚序回执未绑定当前库，须按独立脚序断言重新核对"
    if archive and proof.gap:
        gap += "；旧回执缺口：" + proof.gap
    marker = CheckResult(revision, "source.pinout", candidate, "COMPLETED",
                         "STALE" if stale else "UNKNOWN", gap=gap,
                         input_hash=digest([revision, candidate, check["provenance"], archive]))
    return _review_report(dict(receipt=marker, provenance={}, coverage={}), revision, candidate,
                          "source.pinout") | dict(archived=archive, recheck_required=True)


def assess(candidate, limits: boundary.Boundary, required, *, cost: CostInputs,
           spec, library, auxiliary, expected, contract_version, reviewed: ReviewedHardware | None,
           firmware: FirmwareExport | None, now: int, solver_budget=10000):
    """筛选单个整组候选。由上游显式提供所依赖的边界、固件契约及证据。

    expected 按模式声明启动配置及各活动接口的 DMA、共享时钟和整数 Hz。
    CANDIDATE 只表示这些声明相容，不能当实机、冻结或写入许可。
    """
    if any(type(s) is not str or not s.strip() for s in (candidate, contract_version)):
        raise ValueError("缺少候选 ID 或固件契约版本")
    modes = _ids(tuple(spec["modes"]))
    if type(solver_budget) is not int or solver_budget < 1:
        raise ValueError("搜索预算必须是正整数")
    if (type(cost) is not CostInputs or (cost.project, cost.revision, cost.candidate)
            != (limits.project_id, limits.revision, candidate)):
        raise ValueError("成本输入与项目、修订或候选不一致")
    if (any(type(t) is not int or t < 0 for t in (cost.checked_at, cost.expires_at, now))
            or cost.checked_at >= cost.expires_at):
        raise ValueError("成本输入须声明有效的 UTC Unix 整数时间区间")
    required = tuple(required)
    checks = {mode: boundary.evaluate(limits, mode, required) for mode in sorted(modes)}
    result = dict(candidate=candidate, project=limits.project_id, revision=limits.revision,
                  boundary=checks, cost=None, hardware=dict(status="NOT_REQUESTED"),
                  firmware=dict(status="NOT_REQUESTED", vendor_api="UNKNOWN"),
                  hardware_test="UNKNOWN")

    def finish(status, reason):
        return result | dict(status=status, reason=reason)

    if any(row["status"] == "REJECT" for row in checks.values()):
        return finish("REJECT", "boundary_forbidden")
    if any(row["status"] == "HOLD" for row in checks.values()):
        return finish("HOLD", "boundary_unconfirmed")

    if not cost.checked_at <= now < cost.expires_at:
        return finish("HOLD", "cost_out_of_date")
    result["cost"] = boundary.estimate(limits, cost.mode, cost.demands, cost.inventory,
                                       cost.quotes, cost.fees)
    if result["cost"]["status"] == "REJECT":
        return finish("REJECT", "hard_budget")
    if result["cost"]["status"] != "COMPARABLE":
        return finish("HOLD", "cost_unknown")

    # 复核、求解、固件声明检查共用同一份私有快照；外层指纹本身不是证据。
    library, auxiliary = deepcopy(library), deepcopy(auxiliary)
    hardware = result["hardware"]
    hardware.update(status="UNKNOWN", review=None)
    try:
        caps = digest([library, auxiliary])
    except (TypeError, ValueError):
        return finish("HOLD", "independent_review")
    hardware.update(capabilities=caps)
    if type(reviewed) is not ReviewedHardware or not reviewed.fingerprint:
        return finish("HOLD", "independent_review")
    if reviewed.fingerprint != caps:
        hardware.update(status="STALE")
        return finish("HOLD", "independent_review")

    review = reviewed.library_review
    if type(review) is not source_checks.LibraryReview:
        review = None
    check = source_checks.verify_library(limits.revision, candidate, library=library, review=review)
    proof = check["receipt"]
    reviews = {"library": _review_report(check, limits.revision, candidate, "source.library")}
    pinout = reviewed.pinout
    if type(pinout) is source_checks.LibraryPinoutReview:
        pins = source_checks.verify_library_pinout(limits.revision, candidate, library=library, review=pinout)
        reviews["pinout"] = _review_report(pins, limits.revision, candidate, "source.pinout")
    elif pinout is not None:
        reviews["pinout"] = _unbound_pinout(pinout, check, limits.revision, candidate)

    def decision(item):
        evidence = item["assessment"]
        if evidence["effective_verdict"] == "FAIL":
            return "FAIL"
        if evidence["validity"] == "STALE":
            return "STALE"
        return "PASS" if evidence["effective_verdict"] == "PASS" else "UNKNOWN"

    # 每份证据按自己的范围、当前性和结论处理。缺口永远不能遮蔽另一份已证实的违规。
    priority = {"FAIL": 0, "STALE": 1, "UNKNOWN": 2, "PASS": 3}
    active = min(reviews.values(), key=lambda item: priority[decision(item)])
    verdict = decision(active)
    hardware.update(active, reviews=reviews, status=verdict)
    if verdict != "PASS":
        return finish("REJECT" if verdict == "FAIL" else "HOLD", "independent_review")

    _check_caps(auxiliary)
    _check_features(expected, spec)
    try:
        assignment = resources.solve(spec, library, budget=solver_budget)
    except RuntimeError:
        hardware.update(status="UNKNOWN")
        return finish("HOLD", "search_budget")
    if (assignment["library"] != check["provenance"]["library"]
            or digest(library) != check["provenance"]["library"]):
        hardware.update(status="STALE")
        return finish("HOLD", "solver_library_mismatch")
    hardware.update(status=assignment["status"], assignment=assignment)
    if assignment["status"] == "FAIL":
        return finish("REJECT", "pin_assignment")
    issues = _resource_issues(expected, auxiliary, assignment)
    if issues:
        gap = any(row["code"] == "missing_capability" for row in issues)
        fail = any(row["code"] != "missing_capability" for row in issues)
        result["hardware"].update(status="FAIL" if fail else "UNKNOWN", issues=issues)
        return finish("REJECT" if fail else "HOLD", "capability_gap" if gap and not fail else "resource_contract")

    binding = dict(project=limits.project_id, revision=limits.revision, candidate=candidate,
                   contract_version=contract_version, expected=digest(expected),
                   capabilities=caps, review=proof.input_hash, assignment=assignment["execution_digest"])
    if "pinout" in reviews:
        binding["pinout_review"] = reviews["pinout"]["review"]["input_hash"]
    result["firmware"].update(status="UNKNOWN", expected_binding=binding)
    if firmware is None:
        return finish("HOLD", "versioned_local_export_required")
    if (type(firmware) is not FirmwareExport or type(firmware.data) is not bytes
            or type(firmware.source) is not str or not firmware.source.strip()
            or sha256(firmware.data).hexdigest() != firmware.sha256):
        return finish("HOLD", "export_source_mismatch")
    result["firmware"].update(source=firmware.source, artifact=firmware.sha256)

    try:
        export = json.loads(firmware.data.decode("utf-8"), object_pairs_hook=unique_object)
        resources.exact(export, "version binding profiles features")
        if type(export["version"]) is not str or not export["version"].strip():
            raise ValueError("缺少导出版本")
        if export["binding"] != binding:
            return finish("HOLD", "export_binding_mismatch")
        _check_profiles(export["profiles"], assignment)
        _check_features(export["features"], spec)
    except ValueError:
        return finish("HOLD", "invalid_export")

    pins = resources.check_modes(assignment, library, export["profiles"])
    issues = pins["issues"] + _differences(expected, export["features"])
    issues += _resource_issues(export["features"], auxiliary, assignment)
    result["firmware"].update(version=export["version"], status="FAIL" if issues else "PASS",
                              issues=issues, observed=export["features"])
    return finish("REJECT" if issues else "CANDIDATE", "firmware_conflict" if issues else "declared_only")
