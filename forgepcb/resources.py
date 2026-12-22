"""有限 pinmux 库：按接口整组分配，物理焊盘、控制器和模式分别核对。"""
from collections import Counter
import json
import re

from .nets import unique_object
from .project import digest


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


def exact(data, names):
    if not isinstance(data, dict) or data.keys() != set(names.split()):
        raise ValueError(f"要求字段：{names}")


def named(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_]+",value):
        raise ValueError(f"资源标识符无效：{value!r}")
    return value


def unique(values):
    if not isinstance(values,list) or not values or len(set(map(named,values))) != len(values):
        raise ValueError("要求非空且无重复的资源名称列表")
    return values


def pad_owners(pads):
    pins = {}
    for pad, aliases in pads.items():
        for alias in unique(aliases):
            if alias in pins:
                raise ValueError(f"{alias} 对应多个焊盘，当前库不能唯一解析")
            pins[alias] = named(pad)
    return pins


def inspect_capabilities(lib):
    """同一份复用解析供核实与求解使用；保留可定位的错脚供比对，不放宽求解条件。"""
    gaps = []
    exact(lib,"device package source supply_mv pads functions")
    source = lib["source"]
    if not source["url"].startswith("https://") or not source["revision"] or not source["pinout"]:
        raise ValueError("缺少器件资料或版本依据")
    if not re.fullmatch("[a-f0-9]{64}",source["sha256"]):
        raise ValueError("资料指纹无效")
    pins = pad_owners(lib["pads"])
    functions = {}
    for instance, group in lib["functions"].items():
        roles = {}
        for role,(gpio,af,drive) in sorted(group.items()):
            if gpio not in pins:
                gaps.append(f"{instance}.{role} 不在当前封装中或缺少复用编号")
            if type(af) is not int or not 0 <= af <= 15:
                raise ValueError(f"{instance}.{role} 不在当前封装中或缺少复用编号")
            if drive not in ("in","out","od","turnaround"):
                raise ValueError(f"{instance}.{role} 方向不明")
            roles[named(role)] = dict(pad=pins.get(gpio), gpio=gpio, af=af, drive=drive)
        if not roles or len({r["pad"] for r in roles.values()}) != len(roles):
            gaps.append(f"{instance} 组内物理脚复用冲突或缺少功能")
        functions[named(instance)] = roles
    return functions, tuple(sorted(gaps))


def capabilities(lib):
    functions, gaps = inspect_capabilities(lib)
    if gaps:
        raise ValueError(gaps[0])
    return functions


def validate(spec,lib,functions):
    fields = "device package supply_mv fixed ports modes pullups"
    if isinstance(spec, dict) and "port_priority" in spec:
        fields += " port_priority"
    exact(spec, fields)
    if (spec["device"],spec["package"]) != (lib["device"],lib["package"]):
        raise ValueError("器件完整型号或封装与资源库不符")
    low,high = lib["supply_mv"]
    if type(spec["supply_mv"]) is not int or not low <= spec["supply_mv"] <= high:
        raise ValueError("供电电压超出器件库范围")
    if spec["fixed"].keys()-lib["pads"].keys():
        raise ValueError("固定焊盘不存在")
    nets = set(map(named,spec["fixed"].values()))
    ports = spec["ports"]
    active = set()
    for mode, members in spec["modes"].items():
        named(mode)
        active.update(unique(members))
    if not ports or active != ports.keys():
        raise ValueError("接口和模式覆盖不一致")
    if "port_priority" in spec:
        priority = spec["port_priority"]
        if (not isinstance(priority, list) or len(priority) != len(ports)
                or not all(isinstance(k, str) for k in priority) or set(priority) != ports.keys()):
            raise ValueError("port_priority 必须是完整、无重复的接口名称数组")
    for label, port in ports.items():
        named(label)
        exact(port,"instances signals peer")
        for instance in unique(port["instances"]):
            if instance == "high_z_required":
                raise ValueError(f"{label} 请求的实例名 {instance} 为停用状态保留")
            if instance not in functions:
                raise ValueError(f"器件库未提供 {instance}，不推测复用编号")
            if not functions[instance].keys() == port["signals"].keys() == port["peer"].keys():
                raise ValueError(f"{label} 缺少信号、对端或请求的接口角色不匹配")
        for net in port["signals"].values():
            if named(net) in nets:
                raise ValueError(f"{net} 重复绑定，暂不支持接口间共享物理网络")
            nets.add(net)
    for net, value in spec["pullups"].items():
        if net not in nets or type(value) is not int or value <= 0:
            raise ValueError(f"{net} 上拉值或网络无效")


def solve(spec, lib, budget=10000):
    functions = capabilities(lib)
    validate(spec,lib,functions)
    # JSON 对象键无序；只有显式优先级和每个接口的候选数组决定搜索偏好。
    priority = list(spec["port_priority"]) if "port_priority" in spec else sorted(spec["ports"])
    ports = [(name, spec["ports"][name]) for name in priority]
    conflicts = Counter()
    visited = 0
    chosen = {}

    def visit(i,used):
        nonlocal visited
        if i == len(ports):
            return True
        name, port = ports[i]
        for instance in port["instances"]:
            visited += 1
            if visited > budget:
                raise RuntimeError(f"资源搜索超出 {budget} 次候选预算，尚不能判定无解")
            additions = {}
            failures = []
            signals = {}
            for role, mux in functions[instance].items():
                net = port["signals"][role]
                peer = port["peer"][role]
                pad, drive = mux["pad"],mux["drive"]
                owner = f"{name}:{instance}.{role}@{mux['gpio']}"
                if pad in used:
                    failures.append(("pad",pad,used[pad],owner))
                if peer != {"in":"out","out":"in","od":"od","turnaround":"turnaround"}[drive]:
                    code = "double_drive" if peer == drive == "out" else "direction"
                    failures.append((code,net,owner,str(peer)))
                if drive == "od" and net not in spec["pullups"]:
                    failures.append(("missing_pullup",net,owner,"VCC"))
                additions[pad] = owner
                signals[role] = mux | {"net":net, "peer":peer}
            if failures:
                conflicts.update(failures)
                continue
            chosen[name] = dict(instance=instance,signals=signals)
            if visit(i+1, used | additions):
                return True
            del chosen[name]
        return False

    solved = visit(0,dict(spec["fixed"]))
    execution = dict(requirements=digest(spec), library=digest(lib), port_priority=priority,
                     ordering_policy="role_id_ascii_v1", budget=budget, solver_version="pin_assignment_v2")
    report = dict(status="PASS" if solved else "FAIL", scope="pin_assignment",
                  library=execution["library"], requirements=execution["requirements"], attempts=visited,
                  execution=execution, execution_digest=digest(execution),
                  rejected=[dict(code=c,resource=r,first=a,second=b,count=n)
                            for (c,r,a,b),n in conflicts.items()])
    if solved:
        report["assignments"] = chosen
        report["modes"] = {m:{k:(v["instance"] if k in active else "high_z_required")
                              for k,v in chosen.items()} for m,active in sorted(spec["modes"].items())}
        report["firmware"] = {"status":"UNKNOWN","other_aliases":"high_z_required",
                              "turnaround":"protocol_required"}
    return report


def check_modes(report, lib, profile):
    """核对声明的固件状态，不推测实际寄存器或复位时序。"""
    modes = report["modes"]
    if profile.keys() != modes.keys():
        raise ValueError("固件配置未完整覆盖需求模式")
    # A genuine legacy allocation may have used the inactive marker as an instance name.
    assignments = report.get("assignments")
    if isinstance(assignments, dict) and any(
            isinstance(choice, dict) and choice.get("instance") == "high_z_required"
            for choice in assignments.values()):
        raise ValueError("已分配实例名 high_z_required 与停用状态冲突，请重新分配")
    issues = []
    owners = {gpio:pad for pad, names in lib["pads"].items() for gpio in names}
    for mode, active in modes.items():
        state = profile[mode]
        exact(state, "enabled pins inactive")
        clocks = {name for name in active.values() if name != "high_z_required"}
        if set(unique(state["enabled"])) != clocks:
            issues.append(dict(mode=mode,code="peripherals",required=sorted(clocks)))
        if state["inactive"] != "high_z":
            issues.append(dict(mode=mode,code="unused_state"))
        expected = {mux["gpio"]:[mux["af"], mux["drive"]] for name, instance in active.items()
                    if instance != "high_z_required"
                    for mux in report["assignments"][name]["signals"].values()}
        pins = state["pins"]
        taken = {}
        for alias in sorted(pins.keys() | expected.keys()):
            pad = owners.get(alias)
            if alias in pins and pad is not None:
                if pad in taken:
                    issues.append(dict(mode=mode,code="bonded",pad=pad,pins=[taken[pad],alias]))
                taken[pad] = alias
            # An explicit unused pin is unexpected even when its value is null.
            if (pins.get(alias) != expected.get(alias) or
                    (alias in pins and (alias not in expected or type(pins[alias][0]) is not int))):
                issues.append(dict(mode=mode,code="mux",pin=alias,pad=pad,
                                   expected=expected.get(alias),observed=pins.get(alias)))
    return dict(status="FAIL" if issues else "PASS",scope="declared_modes",input=digest(profile),
                issues=issues, hardware_test="UNKNOWN")


def command(args):
    lib = read(args.library)
    report = solve(read(args.source),lib)
    if args.firmware and report["status"] == "PASS":
        report["firmware"] = check_modes(report,lib,read(args.firmware))
        report["status"] = report["firmware"]["status"]
        report["scope"] = "pin_assignment_and_declared_modes"
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(report,stream,ensure_ascii=False,indent=2)
        stream.write("\n")
    findings = report.get("firmware",{}).get("issues",[])
    return dict(status=report["status"],scope=report["scope"],attempts=report["attempts"],
                selected={k:v["instance"] for k,v in report.get("assignments",{}).items()},
                firmware_issues=findings[:5],rejected=report["rejected"][:5],
                omitted=max(0,len(findings)-5)+max(0,len(report["rejected"])-5))
