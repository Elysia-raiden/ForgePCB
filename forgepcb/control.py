"""3.3 V 双页控制板样例；复用求解和封装选择分开。"""
import json
from os import fstat
from typing import NamedTuple

from . import emit, labels, mechanical, nets, resources
from .layout import footprint, mil


def tssop20():
    pads = []
    for i in range(10):
        y = mil((4.5-i)*.65)
        for pin,x in [(i+1,-2.875),(20-i,2.875)]:
            pads.append([pin,mil(x),y,mil(1.35),mil(.4)])
    return dict(name="TSSOP20",designator="U",outline=[-86,-128,86,128],pads=pads)


def contacts(count,vertical):
    pads = []
    for i in range(count):
        offset = (i-(count-1)/2)*100
        pads.append([i+1,0,-offset,74,54] if vertical else [i+1,offset,0,54,74])
    half = (count-1)*50+35
    w,h = (45,half) if vertical else (half,45)
    return dict(name=f"LAND{count}"+("V" if vertical else "H"),designator="J",
                outline=[-w,-h,w,h],pads=pads)


def plan(spec,lib,layout,firmware=None):
    assignment = resources.solve(spec,lib)
    if assignment["status"] != "PASS":
        raise ValueError(f"接口资源冲突：{assignment['rejected'][:3]}")
    if firmware is not None:
        assignment["firmware"] = resources.check_modes(assignment,lib,firmware)
        if assignment["firmware"]["status"] != "PASS":
            raise ValueError(f"固件模式不匹配：{assignment['firmware']['issues'][:3]}")
    if (spec["device"]!="STM32G030F6P6" or spec["package"]!="TSSOP20" or spec["supply_mv"]!=3300
            or spec["fixed"]!={"4":"VCC","5":"GND","6":"NRST"}
            or set(spec["ports"])!={"debug","console","sensor"}):
        raise ValueError("控制板模板与器件、供电或接口不匹配")
    pins, names = dict(spec["fixed"]), {}
    groups = assignment["assignments"]
    for port in groups.values():
        for signal in port["signals"].values():
            pad = signal["pad"]
            pins[pad] = signal["net"]
            names[pad] = signal["gpio"]
    free = []
    for i in range(1,21):
        k = str(i)
        if k not in pins:
            pins[k] = f"IO{i:02}"
            free.append(pins[k])
        names.setdefault(k,lib["pads"][k][0])
    if len(free)!=11 or len(set(pins.values()))!=20:
        raise ValueError("扩展口与功能口未能覆盖 20 个独立焊盘")

    def net(group,key):
        return groups[group]["signals"][key]["net"]

    pins_by_ref = {
        "U1":pins,
        "J1":["VCC","NRST",net("debug","SWDIO"),net("debug","SWCLK"),"GND"],
        "J2":[net("console","TX"),net("console","RX"),"GND"],
        "J3":[net("sensor","SDA"),"VCC","GND",net("sensor","SCL")],
        "J4":free[:4],"J5":free[4:][::-1],
        "C1":["VCC","GND"],"C2":["VCC","GND"],"C3":["NRST","GND"],
        "R1":["VCC",net("sensor","SCL")],"R2":["VCC",net("sensor","SDA")]}
    if set(spec["pullups"]) != {pins_by_ref[r][1] for r in ("R1","R2")}:
        raise ValueError("两路 I²C 上拉定义与模板不符")
    w,h = layout["board_mm"]
    x,y = w/2,h/2
    locked = layout["locked_mm"]
    if locked.keys() != {"J1","J2","J3","J4","J5"} or any(v[2]!=0 for v in locked.values()):
        raise ValueError("当前焊盘排要求五个锁定接口、指定零度朝向")
    poses = {**locked, "U1":[x,y,0], "C1":[x-5.1,y+.9,180],"C2":[x-5.45,y+3.7,0],
             "C3":[x-5.1,y-1.75,0], "R1":[x+4.2,y+5.65,0], "R2":[x-3.6,y+6.4,180]}
    sizes = {"U1":[7.2,6.6],"C1":[2.4,1.1],"C2":[3.2,1.6],"C3":[2.4,1.1],
             "R1":[2.4,1.1],"R2":[2.4,1.1]}
    values = dict(U1=spec["device"],J1="3V3_SWD",J2="UART",J3="I2C",J4="GPIO_A",J5="GPIO_B",
                  C1="100nF",C2="4700nF",C3="100nF")
    parts = {}
    for ref, ends in pins_by_ref.items():
        if ref=="U1":
            continue
        pins_by_ref[ref] = {str(i):name for i,name in enumerate(ends,1)}
        if ref.startswith("R"):
            values[ref] = f"{spec['pullups'][ends[1]]}R"
        if ref.startswith("J"):
            length = (len(ends)-1)*2.54+1.9
            sizes[ref]=[2.4,length] if ref in ("J4","J5") else [length,2.4]
    for ref,ends in pins_by_ref.items():
        parts[ref]=dict(pins=ends, value=values[ref],sheet=2 if ref[0]=="J" else 1)
    mech = mechanical.check(layout,poses,sizes)
    if mech["issues"]:
        raise ValueError(f"布局包络冲突：{mech['issues'][:3]}")
    return dict(parts=parts,assignment=assignment,pin_names=names,poses_mm=poses,
                layout=layout,mechanical=mech,source=lib["source"])


def design(circuit):
    parts = []
    for ref,p in circuit["parts"].items():
        pins = p["pins"]
        if ref=="U1":
            fp = tssop20()
            order = list(range(1,11))+list(range(20,10,-1))
            symbol = dict(name=p["value"],designator="U",pitch=600,halfW=900,pins=[
                f"{i}:{circuit['pin_names'][str(i)]}:{'W' if i in (4,5) else 'P'}:{'L' if i<=10 else 'R'}"
                for i in order])
        elif ref.startswith("J"):
            fp = contacts(len(pins),ref in ("J4","J5"))
            symbol = dict(name=p["value"],designator="J",pitch=60 if len(pins)<=4 else 600,halfW=600,
                          pins=[f"{k}:{v}:P:R" for k,v in pins.items()])
        else:
            fp = footprint("C0805" if ref=="C2" else ref[0]+"0603")
            symbol = "CAP" if ref.startswith("C") else "RES"
        part = dict(id=ref,pins=pins,value=p["value"],footprint=fp,symbol=symbol)
        if ref=="U1":
            part["pinoutSource"] = circuit["source"]["url"]+" Fig. 4, 32"
        parts.append(part)
    blocks = [dict(sheet=i,title=name,parts=[r for r,p in circuit["parts"].items() if p["sheet"]==i])
              for i,name in enumerate(("Controller","Interfaces"),1)]
    w,h = circuit["layout"]["board_mm"]
    place = {r:[mil(x),mil(y),a] for r,(x,y,a) in circuit["poses_mm"].items()}
    sch = {"U1":[650,440,0],"C1":[220,640,0],"C2":[220,490,0],"C3":[220,320,180],
           "R1":[1040,640,270],"R2":[1040,360,270],"J1":[200,550,0],"J2":[200,210,0],
           "J3":[570,550,0],"J4":[570,210,0],"J5":[880,420,0]}
    return dict(name="ForgeControl",sheets=2,sheetNames=["Core","Ports"],blocks=blocks,parts=parts,
                powers={"VCC":"up","GND":"down"},board=dict(width=mil(w),height=mil(h),layers=2),
                sch=dict(place=sch,wires=[],ports=[],flags=[]),pcb=dict(place=place,tracks=[],vias=[]))


def wire(spec, geometry):
    """每脚一个独立短引出。电源用电源标志，其余网络用显式跨页端口。"""
    sch = spec["sch"]
    by_ref = {part["id"]:part["pins"] for part in spec["parts"]}
    for part in geometry["parts"]:
        ref, sheet = part["ref"], part["sheet"]
        cx,cy,_ = sch["place"][ref]
        for pin in part["pins"]:
            x,y = pin["sheetAt"]
            net = by_ref[ref][pin["num"]]
            if x == cx:
                dst = [x, y+(50 if y>cy else -50)]
            else:
                dst = [x+(70 if x>cx else -70),y]
            sch["wires"].append(dict(sheet=sheet,net=net,points=[[x,y],dst],label=False))
            if net in ("VCC","GND"):
                key,kind = "flags","up" if net=="VCC" else "down"
            else:
                key,kind = "ports","BI"
            sch[key].append(dict(sheet=sheet,net=net,at=dst,kind=kind))
    return sch


def verify_parts(sch,pcb,parts):
    from . import nets
    result = nets.check(sch,pcb,3)
    if result["connectivity"]!="PASS" or result["properties"]!="MATCH":
        raise ValueError("控制板双网表不符")
    for side in (sch,pcb):
        if {p.ref for p in side.values()} != parts.keys():
            raise ValueError("原生器件清单与控制板不符")
        for p in side.values():
            if p.pins != parts[p.ref]["pins"] or p.attrs["Value"] != parts[p.ref]["value"]:
                raise ValueError(f"{p.ref} 实际引脚或值不符")
            for key in ("Device","Footprint"):
                nets.required(p.attrs,key)
    return result["before"]


def validate_files(files,circuit,geometry):
    from . import terminals
    pins = terminals.expected(circuit,geometry)
    return {"ports":terminals.saved(files[:-1],pins)}


def _bound_saved_pages(root, landings, native_sha256):
    from . import terminals

    paths = tuple(root / page.path for page in landings)
    expected_sha256 = {page.path: native_sha256[page.path] for page in landings}
    return terminals.read_bound_pages(paths, root=root, bindings=landings, expected_sha256=expected_sha256)


def validate_saved_pages(root, landings, circuit, geometry, *, native_sha256):
    """Strict builder gate: declared tips vs saved lines and markers, not pin poses."""
    from . import terminals

    pins = terminals.expected(circuit, geometry)
    pages = _bound_saved_pages(root, landings, native_sha256)
    return {"ports": terminals.verify_bound_pages(pages, pins)}


def review_saved_pages(root, landings, circuit, geometry, *, native_sha256, geometry_input=None):
    """Read-only joint view. Refused terminals remain fatal in the separate builder gate."""
    from . import terminals
    from .project import digest

    pins = terminals.expected(circuit, geometry)
    pages = _bound_saved_pages(root, landings, native_sha256)
    try:
        ports = terminals.verify_bound_pages(pages, pins)
    except ValueError as error:
        # The template reader can refuse coverage or disagree; neither is
        # an independently observed pin pose or a reopened net topology.
        ports = {"status": "REFUSED", "diagnostic": str(error)[:400]}
    cut = tuple((p.sheet, p.path, p.uuid, p.sha256) for p in pages)
    output = {"ports": ports, "ports_scope": "declared_pin_tips_vs_saved_lines_and_markers",
              "observed_page_cut_sha256": digest(cut), "declaration_project_revision": "UNVERIFIED",
              "saved_pin_pose": "UNKNOWN", "reopened_connectivity": "UNKNOWN", "visual_state": "UNKNOWN"}
    if geometry_input is not None:
        from dataclasses import asdict
        from .native_schematic_geometry import project as project_geometry

        result = project_geometry(pages, supplied=geometry_input)
        limit = 4
        findings = []
        for item in result.findings[:limit]:
            finding, sources = item.finding, item.native_sources
            findings.append({"rule": finding.rule, "margin": finding.margin, "unit": finding.unit,
                             "sources": tuple(asdict(source) for source in sources[:limit]),
                             "source_total": len(sources), "source_omitted": max(0, len(sources)-limit)})
        output["geometry"] = {
            "state": result.state,
            "pages": tuple({"sheet": p.sheet, "path": p.path, "uuid": p.uuid,
                            "sha256": p.sha256, "binding_basis": p.binding_basis,
                            "lines": len(p.lines), "groups": len(p.groups), "markers": len(p.markers)}
                           for p in result.pages),
            "findings": {"total": len(result.findings), "omitted": max(0, len(result.findings)-limit),
                         "items": tuple(findings)},
            "gaps": {"total": len(result.gaps), "omitted": max(0, len(result.gaps)-limit),
                     "items": tuple({"code": gap.code, "path": gap.path,
                                     "source": None if gap.source is None else asdict(gap.source)}
                                    for gap in result.gaps[:limit])},
        }
    return output


def emission(circuit):
    """沿用样例的全局身份和页内通道，锁定对象以机械约束为准。"""
    core = emit.Page(1, (
        emit.Binding("U1", "gge1", "$1I2"), emit.Binding("C1", "gge7", "$1I3"),
        emit.Binding("C2", "gge8", "$1I4"), emit.Binding("C3", "gge9", "$1I5"),
        emit.Binding("R1", "gge10", "$1I6"), emit.Binding("R2", "gge11", "$1I7"),
    ))
    ports = emit.Page(2, (
        emit.Binding("J1", "gge2", "$2I2"), emit.Binding("J2", "gge3", "$2I3"),
        emit.Binding("J3", "gge4", "$2I4"), emit.Binding("J4", "gge5", "$2I5"),
        emit.Binding("J5", "gge6", "$2I6"),
    ))
    return emit.Plan((core, ports), circuit["layout"]["locked_mm"], labels.control_page,
                     lambda doc, instances, props: labels.control_silk(instances, props))


def _read_control_input(role, path, phase):
    """Read one entity, keeping the pathname and the actual open file aligned."""
    try:
        stamp = _control_input_stamp(path)
        with path.open("rb") as stream:
            # On Windows stat and fstat can give st_ctime_ns different
            # meanings. Compare common fields across APIs, but retain both
            # complete stamps for changes observed by the same API.
            opened = _file_stamp(fstat(stream.fileno()))
            if opened.common != stamp[1].common:
                raise ValueError(f"控制板输入 {role} 已变化（{phase}）")
            raw = stream.read()
            if _file_stamp(fstat(stream.fileno())) != opened:
                raise ValueError(f"控制板输入 {role} 已变化（{phase}）")
    except OSError as exc:
        raise ValueError(f"控制板输入 {role} 无法读取（{phase}）") from exc
    _check_control_stamp(role, path, stamp, phase)
    return stamp, opened, raw


def _recheck_control_inputs(inputs, phase):
    # Revalidate bytes and entity, then catch changes to any earlier input
    # during other inputs' reads. This is a local fence, not an atomic commit.
    for role, path, stamp, opened, raw in inputs:
        if _read_control_input(role, path, phase) != (stamp, opened, raw):
            raise ValueError(f"控制板输入 {role} 已变化（{phase}）")
    for role, path, stamp, _, _ in inputs:
        _check_control_stamp(role, path, stamp, phase)


class _InputStamp(NamedTuple):
    common: tuple[int, int, int, int, int]
    ctime_ns: int


def _file_stamp(st):
    return _InputStamp((st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns), st.st_ctime_ns)


def _control_input_stamp(path):
    # Keep the selected name (including an existing symlink) distinct from
    # the entity it currently resolves to; equal payload is not a substitute.
    return _file_stamp(path.lstat()), _file_stamp(path.stat())


def _check_control_stamp(role, path, stamp, phase):
    try:
        current = _control_input_stamp(path)
    except OSError as exc:
        raise ValueError(f"控制板输入 {role} 无法复核（{phase}）") from exc
    if current != stamp:
        raise ValueError(f"控制板输入 {role} 已变化（{phase}）")


def build(args, export):
    from . import builder, grid

    inputs, parsed = [], {}
    for role in ("source", "library", "layout", "firmware"):
        path = getattr(args, role)
        if role == "firmware" and not path:
            continue
        stamp, opened, raw = _read_control_input(role, path, "解析")
        # Use the same parser and duplicate-key handling as resources.read,
        # but decode the exact bytes read from the bound entity above.
        parsed[role] = json.loads(raw, object_pairs_hook=nets.unique_object)
        _check_control_stamp(role, path, stamp, "解析")
        inputs.append((role, path, stamp, opened, raw))
    circuit = plan(parsed["source"], parsed["library"], parsed["layout"], parsed.get("firmware"))
    spec = design(circuit)
    _recheck_control_inputs(inputs, "创建输出前")
    args.out.mkdir(parents=True,exist_ok=False)
    _recheck_control_inputs(inputs, "写入 circuit.json 前")
    builder.save(args.out/"circuit.json",circuit)
    pins = circuit["parts"]["U1"]["pins"]
    order = ["VCC","GND","NRST","SDA","SCL","SWDIO","SWCLK","CON_TX","CON_RX"]
    order += [n for n in pins.values() if n.startswith("IO")]
    if set(order)!=set(pins.values()):
        raise ValueError("控制板网络角色与布线规则不符")
    widths = {n:10 if n in ("VCC","GND") else 8 for n in order}
    rules = grid.Rules(step=5, clearance=6, diameter=24, drill=12, tight_bounds=True)
    spec["pcb"]["rules"] = dict(minTrack=8,edge=rules.edge,clearance=rules.clearance)
    emit_plan = emission(circuit)
    _recheck_control_inputs(inputs, "进入构建前")
    report = builder.build(args,export,circuit,spec,widths,rules,wire,verify_parts,
                           emit_plan=emit_plan,require_wire_sheets=True,
                           validate_saved_pages=validate_saved_pages,escape={"U1":11},via_cost=520000)
    report.update(status="PASS",scope="controller_candidate",manufacturing="UNKNOWN",
                  firmware=circuit["assignment"]["firmware"],mechanical=circuit["mechanical"])
    builder.save(args.out/"board.json",report)
    return {k:report[k] for k in ("status","scope","netlist","native","saved","geometry",
                                 "ground_fills","manufacturing","firmware")}
