"""从通过标称仿真的定时器设计生成可重新打开的候选工程。"""
from argparse import Namespace
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import tempfile

from . import board, clearance, emit, grid, layout, nets, project, routing, timer
from .probe import read, run


WIDTHS = {"CTRL": 10, "DIS": 10, "TIME": 10, "OUT": 10, "VCC": 12, "GND": 12}


def save(path, data):
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, allow_nan=False, indent=2)
        file.write("\n")


def verify_parts(sch, pcb, parts):
    result = nets.check(sch, pcb, 3)
    if result["connectivity"] != "PASS" or result["properties"] != "MATCH":
        raise ValueError("客户端双网表连接或属性不一致")
    for side in (sch, pcb):
        timer.verify_pins({p.ref: p.pins for p in side.values()})
        for p in side.values():
            if p.attrs["Value"] != parts[p.ref]["value"]:
                raise ValueError(f"{p.ref} 读回值不符")
            for key in ("Device", "Footprint"):
                nets.required(p.attrs, key)
    return result["before"]


def verify_board(path, design):
    spec = dict(version=1, layers=2, rules=[
        dict(id=n, source="定时器双层板约束", nets=[n], min=f"{w}mil", max=f"{w}mil")
        for n, w in WIDTHS.items()])
    result = routing.audit(board.load(path), spec)
    if result["status"] != "PASS":
        raise ValueError("原生文件铜层或线宽核验失败")
    traces, vias, frames = [], [], []
    for kind, _, row, _ in board.records(path):
        if kind == "LINE" and row["layerId"] in result["copper_ids"]:
            traces.append((row["netName"], row["layerId"], row["width"], row["startX"],
                           row["startY"], row["endX"], row["endY"]))
        elif kind == "VIA":
            vias.append((row["netName"], row["centerX"], row["centerY"], row["viaDiameter"],
                         row["holeDiameter"], row["viaType"]))
        elif kind == "POLY" and row.get("polyType") == "BOARD_OUTLINE":
            frames.append([float(x) if not isinstance(x, str) else x for x in row["path"]])
    w, h = design["board"]["width"], design["board"]["height"]
    if frames != [["R", 0, h, w, h, 0, 0]]:
        raise ValueError("板框与需求不符")
    if Counter(traces) != Counter((t["net"], t["layer"], t["width"], *t["points"][0], *t["points"][1])
                                  for t in design["pcb"]["tracks"]):
        raise ValueError("读回线路与设计不符")
    if Counter(vias) != Counter((v["net"], *v["at"], v["diameter"], v["drill"], "NORMAL")
                                for v in design["pcb"]["vias"]):
        raise ValueError("读回过孔与设计不符")
    return {"lines": len(traces), "vias": len(vias), "outline_mil": [w,h]}


def generate(args, tmp, circuit):
    stage, dest = tmp / "raw", tmp / "project"
    build = [args.node, str(args.scripts/"build.js"), "--dir", str(stage), "--design"]
    design = layout.prepare(circuit)
    save(tmp/"shape.json", design)
    geometry = json.loads(run([*build, str(tmp/"shape.json"), "--geometry"]))
    design["sch"] = layout.schematic(design["parts"], geometry)
    rules = grid.Rules()
    tracks, vias, expanded = grid.route(design["board"], geometry, WIDTHS, list(WIDTHS), rules)
    physical = clearance.verify(design["board"], geometry, tracks, vias, rules)
    design["pcb"].update(tracks=tracks, vias=vias)
    save(args.out/"design.json", design)
    build.append(str(args.out/"design.json"))
    run([*build, "--plan"])
    run([*build, "--report", str(tmp/"report.json"), "--quiet"])
    review = read(tmp/"report.json")
    if (not review["audit"]["ok"] or not review["netcheck"]["match"] or review["validate"]["errors"]
            or review["drc"]["errors"] or review["lint"]["errors"] or review["erc"]["errors"]
            or review["pcb"]["rats"] != 0):
        raise ValueError("生成器审查、连接或静态规则检查失败")
    files = emit.materialize(stage, dest, circuit)
    script = Path(__file__).with_name("timer-pour.js")
    result = json.loads(run([args.node, str(args.scripts/"eda.js"), "run", "--dir", str(dest),
                             "--file", str(script), "--args", json.dumps(design["board"]),
                             "--timeout", "150000"]))
    if result["ok"] is not True or not result["value"]["fills"]:
        raise ValueError("底面覆铜未成功")
    fmt = args.format_dir.resolve(strict=True)
    script = Path(__file__).with_name("validate-elements.cjs")
    elements = json.loads(run([args.node, str(script), str(fmt/"validate.js"), *map(str, files)]))
    summaries = {}
    for file in files:
        result = json.loads(run([args.node, str(fmt/"validate-source.js"), str(file), "--json"]))
        summaries[file.suffix] = result["summary"]
        if result["summary"]["error"] or result["summary"]["warning"]:
            raise ValueError(f"{file.suffix} 严格格式校验失败")
    saved = verify_board(files[1], design)
    return {"geometry": physical, "rules_mil": asdict(rules), "expanded": expanded,
            "elements": elements, "documents": summaries, "saved": saved,
            "before_pour": review["drc"]["findings"] + review["lint"]["findings"],
            "erc_warnings": review["erc"]["warnings"], "validation_warnings": review["validate"]["warnings"]}


def build(args, simulation, export):
    circuit = read(args.out/"circuit.json")
    with tempfile.TemporaryDirectory(dir=args.out) as work:
        tmp = Path(work)
        report = generate(args, tmp, circuit)
        path = args.out/"nets.json"
        native = export(Namespace(project=tmp/"project", out=path, scripts=args.scripts,
                                  node=args.node, limit=3, drc=True, timer=True))
        report["native"] = native["native"]
        report["ground_fills"] = native["ground_fills"]
        if native["status"] != "PASS":
            raise ValueError("严格 DRC、飞线或网表未通过，请查阅 nets.json")
        report["netlist"] = verify_parts(*nets.load(path), circuit["parts"])
        report["fingerprint"] = native["fingerprint"]
        report["editor"] = native["editor"]
        # Windows 客户端可能暂持目录句柄。只复制已验证的原生文件，再核对目标指纹。
        target = args.out/"project"
        target.mkdir()
        project.snapshot(tmp/"project", target)
        if project.digest(project.snapshot(target)) != report["fingerprint"]:
            raise ValueError("交付副本指纹与客户端读回不一致")
    report.update(status="PASS", scope="timer_candidate", manufacturing="UNKNOWN",
                  frequency_hz=simulation["frequency_hz"])
    report["corners"] = simulation.get("corners", {"status":"NOT_REQUESTED"})
    save(args.out/"board.json", report)
    return {k: report[k] for k in ("status", "scope", "frequency_hz", "netlist", "saved",
                                   "geometry", "native", "ground_fills", "manufacturing", "corners")}
