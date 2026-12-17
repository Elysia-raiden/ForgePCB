"""新建双层工程的统一构建、重开验收和候选交付。"""
from argparse import Namespace
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import tempfile

from . import board, clearance, emit, grid, mechanical, nets, project, routing
from .probe import read, run


def save(path, data):
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, allow_nan=False, indent=2)
        file.write("\n")


def verify_board(path, design, widths):
    spec = dict(version=1, layers=2, rules=[
        dict(id=n, source="双层板约束", nets=[n], min=f"{w}mil", max=f"{w}mil")
        for n, w in widths.items()])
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


def generate(args, tmp, circuit, design, widths, rules, wire, validate_files, route_options, *, emit_plan):
    stage, dest = tmp / "raw", tmp / "project"
    build = [args.node, str(args.scripts/"build.js"), "--dir", str(stage), "--design"]
    save(tmp/"shape.json", design)
    geometry = json.loads(run([*build, str(tmp/"shape.json"), "--geometry"]))
    design["sch"] = wire(design, geometry)
    tracks, vias, expanded = grid.route(design["board"], geometry, widths, list(widths), rules, **route_options)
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
    files = emit.materialize(stage, dest, circuit, plan=emit_plan)
    script = Path(__file__).with_name("ground-pour.js")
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
        summaries[file.relative_to(dest).as_posix()] = result["summary"]
        if result["summary"]["error"] or result["summary"]["warning"]:
            raise ValueError(f"{file.suffix} 严格格式校验失败")
    saved = verify_board(files[-1], design, widths)
    if validate_files:
        saved.update(validate_files(files, circuit, geometry))
    return {"geometry": physical, "rules_mil": asdict(rules), "expanded": expanded,
            "elements": elements, "documents": summaries, "saved": saved,
            "before_pour": review["drc"]["findings"] + review["lint"]["findings"],
            "erc_warnings": review["erc"]["warnings"], "validation_warnings": review["validate"]["warnings"]}


def build(args, export, circuit, design, widths, rules, wire, verify_parts,
          validate_files=None, *, emit_plan, **route_options):
    target = args.out/"project"
    if target.exists() or target.is_symlink():
        raise FileExistsError("拒绝覆盖输出工程")
    indexed = emit_plan.index(circuit)
    with tempfile.TemporaryDirectory(dir=args.out) as work:
        tmp = Path(work)
        report = generate(args, tmp, circuit, design, widths, rules, wire, validate_files, route_options,
                          emit_plan=emit_plan)
        path = args.out/"nets.json"
        native = export(Namespace(project=tmp/"project", out=path, scripts=args.scripts,
                                  node=args.node, limit=3, drc=True, ground=True))
        report["native"] = native["native"]
        report["ground_fills"] = native["ground_fills"]
        if native["status"] != "PASS":
            raise ValueError("严格 DRC、飞线或网表未通过，请查阅 nets.json")
        sides = nets.load(path)
        expected = {ref: item.uid for ref, item in indexed.items()}
        for side in sides:
            if {part.ref: uid for uid, part in side.items()} != expected:
                raise ValueError("原生网表稳定身份与生成清单不一致")
        report["netlist"] = verify_parts(*sides, circuit["parts"])
        report["poses"] = mechanical.readback(read(path)["value"]["poses"], design["pcb"]["place"],
                                              emit_plan.locked_mm)
        report["fingerprint"] = native["fingerprint"]
        report["editor"] = native["editor"]
        # Windows 客户端可能暂持目录句柄。只复制已验证的原生文件，再核对目标指纹。
        target.mkdir()
        project.snapshot(tmp/"project", target)
        if project.digest(project.snapshot(target)) != report["fingerprint"]:
            raise ValueError("交付副本指纹与客户端读回不一致")
    return report
