"""新建双层工程的统一构建、重开验收和候选交付。"""
from argparse import Namespace
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
import json
import os
from pathlib import Path
import tempfile

from . import board, build_binding, clearance, emit, export_coverage, grid, mechanical, nets, project, routing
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


def generate(args, tmp, circuit, design, widths, rules, wire, validate_files, route_options,
             *, emit_plan, constraints=None):
    stage, dest = tmp / "raw", tmp / "project"
    build = [args.node, str(args.scripts/"build.js"), "--dir", str(stage), "--design"]
    save(tmp/"shape.json", design)
    geometry = json.loads(run([*build, str(tmp/"shape.json"), "--geometry"]))
    design["sch"] = wire(design, geometry)
    tracks, vias, expanded = grid.route(design["board"], geometry, widths, list(widths), rules, **route_options)
    physical = clearance.verify(design["board"], geometry, tracks, vias, rules)
    design["pcb"].update(tracks=tracks, vias=vias)
    build_binding.check_inputs(design, constraints)
    save(tmp/"design.json", design)
    build.append(str(tmp/"design.json"))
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
                             "--timeout", "150000"]), object_pairs_hook=nets.unique_object)
    if type(result) is not dict or result.get("ok") is not True or type(result.get("value")) is not dict:
        raise ValueError("底面覆铜生成未成功或缺少原始回包")
    try:
        generated_ground_fills = export_coverage.ground_count({"groundFills": result["value"].get("fills")})
    except ValueError:
        raise ValueError("底面覆铜生成 UNKNOWN：value.fills 必须是正整数") from None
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
            "generated_ground_fills": generated_ground_fills,
            "before_pour": review["drc"]["findings"] + review["lint"]["findings"],
            "erc_warnings": review["erc"]["warnings"], "validation_warnings": review["validate"]["warnings"]}


def build(args, export, circuit, design, widths, rules, wire, verify_parts,
          validate_files=None, *, emit_plan, assembly_intent=None, footprint_map=None,
          footprint_review=None, **route_options):
    """装配意向及独立封装映射见 build_binding；旧生成入口无装配资格。"""
    target, path, output = args.out/"project", args.out/"nets.json", args.out/"design.json"
    for entry in (target, path, output):
        if entry.exists() or entry.is_symlink():
            raise FileExistsError(f"拒绝覆盖输出：{entry.name}")
    design, circuit, intent = deepcopy(design), deepcopy(circuit), deepcopy(assembly_intent)
    indexed = emit_plan.index(circuit)
    expected = {ref: item.uid for ref, item in indexed.items()}
    constraints, footprint_plan = build_binding.prepare(
        design, circuit, indexed, intent, deepcopy(footprint_map), footprint_review)
    with tempfile.TemporaryDirectory(dir=args.out) as work:
        tmp = Path(work)
        report = generate(args, tmp, circuit, design, widths, rules, wire, validate_files, route_options,
                          emit_plan=emit_plan, constraints=constraints)
        # 从实际生成输入读回，后续不与回调共享可变对象。
        generated = json.loads((tmp/"design.json").read_bytes(), object_pairs_hook=nets.unique_object)
        if project.canonical(generated) != project.canonical(design):
            raise ValueError("生成中设计文件发生变化")
        build_binding.check_inputs(generated, constraints)
        design = generated
        native_project = tmp/"project"
        frozen = project.snapshot(native_project)
        project.validate(native_project, frozen)
        source = project.digest(frozen)
        native = export(Namespace(project=native_project, out=path, scripts=args.scripts,
                                  node=args.node, limit=3, drc=True, ground=True))
        raw = path.read_bytes()
        try:
            sch, pcb, evidence = nets.decode(raw)
            value = json.loads(raw, object_pairs_hook=nets.unique_object)["value"]
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("构建证据 UNKNOWN：原始重开封套不完整") from exc
        check, report["native"], report["ground_fills"] = build_binding.verify_receipt(
            value, evidence, native, (sch, pcb), source)
        for name, side in (("sch", sch), ("pcb", pcb)):
            if {part.ref: uid for uid, part in side.items()} != expected:
                raise ValueError(f"{name} 原生网表稳定身份与生成清单不一致")
        if intent is not None:
            build_binding.verify_export(value, evidence, indexed, (sch, pcb), design["parts"],
                                        footprint_plan, check=check)
        report["netlist"] = verify_parts(sch, pcb, circuit["parts"])
        report["poses"] = mechanical.readback(value["poses"], design["pcb"]["place"], emit_plan.locked_mm)
        report["fingerprint"] = evidence["fingerprint"]
        report["editor"] = evidence["editor"]
        # Windows 客户端可能暂持目录句柄。只复制已验证的原生文件，再核对目标指纹。
        if project.snapshot(native_project) != frozen:
            raise ValueError("重开验收后原工程版本发生变化")
        target.mkdir()
        if (project.snapshot(native_project, target) != frozen or project.snapshot(native_project) != frozen
                or project.snapshot(target) != frozen):
            raise ValueError("交付副本或原工程版本与客户端读回不一致")
    # 先退出生成工作区；即使其清理失败，也未发布装配合同。
    if intent is not None:
        build_binding.verify_delivery(target, indexed, footprint_plan)
        report["footprint_binding"] = dict(footprint_plan.provenance, parts=len(expected),
                                           fingerprint=report["fingerprint"])
        design = build_binding.finalize(design, intent, expected, report["fingerprint"])
    # 完整写读后以同卷硬链接排他发布，避免半写或覆盖。
    with tempfile.TemporaryDirectory(dir=args.out, ignore_cleanup_errors=True) as delivery:
        draft = Path(delivery)/"delivery.json"
        save(draft, design)
        if (project.canonical(json.loads(draft.read_bytes(), object_pairs_hook=nets.unique_object))
                != project.canonical(design) or path.read_bytes() != raw
                or project.digest(project.snapshot(target)) != report["fingerprint"]):
            raise ValueError("发布前交付设计、网表或工程副本发生变化")
        os.link(draft, output)
    return report
