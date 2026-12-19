"""只读导出定时器候选工程的本地制造资料；不调用下单或在线 DFM。"""
from base64 import b64decode
import csv
from decimal import Decimal, Inexact, localcontext
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile

from . import (assembly_plan, builder, export_coverage, native_poses, nets, placement,
               plots, project, silk, timer_board)
from .constraints import scaled_integer
from .probe import read, run


FILES = {"gerber": "gerber.zip", "ipc": "board.ipc", "positions": "positions.tsv", "bom": "bom.tsv"}


_POSITION_TOLERANCE_NM = 500
_NATIVE_SIDES = {1: "T", 2: "B"}


def _verify_saved_assembly(copy, source, path, export, plan, sch, pcb):
    """CAM 前用同版保存事实独立核对身份和原生顶视位姿。"""
    try:
        entry, = (key for key in source if key.lower().endswith(".eprj3"))
        manifest = native_poses._object(native_poses._saved_bytes(copy, source, entry))
        pcbs = manifest["profile"]["pcbs"]
        if type(pcbs) not in (dict, list):
            raise ValueError("工程入口缺少明确的 PCB 文档身份")
        pcb_id, = pcbs
        raw = native_poses._saved_bytes(copy, source, path.relative_to(copy).as_posix())
        saved = native_poses._read_saved(raw, native_poses._text(pcb_id))
        if saved.component_deletions:
            saved.project(poses=False)  # 保留断代时外置 ATTR/PAD_NET 的独立守卫。
        records = saved.project(poses=True)
        native_poses._layers(records)
        components = native_poses._saved_components(records)
        instances = native_poses._saved_poses(components)
        actual = {ref: uid for ref, (uid, _) in instances.items()}

        for label, expected in (
            ("设计", {row["designator"]: row["object_id"] for row in plan["items"]}),
            ("同版原理图网表", {part.ref: uid for uid, part in sch.items()}),
            ("同版 PCB 网表", {part.ref: uid for uid, part in pcb.items()}),
        ):
            if actual != expected:
                raise ValueError(f"保存 PCB 的位号、Unique ID 或器件覆盖与{label}不符")

        # 仅缺少 poses 字段时兼容旧封套；已有行必须与保存记录完整交叉核对。
        # 调用端已验证原始封套和工程指纹；导出行不能填补保存字段。
        if "poses" in export:
            native_poses._checked_poses(instances, export["poses"], pcb)

        with localcontext() as ctx:
            ctx.prec = 48
            ctx.traps[Inexact] = True  # 不让保存精度舍入进边界。
            for item in plan["items"]:
                ref, expected = item["designator"], item["pose"]
                _, (x, y, angle, layer, _) = instances[ref]
                # 保存和方案共用原生顶视轴和原点；精确换算 mil，不镜像底面。
                different = [field for field, native, planned in (
                    ("X", x * 25_400, expected["x_nm"]), ("Y", y * 25_400, expected["y_nm"]),
                ) if abs(native - planned) > _POSITION_TOLERANCE_NM]
                if angle != expected["rotation_mdeg"]:
                    different.append("旋转")
                if _NATIVE_SIDES[layer] != expected["layer"]:
                    different.append("面别")
                if different:
                    raise ValueError(f"{ref} 保存 PCB 的装配位姿与方案不符：{'、'.join(different)}")
        return records, components
    except (KeyError, TypeError, AttributeError, ArithmeticError) as exc:
        raise ValueError(f"保存 PCB 的装配身份或位姿缺少完整原生证据：{exc}") from exc


def _verify_saved_values(records, components, design):
    """承接已核同版原件/身份；不得从设计、网表或发行表填补原件字段。"""
    declarations = native_poses._saved_values(records, components)
    missing = []
    for part in design["parts"]:
        ref, uid = part["id"], part["object_id"]
        expected = part.get("value")
        if type(expected) is not str:
            raise ValueError(f"{ref} 独立装配意向的 Value 缺失或无效")
        values = declarations[ref]
        if not values:
            missing.append(dict(designator=ref, object_id=uid))
            continue
        concrete = {value for value in values if type(value) is str}
        if len(concrete) > 1:
            raise ValueError(f"{ref} 保存 PCB 的 Value 声明冲突")
        if concrete and concrete != {expected}:
            raise ValueError(f"{ref} 保存 PCB 的 Value 与装配意向不符")
        if any(type(value) is not str for value in values):
            raise ValueError(f"{ref} 保存 PCB 的 Value 声明无效，不能确认一致")
    return dict(status="UNKNOWN" if missing else "MATCH",
                missing=sorted(missing, key=lambda item: item["designator"]))


def _candidate_report(path):
    """Parse exactly the persisted report, preserving UTF-8 BOM compatibility."""
    try:
        report = json.loads(path.read_bytes().decode("utf-8-sig"), object_pairs_hook=nets.unique_object)
    except ValueError as exc:
        raise ValueError(f"board.json 报告不可用：{exc}") from exc
    if type(report) is not dict:
        raise ValueError("board.json 需要原生候选报告对象")
    return report


def _verify_report_claims(report, evidence, review, reopened_count, netlist_stats):
    """Only acceptance claims declared in the persisted report need corroboration."""
    if "ground_fills" in report:
        try:
            count = export_coverage.ground_count({"groundFills": report["ground_fills"]})
        except ValueError:
            raise ValueError("board.json ground_fills 必须是正整数") from None
        if count != reopened_count:
            raise ValueError("board.json ground_fills 与同版原始 groundFills 计数不一致")
    # generated_ground_fills is from an earlier operation, not the reopened count.
    if "editor" in report and report["editor"] != evidence["editor"]:
        raise ValueError("board.json editor 与同版原始导出不符")
    for group, observed, label in (("native", review, "DRC/飞线"), ("netlist", netlist_stats, "双网表统计")):
        if group not in report:
            continue
        declared = report[group]
        if type(declared) is not dict:
            raise ValueError(f"board.json {group} 需要 {label}报告对象")
        for key, expected in observed.items():
            if key in declared and (type(declared[key]) is not type(expected) or declared[key] != expected):
                raise ValueError(f"board.json {group}.{key} 与同版原始 {label}不符")


def collect(args, design):
    root = args.source / "project"
    if args.out.resolve().is_relative_to(args.source.resolve()):
        raise ValueError("制造资料需输出到候选工程之外的新目录")
    report = _candidate_report(args.source/"board.json")
    raw = (args.source/"nets.json").read_bytes()
    sch, pcb, evidence = nets.decode(raw)
    data = json.loads(raw, parse_float=Decimal, object_pairs_hook=nets.unique_object)["value"]
    if (not evidence or type(evidence["schema"]) is not int
            or report.get("scope") != "timer_candidate" or report.get("status") != "PASS"):
        raise ValueError("缺少通过原生检查的候选版本")
    review = nets.review(data["drc"])
    if review["status"] != "PASS":
        raise ValueError("缺少通过原生检查的候选版本")
    circuit = read(args.source/"circuit.json")
    netlist_stats = timer_board.verify_parts(sch, pcb, circuit["parts"])
    plan = assembly_plan.resolve(design, native={part.ref: uid for uid, part in pcb.items()},
                                 fingerprint=evidence["fingerprint"])
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp)/"project"
        source = project.snapshot(root, copy)
        project.validate(copy, source)
        if not project.digest(source) == evidence["fingerprint"] == report.get("fingerprint"):
            raise ValueError("工程与已验收指纹不符，不能沿用旧证据")
        # 旧封套也必须给出明确计数；通过不等于实铺几何或接触已核实。
        reopened_count = export_coverage.ground_count(data)
        _verify_report_claims(report, evidence, review, reopened_count, netlist_stats)
        path, = copy.rglob("*.epcb2")
        records, components = _verify_saved_assembly(copy, source, path, data, plan, sch, pcb)
        saved_pcb_values = _verify_saved_values(records, components, design)
        builder.verify_board(path, design, timer_board.WIDTHS)
        for part in design["parts"]:
            spec = circuit["parts"][part["id"]]
            if part["pins"] != spec["pins"] or part["value"] != spec["value"]:
                raise ValueError("设计与电路版本不符")
        if source != project.snapshot(root) or source != project.snapshot(copy):
            raise ValueError("进入 CAM 前原工程或已核对的副本发生变化")
        args.out.mkdir(exist_ok=False, parents=True)
        result = json.loads(run([args.node, str(args.scripts/"eda.js"), "run", "--dir", str(copy),
                                 "--file", str(Path(__file__).with_name("fabrication.js")),
                                 "--timeout", "150000"]), object_pairs_hook=nets.unique_object)
        if result["ok"] is not True or set(result["value"]) != FILES.keys():
            raise ValueError("制造资料不完整")
        if source != project.snapshot(root) or source != project.snapshot(copy):
            raise ValueError("导出过程中工程发生变化")
    hashes = {}
    for kind, filename in FILES.items():
        obj = result["value"][kind]
        content = b64decode(obj["data"], validate=True)
        if not content or len(content) != obj["size"]:
            raise ValueError(f"{filename} 长度不符")
        with (args.out/filename).open("xb") as f:
            f.write(content)
        hashes[filename] = sha256(content).hexdigest()
    return dict(fingerprint=evidence["fingerprint"], files=hashes, assembly=plan,
                saved_pcb_values=saved_pcb_values)


def assembly(folder, design):
    """仅按表及显式装配策略生成副表，不声明已核保存 PCB 的 Value。"""
    return _tables(folder, design, assembly_plan.resolve(design))


def _check_pose(row, expected):
    # 原始坐标行自带长度单位；角度是原生顶视的度数。仅归一化，不镜像 B 面。
    x, y = (placement.length(row[field]) for field in ("Mid X", "Mid Y"))
    angle = scaled_integer(row["Rotation"], "deg") % 360_000
    if (abs(x - expected["x_nm"]) > _POSITION_TOLERANCE_NM
            or abs(y - expected["y_nm"]) > _POSITION_TOLERANCE_NM
            or row["Layer"] != expected["layer"] or angle != expected["rotation_mdeg"]):
        raise ValueError(f"{row['Designator']} 贴装坐标、面或旋转不符")


def _tables(folder, design, plan, original_hashes=None):
    parts = {part["id"]: part for part in design["parts"]}
    decisions = {item["designator"]: item for item in plan["items"]}
    outputs = {}
    for name in ("bom","positions"):
        filename = name + ".tsv"
        raw = (folder/filename).read_bytes()
        if original_hashes is not None and sha256(raw).hexdigest() != original_hashes[filename]:
            raise ValueError(f"{filename} 导出后发生变化")
        text = raw.decode("utf-16")
        if "\0" in text:
            raise ValueError(f"{filename} 包含空字符")
        with io.StringIO(text, newline="") as f:
            rows = csv.DictReader(f, delimiter="\t", strict=True)
            fields = rows.fieldnames
            required = {"Designator", "Value", "Footprint"}
            required.update({"Quantity"} if name == "bom" else {"Mid X", "Mid Y", "Layer", "Rotation", "Pins"})
            if not fields or len(fields) != len(set(fields)) or not required.issubset(fields):
                raise ValueError("表头缺失或重复")
            out = io.StringIO(newline="")
            writer = csv.DictWriter(out, fieldnames=fields,delimiter="\t")
            writer.writeheader()
            seen = set()
            for row in rows:
                ref = row["Designator"]
                if None in row or None in row.values() or ref not in parts or ref in seen:
                    raise ValueError(f"{name} 列数、位号或分组不符")
                seen.add(ref)
                part = parts[ref]
                if (row["Value"] != part["value"] or row["Footprint"] != part["footprint"]["name"]
                        or (name == "bom" and row["Quantity"] != "1")
                        or (name == "positions" and row["Pins"] != str(len(part["pins"])))):
                    raise ValueError(f"{ref} 的 {name} 与设计不符")
                decision = decisions[ref]
                if "Unique ID" in row and row["Unique ID"] != decision["object_id"]:
                    raise ValueError(f"{ref} 的 {name} 身份与设计不符")
                if name == "positions":
                    _check_pose(row, decision["pose"])
                if decision["included"]:
                    writer.writerow(row)
            if seen != parts.keys():
                raise ValueError(f"{name} 位号不完整")
            outputs["assembly-"+name+".tsv"] = out.getvalue().encode("utf-16")
    return outputs


def _verify_outputs(folder, tables, plan):
    """从落盘副表读回实际行数，并以已核对的一件一行约束核实两表。"""
    expected = {row["designator"] for row in plan["items"] if row["included"]}
    if tables.keys() != {"assembly-bom.tsv", "assembly-positions.tsv"}:
        raise ValueError("装配副表不完整")
    counts = {}
    for name, content in tables.items():
        actual = (folder/name).read_bytes()
        if actual != content:
            raise ValueError(f"{name} 写入内容不符")
        rows = csv.DictReader(io.StringIO(actual.decode("utf-16"), newline=""), delimiter="\t", strict=True)
        refs = [row["Designator"] for row in rows]
        if len(refs) != len(expected) or set(refs) != expected:
            raise ValueError(f"{name} 与机器装配清单不符")
        counts[name] = len(refs)
    return counts["assembly-bom.tsv"]


def build(args):
    design = json.loads((args.source/"design.json").read_bytes(), object_pairs_hook=nets.unique_object)
    report = collect(args,design)
    pads = plots.board_pads(design)
    ipc = plots.ipc_check(args.out/"board.ipc", pads, design["pcb"]["vias"])
    layers = plots.parse_zip(args.out/"gerber.zip")
    gerber = plots.verify(layers, design, pads)
    printing = silk.check(layers["GTO"], layers["GTS"])
    if printing["violations"] or printing["openings"] != len(pads):
        raise ValueError(f"顶层丝印与开窗核对未通过：{printing}")
    plan = report["assembly"]
    tables = _tables(args.out, design, plan, report["files"])
    for name, data in tables.items():
        with (args.out/name).open("xb") as f:
            f.write(data)
        report["files"][name] = sha256(data).hexdigest()
    count = _verify_outputs(args.out, tables, plan)
    excluded = []
    for row in plan["items"]:
        if not row["included"]:
            reason = "手焊" if row["installation"] == "hand" else row["state"]
            excluded.append(f"{row['designator']}（{reason}）")
    result = dict(status="PASS",scope="timer_export_checks",ipc_pads=ipc,gerber=gerber,silk=printing,
                  assembly_parts=count, assembly=plan, release="REVIEW",
                  saved_pcb_values=report["saved_pcb_values"],
                  review=["机器装配副表排除：" + ("、".join(excluded) or "无"),
                          "原始锡膏层未修改，需另行复核开口",
                          "未核实采购料号、丝印互距、钢网工艺及工厂能力"])
    builder.save(args.out/"verification.json",report | result)
    return result
