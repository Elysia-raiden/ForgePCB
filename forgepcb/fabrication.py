"""只读导出定时器候选工程的本地制造资料；不调用下单或在线 DFM。"""
from base64 import b64decode
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile

from . import builder, nets, placement, plots, project, silk, timer_board
from .probe import read, run


FILES = {"gerber": "gerber.zip", "ipc": "board.ipc", "positions": "positions.tsv", "bom": "bom.tsv"}


def collect(args, design):
    root = args.source / "project"
    if args.out.resolve().is_relative_to(args.source.resolve()):
        raise ValueError("制造资料需输出到候选工程之外的新目录")
    report = read(args.source/"board.json")
    raw = (args.source/"nets.json").read_bytes()
    sch, pcb, evidence = nets.decode(raw)
    data = json.loads(raw)["value"]
    if (not evidence or report["scope"] != "timer_candidate" or report["status"] != "PASS"
            or nets.review(data["drc"])["status"] != "PASS" or not data["groundFills"]):
        raise ValueError("缺少通过原生检查的候选版本")
    circuit = read(args.source/"circuit.json")
    timer_board.verify_parts(sch, pcb, circuit["parts"])
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp)/"project"
        source = project.snapshot(root, copy)
        project.validate(copy, source)
        if not project.digest(source) == evidence["fingerprint"] == report["fingerprint"]:
            raise ValueError("工程与已验收指纹不符，不能沿用旧证据")
        path, = copy.rglob("*.epcb2")
        builder.verify_board(path, design, timer_board.WIDTHS)
        for part in design["parts"]:
            spec = circuit["parts"][part["id"]]
            if part["pins"] != spec["pins"] or part["value"] != spec["value"]:
                raise ValueError("设计与电路版本不符")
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
    return dict(fingerprint=evidence["fingerprint"], files=hashes)


def assembly(folder, design):
    parts = {part["id"]:part for part in design["parts"]}
    poses = placement.read(folder/"positions.tsv")
    if poses.keys() != parts.keys() or poses.keys() != design["pcb"]["place"].keys():
        raise ValueError("贴装表与设计位号不符")
    for ref, pose in poses.items():
        x,y,angle = design["pcb"]["place"][ref]
        if (abs(pose.x_nm-plots.mm6(x)) > 500 or abs(pose.y_nm-plots.mm6(y)) > 500
                or pose.layer != "T" or pose.rotation_mdeg != angle*1000):
            raise ValueError(f"{ref} 贴装坐标、面或旋转不符")
    outputs = {}
    for name in ("bom","positions"):
        with (folder/(name+".tsv")).open(encoding="utf-16",newline="") as f:
            rows = csv.DictReader(f,delimiter="\t",strict=True)
            fields = rows.fieldnames
            if not fields or len(fields) != len(set(fields)):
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
                if ref != "J1":
                    writer.writerow(row)
            if seen != parts.keys():
                raise ValueError(f"{name} 位号不完整")
            outputs["assembly-"+name+".tsv"] = out.getvalue().encode("utf-16")
    return outputs


def build(args):
    design = read(args.source/"design.json")
    report = collect(args,design)
    pads = plots.board_pads(design)
    ipc = plots.ipc_check(args.out/"board.ipc", pads, design["pcb"]["vias"])
    layers = plots.parse_zip(args.out/"gerber.zip")
    gerber = plots.verify(layers, design, pads)
    printing = silk.check(layers["GTO"], layers["GTS"])
    if printing["violations"] or printing["openings"] != len(pads):
        raise ValueError(f"顶层丝印与开窗核对未通过：{printing}")
    for name, data in assembly(args.out, design).items():
        with (args.out/name).open("xb") as f:
            f.write(data)
        report["files"][name] = sha256(data).hexdigest()
    result = dict(status="PASS",scope="timer_export_checks",ipc_pads=ipc,gerber=gerber,silk=printing,
                  assembly_parts=len(design["parts"])-1,release="REVIEW",
                  review=["J1 为手焊焊盘，已从装配副表排除，原始锡膏层仍含 J1",
                          "未核实采购料号、丝印互距、钢网工艺及工厂能力"])
    builder.save(args.out/"verification.json",report | result)
    return result
