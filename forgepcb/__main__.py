"""工程核验入口。详细文件留在本地，默认只返回分组摘要。"""
import argparse
import csv
import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter

from . import nets, placement
from .probe import run


def snapshot(root, dest=None):
    result = {}
    for f in root.rglob("*"):
        if f.is_symlink() or getattr(f, "is_junction", lambda: False)():
            raise ValueError("工程副本不接受链接")
        if not f.is_file() or f.suffix.lower() not in {".eprj3", ".esch2", ".epcb2", ".ecfg", ".evar"}:
            continue
        relative = f.relative_to(root)
        content = f.read_bytes()
        result[relative] = hashlib.sha256(content).digest()
        if dest:
            target = dest / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    if sum(f.suffix == ".eprj3" for f in result) != 1:
        raise ValueError("工程中存在多个入口")
    return result


def export(args):
    root = args.project.resolve(strict=True)
    if len(list(root.glob("*.eprj3"))) != 1:
        raise ValueError("必须提供含唯一 .eprj3 入口的工程目录")
    if args.out.exists() or args.out.resolve().is_relative_to(root):
        raise ValueError("输出需为工程目录外的新文件")
    adapter = [args.node, str(args.scripts.resolve(strict=True) / "eda.js")]
    doctor = json.loads(run([*adapter, "doctor"]))
    if not doctor["ok"] or not doctor["value"]["ok"]:
        raise RuntimeError("客户端未就绪")
    js = Path(__file__).with_name("export-nets.js").resolve()
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "project"
        source = snapshot(root, copy)
        payload = run([*adapter, "run", "--dir", str(copy), "--file", str(js), "--timeout", "150000"])
        if source != snapshot(root):
            raise ValueError("导出期间原工程已变化，拒绝混用快照")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as f:
        f.write(payload)
    return nets.check(*nets.load(args.out), args.limit)


def execute(args):
    if args.command == "export":
        return export(args)
    if args.command == "positions":
        left, right = args.nets or (None, None)
        return placement.compare(placement.read(args.source, left), placement.read(args.target, right),
                                 limit=args.limit, offset=args.offset, by_uid=bool(args.nets))
    sch, pcb = nets.load(args.source)
    if args.command == "check":
        return nets.check(sch, pcb, args.limit)
    if args.command == "diff":
        after, after_pcb = nets.load(args.target)
        report = nets.compare(sch, after, args.limit)
        report["cross_checks"] = [nets.check(a, b, 0)["connectivity"]
                                  for a, b in ((sch, pcb), (after, after_pcb))]
        return report
    items = sorted((part.ref, pin) for part in sch.values()
                   for pin, net in part.pins.items() if net == args.net)
    if not items:
        raise ValueError("未找到指定网络")
    return {"net": args.net, "count": len(items), "offset": args.offset,
            "endpoints": items[args.offset:args.offset + args.limit]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, label in [("export", "导出原理图和 PCB 原生网表并核对"),
                        ("check", "核验双网表"), ("diff", "按稳定身份比较两版原理图连接"),
                        ("positions", "对照两版原生贴装坐标表"),
                        ("inspect", "分页查询原理图网络端点")]:
        p = commands.add_parser(name, help=label)
        p.add_argument("--measure", action="store_true", help="在标准错误单独输出耗时和字节数")
        p.add_argument("--limit", type=int, default=5, help="每类最多展示的条数")
        if name == "export":
            p.add_argument("project", type=Path)
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--scripts", type=Path, required=True)
            p.add_argument("--node", default="node")
        else:
            p.add_argument("source", type=Path)
        if name in ("diff", "positions"):
            p.add_argument("target", type=Path)
        if name == "positions":
            p.add_argument("--nets", type=Path, nargs=2, help="两版对应双网表，按稳定 ID 比较")
        if name == "inspect":
            p.add_argument("--net", required=True)
        if name in ("inspect", "positions"):
            p.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if args.limit < 1 or getattr(args, "offset", 0) < 0 or getattr(args, "net", "x").strip() == "":
        parser.error("limit 必须为正，offset 不能为负，网络名不能为空")
    started = perf_counter()
    try:
        inputs = [getattr(args, k, None) for k in ("source", "target")] + (getattr(args, "nets", None) or [])
        size = sum(p.stat().st_size for p in inputs if p) if args.measure and args.command != "export" else None
        data = execute(args)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, csv.Error, subprocess.TimeoutExpired) as exc:
        data = {"status": "ERROR", "reason": str(exc)}
        size = None
        code = 2
    else:
        code = int(data.get("connectivity") == "FAIL" or "FAIL" in data.get("cross_checks", []))
    line = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    print(line)
    if args.measure:
        print(json.dumps({"command": args.command, "exit": code, "input_file_bytes": size,
                          "json_utf8_bytes": len(line.encode("utf-8")),
                          "elapsed_ms": round((perf_counter() - started) * 1000, 3)}), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
