"""工程核验入口。详细文件留在本地，默认只返回分组摘要。"""
import argparse
import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from . import nets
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
                        ("inspect", "分页查询原理图网络端点")]:
        p = commands.add_parser(name, help=label)
        p.add_argument("--limit", type=int, default=5, help="每类最多展示的条数")
        if name == "export":
            p.add_argument("project", type=Path)
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--scripts", type=Path, required=True)
            p.add_argument("--node", default="node")
        else:
            p.add_argument("source", type=Path)
        if name == "diff":
            p.add_argument("target", type=Path)
        if name == "inspect":
            p.add_argument("--net", required=True)
            p.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if args.limit < 1 or getattr(args, "offset", 0) < 0 or getattr(args, "net", "x").strip() == "":
        parser.error("limit 必须为正，offset 不能为负，网络名不能为空")
    try:
        data = execute(args)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"status": "ERROR", "reason": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    return int(data.get("connectivity") == "FAIL" or "FAIL" in data.get("cross_checks", []))


if __name__ == "__main__":
    sys.exit(main())
