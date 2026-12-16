"""在全新目录执行 M0 硬件工程探针，不覆盖已有项目。"""
import argparse
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile

from .constraints import Bound, intersect


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def run(command, cwd=None):
    proc = subprocess.run(command, cwd=cwd, capture_output=True, timeout=180,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if proc.returncode:
        message = (proc.stderr or proc.stdout).decode("utf-8", errors="replace")
        raise RuntimeError(f"子进程退出码 {proc.returncode}：{message[-600:]}")
    return proc.stdout.decode("utf-8-sig")


def verify_rc(wave, tau):
    times, volts = wave["time_s"], wave["voltage_v"]
    if not math.isfinite(tau) or tau <= 0:
        raise ValueError("时间常数必须为有限正数")
    if len(times) != len(volts) or len(times) < 100:
        raise ValueError("瞬态采样数量不足或不匹配")
    if not all(math.isfinite(x) for seq in (times, volts) for x in seq):
        raise ValueError("波形含无效样本")
    if not 0 <= times[0] <= tau / 20 or times[-1] < 4.999 * tau:
        raise ValueError("未覆盖 0–5τ")
    if any(not 0 < b-a <= tau/20 for a, b in zip(times, times[1:])):
        raise ValueError("时间序列非递增或采样间隔过大")
    err = max(abs(v - math.exp(-t / tau)) for t, v in zip(times, volts))
    return {"status": "PASS" if err <= 0.0001 else "FAIL",
            "samples": len(times), "max_error_v": err, "tau_s": tau,
            "notices": wave.get("notices", [])}


def spice(library, out):
    # 让共享库只在独立子进程运行。使用空工作目录，不从工程目录加载启动文件。
    worker = Path(__file__).with_name("_spice.py").resolve()
    with tempfile.TemporaryDirectory() as scratch:
        raw = run([sys.executable, "-I", str(worker), str(library.resolve(strict=True)),
                   "10000", "1e-7"], cwd=scratch)
    (out / "wave.json").write_text(raw, encoding="utf-8")
    return verify_rc(json.loads(raw), 0.001)


def editor(scripts, node, out):
    design = Path("examples/rc/design.json").resolve(strict=True)
    board = out / "project"
    report = out / "build.json"
    netlist = out / "readback.json"
    build = [node, str(scripts / "build.js"), "--design", str(design), "--dir", str(board)]
    run([*build, "--plan"])
    run([*build, "--report", str(report), "--quiet"])
    data = read(report)
    if not data["netcheck"]["match"] or data["erc"]["errors"] or data["drc"]["errors"]:
        raise ValueError("本地网表、ERC 或 DRC 未通过")
    if data["drc"]["mode"] != "routed" or not data["drc"]["counts"]["tracks"]:
        raise ValueError("没有已布线的 PCB")
    adapter = [node, str(scripts / "eda.js")]
    doctor = json.loads(run([*adapter, "doctor"]))
    if not doctor["ok"] or not doctor["value"]["ok"]:
        raise RuntimeError("嘉立创版本或连接检查失败")
    run([*adapter, "netlist", "--dir", str(board), "--out", str(netlist)])
    raw = read(netlist)
    pins = {"1": "SENSE", "2": "GND"}
    actual = {p["ref"]: p["pins"] for p in raw["parts"]}
    ok = len(raw["parts"]) == 2 and actual == {"C1": pins, "R1": pins}
    return {"status": "PASS" if ok else "FAIL", "schematic": raw["stats"],
            "editor_version": doctor["value"]["version"], "local_pcb": data["drc"]["counts"],
            "warnings": [w["id"] for w in data["erc"]["warnings"]] +
                        [w["code"] for w in data["drc"]["findings"] if w["level"] == "warn"]}


def conflict():
    rule = intersect([Bound("示例工艺", "0.12", "mm"), Bound("载流", "80", "um")],
                     [Bound("扇出空间", "4", "mil")])
    return {"status": "PASS" if rule["status"] == "FAIL" else "FAIL",
            "expected": "FAIL", "width": rule}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="不存在的新输出目录")
    parser.add_argument("--ngspice", type=Path, help="可信的 ngspice 共享库文件")
    parser.add_argument("--scripts", type=Path, help="easyeda-eprj3 的 scripts 目录")
    parser.add_argument("--node", default="node")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists():
        parser.error("输出目录已存在，拒绝覆盖")
    out.mkdir(parents=True)
    results = {"conflict": conflict()}
    for name, configured, action in [
        ("rc", args.ngspice, lambda: spice(args.ngspice, out)),
        ("eda", args.scripts, lambda: editor(args.scripts.resolve(), args.node, out)),
    ]:
        if configured is None:
            results[name] = {"status": "UNKNOWN", "reason": "未指定工具"}
            continue
        try:
            results[name] = action()
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
            results[name] = {"status": "ERROR", "reason": str(exc)}
    summary = json.dumps(results, ensure_ascii=False, indent=2)
    (out / "summary.json").write_text(summary + "\n", encoding="utf-8")
    print(summary)
    return 0 if all(v["status"] == "PASS" for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
