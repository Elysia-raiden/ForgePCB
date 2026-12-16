"""独立测频与定时器仿真任务。"""
from hashlib import sha256
import json
import math
from pathlib import Path
import sys
import tempfile

from . import corners, timer
from .nets import unique_object
from .probe import run


def measure(wave, hz, vdd):
    times, out, cap = (wave[k] for k in ("time_s", "voltage_v", "timing_v"))
    if not len(times) == len(out) == len(cap) or len(times) < 2:
        raise ValueError("波形列缺失或长度不符")
    if not all(math.isfinite(x) for series in (times, out, cap) for x in series):
        raise ValueError("波形含非有限值")
    if times[0] < 0 or times[0] > .01/hz or times[-1] < 9.99/hz:
        raise ValueError("仿真时间覆盖不足")
    rising, falling = [], []
    for i, (a, b) in enumerate(zip(out, out[1:])):
        step = times[i+1]-times[i]
        if not 0 < step <= .01/hz:
            raise ValueError("采样间断或时间倒序")
        if (a < vdd/2) != (b < vdd/2):
            crossing = times[i] + step * (vdd/2-a)/(b-a)
            (rising if b > a else falling).append(crossing)
    if len(rising) < 7:
        raise ValueError("去掉启动段后不足五个完整周期")
    periods, duty = [], []
    for start, end in zip(rising[-6:-1], rising[-5:]):
        mid = [t for t in falling if start < t < end]
        if len(mid) != 1:
            raise ValueError("周期内下降沿异常")
        periods.append(end-start)
        duty.append((mid[0]-start)/(end-start))
    # 防止先振荡随后停振的记录只靠历史五周期通过。
    observed = 5 / sum(periods)
    error = abs(observed/hz - 1)
    stable = max(periods)/min(periods) <= 1.02 and times[-1]-rising[-1] <= 1.05*max(periods)
    tail = next(i for i, t in enumerate(times) if t >= rising[-6])
    levels = min(out[tail:]) < .2*vdd and max(out[tail:]) > .8*vdd
    timing = min(cap[tail:]) < .40*vdd and max(cap[tail:]) > .60*vdd
    passed = error <= .10 and stable and levels and timing
    return {"status": "PASS" if passed else "FAIL", "frequency_hz": observed, "error_fraction": error,
            "periods_s": periods, "duty_high": duty, "stable": stable, "output_swing": levels,
            "timing_swing": timing, "samples": len(times)}


def simulate(circuit, model, library, out):
    parts = circuit["parts"]
    timer.verify_pins({r: p["pins"] for r, p in parts.items()})
    if parts["U1"]["value"] != "TLC555CD":
        raise ValueError("当前模型不支持该定时器")
    if model is None or not model.is_file():
        return {"status": "UNKNOWN", "reason": "未提供定时器模型"}
    if library is None or not library.is_file():
        return {"status": "UNKNOWN", "reason": "未找到 ngspice 共享库"}
    content = model.read_bytes()
    m = json.loads(content, object_pairs_hook=unique_object)
    if m["type"] != "tlc555-astable-switch-v1":
        raise ValueError("不支持的模型类型")
    spec = timer.Spec(**circuit["requirements"])
    values = []
    for ref in ("R1", "R2", "C1", "C2", "C3", "C4"):
        unit = "R" if ref.startswith("R") else "nF"
        text = parts[ref]["value"]
        if not text.endswith(unit):
            raise ValueError(f"{ref} 的单位错误")
        values.append(float(text[:-len(unit)]) * (1 if unit == "R" else 1e-9))
    params = [spec.supply_v, spec.frequency_hz, *values, m["threshold_low_ratio"],
              m["threshold_high_ratio"], m["discharge_on_ohm"], m["discharge_off_ohm"]]
    if not all(type(x) in (int, float) and math.isfinite(x) and x > 0 for x in params):
        raise ValueError("模型或器件参数不是有效的正数")
    worker = Path(__file__).with_name("_spice.py").resolve()
    with tempfile.TemporaryDirectory() as tmp:
        payload = run([sys.executable, "-I", str(worker), str(library.resolve()), "timer",
                       *map(str, params)], cwd=tmp)
    wave = json.loads(payload)
    (out / "nominal.cir").write_text("\n".join(wave.pop("deck")) + "\n", encoding="ascii")
    (out / "wave.json").write_text(json.dumps(wave, allow_nan=False), encoding="utf-8")
    return measure(wave, spec.frequency_hz, spec.supply_v) | {
        "model": m["type"], "model_sha256": sha256(content).hexdigest(), "notices": wave["notices"]}


def build(args):
    spec = timer.Spec.read(args.source)
    circuit = timer.design(spec)
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out / "circuit.json").write_text(json.dumps(circuit, ensure_ascii=False, indent=2) + "\n",
                                            encoding="utf-8")
    report = simulate(circuit, args.model, args.ngspice, args.out)
    report.update(target_hz=spec.frequency_hz, nominal_hz=circuit["nominal_hz"])
    (args.out / "simulation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf-8")
    if args.tolerance and report["status"] == "PASS":
        summary = corners.run(args,circuit,report,simulate)
        return dict(status=summary["status"], nominal_status=report["status"],
                    frequency_hz=report["frequency_hz"], corners=summary)
    return report
