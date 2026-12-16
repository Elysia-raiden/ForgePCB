"""为 555 定时链枚举独立的阻容极限组合，逐组保留实际波形和判据。"""
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
import math
import subprocess

from .nets import unique_object


UNITS = {"R1": "R", "R2": "R", "C1": "nF"}


def variants(circuit, limits):
    if not isinstance(limits,dict) or limits.keys() != UNITS.keys() or any(
            type(v) not in (int,float) or not math.isfinite(v) or not 0 < v <= .25
            for v in limits.values()):
        raise ValueError("定时容差应为 R1、R2、C1 各自的正比例，最大 0.25")
    for signs in product((-1,1), repeat=3):
        case = deepcopy(circuit)
        for (ref,unit),sign in zip(UNITS.items(), signs):
            part = case["parts"][ref]
            if not part["value"].endswith(unit):
                raise ValueError(f"{ref} 单位错误")
            nominal = float(part["value"][:-len(unit)])
            part["value"] = f"{nominal*(1+sign*limits[ref]):.15g}{unit}"
        yield "".join("H" if i>0 else "L" for i in signs), case


def run(args, circuit, nominal, simulate):
    data = args.tolerance.read_bytes()
    limits = json.loads(data,object_pairs_hook=unique_object)
    results = []
    for name, case in variants(circuit,limits):
        folder = args.out/"corners"/name
        folder.mkdir(parents=True)
        try:
            result = simulate(case,args.model,args.ngspice,folder)
            if result.get("model_sha256") != nominal["model_sha256"]:
                result = {"status":"UNKNOWN","reason":"角点与标称运行的模型不一致"}
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            result = {"status":"UNKNOWN","reason":str(exc)}
        result.update(case=name,values={ref:case["parts"][ref]["value"] for ref in UNITS})
        results.append(result)
    failed = [r["case"] for r in results if r["status"] == "FAIL"]
    unknown = [r["case"] for r in results if r["status"] not in ("PASS","FAIL")]
    measured = [r for r in results if "frequency_hz" in r]
    summary = {"status":"FAIL" if failed else "UNKNOWN" if unknown else "PASS",
               "cases":len(results), "failed":failed, "unknown":unknown,
               "tolerance":limits, "input_sha256":sha256(data).hexdigest()}
    if measured:
        frequencies = [r["frequency_hz"] for r in measured]
        worst = max(measured,key=lambda r:r["error_fraction"])
        summary.update(range_hz=[min(frequencies),max(frequencies)], worst_case=worst["case"],
                       max_error_fraction=worst["error_fraction"])
    (args.out/"corners.json").write_text(json.dumps(summary | {"results": results},
                                                   ensure_ascii=False, indent=2, allow_nan=False)+"\n",
                                         encoding="utf-8")
    return summary
