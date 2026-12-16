"""单次运行共享库；只构造内置数值参数化电路，不接受外部 SPICE 指令。"""
import ctypes as c
import json
import math
import os
from pathlib import Path
import sys


class Vector(c.Structure):
    _fields_ = [
        ("name", c.c_char_p), ("type", c.c_int), ("flags", c.c_short),
        ("real", c.POINTER(c.c_double)), ("complex", c.c_void_p), ("size", c.c_int),
    ]


def transient(path: Path, lines, outputs):
    if os.name == "nt":
        dll_dir = os.add_dll_directory(str(path.parent))  # 保持到调用结束
    lib = c.CDLL(str(path))
    errors, notices = [], []

    @c.CFUNCTYPE(c.c_int, c.c_char_p, c.c_int, c.c_void_p)
    def output(line, _id, _data):
        if b"ngspice-" in line.lower() or b"warning" in line.lower():
            notices.append(line.decode(errors="replace")[:240])
        if b"error" in line.lower() or b"aborted" in line.lower():
            errors.append(line.decode(errors="replace")[:240])
        return 0

    @c.CFUNCTYPE(c.c_int, c.c_int, c.c_bool, c.c_bool, c.c_int, c.c_void_p)
    def exit_callback(code, *_):
        errors.append(f"ngspice 中止: {code}")
        return 0

    # 部分 ngspice-46 构建在 Init 前调用 nospinit 会异常退出。
    lib.ngSpice_Init.argtypes = [c.c_void_p] * 7
    lib.ngSpice_Circ.argtypes = [c.POINTER(c.c_char_p)]
    lib.ngSpice_Command.argtypes = [c.c_char_p]
    lib.ngGet_Vec_Info.argtypes = [c.c_char_p]
    lib.ngGet_Vec_Info.restype = c.POINTER(Vector)
    if lib.ngSpice_Init(output, None, exit_callback, None, None, None, None):
        raise RuntimeError("ngspice 初始化失败")
    deck = (c.c_char_p * (len(lines) + 1))(*(line.encode() for line in lines), None)
    if lib.ngSpice_Circ(deck) or errors or lib.ngSpice_Command(b"run") or errors:
        raise RuntimeError(errors or "瞬态计算失败")

    def vector(name):
        ptr = lib.ngGet_Vec_Info(name)
        if not ptr or not ptr.contents.real or not 1 <= ptr.contents.size <= 100000:
            raise ValueError("无有效波形：" + name.decode())
        return ptr.contents.real[:ptr.contents.size]

    return {"time_s": vector(b"time"), **{k: vector(v) for k, v in outputs.items()},
            "notices": notices, "deck": lines}


def discharge(path, ohm, farad):
    tau = ohm * farad
    lines = [
        "ForgePCB RC discharge", f"R1 sense 0 {ohm:.15e}",
        f"C1 sense 0 {farad:.15e} ic=1", f".tran {tau/100:.15e} {5*tau:.15e} uic", ".end",
    ]
    return transient(path, lines, {"voltage_v": b"v(sense)"})


def timer_deck(vdd, hz, ra, rb, ct, ctrl, bypass, bulk, low, high, ron, roff):
    params = (vdd, hz, ra, rb, ct, ctrl, bypass, bulk, low, high, ron, roff)
    if not all(type(x) in (int, float) and math.isfinite(x) and x > 0 for x in params):
        raise ValueError("电路参数非法")
    if not (low < high < 1 and ron < roff):
        raise ValueError("迟滞或开关参数非法")
    # 仅适用于 RESET 接 VDD、TRIG 和 THRES 短接的无稳态接法。
    # 同一迟滞状态分别控制放电与观测输出；无理想周期激励。
    mid, half = vdd*(low+high)/2, vdd*(high-low)/2
    return [
        "ForgePCB astable 555 nominal timing",
        f"Vpower vcc 0 {vdd:.15e}",
        f"R1 vcc dis {ra:.15e}", f"R2 dis timing {rb:.15e}",
        f"C1 timing 0 {ct:.15e} ic=0", f"C2 ctrl 0 {ctrl:.15e}",
        f"C3 vcc 0 {bypass:.15e}", f"C4 vcc 0 {bulk:.15e}",
        f"Vcontrol ctrl 0 {high*vdd:.15e}",
        f".model latch sw(ron={ron:.15e} roff={roff:.15e} vt={mid:.15e} vh={half:.15e})",
        "Sdis dis 0 timing 0 latch off", "Sout out 0 timing 0 latch off",
        "Robserve vcc out 100k",
        f".tran {1/(hz*1000):.15e} {10/hz:.15e} 0 {1/(hz*1000):.15e} uic", ".end",
    ]


if __name__ == "__main__":
    library = Path(sys.argv[1]).resolve(strict=True)
    if sys.argv[2] == "timer":
        result = transient(library, timer_deck(*map(float, sys.argv[3:])),
                           {"voltage_v": b"v(out)", "timing_v": b"v(timing)"})
    else:
        result = discharge(library, *map(float, sys.argv[2:]))
    print(json.dumps(result, allow_nan=False))
