"""单次运行共享库；只构造数值参数化的 RC 电路，不接受外部 SPICE 指令。"""
import ctypes as c
import json
import os
from pathlib import Path
import sys


class Vector(c.Structure):
    _fields_ = [
        ("name", c.c_char_p), ("type", c.c_int), ("flags", c.c_short),
        ("real", c.POINTER(c.c_double)), ("complex", c.c_void_p), ("size", c.c_int),
    ]


def discharge(path: Path, ohm: float, farad: float):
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
    tau = ohm * farad
    lines = [
        "ForgePCB RC discharge", f"R1 sense 0 {ohm:.15e}",
        f"C1 sense 0 {farad:.15e} ic=1", f".tran {tau/100:.15e} {5*tau:.15e} uic", ".end",
    ]
    deck = (c.c_char_p * (len(lines) + 1))(*(line.encode() for line in lines), None)
    if lib.ngSpice_Circ(deck) or errors or lib.ngSpice_Command(b"run") or errors:
        raise RuntimeError(errors or "瞬态计算失败")

    def vector(name):
        ptr = lib.ngGet_Vec_Info(name)
        if not ptr or not ptr.contents.real or not 1 <= ptr.contents.size <= 100000:
            raise ValueError("无有效波形：" + name.decode())
        return ptr.contents.real[:ptr.contents.size]

    return {"time_s": vector(b"time"), "voltage_v": vector(b"v(sense)"), "notices": notices}


if __name__ == "__main__":
    result = discharge(Path(sys.argv[1]).resolve(strict=True), *map(float, sys.argv[2:]))
    print(json.dumps(result, allow_nan=False))
