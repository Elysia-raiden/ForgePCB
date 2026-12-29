"""隔离的数值 worker。仅接受内置 RC/PULSE 结构，不接受 SPICE 指令或用户节点名。"""
import json
from hashlib import sha256
from pathlib import Path
import runpy
import sys

VERSION = "ngspice-rc-midpulse-v1"
MAX_PERIOD_US = 1_000_000
MAX_DURATION_US = 10_000_000
PERIOD_LIMIT = "rc_solver_period_out_of_range"
DURATION_LIMIT = "rc_solver_duration_out_of_range"
TIMING_LIMITS = frozenset((PERIOD_LIMIT, DURATION_LIMIT))


def timing_limit(period, cycles):
    """The two upper bounds for a typed, otherwise well-formed RC case."""
    if period > MAX_PERIOD_US:
        return PERIOD_LIMIT
    if period * cycles > MAX_DURATION_US:
        return DURATION_LIMIT
    return ""


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def deck(packet):
    if type(packet) is not dict or set(packet) != {"nodes", "parts", "probe", "initial", "period", "high",
                                                     "cycles", "step"}:
        raise ValueError("invalid circuit packet")
    n, probe, initial = (packet[k] for k in ("nodes", "probe", "initial"))
    period, high, cycles, step = (packet[k] for k in ("period", "high", "cycles", "step"))
    if (not _integer(n, 2, 64) or not _integer(probe, 1, n-1) or type(initial) is not list
            or len(initial) != n or initial[0] != 0 or not all(_integer(x, 0, 6000) for x in initial)
            or not _integer(period, 4, MAX_PERIOD_US) or not _integer(high, 1, period-1)
            or not _integer(cycles, 5, 100) or not _integer(step, 1, period//4)
            or timing_limit(period, cycles)):
        raise ValueError("invalid sampling or nodes")
    if type(packet["parts"]) is not list or not 1 <= len(packet["parts"]) <= 64:
        raise ValueError("invalid parts")
    node = lambda i: "0" if i == 0 else f"n{i}"
    result = ["ForgePCB reviewed synthetic RC mode"]
    # On-time excludes rise/fall. Split the remaining low interval on both
    # sides; the phase is part of VERSION, not inferred from board behavior.
    edge = min(0.1, (period-high)/4, high/10)
    delay = (period-high-2*edge)/2
    drive = 0
    for i, item in enumerate(packet["parts"]):
        if type(item) is not list or len(item) != 4:
            raise ValueError("invalid part")
        kind, p, q, value = item
        if (kind not in ("resistor", "capacitor", "source") or not _integer(p, 0, n-1)
                or not _integer(q, 0, n-1) or p == q or not _integer(value, 1, 10**9)):
            raise ValueError("unsupported element")
        a, b = node(p), node(q)
        if kind == "resistor":
            result.append(f"R{i} {a} {b} {value}")
        elif kind == "capacitor":
            result.append(f"C{i} {a} {b} {value}n")
        else:
            if q != 0 or not _integer(value, 1, 6000):
                raise ValueError("invalid drive reference or voltage")
            drive += 1
            result.append(f"V{i} {a} 0 PULSE(0 {value}m {delay:.12g}u {edge:.12g}u {edge:.12g}u {high}u {period}u)")
    if drive != 1:
        raise ValueError("requires one pulse source")
    result.extend(f".ic V({node(i)})={initial[i]}m" for i in range(1, n))
    result.extend((f".tran {step}u {period*cycles}u 0 {step}u", ".end"))
    return result, f"v({node(probe)})"


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate numeric packet field")
        result[key] = value
    return result


def main():
    library = Path(sys.argv[1]).resolve(strict=True)
    expected = sys.argv[2]
    if sha256(library.read_bytes()).hexdigest() != expected:
        raise ValueError("library identity changed")
    raw = sys.stdin.buffer.read(32769)
    if len(raw) > 32768:
        raise ValueError("oversize payload")
    lines, vector = deck(json.loads(raw, object_pairs_hook=_unique_object))
    transient = runpy.run_path(str(Path(__file__).with_name("_spice.py")))["transient"]
    result = transient(library, lines, {"voltage_v": vector.encode("ascii")})
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    main()
