"""通过标称测频后，布局、布线并复验定时器候选工程。"""
from . import builder, grid, layout, nets, timer
from .probe import read


WIDTHS = {"CTRL": 10, "DIS": 10, "TIME": 10, "OUT": 10, "VCC": 12, "GND": 12}


def verify_parts(sch, pcb, parts):
    result = nets.check(sch, pcb, 3)
    if result["connectivity"] != "PASS" or result["properties"] != "MATCH":
        raise ValueError("客户端双网表连接或属性不一致")
    for side in (sch, pcb):
        timer.verify_pins({p.ref: p.pins for p in side.values()})
        for p in side.values():
            if p.attrs["Value"] != parts[p.ref]["value"]:
                raise ValueError(f"{p.ref} 读回值不符")
            for key in ("Device", "Footprint"):
                nets.required(p.attrs, key)
    return result["before"]


def build(args, simulation, export):
    circuit = read(args.out/"circuit.json")
    report = builder.build(args, export, circuit, layout.prepare(circuit), WIDTHS, grid.Rules(),
                           lambda design,g: layout.schematic(design["parts"],g), verify_parts)
    report.update(status="PASS", scope="timer_candidate", manufacturing="UNKNOWN",
                  frequency_hz=simulation["frequency_hz"])
    report["corners"] = simulation.get("corners", {"status":"NOT_REQUESTED"})
    builder.save(args.out/"board.json", report)
    return {k: report[k] for k in ("status", "scope", "frequency_hz", "netlist", "saved",
                                   "geometry", "native", "ground_fills", "manufacturing", "corners")}
