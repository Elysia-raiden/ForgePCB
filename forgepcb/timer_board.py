"""通过标称测频后，布局、布线并复验定时器候选工程。"""
from . import builder, emit, grid, labels, layout, nets, timer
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


def emission(circuit):
    """样例固定各器件的原生身份和通道；频率仅作为标题内容。"""
    page = emit.Page(1, (
        emit.Binding("U1", "gge2", "$1I2"), emit.Binding("J1", "gge3", "$1I3"),
        emit.Binding("R1", "gge4", "$1I4"), emit.Binding("R2", "gge5", "$1I5"),
        emit.Binding("C1", "gge6", "$1I6"), emit.Binding("C2", "gge7", "$1I7"),
        emit.Binding("C3", "gge8", "$1I8"), emit.Binding("C4", "gge9", "$1I9"),
    ))
    frequency = circuit["requirements"]["frequency_hz"]
    return emit.Plan((page,), {}, lambda doc, props, sheet: labels.schematic(doc, props, frequency),
                     labels.silk)


def build(args, simulation, export):
    circuit = read(args.out/"circuit.json")
    report = builder.build(args, export, circuit, layout.prepare(circuit), WIDTHS, grid.Rules(),
                           lambda design,g: layout.schematic(design["parts"],g), verify_parts,
                           emit_plan=emission(circuit))
    report.update(status="PASS", scope="timer_candidate", manufacturing="UNKNOWN",
                  frequency_hz=simulation["frequency_hz"])
    report["corners"] = simulation.get("corners", {"status":"NOT_REQUESTED"})
    builder.save(args.out/"board.json", report)
    return {k: report[k] for k in ("status", "scope", "frequency_hz", "netlist", "saved",
                                   "geometry", "native", "ground_fills", "manufacturing", "corners")}
