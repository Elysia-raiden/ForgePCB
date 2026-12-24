"""Locate a declared, closed feedback subnetwork, not arbitrary divider pairs.

The host supplies a fresh trusted binding (None on withdrawal). The scope is
exactly two logical resistors plus the declared controller and load in the
same registered pair. No model, goal or execution authority is inferred.
"""
from dataclasses import asdict, dataclass

from . import resistor_origin
from .project import canonical
from .resistor_origin import ResistorBinding


@dataclass(frozen=True)
class DeviceBinding:
    uid: str
    model: str
    channel: str


@dataclass(frozen=True)
class FeedbackBinding:
    resistors: tuple[ResistorBinding, ResistorBinding]  # Unordered.
    controller: DeviceBinding
    load: DeviceBinding
    output_pin: str
    sense_pin: str
    reference_pin: str
    load_pin: str
    return_pin: str
    rail: str
    reference: str


def _names(*fields):
    return all(type(x) is str and x and x.strip() == x for x in fields)


def _device(row, expected):
    return (row.attrs["Device"] == row.attrs["Manufacturer Part"] == expected.model
            and row.attrs["Channel ID"] == expected.channel)


def _members(devices, binding, uids):
    ctrl, load = binding.controller, binding.load
    if not all(type(dev) is DeviceBinding and _names(dev.uid, dev.model, dev.channel)
               for dev in (ctrl, load)):
        return False
    expected = {ctrl.uid, load.uid, *uids}
    sch, pcb = devices["sch"], devices["pcb"]
    if len(expected) != 4 or sch.keys() != expected or pcb.keys() != expected:
        return False
    if not all(canonical(asdict(row)) == canonical(asdict(pcb[uid]))
               and row.attrs["Add into BOM"] == "yes" for uid, row in sch.items()):
        return False
    return _device(sch[ctrl.uid], ctrl) and _device(sch[load.uid], load)


def _trace(binding, sch, locations):
    b = binding
    ctrl = sch[b.controller.uid].pins
    load = sch[b.load.uid].pins
    sense = ctrl.get(b.sense_pin)
    if not _names(b.output_pin, b.sense_pin, b.reference_pin, b.load_pin, b.return_pin,
                  b.rail, b.reference, sense):
        return None
    if len({b.rail, b.reference, sense}) != 3 or len(ctrl) != 3 or len(load) != 2:
        return None
    if (ctrl != {b.output_pin: b.rail, b.sense_pin: sense, b.reference_pin: b.reference}
            or load != {b.load_pin: b.rail, b.return_pin: b.reference}):
        return None
    # With exactly these four members and pin sets, no third sense branch
    # can be hidden behind the two value locations.
    roles = {frozenset((b.rail, sense)): "upper", frozenset((b.reference, sense)): "lower"}
    arms = {}
    for uid, location in locations.items():
        pins = sch[uid].pins
        role = roles.get(frozenset(pins.values()))
        if len(pins) != 2 or role is None or role in arms:
            return None
        sample = next(k for k, net in pins.items() if net == sense)
        arms[role] = dict(target=location["target"], sense_pin=sample, ohm=location["value"],
                          pointers=location["pointers"])
    return dict(rail=b.rail, reference=b.reference, sense=sense, arms=arms,
                controller=dict(uid=b.controller.uid, output=b.output_pin, sense=b.sense_pin,
                                reference=b.reference_pin),
                load=dict(uid=b.load.uid, supply=b.load_pin, return_pin=b.return_pin))


def identify(state, binding):
    return _identify(state, binding, {})


def _identify(state, binding, pairs):
    """Keep parsed originals within this recovery for an optional nominal check."""
    unknown = dict(status="UNKNOWN", reason="feedback_topology_unverified")
    if type(binding) is not FeedbackBinding:
        return unknown
    rows = binding.resistors
    if (type(rows) is not tuple or len(rows) != 2
            or any(type(row) is not ResistorBinding for row in rows)):
        return unknown
    locations, circuits = {}, set()
    for row in rows:
        found = resistor_origin._locate(state, row.target, row, pairs)
        if found["status"] != "LOCATED":
            return unknown
        _, circuit_id, uid = row.target.split("/")
        circuits.add(circuit_id)
        locations[uid] = found
    if len(pairs) != 1 or len(locations) != 2 or len(circuits) != 1:
        return unknown
    logical = state["inputs"]["logical"]
    circuit = next(c for c in logical.circuits if c.id in circuits)
    if circuit.reference != binding.reference or {p.id for p in circuit.parts} != locations.keys():
        return unknown
    first = rows[0]
    _, devices = pairs[first.source]
    if not _members(devices, binding, locations):
        return unknown
    trace = _trace(binding, devices["sch"], locations)
    if not trace:
        return unknown
    return dict(status="IDENTIFIED", scope="registered_feedback_topology_only", pin=state["pin"],
                revision=first.revision, mode=first.mode, source=asdict(first.source), **trace)
