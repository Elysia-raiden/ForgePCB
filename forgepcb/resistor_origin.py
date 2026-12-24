"""Match one logical resistance against two registered component records.

The trusted caller supplies a fresh binding independently of the task text, or
None if unavailable/withdrawn. This reader authenticates neither the caller nor
the export. A match is a location, not a check receipt or a feedback role.
"""
from dataclasses import asdict, dataclass
from fractions import Fraction
import json
import re

from . import configuration_query, nets
from .configuration_workflow import _path
from .project import canonical
from .source_checks import Source


@dataclass(frozen=True)
class ResistorBinding:
    pin: str
    project: str
    revision: str
    mode: str
    variant: str
    page: str
    tab: str
    board: str
    source: Source
    target: str  # part/<circuit>/<stable uid>
    model: str
    channel: str
    schematic_key: str
    board_key: str


def _matches(raw, ohms):
    if type(raw) is not str or type(ohms) is not int or ohms <= 0:
        return False
    match = re.fullmatch(r"([0-9]{1,9}(?:\.[0-9]{1,6})?) (Ω|kΩ)", raw)
    return bool(match) and Fraction(match[1]) * (1000 if match[2] == "kΩ" else 1) == ohms


def _read_pair(text):
    doc = json.loads(text, object_pairs_hook=nets.unique_object)
    return doc, {side: nets.parse(doc[side]) for side in ("sch", "pcb")}


def _locations(pair, binding, uid, part):
    """The component keys locate rows. Device identity comes from Unique ID."""
    doc, devices = pair
    scope = dict(project=binding.project, cut=binding.source.revision, mode=binding.mode,
                 variant=binding.variant, page=binding.page, tab=binding.tab, board=binding.board)
    if doc["scope"] != scope:
        return None
    rows = {}
    keys = (("sch", binding.schematic_key), ("pcb", binding.board_key))
    for side, key in keys:
        table = doc[side]
        if table["projectId"] != binding.project or table["components"][key]["props"]["Unique ID"] != uid:
            return None
        rows[side] = devices[side][uid]
    dev = rows["sch"]
    if canonical(asdict(dev)) != canonical(asdict(rows["pcb"])):
        return None
    if (dev.attrs["Manufacturer Part"] != binding.model or dev.attrs["Device"] != binding.model
            or dev.attrs["Channel ID"] != binding.channel or dev.pins != dict(part["pins"])
            or not _matches(dev.attrs["Value"], part["value"])):
        return None
    return {side: _path(side, "components", key, "props", "Value") for side, key in keys}


def locate(state, target, binding):
    """Consume the usual query in the same recovery; leave its gaps intact."""
    return _locate(state, target, binding, {})


def _locate(state, target, binding, pairs):
    # A per-read scratch space, never shared across Workspace recoveries.
    unknown = {"status": "UNKNOWN", "reason": "resistor_origin_unverified"}
    if type(binding) is not ResistorBinding or type(binding.source) is not Source:
        return unknown
    if any(type(v) is not str or not v or v.strip() != v
           for k, v in vars(binding).items() if k != "source"):
        return unknown
    if type(target) is not str or binding.target != target or binding.pin != state["pin"]:
        return unknown
    keys = target.split("/")
    if len(keys) != 3 or keys[0] != "part" or not all(keys):
        return unknown
    _, circuit, uid = keys
    report = configuration_query.query(state, target=target)
    if (report["status"] != "OK" or report["project_id"] != binding.project
            or report["revision"] != binding.revision or report["mode"] != binding.mode):
        return unknown
    logical = state["inputs"]["logical"]
    parent = next((c for c in logical.circuits if c.id == circuit), None)
    if (not parent or not parent.complete or parent.source != binding.source
            or parent.locator != "/sch/components"):
        return unknown
    part = report["rows"][target]["value"]
    model = report["rows"].get("model/" + binding.model, {}).get("value")
    if (part["id"] != uid or part["model"] != binding.model or part["unit"] != "ohm"
            or not model or model["kind"] != "resistor" or model["state"] != "reviewed"
            or binding.mode not in model["modes"]
            or set(model["terminals"]) != dict(part["pins"]).keys()
            or not model["minimum"] <= part["value"] <= model["maximum"]):
        return unknown
    try:
        if parent.source not in pairs:
            pairs[parent.source] = _read_pair(dict(state["task"].sources)[parent.source])
        pointers = _locations(pairs[parent.source], binding, uid, part)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return unknown
    if not pointers:
        return unknown
    return dict(status="LOCATED", scope="registered_resistor_value_only", target=target,
                pin=binding.pin, source=asdict(parent.source), pointers=pointers,
                value=part["value"], unit="ohm")
