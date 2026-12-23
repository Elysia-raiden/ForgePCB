"""Literal comparison of an owner-retained client pair. No saved-library selection."""

from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re

from . import native_files as nf, nets, saved_symbol_pins


@dataclass(frozen=True)
class Scope:
    """The holder attests the session, document roles and cut, not the JSON caller.

    JLCEDA netlists carry a project ID but no page or board binding. Hashes
    are ordered schematic then PCB, and do not by themselves confer authority.
    """
    observation_id: str
    fingerprint: str
    document: str
    page: str
    project_id: str
    hashes: tuple[str, str]

    def __post_init__(self):
        if (not all(nf._label(k) for k in (self.observation_id, self.document, self.page, self.project_id))
                or self.document == self.page or type(self.hashes) is not tuple or len(self.hashes) != 2
                or any(type(h) is not str or not re.fullmatch("[0-9a-f]{64}", h)
                       for h in (self.fingerprint, *self.hashes)) or self.hashes[0] == self.hashes[1]):
            raise ValueError("需要同次观察、页、板和分别留存的双表摘要")


def matches_documents(scope, entry_name, entry_bytes, documents):
    """Require unambiguous primary documents, not unique embedded libraries."""
    try:
        entry = nf.NativeFile(entry_name, "ENTRY", None, sha256(entry_bytes).hexdigest(), entry_bytes)
        _, declared = nf._profile(entry)
        if declared != {("PCB", scope.document), ("SCHEMATIC", scope.page)}:
            return False
        primary = {scope.document: "PCB", scope.page: "SCH_PAGE"}
        for kind, ident, *_ in saved_symbol_pins._sections(documents, primary):
            if ident in primary and kind != primary[ident]:
                return False
        return True
    except nf._ERRORS:
        return False


def _invalid(_):
    raise ValueError("非有限值")


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("非有限值")
    return value


def _read(raw, project):
    data = json.loads(raw, object_pairs_hook=nets.unique_object, parse_constant=_invalid, parse_float=_finite)
    if data["projectId"] != project:
        raise ValueError("运行项目不一致")
    parts = nets.parse(data)
    props = {row["props"]["Unique ID"]: row["props"] for row in data["components"].values()}
    for uid, part in parts.items():
        if (not nf._label(uid) or not nf._label(part.ref)
                or any(not nf._label(k) or (v and not nf._label(v)) for k, v in part.pins.items())
                or not part.pins
                or any(v is not None and v != "" and not nf._label(v) for v in part.attrs.values())):
            raise ValueError("不能无损表示网表字段")
    return data, parts, props


def _value(props):
    if "Value" not in props:
        return dict(state="MISSING")
    if props["Value"] is None:
        return dict(state="NULL")
    if not props["Value"]:
        return dict(state="EMPTY")
    return dict(state="LITERAL", text=props["Value"])


def summarize(scope, originals, uid):
    """Bound the preview, not the comparison. Do not infer units or device identity."""
    if (type(originals) is not tuple or len(originals) != 2
            or any(type(x) is not bytes or not 0 < len(x) <= nf._FILE_LIMIT for x in originals)
            or tuple(sha256(x).hexdigest() for x in originals) != scope.hashes):
        return None
    left, right = (_read(raw, scope.project_id) for raw in originals)
    if left[0] == right[0] or uid not in left[1] or uid not in right[1]:
        return None
    a, b = left[1][uid], right[1][uid]
    counts = nets.check(left[1], right[1], limit=0)["counts"]
    # nets.parse intentionally projects both absent and explicit null to None.
    # Keep declaration presence distinct for amend/review decisions.
    property_count = counts.pop("property", 0)
    for key in left[1].keys() & right[1].keys():
        for field, value in left[1][key].attrs.items():
            if (value is None and right[1][key].attrs[field] is None
                    and (field in left[2][key]) != (field in right[2][key])):
                property_count += 1
    differences = [k for k in a.attrs if a.attrs[k] != b.attrs[k]
                   or (k in left[2][uid]) != (k in right[2][uid])]
    numbers = sorted(a.pins.keys() | b.pins.keys())
    pins = [dict(number=k, schematic=a.pins.get(k), pcb=b.pins.get(k)) for k in numbers[:16]]
    return dict(status="REFERENCE_ONLY", scope="client_netlist_literals_only",
                document=scope.document, page=scope.page, uid=uid,
                pair_changes=counts, pair_property_differences=property_count,
                schematic=dict(ref=a.ref, value=_value(left[2][uid])),
                pcb=dict(ref=b.ref, value=_value(right[2][uid])),
                different_fields=differences, pins=pins, omitted=len(numbers)-len(pins),
                pin_differences=sum(a.pins.get(k) != b.pins.get(k) for k in numbers),
                selected_library=None, connectivity="UNVERIFIED", engineering_approval=False)
