"""Review a single Value sync using independently registered pre/post exports."""
from dataclasses import dataclass
import json

from . import board_netlists, nets


@dataclass(frozen=True, slots=True)
class Export:
    registration: board_netlists.BoardPair
    members: dict
    session: str
    originals: tuple[bytes, bytes]


@dataclass(frozen=True, slots=True)
class _Number:
    # Preserve the original JSON number spelling. In particular a number
    # cannot compare equal to a bool or a quoted numeric property.
    literal: str


def _invalid(token):
    raise ValueError("non-finite netlist number")


def _lossless(raw):
    return json.loads(raw, object_pairs_hook=nets.unique_object, parse_constant=_invalid,
                      parse_int=_Number, parse_float=_Number)


def _read(export, requested):
    if type(export) is not Export:
        raise ValueError("expected a registered export")
    reg = export.registration
    try:
        report = board_netlists.compare_pair(reg, requested=requested, members=export.members,
                                             session=export.session, originals=export.originals, limit=0)
        sides = tuple(_lossless(raw) for raw in export.originals)
    except (KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError("invalid registered netlist structure") from exc
    for data in sides:
        if any(key != part["props"]["Unique ID"] for key, part in data["components"].items()):
            raise ValueError("component key is not the registered UID")
    return report["comparison"], sides


def review_value_sync(before, after, *, requested, uid, previous, expected, limit=8):
    """Strict netlist delta only. A clean delta does not establish disk or replay safety."""
    if (not all(type(v) is str and v.strip() for v in (uid, previous, expected))
            or previous == expected or type(limit) is not int or not 0 <= limit <= 32):
        raise ValueError("invalid Value change")
    first, (sch, pcb) = _read(before, requested)
    last, (sch2, pcb2) = _read(after, requested)
    if before.registration.project_id != after.registration.project_id:
        raise ValueError("project changed")
    reasons = []
    if before.originals[0] != after.originals[0]:
        reasons.append("schematic_export_changed")
    if any(uid not in side["components"] for side in (sch, pcb, sch2, pcb2)):
        raise ValueError("target UID missing")
    def props(side):
        return side["components"][uid]["props"]
    if len({props(side)["Designator"] for side in (sch, pcb, sch2, pcb2)}) != 1:
        reasons.append("target_reference_changed")
    values = [props(side).get("Value") for side in (sch, pcb, sch2, pcb2)]
    matched = values == [expected, previous, expected, expected]
    if not matched:
        reasons.append("target_value_mismatch")
    if any(report["connectivity"] != "PASS" for report in (first, last)):
        reasons.append("pair_connectivity_mismatch")
    if ({k: v for k, v in pcb.items() if k != "components"} !=
            {k: v for k, v in pcb2.items() if k != "components"}):
        reasons.append("pcb_metadata_changed")
    left, right = pcb["components"], pcb2["components"]
    if left.keys() != right.keys():
        reasons.append("component_set_changed")
    samples = []
    count = 0
    for key in sorted(left.keys() & right.keys()):
        a, b = left[key], right[key]
        if ({k: v for k, v in a.items() if k != "props"} !=
                {k: v for k, v in b.items() if k != "props"}):
            if "component_structure_changed" not in reasons:
                reasons.append("component_structure_changed")
        x, y = a["props"], b["props"]
        for name in sorted(x.keys() | y.keys()):
            if (key, name) == (uid, "Value"):
                continue
            if name not in x or name not in y or x[name] != y[name]:
                count += 1
                if len(samples) < limit:
                    kind = "added" if name not in x else "removed" if name not in y else "modified"
                    samples.append(dict(uid=key, field=name, change=kind))
    if count:
        reasons.append("unrequested_properties")
    return dict(status="BLOCKED" if reasons else "REFERENCE_ONLY", reasons=reasons,
                scope="literal_export_delta_only",
                requested_change=dict(uid=uid, previous=previous, expected=expected),
                approval_binding="UNVERIFIED", causal_link="UNVERIFIED",
                target_value_matched=matched, unexpected_property_count=count,
                sample=samples, omitted=count-len(samples), disk_protection="UNVERIFIED",
                engineering_approval=False, authorizes_write=False, authorizes_release=False)
