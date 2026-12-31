"""Offline netlist comparison for a registered board, not a live host grant."""
from dataclasses import dataclass
from hashlib import sha256

from . import client_netlists, native_board_selection as boards, native_files, nets


@dataclass(frozen=True, slots=True)
class BoardPair:
    """Trusted catalog entry: the caller witnessed one export session and both roles.

    The projectId field alone cannot distinguish projects. No session identity
    is inferred from the files and no pin is attributed to a specific page.
    """
    inventory: boards.Pin
    session: str
    project_id: str
    schematic_sha256: str
    pcb_sha256: str


def _pointer_segment(value):
    # These are JSON pointer segments, never filesystem paths. Do not expose
    # an opaque transport key that looks like a host path or exceeds the
    # existing bounded display vocabulary.
    if (not native_files._label(value) or value.startswith("/") or
            "\\" in value or ":" in value or
            any(part in (".", "..") for part in value.split("/"))):
        return None
    return value.replace("~", "~0").replace("/", "~1")


def _sample_sources(comparison, captures, hashes):
    """Only visible UID samples, from the two already validated role objects."""
    ids = comparison.get("sample_object_ids", {})
    wanted = {uid for values in ids.values() for uid in values}
    if not wanted:
        return {}
    found = {}
    for role, data, digest in zip(("schematic", "pcb"), captures, hashes):
        rows = {obj["props"]["Unique ID"]: (key, obj)
                for key, obj in data["components"].items()
                if obj["props"]["Unique ID"] in wanted}
        found[role] = (rows, digest)
    output = {}
    for kind, values in ids.items():
        if kind not in ("removed", "added", "pin", "property", "ref_rename"):
            continue
        roles = ("schematic",) if kind == "removed" else ("pcb",) if kind == "added" else ("schematic", "pcb")
        samples = []
        for uid, detail in zip(values, comparison["sample"][kind], strict=True):
            visible = {}
            for role in roles:
                rows, digest = found[role]
                if uid not in rows:
                    continue
                key, obj = rows[uid]
                encoded = _pointer_segment(key)
                if encoded is None:
                    continue
                component = "/components/" + encoded
                if len(component) > 230:
                    continue
                source = dict(sha256=digest, component_pointer=component)
                if kind == "pin":
                    table, name = "pinInfoMap", detail[1]
                elif kind in ("property", "ref_rename"):
                    table, name = "props", detail[1] if kind == "property" else "Designator"
                else:
                    table, name = None, None
                if table is not None and name in obj[table]:
                    field = _pointer_segment(name)
                    if field is not None:
                        pointer = component + "/" + table + "/" + field
                        if len(pointer) <= 230:
                            source["field_pointer"] = pointer
                visible[role] = source
            samples.append(visible)
        if any(samples):
            output[kind] = samples
    return output


def compare_pair(registration, *, requested, members, session, originals, limit=5):
    """Compare the two exports as literals, not as evidence of saved-board parity."""
    if (type(registration) is not BoardPair or type(session) is not str
            or not native_files._label(session) or registration.session != session
            or not native_files._label(registration.project_id)
            or type(originals) is not tuple or len(originals) != 2
            or any(type(raw) is not bytes or not 0 < len(raw) <= native_files._FILE_LIMIT
                   for raw in originals)
            or type(limit) is not int or not 0 <= limit <= 32):
        raise ValueError("invalid board pair")
    expected = registration.schematic_sha256, registration.pcb_sha256
    if expected[0] == expected[1] or tuple(sha256(raw).hexdigest() for raw in originals) != expected:
        raise ValueError("board pair original mismatch")
    boards.select_bytes(requested=requested, independent=registration.inventory, members=members)
    left, right = (client_netlists._read(raw, registration.project_id) for raw in originals)
    if left[0] == right[0]:
        raise ValueError("indistinguishable export roles")
    comparison = nets.check(left[1], right[1], limit)
    sources = _sample_sources(comparison, (left[0], right[0]), expected)
    if sources:
        comparison["sample_sources"] = sources
    return dict(status="REFERENCE_ONLY", scope="registered_board_export_literals",
                board=requested.board, schematic=requested.sch, pcb=requested.pcb,
                comparison=comparison,
                connectivity="UNVERIFIED", engineering_approval=False,
                authorizes_write=False, authorizes_release=False)
