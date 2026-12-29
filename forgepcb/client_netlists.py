"""Literal comparison of an owner-retained client pair. No saved-library selection."""

from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import math
import re

from . import native_files as nf, nets, saved_symbol_pins


PIN_PAGE_SIZE = 16
_PIN_CURSOR = re.compile(r"([0-9a-f]{1,8})\.[0-9a-f]{64}")


def pin_cursor(key, scope, uid, offset):
    binding = json.dumps(["client-nets/pins/1", scope.observation_id, scope.fingerprint,
                          scope.document, scope.page, scope.project_id, scope.hashes,
                          scope.page_reply_sha256, uid, offset], separators=(",", ":")).encode()
    return f"{offset:x}." + hmac.digest(key, binding, "sha256").hex()


def pin_offset(key, scope, uid, cursor):
    """Only a host-issued boundary, never a grant to read the originals."""
    match = _PIN_CURSOR.fullmatch(cursor)
    if match:
        offset = int(match[1], 16)
        if offset and offset % PIN_PAGE_SIZE == 0 and hmac.compare_digest(
                cursor, pin_cursor(key, scope, uid, offset)):
            return offset
    return None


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
    # Optional third original from the same page export (includes its exact text).
    page_reply_sha256: str | None = None

    def __post_init__(self):
        if self.page_reply_sha256 is not None and (
                type(self.page_reply_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", self.page_reply_sha256)
                or type(self.hashes) is not tuple or self.page_reply_sha256 in self.hashes):
            raise ValueError("需要独立留存的页实例回包摘要")
        if (not all(nf._label(k) for k in (self.observation_id, self.document, self.page, self.project_id))
                or self.document == self.page or type(self.hashes) is not tuple or len(self.hashes) != 2
                or any(type(h) is not str or not re.fullmatch("[0-9a-f]{64}", h)
                       for h in (self.fingerprint, *self.hashes)) or self.hashes[0] == self.hashes[1]):
            raise ValueError("需要同次观察、页、板和分别留存的双表摘要")


@dataclass(frozen=True)
class Capture:
    """One owner sample jointly attesting permission and exact retained bytes."""

    scope: Scope
    originals: tuple[bytes, ...]


def _same_board(profile, scope):
    """Validate declared parent links as a chain, not by display name or page order."""
    pcb = profile["pcbs"][scope.document]
    sheet = profile["sheets"][scope.page]
    if type(pcb) is not dict or type(sheet) is not dict:
        return False
    if (pcb.get("uuid", scope.document) != scope.document
            or sheet.get("uuid", scope.page) != scope.page):
        return False
    # Older minimal indexes declare only a PCB and page. Keep their literal
    # document check, but never fall back to it for a partial parent graph.
    if not ("boards" in profile or "schematics" in profile
            or "board" in pcb or "schematic_uuid" in sheet):
        return True
    board = pcb.get("board")
    schematic = sheet.get("schematic_uuid")
    boards = profile.get("boards")
    parents = profile.get("schematics")
    return (nf._label(board) and nf._label(schematic)
            and type(boards) is dict and type(boards.get(board)) is dict
            and type(parents) is dict and type(parents.get(schematic)) is dict
            and boards[board].get("uuid", board) == board
            and parents[schematic].get("uuid", schematic) == schematic
            and parents[schematic].get("board") == board)


def matches_documents(scope, entry_name, entry_bytes, documents):
    """Require unambiguous primary documents, not unique embedded libraries."""
    try:
        entry = nf.NativeFile(entry_name, "ENTRY", None, sha256(entry_bytes).hexdigest(), entry_bytes)
        _, declared = nf._profile(entry)
        if declared != {("PCB", scope.document), ("SCHEMATIC", scope.page)}:
            return False
        profile = nf.jlc_adapter._object(nf.jlc_adapter.artifact(entry_bytes, location=entry_name).text())["profile"]
        if not _same_board(profile, scope):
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


def _group(props):
    # Report declaration differences separately from the established set of
    # netlist properties. No claim about actual multi-part membership.
    field = "Multi-Part Group"
    if field not in props:
        return "MISSING", None
    value = props[field]
    if value is None:
        return "NULL", None
    if value == "":
        return "EMPTY", None
    if not nf._label(value):
        raise ValueError("无法读取多部件组声明")
    return "PRESENT", value


def summarize(scope, originals, uid, documents=None, *, pin_view=None, pin_offset=0):
    """Bound the preview, not the comparison. Do not infer units or device identity."""
    expected = scope.hashes
    if scope.page_reply_sha256 is not None:
        expected += (scope.page_reply_sha256,)
    if (type(originals) is not tuple or len(originals) != len(expected)
            or any(type(x) is not bytes or not 0 < len(x) <= nf._FILE_LIMIT for x in originals)
            or tuple(sha256(x).hexdigest() for x in originals) != expected):
        return None
    left, right = (_read(raw, scope.project_id) for raw in originals[:2])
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
    changed, pin_differences = [], 0
    for number in numbers:
        if a.pins.get(number) != b.pins.get(number):
            if pin_view == "changes" and pin_offset <= pin_differences < pin_offset + PIN_PAGE_SIZE:
                changed.append(number)
            pin_differences += 1
    if pin_view == "changes":
        if pin_offset and not changed:
            return None
        visible = changed
    else:
        visible = () if pin_view == "summary" else numbers[:PIN_PAGE_SIZE]
    pins = [dict(number=k, schematic=a.pins.get(k), pcb=b.pins.get(k)) for k in visible]
    group_a, group_b = _group(left[2][uid]), _group(right[2][uid])
    group_changes = sum(_group(left[2][key]) != _group(right[2][key])
                        for key in left[1].keys() & right[1].keys())
    result = dict(status="REFERENCE_ONLY", scope="client_netlist_literals_only",
                  document=scope.document, page=scope.page, uid=uid,
                  pair_changes=counts, pair_property_differences=property_count,
                  schematic=dict(ref=a.ref, value=_value(left[2][uid])),
                  pcb=dict(ref=b.ref, value=_value(right[2][uid])),
                  different_fields=differences, pins=pins, omitted=len(numbers)-len(pins),
                  pin_differences=pin_differences,
                  selected_library=None, connectivity="UNVERIFIED", engineering_approval=False)
    result["multi_part_group"] = dict(schematic=group_a[0], pcb=group_b[0], different=group_a != group_b,
                                      shared_uid_differences=group_changes)
    if scope.page_reply_sha256 is not None:
        from . import client_part

        reply = json.loads(originals[2], object_pairs_hook=nets.unique_object,
                           parse_constant=_invalid, parse_float=_finite)
        result["part_review"] = client_part.compare(
            scope, documents, reply, originals[0], uid, left[2][uid], right[2][uid])
    return result
