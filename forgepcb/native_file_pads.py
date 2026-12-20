"""Existing PCB preflight association checks on an immutable captured file set."""

from dataclasses import asdict, dataclass, field
from decimal import Decimal
from hashlib import sha256
import json

from . import native_pour, nets, pcb_preflight
from .native_file_endpoints import _matched_file_cut
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


@dataclass(frozen=True)
class PinnedBoardOutline:
    """Independent native-mil outline dimensions; locator is never opened."""

    source_id: str
    locator: str
    data: bytes = field(repr=False)
    expected_sha256: str
    revision: str
    native_fingerprint: str


def _text(value):
    return type(value) is str and 0 < len(value) <= 256 and value.strip() == value and value.isprintable()


def _gap(scope, code, reason, path=None):
    return dict(scope=scope, code=code, reason=reason, location=asdict(pcb_preflight._At(path)))


def _outline(snapshot, originals, supplied, gaps):
    def stop(code, reason, locator=None):
        gaps.append(_gap("board_frame", code, reason, locator))
        return None

    if supplied is None:
        return stop("INDEPENDENT_OUTLINE_MISSING", "缺独立留存的板框尺寸", snapshot.pcb.relative_path)
    if (type(supplied) is not PinnedBoardOutline or not _text(supplied.source_id) or not _text(supplied.locator)
            or type(supplied.data) is not bytes or not 1 <= len(supplied.data) <= 4096
            or sha256(supplied.data).hexdigest() != supplied.expected_sha256
            or (supplied.revision, supplied.native_fingerprint) != (
                snapshot.matched_identity.revision, snapshot.observed_fingerprint)
            or any(supplied.locator == row.relative_path or supplied.expected_sha256 == row.sha256
                   for row in originals)):
        return stop("INDEPENDENT_OUTLINE_UNVERIFIED", "独立板框来源、版本或原件摘要未核")
    try:
        raw = json.loads(supplied.data.decode("utf-8"), parse_float=Decimal, object_pairs_hook=nets.unique_object)
        if (type(raw) is not dict or raw.keys() != {"unit", "width", "height"} or raw["unit"] != "mil"
                or min(native_pour._number(raw["width"]), native_pour._number(raw["height"])) <= 0):
            raise ValueError
        return {name: raw[name] for name in ("width", "height")}
    except pcb_preflight._NATIVE_ERRORS:
        return stop("INDEPENDENT_OUTLINE_FORMAT_UNVERIFIED", "独立板框尺寸必须是正值且单位为 mil", supplied.locator)


def inspect(snapshot: NativeFileSnapshot, *, outline: PinnedBoardOutline | None = None) -> dict:
    """Associate covered embedded pads without widening the original read set.

    Local assignments do not require a board frame. Placed copper rectangles
    need a supported saved shape and separately held matching frame; neither
    result establishes connection, clearance, thickness, stack or process.
    """
    unverified = {"state": "UNVERIFIED"}
    result = dict(status="UNVERIFIED", scope="selected_native_pcb_embedded_pads",
                  assignments=dict(unverified, items=[]), rectangular_copper=dict(unverified, items=[]),
                  board_frame=dict(unverified), thickness=dict(unverified), process=dict(unverified),
                  gaps=[])
    gaps = result["gaps"]
    gaps.extend((
        _gap("thickness", "INDEPENDENT_THICKNESS_UNVERIFIED", "未核独立板厚或层厚"),
        _gap("process", "INDEPENDENT_PROCESS_UNVERIFIED", "未核独立工艺、导通或净距证据"),
    ))
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        gaps.append(_gap("assignments", "INDEPENDENT_NATIVE_IDENTITY_REQUIRED", "缺独立固定的保存文件版本"))
        return result
    board_path = None
    try:
        originals = snapshot.entry, *snapshot.pages, snapshot.pcb
        if (any(type(file) is not NativeFile or type(file.data) is not bytes for file in originals)
                or snapshot.project_name != snapshot.matched_identity.project_name
                or snapshot.entry.role != "ENTRY" or snapshot.pcb.role != "PCB"
                or any(file.role != "SCHEMATIC" for file in snapshot.pages)
                or not _matched_file_cut(snapshot, originals)):
            raise ValueError
        board_path = snapshot.pcb.relative_path
    except pcb_preflight._NATIVE_ERRORS:
        gaps.append(_gap("assignments", "NATIVE_FILE_CUT_UNVERIFIED", "捕获的原件与独立同版文件清单不符"))
        return result
    result["observed_fingerprint"] = snapshot.observed_fingerprint
    frame = _outline(snapshot, originals, outline, gaps)
    try:
        pcb_preflight._captured_pads(snapshot.pcb.data, snapshot.entry.data, board_path,
                                    snapshot.entry.relative_path, snapshot.pcb.document_id, frame, result)
    except pcb_preflight._Unknown as error:
        scope = ("assignments" if result["assignments"]["state"] != "OBSERVED" else
                 "board_frame" if result["board_frame"]["state"] != "MATCH" else "rectangular_copper")
        gaps.append(dict(error.issue, scope=scope))
    except pcb_preflight._NATIVE_ERRORS:
        scope = "assignments" if result["assignments"]["state"] != "OBSERVED" else "rectangular_copper"
        gaps.append(_gap(scope, "CAPTURED_PAD_EVIDENCE_UNVERIFIED", "保存的焊盘证据不在受支持范围", board_path))
    if result["board_frame"]["state"] == "MATCH":
        result["board_frame"]["source"] = dict(source_id=outline.source_id, locator=outline.locator,
                                              sha256=outline.expected_sha256)
    elif result["assignments"]["state"] == "OBSERVED":
        gaps.append(_gap("rectangular_copper", "BOUND_BOARD_FRAME_REQUIRED", "独立板框未核，保留焊盘关联但不判板内铜形",
                         board_path))
    return result
