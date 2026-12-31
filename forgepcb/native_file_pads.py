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


def _outline(snapshot, originals, supplied, gaps, *, compare=False):
    def stop(code, reason, locator=None):
        gaps.append(_gap("board_frame", code, reason, locator))
        return None

    pcb = snapshot.pcb.relative_path
    if supplied is None:
        return stop("INDEPENDENT_OUTLINE_MISSING", "缺独立留存的板框尺寸", pcb)
    if compare and type(supplied) is PinnedBoardOutline and not _text(supplied.locator):
        return stop("INDEPENDENT_OUTLINE_LOCATOR_REQUIRED", "缺独立板框原件的明确位置", pcb)
    if (type(supplied) is not PinnedBoardOutline or not _text(supplied.source_id) or not _text(supplied.locator)
            or type(supplied.data) is not bytes or not 1 <= len(supplied.data) <= 4096
            or sha256(supplied.data).hexdigest() != supplied.expected_sha256
            or any(supplied.locator == row.relative_path or supplied.expected_sha256 == row.sha256
                   for row in originals)):
        return stop("INDEPENDENT_OUTLINE_UNVERIFIED", "独立板框来源或原件摘要未核", pcb if compare else None)
    if (supplied.revision, supplied.native_fingerprint) != (
            snapshot.matched_identity.revision, snapshot.observed_fingerprint):
        if compare:
            return stop("INDEPENDENT_OUTLINE_CUT_UNVERIFIED", "独立板框并非所选原件的版本", supplied.locator)
        return stop("INDEPENDENT_OUTLINE_UNVERIFIED", "独立板框来源、版本或原件摘要未核")
    try:
        raw = json.loads(supplied.data.decode("utf-8"), parse_float=Decimal, object_pairs_hook=nets.unique_object)
        if type(raw) is not dict or raw.keys() != {"unit", "width", "height"}:
            raise ValueError
        if compare and raw["unit"] != "mil":
            return stop("INDEPENDENT_OUTLINE_UNIT_UNVERIFIED", "只核独立声明的 mil 原生板框尺寸", supplied.locator)
        if raw["unit"] != "mil" or min(native_pour._number(raw["width"]), native_pour._number(raw["height"])) <= 0:
            raise ValueError
        return {name: raw[name] for name in ("width", "height")}
    except pcb_preflight._NATIVE_ERRORS:
        return stop("INDEPENDENT_OUTLINE_FORMAT_UNVERIFIED", "独立板框尺寸必须是正值且单位为 mil", supplied.locator)


def _finish(result):
    gaps = result["gaps"]
    for name, comparison in result.get("comparisons", {}).items():
        if comparison["state"] == "UNVERIFIED" and not comparison["issues"]:
            applicable = [gap for gap in gaps if gap["scope"] == name]
            if not applicable:
                applicable = [gap for gap in gaps if gap["scope"] == "assignments" and gap.get("blocks_scope", True)]
            comparison["issues"].extend(dict(gap, state="UNVERIFIED") for gap in applicable)
        if name == "rectangular_copper" and any(issue["code"] == "BOUND_BOARD_FRAME_REQUIRED"
                                                 for issue in comparison["issues"]):
            # Frame input diagnostics are useful even on a copper-only request
            # but never turn a failed frame into a claimed copper comparison.
            comparison["issues"][:0] = [dict(gap, state="UNVERIFIED") for gap in gaps
                                        if gap["scope"] == "board_frame"]
    return result


def _single_missing_pad_detail(snapshot, issue):
    # Retain the original all-withheld result. Only the existing partial
    # association validator on these exact already captured bytes may supply
    # a unique missing literal and its actual embedded PAD location.
    where = issue.get("location", {})
    if (issue.get("code") != "PAD_NET_COVERAGE" or where.get("domain") != "PCB"
            or where.get("document") != snapshot.pcb.document_id
            or where.get("path") != snapshot.pcb.relative_path
            or where.get("kind") != "COMPONENT" or not _text(where.get("object_id"))):
        return {}
    probe = dict(status="UNVERIFIED", assignments={"state": "UNVERIFIED", "items": []}, gaps=[])
    try:
        pcb_preflight._captured_pads(snapshot.pcb.data, snapshot.entry.data,
                                    snapshot.pcb.relative_path, snapshot.entry.relative_path,
                                    snapshot.pcb.document_id, None, probe, partial_assignments=True)
        assignment = probe["assignments"]
        missing = assignment.get("issues", ())
        if assignment["state"] != "UNVERIFIED" or len(missing) != 1:
            return {}
        row, = missing
        related = row.get("related", ())
        if (row.get("code") != "PAD_NET_COVERAGE" or row.get("location") != where
                or row.get("owner_id") != where["object_id"] or not _text(row.get("pin"))
                or len(related) != 1):
            return {}
        pad, = related
        if (pad.get("path") != where["path"] or pad.get("domain") != "FOOTPRINT"
                or pad.get("kind") != "PAD" or type(pad.get("line")) is not int or pad["line"] < 1
                or not _text(pad.get("document")) or not _text(pad.get("object_id"))):
            return {}
        return dict(pin=row["pin"], related=related)
    except (OSError, RuntimeError, *pcb_preflight._NATIVE_ERRORS):
        return {}


def inspect(snapshot: NativeFileSnapshot, *, outline: PinnedBoardOutline | None = None,
            compare: tuple[str, ...] = (), partial_assignments: bool = False) -> dict:
    """Associate covered embedded pads without widening the original read set.

    Local assignments do not require a board frame. Placed copper rectangles
    need a supported saved shape and separately held matching frame; neither
    result establishes connection, clearance, thickness, stack or process.
    Explicit partial assignments expose only individually proven siblings;
    the overall association stays unverified when PAD_NET coverage is incomplete.
    """
    domains = ("board_frame", "rectangular_copper")
    if type(compare) is not tuple or any(type(name) is not str or name not in domains for name in compare):
        raise ValueError("仅支持显式板框和矩形焊盘铜形比较")
    if type(partial_assignments) is not bool:
        raise ValueError("部分焊盘关联读取需要显式布尔选项")
    unverified = {"state": "UNVERIFIED"}
    result = dict(status="UNVERIFIED", scope="selected_native_pcb_embedded_pads",
                  assignments=dict(unverified, items=[]), rectangular_copper=dict(unverified, items=[]),
                  board_frame=dict(unverified), thickness=dict(unverified), process=dict(unverified),
                  gaps=[])
    if compare:
        result["comparisons"] = {key: dict(state="UNVERIFIED", issues=[]) for key in domains if key in compare}
    gaps = result["gaps"]
    gaps.extend((
        _gap("thickness", "INDEPENDENT_THICKNESS_UNVERIFIED", "未核独立板厚或层厚"),
        _gap("process", "INDEPENDENT_PROCESS_UNVERIFIED", "未核独立工艺、导通或净距证据"),
    ))
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        gaps.append(_gap("assignments", "INDEPENDENT_NATIVE_IDENTITY_REQUIRED", "缺独立固定的保存文件版本"))
        return _finish(result)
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
        return _finish(result)
    result["observed_fingerprint"] = snapshot.observed_fingerprint
    frame = _outline(snapshot, originals, outline, gaps, compare=bool(compare))
    try:
        pcb_preflight._captured_pads(snapshot.pcb.data, snapshot.entry.data, board_path,
                                    snapshot.entry.relative_path, snapshot.pcb.document_id, frame, result,
                                    compare=compare, partial_assignments=partial_assignments)
    except pcb_preflight._Unknown as error:
        scope = ("assignments" if result["assignments"]["state"] != "OBSERVED" else
                 "board_frame" if result["board_frame"]["state"] != "MATCH" else "rectangular_copper")
        issue = dict(error.issue, scope=scope)
        if scope == "assignments" and not compare and not partial_assignments:
            issue.update(_single_missing_pad_detail(snapshot, issue))
        gaps.append(issue)
    except pcb_preflight._NATIVE_ERRORS:
        scope = "assignments" if result["assignments"]["state"] != "OBSERVED" else "rectangular_copper"
        gaps.append(_gap(scope, "CAPTURED_PAD_EVIDENCE_UNVERIFIED", "保存的焊盘证据不在受支持范围", board_path))
    if frame is not None:
        source = dict(source_id=outline.source_id, locator=outline.locator, sha256=outline.expected_sha256)
        checked = result.get("comparisons", {}).get("board_frame")
        if checked is not None and "observed_size_mil" in checked:
            checked["source"] = source
        if result["board_frame"]["state"] == "MATCH":
            result["board_frame"]["source"] = source
    if not compare and result["board_frame"]["state"] != "MATCH" and result["assignments"]["state"] == "OBSERVED":
        gaps.append(_gap("rectangular_copper", "BOUND_BOARD_FRAME_REQUIRED", "独立板框未核，保留焊盘关联但不判板内铜形",
                         board_path))
    return _finish(result)
