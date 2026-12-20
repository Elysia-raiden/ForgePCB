"""Saved LINE/VIA input readback only; no clearance calculation or DRC."""

from . import pcb_preflight as stage
from .native_file_endpoints import _matched_file_cut
from .native_file_pads import PinnedBoardOutline, _gap, _outline
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


def read_clearance_inputs(snapshot: NativeFileSnapshot, *, outline: PinnedBoardOutline | None = None) -> dict:
    """Read only the admitted bytes; a matched outline does not supply rules."""
    result = dict(scope="selected_native_pcb_saved_line_via_inputs",
                  inputs=dict(state="UNVERIFIED", items=[], counts=dict(lines=0, vias=0)),
                  board_frame=dict(state="UNVERIFIED"),
                  clearance_check=dict(state="UNVERIFIED", evaluated=False,
                                       reason="independent_same_cut_clearance_rules_missing"),
                  gaps=[])
    gaps = result["gaps"]
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        gaps.append(_gap("inputs", "INDEPENDENT_NATIVE_IDENTITY_REQUIRED", "缺独立固定的保存文件版本"))
        return result
    path = None
    try:
        originals = snapshot.entry, *snapshot.pages, snapshot.pcb
        if (type(snapshot.pages) is not tuple
                or any(type(file) is not NativeFile or type(file.data) is not bytes for file in originals)
                or snapshot.project_name != snapshot.matched_identity.project_name
                or (snapshot.entry.role, snapshot.pcb.role) != ("ENTRY", "PCB")
                or any(file.role != "SCHEMATIC" for file in snapshot.pages)
                or not _matched_file_cut(snapshot, originals)):
            raise ValueError
        path = snapshot.pcb.relative_path
    except stage._NATIVE_ERRORS:
        gaps.append(_gap("inputs", "NATIVE_FILE_CUT_UNVERIFIED", "捕获的原件与独立同版文件清单不符", path))
        return result
    result["observed_fingerprint"] = snapshot.observed_fingerprint
    extents = _outline(snapshot, originals, outline, gaps, compare=True)
    if extents is None:
        return result
    try:
        pcb, origins, records = stage._captured_native_records(
            snapshot.pcb.data, snapshot.entry.data, path, snapshot.entry.relative_path)
        if pcb != snapshot.pcb.document_id:
            raise stage._Unknown("PROJECT_ENTRY", "捕获的 PCB 身份与原入口声明不符",
                                 stage._At(snapshot.entry.relative_path))
        frame_report, admitted_frame = stage._frame_comparison(records, extents, origins, pcb)
        result["board_frame"] = frame_report
        if "observed_size_mil" in frame_report:
            frame_report["source"] = dict(source_id=outline.source_id, locator=outline.locator,
                                          sha256=outline.expected_sha256)
        if admitted_frame is None:
            gaps.extend(dict(row, scope="board_frame") for row in frame_report["issues"])
            return result

        # Keep the original stage's two-layer, known primitive and complete
        # named endpoint gates. An in-bounds center does not establish a gap.
        frame = stage._layer_and_frame(records, extents, origins, pcb)
        libraries = stage._captured_footprints(snapshot.pcb.data, pcb, origins)
        stage._check_records(records, libraries, origins, pcb)
        origins.check_net_lifecycles(pcb)
        origins.check_copper_lifecycles(pcb)
        items = []
        names = stage._native_shapes(records, origins, pcb, frame, captured=items)
        if not names:
            raise stage._Unknown("NO_SAVED_LINE_VIA_INPUTS", "没有可核对的非空保存走线或贯通过孔",
                                 origins.on(pcb))
        _, _, pad_names = stage._associations(records, libraries, origins, pcb, frame)
        witnesses = {row["net_name"]: row["witnesses"] for row in
                     stage._copper_net_evidence(records, names, pad_names, origins, pcb)}
        for row in items:
            row["net_witnesses"] = witnesses[row["net_name"]]
        lines = sum(row["kind"] == "LINE" for row in items)
        result["inputs"] = dict(state="OBSERVED", items=items, counts=dict(lines=lines, vias=len(items)-lines))
    except stage._Unknown as error:
        gaps.append(dict(error.issue, scope="inputs"))
    except stage._NATIVE_ERRORS:
        gaps.append(_gap("inputs", "SAVED_LINE_VIA_INPUTS_UNVERIFIED", "保存走线或贯通过孔不在受支持原件范围", path))
    return result
