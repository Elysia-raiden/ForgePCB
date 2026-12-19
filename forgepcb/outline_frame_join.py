"""Compare independently bound static outlines, not a candidate write or clearance check."""

from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat

from . import (adapters, board, board_delta, build_routing, jlc_adapter, native_poses,
               native_pour, original_index, pcb_preflight, source_locator)


@dataclass(frozen=True)
class Scope:
    project_id: str
    board_id: str
    original_revision: str
    stage_revision: str


@dataclass(frozen=True)
class Stage:
    """Authorized exact stage pair and independently reviewed target frame."""

    root: Path
    entry_key: str
    entry_sha256: str
    pcb_key: str
    pcb_sha256: str
    native_board_id: str
    width_mil: int | Decimal
    height_mil: int | Decimal
    native_to_common: adapters.Frame
    frame_scope: str


@dataclass(frozen=True)
class Review:
    """Independent authority for this exact cross-domain pairing and its disclosure."""

    scope: Scope
    original: board_delta.SourceReview
    original_native_board_id: str
    stage: Stage


@dataclass(frozen=True)
class Report:
    status: str
    reason: str | None
    stage_preflight: str | None = None
    scope: str = "single_linear_rectangle_only"
    authorizes_write: bool = False
    # stage_preflight concerns the two approved original files only.
    stage_inventory: str = "UNKNOWN"


_INVALID = (OSError, ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)


def _text(value):
    return type(value) is str and bool(value.strip())


def _key(value, suffix):
    return (type(value) is str and bool(value)
            and not any(c in value for c in "\\:\0")
            and not any(part in ("", ".", "..") or part.rstrip(" .") != part
                        or PureWindowsPath(part).is_reserved() for part in value.split("/"))
            and PurePosixPath(value).suffix.lower() == suffix)


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _authority(authorize, scope):
    try:
        review = authorize(scope)
    except Exception:
        # Authority errors may contain private paths or identifiers.
        return None
    try:
        if (type(review) is Review and type(review.scope) is Scope
                and all(map(_text, (review.scope.project_id, review.scope.board_id,
                                    review.scope.original_revision, review.scope.stage_revision)))
                and review.scope == scope and _valid_review(review, scope)):
            return review
    except _INVALID:
        pass
    return None


def _valid_review(review, scope):
    source, stage = review.original, review.stage
    return (type(source) is board_delta.SourceReview and type(stage) is Stage
            and _text(review.original_native_board_id) and _text(stage.native_board_id)
            and type(source.binding) is jlc_adapter.Binding
            and type(source.whole_read) is tuple
            and all(type(item) is source_locator.Entry
                    and type(item.binding) is original_index.OriginalBinding for item in source.whole_read)
            and (source.binding.project_id, source.binding.revision) ==
                (scope.project_id, scope.original_revision)
            and isinstance(stage.root, Path) and stage.root.is_absolute()
            and bool(stage.root.name) and ".." not in stage.root.parts
            and _key(stage.entry_key, ".eprj3") and "/" not in stage.entry_key
            and _key(stage.pcb_key, ".epcb2")
            and _digest(stage.entry_sha256) and _digest(stage.pcb_sha256)
            and type(stage.native_to_common) is adapters.Frame
            and stage.native_to_common.observed_face == "front"
            and _text(stage.frame_scope) and stage.frame_scope == source.frame_scope
            and all(type(value) is int or type(value) is Decimal and value.is_finite()
                    for value in (stage.width_mil, stage.height_mil)))


def _review_pin(review):
    source, stage = review.original, review.stage
    # Only the exact authorized byte/scope/frame bindings used here. Optional
    # line-disclosure grants cannot substitute for original inspection rights.
    return (review.scope, source.binding, source.frame_scope, source.whole_read,
            review.original_native_board_id, stage, type(stage.width_mil), type(stage.height_mil))


def _pair(stage, still_authorized):
    # Authority covers the named pair and its path components, not other
    # children of this stage. Do not enumerate the retained directory.
    if not still_authorized():
        raise PermissionError
    for ancestor in stage.root.parents:
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or pcb_preflight._is_link(info):
            raise ValueError
    root_info = stage.root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or pcb_preflight._is_link(root_info):
        raise ValueError

    def exact(key):
        if not still_authorized():
            raise PermissionError
        current, evidence = stage.root, []
        parts = PurePosixPath(key).parts
        for index, piece in enumerate(parts):
            current /= piece
            info = current.lstat()
            kind = stat.S_ISREG if index == len(parts) - 1 else stat.S_ISDIR
            if not kind(info.st_mode) or pcb_preflight._is_link(info):
                raise ValueError
            evidence.append(pcb_preflight._ident(info))
        return tuple(evidence)

    return pcb_preflight._ident(root_info), exact(stage.pcb_key), exact(stage.entry_key)


def _stage_rectangle(raw, stage, size):
    # Establish the independent local shape directly on the approved original
    # bytes. No inference from a preflight error name or a missing association.
    saved = native_poses._read_saved(raw, stage.native_board_id)
    records = saved.project(poses=False)
    if records["POUR"] or records["POURED"]:
        raise ValueError
    perimeter, = (row for row in records["POLY"].values() if row.get("polyType") == "BOARD_OUTLINE")
    edge = perimeter["layerId"]
    if type(edge) is not int:
        raise ValueError
    # The board_rect gate checks the literal linked role and shape, not the
    # uniqueness of all active declarations whose keys decode to that role.
    for kind, required in (("LAYER", {*native_poses._ROLES, edge}), ("LAYER_PHYS", set(native_poses._ROLES))):
        actual = [native_poses._layer_number(key, kind, body) for key, body in records[kind].items()]
        if any(actual.count(layer) != 1 for layer in required):
            raise ValueError
    native_poses._layers(records)
    rectangle = native_pour._board_rect(records, size)
    if perimeter["path"][0] != "R":
        raise ValueError
    # Require the existing native-object and container classification. An
    # unknown primitive could affect this outline, whereas endpoint-to-net
    # associations of admitted board/footprint records cannot change it.
    origins = pcb_preflight._Origins(raw, stage.pcb_key)
    libraries = build_routing._footprints(raw)
    pcb_preflight._check_records(records, libraries, origins, stage.native_board_id)
    origins.check_net_lifecycles(stage.native_board_id)
    origins.check_copper_lifecycles(stage.native_board_id)
    if any(body.get("partitionId") for rows in records.values() for body in rows.values()):
        raise ValueError
    for key, body in records["PAD_NET"].items():
        # This narrow native relation contract is the same shape admitted
        # by _associations. Unknown fields are not proved disjoint. Its
        # electrical completeness and ownership remain with preflight.
        tag, owner, pin, local = board.decode(key)
        if (tag != "PAD_NET" or any(type(v) is not str for v in (owner, pin, local))
                or body.keys() - {"padNet", "padLen", "propagationDelay", "partitionId", "attrsMap"}
                or type(body.get("padNet")) is not str):
            raise ValueError
    return rectangle


def _stage(stage, still_authorized):
    """Inspect only this authority's fixed byte pair, never sibling metadata."""
    root = stage.root
    try:
        inputs = _pair(stage, still_authorized)
    except (OSError, ValueError):
        return None, None, "stage_scope_unverified"
    identity, _, _ = inputs

    def read(key):
        if not still_authorized():
            raise PermissionError
        return pcb_preflight._read(root, key, identity)

    raw, entry = read(stage.pcb_key), read(stage.entry_key)
    if not still_authorized():
        raise PermissionError
    if (sha256(raw).hexdigest(), sha256(entry).hexdigest()) != (stage.pcb_sha256, stage.entry_sha256):
        return None, None, "stage_revision_unverified"
    project_entry = native_poses._object(entry)
    entry_board = project_entry["profile"]["pcbs"]
    if (project_entry.get("format") != "folder" or type(entry_board) not in (dict, list)
            or tuple(entry_board) != (stage.native_board_id,)):
        return None, None, "stage_board_unverified"
    size = {"width": stage.width_mil, "height": stage.height_mil}
    if min(map(native_pour._number, size.values())) <= 0:
        return None, None, "target_dimensions_unverified"
    status = "SUPPORTED"
    try:
        pcb_preflight._inspect(raw, entry, stage.pcb_key, stage.entry_key, size, {})
    except pcb_preflight._Unknown:
        status = "UNKNOWN"
    if not still_authorized():
        raise PermissionError
    try:
        x0, y0, x1, y1 = _stage_rectangle(raw, stage, size)
    except _INVALID:
        return None, "UNKNOWN", "stage_outline_unverified"
    try:
        if (_pair(stage, still_authorized) != inputs or read(stage.pcb_key) != raw
                or read(stage.entry_key) != entry or _pair(stage, still_authorized) != inputs):
            return None, None, "stage_changed_during_read"
    except (OSError, ValueError):
        return None, None, "stage_changed_during_read"

    # Use the actual original rectangle, not its independently expected size
    # as a substitute. Transform top-view native mil once without rounding.
    mil = adapters.Quantity("1", "mil").exact("length")

    def point(x, y):
        grid = tuple(adapters._integer(v * mil) for v in (x, y))
        return stage.native_to_common.point(tuple(adapters.Quantity(str(n), "nm") for n in grid))

    corners = frozenset(point(x, y) for x, y in ((x0, y0), (x1, y0), (x1, y1), (x0, y1)))
    return corners, status, None


def _original_edge_role(original):
    pcb = original["_pcb"]
    edge, = pcb["POLY"]
    layer = edge.body["layerId"]
    if type(layer) is not int:
        raise ValueError
    (role,) = (row for row in pcb["LAYER"] if jlc_adapter._tuple_id(row, 1) == [layer])
    linked = role.body.get("layerId", layer)
    if (type(linked) is not int or linked != layer or role.body["use"] is not True
            or role.body["layerType"] not in ("OUTLINE", "BOARD_OUTLINE")):
        raise ValueError


def _size(points):
    return tuple(max(axis) - min(axis) for axis in zip(*points))


def compare(observation, *, scope: Scope, authorize) -> Report:
    """Join one retained native observation and one exact pre-pour stage.

    The trusted local authorize(scope) must return independently established
    origins, axes, document IDs, revisions, content pins and current inspection
    and release authority together; never construct it from the tested inputs.
    Both projections are in that common frame. Back is source provenance, not
    an extra reflection. Position is exact; a rectangle alone proves neither
    orientation of its contents nor identity beyond the authorized binding.

    Read-only; never changes preflight, the source, or the stage. The
    stage_preflight result describes the byte pair, not the directory
    inventory, which remains UNKNOWN. A scoped MATCH is not a full stage,
    materialization, electrical or manufacturing verdict. Authorization is
    checked across the retained source read, stage pair reads and result
    release. Observed loss of either side stops this comparison; subsequent
    reauthorization requires a fresh call. Checks are not a filesystem/editor
    lock or evidence of uninterrupted rights inside an upstream read.
    """
    if type(scope) is not Scope or not all(map(_text, (
            scope.project_id, scope.board_id, scope.original_revision, scope.stage_revision))):
        return Report("UNKNOWN", "scope_unverified")
    review = _authority(authorize, scope)
    if review is None:
        return Report("UNKNOWN", "independent_authority_or_frame_missing")

    pinned = _review_pin(review)
    permitted = True

    def still_authorized():
        nonlocal permitted
        if permitted:
            current = _authority(authorize, scope)
            # Equality alone conflates bool, float, int and Decimal. Validate
            # each new authority answer and retain the original numeric types.
            permitted = current is not None and _review_pin(current) == pinned
        return permitted

    issue, first = None, None
    try:
        original, _ = board_delta._admitted_capture(observation, review.original)
        if original["board_id"] != review.original_native_board_id:
            issue = "original_board_unverified"
        else:
            _original_edge_role(original)
            first = frozenset(original["outline"]["outline_nm"])
    except _INVALID:
        issue = "original_outline_unverified"
    # A failed source check is just as protected as a successful comparison.
    if not still_authorized():
        return Report("UNKNOWN", "authorization_changed")
    if issue is not None:
        return Report("UNKNOWN", issue)

    try:
        second, stage_status, issue = _stage(review.stage, still_authorized)
    except _INVALID:
        second, stage_status, issue = None, None, "stage_read_or_coordinates_unverified"
    if second is None:
        result = Report("UNKNOWN", issue, stage_status)
    elif first == second:
        result = Report("MATCH", None, stage_status)
    else:
        result = Report("MISMATCH", "position" if _size(first) == _size(second) else "extents", stage_status)
    return result if still_authorized() else Report("UNKNOWN", "authorization_changed")
