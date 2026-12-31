"""R05b/T02: independently reconcile saved instance poses and two position tables.

Only read an already held candidate and its retained software receipts. This
does not generate, amend or release manufacturing data.
"""
from collections import Counter
import csv
from dataclasses import dataclass
from decimal import Decimal, Inexact, localcontext
from hashlib import sha256
import json
from pathlib import Path

from . import assembly_plan, assembly_reconcile, fabrication, jlc_adapter, native_poses, nets, placement, project
from .constraints import scaled_integer


_TABLES = ("positions.tsv", "assembly-positions.tsv")
_NOT_OBSERVED = object()
_INVALID = (ValueError, TypeError, KeyError, ArithmeticError, AttributeError, OSError, RecursionError, csv.Error)
_UNVERIFIED = ("authority_and_producer_authenticity", "physical_pad_identity", "real_editor_cam_or_placement",
               "Z15_and_manufacturing")


@dataclass(frozen=True, repr=False)
class Anchor:
    """Independently held pins for the reviewed candidate and retained bytes.

    None of these checksums can be issued by the artifact being checked.
    The caller must supply the authorized project root and reviewed bindings.
    """

    fingerprint: str
    design_sha256: str
    observations_sha256: str
    report_sha256: str


class _Unknown(ValueError):
    pass


class _SnapshotPoseIssue(_Unknown):
    def __init__(self, reason, role, locator=None):
        super().__init__(reason)
        self.reason, self.role, self.locator = reason, role, locator


def _freeze(root, fingerprint, observations):
    """Use the real readback gate, then retain exact coordinates from the same bytes."""
    root = Path(root)
    public = native_poses.read_poses(root, fingerprint=fingerprint, observations=observations)
    # The public handoff emits floats for mechanical.py. Do not use them
    # at a nanometre tolerance boundary. Reuse the same shared native decoder.
    if root.is_symlink():
        raise _Unknown
    before = project.snapshot(root)
    if project.digest(before) != fingerprint:
        raise _Unknown
    entry, = (key for key in before if key.lower().endswith(".eprj3"))
    board, = (key for key in before if key.lower().endswith(".epcb2"))
    head = native_poses._object(native_poses._saved_bytes(root, before, entry))
    board_id, = head["profile"]["pcbs"]
    raw = native_poses._saved_bytes(root, before, board)
    saved = native_poses._read_saved(raw, board_id).project(poses=True)
    instances = native_poses._saved(saved)
    if (len(public) != len(instances) or {r["ref"]: r for r in public} !=
            {ref: dict(ref=ref, object_id=uid, x=float(x), y=float(y), angle=angle / 1000,
                       layer=layer, locked=locked)
             for ref, (uid, (x, y, angle, layer, locked)) in instances.items()}):
        # This checks handoff compatibility only; no float enters a decision
        # about tolerance, rotation or which assembly faces are presented.
        raise _Unknown
    actual = _exact_poses(instances)
    if root.is_symlink() or project.snapshot(root) != before:
        raise _Unknown
    return actual


def _exact_poses(instances):
    actual = {}
    with localcontext() as ctx:
        ctx.prec = 48
        ctx.traps[Inexact] = True
        for ref, (uid, (x, y, angle, layer, locked)) in instances.items():
            actual[uid] = dict(ref=ref, x_nm=x * 25_400, y_nm=y * 25_400,
                               rotation_mdeg=angle, layer=fabrication._NATIVE_SIDES[layer], locked=locked)
    return actual


def _snapshot_gate(snapshot, fingerprint):
    # The shared reader issued the byte cut, not this consumer. Recheck its
    # consistency against the independently held identity without any I/O.
    from .native_file_endpoints import _matched_file_cut
    from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot

    if (type(snapshot) is not NativeFileSnapshot
            or type(snapshot.matched_identity) is not NativeFileIdentity):
        return "native_snapshot_identity_unverified", None
    try:
        files = snapshot.entry, *snapshot.pages, snapshot.pcb
        if (any(type(row) is not NativeFile or type(row.data) is not bytes for row in files)
                or snapshot.entry.role != "ENTRY" or snapshot.pcb.role != "PCB"
                or any(row.role != "SCHEMATIC" for row in snapshot.pages)
                or snapshot.project_name != snapshot.matched_identity.project_name
                or not _matched_file_cut(snapshot, files)):
            return "native_snapshot_identity_unverified", None
    except _INVALID:
        return "native_snapshot_identity_unverified", None
    if snapshot.observed_fingerprint != fingerprint:
        return "native_snapshot_fingerprint_mismatch", snapshot.pcb.relative_path
    return None, None


def _snapshot_saved(snapshot):
    """Retain only the captured PCB's exact, supported native-top pose rows."""
    head = native_poses._object(snapshot.entry.data)
    if head["format"] != "folder" or head["name"] != snapshot.project_name:
        raise _Unknown
    pcbs = head["profile"]["pcbs"]
    if type(pcbs) is not dict or set(pcbs) != {snapshot.pcb.document_id}:
        raise _Unknown
    primary = native_poses._read_saved(snapshot.pcb.data, snapshot.pcb.document_id)
    records = primary.project(poses=True)
    native_poses._layers(records)
    components = native_poses._saved_components(records)
    saved = native_poses._saved_poses(components)
    locators = {uid: f"{snapshot.pcb.relative_path}:{primary.board[key].line}"
                for uid, key, _ in components.values()}
    return saved, locators


def _pose_editor_issue(expected, actual=_NOT_OBSERVED):
    # The supported editor belongs to the installed reader profile; the
    # caller separately warrants which editor produced the retained bytes.
    if type(expected) is not str or not expected:
        return "independent_pose_editor_binding_required"
    if expected != jlc_adapter.StaticJLC.profile.tool_version:
        return "unsupported_pose_editor"
    if actual is not _NOT_OBSERVED and (type(actual) is not str or actual != expected):
        return "native_pose_observation_editor_mismatch"
    return None


def _freeze_snapshot(snapshot, fingerprint, observations, editor):
    issue = _pose_editor_issue(editor)
    if issue:
        raise _SnapshotPoseIssue(issue, "observations")
    # The independent Anchor's exact hash was checked before this stage.
    # The embedded legacy seal checks its declared cut, not producer identity.
    try:
        _, pcb, seal = nets.decode(observations)
        raw = json.loads(observations, parse_float=Decimal, object_pairs_hook=nets.unique_object)["value"]
        if (not seal or type(seal["schema"]) is not int or seal["schema"] != 1
                or seal["fingerprint"] != fingerprint
                or any(raw[side]["projectId"] != snapshot.matched_identity.project_id for side in ("sch", "pcb"))):
            raise _Unknown
    except _INVALID:
        raise _SnapshotPoseIssue("native_pose_observation_cut_or_project_unverified", "observations") from None
    issue = _pose_editor_issue(editor, seal["editor"])
    if issue:
        raise _SnapshotPoseIssue(issue, "observations")
    try:
        saved, locators = _snapshot_saved(snapshot)
        actual = _exact_poses(saved)
    except _INVALID:
        raise _SnapshotPoseIssue("saved_native_pose_unverified", "native_snapshot",
                                 snapshot.pcb.relative_path) from None
    try:
        native_poses._checked_poses(saved, raw["poses"], pcb)
    except _INVALID:
        raise _SnapshotPoseIssue("saved_and_observed_pose_evidence_unverified", "observations") from None
    return actual, locators


def _table(raw, coverage):
    # An unbound/invalid table can inform assembly_reconcile diagnostics but
    # never attests pose here. Only a uniquely occurring row can carry evidence.
    if coverage["binding"] != "MATCH":
        return None
    try:
        rows = assembly_reconcile._read_table(raw, bom=False)
    except _INVALID:
        return None
    refs = Counter(row["Designator"] for _, row in rows)
    return ({row["Designator"]: (line, row) for line, row in rows if refs[row["Designator"]] == 1},
            {ref for ref, count in refs.items() if count > 1})


def _pose(row):
    return dict(x_nm=placement.length(row["Mid X"]), y_nm=placement.length(row["Mid Y"]),
                rotation_mdeg=scaled_integer(row["Rotation"], "deg") % 360_000, layer=row["Layer"])


def _differences(actual, expected):
    with localcontext() as ctx:
        ctx.prec = 48
        ctx.traps[Inexact] = True
        differing = [key for key in ("x_nm", "y_nm") if
                     abs(actual[key] - expected[key]) > fabrication._POSITION_TOLERANCE_NM]
    differing.extend(key for key in ("rotation_mdeg", "layer") if actual[key] != expected[key])
    return tuple(differing)


def _check(actual, expected):
    try:
        differing = _differences(actual, expected)
    except ArithmeticError:
        return dict(status="UNKNOWN", reason="native_comparison_precision_unproven")
    return dict(status="MISMATCH" if differing else "MATCH", fields=differing)


def _position(projection, actual, uid, ref, *, localize=False):
    if projection is None:
        return dict(status="UNKNOWN", reason="position_table_unverified")
    rows, repeats = projection
    if ref in repeats:
        return dict(status="MISMATCH", reason="duplicate_position_identity")
    if ref not in rows:
        return dict(status="MISMATCH", reason="missing_position")
    line, row = rows[ref]
    # A legacy row with no UID column is keyed by the uniquely corroborated
    # current raw/export/plan identity, never by a ref across different versions.
    if "Unique ID" in row and row["Unique ID"] != uid:
        return dict(status="MISMATCH", reason="position_identity_mismatch", line=line)
    try:
        pose = _pose(row)
    except (ValueError, TypeError, ArithmeticError):
        result = dict(status="MISMATCH", reason="invalid_position", line=line)
        if localize:
            # Use the same parsers, only after the original parse refused.
            # A failed literal is not a measured offset or a physical mismatch.
            fields = []
            for field, parser, literal in (
                    ("x_nm", placement.length, row["Mid X"]),
                    ("y_nm", placement.length, row["Mid Y"]),
                    ("rotation_mdeg", lambda text: scaled_integer(text, "deg"), row["Rotation"])):
                try:
                    parser(literal)
                except (ValueError, TypeError, ArithmeticError):
                    fields.append(field)
            result["fields"] = tuple(fields)
        return result
    return _check(actual, pose) | {"line": line}


def _coordinate_source_issues(declared):
    """Localize a known invalid intent; do not grant coordinates or reparse a cut."""
    assembly = declared.get("assembly")
    if type(assembly) is not dict:
        return ()
    coordinates = assembly.get("coordinates")
    if type(coordinates) is not dict:
        return ("assembly_coordinate_contract_unverified",)
    issues = []
    for key, expected in assembly_plan._COORDINATES.items():
        if key not in coordinates:
            issues.append("assembly_coordinate_" + key + "_missing")
        elif coordinates[key] != expected:
            issues.append("assembly_coordinate_" + key + "_unverified")
    if coordinates.keys() - assembly_plan._COORDINATES.keys():
        issues.append("assembly_coordinate_contract_unverified")
    return tuple(issues)


def audit(root, design: bytes, tables: dict, *, report: bytes | None, observations: bytes | None,
          anchor: Anchor | None) -> dict:
    """Check one static candidate, in native-top axes, separately against each table.

    The sealed export must support the real native pose readback; a historical
    export without pose evidence cannot make a MATCH here. Both row and saved
    angles use exact millidegrees modulo one turn. Per-axis length tolerance
    is the existing fabrication tolerance, relative to the saved native center.
    """
    return _audit(design, tables, report=report, observations=observations, anchor=anchor,
                  read_poses=lambda fingerprint, data: (_freeze(root, fingerprint, data), {}))


def audit_snapshot(snapshot, design: bytes, tables: dict, *, report: bytes | None, observations: bytes | None,
                   anchor: Anchor | None, editor: str | None = None) -> dict:
    """Use the existing audit on one independently bound, immutable selected capture.

    There is no directory, path opening, or fallback to a newer file. The
    caller retains each original, the Anchor and the expected editor
    independently. The observation cannot grant support to its own editor. A proved
    table/pose comparison is not an editor, assembly or manufacturing claim.
    """
    return _audit(design, tables, report=report, observations=observations, anchor=anchor,
                  read_poses=lambda fingerprint, data: _freeze_snapshot(snapshot, fingerprint, data, editor),
                  snapshot=snapshot, scoped=True, editor=editor)


def _audit(design, tables, *, report, observations, anchor, read_poses, snapshot=None, scoped=False, editor=None):
    result = dict(status="UNKNOWN", native_status="UNKNOWN", items=(), reconciliation=None,
                  issues=(), coordinate_frame="native_top", write_authorized=False,
                  authorizes_manufacturing=False, unverified=_UNVERIFIED)

    def stop(reason, *, mismatch=False, role=None, locator=None):
        if mismatch:
            result["status"] = "MISMATCH"
        issue = {"reason": reason}
        if scoped:
            if role is not None:
                issue["role"] = role
            if locator is not None:
                issue["locator"] = locator
        result["issues"] = (issue,)
        return result

    if type(anchor) is not Anchor or not all(assembly_reconcile._sha(digest) for digest in
                                            (anchor.fingerprint, anchor.design_sha256,
                                             anchor.observations_sha256, anchor.report_sha256)):
        return stop("independent_candidate_binding_required", role="anchor")
    if scoped:
        issue, locator = _snapshot_gate(snapshot, anchor.fingerprint)
        if issue:
            return stop(issue, role="native_snapshot", locator=locator,
                        mismatch=issue == "native_snapshot_fingerprint_mismatch")
        issue = _pose_editor_issue(editor)
        if issue:
            return stop(issue, role="observations")
    if type(tables) is not dict:
        return stop("missing_table_inputs", role="tables")
    for label, content, wanted in (("design", design, anchor.design_sha256),
                                   ("verification_report", report, anchor.report_sha256),
                                   ("observations", observations, anchor.observations_sha256)):
        if type(content) is not bytes or not content:
            return stop("missing_" + label, role=label)
        if sha256(content).hexdigest() != wanted:
            return stop(label + "_digest_mismatch", mismatch=True, role=label)
    try:
        declared = json.loads(design.decode("utf-8-sig"), object_pairs_hook=nets.unique_object)
        if type(declared) is not dict:
            raise ValueError
    except _INVALID:
        return stop("invalid_design", role="design")
    held_tables = tables.copy()
    reconciled = assembly_reconcile.reconcile(declared, held_tables, expected_fingerprint=anchor.fingerprint,
                                              report=report, expected_report_sha256=anchor.report_sha256)
    result["reconciliation"] = reconciled
    # A manifest/plan binding failure occurs before any same-candidate table
    # is admitted. Do not try to resolve the unbound pose from the filesystem.
    if not reconciled["tables"]:
        result["status"] = reconciled["status"]
        stop("assembly_candidate_not_bound", role="tables")
        if scoped and reconciled["issues"] == ({"reason": "invalid_assembly_intent"},):
            reasons = _coordinate_source_issues(declared)
            if reasons:
                # The report passed its header/hash/cut gate. The original
                # invalid intent reason belongs to the held design, not that
                # report. Keep it first and avoid a duplicate in projection;
                # the lower reconciliation reader and its verdict are unchanged.
                result["reconciliation"] = dict(reconciled, issues=())
                result["issues"] = (
                    {"reason": "invalid_assembly_intent", "role": "design"},
                    *({"reason": reason, "role": "design"} for reason in reasons),
                    *result["issues"])
        return result
    if reconciled["status"] == "MISMATCH":
        result["status"] = "MISMATCH"

    try:
        plan = assembly_plan.resolve(declared, fingerprint=anchor.fingerprint)
        exact, locators = read_poses(anchor.fingerprint, observations)
        sch, pcb, _ = nets.decode(observations)
    except _SnapshotPoseIssue as issue:
        return stop(issue.reason, role=issue.role, locator=issue.locator)
    except _INVALID:
        return stop("native_pose_evidence_unavailable", role="observations")

    expected_ids = {item["object_id"]: item["designator"] for item in plan["items"]}
    if (any({uid: part.ref for uid, part in parts.items()} != expected_ids for parts in (sch, pcb))
            or {uid: pose["ref"] for uid, pose in exact.items()} != expected_ids):
        result["native_status"] = "MISMATCH"
        return stop("native_instance_identity_or_coverage_mismatch", mismatch=True, role="native_snapshot",
                    locator=snapshot.pcb.relative_path if scoped else None)
    result["native_status"] = "BOUND"

    cover = {row["table"]: row for row in reconciled["tables"]}
    tables_by_name = {name: _table(held_tables.get(name), cover[name]) for name in _TABLES}
    items = []
    for item in plan["items"]:
        uid, ref = item["object_id"], item["designator"]
        actual = exact[uid]
        assessed = {name: (_position(tables_by_name[name], actual, uid, ref, localize=scoped)
                           if name == "positions.tsv" or item["included"] else dict(status="NOT_APPLICABLE"))
                    for name in _TABLES}
        pose = {key: str(value) if key in ("x_nm", "y_nm") else value
                for key, value in actual.items() if key != "ref"}
        output = dict(object_id=uid, designator=ref, state=item["state"], installation=item["installation"],
                      actual=pose, plan=_check(actual, item["pose"]), tables=assessed)
        if uid in locators:
            output["saved_locator"] = locators[uid]
        items.append(output)
    result["items"] = tuple(items)

    statuses = {reconciled["status"]}
    for item in items:
        statuses.add(item["plan"]["status"])
        statuses.update(check["status"] for check in item["tables"].values())
    result["status"] = ("MISMATCH" if "MISMATCH" in statuses else "UNKNOWN" if "UNKNOWN" in statuses else "MATCH")
    return result
