"""R05b/T02: independently reconcile saved instance poses and two position tables.

Only read an already held candidate and its retained software receipts. This
does not generate, amend or release manufacturing data.
"""
from collections import Counter
import csv
from dataclasses import dataclass
from decimal import Inexact, localcontext
from hashlib import sha256
import json
from pathlib import Path

from . import assembly_plan, assembly_reconcile, fabrication, native_poses, nets, placement, project
from .constraints import scaled_integer


_TABLES = ("positions.tsv", "assembly-positions.tsv")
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
    actual = {}
    with localcontext() as ctx:
        ctx.prec = 48
        ctx.traps[Inexact] = True
        for ref, (uid, (x, y, angle, layer, locked)) in instances.items():
            actual[uid] = dict(ref=ref, x_nm=x * 25_400, y_nm=y * 25_400,
                               rotation_mdeg=angle, layer=fabrication._NATIVE_SIDES[layer], locked=locked)
    if root.is_symlink() or project.snapshot(root) != before:
        raise _Unknown
    return actual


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


def _position(projection, actual, uid, ref):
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
        return dict(status="MISMATCH", reason="invalid_position", line=line)
    return _check(actual, pose) | {"line": line}


def audit(root, design: bytes, tables: dict, *, report: bytes | None, observations: bytes | None,
          anchor: Anchor | None) -> dict:
    """Check one static candidate, in native-top axes, separately against each table.

    The sealed export must support the real native pose readback; a historical
    export without pose evidence cannot make a MATCH here. Both row and saved
    angles use exact millidegrees modulo one turn. Per-axis length tolerance
    is the existing fabrication tolerance, relative to the saved native center.
    """
    result = dict(status="UNKNOWN", native_status="UNKNOWN", items=(), reconciliation=None,
                  issues=(), coordinate_frame="native_top", write_authorized=False,
                  authorizes_manufacturing=False, unverified=_UNVERIFIED)

    def stop(reason, *, mismatch=False):
        if mismatch:
            result["status"] = "MISMATCH"
        result["issues"] = ({"reason": reason},)
        return result

    if type(anchor) is not Anchor or not all(assembly_reconcile._sha(digest) for digest in
                                            (anchor.fingerprint, anchor.design_sha256,
                                             anchor.observations_sha256, anchor.report_sha256)):
        return stop("independent_candidate_binding_required")
    if type(tables) is not dict:
        return stop("missing_table_inputs")
    for label, content, wanted in (("design", design, anchor.design_sha256),
                                   ("verification_report", report, anchor.report_sha256),
                                   ("observations", observations, anchor.observations_sha256)):
        if type(content) is not bytes or not content:
            return stop("missing_" + label)
        if sha256(content).hexdigest() != wanted:
            return stop(label + "_digest_mismatch", mismatch=True)
    try:
        declared = json.loads(design.decode("utf-8-sig"), object_pairs_hook=nets.unique_object)
        if type(declared) is not dict:
            raise ValueError
    except _INVALID:
        return stop("invalid_design")
    held_tables = tables.copy()
    reconciled = assembly_reconcile.reconcile(declared, held_tables, expected_fingerprint=anchor.fingerprint,
                                              report=report, expected_report_sha256=anchor.report_sha256)
    result["reconciliation"] = reconciled
    # A manifest/plan binding failure occurs before any same-candidate table
    # is admitted. Do not try to resolve the unbound pose from the filesystem.
    if not reconciled["tables"]:
        result["status"] = reconciled["status"]
        return stop("assembly_candidate_not_bound")
    if reconciled["status"] == "MISMATCH":
        result["status"] = "MISMATCH"

    try:
        plan = assembly_plan.resolve(declared, fingerprint=anchor.fingerprint)
        exact = _freeze(root, anchor.fingerprint, observations)
        sch, pcb, _ = nets.decode(observations)
    except _INVALID:
        return stop("native_pose_evidence_unavailable")

    expected_ids = {item["object_id"]: item["designator"] for item in plan["items"]}
    if (any({uid: part.ref for uid, part in parts.items()} != expected_ids for parts in (sch, pcb))
            or {uid: pose["ref"] for uid, pose in exact.items()} != expected_ids):
        result["native_status"] = "MISMATCH"
        return stop("native_instance_identity_or_coverage_mismatch", mismatch=True)
    result["native_status"] = "BOUND"

    cover = {row["table"]: row for row in reconciled["tables"]}
    tables_by_name = {name: _table(held_tables.get(name), cover[name]) for name in _TABLES}
    items = []
    for item in plan["items"]:
        uid, ref = item["object_id"], item["designator"]
        actual = exact[uid]
        assessed = {name: (_position(tables_by_name[name], actual, uid, ref)
                           if name == "positions.tsv" or item["included"] else dict(status="NOT_APPLICABLE"))
                    for name in _TABLES}
        pose = {key: str(value) if key in ("x_nm", "y_nm") else value
                for key, value in actual.items() if key != "ref"}
        items.append(dict(object_id=uid, designator=ref, state=item["state"], installation=item["installation"],
                          actual=pose, plan=_check(actual, item["pose"]), tables=assessed))
    result["items"] = tuple(items)

    statuses = {reconciled["status"]}
    for item in items:
        statuses.add(item["plan"]["status"])
        statuses.update(check["status"] for check in item["tables"].values())
    result["status"] = ("MISMATCH" if "MISMATCH" in statuses else "UNKNOWN" if "UNKNOWN" in statuses else "MATCH")
    return result
