"""Scoped impact of independently reviewed assembly variants on published table bytes."""

from dataclasses import dataclass, replace
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import re
import stat

from . import assembly_plan, assembly_reconcile, assembly_variant_delta, nets


_TABLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")
_MISSING = {"missing_table_binding", "missing_table", "invalid_table_input"}
_CROSS_DOMAIN_MATERIAL = "saved_instance_material_cross_domain_mismatch"
_LOCAL_MATERIAL = "conflicting_saved_material_declarations"
_ERRORS = (ValueError, TypeError, KeyError, AttributeError, OSError, ArithmeticError, RecursionError)


@dataclass(frozen=True)
class Delivery:
    candidate: assembly_variant_delta.Candidate
    report: bytes | None
    tables: dict[str, bytes]


@dataclass(frozen=True)
class Review:
    """Current permission to inspect the exact candidate and any pinned whole report.

    tables narrows the table bytes and the results that may be considered. The
    trusted custodian, not Delivery, supplies this approval and the original
    checksums. A report pin allows reading the whole existing report, not
    arbitrary files it names. No external access or file lookup is performed.
    """
    root: Path
    anchors: assembly_variant_delta.Anchors
    report_sha256: str | None
    tables: tuple[str, ...]


@dataclass(frozen=True)
class Authority:
    before: Review
    after: Review


@dataclass(frozen=True)
class Check:
    status: str
    reason: str | None = None


@dataclass(frozen=True)
class Table:
    table: str
    before: Check
    after: Check
    byte_relation: str
    prior_use: str
    impact: tuple[str, ...]


@dataclass(frozen=True)
class Report:
    status: str
    tables: tuple[Table, ...] = ()
    reason: str | None = None
    authorizes_manufacturing: bool = False


def _sha(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _review(value):
    if type(value) is not Review or type(value.anchors) is not assembly_variant_delta.Anchors:
        return False
    evidence = value.anchors
    return (isinstance(value.root, Path) and value.root.is_absolute() and bool(value.root.name)
            and ".." not in value.root.parts
            and all(map(_sha, (evidence.fingerprint, evidence.design_sha256, evidence.observations_sha256)))
            and all(type(field) is str and field and field == field.strip() and field.isprintable()
                    for field in (evidence.project_id, evidence.pcb_id, evidence.frame_scope, evidence.variant))
            and (value.report_sha256 is None or _sha(value.report_sha256))
            and type(value.tables) is tuple
            and all(type(name) is str and name in _TABLES for name in value.tables)
            and len(set(value.tables)) == len(value.tables))


def _authority(authorize):
    try:
        current = authorize()
    except Exception:
        return None  # never expose authorization backend details
    if type(current) is Authority and _review(current.before) and _review(current.after):
        return current
    return None


def _scope(current):
    return tuple(name for name in _TABLES if name in current.before.tables and name in current.after.tables)


def _pin(current):
    # Changes to a table outside the joint disclosure scope do not become
    # observable. Changes to either trusted source or whole report do.
    return (_scope(current), *((side.root, side.anchors, side.report_sha256)
                               for side in (current.before, current.after)))


def _safe_root(root):
    # Metadata of the approved path and its ancestors only. Do not follow a
    # redirected candidate path before the whole-root native reader.
    for path in (*reversed(root.parents), root):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            return False
    return True


def _nonfinite(_):
    raise ValueError("non-finite JSON")


def _float(value):
    result = float(value)
    if not isfinite(result):
        _nonfinite(value)
    return result


def _intent(delivery, review):
    raw = delivery.candidate.design
    if type(raw) is not bytes:
        return None, None, Check("UNKNOWN", "intent_unavailable")
    if sha256(raw).hexdigest() != review.anchors.design_sha256:
        return None, None, Check("MISMATCH", "intent_digest_mismatch")
    try:
        design = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=nets.unique_object,
                            parse_float=_float, parse_constant=_nonfinite)
        if type(design) is not dict:
            raise ValueError
        if (design.get("revision"), design.get("variant")) != (review.anchors.fingerprint, review.anchors.variant):
            return None, None, Check("MISMATCH", "intent_version_mismatch")
        plan = assembly_plan.resolve(design, fingerprint=review.anchors.fingerprint)
    except _ERRORS:
        return None, None, Check("UNKNOWN", "intent_unverified")
    return design, {item["object_id"]: item for item in plan["items"]}, None


def _reconcile(delivery, review, names):
    design, plan, issue = _intent(delivery, review)
    if issue:
        return dict.fromkeys(names, issue), {}, plan
    try:
        # A report requires its own independent pin. An unpinned report
        # cannot confer read permission or a meaning on table bytes.
        report = delivery.report if review.report_sha256 is not None else None
        tables = {name: delivery.tables.get(name) for name in names} if report is not None else {}
        result = assembly_reconcile.reconcile(design, tables, expected_fingerprint=review.anchors.fingerprint,
                    report=report, expected_report_sha256=review.report_sha256)
    except _ERRORS:
        return dict.fromkeys(names, Check("UNKNOWN", "table_evidence_unverified")), {}, plan
    coverage = {row["table"]: row["binding"] for row in result["tables"] if row["table"] in names}
    if not coverage:
        # Known report/checker codes only. No rows, counts, identities or
        # fingerprints from the full verification report are forwarded.
        return dict.fromkeys(names, Check(result["status"], result["issues"][0]["reason"])), {}, plan
    issues = {name: {issue["reason"] for issue in result["issues"] if issue.get("table") == name}
              for name in names}
    checks = {}
    for name in names:
        bad = issues[name] - _MISSING - {"native_row_mismatch"}
        if bad:
            reason = "table_digest_mismatch" if "table_digest_mismatch" in bad else "table_content_mismatch"
            checks[name] = Check("MISMATCH", reason)
        elif issues[name] & _MISSING or coverage.get(name) != "MATCH":
            checks[name] = Check("UNKNOWN", "table_binding_unavailable")
        else:
            checks[name] = Check("MATCH")
        if name.startswith("assembly-") and checks[name].status == "MATCH":
            native = checks.get(name.removeprefix("assembly-"))
            if native is None or native.status != "MATCH":
                checks[name] = Check("UNKNOWN", "source_table_unverified")
            elif "native_row_mismatch" in issues[name]:
                checks[name] = Check("MISMATCH", "source_table_row_mismatch")
    stable = {name: tables[name] for name in names if checks[name].status == "MATCH"}
    return checks, stable, plan


def _covered(name, items):
    return {uid: item for uid, item in items.items()
            if not name.startswith("assembly-") or item["included"]}


def _material_conflicts(delta):
    # The native comparator alone admits located conflicts. Never use its
    # raw details as table keys or disclose them through this projection.
    cross = {"before": set(), "after": set()}
    local = {"before": set(), "after": set()}
    unrelated = []
    for issue in delta["issues"]:
        side, uid = issue.get("side"), issue.get("object_id")
        reason = issue.get("reason")
        if (reason in (_CROSS_DOMAIN_MATERIAL, _LOCAL_MATERIAL)
                and issue.get("field") == "Manufacturer Part"
                and side in cross and type(uid) is str and uid):
            (cross if reason == _CROSS_DOMAIN_MATERIAL else local)[side].add(uid)
        else:
            unrelated.append(issue)
    return cross, local, unrelated


def _proved_pad_mismatch_sides(delta):
    if delta["status"] != "MISMATCH":
        return set()
    issues = delta["issues"]
    return {issue["side"] for issue in issues
            if issue.get("side") in ("before", "after")
            and issue.get("reason") == "saved_pad_vs_independent_design_mismatch"
            # A sole old-style blocker uses the comparator's overall status.
            # A combined report instead carries the blocker's original status.
            and issue.get("status", "MISMATCH" if len(issues) == 1 else None) == "MISMATCH"}


def _impact(name, delta, before, after, *, qualified_partial=False):
    comparable = delta.get("coordinates") is not None
    if not (comparable or qualified_partial) or before is None or after is None:
        return (), False
    old, new = (_covered(name, plan) for plan in (before, after))
    visible = old.keys() | new.keys()
    bom = name.endswith("bom.tsv")
    changes = set()
    # A same-display substitute does not establish a row-content error.
    stale = {item["designator"] for item in old.values()} != {item["designator"] for item in new.values()}
    if comparable:
        membership_changed = old.keys() != new.keys()
    else:
        # Only membership changes attached to a qualified native fact may
        # survive the original whole-request refusal.
        witnessed = {row["object_id"] for row in delta["changes"] if "assembly" in row}
        witnessed.update(row["object_id"] for row in delta["engineering_changes"]
                         if row["kind"] in ("component_added", "component_removed"))
        membership_changed = bool((old.keys() ^ new.keys()) & witnessed)
    if membership_changed:
        changes.add("machine_membership_changed" if name.startswith("assembly-") else "instance_coverage_changed")

    def same_row(uid):
        return uid in old and uid in new and old[uid]["designator"] == new[uid]["designator"]
    for change in delta["changes"]:
        uid = change["object_id"]
        if uid not in visible:
            continue
        if "designator" in change:
            changes.add("designator_changed")
        if not bom and "pose" in change:
            a, b = (change["pose"][side] for side in ("before", "after"))
            if any(a[key] != b[key] for key in ("x_mil", "y_mil", "layer", "rotation_mdeg")):
                changes.add("pose_changed")
                if same_row(uid):
                    x, y = old[uid]["pose"], new[uid]["pose"]
                    stale |= (x["layer"], x["rotation_mdeg"]) != (y["layer"], y["rotation_mdeg"])
        if not bom and "physical_pads" in change:
            changes.add("physical_pad_projection_changed")
    for change in delta["engineering_changes"]:
        if change["object_id"] not in visible:
            continue
        kind = change["kind"]
        if kind == "manufacturer_part_changed" and bom and comparable:
            changes.add("material_changed")
        elif kind == "value_changed":
            changes.add("value_changed")
            stale |= same_row(change["object_id"])
        elif kind == "footprint_definition_changed":
            changes.add("footprint_definition_changed")
        elif not bom and kind in ("pin_declaration_changed", "local_pad_definition_changed"):
            changes.add("physical_pad_projection_changed")
    if bom and comparable and visible.intersection(delta["material_unknown"]):
        changes.add("material_unverified")
    return tuple(sorted(changes)), stale


def audit(before: Delivery, after: Delivery, *, authorize) -> Report:
    """Compare two independently approved versions, not an issuance decision.

    The trusted local authorize() returns both current Reviews in one view.
    The public projection is the intersection of the two per-table permits.
    Each candidate requires whole-root authority for assembly_variant_delta;
    each report requires whole-byte authority, independent of the table
    disclosure scope. This routine reads no table/report path. Repeated
    authorization checks do not lock a filesystem or a live authorization
    service for the duration of an upstream call.

    A table Check verifies only that side's existing reconciliation contract.
    prior_use concerns the exact old table, not equivalence of unbound rows.
    NOT_CURRENT_BYTES does not claim a semantic defect, e.g. for row reorder.
    BOM manufacturer part identity is not attested by that table contract;
    independent material changes, conflicts or gaps require review even with
    equal bytes. A direct native conflict is disclosed only for the authorized
    BOM that covers that stable UID on the affected version side. A
    diagnostic on an incomparable pair additionally requires that side's
    named table to reconcile, and neither opens comparison nor permits reuse.
    """
    authority = _authority(authorize)
    if authority is None or not _scope(authority):
        return Report("UNKNOWN", reason="current_authority_unavailable")
    pinned, names = _pin(authority), _scope(authority)
    for value, review in ((before, authority.before), (after, authority.after)):
        if (type(value) is not Delivery or type(value.candidate) is not assembly_variant_delta.Candidate
                or type(value.tables) is not dict or not isinstance(value.candidate.root, Path)
                or value.candidate.root != review.root):
            return Report("UNKNOWN", reason="current_authority_unavailable")

    def current():
        reviewed = _authority(authorize)
        return reviewed is not None and _pin(reviewed) == pinned

    def withdrawn():
        return Report("UNKNOWN", reason="current_authority_unavailable")

    for review in (authority.before, authority.after):
        try:
            available = _safe_root(review.root)
        except OSError:
            available = False
        if not current():
            return withdrawn()
        if not available:
            return Report("UNKNOWN", reason="candidate_scope_unverified")
    def read_delta():
        return assembly_variant_delta.compare(before.candidate, after.candidate,
            before_anchors=authority.before.anchors, after_anchors=authority.after.anchors)

    delta = read_delta()
    if not current():
        return withdrawn()
    old, old_bytes, old_plan = _reconcile(before, authority.before, names)
    if not current():
        return withdrawn()
    new, new_bytes, new_plan = _reconcile(after, authority.after, names)
    comparable = delta.get("coordinates") is not None
    cross, local, unrelated = _material_conflicts(delta)
    # Located facts do not make an old refused comparison comparable. A
    # retained later blocker carries its original severity; a scoped cross
    # issue must not silently raise that unrelated UNKNOWN to MISMATCH.
    bounded_diagnostics = not comparable and any((*cross.values(), *local.values()))
    if bounded_diagnostics:
        other_mismatch = any(issue.get("status") == "MISMATCH" for issue in unrelated)
    else:
        other_mismatch = delta["status"] == "MISMATCH" and (bool(unrelated) or not delta["issues"])
    qualified_partial = bounded_diagnostics and any(local.values()) and not unrelated
    scoped_cross = False
    rows = []
    for name in names:
        impact, stale = _impact(name, delta, old_plan, new_plan, qualified_partial=qualified_partial)
        if name.endswith("bom.tsv"):
            covered_cross = covered_local = False
            for side, plan, checks in (("before", old_plan, old), ("after", new_plan, new)):
                # A36 diagnostic-only projections need a verified named table
                # on the exact side, including the native source check for a
                # supplemental BOM. Comparable A35 behavior is unchanged.
                if plan is None or (bounded_diagnostics and checks[name].status != "MATCH"):
                    continue
                covered = _covered(name, plan)
                covered_cross |= bool(cross[side].intersection(covered))
                covered_local |= bool(local[side].intersection(covered))
            if covered_cross or covered_local:
                impact = tuple(sorted((*impact, "material_conflict")))
            scoped_cross |= covered_cross
        relation = "UNKNOWN"
        if comparable and name in old_bytes and name in new_bytes:
            relation = "SAME" if old_bytes[name] == new_bytes[name] else "DIFFERENT"
        prior = "UNKNOWN"
        if comparable and old[name].status == "MATCH":
            if stale:
                prior = "STALE"
            elif {"material_changed", "material_conflict", "material_unverified"}.intersection(impact):
                prior = "RECHECK"
            elif relation == "DIFFERENT":
                prior = "NOT_CURRENT_BYTES"
            elif relation == "SAME":
                prior = "RECHECK" if impact else "MATCH"
            elif impact:
                prior = "RECHECK"
        rows.append(Table(name, old[name], new[name], relation, prior, impact))
    if bounded_diagnostics and any(row.impact for row in rows):
        if not current():
            return withdrawn()
        # The ordinary comparator rechecks both independently pinned roots.
        # Table reconciliation can outlive the first capture; only publish
        # these new diagnostic-only facts if the complete proof still agrees.
        closed = read_delta()
        if closed != delta:
            rows = [replace(row, impact=()) for row in rows]
            scoped_cross = False
            # Retain only the independent pad failure re-established on the
            # same side. A version mismatch is not a new pad observation.
            other_mismatch = bool(_proved_pad_mismatch_sides(delta) & _proved_pad_mismatch_sides(closed))

    checks = {check.status for row in rows for check in (row.before, row.after)}
    status = ("MISMATCH" if "MISMATCH" in checks or other_mismatch or scoped_cross
              else "UNKNOWN" if "UNKNOWN" in checks or not comparable
              else "REVIEW" if any(row.prior_use != "MATCH" for row in rows) else "MATCH")
    report = Report(status, tuple(rows), None if comparable else "candidate_comparison_unverified")
    return report if current() else withdrawn()
