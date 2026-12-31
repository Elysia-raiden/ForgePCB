"""Read-only handoff of independently retained assembly original bytes."""

from collections import Counter
import csv
from dataclasses import dataclass, field
from hashlib import sha256
import json

from . import assembly_reconcile, nets
from .native_file_endpoints import PinnedAssemblyIntent, _body_is_pinned, _matched_file_cut, _matches_native
from .native_files import NativeFileIdentity, NativeFileSnapshot


TABLE_ROLES = assembly_reconcile._TABLES
_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)
_UNKNOWN = {"missing_report_binding", "unverified_fabrication_report", "invalid_assembly_intent",
            "missing_table_binding", "missing_table", "invalid_table_input"}


@dataclass(frozen=True)
class PinnedVerificationReport:
    source_id: str
    location: str
    data: bytes = field(repr=False)
    expected_sha256: str
    project_id: str
    revision: str
    native_fingerprint: str


@dataclass(frozen=True)
class CapturedAssemblyTable:
    role: str
    location: str
    data: bytes = field(repr=False)


def _label(value):
    return type(value) is str and value == value.strip() and value.isprintable() and 0 < len(value) <= 512


def _issue(state, reason, slot, *, location=None, original=None):
    original = original or {}
    next_step = ("select_independently_retained_verification_report" if slot == "verification_report"
                 else "compare_independently_retained_identity" if slot == "native_files"
                 else "select_same_cut_assembly_intent" if slot == "assembly_intent"
                 else "check_same_cut_original_assembly_table")
    return dict(state=state, reason=reason, input=slot, file=location,
                line=original.get("line"), object_id=original.get("object_id"),
                object_ref=original.get("designator"), next_step=next_step)


_PROCUREMENT_LIMIT = 4
_PROCUREMENT_REASON = "shared_supplier_part_different_values"


def _bom_locations(raw):
    """Locate unique designators using the original parser's physical line numbers."""
    if type(raw) is not bytes:
        return {}
    try:
        rows = assembly_reconcile._read_table(raw, bom=True)
    except (ValueError, csv.Error):
        return {}
    locations = {}
    for line, row in rows:
        ref = row["Designator"]
        locations[ref] = None if ref in locations else line
    return locations


def _procurement_reviews(rows, bom):
    """Return advisory locations only; keep both group and member lists bounded."""
    if type(rows) is not tuple:
        return None
    locations = _bom_locations(bom)
    items, total = [], 0
    for row in rows:
        if (type(row) is not dict or row.get("reason") != _PROCUREMENT_REASON
                or row.get("table") != "bom.tsv"):
            continue
        refs = row.get("designators")
        if (type(refs) is not tuple or len(refs) < 2 or any(
                not _label(ref) or len(ref) > 180 for ref in refs) or len(set(refs)) != len(refs)):
            continue
        total += 1
        if len(items) < _PROCUREMENT_LIMIT:
            visible = refs[:_PROCUREMENT_LIMIT]
            items.append(dict(reason=_PROCUREMENT_REASON, table="bom.tsv", designators=visible,
                              designators_total=len(refs), designators_omitted=len(refs)-len(visible),
                              locations=tuple(dict(designator=ref, line=locations.get(ref))
                                              for ref in visible),
                              locations_omitted=len(refs)-len(visible)))
    return dict(total=total, omitted=total-len(items), items=tuple(items)) if total else None


def _result(state, *, fingerprint=None, issues=(), report=None, bom=None, bom_location=None):
    report = report or {}
    result = dict(state=state, status="UNKNOWN" if state == "UNVERIFIED" else state,
                  scope="caller_retained_assembly_tables_only", fingerprint=fingerprint,
                  issues=tuple(issues), tables=report.get("tables", ()), exclusions=report.get("exclusions", ()),
                  variant=report.get("variant"), authorizes_manufacturing=False)
    if (state == "MATCH" and report.get("status") == "MATCH" and assembly_reconcile._sha(fingerprint)
            and fingerprint == report.get("fingerprint")):
        reviews = _procurement_reviews(report.get("procurement_reviews"), bom)
        material = report.get("material_presence")
        if material is not None and _label(bom_location) and len(bom_location) <= 230:
            # Independent MATCH only. Preserve the established conflict
            # counts/locations; this is a separate bounded reference group.
            reviews = (reviews or dict(total=0, omitted=0, items=())) | {
                "material_presence": dict(material, file=bom_location)}
        if reviews is not None:
            result["procurement_reviews"] = reviews
    return result


def _report_gate(snapshot, report):
    """Cheap header fence for callers deciding whether to capture any TSVs."""
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        return _issue("UNVERIFIED", "independent_native_identity_required", "native_files"), None, ()
    files = snapshot.entry, *snapshot.pages, snapshot.pcb
    try:
        if (snapshot.project_name != snapshot.matched_identity.project_name or snapshot.entry.role != "ENTRY"
                or snapshot.pcb.role != "PCB" or any(row.role != "SCHEMATIC" for row in snapshot.pages)
                or not _matched_file_cut(snapshot, files)):
            raise ValueError
    except _ERRORS:
        return _issue("UNVERIFIED", "native_file_cut_unverified", "native_files"), None, ()
    fingerprint = snapshot.observed_fingerprint
    loc = report.location if type(report) is PinnedVerificationReport and _label(report.location) else None

    def stop(reason, *, state="UNVERIFIED"):
        return _issue(state, reason, "verification_report", location=loc), fingerprint, ()

    if report is None:
        return stop("independent_verification_report_missing")
    if (type(report) is not PinnedVerificationReport or loc is None or not _label(report.source_id)
            or not assembly_reconcile._sha(report.expected_sha256)):
        return stop("independent_verification_report_binding_missing")
    identity = snapshot.matched_identity
    if ((report.project_id, report.revision, report.native_fingerprint)
            != (identity.project_id, identity.revision, fingerprint) or _matches_native(report, files)):
        return stop("verification_report_source_or_cut_unverified")
    if type(report.data) is not bytes:
        return stop("independent_verification_report_missing")
    if sha256(report.data).hexdigest() != report.expected_sha256:
        return stop("report_digest_mismatch", state="MISMATCH")
    try:
        declared = json.loads(report.data.decode("utf-8-sig"), object_pairs_hook=nets.unique_object)
    except _ERRORS:
        declared = None
    # This is only the existing report header/byte fence, not a design or
    # table verification. In particular the four hashes are not filled here.
    if (type(declared) is not dict or declared.get("scope") != "timer_export_checks"
            or declared.get("status") != "PASS" or declared.get("release") != "REVIEW"
            or not assembly_reconcile._sha(declared.get("fingerprint"))
            or type(declared.get("files")) is not dict):
        return stop("unverified_fabrication_report")
    if declared["fingerprint"] != fingerprint:
        return stop("candidate_version_mismatch", state="MISMATCH")
    return None, fingerprint, tuple(role for role in TABLE_ROLES
                                    if assembly_reconcile._sha(declared["files"].get(role)))


def report_is_usable(snapshot, verification_report) -> bool:
    """Avoid opening tables before the independently retained report header is usable."""
    return _report_gate(snapshot, verification_report)[0] is None


def bound_table_roles(snapshot, verification_report) -> tuple[str, ...]:
    """Only these exact names are bound by the validated report before capture."""
    return _report_gate(snapshot, verification_report)[2]


def _select_tables(tables, occupied):
    """Quarantine every participant of a role or locator collision before selection."""
    candidates = []
    for item in tables if type(tables) is tuple else (None,):
        if type(item) is CapturedAssemblyTable:
            role = item.role if type(item.role) is str and item.role in TABLE_ROLES else None
            location = item.location if _label(item.location) else None
        else:
            role, location = None, None
        candidates.append((item, role, location))
    roles = Counter(role for _, role, _ in candidates if role is not None)
    locations = Counter(location for _, _, location in candidates if location is not None)
    selected, rejected, quarantined = {}, set(), set()
    for item, role, location in candidates:
        if (role is None or location is None or location in occupied
                or roles[role] != 1 or locations[location] != 1):
            rejected.add((role or "assembly_tables", location))
            if role is not None:
                quarantined.add(role)
        else:
            selected[role] = item
    issues = [
        _issue("UNVERIFIED", "assembly_table_role_or_source_unverified", role, location=location)
        for role, location in sorted(rejected, key=lambda slot: (slot[0], slot[1] or ""))
    ]
    return selected, quarantined, issues


def read_reconciliation(snapshot, *, assembly_intent: PinnedAssemblyIntent | None = None,
                        verification_report: PinnedVerificationReport | None = None,
                        tables: tuple[CapturedAssemblyTable, ...] = ()) -> dict:
    """Reconcile the supplied original byte cut; never export or certify fabrication."""
    issue, fingerprint, _ = _report_gate(snapshot, verification_report)
    if issue is not None:
        return _result(issue["state"], fingerprint=fingerprint, issues=(issue,))
    files = snapshot.entry, *snapshot.pages, snapshot.pcb
    loc = (assembly_intent.location if type(assembly_intent) is PinnedAssemblyIntent
           and _label(assembly_intent.location) else None)

    def intent_stop(reason):
        return _result("UNVERIFIED", fingerprint=fingerprint,
                       issues=(_issue("UNVERIFIED", reason, "assembly_intent", location=loc),))

    if assembly_intent is None:
        return intent_stop("independent_assembly_intent_missing")
    if (loc is None or not _body_is_pinned(assembly_intent) or _matches_native(assembly_intent, files)
            or (assembly_intent.revision, assembly_intent.native_fingerprint)
            != (snapshot.matched_identity.revision, fingerprint)):
        return intent_stop("assembly_intent_source_or_cut_unverified")
    if (assembly_intent.location == verification_report.location
            or assembly_intent.source_id == verification_report.source_id
            or assembly_intent.expected_sha256 == verification_report.expected_sha256):
        return intent_stop("assembly_intent_and_report_not_independent")
    try:
        design = json.loads(assembly_intent.data, object_pairs_hook=nets.unique_object)
        if type(design) is not dict:
            raise ValueError
    except _ERRORS:
        return intent_stop("invalid_assembly_intent")

    occupied = {loc, verification_report.location, *(row.relative_path for row in files)}
    selected, quarantined, issues = _select_tables(tables, occupied)
    supplied = {role: item.data for role, item in selected.items()}
    locations = {role: item.location for role, item in selected.items()}
    uncertain_inputs = bool(issues)

    checked = assembly_reconcile.reconcile(
        design, supplied, expected_fingerprint=fingerprint, report=verification_report.data,
        expected_report_sha256=verification_report.expected_sha256, review_material_fields=True,
        review_plan_locations=not uncertain_inputs and len(loc) <= 230)
    for item in checked["issues"]:
        reason = item["reason"]
        role = item.get("table")
        if reason == "missing_table" and role in quarantined:
            continue  # Keep the more precise role/locator issue, not a duplicate.
        state = "UNVERIFIED" if reason in _UNKNOWN else "MISMATCH"
        if role is not None:
            slot, location = role, locations.get(role)
        elif reason in ("invalid_assembly_intent", "manifest_assembly_intent_mismatch", "candidate_version_mismatch"):
            # The report's actual internal fingerprint already matched in the
            # header gate. A remaining version disagreement is in the design.
            slot, location = "assembly_intent", loc
        else:
            slot, location = "verification_report", verification_report.location
        issue = _issue(state, reason, slot, location=location, original=item)
        reference = item.get("plan_reference")
        if (not uncertain_inputs and reference is not None and reference.get("object_id") == issue["object_id"]
                and reason in {"missing_part", "unexpected_dnp", "unexpected_hand"}):
            issue["plan_reference"] = dict(reference, input="assembly_intent", file=loc)
        issues.append(issue)
    state = checked["status"]
    if state == "UNKNOWN" or (state == "MATCH" and uncertain_inputs):
        state = "UNVERIFIED"
    # Only MATCH projections can use the already-admitted original in-memory BOM.
    result = _result(state, fingerprint=fingerprint, issues=issues, report=checked,
                     bom=supplied.get("bom.tsv"), bom_location=locations.get("bom.tsv"))
    exclusions = checked.get("plan_exclusions")
    if state == "MATCH" and checked.get("fingerprint") == fingerprint and exclusions is not None:
        result["plan_exclusions"] = dict(state="REFERENCE_ONLY", scope="not_in_machine_tables",
                                         total=exclusions["total"], omitted=exclusions["omitted"],
                                         items=tuple(dict(designator=row["designator"], object_id=row["object_id"],
                                                          state=row["state"], installation=row["installation"],
                                                          plan_reference=dict(input="assembly_intent", file=loc,
                                                                              pointer=row["pointer"], object_id=row["object_id"],
                                                                              state=row["state"], installation=row["installation"]))
                                                     for row in exclusions["items"]))
    return result
