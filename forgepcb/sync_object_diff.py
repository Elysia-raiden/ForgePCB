"""All-observed-object literal diagnostics for an already registered sync pair.

No recorder or permission mechanism lives here. Completeness declarations bound
the interpretation of omission; they do not prove the editor's physical model.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

ROLES = ("before_schematic", "before_pcb", "after_schematic", "after_pcb")
DOMAINS = ("properties", "pins", "structure")
DETAIL_CATEGORIES = ("changes", "reference_uid_changes", "observed_literal_only_differences",
                     "historical_differences", "unknown", "objects")
_DETAIL_MAX = 32
_CELL_JSON_MAX = 2048


@dataclass(frozen=True, slots=True)
class RoleCoverage:
    """Caller-held capture declaration; false means omission is not evidence."""
    inventory: bool = False
    properties: bool = False
    pins: bool = False
    structure: bool = False
    source: str | None = None

    def __post_init__(self):
        flags = (self.inventory, self.properties, self.pins, self.structure)
        if any(type(flag) is not bool for flag in flags):
            raise ValueError("invalid object coverage flag")
        if self.source is not None and (
                type(self.source) is not str or not 0 < len(self.source) <= 160
                or self.source.strip() != self.source or not self.source.isprintable()):
            raise ValueError("invalid object coverage source")
        if any(flags) and self.source is None:
            raise ValueError("complete object coverage needs a source declaration")


@dataclass(frozen=True, slots=True)
class ObjectCoverage:
    """Independent per-cut declarations, never inferred from counts or labels."""
    before_schematic: RoleCoverage = RoleCoverage()
    before_pcb: RoleCoverage = RoleCoverage()
    after_schematic: RoleCoverage = RoleCoverage()
    after_pcb: RoleCoverage = RoleCoverage()

    def __post_init__(self):
        if any(type(getattr(self, role)) is not RoleCoverage for role in ROLES):
            raise ValueError("invalid object coverage role")


@dataclass(frozen=True, slots=True)
class ObjectDetailQuery:
    """An explicit bounded page over one category of freshly registered rows."""
    category: str
    offset: int = 0
    limit: int = 8

    def __post_init__(self):
        if (type(self.category) is not str or self.category not in DETAIL_CATEGORIES
                or type(self.offset) is not int or not 0 <= self.offset <= 10_000_000
                or type(self.limit) is not int or not 1 <= self.limit <= _DETAIL_MAX):
            raise ValueError("invalid bounded object detail query")


_UNKNOWN = object()
_ABSENT = object()
_BINDINGS = {"Designator", "Device", "Footprint", "Symbol", "3D Model",
             "Primitive ID", "PrimitiveId", "Unique ID"}


def _values(part, domain):
    if part is None:
        return {}
    if domain == "properties":
        return part["props"]
    if domain == "pins":
        return part["pinInfoMap"]
    return {key: value for key, value in part.items() if key not in ("props", "pinInfoMap")}


def _wire(value, number_type):
    """JSON-compatible typed tree; original number spelling survives reporting."""
    if value is _UNKNOWN:
        return {"state": "UNKNOWN"}
    if value is _ABSENT:
        return {"state": "ABSENT"}
    if type(value) is number_type:
        return {"state": "PRESENT", "kind": "number", "literal": value.literal}
    if value is None:
        return {"state": "PRESENT", "kind": "null", "value": None}
    if type(value) is str:
        return {"state": "PRESENT", "kind": "string", "value": value}
    if type(value) is bool:
        return {"state": "PRESENT", "kind": "boolean", "value": value}
    if type(value) is list:
        return {"state": "PRESENT", "kind": "array",
                "value": [_wire(item, number_type) for item in value]}
    if type(value) is dict:
        return {"state": "PRESENT", "kind": "object",
                "value": {key: _wire(item, number_type) for key, item in value.items()}}
    raise ValueError("unrecognized lossless JSON declaration")


def _cell(part, coverage, domain, field):
    if part is None:
        return _ABSENT if coverage.inventory else _UNKNOWN
    values = _values(part, domain)
    return values[field] if field in values else (
        _ABSENT if getattr(coverage, domain) else _UNKNOWN)


def _known(*cells):
    return all(cell is not _UNKNOWN for cell in cells)


def _origin(cells):
    pre_s, pre_p, post_s, post_p = cells
    if not _known(*cells):
        return "UNKNOWN_SOURCE"
    if pre_s == pre_p:
        return "NEW_LITERAL_DIFFERENCE" if post_s != post_p else "NO_PREEXISTING_DIFFERENCE"
    if post_s == post_p:
        return "HISTORICAL_DIFFERENCE_RESOLVED"
    if (pre_s, pre_p) == (post_s, post_p):
        return "HISTORICAL_DIFFERENCE_UNCHANGED"
    return "HISTORICAL_DIFFERENCE_CHANGED"


def _membership(part, coverage):
    return ("PRESENT" if part is not None else
            "ABSENT" if coverage.inventory else "UNKNOWN")


def _collect(sides, *, coverage, uid, previous, expected, number_type, bindings,
             selected_protection=()):
    """Use exactly four already validated role-ordered lossless dictionaries.

    All observed UIDs are compared, not just the target or an explicit paste
    roster. Only the exact requested PCB Value transition is excluded from the
    unexpected findings. A literal absence is uncertain if the corresponding
    capture declaration is incomplete.
    """
    if type(coverage) is not ObjectCoverage:
        raise ValueError("expected object coverage declarations")
    cover = tuple(getattr(coverage, role) for role in ROLES)
    pools = tuple(side["components"] for side in sides)
    roster = sorted(set().union(*(pool.keys() for pool in pools)))
    records, events, historical, unknown, replacements, literal_only = [], [], [], [], [], []
    per_role = {}
    for role, c, pool in zip(ROLES, cover, pools):
        per_role[role] = dict(source=c.source, inventory=c.inventory,
                              properties=c.properties, pins=c.pins, structure=c.structure,
                              captured_uids=len(pool), registered=bindings[role])

    for subject in roster:
        parts = tuple(pool.get(subject) for pool in pools)
        memberships = [_membership(part, c) for part, c in zip(parts, cover)]
        refs = [part["props"]["Designator"] if part is not None else None for part in parts]
        records.append(dict(uid=subject, references=dict(zip(ROLES, refs)),
                            membership=dict(zip(ROLES, memberships)),
                            protected_domains=list(DOMAINS),
                            allowed_field="PCB Value" if subject == uid else None))
        membership_cells = tuple(_UNKNOWN if state == "UNKNOWN" else state for state in memberships)
        membership_origin = _origin(membership_cells)
        if _known(*membership_cells[:2]) and membership_cells[0] != membership_cells[1]:
            historical.append(dict(uid=subject, domain="inventory",
                                   classification=membership_origin,
                                   cells=dict(zip(ROLES, memberships))))
        for name, bi, ai in (("schematic", 0, 2), ("pcb", 1, 3)):
            pre, post = memberships[bi], memberships[ai]
            if pre == post == "PRESENT":
                continue
            if "UNKNOWN" in (pre, post):
                unknown.append(dict(uid=subject, side=name, domain="inventory",
                                    before=pre, after=post))
                if (parts[bi] is None) != (parts[ai] is None):
                    literal_only.append(dict(uid=subject, side=name, domain="inventory",
                                             before="ABSENT_FROM_CAPTURE" if parts[bi] is None else "PRESENT",
                                             after="ABSENT_FROM_CAPTURE" if parts[ai] is None else "PRESENT",
                                             classification="UNREQUESTED_CAPTURE_DELTA",
                                             object_change="UNVERIFIED", origin="UNKNOWN_SOURCE"))
            elif pre != post:
                events.append(dict(uid=subject, side=name, domain="inventory",
                                   change="REMOVED" if pre == "PRESENT" else "ADDED",
                                   before=pre, after=post, classification="UNREQUESTED",
                                   origin=membership_origin))
        # When a member is added/removed, retain its identity finding; do not
        # inflate the number of field changes by counting all of its properties.
        for domain in DOMAINS:
            fields = sorted(set().union(*(_values(part, domain).keys() for part in parts)))
            for field in fields:
                cells = tuple(_cell(part, c, domain, field) for part, c in zip(parts, cover))
                target_alignment = (subject == uid and domain == "properties" and field == "Value"
                                    and cells == (expected, previous, expected, expected))
                origin = "REQUESTED_VALUE_ALIGNMENT" if target_alignment else _origin(cells)
                pre_s, pre_p, post_s, post_p = cells
                literal = lambda: {role: _wire(cell, number_type) for role, cell in zip(ROLES, cells)}
                if all(part is not None for part in parts):
                    prior_known = _known(pre_s, pre_p)
                    if prior_known and pre_s != pre_p and not target_alignment:
                        historical.append(dict(uid=subject, domain=domain, field=field,
                                               classification=origin, cells=literal()))
                for name, bi, ai in (("schematic", 0, 2), ("pcb", 1, 3)):
                    if parts[bi] is None or parts[ai] is None:
                        continue
                    a, b = cells[bi], cells[ai]
                    if not _known(a, b):
                        unknown.append(dict(uid=subject, side=name, domain=domain, field=field,
                                            before=_wire(a, number_type), after=_wire(b, number_type)))
                        raw_a = _values(parts[bi], domain).get(field, _ABSENT)
                        raw_b = _values(parts[ai], domain).get(field, _ABSENT)
                        if raw_a != raw_b:
                            def capture_value(value):
                                return ({"state": "ABSENT_FROM_CAPTURE"} if value is _ABSENT
                                        else _wire(value, number_type))
                            literal_only.append(dict(uid=subject, side=name, domain=domain, field=field,
                                                     before=capture_value(raw_a), after=capture_value(raw_b),
                                                     classification="UNREQUESTED_CAPTURE_DELTA",
                                                     object_change="UNVERIFIED", origin="UNKNOWN_SOURCE"))
                        continue
                    if a == b:
                        continue
                    allowed = (name == "pcb" and subject == uid and domain == "properties"
                               and field == "Value" and a == previous and b == expected)
                    event = dict(uid=subject, side=name, domain=domain, field=field,
                                 before=_wire(a, number_type), after=_wire(b, number_type),
                                 change="ADDED" if a is _ABSENT else "REMOVED" if b is _ABSENT else "MODIFIED",
                                 classification="REQUESTED" if allowed else "UNREQUESTED",
                                 origin=origin,
                                 identity_binding_changed=(domain == "properties" and field in _BINDINGS))
                    events.append(event)
    for name, bi, ai in (("schematic", 0, 2), ("pcb", 1, 3)):
        left = {part["props"]["Designator"]: key for key, part in pools[bi].items()}
        right = {part["props"]["Designator"]: key for key, part in pools[ai].items()}
        for ref in sorted(left.keys() & right.keys()):
            if left[ref] != right[ref]:
                replacements.append(dict(side=name, reference=ref, before_uid=left[ref],
                                         after_uid=right[ref], classification="OBSERVED_UID_CHANGED",
                                         inventory_complete=cover[bi].inventory and cover[ai].inventory))
    missing_roles = [role for role, c in zip(ROLES, cover)
                     if not all((c.inventory, c.properties, c.pins, c.structure))]
    unexpected = sum(row["classification"] == "UNREQUESTED" for row in events)
    requested = sum(row["classification"] == "REQUESTED" for row in events)
    coverage_state = "INCOMPLETE" if missing_roles or unknown else "DECLARED_COMPLETE"
    target_cells = tuple(_cell(pool.get(uid), c, "properties", "Value")
                         for pool, c in zip(pools, cover))
    target_state = ("UNVERIFIED" if not _known(*target_cells) else
                    "MATCH" if target_cells == (expected, previous, expected, expected) else "MISMATCH")
    status = ("BLOCKED" if unexpected or replacements or literal_only or target_state == "MISMATCH" else
              "UNVERIFIED" if coverage_state == "INCOMPLETE" or target_state == "UNVERIFIED"
              else "REFERENCE_ONLY")
    return dict(status=status, scope="all_observed_uid_literal_differences",
                coverage=coverage_state, coverage_attestation="DECLARATION_ONLY",
                role_coverage=per_role, incomplete_roles=missing_roles,
                target_value_state=target_state,
                target_cells={role: _wire(cell, number_type) for role, cell in zip(ROLES, target_cells)},
                protection=dict(all_observed_uids=roster, selected_saved_uids=list(selected_protection),
                                allowed_change=dict(side="pcb", uid=uid, domain="properties",
                                                    field="Value", previous=previous, expected=expected)),
                objects=records, changes=events, historical_differences=historical,
                reference_uid_changes=replacements, unknown=unknown,
                observed_literal_only_differences=literal_only,
                counts=dict(objects=len(roster), requested_changes=requested,
                            unexpected_changes=unexpected, reference_uid_changes=len(replacements),
                            literal_only_differences=len(literal_only),
                            historical_differences=len(historical), unknown_comparisons=len(unknown)),
                identity_scope="OBSERVED_LITERAL_BINDINGS_ONLY",
                causal_link="UNVERIFIED", engineering_approval=False,
                authorizes_write=False, authorizes_dispatch=False, authorizes_release=False)


def _bounded_value(value):
    # Large typed cells are still compared in full above. A display row is
    # not permission to echo every nested literal. The retained source and
    # exact UID/field locate it; the digest identifies the omitted typed cell.
    raw = json.dumps(value, ensure_ascii=True, allow_nan=False,
                     sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(raw) <= _CELL_JSON_MAX:
        return value
    return dict(state="DETAIL_WITHHELD", json_bytes=len(raw),
                sha256=sha256(raw).hexdigest(), digest_scope="typed_json")


def _row(row):
    result = dict(row)
    for key in ("before", "after", "cells", "references"):
        if key in result:
            result[key] = _bounded_value(result[key])
    return result


def _first(report, uid):
    hard = next((r for r in report["changes"] if r["classification"] == "UNREQUESTED"), None)
    if hard is not None:
        result = dict(category="changes", **_row(hard))
        if hard["domain"] == "inventory":
            result.setdefault("field", "membership")
        return result
    if report["reference_uid_changes"]:
        row = report["reference_uid_changes"][0]
        return dict(category="reference_uid_changes", domain="inventory",
                    field="Designator", uid=row["before_uid"], **_row(row))
    if report["target_value_state"] == "MISMATCH":
        return dict(category="target_value", uid=uid, domain="properties", field="Value",
                    classification="TARGET_VALUE_MISMATCH",
                    cells=_bounded_value(report["target_cells"]))
    return None


def _project(report, *, uid, limit, detail):
    """Bound display only, after the complete comparison and status are fixed."""
    first = _first(report, uid)
    blocking = first
    if blocking is None and report["observed_literal_only_differences"]:
        blocking = dict(category="observed_literal_only_differences",
                        **_row(report["observed_literal_only_differences"][0]))
        if blocking["domain"] == "inventory":
            blocking.setdefault("field", "membership")
    # Use a single total preview budget, not a budget multiplied by roster
    # size or number of categories. Hard findings are sampled first.
    hard = [r for r in report["changes"] if r["classification"] == "UNREQUESTED"]
    soft = [r for r in report["changes"] if r["classification"] == "REQUESTED"]
    ordered = {key: report[key] for key in DETAIL_CATEGORIES}
    ordered["changes"] = hard + soft
    selected = {key: [] for key in DETAIL_CATEGORIES}
    budget = limit
    for key, rows in (("changes", hard),
                      ("reference_uid_changes", ordered["reference_uid_changes"]),
                      ("observed_literal_only_differences", ordered["observed_literal_only_differences"]),
                      ("changes", soft),
                      ("historical_differences", ordered["historical_differences"]),
                      ("unknown", ordered["unknown"]),
                      ("objects", ordered["objects"])):
        take = min(budget, len(rows))
        selected[key].extend(_row(row) for row in rows[:take])
        budget -= take
    totals = {key: dict(total=len(ordered[key]), returned=len(selected[key]),
                        omitted=len(ordered[key])-len(selected[key]))
              for key in DETAIL_CATEGORIES}
    # Retain the compatible roster key only as an explicitly bounded sample,
    # with a complete count and omission. Do not duplicate the whole UID set.
    protection = dict(report["protection"])
    protection["all_observed_uids"] = [row["uid"] for row in selected["objects"]]
    protection["all_observed_uids_total"] = report["counts"]["objects"]
    protection["all_observed_uids_omitted"] = totals["objects"]["omitted"]
    protection["all_observed_uids_scope"] = "DISPLAYED_SAMPLE"
    result = dict(report, **selected)
    result.update(protection=protection, first_hard=first, first_blocking=blocking,
                  target_cells={role:_bounded_value(cell) for role,cell in report["target_cells"].items()},
                  detail_preview=dict(limit=limit, returned=limit-budget,
                                      omitted=sum(row["omitted"] for row in totals.values()),
                                      categories=totals, selection="HARD_FIRST_GLOBAL_BUDGET",
                                      cell_json_limit=_CELL_JSON_MAX))
    if detail is not None:
        rows = ordered[detail.category]
        page = rows[detail.offset:detail.offset+detail.limit]
        before = min(detail.offset, len(rows))
        result["detail_page"] = dict(category=detail.category, offset=detail.offset,
                                     limit=detail.limit, total=len(rows), returned=len(page),
                                     omitted_before=before,
                                     omitted_after=len(rows)-before-len(page),
                                     rows=[_row(row) for row in page])
    return result


def review(sides, *, coverage, uid, previous, expected, number_type, bindings,
           selected_protection=(), limit=8, detail=None):
    """Full comparison, bounded projection; opt in to exactly one detail page.

    A zero limit returns no preview arrays but retains first hard/blocking
    locations and full counts/coverage. Detail pages re-evaluate the same held
    exports, are category/offset/limit bound, and never authorize disclosure
    outside the caller's existing independent registration.
    """
    if type(limit) is not int or not 0 <= limit <= _DETAIL_MAX:
        raise ValueError("invalid object preview limit")
    if detail is not None and type(detail) is not ObjectDetailQuery:
        raise ValueError("expected bounded object detail query")
    report = _collect(sides, coverage=coverage, uid=uid, previous=previous,
                      expected=expected, number_type=number_type, bindings=bindings,
                      selected_protection=selected_protection)
    return _project(report, uid=uid, limit=limit, detail=detail)
