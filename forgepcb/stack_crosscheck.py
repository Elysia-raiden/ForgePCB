"""T14/X05: compare only the common copper projection of two reviewed PCB versions."""

from dataclasses import dataclass
import re

from . import adapters, board_delta, jlc_adapter, native_fact_audit
from .event_inputs import NativeReadback
from .event_native import PhysicalReadback
from .events import Snapshot


@dataclass(frozen=True)
class Capture:
    geometry: adapters.Observation
    sources: board_delta.SourceReview
    observed: NativeReadback
    reference: Snapshot
    reference_physical: PhysicalReadback | None = None


@dataclass(frozen=True)
class VersionPin:
    """Independent reviewed association, not data to copy from the capture.

    The binding pins the complete original project inputs. Together with
    board_id it identifies the actual PCB document; NativeReadback/Snapshot
    alone carry no board-document identifier. layer_map relates a native PCB
    layer key to a snapshot copper key *within this version only*. It must
    come from an independently reviewed mapping, not from names, positions
    or a reconstruction of the candidate. The digests are not signatures.
    """

    geometry_binding: jlc_adapter.Binding
    board_id: str
    observed_physical_sha256: str
    reference_snapshot_sha256: str
    layer_map: tuple[tuple[str, str], ...]


_UNCOVERED = ("absolute_layer_thickness", "pcb_layer_roles_beyond_copper", "dielectric_layers", "materials_and_dielectric_properties",
              "solder_mask", "outline_in_native_snapshot", "persistent_layer_identity",
              "electrical_continuity", "impedance", "editor_or_manufacturing")


def _key(value):
    return type(value) is str and bool(value) and value.strip() == value


def _sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _bound(capture, pin, report, side):
    return (type(pin) is VersionPin and type(pin.geometry_binding) is jlc_adapter.Binding
            and type(capture.sources) is board_delta.SourceReview
            and pin.geometry_binding == capture.sources.binding
            and pin.board_id == report["board_id"]
            and (pin.geometry_binding.project_id, pin.geometry_binding.revision)
            == (report["project_id"], report["captures"][side]["revision"]))


def _map_rows(pairs):
    if (type(pairs) is not tuple or any(type(pair) is not tuple or len(pair) != 2
                                       or not all(map(_key, pair)) for pair in pairs)):
        return None
    mapping = dict(pairs)
    return mapping if len(mapping) == len(set(mapping.values())) == len(pairs) else None


def _state(*values):
    return ("DIFFERENT" if "DIFFERENT" in values else
            "MATCH" if values and all(value == "MATCH" for value in values) else "UNKNOWN")


def _thickness(exact, interval):
    if exact is None or interval is None:
        return "UNKNOWN"
    if not interval.lower <= exact <= interval.upper:
        return "DIFFERENT"
    return "MATCH" if interval.lower == interval.upper else "UNKNOWN"


def _unknown_view():
    return dict(status="UNKNOWN", inventory="UNKNOWN", order="UNKNOWN", absolute_rank_status="UNKNOWN", layers=[])


def _project(rows, mapping, physical):
    result = _unknown_view()
    if not rows or physical is None or physical.stack is None:
        return result
    # PhysicalStack is the independently admitted TOP-to-BOTTOM sequence of
    # alternating copper/dielectric facts. JLC exposes only the copper slice.
    stated = [layer for layer in physical.stack.layers if layer.kind == "copper"]
    by_id = {layer.layer_id: layer for layer in stated}
    ranks = {layer.layer_id: rank for rank, layer in enumerate(stated)}
    pairs = [(row, mapping.get(row["native_layer"])) for row in rows]
    shared = {key for _, key in pairs if key in by_id}
    expected = [key for _, key in pairs if key in shared]
    actual = [layer.layer_id for layer in stated if layer.layer_id in shared]
    complete = (len(pairs) == len(mapping) and all(key is not None for _, key in pairs))
    missing = any(key is not None and key not in by_id for _, key in pairs)
    inventory = ("DIFFERENT" if missing or len(rows) != len(stated) else
                 "MATCH" if complete else "UNKNOWN")
    order = "DIFFERENT" if expected != actual else "MATCH" if inventory == "MATCH" else "UNKNOWN"
    layers = []
    for row, key in pairs:
        index = row["physical_index"]
        layers.append(dict(physical_index=index,
                           thickness=_thickness(row["thickness_nm"], by_id[key].thickness_nm)
                           if key in by_id else "UNKNOWN",
                           rank="UNKNOWN" if key not in ranks else "MATCH" if ranks[key] == index else "DIFFERENT"))
    # Filtering to the mapped keys can preserve their relative order while
    # a known layer occupies the wrong absolute copper slot. Keep that
    # same-version contradiction without asserting the other layers' order.
    absolute_rank_status = _state(*(row["rank"] for row in layers))
    return dict(status=_state(inventory, order, absolute_rank_status, *(row["thickness"] for row in layers)),
                inventory=inventory, order=order, absolute_rank_status=absolute_rank_status, layers=layers)


def _recorded_stack_omissions(rows, mapping, reference, audit):
    # Keep a provable fact omission even if the typed reference cannot
    # reproduce the promised scope. A missing/unknown entire stack is not
    # an empty board. Do not decode a thickness/order from a value digest.
    root = reference.index().get("stackup")
    if root is None or root.value_ref == "missing" or root.depends_on is None:
        return []
    fact_ids = {row["object_id"] for row in audit["facts"]["stack"]["extra"]}
    return [row["physical_index"] for row in rows
            if "layer/" + mapping.get(row["native_layer"], "") in fact_ids]


def _version(capture, pin, rows):
    result = dict(status="UNKNOWN", audit_status="UNKNOWN", issues=[], observed=_unknown_view(),
                  reference=_unknown_view(), omitted_snapshot_copper_indices=[])
    observed, ref = capture.observed, capture.reference
    version = (pin.geometry_binding.project_id, pin.geometry_binding.revision)
    actual_bound = (type(observed) is NativeReadback and _sha(pin.observed_physical_sha256)
                    and (getattr(observed.expected, "project_id", None),
                         getattr(observed.expected, "version", None)) == version
                    and observed.expected_physical_sha256 == pin.observed_physical_sha256)
    reference_bound = (type(ref) is Snapshot and _sha(pin.reference_snapshot_sha256)
                       and (ref.project_id, ref.revision) == version)
    if not actual_bound:
        result["issues"].append("native_capture_scope_or_pin_mismatch")
        return result
    if not reference_bound:
        result["issues"].append("reference_snapshot_scope_or_pin_mismatch")
    audit = native_fact_audit.audit(
        observed, ref, expected_reference_sha256=pin.reference_snapshot_sha256,
        reference_physical=capture.reference_physical, scope=("stack",)) if reference_bound else None
    if audit is not None:
        result["audit_status"] = audit["status"]
        result["issues"].extend(audit["issues"])
    facts_admitted = audit is not None and "stack" in audit["facts"]
    if not facts_admitted:
        # A peer's missing or unrelated evidence cannot hide a contradiction
        # between two other independently pinned inputs. This is the same
        # readback admission used by audit, with no reference acknowledgement.
        try:
            observed.snapshot()
        except (ValueError, TypeError, KeyError, AttributeError, ArithmeticError, RecursionError):
            result["issues"].append("observed_readback_unverified")
            return result
    mapping = _map_rows(pin.layer_map)
    if mapping is None or (rows and set(mapping) - {row["native_layer"] for row in rows}):
        result["issues"].append("unproved_copper_mapping")
        return result
    if not rows:
        result["issues"].append("static_copper_projection_unavailable")
        return result
    if len(mapping) != len(rows):
        result["issues"].append("incomplete_copper_mapping")
    result["observed"] = _project(rows, mapping, observed.physical)
    # Audit populates its descriptive stack_details only when *both* typed
    # stacks exist. Validated reference facts can still supply their own
    # local rank when the observed capture explicitly lacks its stack.
    # Failures of witness admission return before publishing stack facts;
    # a witness that fails to reproduce the reference's facts is also excluded.
    if (facts_admitted and capture.reference_physical is not None
            and "reference_stack_facts_mismatch" not in audit["issues"]):
        result["reference"] = _project(rows, mapping, capture.reference_physical)
    else:
        if facts_admitted:
            result["omitted_snapshot_copper_indices"] = _recorded_stack_omissions(rows, mapping, ref, audit)
        if result["omitted_snapshot_copper_indices"]:
            result["reference"].update(status="DIFFERENT", inventory="DIFFERENT")
        else:
            result["issues"].append("typed_reference_stack_unavailable")
    result["status"] = _state(result["observed"]["status"], result["reference"]["status"])
    return result


def _retention(versions, field, index=None):
    results = []
    for version in versions.values():
        for source in ("observed", "reference"):
            view = version[source]
            if index is None:
                results.append(view[field])
            else:
                values = {row["physical_index"]: _state(row["rank"], row["thickness"])
                          for row in view["layers"]}
                results.append(values.get(index, "UNKNOWN"))
    state = _state(*results)
    return "PRESERVED" if state == "MATCH" else state


def _shared_delta(rows, versions):
    answer = dict(status="UNKNOWN", thickness_changes=[], inventory_change=None,
                  distinguishable_copper_order="UNKNOWN", order_retention="UNKNOWN")
    first, last = rows["before"], rows["after"]
    if not first or not last:
        return answer
    # Never substitute a saved literal for a physical measurement. Raw changes
    # and their source evidence remain available separately in stack_source.
    a, b = (tuple(row["thickness_nm"] for row in side) for side in (first, last))
    if len(first) != len(last):
        answer["inventory_change"] = dict(before=len(first), after=len(last),
                                          retention=_retention(versions, "inventory"))
    else:
        # A partial stack can still show an exact local descriptor change.
        # When copper cardinality differs, ranks are shifted; don't compare
        # or associate old and new thicknesses as if they were the same layer.
        answer["thickness_changes"] = [dict(physical_index=i, before=x, after=y,
                                              retention=_retention(versions, "thickness", i))
                                       for i, (x, y) in enumerate(zip(a, b))
                                       if x is not None and y is not None and x != y]
    complete = None not in a and None not in b
    if complete and len(set(a)) == len(a) and len(set(b)) == len(b) and set(a) == set(b):
        answer["distinguishable_copper_order"] = "MATCH" if a == b else "CHANGED"
        answer["order_retention"] = _retention(versions, "order")
        # The reference order is interpretable across revisions through
        # uniquely distinguishable thickness only when both actually kept it.
        for i in range(len(a)):
            state = _retention(versions, "thickness", i)
            if state != "PRESERVED":
                answer["order_retention"] = ("DIFFERENT" if "DIFFERENT" in
                                             (state, answer["order_retention"]) else "UNKNOWN")
    if answer["inventory_change"] or answer["thickness_changes"]:
        answer["status"] = "CHANGED"
    elif answer["distinguishable_copper_order"] == "MATCH":
        answer["status"] = "MATCH"
    return answer


def compare(before: Capture, after: Capture, *, before_pin: VersionPin, after_pin: VersionPin) -> dict:
    """Cross-check independent same-version source and snapshot pairs, read-only.

    MATCH refers to the common, interpretable copper projection across both
    checked pairs, not to an unchanged layout or stable layer identity.
    A raw layer number alone cannot confirm or contradict a physical range;
    inventory and rank contradictions remain independently reportable. A
    source outline delta is reported separately; the snapshot lacks outlines.
    The mapping can be partial; missing facts/ranges/ambiguous correspondence
    cannot become exact agreement. An admitted same-version absolute copper
    rank can disagree even if the mapped subsequence is relatively ordered.
    Known local contradictions coexist with unknown inventories and no
    inference of persistent copper-layer identity across revisions.
    """
    answer = dict(status="UNKNOWN", issues=[], stack_source_status="UNKNOWN", outline={"status": "UNKNOWN"},
                  versions={}, shared_delta={"status": "UNKNOWN"}, not_covered=list(_UNCOVERED),
                  write_authorized=False)
    if type(before) is not Capture or type(after) is not Capture:
        answer["issues"].append("two_reviewed_versions_required")
        return answer
    native = board_delta.compare_with_sources(before.geometry, after.geometry,
                                              before_review=before.sources, after_review=after.sources)
    if "captures" not in native:
        answer["issues"].extend(native["issues"])
        return answer
    inputs = {"before": (before, before_pin), "after": (after, after_pin)}
    for side, (capture, pin) in inputs.items():
        if not _bound(capture, pin, native, side):
            answer["issues"].append({"side": side, "code": "independent_geometry_board_binding_mismatch"})
    if answer["issues"]:
        return answer
    if before_pin.geometry_binding.revision == after_pin.geometry_binding.revision:
        answer["issues"].append("distinct_reviewed_revisions_required")
        return answer
    answer["outline"] = {"snapshot_status": "NOT_OBSERVED", **native["outline"]}
    answer["stack_source_status"] = native["stack"]["status"]
    answer["stack_source"] = {
        field: native["stack"][field] for field in (
            "numeric_status", "physical_order_status", "changes", "thickness_basis", "absolute_thickness_status")
    }
    rows = {side: native["stack"][side] for side in inputs}
    versions = {side: _version(capture, pin, rows[side]) for side, (capture, pin) in inputs.items()}
    delta = _shared_delta(rows, versions)
    answer.update(versions=versions, shared_delta=delta)
    state = _state(*(version["status"] for version in versions.values()))
    if state == "DIFFERENT":
        answer["status"] = state
    elif state == "MATCH" and delta["status"] != "UNKNOWN":
        answer["status"] = "MATCH"
    return answer
