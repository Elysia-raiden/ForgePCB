"""Deny-only material preflight for an observed, proposed single-board Value sync."""

from dataclasses import dataclass

from . import native_board_selection as bytes_format, single_board_reference as reference


@dataclass(frozen=True, slots=True)
class ValueIntent:
    """Bind a proposed direction; never infer it from the side that happens to differ."""

    uid: str
    pcb_before: str
    schematic_expected: str


def _literal(value):
    return type(value) is str and 0 < len(value) <= 160 and value.strip() == value and value.isprintable()


def _result(reason, intent, *, findings=()):
    return {
        "status": "WITHHELD",
        "reason": reason,
        "scope": "single_board_value_sync_deny_only",
        "target_uid": intent.uid,
        "findings": list(findings),
        "source_authority": "UNVERIFIED",
        "procurement_identity": "UNVERIFIED",
        "engineering_approval": False,
        "authorizes_sync": False,
        "authorizes_write": False,
        "authorizes_release": False,
    }


def _from_original(captures, side, uid):
    # The observation verifier checked these *same* raw bytes against both
    # the role-specific File reply and the single recorded window.
    return bytes_format.parsed(captures[side + "-native-raw.json"])["components"][uid]["props"]


def review(intent, *, members, captures, pin):
    """Withhold an unsafe or unverified import; never issue a permission.

    Text from a matched embedded device is a reason to stop stale-code reuse,
    not a procurement authority. Even when no stale code is detected, this
    component cannot approve a replacement, a saved edit, or any import.
    """
    if (type(intent) is not ValueIntent or not all(_literal(x) for x in (intent.uid, intent.pcb_before, intent.schematic_expected))
            or intent.pcb_before == intent.schematic_expected):
        raise ValueError("explicit_distinct_value_intent_required")
    if type(members) is not dict or type(captures) is not dict:
        return _result("reference_unverified", intent)
    # Hold immutable byte references so a mutable caller mapping cannot change
    # the operands between inspection and material comparison.
    members, captures = members.copy(), captures.copy()
    try:
        report = reference.inspect(members=members, captures=captures, pin=pin)
    except ValueError:
        return _result("reference_unverified", intent)
    t = report["target"]
    if t["uid"] != intent.uid:
        return _result("target_not_observed", intent)
    sch, pcb = (_from_original(captures, role, intent.uid) for role in ("sch", "pcb"))
    if sch.get("Value") != intent.schematic_expected or pcb.get("Value") != intent.pcb_before:
        return _result("requested_value_change_not_observed", intent)

    comparable = {"DIRECT_AND_EFFECTIVE_AGREE", "EFFECTIVE_AGREEMENT_WITHOUT_DIRECT_LITERAL"}
    if t["values"].get("state") not in comparable:
        return _result("saved_value_declarations_unverified", intent)
    if t["footprint"].get("state") not in comparable:
        return _result("saved_footprint_declarations_unverified", intent)

    result = report["netlist_literal_comparison"]
    only_value = (result["connectivity"] == "PASS" and result["counts"] == {"property": 1}
                  and result["sample_object_ids"].get("property") == [intent.uid]
                  and result["sample"]["property"] == [[t["ref"], "Value", intent.schematic_expected, intent.pcb_before]])
    if not only_value:
        return _result("other_netlist_changes_present", intent)

    material = t["material"]
    warning = material.get("retained_code_warning")
    kept = [field for field in ("Supplier Part", "Manufacturer Part")
            if _literal(sch.get(field)) and sch.get(field) == pcb.get(field)]
    if (material.get("state") == "EMBEDDED_LITERALS_ONLY"
            and material.get("definition_value") == {"state": "LITERAL", "value": intent.pcb_before}
            and warning is not None and warning.get("reason") == "value_differs_from_device"):
        relations = {"Supplier Part": "supplier_part", "Manufacturer Part": "manufacturer_part"}
        flagged = [field for field in kept if warning.get(relations[field]) == "SAME_AS_DEFINITION"]
        if flagged:
            return _result("retained_code_with_changed_value", intent, findings=({
                "uid": intent.uid,
                "material_fields": flagged,
                "scope": "recorded_and_embedded_literals_only",
            },))
    return _result("independent_material_binding_required", intent)
