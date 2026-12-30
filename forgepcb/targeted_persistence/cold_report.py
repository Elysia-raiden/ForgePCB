"""Application readout for an offline recovery check; no result-dict intake."""
import re

from . import recovery
from .restore_wire import decode_cold_wire

_STAGES = {
    "source_persistence": "Original write and saved evidence",
    "post_seed": "Starting copy matches the actual saved result",
    "restored_pre": "Original bytes restored in that same copy",
    "new_cold_open": "Independent new cold open and two native readbacks",
}
_STATUSES = frozenset(("PASS", "HOLD", "REJECT"))
_ISSUES = {
    "PREREQUISITE_NOT_PROVEN": "Earlier stage not established",
    "SOURCE_PERSISTENCE_NOT_ESTABLISHED": "Original write evidence did not pass",
    "MISSING_HELD_EVIDENCE": "Required retained evidence is missing",
    "MISSING_ARTIFACT_BYTES": "A required original file is unavailable",
    "ARTIFACT_READ_UNAVAILABLE": "A required original file could not be read",
    "WRONG_HELD_EVIDENCE_HASH": "Retained evidence does not match its held digest",
    "SOURCE_CAPTURE_PIN_MISMATCH": "Original capture does not match its held registration",
    "SHARED_OR_ALIASED_MEMBER_IDENTITY": "Supposedly independent files share a physical identity",
    "UNTOUCHED_TEMPLATE_OR_WRONG_SAVED_SEED": "Starting copy is not the actual saved result",
    "RESTORE_NOT_INDEPENDENT_SAME_ROOT": "Restoration does not identify the same starting copy",
    "OLD_SESSION_IS_NOT_NEW_COLD_OPEN": "The recorded session is not the independently registered new session",
    "COLD_WIRE_ORDER_MISMATCH": "Cold capture is missing events or out of order",
    "COLD_WIRE_JSON_INVALID": "Cold capture contains malformed or duplicate fields",
    "COLD_EXPORT_NOT_ORIGINAL_PRE": "A native readback does not match the original pre-write export",
    "R3_HELD_OPEN_REQUEST_MISMATCH": "The recorded open request differs from the independently held request",
    "R3_RUNTIME_ENTRY_MISMATCH": "The cold-open path does not match the full independently held project entry",
    "R3_HELD_CLI_REPLY_MISMATCH": "The open or close reply differs from the independently held original",
    "R3_OPENED_PATH_MISMATCH": "The original open reply does not confirm the independently held path",
    "R3_OPENED_SESSION_MISMATCH": "The original open reply does not identify the new cold session",
    "R3_CLOSED_SESSION_MISMATCH": "The original close reply does not identify the new cold session",
    "R3_STDIN_MANIFEST_MISMATCH": "The actual input packet does not match the held restored project",
}
_PATH_LABEL = {
    "NOT_ASSESSED": "No accepted new cold-open capture to assess for an opened.path receipt.",
    "NOT_RECORDED": "The accepted historical cold capture did not record opened.path.",
    "PRESENT_UNVERIFIED": "A path field was recorded but this check does not attest the opened path.",
    "VERIFIED": "The original CLI open and close replies confirm the independently held path and new cold session.",
}
# Display ordinary engineering literals only. Native Value is otherwise
# arbitrary project text and could contain a local path or private identifier.
_ENGINEERING_VALUE = re.compile(
    r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
    r"(?: ?[fpnuµμmkKMGT]?(?:Ω|Ω|ohm|F|H|Hz|V|A|W|s)|[fpnuµμmkKMGT])?"
)


def _paths(session):
    """Only classify recorded fields; do not resolve, retain or expose their values."""
    opened = session.get("opened")
    nested = opened.get("path") if isinstance(opened, dict) else None
    supplied = (session.get("opened.path"), session.get("path"), nested)
    return "PRESENT_UNVERIFIED" if any(isinstance(v, str) and v.strip() for v in supplied) else "NOT_RECORDED"


def _native_readback(cold):
    exact = cold.get("both_original_PRE_enet_equal") is True
    pair = cold.get("target_native_value_agreement") if exact else None
    exact_state = "MATCH" if exact else "NOT_ASSESSED"
    state = pair["status"] if pair is not None else ("UNVERIFIED" if exact else "NOT_ASSESSED")
    sides = {}
    for role in ("SCH", "PCB"):
        found = pair["sides"][role] if pair is not None else {"status":state,"literal":None}
        literal = found["literal"]
        display = literal is not None and len(literal) <= 32 and _ENGINEERING_VALUE.fullmatch(literal) is not None
        sides[role] = {"status":found["status"],"literal":literal if display else None,
                       "literal_withheld":literal is not None and not display}
    return {
        "same_role_original_pre_bytes": {"SCH":exact_state,"PCB":exact_state},
        "target_native_value_agreement": {
            "status":state,"sides":sides,"comparison":"exact_native_value_text_for_same_held_uid",
            "note":"Each readback may match its own original while schematic and PCB native values differ.",
        },
    }


def report_offline_recovery(*, pinned_case, source_inputs, evidence, pre_read, restored_read, clone_read,
                            getter_separately_recorded=False, r3_path=None):
    """Revalidate held originals and return a fixed-schema, non-authorizing report.

    The caller still owns the independent pins and stable read-only access to
    original bytes. Neither an evaluator result nor a substitute decoder can
    be supplied. The getter layout is selected from the held capture dialect.
    """
    path_state = "NOT_ASSESSED"

    def decode(wire):
        nonlocal path_state
        observed = decode_cold_wire(wire, getter_event=pinned_case.getter_event,
                                   getter_separately_recorded=getter_separately_recorded)
        path_state = _paths(observed.events["SESSION"])
        return observed

    profile = {"decode_cold": decode} if r3_path is None else {
        "r3_path": r3_path, "getter_separately_recorded": getter_separately_recorded,
    }
    result = recovery.evaluate_recovery(pinned_case=pinned_case, source_inputs=source_inputs, evidence=evidence,
        pre_read=pre_read, restored_read=restored_read, clone_read=clone_read, **profile)
    stages = []
    for stage in recovery.STAGES:
        row = result["stages"][stage]
        status = row["status"]
        if status not in _STATUSES or (status == "PASS" and stage not in result["facts"]):
            status = "REJECT"
        reason = row["reason"]
        note = None if status == "PASS" else _ISSUES.get(
            reason if isinstance(reason, str) else "", "This stage could not be established from the retained evidence."
        )
        stages.append({"stage": stage, "label": _STAGES[stage], "status": status, "note": note})
    first = next((row for row in stages if row["status"] != "PASS"), None)
    source = result["source_result"]
    strict = source["strict_single_value"]["status"] if source is not None else "NOT_ASSESSED"
    if strict not in _STATUSES:
        strict = "NOT_ASSESSED"
    if stages[-1]["status"] != "PASS":
        path_state = "NOT_ASSESSED"
    elif r3_path is not None and result["facts"]["new_cold_open"].get("opened_path_verified") is True:
        path_state = "VERIFIED"
    return {
        "schema": "forgepcb.offline_recovery_report.v1",
        "scope": "recorded_evidence_only",
        "recovery_status": first["status"] if first else "PASS",
        "first_unestablished_stage": first["stage"] if first else None,
        "stages": stages,
        "original_strict_single_value": {
            "status": strict,
            "note": "The original write is judged separately; recovery does not reverse this result.",
        },
        "native_readback": _native_readback(result["facts"].get("new_cold_open", {})
                                             if stages[-1]["status"] == "PASS" else {}),
        "cold_open_path_receipt": {"status": path_state, "note": _PATH_LABEL[path_state]},
        "authorization": {
            "site_session": False,
            "write": False,
            "restore": False,
            "release": False,
            "note": "Offline evidence only. This report grants no site access, write, restore or release authority.",
        },
    }
