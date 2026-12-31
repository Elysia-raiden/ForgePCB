"""Review a single Value sync using independently registered pre/post exports."""
from dataclasses import dataclass, replace
import json

from . import board_netlists, nets, sync_object_diff
from .sync_object_diff import ObjectCoverage, RoleCoverage, ObjectDetailQuery


@dataclass(frozen=True, slots=True)
class Export:
    registration: board_netlists.BoardPair
    members: dict
    session: str
    originals: tuple[bytes, bytes]


@dataclass(frozen=True, slots=True)
class _Number:
    # Preserve the original JSON number spelling. In particular a number
    # cannot compare equal to a bool or a quoted numeric property.
    literal: str


def _invalid(token):
    raise ValueError("non-finite netlist number")


def _lossless(raw):
    return json.loads(raw, object_pairs_hook=nets.unique_object, parse_constant=_invalid,
                      parse_int=_Number, parse_float=_Number)


def _read(export, requested):
    if type(export) is not Export:
        raise ValueError("expected a registered export")
    reg = export.registration
    try:
        report = board_netlists.compare_pair(reg, requested=requested, members=export.members,
                                             session=export.session, originals=export.originals, limit=0)
        sides = tuple(_lossless(raw) for raw in export.originals)
    except (KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError("invalid registered netlist structure") from exc
    for data in sides:
        if any(key != part["props"]["Unique ID"] for key, part in data["components"].items()):
            raise ValueError("component key is not the registered UID")
    return report["comparison"], sides


def _held_export(export):
    if type(export) is not Export:
        raise ValueError("expected a registered export")
    if type(export.members) is not dict or len(export.members) > 129:
        raise ValueError("exact saved members required")
    return replace(export, members=export.members.copy())


def _protected_scope(uids):
    if (type(uids) is not tuple or not 1 <= len(uids) <= 32
            or any(type(u) is not str or not 0 < len(u) <= 160 or u.strip() != u or not u.isprintable()
                   for u in uids) or len(set(uids)) != len(uids)):
        raise ValueError("explicit unique protected paste UIDs required")
    return uids


def _compose(value, before, after, requested, roster, sides, limit):
    # The preceding netlist reader has already verified the role-ordered inputs,
    # their sessions and both full inventories. Use the same retained bytes here.
    from . import saved_paste_pair

    retained_uids = tuple(u for u in roster if all(u in side["components"] for side in sides))
    if retained_uids:
        pin = saved_paste_pair.PairPin(requested, before.registration.inventory,
                                      after.registration.inventory, retained_uids)
        paste = saved_paste_pair.compare(pin, before_members=before.members,
                                        after_members=after.members, limit=limit)
    else:
        paste = dict(scope="pinned_saved_explicit_top_paste_contours", members=[],
                     exact_geometry_comparison=False, causal_link="UNVERIFIED", engineering_approval=False,
                     authorizes_write=False, authorizes_dispatch=False, authorizes_release=False)

    returned = {row["uid"]: row for row in paste["members"]}
    observed = []
    for uid in roster:
        if uid not in retained_uids:
            # A saved object alone cannot fill an omitted export-role identity.
            observed.append(dict(uid=uid, state="UNVERIFIED", reason="protected_uid_not_in_all_export_roles"))
        elif uid in returned:
            observed.append(returned[uid])
        else:
            observed.append(dict(uid=uid, state="UNVERIFIED", reason=paste.get("reason", "saved_paste_unverified"),
                                 side=paste.get("side")))
    counts = {k: sum(row["state"] == k for row in observed) for k in ("MATCH", "CHANGED", "UNVERIFIED")}
    paste_state = ("CHANGED" if counts["CHANGED"] else "UNVERIFIED" if counts["UNVERIFIED"] else "MATCH")
    paste_disposition = ("BLOCKED" if paste_state == "CHANGED" else
                         "WITHHELD" if paste_state == "UNVERIFIED" else "REFERENCE_ONLY")
    paste = dict(paste, state=paste_state, disposition=paste_disposition, counts=counts, members=observed,
                 coverage="INCOMPLETE" if counts["UNVERIFIED"] else "COMPLETE", protected_uids=list(roster))
    blockers = ["literal_export_delta"] if value["status"] == "BLOCKED" else []
    if paste_state == "CHANGED":
        blockers.append("selected_saved_paste_changed")
    if counts["UNVERIFIED"]:
        blockers.append("selected_saved_paste_unverified")

    def binding(export):
        source = export.registration
        return dict(session=export.session, project_id=source.project_id,
                    schematic_sha256=source.schematic_sha256, pcb_sha256=source.pcb_sha256,
                    saved_entry_sha256=source.inventory.entry_sha256)

    return dict(status="BLOCKED" if blockers else "REFERENCE_ONLY", blockers=blockers,
                scope="literal_export_delta_and_selected_saved_paste",
                value_review=value, paste_review=paste,
                export_pair=dict(before=binding(before), after=binding(after)),
                approval_binding="UNVERIFIED", causal_link="UNVERIFIED", disk_protection="UNVERIFIED",
                unselected_saved_paste="UNVERIFIED", engineering_approval=False, authorizes_write=False,
                authorizes_dispatch=False, authorizes_release=False)


def _all_objects(before, after, sides, requested, uid, previous, expected, coverage, roster, limit, detail):
    def binding(export, digest, document):
        source = export.registration
        return dict(session=export.session, project_id=source.project_id,
                    export_sha256=digest, saved_entry_sha256=source.inventory.entry_sha256,
                    document=document)

    bindings = dict(
        before_schematic=binding(before, before.registration.schematic_sha256, requested.sch),
        before_pcb=binding(before, before.registration.pcb_sha256, requested.pcb),
        after_schematic=binding(after, after.registration.schematic_sha256, requested.sch),
        after_pcb=binding(after, after.registration.pcb_sha256, requested.pcb),
    )
    return sync_object_diff.review(
        sides, coverage=ObjectCoverage() if coverage is None else coverage,
        uid=uid, previous=previous, expected=expected, number_type=_Number, bindings=bindings,
        selected_protection=() if roster is None else roster, limit=limit, detail=detail)


def review_value_sync(before, after, *, requested, uid, previous, expected, limit=8,
                      protected_uids=None, object_coverage=None, object_detail=None):
    """Review netlist literals, plus saved top-paste only for an explicit UID roster.

    When ``protected_uids`` is omitted, the original literal-only result is
    preserved. Selection never establishes approval, full disk preservation or
    causality. An unverified selected aperture is not a preservation result.
    Pass ObjectCoverage for all-object diagnostics on the literal-only entry; the
    existing protected-paste consumer also receives diagnostics, unverified in
    coverage unless supplied by its caller. The literal result remains separate.
    Object details are a bounded preview; an explicit ObjectDetailQuery requests
    one additional bounded page after complete comparison. The outer review may
    not claim REFERENCE_ONLY over a hard object finding. Explicitly requested
    complete object review is withheld on missing coverage; the legacy narrow
    protected paste reference is separate and never attests object coverage.
    """
    if (not all(type(v) is str and v.strip() for v in (uid, previous, expected))
            or previous == expected or type(limit) is not int or not 0 <= limit <= 32):
        raise ValueError("invalid Value change")
    if object_coverage is not None and type(object_coverage) is not ObjectCoverage:
        raise ValueError("expected object coverage declarations")
    if object_detail is not None and (type(object_detail) is not ObjectDetailQuery
                                      or (protected_uids is None and object_coverage is None)):
        raise ValueError("explicit object-aware detail query required")
    if protected_uids is not None:
        protected_uids = _protected_scope(protected_uids)
        before, after = _held_export(before), _held_export(after)
    first, (sch, pcb) = _read(before, requested)
    last, (sch2, pcb2) = _read(after, requested)
    if before.registration.project_id != after.registration.project_id:
        raise ValueError("project changed")
    reasons = []
    if before.originals[0] != after.originals[0]:
        reasons.append("schematic_export_changed")
    sides = (sch, pcb, sch2, pcb2)
    missing_target = any(uid not in side["components"] for side in sides)
    # Only the original, unprotected literal-only contract rejects here.
    # Protected review always exposes all-object diagnostics, even when an
    # incomplete target capture cannot establish the planned Value change.
    if missing_target and protected_uids is None and object_coverage is None:
        raise ValueError("target UID missing")
    def props(side):
        return side["components"][uid]["props"]
    if missing_target:
        reasons.append("target_uid_missing")
        matched = False
    else:
        if len({props(side)["Designator"] for side in sides}) != 1:
            reasons.append("target_reference_changed")
        values = [props(side).get("Value") for side in sides]
        matched = values == [expected, previous, expected, expected]
    if not matched:
        reasons.append("target_value_mismatch")
    if any(report["connectivity"] != "PASS" for report in (first, last)):
        reasons.append("pair_connectivity_mismatch")
    if ({k: v for k, v in pcb.items() if k != "components"} !=
            {k: v for k, v in pcb2.items() if k != "components"}):
        reasons.append("pcb_metadata_changed")
    left, right = pcb["components"], pcb2["components"]
    if left.keys() != right.keys():
        reasons.append("component_set_changed")
    samples = []
    count = 0
    for key in sorted(left.keys() & right.keys()):
        a, b = left[key], right[key]
        if ({k: v for k, v in a.items() if k != "props"} !=
                {k: v for k, v in b.items() if k != "props"}):
            if "component_structure_changed" not in reasons:
                reasons.append("component_structure_changed")
        x, y = a["props"], b["props"]
        for name in sorted(x.keys() | y.keys()):
            if (key, name) == (uid, "Value"):
                continue
            if name not in x or name not in y or x[name] != y[name]:
                count += 1
                if len(samples) < limit:
                    kind = "added" if name not in x else "removed" if name not in y else "modified"
                    samples.append(dict(uid=key, field=name, change=kind))
    if count:
        reasons.append("unrequested_properties")
    value = dict(status="BLOCKED" if reasons else "REFERENCE_ONLY", reasons=reasons,
                 scope="literal_export_delta_only",
                 requested_change=dict(uid=uid, previous=previous, expected=expected),
                 approval_binding="UNVERIFIED", causal_link="UNVERIFIED",
                 target_value_matched=matched, unexpected_property_count=count,
                 sample=samples, omitted=count-len(samples), disk_protection="UNVERIFIED",
                 engineering_approval=False, authorizes_write=False, authorizes_release=False)
    if protected_uids is None and object_coverage is None:
        return value
    objects = _all_objects(before, after, sides, requested, uid, previous, expected,
                           object_coverage, protected_uids, limit, object_detail)
    # Keep the existing literal and paste sub-results and original blockers.
    # A hard object finding is always a top-level blocker. Missing coverage
    # with an explicit object scope is withheld; the legacy protected paste
    # reference remains narrow and cannot be mistaken for an object result.
    object_disposition = ("BLOCKED" if objects["status"] == "BLOCKED" else
                          "REFERENCE_ONLY" if objects["status"] == "REFERENCE_ONLY" else "WITHHELD")
    object_blocker = ("object_review_blocked" if object_disposition == "BLOCKED"
                      else "object_review_unverified" if object_disposition == "WITHHELD"
                      and object_coverage is not None else None)
    if protected_uids is None:
        out, reasons_key = value, "reasons"
    else:
        out = _compose(value, before, after, requested, protected_uids, sides, limit)
        reasons_key = "blockers"
    # Preserve the pre-existing blocker list exactly when already blocked;
    # the independent deep disposition and first hard locator remain visible.
    if object_blocker and out["status"] != "BLOCKED":
        out = dict(out, status="BLOCKED", **{reasons_key: [object_blocker] + out[reasons_key]})
    return dict(out, object_review=objects, object_disposition=object_disposition,
                object_scope="REFERENCE_ONLY" if object_disposition == "REFERENCE_ONLY" else "NOT_ACCEPTED")
