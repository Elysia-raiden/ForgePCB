"""Independent review inventories: Workspace full compile vs retained COMMITTED replay.

This comparison has no release authority. Matching obligation inventories does
not supply receipts, fill history gaps, or close an original Finding.
"""
from dataclasses import asdict, replace
from hashlib import sha256

from . import circuit_frontier_audit as history, rule_inputs, verification_frontier
from .configuration_verification import dispatch_inputs
from .events import EventLog
from .project import canonical, digest
from .receipts import assess_evidence


_BASELINE = "baseline_without_predecessor"
_REGISTRATION = "registration_for_next_commit"
_MAX_ITEMS = 4096
_LOCATION = ("check_id", "object_id", "fragment_id", "scope")
_FIELDS = ("domain", "mode", "check_id", "scope", "object_id", "fragment_id", "rule_id",
           "version", "validator_version", "metric", "unit", "applicability", "input_hash",
           "required_inputs", "missing")
_LISTS = ("reconsider", "withdrawn", "invalidated")
_REPORT = ("entry", "project_id", "revision", "mode", "snapshot_hash", "catalog_hash",
           "compiler_version", "status", "event_id")
_EFFECT = ("observe_ids", "changed_ids", "full_recheck", "rule_changes", "exception_changes")
_NO_VALUE = object()
_ABSENT = object()
_VISIBLE = {
    "domain": {"logical", "native"},
    "mode": {"run", "sleep", "bench"},
    "unit": {"mV", "V", "us", "ns", "nm", "mm", "ohm"},
    "applicability": {"APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"},
    "status": {"COMPILED", "BLOCKED"},
    "entry": {"PRECHECK", "STAGE_FULL", "COMMITTED"},
}
_FINGERPRINT = {"snapshot_hash", "catalog_hash", "input_hash", "event_id", "result_sha256", "output_hash"}
_PUBLIC_BOOL = {"hard", "full_recheck"}
_PUBLIC_INTERVAL = {"interval.lower", "interval.upper"}
_ACTIVATION_KEYS = frozenset(_FIELDS + (
    "hard", "needed_by", "selector", "execution", "verdict", "interval", "exceptions", "net",
    "fragment", "reason", "source"))
_REPORT_KEYS = frozenset(_REPORT + _EFFECT + _LISTS + ("activations", "intersections", "issues", "exceptions"))
_PUBLIC_CHECKS = {"circuit.early_sim", "power.timing"}


class _Difference(ValueError):
    def __init__(self, reason, *, field=None, row=None, other=None, full=_NO_VALUE, incremental=_NO_VALUE,
                 full_source=None, incremental_source=None, scalar=None, field_key_sha256=None, row_public=False):
        self.reason, self.field, self.row, self.other = reason, field, row, other
        self.full, self.incremental = full, incremental
        self.full_source, self.incremental_source = full_source, incremental_source
        self.scalar, self.field_key_sha256, self.row_public = scalar, field_key_sha256, row_public
        super().__init__(reason)


def empty(reason="review_inventory_unavailable"):
    return dict(state="HOLD", reason=reason, cut=None, full=[], incremental=[],
                first_difference=None, not_compared=[], verified_margins_by_unit={}, worst_margin_by_unit=None)


def _cut(point):
    return history._loc(point) | dict(domain="logical",
                                      event_id=None if point["event"] is None else point["event"].event_id)


def _value_summary(value, source, scalar):
    # Null means we had no comparable reading; present=False means we
    # positively located the omission in a particular original.
    if value is _NO_VALUE:
        return None
    if value is _ABSENT:
        return dict(source=source, present=False)
    kind = ("null" if value is None else "boolean" if type(value) is bool else
            "integer" if type(value) is int else "string" if type(value) is str else
            "object" if type(value) is dict else "array" if type(value) in (list, tuple) else "scalar")
    result = dict(source=source, present=True, kind=kind, sha256=digest(value))
    if kind in ("object", "array"):
        result["size"] = len(value)
    # 'scalar' is set only by explicit comparison sites. Never infer it by
    # splitting a rendered field label or the report's untrusted key name.
    if (scalar in _PUBLIC_INTERVAL and (value is None or
                                          type(value) is int and -(1 << 31) <= value < (1 << 31))
            or scalar in _PUBLIC_BOOL and type(value) is bool
            or scalar in _FINGERPRINT and (history._sha(value) or value is None and scalar == "input_hash")
            or scalar in _VISIBLE and type(value) is str and value in _VISIBLE[scalar]):
        result["value"] = value
    return result


def _key_sha(key):
    return sha256(key.encode("utf-8")).hexdigest()


def _is_scope(value):
    return type(value) is str and value.startswith("rules:") and history._sha(value[6:])


def _location(row, *, trusted):
    result = {}
    for key in _LOCATION:
        val = row.get(key)
        if type(val) is not str:
            continue
        if ((trusted and len(val) <= 256 and all(ch.isprintable() for ch in val))
                or key == "scope" and _is_scope(val) or key == "check_id" and val in _PUBLIC_CHECKS):
            result[key] = val
        else:
            result[key + "_sha256"] = _key_sha(val)
    return result


def _sources(section):
    if section == "baseline_seed":
        return "WORKSPACE_STAGE_FULL_BASELINE", "WORKSPACE_BASELINE_PRECHECK"
    if section == "replayed_activations":
        return "WORKSPACE_STAGE_FULL", "SEALED_COMMITTED_REPLAY"
    if section == "retained_activations":
        return "WORKSPACE_STAGE_FULL", "SEALED_COMMITTED.activations"
    return "WORKSPACE_EVENT_RECOMPUTATION", "SEALED_COMMITTED." + (
        "activations" if section == "committed.activations" else section)


def _values(section, full, incremental):
    full_source, incremental_source = _sources(section)
    return dict(full=full, incremental=incremental, full_source=full_source, incremental_source=incremental_source)


def _at(point, difference):
    row = {} if difference.row is None else difference.row
    detail = {} if point is None else _cut(point)
    detail.update(reason=difference.reason,
                  full_value=_value_summary(difference.full, difference.full_source, difference.scalar),
                  incremental_value=_value_summary(difference.incremental, difference.incremental_source, difference.scalar))
    if difference.field is not None:
        detail["field"] = difference.field
    if difference.field_key_sha256 is not None:
        detail["field_key_sha256"] = difference.field_key_sha256
    detail.update(_location(row, trusted=difference.row_public))
    if detail.get("fragment_id") == "case" and "object_id" in detail:
        detail["case"] = detail["object_id"]
    if difference.other is not None:
        detail["incremental_location"] = _location(difference.other, trusted=False)
    return detail


def _rows(report, field, *, active=False):
    items = report.get(field)
    if type(items) not in (list, tuple) or len(items) > _MAX_ITEMS:
        raise _Difference("review_incremental_members_unreadable", field=field)
    rows = {}
    for value in items:
        if (type(value) is not dict or type(value.get("scope")) is not str
                or not 0 < len(value["scope"]) <= 256):
            raise _Difference("review_incremental_member_unreadable", field=field)
        key = value["scope"]
        if key in rows:
            raise _Difference("review_duplicate_scope", field=field, row=value)
        rows[key] = value
    if active:
        rows = {key: row for key, row in rows.items() if row["applicability"] != "NOT_APPLICABLE"}
    return rows


def _required(rows):
    return {scope: row for scope, row in rows.items()
            if row["hard"] is True and row["applicability"] != "NOT_APPLICABLE"}


def _row_mismatch(section, key, before, after, want, have):
    values = _values(section, before, after)
    if key not in _ACTIVATION_KEYS:
        raise _Difference("review_scope_field_mismatch", field="unrecognized_field", field_key_sha256=_key_sha(key),
                          row=want, other=have, row_public=True, **values)
    if key == "interval" and type(before) is dict and type(after) is dict:
        # Only this declared shallow sub-schema is localized. Do not follow
        # arbitrary archived object paths or reinterpret a dotted key.
        for bound in sorted(before.keys() | after.keys()):
            old, new = before.get(bound, _ABSENT), after.get(bound, _ABSENT)
            if old is not _ABSENT and new is not _ABSENT and canonical(old) == canonical(new):
                continue
            if bound == "lower" or bound == "upper":
                scalar = "interval." + bound
                raise _Difference("review_scope_field_mismatch", field=section + "." + scalar, scalar=scalar,
                                  row=want, other=have, row_public=True, **_values(section, old, new))
            raise _Difference("review_scope_field_mismatch", field="unrecognized_field", field_key_sha256=_key_sha(bound),
                              row=want, other=have, row_public=True, **_values(section, old, new))
    raise _Difference("review_scope_field_mismatch", field=section + "." + key, scalar=key,
                      row=want, other=have, row_public=True, **values)


def _canon_rows(before, after, source):
    """First stable scope/field difference; never fall back to count alone."""
    for scope in sorted(before.keys() | after.keys()):
        want, have = before.get(scope), after.get(scope)
        if want is None:
            raise _Difference("review_scope_extra", field=source, row=have, **_values(source, _ABSENT, have))
        if have is None:
            raise _Difference("review_scope_missing", field=source, row=want, row_public=True,
                              **_values(source, want, _ABSENT))
        for key in sorted(want.keys() | have.keys()):
            if key not in want or key not in have or canonical(want[key]) != canonical(have[key]):
                _row_mismatch(source, key, want.get(key, _ABSENT), have.get(key, _ABSENT), want, have)


def _window(cut, point, ended):
    history._keys(cut, "generation workspace_pin sequence tick through_tick catalog_sha256 incremental receipts")
    if (not history._nat(cut["generation"]) or not history._nat(cut["sequence"])
            or any(cut[key] != point[key] for key in ("generation", "workspace_pin", "sequence"))):
        keys = ("generation", "workspace_pin", "sequence")
        raise _Difference("review_cut_binding_mismatch", field="cut_identity",
                          full={key: point[key] for key in keys}, incremental={key: cut[key] for key in keys},
                          full_source="WORKSPACE_REPLAY_CUT", incremental_source="SEALED_FRONTIER_CUT")
    if (not history._nat(cut["tick"]) or not history._nat(cut["through_tick"])
            or not ended < cut["tick"] <= cut["through_tick"]):
        raise _Difference("review_cut_order_unverified")
    return cut["through_tick"]


def _registration(index, frames, plans, original):
    if index == 0 or index + 1 >= len(frames):
        return False
    point, next_frame = frames[index:index + 2]
    following, catalog, _ = plans[index + 1]
    return (point["event"] is None and next_frame["event"] is not None
            and point["logical"] == frames[index - 1]["logical"]
            and next_frame["context"]["task"] == replace(point["context"]["task"], generation=point["generation"] + 1)
            and following["status"] == "PLANNED"
            and original["catalog_sha256"] is None and original["incremental"] is None
            and original["receipts"] == []
            and (following["binding"].get("plan_registered_generation") == point["generation"]
                 or history._adjacent_current_registration(frames, index, following, catalog)))


def _scope_row(row, admitted, point):
    identity = {key: row[key] for key in _FIELDS}
    case = row["object_id"] if row["fragment_id"] == "case" else None
    identity = identity | dict(case=case, required_inputs=list(identity["required_inputs"]), missing=list(identity["missing"]))
    matches = [(record_id, receipt, metric) for record_id, receipt, metric in admitted
               if receipt.key == (row["check_id"], row["scope"])
               and receipt.revision == point["revision"] and receipt.input_hash == row["input_hash"]]
    wrong_mode = (row["mode"] != point["context"]["task"].mode or
                  any(f.mode != row["mode"] for _, receipt, _ in matches for f in receipt.findings))
    originals, known = [], []
    measured = None
    for record, ticket, proof in (() if wrong_mode else matches):
        value = assess_evidence(ticket, revision=point["revision"], key=ticket.key, input_hash=row["input_hash"])
        result_sha = digest(asdict(ticket))
        base = dict(record_id=record, job_id=history._source_job(ticket), input_hash=ticket.input_hash,
                    result_sha256=result_sha, output_hash=ticket.output_hash, coverage=value.coverage,
                    verdict=value.effective_verdict, reason=value.reason)
        originals.append(base)
        if value.effective_verdict == "FAIL":
            for failure in ticket.findings:
                known.append(base | {key: row[key] for key in ("domain", "mode", "check_id", "scope", "object_id",
                                                              "fragment_id", "rule_id", "unit")} |
                             history._loc(point) | dict(
                    case=case, finding_id=failure.finding_id, source_job_id=base["job_id"], cause=failure.cause,
                    severity=failure.severity, finding_margin=failure.margin, finding_unit=failure.unit,
                    objects=list(failure.objects)))
        if len(matches) == 1 and not row["missing"] and value.coverage == "COMPLETE":
            # Amounts only from exact authoritative records or the original
            # matched Finding in this same unit. Never compare mV with us.
            aliases = (row["rule_id"], "CIRCUIT.SAMPLE_VOLTAGE/" + row["rule_id"])
            available = [f.margin for f in ticket.findings if f.margin is not None and f.unit == row["unit"]
                         and f.rule in aliases and f.mode == row["mode"] and row["object_id"] in f.objects]
            if proof is not None and proof["unit"] == row["unit"]:
                available.append(proof["minimum"])
            if available:
                measured = min(available)
    if wrong_mode:
        state, reason = "UNVERIFIED", "receipt_finding_mode_mismatch"
    elif row["missing"]:
        state, reason = "UNVERIFIED", "waiting_for_inputs"
    elif not originals:
        state, reason = "UNVERIFIED", "missing_receipt"
    elif len(originals) != 1:
        state, reason = "UNVERIFIED", "ambiguous_receipt"
    else:
        original = originals[0]
        if original["coverage"] == "COMPLETE" and original["verdict"] in ("PASS", "FAIL"):
            state = "VERIFIED_PASS" if original["verdict"] == "PASS" else "VERIFIED_FAILURE"
            reason = None if original["verdict"] == "PASS" else "receipt_fail"
        else:
            state, reason = "UNVERIFIED", original["reason"]
    return identity | dict(coverage_state=state, reason=reason, originals=sorted(originals, key=lambda x: x["record_id"]),
                           verified_failures=sorted(known, key=lambda x: (x["record_id"], x["finding_id"])),
                           verified_margin=measured)


def _panel(point, binding, rows, admitted, *, source, original_sha256=None):
    by_check = {}
    for original in admitted:
        by_check.setdefault(original[1].key, []).append(original)
    items = [_scope_row(row, by_check.get((row["check_id"], key), ()), point)
             for key, row in sorted(_required(rows).items())]
    comparable = {}
    for item in items:
        amount, unit = item["verified_margin"], item["unit"]
        if amount is not None:
            comparable[unit] = min(comparable.get(unit, amount), amount)
    return _cut(point) | dict(source=source, catalog_sha256=binding["catalog_sha256"],
                  snapshot_sha256=binding["snapshot_sha256"], original_sha256=original_sha256, items=items,
                  verified_margins_by_unit=comparable,
                  worst_margin_by_unit=comparable.copy() if items and all(
                      item["verified_margin"] is not None for item in items) else None)


def _retain_full(answer, panel):
    for unit, value in panel["verified_margins_by_unit"].items():
        known = answer["verified_margins_by_unit"]
        known[unit] = min(known.get(unit, value), value)


def _step(carried, actual):
    """Rebuild the after inventory by actual operations, not actual.activations."""
    next_rows = carried.copy()
    withdrawn = _rows(actual, "withdrawn")
    changed = _rows(actual, "reconsider")
    for key, row in sorted(withdrawn.items()):
        old = next_rows.get(key)
        if old is None or canonical(row) != canonical(old):
            raise _Difference("review_withdrawal_not_bound", field="withdrawn", row=old or row, other=row,
                              row_public=old is not None, full=old if old is not None else _ABSENT, incremental=row,
                              full_source="PRECEDING_VERIFIED_REPLAY", incremental_source="SEALED_COMMITTED.withdrawn")
        if key in changed:
            raise _Difference("review_withdrawal_not_bound", field="reconsider", row=old, other=changed[key],
                              row_public=True, full=_ABSENT, incremental=changed[key], full_source="SEALED_WITHDRAWAL_EXPECTATION",
                              incremental_source="SEALED_COMMITTED.reconsider")
        del next_rows[key]
    for key, row in sorted(changed.items()):
        if row["applicability"] == "NOT_APPLICABLE":
            raise _Difference("review_reconsider_not_active", field="reconsider", row=row)
        next_rows[key] = row
    return next_rows


def _check_transition(actual, expected):
    if actual.keys() != expected.keys():
        differences = sorted(expected.keys() ^ actual.keys())
        unknown = next((key for key in differences if key not in _REPORT_KEYS), None)
        raise _Difference("review_incremental_fields_mismatch",
                          field="unrecognized_field" if unknown is not None else "report",
                          field_key_sha256=_key_sha(unknown) if unknown is not None else None,
                          **_values("report_fields", sorted(expected), sorted(actual)))
    for field in _REPORT + _EFFECT:
        if canonical(actual[field]) != canonical(expected[field]):
            raise _Difference("review_incremental_value_mismatch",
                              field=field if field in _REPORT_KEYS else "unrecognized_field",
                              field_key_sha256=None if field in _REPORT_KEYS else _key_sha(field),
                              scalar=field if field in _REPORT_KEYS else None,
                              **_values(field if field in _REPORT_KEYS else "report_field", expected[field], actual[field]))
    for field in _LISTS:
        _canon_rows(_rows(expected, field), _rows(actual, field), field)
    _canon_rows(_rows(expected, "activations"), _rows(actual, "activations"), "committed.activations")
    for field in sorted(set(expected) - set(_REPORT + _EFFECT + _LISTS + ("activations",))):
        if canonical(actual[field]) != canonical(expected[field]):
            raise _Difference("review_incremental_value_mismatch",
                              field=field if field in _REPORT_KEYS else "unrecognized_field",
                              field_key_sha256=None if field in _REPORT_KEYS else _key_sha(field),
                              scalar=field if field in _REPORT_KEYS else None,
                              **_values(field if field in _REPORT_KEYS else "report_field", expected[field], actual[field]))


def compare(frames, archive, log):
    """Analyze authenticated archived COMMITTED event evidence against full per-cut originals."""
    answer = empty()
    point = None
    try:
        plans = [dispatch_inputs(frame["context"]) for frame in frames]
        start = next((index for index, (plan, _, _) in enumerate(plans) if plan["status"] == "PLANNED"), None)
        if start is None:
            raise _Difference("review_catalog_unavailable")
        if not history._nat(archive["start_generation"]) or archive["start_generation"] != start + 1:
            raise _Difference("review_baseline_binding_mismatch")
        cuts = archive["cuts"]
        if type(cuts) is not list or len(cuts) > len(frames) - start:
            raise _Difference("review_cut_inventory_unverified")
        previous, carried, through, seen, count = None, {}, -1, set(), 0
        cursor = EventLog(frames[0]["logical"].snapshot())
        actual_events = log.events
        applied = 0
        for index in range(start, len(frames)):
            point = frames[index]
            plan, catalog, _ = plans[index]
            offset = index - start
            if offset >= len(cuts):
                raise _Difference("review_cut_missing", field="cut_identity", full=_cut(point),
                                  incremental=_ABSENT, full_source="WORKSPACE_REPLAY_CUT",
                                  incremental_source="SEALED_FRONTIER_CUT")
            original = cuts[offset]
            through = _window(original, point, through)
            if plan["status"] != "PLANNED":
                if _registration(index, frames, plans, original):
                    answer["not_compared"].append(_cut(point) | dict(reason=_REGISTRATION,
                                                   next_commit_pin=frames[index + 1]["workspace_pin"],
                                                   next_commit_event_id=frames[index + 1]["event"].event_id))
                    continue
                raise _Difference("review_catalog_unavailable")
            binding = plan["binding"]
            if original["catalog_sha256"] != binding["catalog_sha256"]:
                raise _Difference("review_catalog_binding_mismatch", field="catalog_hash", scalar="catalog_hash",
                                  full=binding["catalog_sha256"], incremental=original["catalog_sha256"],
                                  full_source="WORKSPACE_REGISTERED_PLAN", incremental_source="SEALED_FRONTIER_CUT")
            logical = point["logical"]
            if previous is None:
                if original["incremental"] is not None:
                    raise _Difference("review_unexpected_baseline_incremental")
                # Explicit initial seed, not counted as a compared commit.
                seed = rule_inputs.precheck(logical, catalog)
                if seed["status"] != "COMPILED":
                    raise _Difference("review_baseline_unverified")
                carried = _rows(seed, "activations", active=True)
                baseline = rule_inputs.stage_full(logical, catalog)
                if (baseline["status"], baseline["snapshot_hash"], baseline["catalog_hash"]) != (
                        "COMPILED", binding["snapshot_sha256"], binding["catalog_sha256"]):
                    raise _Difference("review_baseline_unverified")
                independent = _rows(baseline, "activations", active=True)
                if not _required(independent):
                    raise _Difference("review_required_inventory_empty", field="baseline")
                _canon_rows(independent, carried, "baseline_seed")
                originals = history._valid_archived(original["receipts"], point, original,
                                                     tuple(_required(independent).values()), seen)
                baseline_full = _panel(point, binding, independent, originals, source="WORKSPACE_STAGE_FULL_BASELINE")
                _retain_full(answer, baseline_full)
                answer["not_compared"].append(_cut(point) | dict(reason=_BASELINE,
                    catalog_sha256=binding["catalog_sha256"], full=baseline_full))
                previous = logical, catalog
                continue

            # The full route has no access to the retained or replayed
            # transition inventory. Its subjects/plan come from Workspace.
            full = rule_inputs.stage_full(logical, catalog)
            if (full["status"], full["snapshot_hash"], full["catalog_hash"]) != (
                    "COMPILED", binding["snapshot_sha256"], binding["catalog_sha256"]):
                raise _Difference("review_full_catalog_unverified")
            all_full = _rows(full, "activations")
            full_rows = _rows(full, "activations", active=True)
            admitted = history._valid_archived(original["receipts"], point, original,
                                                tuple(_required(full_rows).values()), seen)
            panel = _panel(point, binding, full_rows, admitted, source="WORKSPACE_STAGE_FULL")
            answer["full"].append(panel)
            _retain_full(answer, panel)
            if not _required(full_rows):
                raise _Difference("review_required_inventory_empty", field="full")
            event = point["event"]
            if event is None:
                raise _Difference("review_incremental_cut_unavailable")
            actual = original["incremental"]
            if type(actual) is not dict:
                raise _Difference("review_incremental_report_missing", field="incremental",
                                  incremental=_ABSENT if actual is None else actual,
                                  incremental_source="SEALED_FRONTIER_CUT.incremental")
            count += len(all_full) + len(carried)
            if count > _MAX_ITEMS:
                raise _Difference("review_inventory_bound_exceeded")
            old, before_catalog = previous
            if actual_events[event.sequence - 1] != event or event.before != old.snapshot() or event.after != logical.snapshot():
                raise _Difference("review_incremental_event_unverified")
            # Verify before attributing a scope difference to this direct
            # ancestor. The held after activation table never seeds replay.
            while applied < event.sequence:
                cursor.append(actual_events[applied])
                applied += 1
            expected = rule_inputs.committed(cursor, event, old, logical, catalog, previous_rules=before_catalog)
            binding_gaps = verification_frontier._incremental_binding(expected, actual)
            if binding_gaps:
                raise _Difference("review_incremental_cut_binding_mismatch", field=binding_gaps[0].get("field"))
            replay = _step(carried, actual)
            answer["incremental"].append(_panel(point, binding, replay, admitted, source="SEALED_COMMITTED_REPLAY",
                                      original_sha256=verification_frontier.incremental_fingerprint(actual)))
            _canon_rows(full_rows, replay, "replayed_activations")
            _canon_rows(full_rows, _rows(actual, "activations", active=True), "retained_activations")
            _check_transition(actual, expected)
            if answer["full"][-1]["items"] != answer["incremental"][-1]["items"]:
                raise _Difference("review_coverage_projection_mismatch", field="items",
                                  **_values("replayed_activations", answer["full"][-1]["items"],
                                            answer["incremental"][-1]["items"]))
            answer["cut"] = _cut(point)
            carried, previous = replay, (logical, catalog)
        if not answer["full"] or not answer["incremental"] or answer["cut"] != _cut(frames[-1]):
            raise _Difference("review_incremental_cut_unavailable")
        panels = answer["full"] + [row["full"] for row in answer["not_compared"] if "full" in row]
        if all(row["worst_margin_by_unit"] is not None for row in panels):
            answer["worst_margin_by_unit"] = answer["verified_margins_by_unit"].copy()
        return answer | dict(state="VERIFIED", reason=None)
    except _Difference as difference:
        return answer | dict(reason=difference.reason, first_difference=_at(point, difference))
    except history._ERRORS:
        failure = _Difference("review_inventory_unverified")
        return answer | dict(reason=failure.reason, first_difference=_at(point, failure))
