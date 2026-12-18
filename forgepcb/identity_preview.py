"""Read-only identity migration review for two admitted logical observations.

The current locator resolver is the JLC static logical reader's native subset.
Two-snapshot agreement alone is not lineage evidence. A checked History is
never replaced, returned as an updated ledger, or written by this service.
"""
from collections import Counter, defaultdict
from dataclasses import asdict, replace
import json

from . import adapters, identity, identity_history as lineage, jlc_adapter as jlc


_INVALID = (KeyError, TypeError, ValueError, AttributeError, ArithmeticError, RecursionError)
_UNVERIFIED = (
    "adapter_source_authenticity", "actual_replacement_or_material_identity",
    "physical_pin_or_copper_equivalence", "editor_reopen_and_manufacturing",
)


class _Unknown(ValueError):
    def __init__(self, code, side=None, *, locator=None, native_id=None):
        self.detail = {"code": code}
        if side is not None:
            self.detail["side"] = side
        if type(locator) is str and locator:
            self.detail["locator"] = locator
        if type(native_id) is str and native_id:
            self.detail["native_id"] = native_id


def _observation(obs, side):
    if (type(obs) is not adapters.Observation or type(obs.profile) is not adapters.Profile
            or type(obs.scope) is not adapters.Scope or type(obs.artifact) is not adapters.Artifact):
        raise _Unknown("missing_logical_observation", side)
    if obs.scope != jlc.LOGICAL or obs.profile != jlc.StaticJLC.profile or obs.action != "read":
        raise _Unknown("native_locator_scope_unsupported", side)
    if obs.status in ("STALE", "ERROR"):
        raise _Unknown("stale_or_invalid_observation", side)
    if (type(obs.gaps) is not tuple or any(type(row) is not adapters.Gap for row in obs.gaps)
            or type(obs.opaque) is not tuple or any(type(row) is not adapters.Opaque for row in obs.opaque)):
        raise _Unknown("unknown_observation_coverage", side)
    bad = next((item for item in obs.opaque if item.affects(obs.scope)), None)
    if bad is not None or obs.gaps:
        row = bad if bad is not None else obs.gaps[0]
        raise _Unknown("incomplete_native_evidence", side, locator=row.locator, native_id=row.native_id)
    if (obs.status != "READ" or type(obs.reason) is not tuple or obs.reason
            or obs.capability_evidence != obs.profile.evidence_for(obs.action, obs.scope)
            or type(obs.logical) is not identity.Snapshot or obs.logical.project_id != obs.project_id
            or type(obs.related) is not tuple or len(obs.related) < 3
            or any(type(item) is not adapters.Artifact for item in obs.related)
            or type(obs.records) is not tuple or any(type(row) is not adapters.RecordSource for row in obs.records)):
        raise _Unknown("incomplete_logical_observation", side)
    try:
        adapters._text(obs.project_id, obs.revision)
    except _INVALID:
        raise _Unknown("missing_observation_version", side) from None


def _location(row):
    if row is None:
        return None
    return {"kind": row.source.kind, "native_id": row.source.native_id, "locator": row.source.locator}


class _Trace:
    """Locate accepted snapshot facts in their retained immutable native bytes.

    Uses JLC's existing domain replay. Does not invent evidence, re-sign the
    original pin inventory or use ref/name to associate components or revisions.
    """
    def __init__(self, obs, side):
        self.parts, self.pages, self.nets = {}, {}, {}
        self.parts_raw, self.pads = {}, defaultdict(dict)
        snapshot = obs.logical
        documents, inventory = obs.related[:-1], obs.related[-1]
        evidence = jlc._Evidence()
        self._where = obs.artifact.location
        try:
            items = (obs.artifact, *obs.related)
            if len({file.location for file in items}) != len(items):
                raise ValueError
            # StaticJLC appends its independently admitted pin inventory last.
            # Check the role and version, but never construct a trust anchor from it.
            self._where = inventory.location
            header = jlc._object(inventory.text())
            if (header.get("format") not in ("forgepcb-jlc-pin-inventory-v1", "forgepcb-jlc-pin-inventory-v2")
                    or (header.get("project_id"), header.get("revision")) != (obs.project_id, obs.revision)):
                raise ValueError
            # A locator must agree with the already consumed inventory, not just
            # match the same project/version label on a replacement attachment.
            declared, rows = {}, header["components"]
            if type(rows) is not list:
                raise ValueError
            for row in rows:
                uid, package, pins = row["native_id"], row["package"], row["pins"]
                if (type(pins) is not list or any(type(pin) is not str for pin in pins)
                        or len(set(pins)) != len(pins) or uid in declared):
                    raise ValueError
                declared[uid] = package, set(pins)
            if declared != {part.native_id: (part.package, set(part.pins)) for part in snapshot.components}:
                raise ValueError
            self._where = obs.artifact.location
            result = jlc._index(obs.artifact, documents, evidence, read_pad_nets=True)
            if (result is None or evidence.gaps or evidence.opaque or
                    Counter(evidence.records) != Counter(obs.records)):
                if evidence.gaps:
                    self._where = evidence.gaps[0].locator
                raise ValueError
            board, pcb, pages = result
            self._build(board, pcb, pages, snapshot, evidence)
        except _INVALID:
            raise _Unknown("unverified_native_locator", side, locator=self._where) from None

    def _build(self, board, pcb, pages, snapshot, evidence):
        by_uid, wire_names, labels = {}, {}, {}
        for page, (rows, deletions) in sorted(pages.items()):
            attrs = jlc._attrs(rows, evidence)
            metas = rows["META"]
            if len(metas) > 1:
                raise ValueError
            meta = metas[0] if metas else None
            labels[page] = meta.body["title"] if meta else ""
            self.pages[page] = _location(meta)
            for row in rows["COMPONENT"]:
                self._where = row.source.locator
                fields = attrs[row.source.native_id]
                uid = jlc.required(fields, "Unique ID")
                if uid in by_uid:
                    raise ValueError
                by_uid[uid] = (page, jlc.required(fields, "Designator"), jlc.required(fields, "Footprint"), row)
            for row in rows["WIRE"]:
                self._where = row.source.locator
                key = row.source.native_id
                name = jlc.required(attrs[key], "NET")
                if name in wire_names:
                    raise ValueError
                wire_names[name] = jlc._wire_key(page, row, deletions.get(key)), row
        if labels != snapshot.pages or evidence.gaps:
            raise ValueError

        names = {}
        for row in pcb["NET"]:
            self._where = row.source.locator
            name, = jlc._tuple_id(row, 1)
            key, wire = wire_names[name]
            if key in self.nets:
                raise ValueError
            self.nets[key] = {"pcb_net": _location(row), "schematic_wire": _location(wire)}
            names[key] = name
        if names != snapshot.nets or len(names) != len(wire_names):
            raise ValueError

        local_ids = defaultdict(set)
        for row in pcb["PAD_NET"]:
            self._where = row.source.locator
            parent, pin, pad = jlc._tuple_id(row, 3)
            adapters._text(parent, pin, pad)
            if pin in self.pads[parent] or pad in local_ids[parent]:
                raise ValueError
            local_ids[parent].add(pad)
            wire, _ = wire_names[jlc.required(row.body, "padNet")]
            if wire not in names:
                raise ValueError
            self.pads[parent][pin] = (wire, pad, row)

        attrs = jlc._attrs(pcb, evidence)
        by_key = {(part.instance, part.native_id): part for part in snapshot.components}
        if len(by_key) != len(snapshot.components) or evidence.gaps:
            raise ValueError
        for row in pcb["COMPONENT"]:
            self._where = row.source.locator
            native = row.source.native_id
            fields = attrs[native]
            uid = jlc._uid(row, fields)
            key = (), uid  # the existing StaticJLC logical subset uses the flat instance
            part = by_key.pop(key)
            page, ref, package, schematic = by_uid.pop(uid)
            pads = self.pads.pop(native, {})
            if ((part.page_id, part.ref, part.package) != (page, ref, package)
                    or jlc.required(fields, "Designator") != ref or jlc.required(fields, "Footprint") != package
                    or part.aliases or part.pins != {pin: identity.Pin(wire) for pin, (wire, _, _) in pads.items()}):
                # This native reader does not prove arbitrary aliases or non-connected pad states.
                raise ValueError
            self.parts[key] = {"page_id": page, "board_id": board,
                               "pcb_component": _location(row), "schematic_component": _location(schematic)}
            self.parts_raw[key] = pads
        if by_key or by_uid or self.pads:
            raise ValueError

    def endpoint(self, key, number):
        result = dict(self.parts[key], pad=None)
        hit = self.parts_raw[key].get(number)
        if hit is not None:
            wire, local, row = hit
            result.update(pad=_location(row) | {"local_pad_id": local}, **self.nets[wire])
        return result


def _source(obs):
    return {"version": obs.revision, "entry_sha256": obs.artifact.sha256,
            "related_sha256": [a.sha256 for a in obs.related]}


def _key(mapping):
    return tuple(mapping["instance"]), mapping["native_id"]


def _native_candidate(row, left, right):
    path, _ = _key(row)
    return row | {"before_source": left.parts[_key(row)],
                  "after_sources": [right.parts[path, uid] for uid in row["after_ids"]]}


def _publish_preview(result, diff, left, right):
    maps = {_key(row): row for row in diff["mappings"]}

    def related(change, *, endpoint=False):
        path, uid = key = _key(change)
        counterpart = (path, maps[key]["after_id"])
        if endpoint:
            return change | {"before_source": left.endpoint(key, change["pin"]),
                             "after_source": right.endpoint(counterpart, change["pin"])}
        return change | {"before_source": left.parts[path, uid], "after_source": right.parts[counterpart]}

    names = []
    for change in diff["name_changes"]:
        if change["kind"] == "ref":
            row = related(change)
        else:
            field = "pages" if change["kind"] == "page" else "nets"
            uid = change["object_id"]
            row = change | {"before_source": getattr(left, field)[uid], "after_source": getattr(right, field)[uid]}
        names.append(row)
    native_changes = []
    for key, mapping in maps.items():
        other = key[0], mapping["after_id"]
        old_pads, new_pads = left.parts_raw[key], right.parts_raw[other]
        for number in sorted(old_pads.keys() & new_pads.keys()):
            if old_pads[number][1] != new_pads[number][1]:
                native_changes.append({"instance": list(key[0]), "native_id": key[1], "pin": number,
                                       "persistent_id": mapping["persistent_id"],
                                       "before_source": left.endpoint(key, number),
                                       "after_source": right.endpoint(other, number)})
    # A pad-row association changed in the observed original. Local pad IDs
    # alone do not decide whether that was an editor rekey or physical swap.
    status = "UNKNOWN" if native_changes and diff["status"] == "PASS" else diff["status"]
    result.update(status=status, logical_status=diff["status"], lineage="VERIFIED_PARENT_PREVIEW",
                  native_pad_binding_changes=native_changes,
                  mappings=[related({k: v for k, v in row.items() if k != "source"}) for row in diff["mappings"]],
                  display_changes=names, page_moves=[related(row) for row in diff["page_changes"]],
                  added_pages=[{"page_id": uid, "source": right.pages[uid]} for uid in diff["added_pages"]],
                  removed_pages=[{"page_id": uid, "source": left.pages[uid]} for uid in diff["removed_pages"]],
                  endpoint_changes=[related(row, endpoint=True) for row in diff["endpoint_changes"]],
                  package_changes=[related(row) for row in diff["package_changes"]])
    if native_changes:
        result["blockers"].append({"code": "native_pad_binding_changed"})


def preview(before: adapters.Observation, after: adapters.Observation, *,
            history: lineage.History | None = None, expected_parent: lineage.Head | None = None,
            candidate: lineage.Revision | None = None,
            trusted_migrations: tuple[lineage.Migration, ...] = ()) -> dict:
    """Preview identity, display and logical changes; never grant write authority.

    Supply the independently trusted current parent, its verified History, and
    an independently declared candidate revision for confirmed preview mappings.
    Missing lineage never falls back to ref, order, aliases from a fresh file,
    or the two-snapshot comparator's possible package/endpoint match.
    """
    result = dict(status="UNKNOWN", scope="static_identity_migration_preview", lineage="UNKNOWN",
                  ledger_written=False, write_authorized=False, unverified=list(_UNVERIFIED),
                  mappings=[], display_changes=[], page_moves=[], added_pages=[], removed_pages=[],
                  endpoint_changes=[], package_changes=[], native_pad_binding_changes=[], candidates=[], ambiguities=[],
                  unpaired_before=[], unpaired_after=[], blockers=[])
    try:
        _observation(before, "before")
        _observation(after, "after")
        if before.project_id != after.project_id:
            raise _Unknown("project_mismatch")
        if before.revision == after.revision:
            raise _Unknown("distinct_versions_required")
        result.update(project_id=before.project_id, before=_source(before), after=_source(after))
        try:
            pair = identity.compare(before.logical, after.logical)
        except _INVALID:
            raise _Unknown("invalid_logical_snapshot") from None
        result["pairwise_status"] = pair["status"]  # comparator status, never lineage approval
        repeated = [item for item in pair["ambiguities"] if item["basis"] == "duplicate_id"]
        if repeated:
            result["ambiguities"] = repeated
            raise _Unknown("duplicate_identity_claim")
        left, right = _Trace(before, "before"), _Trace(after, "after")
        if history is None or expected_parent is None or candidate is None:
            result["ambiguities"] = pair["ambiguities"]
            raise _Unknown("verified_parent_and_candidate_required")
        if type(history) is not lineage.History or type(candidate) is not lineage.Revision:
            raise _Unknown("invalid_history_or_candidate")
        try:
            lineage._head(expected_parent)
        except _INVALID:
            raise _Unknown("invalid_parent_anchor") from None
        if (history.head != expected_parent or before.project_id != expected_parent.project_id
                or before.revision != expected_parent.version or candidate.parent != expected_parent
                or type(candidate.generation) is not int or candidate.generation != expected_parent.generation + 1):
            raise _Unknown("current_parent_required")
        if after.revision != candidate.version:
            raise _Unknown("candidate_version_mismatch")
        # History has no public snapshot getter. Read its already verified last
        # immutable observation via the same decoder used by advance/loads.
        try:
            prior = lineage._parse_observation(json.loads(history._records[-1])["observation"])
            if prior.fingerprint() != replace(prior, snapshot=before.logical).fingerprint():
                raise _Unknown("parent_observation_mismatch", "before")
            if candidate.fingerprint() != replace(candidate, snapshot=after.logical).fingerprint():
                raise _Unknown("candidate_observation_mismatch", "after")
        except _Unknown:
            raise
        except _INVALID:
            raise _Unknown("unverified_parent_or_candidate_facts") from None
        result["parent"] = asdict(expected_parent)
        try:
            # The existing History is immutable. Discard the local proposed
            # History, and never expose an advance receipt or a serializable new ledger.
            _, diff = history.advance(candidate, trusted_migrations=trusted_migrations)
        except _INVALID:
            raise _Unknown("invalid_migration_evidence") from None
        result["ambiguities"] = diff["ambiguities"]
        result["candidates"] = [_native_candidate(row, left, right) for row in diff["candidates"]]
        for side, trace in (("before", left), ("after", right)):
            result["unpaired_" + side] = [row | {"source": trace.parts[_key(row)]}
                                         for row in diff["unmatched_" + side]]
        if not diff["recorded"]:
            result["blockers"] = [{"code": code} for code in diff["blockers"]]
            return result
        _publish_preview(result, diff, left, right)
    except _Unknown as issue:
        result["blockers"].append(issue.detail)
    return result
