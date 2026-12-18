"""X05/T03: cross-check admitted static native and dual-export endpoint facts.

This service neither acquires originals nor infers stable identities. The holder
of the two independently reviewed captures and history supplies their anchors.
"""
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import PurePosixPath, PureWindowsPath
import re

from . import adapters, identity, identity_history, identity_preview, jlc_adapter, net_endpoint_delta
from . import nets, project, source_locator


_DIGEST = re.compile(r"[0-9a-f]{64}")
_NATIVE_DOCUMENTS = {".eprj3", ".epcb2", ".esch2"}
_LINE = re.compile(r"[1-9][0-9]{0,8}")
_SOURCE_SIDES = {"before_source": "before", "after_source": "after",
                 "removed_pages": "before", "added_pages": "after"}
_DOCUMENT_DOMAINS = {".epcb2": "PCB", ".esch2": "SCH_PAGE"}
_WITHHELD = object()
_JSON_DISPLAY_CHARS = 64 * 1024
_JSON_DISPLAY_NODES = 4096
_JSON_DISPLAY_DEPTH = 16
_JSON_BRACKETS = {"[": "]", "{": "}", '"': '"'}
# These values come from the comparators' bounded output vocabulary, not from
# source transport labels. A literal label equal to "UNKNOWN" cannot hide it.
_REPORT_TAGS = {"status", "assignment_status", "scope", "lineage", "code", "side", "kind", "projection", "version"}
# Binding requires a frame even for LOGICAL, which does not consume it. Never
# pass this transport parameter to a geometry/readback operation or report it.
_LOGICAL_FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
# These delta diagnostics still describe genuine, version-checked inputs. In
# particular a valid sealed dual report can explicitly disagree on one endpoint.
_LOCAL_DELTA_ISSUES = {
    "dual_identity_disagreement", "dual_endpoint_disagreement", "dual_reference_disagreement",
    "endpoint_sets_keep_competing_old_or_new_labels", "same_name_without_stable_endpoint_overlap",
}
_UNVERIFIED = (
    "capture_and_authority_authenticity", "unmapped_or_unsupported_native_endpoints",
    "physical_pad_identity_and_connectivity", "editor_reopen", "manufacturing_and_write_authority",
)


@dataclass(frozen=True, repr=False)
class NativeSource:
    """An independently admitted observation input; location is a literal label."""

    location: str
    encoding: str
    sha256: str
    project_file: str | None


@dataclass(frozen=True, repr=False)
class Anchor:
    """Held by the reviewer, not generated from the observation/export under test.

    project_files is the independently known project snapshot file/hash map.
    sources binds the entry first and the separately admitted pin inventory
    last (not a project file). The intervening document order is immaterial.
    export_sha256 pins the actual retained sealed export, not just its envelope.
    These checks are capture consistency, not source authentication.
    """

    project_id: str
    revision: str
    project_files: tuple[tuple[str, str], ...]
    sources: tuple[NativeSource, ...]
    export_sha256: str


def _text(value):
    return type(value) is str and bool(value.strip())


def _hex(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _path(value):
    if not _text(value) or "\\" in value or "\x00" in value:
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and all(p not in ("", ".", "..") for p in value.split("/"))
            and path.suffix.lower() in project.EXTENSIONS)


def _bind(observed, exported, anchor):
    """Return the independently established export fingerprint, or a diagnostic."""
    if (type(anchor) is not Anchor or not _text(anchor.project_id) or not _text(anchor.revision)
            or type(anchor.project_files) is not tuple or type(anchor.sources) is not tuple
            or len(anchor.sources) < 4 or not _hex(anchor.export_sha256)):
        return None, "independent_capture_anchor_required"
    files = {}
    for item in anchor.project_files:
        if (type(item) is not tuple or len(item) != 2 or not _path(item[0]) or not _hex(item[1])
                or item[0] in files):
            return None, "invalid_independent_project_manifest"
        files[item[0]] = item[1]
    if (any(type(src) is not NativeSource or not _text(src.location) or not _text(src.encoding)
            or not _hex(src.sha256) for src in anchor.sources)
            or len({src.location for src in anchor.sources}) != len(anchor.sources)
            or anchor.sources[-1].project_file is not None):
        return None, "invalid_independent_native_sources"
    docs = {name for name in files if PurePosixPath(name).suffix.lower() in _NATIVE_DOCUMENTS}
    sources = anchor.sources[:-1]
    if (any(not _path(src.project_file) or files.get(src.project_file) != src.sha256 for src in sources)
            or len(docs) != len(sources) or {src.project_file for src in sources} != docs
            or PurePosixPath(sources[0].project_file).suffix.lower() != ".eprj3"):
        return None, "native_sources_not_bound_to_project_manifest"
    if (type(observed) is not adapters.Observation or (observed.project_id, observed.revision)
            != (anchor.project_id, anchor.revision) or type(observed.related) is not tuple):
        return None, "native_capture_version_mismatch"
    actual = (observed.artifact, *observed.related)
    if len(actual) != len(anchor.sources) or any(type(a) is not adapters.Artifact for a in actual):
        return None, "native_capture_bytes_or_roles_mismatch"
    observed_sources = [(a.location, a.encoding, a.sha256) for a in actual]
    expected_sources = [(src.location, src.encoding, src.sha256) for src in anchor.sources]
    if (observed_sources[0] != expected_sources[0] or observed_sources[-1] != expected_sources[-1]
            or sorted(observed_sources[1:-1]) != sorted(expected_sources[1:-1])):
        return None, "native_capture_bytes_or_roles_mismatch"
    if type(exported) is not bytes or not exported or sha256(exported).hexdigest() != anchor.export_sha256:
        return None, "retained_export_bytes_mismatch"
    return project.digest(files), None


def _public_key(key):
    # PurePosixPath alone would accept a Windows drive-qualified spelling.
    return _path(key) and ":" not in key


class _TransportLabels:
    """Omit actual protected capture labels from presentation fields only."""

    def __init__(self, *anchors):
        self.literals = {source.location for anchor in anchors for source in anchor.sources
                         if not _public_key(source.project_file) or source.location != source.project_file}
        # Keep R4's fail-closed filtering of host paths even inside text.
        # A relative transport key, including one with directory segments,
        # is instead only a literal or decoded JSON token.
        host_paths = {label for label in self.literals
                      if PurePosixPath(label).is_absolute() or PureWindowsPath(label).anchor}
        variants = {form for label in host_paths
                    for form in (label, json.dumps(label, ensure_ascii=False)[1:-1],
                                 json.dumps(label, ensure_ascii=True)[1:-1])}
        ordered = sorted(variants, key=lambda token: (-len(token), token))
        self.embedded = re.compile("|".join(map(re.escape, ordered))) if ordered else None

    def private(self, value):
        if type(value) is not str or not self.literals:
            return False
        # Native keys may serialize nested JSON values as text. Preserve benign
        # scalars verbatim and compare complete decoded string tokens, not
        # substrings of ordinary names. Reject the whole optional display
        # value rather than inventing a shortened native ID.
        pending = [(value, 0)]
        chars, nodes = _JSON_DISPLAY_CHARS, _JSON_DISPLAY_NODES
        while pending:
            current, depth = pending.pop()
            nodes -= 1
            if nodes < 0 or depth > _JSON_DISPLAY_DEPTH:
                return True
            if type(current) is str:
                if current in self.literals or self.embedded is not None and self.embedded.search(current):
                    return True
                text = current.strip()
                if not text or _JSON_BRACKETS.get(text[0]) != text[-1]:
                    continue
                chars -= len(text)
                if chars < 0:
                    return True  # a wrapper that cannot be verified is not public
                try:
                    # Preserve every object key/value, including duplicates;
                    # a later occurrence cannot hide the earlier raw token.
                    decoded = json.loads(text, object_pairs_hook=tuple)
                except json.JSONDecodeError:
                    continue  # ordinary display text, not structured evidence
                except (ValueError, OverflowError, RecursionError):
                    return True
                pending.append((decoded, depth + 1))
            elif type(current) in (list, tuple):
                if len(pending) + len(current) > nodes:
                    return True
                pending.extend((item, depth + 1) for item in current)
        return False


class _ReportLocations:
    """Display-only proof over already independently admitted native sources."""

    def __init__(self, observed, anchor):
        # Called only after _bind succeeds. A transport label is a literal
        # lookup key, not a filename to follow or a source of document identity.
        self.labels = {source.location: source.project_file for source in anchor.sources}
        self.anchor = anchor
        self.observed = observed
        self._documents = None
        self._replay_checked = False
        self._replayed = None

    def _document_records(self):
        # Apply the existing strict native parser once per pinned document,
        # only for the optional public addresses. The comparison itself still
        # consumes exactly the original admitted identity/endpoint evidence.
        if self._documents is None:
            self._documents = {}
            try:
                profile = jlc_adapter._object(self.observed.artifact.text())["profile"]
                boards, sheets = profile["pcbs"], profile["sheets"]
                if type(boards) is not dict or len(boards) != 1 or type(sheets) is not dict or not sheets:
                    return self._documents
                declared = {("PCB", next(iter(boards))), *(("SCH_PAGE", uid) for uid in sheets)}
                candidates, claimed = {}, Counter()
                for file in self.observed.related[:-1]:
                    evidence = jlc_adapter._Evidence()
                    parsed = jlc_adapter._records(file, evidence, read_pad_nets=True, composite=True)
                    if parsed is None:
                        return self._documents  # unresolved document claims cannot prove uniqueness
                    document, _, _, headers = parsed
                    claimed.update(headers.keys())
                    key = self.labels[file.location]
                    domain = _DOCUMENT_DOMAINS.get(PurePosixPath(key).suffix.lower())
                    if (len(headers) == 1 and domain == document[0] and document in declared
                            and not any(item.reason == "duplicate_document_uuid" for item in evidence.gaps)):
                        candidates[file.location] = (document[1], {
                            (record.locator, record.native_id, record.kind) for record in evidence.records})
                self._documents = {label: records for label, (uid, records) in candidates.items()
                                   if claimed[uid] == 1}
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError, ArithmeticError):
                pass  # missing proof is not an address; comparison outcomes are unchanged
        return self._documents

    @staticmethod
    def _selected_diagnostic(observed):
        # Like the existing preview, prefer the first scope-affecting opaque
        # record, otherwise the first gap. Keep its complete typed identity.
        opaque = next((item for item in observed.opaque if item.affects(observed.scope)), None)
        return opaque if opaque is not None else observed.gaps[0] if observed.gaps else None

    def _logical_replay(self):
        if self._replay_checked:
            return self._replayed
        self._replay_checked = True
        observed = self.observed
        if (observed.profile != jlc_adapter.StaticJLC.profile or observed.scope != jlc_adapter.LOGICAL
                or observed.action != "read"):
            return None
        try:
            # _bind already validated this independent capture. Do not build
            # the pin-inventory binding or any locator from the claimed error.
            anchor = self.anchor
            files, pin_inventory = observed.related[:-1], observed.related[-1]
            binding = jlc_adapter.Binding(anchor.project_id, anchor.revision,
                                          jlc_adapter.StaticJLC.profile.tool_version,
                                          tuple((src.location, src.sha256) for src in anchor.sources[:-1]),
                                          _LOGICAL_FRAME, anchor.sources[-1].sha256)
            replayed = adapters.read(jlc_adapter.StaticJLC(binding, files, pin_inventory), observed.artifact,
                                      jlc_adapter.LOGICAL, project_id=anchor.project_id, revision=anchor.revision)
            if replayed.status == "UNKNOWN":
                self._replayed = replayed
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError, ArithmeticError):
            pass
        return self._replayed

    def diagnostic_id(self, row):
        # A genuine identifier may survive removal of a spoofed address or
        # reason; the claim itself cannot introduce an identifier into output.
        replayed = self._logical_replay()
        genuine = self._selected_diagnostic(replayed) if replayed is not None else None
        return genuine is not None and genuine.native_id == row.get("native_id")

    def _replays_diagnostic(self, row):
        observed = self.observed
        current = self._selected_diagnostic(observed)
        if (type(current) not in (adapters.Gap, adapters.Opaque)
                or (current.locator, current.native_id) != (row["locator"], row.get("native_id", ""))
                or not source_locator._line_evidence(observed, current)):
            return False
        replayed = self._logical_replay()
        genuine = self._selected_diagnostic(replayed) if replayed is not None else None
        return genuine == current and source_locator._line_evidence(replayed, genuine)

    def project(self, row):
        original = row["locator"]
        if type(original) is not str or original in self.labels:
            return None  # whole label, or syntactically both line and whole artifact
        label, sep, line = original.rpartition(":")
        key = self.labels.get(label)
        if not sep or not _LINE.fullmatch(line) or not _public_key(key):
            return None
        records = self._document_records().get(label)
        if records is None:
            return None
        if "kind" in row:
            native_id, kind = row.get("native_id"), row["kind"]
            valid = (type(native_id) is str and type(kind) is str and (original, native_id, kind) in records)
        elif row.get("code") == "incomplete_native_evidence":
            valid = self._replays_diagnostic(row)
        else:
            valid = False
        return f"{key}:{line}" if valid else None


def _public_source_addresses(value, projections, transport, side=None):
    """Project source addresses and suppress protected transport values after comparison."""
    if type(value) in (list, tuple):
        rows = [_public_source_addresses(row, projections, transport, side) for row in value]
        clean = [row for row in rows if row is not _WITHHELD]
        return tuple(clean) if type(value) is tuple else clean
    if type(value) is not dict:
        return _WITHHELD if transport.private(value) else value
    explicit = value.get("side")
    if type(explicit) is str and explicit in projections:
        side = explicit
    projector = projections.get(side)
    result = {}
    for key, item in value.items():
        if key == "locator":
            located = projector.project(value) if projector is not None else None
            if located is not None:
                result[key] = located
        elif key in _REPORT_TAGS and type(item) is str:
            result[key] = item
        else:
            if (key == "native_id" and value.get("code") == "incomplete_native_evidence"
                    and (projector is None or not projector.diagnostic_id(value))):
                continue
            child = _public_source_addresses(item, projections, transport, _SOURCE_SIDES.get(key, side))
            if child is not _WITHHELD:
                result[key] = child
    return result


def _snapshot(value):
    # JLC snapshots have mutable dict members even though the envelope is
    # frozen. Use the same detached facts for native validation and projection.
    if (type(value) is not identity.Snapshot or type(value.pages) is not dict
            or type(value.nets) is not dict or type(value.components) is not tuple
            or any(type(p) is not identity.Component or type(p.pins) is not dict for p in value.components)):
        return None
    return replace(value, pages=value.pages.copy(), nets=value.nets.copy(),
                   components=tuple(replace(p, pins=p.pins.copy()) for p in value.components))


def _indexed(observed):
    # Only called after the lineage preview re-admitted the actual native
    # documents and exact pin inventory. JLC's supported UID namespace is flat.
    return {part.native_id: part for part in observed.logical.components}, observed.logical.nets


def _version_end(pin, uid, native, view):
    components, names = native
    sch, pcb = view
    p = components[uid].pins.get(pin)
    saved = None if p is None else {"net_id": p.net_id, "net_name": names[p.net_id]}
    return {"object_id": uid, "native": saved,
            "schematic": sch[uid].pins.get(pin) if uid in sch else None,
            "pcb": pcb[uid].pins.get(pin) if uid in pcb else None}


def _assignment(row):
    n = row["native"]
    return None if n is None else n["net_name"]


def _kind(old, new):
    if old == new:
        return "unchanged"
    if old is None:
        return "pin_added"
    if new is None:
        return "pin_removed"
    if old["net_id"] == new["net_id"]:
        return "net_label_changed"
    if old["net_name"] == new["net_name"]:
        return "native_net_identity_changed"
    return "net_assignment_changed"


def _rows(preview, before, after, old_view, new_view):
    traces = {(row["persistent_id"], row["pin"]): row for row in preview["endpoint_changes"]}
    pads = {(row["persistent_id"], row["pin"]): row for row in preview["native_pad_binding_changes"]}
    left, right = _indexed(before), _indexed(after)
    for m in preview["mappings"]:
        a, b, persistent = m["native_id"], m["after_id"], m["persistent_id"]
        numbers = set(left[0][a].pins) | set(right[0][b].pins)
        for uid, parts in ((a, old_view[0]), (a, old_view[1]), (b, new_view[0]), (b, new_view[1])):
            if uid in parts:
                numbers.update(parts[uid].pins)
        for pin in sorted(numbers):
            old = _version_end(pin, a, left, old_view)
            new = _version_end(pin, b, right, new_view)
            disagreements = [
                {"version": side, "projection": view, "code": "native_endpoint_projection_disagrees"}
                for side, row in (("before", old), ("after", new)) for view in ("schematic", "pcb")
                if row[view] != _assignment(row)
            ]
            kind = _kind(old["native"], new["native"])
            key = (persistent, pin)
            changed_pad = key in pads
            trace = traces.get(key) or pads.get(key)
            if changed_pad:
                disagreements.append({"code": "native_pad_binding_changed"})
            label_only_identity = kind == "native_net_identity_changed"
            if label_only_identity:
                disagreements.append({"code": "export_cannot_resolve_native_net_identity"})
            conflicts = any("projection" in issue for issue in disagreements)
            assignment = ("CONFLICT" if conflicts else "UNKNOWN" if label_only_identity
                          else "MATCH" if kind == "unchanged" else "CONSISTENT_CHANGE")
            yield dict(persistent_id=persistent, pin=pin, kind=kind, before=old, after=new,
                       status="UNKNOWN" if changed_pad and not conflicts else assignment,
                       assignment_status=assignment, issues=disagreements,
                       before_source=trace["before_source"] if trace else m["before_source"],
                       after_source=trace["after_source"] if trace else m["after_source"])


def _export_inventory(result, native, view, side):
    uids = {part.native_id: part for part in native.logical.components}
    for source, parts in zip(("schematic", "pcb"), view):
        for uid in sorted(uids.keys() ^ parts.keys()):
            result["issues"].append(dict(code="component_inventory_disagrees", side=side,
                                         object_id=uid, projection=source, present_in_native=uid in uids))
        for uid in sorted(uids.keys() & parts.keys()):
            if parts[uid].ref != uids[uid].ref:
                result["display_issues"].append(dict(code="display_ref_disagrees", side=side,
                                                     object_id=uid, projection=source))


def compare(before: adapters.Observation, after: adapters.Observation, before_export: bytes,
            after_export: bytes, *, before_anchor: Anchor, after_anchor: Anchor,
            history: identity_history.History, expected_parent: identity_history.Head,
            candidate: identity_history.Revision,
            trusted_migrations: tuple[identity_history.Migration, ...] = ()) -> dict:
    """Compare endpoint existence and named assignment in two admitted versions.

    Persistent UID mapping is taken only from the verified parent preview. The
    dual-export delta remains in its raw UID namespace. The complete decoded
    views are also needed: equal deltas can conceal equally wrong absolute
    assignments, and labels cannot prove native pad or network identity.
    Source addresses are projected only at the response boundary, through the
    independently bound manifest of that side; transport labels are not output.
    A scoped MATCH/CHANGED is only a logical endpoint observation, never a
    material, physical, write or manufacturing decision.
    """
    result = dict(status="UNKNOWN", scope="adjacent_static_endpoint_crosscheck", write_authorized=False,
                  lineage="UNKNOWN", issues=[], endpoints=[], display_changes=[], display_issues=[],
                  page_moves=[], added_pages=[], removed_pages=[], package_changes=[], unverified=list(_UNVERIFIED))
    fingerprints = {}
    for side, obs, export, anchor in (("before", before, before_export, before_anchor),
                                      ("after", after, after_export, after_anchor)):
        fingerprints[side], issue = _bind(obs, export, anchor)
        if issue:
            result["issues"].append({"code": issue, "side": side})
    if result["issues"]:
        return result
    if before.project_id != after.project_id:
        result["issues"].append({"code": "project_mismatch"})
        return result
    if fingerprints["before"] == fingerprints["after"]:
        result["issues"].append({"code": "distinct_project_captures_required"})
        return result

    projections = {"before": _ReportLocations(before, before_anchor),
                   "after": _ReportLocations(after, after_anchor)}
    transport = _TransportLabels(before_anchor, after_anchor)
    before, after = replace(before, logical=_snapshot(before.logical)), replace(after, logical=_snapshot(after.logical))
    if type(candidate) is identity_history.Revision:
        candidate = replace(candidate, snapshot=_snapshot(candidate.snapshot))
    preview = identity_preview.preview(before, after, history=history, expected_parent=expected_parent,
                                       candidate=candidate, trusted_migrations=trusted_migrations)
    # Logical FAIL describes independently witnessed changes, and a verified
    # pad rekey can yield UNKNOWN. Neither invalidates the admitted UID mapping.
    if preview["lineage"] != "VERIFIED_PARENT_PREVIEW":
        result["issues"] += preview["blockers"] or [{"code": "verified_parent_mapping_required"}]
        return _public_source_addresses(result, projections, transport)
    result["lineage"] = preview["lineage"]

    delta = net_endpoint_delta.compare(before_export, after_export, project_id=before.project_id,
                                       before_fingerprint=fingerprints["before"],
                                       after_fingerprint=fingerprints["after"])
    blocked = [i for i in delta["issues"] if i["code"] not in _LOCAL_DELTA_ISSUES]
    if blocked:
        result["issues"] += blocked
        return _public_source_addresses(result, projections, transport)
    # The delta has validated both inputs; its API does not carry the complete
    # decoded assignments or both sides of a disagreement. Use the same reader.
    old_sch, old_pcb, _ = nets.decode(before_export)
    new_sch, new_pcb, _ = nets.decode(after_export)
    old_view, new_view = (old_sch, old_pcb), (new_sch, new_pcb)
    result.update(project_id=before.project_id, fingerprints=fingerprints, export_delta=delta,
                  display_changes=preview["display_changes"], page_moves=preview["page_moves"],
                  added_pages=preview["added_pages"], removed_pages=preview["removed_pages"],
                  package_changes=preview["package_changes"])
    result["endpoints"] = list(_rows(preview, before, after, old_view, new_view))
    _export_inventory(result, before, old_view, "before")
    _export_inventory(result, after, new_view, "after")

    statuses = {row["status"] for row in result["endpoints"]}
    if "CONFLICT" in statuses or result["issues"] or result["display_issues"]:
        result["status"] = "CONFLICT"
    elif "UNKNOWN" in statuses:
        result["status"] = "UNKNOWN"
    elif ("CONSISTENT_CHANGE" in statuses or preview["display_changes"] or preview["page_moves"]
          or preview["added_pages"] or preview["removed_pages"] or preview["package_changes"]
          or any(m["native_id"] != m["after_id"] for m in preview["mappings"])):
        result["status"] = "CHANGED"
    else:
        result["status"] = "MATCH"
    return _public_source_addresses(result, projections, transport)
