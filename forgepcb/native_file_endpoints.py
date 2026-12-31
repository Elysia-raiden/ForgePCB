"""Read-only saved endpoint projection and caller-retained dual netlist comparison.

This consumes a known file cut, not a project directory. Source tags and
checksums preserve separately held inputs; they do not authenticate producers.
The bounded static logical reader uses PCB PAD_NET for the net on an endpoint.
Neither its schematic component mapping nor its footprint label proves a
schematic pin connection, an embedded PAD shape, routing or manufacturing.
"""
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from decimal import Decimal
from hashlib import sha256
import json
import re

from . import adapters, assembly_plan, board, jlc_adapter as jlc, native_assembly_compare, native_poses, nets, project
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


@dataclass(frozen=True)
class PinInventoryInput:
    source_id: str
    location: str
    data: bytes = field(repr=False)
    expected_sha256: str
    editor: str
    frame: adapters.Frame  # Required by StaticJLC; this read makes no geometry assertion.


@dataclass(frozen=True)
class PinnedNetlist:
    role: str  # SCHEMATIC or PCB
    source_id: str
    location: str
    data: bytes = field(repr=False)
    expected_sha256: str
    revision: str
    native_fingerprint: str


@dataclass(frozen=True)
class IndependentNetlists:
    schematic: PinnedNetlist
    pcb: PinnedNetlist


@dataclass(frozen=True)
class PinnedAssemblyIntent:
    source_id: str
    location: str
    data: bytes = field(repr=False)
    expected_sha256: str
    revision: str
    native_fingerprint: str


_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)


def _body_is_pinned(item):
    return (all(type(s) is str and s.strip() for s in (item.source_id, item.location))
            and type(item.data) is bytes and bool(item.data)
            and sha256(item.data).hexdigest() == item.expected_sha256)


def _matches_native(item, files):
    from .native_files import _relative

    def ordinary(value):
        if (type(value) is not str or not value or not value.isprintable()
                or value != value.strip() or value.startswith("/") or value.endswith("/")
                or any(c in value for c in "\\:?#")):
            return None
        parts = value.split("/")
        if ".." in parts or parts[-1] == ".":
            return None
        spelling = "/".join(part for part in parts if part not in ("", "."))
        return spelling if _relative(spelling) else None

    def same_spelling(left, right):
        normalized = ordinary(left)
        return normalized is not None and normalized == ordinary(right)

    return any(item.location == row.relative_path or item.expected_sha256 == row.sha256
               or same_spelling(item.location, row.relative_path) for row in files)


def _withheld(reason, *, pages=()):
    return dict(state="UNVERIFIED", pages=pages, components=(), gaps=({"reason": reason},))


def _locate_components(observation, entry, documents, saved_metadata=None, *, located_designators):
    # Reuse the same decoder against the retained in-memory capture solely to
    # attach locators. StaticJLC already checked the full evidence above.
    evidence = jlc._Evidence()
    _, pcb, pages = jlc._index(entry, documents, evidence, read_pad_nets=True)
    if evidence.gaps or tuple(evidence.records) != observation.records:
        raise ValueError("static locator inventory did not reproduce")
    locations, schematic_designators = {}, {}
    for page, (rows, _) in pages.items():
        origins = defaultdict(dict)
        fields = jlc._attrs(rows, evidence, origins=origins)
        for row in rows["COMPONENT"]:
            uid = fields[row.source.native_id]["Unique ID"]
            if (uid, page) in locations:
                raise ValueError("ambiguous current schematic component locator")
            locations[uid, page] = row.source
            schematic_designators[uid, page] = origins[row.source.native_id]["Designator"].source.locator
    origins = defaultdict(dict)
    fields = jlc._attrs(pcb, evidence, origins=origins)
    owners = {jlc._uid(row, fields[row.source.native_id]): row for row in pcb["COMPONENT"]}
    if saved_metadata is not None:
        _retain_assembly_records(pcb, owners, origins, saved_metadata)
    pads = defaultdict(dict)
    for row in pcb["PAD_NET"]:
        owner, number, local = jlc._tuple_id(row, 3)
        pads[owner][number] = local, row.source
    if evidence.gaps:
        raise ValueError("static locator inventory has unresolved attributes")
    result = []
    for component in sorted(observation.logical.components, key=lambda c: (c.page_id, c.native_id)):
        owner = owners[component.native_id].source
        marks = pads[owner.native_id]
        located_designators[component.native_id] = {
            "SCHEMATIC": schematic_designators[component.native_id, component.page_id],
            "PCB": origins[owner.native_id]["Designator"].source.locator,
        }
        result.append(dict(
            page=component.page_id, uid=component.native_id, designator=component.ref,
            footprint=component.package,
            schematic_component=asdict(locations[component.native_id, component.page_id]),
            pcb_component=asdict(owner),
            pins=tuple(dict(number=number, pcb_pad_net=observation.logical.nets[pin.net_id],
                            local_pad_id=marks[number][0], pad_net_source=asdict(marks[number][1]))
                       for number, pin in sorted(component.pins.items()))))
    return tuple(result)


def _retain_assembly_records(pcb, owners, origins, destination):
    # Reuse the same reader's layer checks; a layer number alone is not a
    # mounting face. The source angle is kept only as a saved literal.
    evidence = jlc._Evidence()
    roles, layer_locations = {}, {}
    try:
        verified, _, _ = jlc._stack(pcb, evidence)
        if not evidence.gaps:
            roles = {layer: {"TOP": "T", "BOTTOM": "B"}.get(role) for layer, role in verified.items()}
            layer_locations = {jlc._tuple_id(row, 1)[0]: row.source.locator for row in pcb["LAYER"]}
    except _ERRORS:
        pass
    for uid, row in owners.items():
        native = row.body
        layer, angle = native.get("layerId"), native.get("angle")
        mount = (roles.get(layer) if type(layer) is int and not native.get("layerIdReplacements") and
                 all(native.get(key, False) is False for key in ("mirror", "isMirror")) else None)
        fp = origins[row.source.native_id].get("Footprint")
        destination[uid] = dict(face=mount, layer_locator=layer_locations.get(layer) if mount else None,
                                footprint_locator=fp.source.locator if fp is not None else row.source.locator,
                                saved_angle_deg=str(angle) if (type(angle) in (int, Decimal)
                                                              and Decimal(angle).is_finite()) else None)


def _native_endpoints(snapshot, files, pin_inventory, saved_metadata=None, *, located_designators):
    pages = tuple(dict(page=row.document_id, location=row.relative_path, sha256=row.sha256)
                  for row in snapshot.pages)
    if pin_inventory is None:
        return _withheld("independent_pin_inventory_missing", pages=pages)
    if (type(pin_inventory) is not PinInventoryInput or not _body_is_pinned(pin_inventory)
            or _matches_native(pin_inventory, files) or type(pin_inventory.frame) is not adapters.Frame):
        return _withheld("independent_pin_inventory_unverified", pages=pages)
    identity = snapshot.matched_identity
    try:
        original = jlc.artifact(pin_inventory.data, location=pin_inventory.location)
        entry, *documents = (jlc.artifact(row.data, location=row.relative_path) for row in files)
        hashes = tuple((row.relative_path, row.sha256) for row in identity.files)
        binding = jlc.Binding(identity.project_id, identity.revision, pin_inventory.editor, hashes,
                              pin_inventory.frame, pin_inventory.expected_sha256)
        observed = adapters.read(jlc.StaticJLC(binding, tuple(documents), original), entry, jlc.LOGICAL,
                                 project_id=identity.project_id, revision=identity.revision)
        if observed.status != "READ":
            result = dict(state=observed.status, pages=pages, components=(),
                          gaps=tuple(asdict(gap) for gap in observed.gaps) or
                               tuple(dict(reason=reason) for reason in observed.reason))
            literals = _observed_empty_pad_nets(snapshot, result["gaps"])
            if literals is not None:
                result["saved_pcb_empty_net_literals"] = literals
            return result
        components = _locate_components(observed, entry, tuple(documents), saved_metadata,
                                        located_designators=located_designators)
        return dict(state="READ", pages=pages, components=components,
                    gaps=(), pin_inventory=dict(source_id=pin_inventory.source_id,
                                                location=pin_inventory.location, sha256=original.sha256))
    except _ERRORS:
        return _withheld("native_endpoint_links_unverified", pages=pages)


def _observed_empty_pad_nets(snapshot, gaps):
    """Retain only a current, separately verified empty PAD_NET literal.

    The logical endpoint projection and its gaps remain unchanged. This is
    not a missing-pin interpretation, a schematic connection, or an NC claim.
    """
    unresolved = {(gap.get("locator"), gap.get("native_id")) for gap in gaps
                  if gap.get("reason") == "unresolved_pad_net"}
    if not unresolved:
        return None
    saved = read_saved_pcb_endpoints(snapshot)
    if saved["state"] != "READ" or saved["issues"]:
        return None
    path, document = snapshot.pcb.relative_path, snapshot.pcb.document_id
    if snapshot.pcb.role != "PCB" or _located_label(path, limit=230) is None:
        return None
    items, total = [], 0
    for row in saved["items"]:
        if row["pcb_pad_net"] != "":
            continue
        uid, owner, pin, local = (row[k] for k in ("uid", "owner_id", "pin", "local_pad_id"))
        source, component = row["pad_net_source"], row["component_source"]
        if any(_located_label(x) is None for x in (uid, owner, pin, local)):
            continue
        line, native_key = source["line"], source["object_id"]
        if (source["path"] != path or source["domain"] != "PCB" or source["document"] != document
                or source["kind"] != "PAD_NET" or type(line) is not int or line <= 0
                or component["path"] != path or component["domain"] != "PCB"
                or component["document"] != document or component["kind"] != "COMPONENT"
                or component["object_id"] != owner or _located_label(native_key, limit=230) is None
                or board.decode(native_key) != ["PAD_NET", owner, pin, local]):
            continue
        locator = f"{path}:{line}"
        if _located_label(locator, limit=230) is None or (locator, native_key) not in unresolved:
            continue
        total += 1
        if len(items) < 4:
            items.append(dict(role="saved_pcb", file=path, uid=uid, owner_id=owner,
                              pin=pin, local_pad_id=local, pcb_pad_net="",
                              location=locator, pad_net_source=source))
    return (dict(scope="saved_pcb_pad_net_literal_only", total=total,
                 omitted=total-len(items), items=tuple(items)) if total else None)


def _located_label(value, *, limit=180):
    return value if type(value) is str and value.isprintable() and len(value) <= limit else None


def _literal_net(value):
    return "" if value == "" else _located_label(value)


def _operand(role, file, uid, raw, *, location=None):
    return dict(role=role, file=_located_label(file, limit=230), object_id=_located_label(uid),
                raw=raw, location=_located_label(location, limit=230))


def _pointer(*parts):
    # The first segment after components is the actual raw key associated
    # with the already validated stable UID, not a reconstructed designator.
    return "".join("/" + part.replace("~", "~0").replace("/", "~1") for part in parts)


def _raw_designator(part):
    return dict(designator=_located_label(part.ref)) if part is not None else None


def _one_sided_pins(values):
    visible = [number for number in sorted(values) if _located_label(number) is not None][:4]
    return dict(only_pins=tuple(visible), omitted_pins=len(values) - len(visible))


def _native_netlist_link(endpoint, sides, *, pcb_file, located_designators):
    if endpoint["state"] != "READ":
        return dict(state="UNVERIFIED", issues=(), reason="native_endpoints_unavailable")
    issues = []
    by_uid = {row["uid"]: row for row in endpoint["components"]}
    pages = {row["page"]: row["location"] for row in endpoint["pages"]}
    for source, original, parts in sides:
        role = source.role
        slot = "pcb_netlist" if role == "PCB" else "schematic_netlist"
        keys = {row["props"]["Unique ID"]: key for key, row in original["components"].items()}

        def retained(uid, raw, *location):
            key = keys.get(uid)
            return _operand(slot, source.location, uid if key is not None else None, raw,
                            location=_pointer("components", key, *location) if key is not None else None)

        for missing in sorted(parts.keys() - by_uid.keys()):
            issues.append(dict(role=role, uid=missing, reason="uid_not_in_native_endpoints",
                comparison=dict(input=retained(missing, _raw_designator(parts[missing]), "props", "Designator"),
                                saved=_operand("saved_native_endpoints", None, None, None))))
        for uid, row in sorted(by_uid.items()):
            part = parts.get(uid)
            pins = {p["number"]: p for p in row["pins"]}
            where = row["schematic_component" if role == "SCHEMATIC" else "pcb_component"]["locator"]
            if part is None or part.ref != row["designator"]:
                saved_role = "saved_schematic" if role == "SCHEMATIC" else "saved_pcb"
                saved_file = pages[row["page"]] if role == "SCHEMATIC" else pcb_file
                issues.append(dict(role=role, uid=uid, locator=where,
                                   reason="missing_uid" if part is None else "designator_mismatch",
                    comparison=dict(input=retained(uid, _raw_designator(part), "props", "Designator"),
                        saved=_operand(saved_role, saved_file, uid, dict(designator=_located_label(row["designator"])),
                                       location=located_designators[uid][role]))))
                if part is None or role != "PCB":
                    continue
            if set(part.pins) != pins.keys():
                retained_only, saved_only = part.pins.keys() - pins.keys(), pins.keys() - part.pins.keys()
                source_row = (pins[next(iter(saved_only))]["pad_net_source"] if len(saved_only) == 1
                              else row["pcb_component"])
                issues.append(dict(role=role, uid=uid, locator=where, reason="pin_inventory_mismatch",
                    comparison=dict(input=retained(uid, _one_sided_pins(retained_only), "pinInfoMap"),
                        saved=_operand("saved_pcb", pcb_file, uid, _one_sided_pins(saved_only),
                                       location=source_row["locator"]))))
            if role == "PCB":
                for number in sorted(part.pins.keys() & pins.keys()):
                    pin = pins[number]
                    if part.pins[number] == pin["pcb_pad_net"]:
                        continue
                    issues.append(dict(role=role, uid=uid, number=number, reason="pcb_pad_net_mismatch",
                        locator=pin["pad_net_source"]["locator"],
                        comparison=dict(
                            input=retained(uid, dict(pin=_located_label(number), net=_literal_net(part.pins[number])),
                                           "pinInfoMap", number, "net"),
                            saved=_operand("saved_pcb", pcb_file, uid,
                                           dict(pin=_located_label(number), net=_literal_net(pin["pcb_pad_net"])),
                                           location=pin["pad_net_source"]["locator"]))))
    return dict(state="MISMATCH" if issues else "MATCH", issues=tuple(issues))


def _net_difference(item, table_net, source, component_key, path):
    uid, number, native_net = item["uid"], item["pin"], item["pcb_pad_net"]
    pad_source = item["pad_net_source"]
    location = _pointer("components", component_key, "pinInfoMap", number, "net")
    raw_pin = _located_label(number)
    native_raw, table_raw = _literal_net(native_net), _literal_net(table_net)
    table = _operand("pcb_netlist", source.location, uid, dict(pin=raw_pin, net=table_raw),
                     location=location)
    physical = _operand("saved_pcb", path, uid, dict(pin=raw_pin, net=native_raw),
                        location=f"{path}:{pad_source['line']}")
    owner, local = (_located_label(item[key]) for key in ("owner_id", "local_pad_id"))
    if (None in (raw_pin, native_raw, table_raw, owner, local)
            or any(v is None for operand in (table, physical)
                   for v in (operand["file"], operand["object_id"], operand["location"]))):
        return None
    return dict(reason="pcb_pad_net_mismatch", uid=uid, pin=number,
                owner_id=owner, local_pad_id=local, saved_source=pad_source,
                comparison=dict(input=table, saved=physical))


def _saved_pcb_net_diagnostic(snapshot, endpoint, link, source, original, parts):
    """Preserve a literal PCB-only contradiction without changing the legacy verdict."""
    path = snapshot.pcb.relative_path
    if link["state"] != "UNVERIFIED" or not any(
            gap.get("reason") == "unsupported_document"
            and (gap.get("locator") or "").startswith(path + ":") for gap in endpoint["gaps"]):
        return None
    # The original PCB is not flattened or reopened. The saved-board reader
    # independently proves its owners, stable UIDs and active literal pads
    # from the same captured bytes, even when the old logical reader stops.
    saved = read_saved_pcb_endpoints(snapshot)
    if saved["state"] != "READ":
        return None
    keys = {row["props"]["Unique ID"]: key for key, row in original["components"].items()}
    issues, total = [], 0
    for item in saved["items"]:
        uid, number = item["uid"], item["pin"]
        part = parts.get(uid)
        if part is None or number not in part.pins:
            continue  # A display name (or a missing row) is not an identity join.
        native_net, table_net = item["pcb_pad_net"], part.pins[number]
        if native_net == table_net:
            continue
        detail = _net_difference(item, table_net, source, keys[uid], path)
        if detail is None:
            continue
        total += 1
        if len(issues) < 4:
            issues.append(detail)
    if not total:
        return None
    return dict(state="MISMATCH", scope="saved_pcb_pad_net_vs_retained_pcb_netlist_only",
                schematic_saved_state="UNVERIFIED", total=total, omitted=total-len(issues),
                issues=tuple(issues))


def _dual_pin_locations(report, left, right):
    """Bounded locations of sampled, already-proven operands in each original."""
    samples = report.get("sample", {}).get("pin", ())
    ids = report.get("sample_object_ids", {}).get("pin", ())
    if not samples or len(samples) != len(ids):
        return ()
    sides = tuple((role, {part["props"]["Unique ID"]: (key, part)
                          for key, part in raw["components"].items()})
                  for role, raw in (("schematic", left), ("pcb", right)))
    locations = []
    for (_, number, schematic, pcb), uid in zip(samples, ids, strict=True):
        row = {}
        if _located_label(number) is not None:
            for (role, parts), value in zip(sides, (schematic, pcb), strict=True):
                if uid not in parts or value is None:
                    continue
                key, part = parts[uid]
                pin = part["pinInfoMap"].get(number)
                if pin is None or (pin["number"], pin["net"]) != (number, value):
                    continue
                if _located_label(key) is not None:
                    where = _located_label(_pointer("components", key, "pinInfoMap", number, "net"),
                                           limit=230)
                    if where is not None:
                        row[role] = where
        locations.append(row)
    return tuple(locations)


def _duplicate_designator_diagnostic(source, cause):
    """Only the two records at the first actual name collision in the reached parse."""
    if cause is None:
        return None
    file = _located_label(source.location, limit=230)
    designator = _located_label(cause.designator)
    if file is None or designator is None:
        return None
    operands = []
    for key, uid, repeated_uid in (cause.first, cause.repeated):
        operand = dict(observed_uid=_located_label(uid))
        if repeated_uid:
            operand["reason"] = "duplicate_uid_in_visited_prefix"
        else:
            # This locates the physical row, never a globally unique UID.
            # No later records or unvisited roles were consulted.
            pointer = (_located_label(_pointer("components", key, "props", "Designator"), limit=230)
                       if type(key) is str and operand["observed_uid"] is not None else None)
            if pointer is None:
                operand["reason"] = "raw_pointer_outside_diagnostic_scope"
            else:
                operand["location"] = pointer
        operands.append(operand)
    return dict(scope="retained_original_first_duplicate_designator_only",
                role="schematic_netlist" if source.role == "SCHEMATIC" else "pcb_netlist",
                file=file, sha256=source.expected_sha256, designator=designator, state="UNVERIFIED",
                uid_uniqueness="not_verified_outside_visited_prefix", operands=tuple(operands))


def _dual_netlists(snapshot, files, supplied, endpoint, *, located_designators, dual_pin_locations=False):
    if supplied is None:
        return dict(state="UNVERIFIED", reason="independent_dual_netlists_missing")
    if type(supplied) is not IndependentNetlists:
        return dict(state="UNVERIFIED", reason="independent_dual_netlists_unverified")
    a, b = supplied.schematic, supplied.pcb
    identity = snapshot.matched_identity
    if (any(type(side) is not PinnedNetlist or not _body_is_pinned(side) or _matches_native(side, files)
            or (side.revision, side.native_fingerprint) != (identity.revision, snapshot.observed_fingerprint)
            for side in (a, b)) or (a.role, b.role) != ("SCHEMATIC", "PCB")):
        return dict(state="UNVERIFIED", reason="netlist_source_or_cut_unverified")
    if a.source_id == b.source_id or a.location == b.location or a.expected_sha256 == b.expected_sha256:
        return dict(state="UNVERIFIED", reason="netlist_sources_not_distinct")
    try:
        left, right = (json.loads(side.data, object_pairs_hook=nets.unique_object) for side in (a, b))
        if any(type(raw) is not dict or raw.get("projectId") != identity.project_id for raw in (left, right)):
            return dict(state="UNVERIFIED", reason="netlist_project_unverified")
        if left == right:
            return dict(state="UNVERIFIED", reason="netlist_sources_not_distinct")
        visited = a
        try:
            schematic = nets.parse(left)
            visited = b
            pcb = nets.parse(right)
        except ValueError as error:
            stopped = dict(state="UNVERIFIED", reason="invalid_netlist_original")
            if dual_pin_locations:
                detail = _duplicate_designator_diagnostic(visited, nets._duplicate_designator_failure(error))
                if detail is not None:
                    stopped["duplicate_designator_diagnostic"] = detail
            return stopped
        # The existing comparator still sees both literal graphs; this
        # surface neither compares nor discloses auxiliary part properties.
        report = nets.check({key: nets.Part(part.ref, part.pins, {}) for key, part in schematic.items()},
                            {key: nets.Part(part.ref, part.pins, {}) for key, part in pcb.items()})
        del report["properties"]
    except _ERRORS:
        return dict(state="UNVERIFIED", reason="invalid_netlist_original")
    link = _native_netlist_link(endpoint, ((a, left, schematic), (b, right, pcb)),
                               pcb_file=snapshot.pcb.relative_path, located_designators=located_designators)
    inventory = endpoint.get("pin_inventory")
    if link["state"] == "MATCH" and inventory is not None and any(
            inventory["source_id"] == side.source_id or inventory["location"] == side.location for side in (a, b)):
        link = dict(state="UNVERIFIED", issues=(), reason="pin_inventory_netlist_source_not_distinct")
    result = dict(state="MATCH" if report["connectivity"] == "PASS" else "MISMATCH",
                  scope="caller_retained_connectivity_content",
                  sources=tuple(dict(role=x.role, source_id=x.source_id, location=x.location,
                                     sha256=x.expected_sha256) for x in (a, b)),
                  revision=identity.revision, native_fingerprint=snapshot.observed_fingerprint,
                  report=report, native_link=link)
    if dual_pin_locations:
        result["pin_locations"] = _dual_pin_locations(report, left, right)
    diagnostic = _saved_pcb_net_diagnostic(snapshot, endpoint, link, b, right, pcb)
    if diagnostic is not None:
        result["saved_pcb_net_diagnostic"] = diagnostic
    return result


def _assembly_intent(snapshot, files, supplied, native, dual, pin_inventory, metadata, *, netlists):
    def stop(reason, location=None):
        return dict(state="UNVERIFIED", reason=reason), native_assembly_compare.unavailable(reason, location)

    if supplied is None:
        return stop("independent_assembly_intent_missing")
    identity = snapshot.matched_identity
    if (type(supplied) is not PinnedAssemblyIntent or not _body_is_pinned(supplied)
            or _matches_native(supplied, files)
            or (supplied.revision, supplied.native_fingerprint) != (identity.revision, snapshot.observed_fingerprint)):
        return stop("assembly_intent_source_or_cut_unverified")
    known = [(item["source_id"], item["location"], item["sha256"]) for item in dual.get("sources", ())]
    if dual.get("reason") == "netlist_sources_not_distinct":
        # This rejection follows the original two-sided source and cut checks.
        # Keep those descriptors only as exclusion evidence, not a public or
        # usable dual-netlist result.
        known.extend((side.source_id, side.location, side.expected_sha256)
                     for side in (netlists.schematic, netlists.pcb))
    if type(pin_inventory) is PinInventoryInput:
        known.append((pin_inventory.source_id, pin_inventory.location, pin_inventory.expected_sha256))
    if any(supplied.source_id == name or supplied.location == where or supplied.expected_sha256 == checksum
           for name, where, checksum in known):
        return stop("assembly_intent_source_not_distinct", supplied.location)
    try:
        declared = json.loads(supplied.data, object_pairs_hook=nets.unique_object)
    except _ERRORS:
        return stop("assembly_intent_identity_or_declaration_unverified", supplied.location)
    comparison = native_assembly_compare.compare(
        declared, native, metadata, locator=supplied.location, pcb_locator=snapshot.pcb.relative_path,
        fingerprint=snapshot.observed_fingerprint)
    # Preserve the original intent lane: its plan uses corroborated netlist
    # identities. It is separate from the direct discrete saved-file check.
    if (native["state"] != "READ" or dual["state"] != "MATCH" or dual["native_link"]["state"] != "MATCH"):
        intent = dict(state="UNVERIFIED", reason="assembly_intent_requires_current_independent_netlist_identities")
        return intent, comparison
    try:
        refs = {row["designator"]: row["uid"] for row in native["components"]}
        plan = assembly_plan.resolve(declared, native=refs, fingerprint=snapshot.observed_fingerprint)
    except _ERRORS:
        return dict(state="UNVERIFIED", reason="assembly_intent_identity_or_declaration_unverified"), comparison
    return dict(state="READ", scope="declared_intent_only", source_id=supplied.source_id, location=supplied.location,
                sha256=supplied.expected_sha256, plan=plan), comparison


def _matched_file_cut(snapshot, files):
    # Recheck consistency of the immutable copy; never issue identity here.
    identity = snapshot.matched_identity
    stamps = {r.relative_path: r.sha256 for r in files}
    original = {(r.relative_path, r.role, r.document_id, r.sha256) for r in identity.files}
    observed = {(r.relative_path, r.role, r.document_id, r.sha256) for r in files}
    return (len(stamps) == len(files) == len(identity.files) and original == observed
            and all(sha256(r.data).hexdigest() == r.sha256 for r in files)
            and project.digest(stamps) == snapshot.observed_fingerprint)


def read_saved_pcb_endpoints(snapshot: NativeFileSnapshot) -> dict:
    """Read only current literal PCB endpoint rows and separately proved UIDs.

    This lane reuses the saved-board replay, not embedded PAD association
    or the legacy schematic endpoint projection. It makes no claim about
    the footprint, schematic connectivity, geometry or electrical behavior.
    """
    result = dict(state="UNVERIFIED", observed_fingerprint=None, items=(), issues=())
    issues = []

    def gap(reason, *, file=None, line=None, owner=None, uid=None, pin=None, native_key=None):
        issues.append(dict(reason=reason, file=file, line=line, owner_id=owner, object_id=uid,
                           pin=pin, native_object_id=native_key))

    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        gap("independent_saved_endpoint_identity_required")
        return dict(result, issues=tuple(issues))
    try:
        if type(snapshot.pages) is not tuple:
            raise ValueError
        originals = (snapshot.entry, *snapshot.pages, snapshot.pcb)
        if (any(type(row) is not NativeFile or type(row.data) is not bytes for row in originals)
                or snapshot.project_name != snapshot.matched_identity.project_name or snapshot.entry.role != "ENTRY"
                or snapshot.pcb.role != "PCB" or any(row.role != "SCHEMATIC" for row in snapshot.pages)
                or not _matched_file_cut(snapshot, originals)):
            raise ValueError
    except _ERRORS:
        gap("saved_endpoint_cut_unverified")
        return dict(result, issues=tuple(issues))
    result["observed_fingerprint"] = snapshot.observed_fingerprint
    path, document = snapshot.pcb.relative_path, snapshot.pcb.document_id
    try:
        saved = native_poses._read_saved(snapshot.pcb.data, document)
        records = saved.project(poses=False)
    except _ERRORS as error:
        match = re.match(r"PCB 第 (\d+) 行", str(error))
        gap("saved_endpoint_native_record_unverified", file=path, line=int(match[1]) if match else None)
        return dict(result, issues=tuple(issues))

    try:
        identities = {owner: uid for uid, owner, _ in native_poses._saved_components(records).values()}
    except _ERRORS:
        identities = {}  # No partial UID attribution from a conflicted inventory.
        gap("saved_endpoint_uid_inventory_unverified", file=path)

    def origin(source):
        return dict(path=path, line=source.line, domain="PCB", document=source.document,
                    kind=source.kind, object_id=source.key)

    items, keys, locals_ = [], set(), set()
    owners = records["COMPONENT"]
    for key, body in records["PAD_NET"].items():
        source = saved.board[key]
        try:
            literal = board.decode(key)
            if type(literal) is not list or len(literal) != 4:
                raise ValueError
            tag, owner, pin, local = literal
            if (tag != "PAD_NET" or not all(native_poses._text(value) for value in (owner, pin, local))
                    or owner not in owners or owners[owner].get("pinSwap")
                    or owners[owner].get("layerIdReplacements") or body.get("partitionId")
                    or body.keys() - {"padNet", "padLen", "propagationDelay", "partitionId", "attrsMap"}):
                raise ValueError
            net = body["padNet"]
            if type(net) is not str or (net != "" and not native_poses._text(net)):
                raise ValueError
        except _ERRORS:
            gap("saved_endpoint_literal_unverified", file=path, line=source.line, native_key=key)
            continue
        uid = identities.get(owner)
        if (owner, pin) in keys or (owner, local) in locals_:
            gap("duplicate_saved_endpoint_key", file=path, line=source.line, owner=owner, uid=uid,
                pin=pin, native_key=key)
        keys.add((owner, pin))
        locals_.add((owner, local))
        # Retain every actual participant for duplicate quarantine; no
        # winner is inferred from the order of two different live keys.
        items.append(dict(owner_id=owner, uid=uid, pin=pin, local_pad_id=local, pcb_pad_net=net,
                          component_source=origin(saved.board[owner]), pad_net_source=origin(source)))
    if not items:
        gap("no_saved_endpoints_observed", file=path)
    for owner in sorted(owners.keys() - {key[0] for key in keys}):
        gap("saved_endpoint_owner_coverage_missing", file=path, line=saved.board[owner].line,
            owner=owner, uid=identities.get(owner))
    return dict(result, state="READ" if items and not issues else "UNVERIFIED",
                items=tuple(sorted(items, key=lambda row: (
                    row["owner_id"], row["pin"], row["local_pad_id"], row["pad_net_source"]["line"]))),
                issues=tuple(issues))


def compare_saved_pcb_nets(snapshot, source):
    """Compare only current PAD_NET rows to a retained PCB table from this cut."""
    from .native_files import NativeFile, _relative

    identity = snapshot.matched_identity
    if (identity is None or type(source) is not PinnedNetlist or source.role != "PCB"
            or (source.revision, source.native_fingerprint) != (identity.revision, snapshot.observed_fingerprint)
            or not _body_is_pinned(source)
            or type(snapshot.pages) is not tuple
            or any(type(row) is not NativeFile or type(row.data) is not bytes
                   for row in (snapshot.entry, *snapshot.pages, snapshot.pcb))
            or _matches_native(source, (snapshot.entry, *snapshot.pages, snapshot.pcb))):
        return dict(state="UNVERIFIED", reason="pcb_netlist_source_or_cut_unverified")
    try:
        raw = json.loads(source.data, object_pairs_hook=nets.unique_object)
        if raw["projectId"] != identity.project_id:
            return dict(state="UNVERIFIED", reason="netlist_project_unverified")
        parts = nets.parse(raw)
    except _ERRORS:
        return dict(state="UNVERIFIED", reason="invalid_netlist_original")

    saved = read_saved_pcb_endpoints(snapshot)
    # Missing rows for a *different*, uniquely identified owner cannot
    # invalidate a literal conflict on this one. Reject all other failures:
    # a bad capture, duplicate key or ambiguous inventory can affect the join.
    issues = []
    for gap in saved["issues"]:
        if gap["reason"] != "saved_endpoint_owner_coverage_missing" or not gap["object_id"]:
            result = dict(state="UNVERIFIED", reason=gap["reason"])
            if gap["reason"] in {"saved_endpoint_literal_unverified", "duplicate_saved_endpoint_key"}:
                file, line = gap.get("file"), gap.get("line")
                if file == snapshot.pcb.relative_path and _relative(file) and type(line) is int and line > 0:
                    result.update(file=file, line=line)
            return result
        issues.append(dict(reason=gap["reason"], uid=gap["object_id"], pin=None,
                           file=gap["file"], line=gap["line"]))
    if not saved["items"] or (saved["state"] != "READ" and not issues):
        return dict(state="UNVERIFIED", reason="saved_endpoint_cut_unverified")
    actual = {(row["uid"], row["pin"]): row for row in saved["items"]}
    if len(actual) != len(saved["items"]) or any(not uid for uid, _ in actual):
        return dict(state="UNVERIFIED", reason="saved_endpoint_uid_inventory_unverified")
    # Coverage-only rows above still have a unique current component UID.
    saved_uids = {uid for uid, _ in actual} | {row["uid"] for row in issues}
    expected = {(uid, pin): net for uid, part in parts.items() for pin, net in part.pins.items()}
    keys = {row["props"]["Unique ID"]: key for key, row in raw["components"].items()}
    path = snapshot.pcb.relative_path
    for (uid, pin), row in actual.items():
        if (uid, pin) not in expected:
            issue = dict(reason="retained_pcb_pin_missing", uid=uid, pin=pin)
            # Only the saved row exists. Do not locate the absent table member.
            origin = row["pad_net_source"]
            line = origin["line"]
            if origin["path"] == path and _relative(path) and type(line) is int and line > 0:
                where = _located_label(f"{path}:{line}", limit=230)
                if where is not None:
                    issue["related_locator"] = where
            issues.append(issue)
        elif row["pcb_pad_net"] != expected[uid, pin]:
            detail = _net_difference(row, expected[uid, pin], source, keys[uid], path)
            issues.append(detail or dict(reason="pcb_pin_location_unverified", uid=uid, pin=pin))
    for uid, pin in sorted(expected.keys() - actual.keys()):
        issue = dict(reason="saved_pcb_pin_missing", uid=uid, pin=pin)
        # Use exactly the table row already joined by the validated unique UID.
        key = keys[uid]
        if (uid in saved_uids and "#" not in source.location
                and _relative(source.location.removeprefix("pcb_netlist/"))
                and all(_located_label(value) is not None for value in (key, pin, uid))):
            where = _located_label(
                source.location + "#" + _pointer("components", key, "pinInfoMap", pin), limit=230)
            if where is not None:
                issue["related_locator"] = where
        issues.append(issue)
    # A declared part with zero pins cannot disappear in the flattened inventory.
    for uid, part in parts.items():
        if not part.pins:
            issues.append(dict(reason="retained_pcb_part_without_pins", uid=uid, pin=None))
    mismatch = any(row["reason"] == "pcb_pad_net_mismatch" for row in issues)
    return dict(state="MISMATCH" if mismatch else "UNVERIFIED" if issues else "MATCH",
                scope="saved_pcb_pad_net_vs_retained_pcb_netlist_only",
                source=dict(role="PCB", location=source.location, sha256=source.expected_sha256),
                coverage=dict(saved=len(actual), retained=len(expected), common=len(actual.keys() & expected.keys())),
                issues=issues)


def inspect(snapshot: NativeFileSnapshot, *, pin_inventory=None, netlists=None, assembly_intent=None,
            dual_pin_locations=False):
    """Consume separately retained input explicitly; never infer a new source or open a file."""
    fixed_gaps = dict(footprint_pad_geometry="embedded_footprint_pad_readback_not_available",
                      schematic_pin_connectivity="static_projection_uses_pcb_pad_net_not_schematic_pin_graph",
                      drc="independent_native_drc_missing", layout="independent_layout_evidence_missing")
    assembly = dict(state="UNVERIFIED", reconcile="missing_same_cut_intent_verification_report_and_tables",
                    pose_audit="missing_same_cut_intent_report_tables_and_native_pose_observations")
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        reason = "independent_native_identity_required"
    else:
        try:
            if type(snapshot.pages) is not tuple:
                raise ValueError
            files = snapshot.entry, *snapshot.pages, snapshot.pcb
            if (any(type(row) is not NativeFile or type(row.data) is not bytes for row in files)
                    or snapshot.project_name != snapshot.matched_identity.project_name or snapshot.entry.role != "ENTRY"
                    or snapshot.pcb.role != "PCB" or any(row.role != "SCHEMATIC" for row in snapshot.pages)
                    or not _matched_file_cut(snapshot, files)):
                reason = "native_file_cut_unverified"
            else:
                reason = None
        except _ERRORS:
            reason = "native_file_cut_unverified"
    if reason is not None:
        return dict(native_endpoints=_withheld(reason), dual_netlist=dict(state="UNVERIFIED", reason=reason),
                    unverified=fixed_gaps, assembly=assembly | {"intent": dict(state="UNVERIFIED", reason=reason),
                    "saved_comparison": native_assembly_compare.unavailable(reason)})
    metadata, located_designators = {}, {}
    native = _native_endpoints(snapshot, files, pin_inventory, metadata if assembly_intent is not None else None,
                               located_designators=located_designators)
    dual = _dual_netlists(snapshot, files, netlists, native, located_designators=located_designators,
                         dual_pin_locations=dual_pin_locations)
    if dual.get("state") not in {"MATCH", "MISMATCH"}:
        native.pop("saved_pcb_empty_net_literals", None)
    intent, comparison = _assembly_intent(snapshot, files, assembly_intent, native, dual, pin_inventory, metadata,
                                          netlists=netlists)
    return dict(native_endpoints=native, dual_netlist=dual, unverified=fixed_gaps,
                assembly=assembly | {"intent": intent, "saved_comparison": comparison})
