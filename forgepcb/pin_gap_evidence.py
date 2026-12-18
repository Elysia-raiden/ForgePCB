"""Produce scoped evidence for a missing logical PCB pin, not source access."""

from dataclasses import dataclass
import re

from . import adapters, jlc_adapter as jlc
from .original_index import OriginalBinding


@dataclass(frozen=True)
class WholeArtifactGrant:
    """An already-authorized whole read held by the trusted local caller.

    Passing one asserts current independent authorization; this module cannot
    issue it, detect a caller replaying a revoked grant, or turn an OriginalGrant
    line window into whole-item permission.
    """
    binding: OriginalBinding

    def __post_init__(self):
        if type(self.binding) is not OriginalBinding:
            raise ValueError("whole artifact permission needs an exact artifact binding")


@dataclass(frozen=True)
class Target:
    """An independently named physical-pin subject; not derived from a Gap.

    component_id is the stable Unique ID, native_key the normalized PCB
    COMPONENT record key, document_id the PCB DOCHEAD UUID. StaticJLC only
    has a proven flat instance path (). pin remains the original string.
    """
    instance: tuple[str, ...]
    component_id: str
    document_id: str
    native_key: str
    package: str
    pin: str

    def __post_init__(self):
        if type(self.instance) is not tuple:
            raise ValueError("expected an explicit stable instance path")
        adapters._text(*self.instance, self.component_id, self.document_id, self.native_key,
                       self.package, self.pin)


@dataclass(frozen=True)
class Host:
    artifact: OriginalBinding
    document_kind: str
    document_id: str
    native_key: str
    line: int
    ticket: int
    client: str


@dataclass(frozen=True)
class InventoryItem:
    artifact: OriginalBinding
    pointer: str


@dataclass(frozen=True)
class Result:
    status: str
    reason: str | None = None
    subject: Target | None = None
    host: Host | None = None
    expected: InventoryItem | None = None


def _unknown(reason):
    return Result("UNKNOWN", reason)


def _artifacts(binding, entry_id, inventory_id, authorization):
    if type(binding) is not jlc.Binding or binding.editor != jlc.StaticJLC.profile.tool_version:
        return None, "unsupported_source_binding"
    if binding.pin_inventory_sha256 is None:
        return None, "independent_inventory_unbound"
    native = {name: OriginalBinding(binding.project_id, binding.revision, name, digest)
              for name, digest in binding.hashes}
    if (type(entry_id) is not str or entry_id not in native
            or type(inventory_id) is not str or not inventory_id.strip() or inventory_id in native):
        return None, "ambiguous_artifact_scope"
    expected = OriginalBinding(binding.project_id, binding.revision, inventory_id,
                               binding.pin_inventory_sha256)
    if any(expected.sha256 == ref.sha256 for ref in native.values()):
        return None, "independent_inventory_unbound"
    required = {**native, inventory_id: expected}
    if (type(authorization) is not tuple
            or any(type(p) is not WholeArtifactGrant for p in authorization)):
        return None, "whole_read_not_authorized"
    admitted = {p.binding.artifact_id: p.binding for p in authorization}
    if len(admitted) != len(authorization) or any(admitted.get(k) != ref for k, ref in required.items()):
        return None, "whole_read_not_authorized"
    return required, None


def _component_source(pcb, board_id, target, doc_bindings, evidence):
    attrs = jlc._attrs(pcb, evidence)
    hosts = []
    for row in pcb["COMPONENT"]:
        try:
            uid = jlc._uid(row, attrs[row.source.native_id])
        except jlc._INVALID:
            return None
        if uid == target.component_id:
            hosts.append(row)
    if len(hosts) != 1 or evidence.gaps:
        return None
    row = hosts[0]
    source = row.source
    if source.native_id != target.native_key or attrs[source.native_id].get("Footprint") != target.package:
        return None
    # This is the actual producer's exact terminal line suffix. The whole
    # label (including any internal ':', '#/' or extension) must be an exact
    # authorized document; file names never select the document domain.
    label, _, line = source.locator.rpartition(":")
    if label not in doc_bindings or not re.fullmatch(r"[1-9][0-9]*", line):
        return None
    return Host(doc_bindings[label], "PCB", board_id, source.native_id, int(line),
                source.ticket, source.client), source


def _inventory_pointer(inventory, target):
    # StaticJLC already fully validated this same frozen inventory, including
    # uniqueness and package/UID. Recover the specific item, not merely /pins.
    records = jlc._object(inventory.text())["components"]
    matches = [(index, item) for index, item in enumerate(records)
               if item["native_id"] == target.component_id]
    if len(matches) != 1 or matches[0][1]["package"] != target.package:
        return None
    i, item = matches[0]
    if item["pins"].count(target.pin) != 1:
        return None
    return f"/components/{i}/pins/{item['pins'].index(target.pin)}", f"/components/{i}/pins"


def inspect(target: Target, *, binding: jlc.Binding, entry_id: str, inventory_id: str,
            read_artifact, authorization: tuple[WholeArtifactGrant, ...] = ()) -> Result:
    """Read only independently pinned, currently authorized whole artifacts.

    read_artifact is the trusted local loader, given an exact OriginalBinding,
    not a path to open. It must enforce its own access policy and return an
    immutable Artifact with that label; no project pointer grants new access.
    All grants are checked before invoking the loader for *any* item. Neither
    a caller-supplied Gap, an Observation, nor an existing source locator is
    accepted as input. Binding and authorization cannot be inferred from the
    candidate bytes. Only a genuine current StaticJLC missing-pin result with
    independently corroborated ownership produces a source pair.

    Host.line is a 1-based original PCB COMPONENT line, not a line for the
    absent pin. InventoryItem.pointer is a JSON Pointer in a different,
    independently approved artifact. Results contain no byte authority or raw
    content; absence in this logical projection does not prove a pad is absent
    physically, that a pin is NC, or that the engineering design is correct.
    """
    if type(target) is not Target or target.instance != ():
        return _unknown("unsupported_instance_or_subject")
    expected, error = _artifacts(binding, entry_id, inventory_id, authorization)
    if error is not None:
        return _unknown(error)
    if not callable(read_artifact):
        return _unknown("whole_reader_unavailable")
    loaded = {}
    for label in (entry_id, *(k for k in sorted(expected) if k not in (entry_id, inventory_id)), inventory_id):
        ref = expected[label]
        try:
            item = read_artifact(ref)
        except (OSError, LookupError, ValueError):
            return _unknown("artifact_unavailable")
        if type(item) is not adapters.Artifact or item.location != label or item.sha256 != ref.sha256:
            return _unknown("artifact_binding_mismatch")
        if item.encoding != jlc.artifact(item.raw, location=label).encoding:
            return _unknown("artifact_encoding_mismatch")
        loaded[label] = item
    entry = loaded.pop(entry_id)
    inventory = loaded.pop(inventory_id)
    documents = tuple(loaded.values())

    reader = jlc.StaticJLC(binding, documents, inventory)
    fresh = adapters.read(reader, entry, jlc.LOGICAL, project_id=binding.project_id,
                          revision=binding.revision)
    if (fresh.status not in ("READ", "UNKNOWN") or fresh.opaque
            or any(gap.reason != "missing_native_pin" for gap in fresh.gaps)
            or (fresh.status == "UNKNOWN" and not fresh.gaps)):
        return _unknown("static_jlc_unresolved")

    # Strict DOCHEAD indexing is only corroboration over the same bytes; it
    # rejects even repeated identical headers. It does not enable CompositeJLC
    # logic or add support for any native format StaticJLC did not accept.
    evidence = jlc._Evidence()
    index = jlc._index(entry, documents, evidence, read_pad_nets=True, composite=True)
    if index is None or evidence.gaps:
        return _unknown("ambiguous_document_scope")
    board_id, pcb, _ = index
    if target.document_id != board_id:
        return _unknown("pcb_document_mismatch")
    host = _component_source(pcb, board_id, target, {k: expected[k] for k in loaded}, evidence)
    if host is None:
        return _unknown("host_unproven")
    host, source = host
    if source not in fresh.records:
        return _unknown("host_unproven")

    pointer = _inventory_pointer(inventory, target)
    if pointer is None:
        return _unknown("inventory_subject_unproven")
    item_pointer, list_pointer = pointer
    numbers = set()
    for row in pcb["PAD_NET"]:
        parent, number, _ = jlc._tuple_id(row, 3)
        if parent == host.native_key:
            numbers.add(number)
    if target.pin in numbers:
        return Result("NOT_MISSING", "pin_present")
    if not numbers or fresh.status != "UNKNOWN" or not {
        adapters.Gap("missing_native_pin", source.locator, target.pin),
        adapters.Gap("missing_native_pin", inventory_id + "#" + list_pointer, target.pin),
    } <= set(fresh.gaps):
        return _unknown("missing_pin_unproven")
    return Result("MISSING", subject=target, host=host,
                  expected=InventoryItem(expected[inventory_id], item_pointer))
