"""Owner-only declaration references for one flat paired export.

The holder independently supplies the current ledger, target and full pair
permission. These observations do not select a library, resolve an effective
value, extend a grant, create native events or confer write permission.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path

from . import client_netlists as pairs, client_part, native_files as nf, project_host, saved_symbol_pins as saved
from .identity_history import Head, History, _head
from .project import digest


@dataclass(frozen=True)
class Target:
    scope: pairs.Scope
    head: Head
    parent: Head | None
    uid: str
    persistent_id: str
    page_local: str
    board_local: str
    device: str
    symbol: str

    def __post_init__(self):
        _head(self.head)
        if self.parent is not None:
            _head(self.parent)
        if (type(self.scope) is not pairs.Scope or self.scope.page_reply_sha256 is None
                or self.scope.project_id != self.head.project_id or self.scope.page == self.scope.document
                or not nf._label(self.uid) or not nf._label(self.persistent_id)
                or not all(map(nf._reference_key, (self.page_local, self.board_local, self.device, self.symbol)))):
            raise ValueError("需要同工程的完整目标与页板依据")


@dataclass(frozen=True)
class Field:
    state: str
    line: int | None
    origin: str
    declaration: str


@dataclass(frozen=True)
class Side:
    sha256: str
    inline: Field
    external: Field
    definition: Field
    export: Field


@dataclass(frozen=True)
class Evidence:
    target: Target
    page: Side
    board: Side


def _need(condition):
    if not condition:
        raise ValueError("量值声明与当前持久身份、原件或覆盖范围不符")


def _roster(history, target):
    _need(type(history) is History and type(target) is Target)
    bindings = history.bindings(target.head)
    selected, = (row for row in bindings if row["native_id"] == target.uid)
    _need(selected["persistent_id"] == target.persistent_id)
    observation = json.loads(history.dumps())["records"][-1]["observation"]
    _need(observation["parent"] == (asdict(target.parent) if target.parent else None))
    data = observation["snapshot"]
    _need(set(data["pages"]) == {target.scope.page})
    names = data["nets"]
    _need(len(set(names.values())) == len(names) and all(map(nf._label, names.values())))
    result = {}
    for part in data["components"]:
        _need(not part["instance"] and part["page_id"] == target.scope.page)
        pins = part["pins"]
        _need(all(pin["state"] == "connected" for pin in pins.values()))
        result[part["native_id"]] = (part["ref"], part["package"],
                                     {n: names[pin["net_id"]] for n, pin in pins.items()})
    return result


def _exports(target, raw, roster, peer_ids=None):
    scope = target.scope
    capture = json.loads(raw[2])["value"]  # already parsed strictly by pairs.summarize
    for stamp in (capture["before"], capture["after"]):
        _need(type(stamp["type"]) is int and stamp["type"] == 1)
    rows = {r["uid"]: r for r in capture["rows"]}
    _need(rows.keys() == roster.keys())
    exports, peers = [], []
    for text in raw[:2]:
        table, parts, props = pairs._read(text, scope.project_id)
        _need(parts.keys() == roster.keys())
        for uid, part in parts.items():
            _need((part.ref, props[uid]["Footprint"], part.pins) == roster[uid]
                  and rows[uid]["ref"] == part.ref and rows[uid]["device"]["uuid"] == props[uid]["Device"]
                  and rows[uid]["footprint"]["uuid"] == props[uid]["Footprint"]
                  and pairs._group(props[uid])[0] in ("MISSING", "NULL", "EMPTY"))
        _need(props[target.uid]["Device"] == target.device)
        key, = (k for k, row in table["components"].items() if row["props"]["Unique ID"] == target.uid)
        _need(nf._label(key))
        exports.append((key, props[target.uid]))
        if peer_ids is not None:
            # Material already validated against the complete, current roster.
            # This projection stays in the internal replacement comparison.
            peers.append({peer_ids[uid]: pairs._value(fields)
                          for uid, fields in props.items() if uid != target.uid})
    _need(exports[0][1]["Symbol"] == target.symbol)
    return exports, tuple(peers), rows


def _peer_page(page, target, roster, rows):
    """Corroborate every peer reply UID/id with the exact local saved page.

    The retained PCB table can be compared for these same stable UIDs. This
    does not certify saved PCB peer placement or an effective board value.
    """
    peers = {uid: row["id"] for uid, row in rows.items() if uid != target.uid}
    if not peers:
        return
    _need(all(map(nf._reference_key, peers.values()))
          and len(set(peers.values())) == len(peers) and target.page_local not in peers.values())
    by_local = {local: uid for uid, local in peers.items()}
    links = {"Unique ID": peers, "Designator": {roster[uid][0]: local for uid, local in peers.items()}}
    owned, marks = set(), set()
    for _, head, body in saved._rows(page):
        if not body:
            continue
        if head["type"] == "COMPONENT":
            local, attrs = head["id"], body.get("attrs", {})
            _need(type(attrs) is dict)
            # Do not choose between inline identity and exact external links.
            for field, mapping in links.items():
                value = attrs.get(field)
                _need(type(value) is not str or value not in mapping)
            if local in by_local:
                _need(client_part._local_value_page(body) and body.get("parentId") in (None, "")
                      and not set(links).intersection(attrs) and attrs.get("Reuse Block") in (None, "")
                      and client_part._ungrouped(attrs.get("Group ID")))
                owned.add(local)
        elif head["type"] == "ATTR":
            parent, field, value = body.get("parentId"), body.get("key"), body.get("value")
            if field in links:
                mapping = links[field]
                if type(value) is str and value in mapping:
                    _need(parent == mapping[value] and client_part._local_value_page(body))
                if parent in by_local:
                    _need(type(value) is str and mapping.get(value) == parent
                          and (parent, field) not in marks and client_part._local_value_page(body))
                    marks.add((parent, field))
            elif parent in by_local and field in ("Reuse Block", "Group ID"):
                _need("value" in body and client_part._local_value_page(body)
                      and (parent, field) not in marks
                      and (client_part._ungrouped(value) if field == "Group ID" else value in (None, "")))
                marks.add((parent, field))
    _need(owned == set(by_local) and all((parent, field) in marks for parent in by_local for field in links))


def _side(target, side, local, sources, lines, primary, device, export, file_hash, expected_external):
    _need("UNVERIFIED" not in sources.values())
    document = primary[1]
    instance = lines["component_line"]
    external = sources.get("external_line")
    definition = lines["device_meta_line"]
    wanted = {instance, external, lines["device_attr_line"]}
    found = {n: (h, b) for n, h, b in saved._rows(primary) if n in wanted}
    header, body = found[instance]
    _need(header["type"] == "COMPONENT" and header["id"] == local)
    link, _ = found[lines["device_attr_line"]]
    _need(nf._reference_key(link["id"]))
    meta, = (b for n, h, b in saved._rows(device) if n == definition and h["type"] == "META")
    definition_key = (link["id"], target.device, meta["source"], target.symbol, meta["attributes"]["Footprint"])

    def field(kind, line, record, values):
        # Location and row identity can change independently of the declaration.
        root = ["value/1", target.head.project_id, target.persistent_id, side, kind]
        origin = digest([root, document, local, record])
        if values is None:
            return Field("NO_ROW", None, origin, digest([root, "NO_ROW"]))
        value = pairs._value(values)
        return Field(value["state"], line, origin, digest([root, value]))

    if external is None:
        _need(sources["external"] == "NO_ROW")
        record = None
        attr = field("external", None, None, None)
    else:
        head, row = found[external]
        _need(head["type"] == "ATTR" and nf._reference_key(head["id"])
              and row["parentId"] == local and row["key"] == "Value")
        record = head["id"]
        attr = field("external", external, record, {"Value": row["value"]} if "value" in row else {})
    if expected_external is not None:
        _need(primary[0] == "SCH_PAGE" and (primary[2], record) == expected_external)
    return Side(file_hash, field("inline", instance, local, body.get("attrs", {})), attr,
                field("definition", definition, definition_key, meta["attributes"]),
                field("export", None, *export))


def _saved_sections(documents, scope, read_sections=None):
    declared = {scope.page: "SCH_PAGE", scope.document: "PCB"}
    if read_sections is None:
        return saved._sections(documents, declared)
    return read_sections(tuple(documents), tuple(declared.items()))


def _capture_verified(cut, target, raw, roster, *, page_external=None, peer_ids=None, read_sections=None):
    scope = target.scope
    documents = {k: project_host._bytes(cut.files.entry.parent, k, stamp)
                 for k, stamp in cut.stamps.items() if Path(k).suffix.lower() in (".esch2", ".epcb2")}
    report = pairs.summarize(scope, raw, target.uid, documents.items())["part_review"]
    _need(report["local_id"] == target.page_local)
    (page_export, board_export), peers, rows = _exports(target, raw, roster, peer_ids)
    sections = list(_saved_sections(documents.items(), scope, read_sections))
    if peer_ids is not None:
        primary, = (section for section in sections if section[:2] == ("SCH_PAGE", scope.page))
        _peer_page(primary, target, roster, rows)

    def one(side, doc, local, export):
        primary, = (s for s in sections if s[1] == doc)
        device, = (s for s in sections if s[0] == "DEVICE" and s[1] == target.device and s[2] == primary[2])
        return _side(target, side, local, report["value_sources"][side], report["device_references"][side],
                     primary, device, export, sha256(documents[primary[2]]).hexdigest(),
                     page_external if side == "page" else None)

    return (Evidence(target, one("page", scope.page, target.page_local, page_export),
                     one("board", scope.document, target.board_local, board_export)), peers)


def _capture(cut, target, raw, roster, *, page_external=None):
    return _capture_verified(cut, target, raw, roster, page_external=page_external)[0]


def _capture_replacement(cut, target, raw, roster, history, *, read_sections=None):
    # Use the independent identity head, never a designator or row GUID in the
    # client's export, to compare all peer values across adjacent captures.
    bindings = history.bindings(target.head)
    peer_ids = {row["native_id"]: row["persistent_id"] for row in bindings}
    _need(len(peer_ids) == len(bindings) == len(set(peer_ids.values()))
          and peer_ids.keys() == roster.keys() and peer_ids.get(target.uid) == target.persistent_id)
    return _capture_verified(cut, target, raw, roster, peer_ids=peer_ids, read_sections=read_sections)


def bind(host, history, target, *, current, read):
    """Register the ordinary pair and return a private reader for this cut only.

    current() attests both the original pair permission and the entire Target.
    The returned callable yields None on loss of evidence or authority. It is
    not an operation available to request JSON, even to a client holding a UID.
    """
    roster = _roster(history, target)
    _need(callable(current) and callable(read))

    def grant():
        live = current()
        return target.scope if type(live) is Target and live == target else None

    host.bind_client_netlists(target.scope, current=grant, read=read)
    link = host._client_nets
    cut = host.cut

    def capture(scope, raw):
        _need(scope == target.scope)
        return {"evidence": _capture(cut, target, raw, roster)}

    def observe():
        if host._client_nets is not link or host.cut is not cut:
            return None
        result, retained = host._client_report(target.scope.document, lambda: host._client_nets, capture)
        if retained is None or not retained():
            # A failed sample retires this grant, never a replacement session.
            if host._client_nets is link and host.cut is cut:
                host._retire()
            return None
        return result.get("evidence")

    return observe
