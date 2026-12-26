"""Review registered feedback roles against independent synthetic pin evidence.

Only an embedded read owner can supply an exact-cut capability. The comparison
does not select a library, approve a nominal model or infer physical wiring.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from . import feedback_topology, logical_object_facts as facts, nets, project
from .feedback_topology import DeviceBinding, FeedbackBinding
from .resistor_origin import ResistorBinding
from .source_checks import PinTable, Source
from .transactions import Workspace


_ROLES = ("output", "feedback", "reference")
_ARMS = ("upper", "lower")
_CONTROLLER = "uid channel model manufacturer library_id library_version package symbol_unit"
_LIBRARY = "model library_id library_version package symbol_unit"
_COVERAGE = "controller_used_endpoints_exact"
_DOC_LIMIT = 256 * 1024


@dataclass(frozen=True, repr=False)
class Document:
    source: Source
    text: str


@dataclass(frozen=True, repr=False)
class RoleAccess:
    """A local owner's decision for this exact read handle and FactCut."""
    workspace: Workspace
    cut: facts.FactCut
    target: str
    decision_revision: str
    operation_id: str
    binding: FeedbackBinding
    use_source: Source
    intent: Document
    assertion: Document
    original: Document


def _need(ok):
    if not ok:
        raise ValueError("unverified synthetic role originals")


def _label(value):
    return type(value) is str and 0 < len(value) <= 180 and value.strip() == value and value.isprintable()


def _fields(row, names):
    keys = names.split()
    _need(type(row) is dict and row.keys() == set(keys))
    return row


def _labels(row):
    _need(all(map(_label, row.values())))
    return row


def _only(row, names):
    return {k: row[k] for k in names.split()}


def _source(value):
    _need(type(value) is Source and _label(value.reference) and _label(value.revision)
          and facts._sha(value.sha256))
    return value


def _source_record(doc):
    return _source(Source(**_fields(doc, "reference revision sha256")))


def _document(held):
    _need(type(held) is Document and type(held.text) is str and 0 < len(held.text) <= _DOC_LIMIT)
    source = _source(held.source)
    raw = held.text.encode("utf-8")
    _need(len(raw) <= _DOC_LIMIT and sha256(raw).hexdigest() == source.sha256)
    return held.text


def _reject_constant(_):
    raise ValueError("non-finite role record")


def _json(text):
    return json.loads(text, object_pairs_hook=nets.unique_object, parse_constant=_reject_constant)


def _registered(state, source):
    return _document(Document(_source(source), dict(state["task"].sources)[source]))


def _rows(items, names):
    _need(type(items) is list and len(items) == len(_ROLES))
    indexed = {}
    for row in items:
        _labels(_fields(row, names))
        _need(row["raw_pin"] not in indexed)
        indexed[row["raw_pin"]] = row
    _need(len({row["pad"] for row in indexed.values()}) == len(_ROLES))
    return indexed


def _binding_ticket(binding):
    _need(type(binding) is FeedbackBinding and type(binding.resistors) is tuple
          and len(binding.resistors) == 2 and all(type(x) is ResistorBinding for x in binding.resistors)
          and type(binding.controller) is DeviceBinding and type(binding.load) is DeviceBinding)
    for resistor in binding.resistors:
        _source(resistor.source)
        _labels({k: v for k, v in vars(resistor).items() if k != "source"})
    for device in (binding.controller, binding.load):
        _labels(vars(device))
    _labels({k: v for k, v in vars(binding).items() if k not in ("resistors", "controller", "load")})
    return project.canonical(asdict(binding))


def _take(authorize, workspace, cut, target):
    # Caller is a trusted local authority, not an input document. Do not
    # exchange a nominal grant for this grant; neither implies the other.
    try:
        grant = authorize(workspace, cut, target)
        _need(type(grant) is RoleAccess and grant.workspace is workspace and grant.cut is cut
              and type(grant.target) is str and grant.target == target
              and _label(grant.decision_revision) and _label(grant.operation_id))
        docs = (grant.intent, grant.assertion, grant.original)
        ticket = (grant.decision_revision, grant.operation_id, _binding_ticket(grant.binding),
                  _source(grant.use_source), tuple((_source(d.source), _document(d)) for d in docs))
        return grant, ticket
    except Exception:
        return None, None


def _original_matches(document, proof, pins):
    """Parse only the bounded synthetic sheet table, never commercial prose."""
    lines = _document(document).splitlines()
    header = (
        "SYNTHETIC COMPONENT FUNCTION SHEET - NOT A COMMERCIAL DATASHEET",
        "Document ID: " + proof["device_document"], "Manufacturer: " + proof["manufacturer"],
        "Device: " + proof["model"], "Library: " + proof["library_id"],
        "Library version: " + proof["library_version"], "Package: " + proof["package"],
        "Symbol unit: " + proof["symbol_unit"], "Coverage: " + proof["coverage"],
    )
    _need(tuple(lines[:len(header)]) == header)
    label, end = "raw pin | package pad | function | direction", "END INTERFACE TABLE"
    _need(lines.count(label) == 1 and lines.count(end) == 1)
    first, last = lines.index(label), lines.index(end)
    _need(first >= len(header) and last - first == 4)
    names = "raw_pin pad function direction"
    rows = [dict(zip(names.split(), line.split(" | "), strict=True)) for line in lines[first + 1:last]]
    _need(_rows(rows, names) == pins)


def _independent(grant, cut):
    intent = _json(_document(grant.intent))
    _fields(intent, "schema parent project revision scope target circuit controller other_instance source operation endpoints load arms")
    _need(intent["schema"] == "forgepcb-local-l19-synthetic-design/1"
          and type(intent["parent"]) is str and re.fullmatch(r"[0-9a-f]{40}", intent["parent"]) and (intent["project"], intent["revision"]) == (cut.project_id, cut.revision)
          and intent["target"] == grant.target == "circuit/" + intent["circuit"])
    scope = _labels(_fields(intent["scope"], "mode board variant page tab capture_cut table_version"))
    _need(scope["mode"] == cut.mode)
    controller = _labels(_fields(intent["controller"], _CONTROLLER))
    operation = _labels(_fields(intent["operation"], "id holder target_read_grant runtime_cut"))
    _need(operation["id"] == grant.operation_id)
    endpoints = _fields(intent["endpoints"], "output feedback reference")
    for row in endpoints.values():
        _labels(_fields(row, "raw_pin pad net function direction"))
    _need(len({e["net"] for e in endpoints.values()}) == len(_ROLES)
          and tuple(endpoints[r]["direction"] for r in _ROLES) == ("output", "input", "reference"))
    declared = _rows(list(endpoints.values()), "raw_pin pad net function direction")

    proof = _json(_document(grant.assertion))
    _fields(proof, "schema record lineage device_document manufacturer model library_id library_version package symbol_unit coverage pins")
    basis = _labels(_fields(intent["source"], "role design_document_id review_id coverage"))
    original = _source(grant.original.source)
    _need(proof["schema"] == "l19j-fixed-functional-assertion/1"
          and proof["device_document"] == basis["design_document_id"] == original.reference
          and proof["record"] == grant.assertion.source.reference and basis["role"] == "synthetic_device_function_review"
          and grant.assertion.source.revision == original.revision == controller["library_version"]
          and proof["coverage"] == basis["coverage"] == _COVERAGE
          and _only(proof, _LIBRARY + " manufacturer") == _only(controller, _LIBRARY + " manufacturer")
          and type(proof["lineage"]) is list and proof["lineage"]
          and all(map(_label, proof["lineage"])) and len(set(proof["lineage"])) == len(proof["lineage"]))
    pins = _rows(proof["pins"], "raw_pin pad function direction")
    _need(pins.keys() == declared.keys())
    _need(all(p == _only(declared[k], "raw_pin pad function direction") for k, p in pins.items()))
    _original_matches(grant.original, proof, pins)
    return intent, controller, endpoints, pins, frozenset(proof["lineage"])


def _engineering(state, cut, grant, intent, controller, pins, lineage):
    b = grant.binding
    use = _fields(_json(_registered(state, grant.use_source)),
                  "schema project revision generation mode circuit operation_id pair library controller rows coverage")
    _need(use["schema"] == "forgepcb.feedback-pin-use/1"
          and (use["project"], use["revision"], use["mode"], use["circuit"], use["operation_id"]) ==
              (cut.project_id, cut.revision, cut.mode, intent["circuit"], grant.operation_id)
          and type(use["generation"]) is int and use["generation"] == cut.generation
          and use["coverage"] == _COVERAGE
          and _labels(_fields(use["controller"], _CONTROLLER)) == controller)
    pair, library = _source_record(use["pair"]), _source_record(use["library"])
    docs = tuple(d.source for d in (grant.intent, grant.assertion, grant.original))
    all_sources = (*docs, grant.use_source, pair, library)
    _need(len({s.reference for s in all_sources}) == len(all_sources)
          and len({s.sha256 for s in all_sources}) == len(all_sources))
    _need((library.reference, library.revision) == (controller["library_id"], controller["library_version"]))
    load = _labels(_fields(intent["load"], "uid channel model supply_pin reference_pin"))
    _need((b.load.uid, b.load.channel, b.load.model, b.load_pin, b.return_pin) ==
          (load["uid"], load["channel"], load["model"], load["supply_pin"], load["reference_pin"]))
    # Arm ownership is a separate topological fact. The contract binds
    # exact stable IDs to upper/lower, but never polarity or a numeric value.
    arms = _fields(intent["arms"], "upper lower")
    endpoint = intent["endpoints"]
    expected_arms, models = {}, {}
    for role, end in zip(_ARMS, ("output", "reference"), strict=True):
        arm = _fields(arms[role], "uid model value_ohm terminals")
        _need(_label(arm["uid"]) and _label(arm["model"]) and "/" not in arm["uid"])
        ends = arm["terminals"]
        _need(type(ends) is dict and len(ends) == 2 and all(map(_label, ends)))
        _labels(ends)
        _need(set(ends.values()) == {endpoint[end]["net"], endpoint["feedback"]["net"]})
        target = "part/" + intent["circuit"] + "/" + arm["uid"]
        expected_arms[role] = target
        models[target] = arm["model"]
    _need(len(models) == len(_ARMS) and {r.target: r.model for r in b.resistors} == models)
    _need((b.controller.uid, b.controller.model, b.controller.channel) ==
          (controller["uid"], controller["model"], controller["channel"]))
    _need(all(r.source == pair and r.target.rsplit("/", 1)[0] == "part/" + intent["circuit"] for r in b.resistors))
    issued = intent["scope"]
    # Re-registering a byte-identical use document does not certify that it
    # was acquired in this capture. The synthetic contract has no alias for
    # a separate use epoch.
    _need(grant.use_source.revision == pair.revision == issued["capture_cut"]
          and all((r.page, r.board, r.variant, r.tab) ==
                  (issued["page"], issued["board"], issued["variant"], issued["tab"]) for r in b.resistors))
    trace = feedback_topology.identify(state, b)
    _need(trace["status"] == "IDENTIFIED")
    # Identify intentionally ignores library/unit attributes, so correlate the
    # exact controller rows of the paired input with the installed selection.
    raw = _json(_registered(state, pair))
    for side in ("sch", "pcb"):
        table = raw[side]
        entry, = (row for row in table["components"].values() if row["props"]["Unique ID"] == controller["uid"])
        props = entry["props"]
        _need(table["version"] == issued["table_version"] and
              (props["Footprint"], props["Symbol Unit"], props["Library ID"], props["Library Version"]) ==
              (controller["package"], controller["symbol_unit"], library.reference, library.revision))
    selected = _fields(_json(_registered(state, library)), "schema " + _LIBRARY + " pins")
    _need(selected["schema"] == "forgepcb.feedback-pin-library/1" and _only(selected, _LIBRARY) == _only(controller, _LIBRARY))
    rows = _rows(use["rows"], "raw_pin pad net")
    functions = _rows(selected["pins"], "raw_pin pad function direction")
    _need(rows.keys() == functions.keys() == pins.keys())
    _need(all(row["pad"] == functions[k]["pad"] for k, row in rows.items()))
    _need(all(row["direction"] in ("output", "input", "reference", "bidirectional", "passive")
              for row in functions.values()))
    _need(all(s.reference not in lineage and s.sha256 not in lineage for s in (grant.use_source, pair, library)))
    active, = (p for p in state["inputs"]["logical"].libraries if p.scope == controller["model"])
    _need(type(active) is PinTable and active.complete is True and active.source == library
          and (active.model, active.package, active.version) ==
              (controller["model"], controller["package"], library.revision)
          and not lineage.intersection(active.lineage)
          and dict(active.pins) == {f["pad"]: f["function"] for f in functions.values()})
    names = dict(output=trace["controller"]["output"], feedback=trace["controller"]["sense"],
                 reference=trace["controller"]["reference"])
    _need(set(names.values()) == rows.keys()
          and {names["output"]: trace["rail"], names["feedback"]: trace["sense"],
               names["reference"]: trace["reference"]} == {k: r["net"] for k, r in rows.items()})
    trace_arms = _fields(trace["arms"], "upper lower")
    arm_conflicts = [role for role in _ARMS if trace_arms[role]["target"] != expected_arms[role]]
    return rows, functions, names, arm_conflicts


def _assess(state, cut, grant):
    intent, controller, expected, pins, lineage = _independent(grant, cut)
    rows, functions, selected, arm_conflicts = _engineering(state, cut, grant, intent, controller, pins, lineage)
    report = []

    def verify(same):
        return "MATCH" if same else "CONFLICT"

    for role in _ROLES:
        planned = expected[role]
        pin = selected[role]
        observed = functions[pin]
        actual = rows[pin]
        report.append(dict(role=role, original_pin=planned["raw_pin"],
            function=verify(observed["function"] == planned["function"]),
            direction=verify(observed["direction"] == planned["direction"]),
            endpoint=verify((pin, actual["pad"], actual["net"]) ==
                            (planned["raw_pin"], planned["pad"], planned["net"]))))
    match = not arm_conflicts and all("CONFLICT" != row[key] for row in report
                                      for key in ("function", "direction", "endpoint"))
    result = dict(status="REFERENCE_ONLY" if match else "BLOCKED", scope="synthetic_feedback_roles_only",
                  library_use="REGISTERED_MATCH", library_selection="UNVERIFIED", roles=report,
                  engineering_approval=False, authorizes_write=False, authorizes_dispatch=False)
    if arm_conflicts:
        # Only authorized role labels; never disclose actual IDs or encode
        # a resistor's placement as a controller-pin direction violation.
        result["arm_conflicts"] = arm_conflicts
    return result


def read(service, target, *, expected_pin, authorize=None):
    """Consume scoped proof inside one live read-only recovery and release fence."""
    from .configuration_service import ConfigurationService

    hold = {"status": "HOLD"}
    if (type(service) is not ConfigurationService or not facts._target(target)
            or not target.startswith("circuit/") or not facts._sha(expected_pin) or not callable(authorize)):
        return hold
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=expected_pin)
            if state["blockers"]:
                return hold
            connection = workspace._db
            version, = connection.execute("PRAGMA main.data_version").fetchone()
            cut = facts._cut(state)
            grant, ticket = _take(authorize, workspace, cut, target)
            if grant is None:
                return hold
            try:
                answer = _assess(state, cut, grant)
            except facts._READ_ERRORS:
                answer = {"status": "UNVERIFIED"}

            def final():
                return (_take(authorize, workspace, cut, target)[1] == ticket
                        and workspace._db is connection and not connection.in_transaction
                        and connection.execute("PRAGMA main.data_version").fetchone() == (version,))

            # Recheck the actual Workspace and the same scoped holder, including
            # writes/rebinding inside the last callback. No previous result or
            # capability survives; each request has a fresh Workspace/FactCut.
            if facts._current(service, opened, workspace, state, final_check=final):
                return answer
    except facts._READ_ERRORS:
        pass
    return hold
