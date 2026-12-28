"""A10: bounded evidence projection over the existing pinned logical query."""
from contextlib import ExitStack
from dataclasses import asdict, dataclass, field, fields, replace
import json
import os
import re
import sqlite3

from . import circuit_evidence, configuration_query, configuration_verification, configuration_workflow, original_index, resources
from .adapters import Artifact
from .configuration_service import ConfigurationService, _anchor
from .project import digest
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch


_SHA = re.compile(r"[0-9a-f]{64}")
_UNSAFE_SEGMENT = re.compile(r"[\\\x00-\x1f\x7f-\x9f]")
_TEXT_ONLY_ESCAPES = re.compile(r"[\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]")
_WIDTHS = {"port": 1, "check": 1, "part": 2, "case": 2, "circuit": 1, "model": 1,
           "package": 2, "library": 1, "channel": 1}
_MAX_ROWS = 50
_MAX_FACTS = 2048
_MAX_FIELD_BYTES = 768
_MAX_GAPS = 128
_MAX_FRAGMENT_LINES = 16
_MAX_FRAGMENT_BYTES = 8192
_READ_ERRORS = (AttributeError, KeyError, IndexError, OSError, TypeError, ValueError, sqlite3.Error, RecursionError)
_LOSSES = ("only_selected_logical_facts", "not_native_geometry_or_layer_coverage",
           "not_runtime_receipts_or_engineering_release", "raw_original_and_simulation_inputs_not_in_fact_pages")
_ORDER = {name: i for i, name in enumerate(("target", "issue", "connection_comparison", "check", "coverage",
                                           "lock", "endpoint", "relation", "object", "source"))}


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _target(value):
    if type(value) is not str:
        return False
    try:
        if len(value.encode("utf-8")) > _MAX_FIELD_BYTES:
            return False
        if value in ("title", "stackup", "drawing", "configuration"):
            return True
        kind, *parts = value.split("/")
        if kind in ("issue", "finding"):
            return len(parts) == 1 and _sha(parts[0])
        if len(parts) != _WIDTHS.get(kind, -1) or any(
                part in (".", "..") or _UNSAFE_SEGMENT.search(part) for part in parts):
            return False
        if kind == "port":
            resources.named(parts[0])
        elif kind == "check":
            return configuration_workflow._text(parts[0])
        else:
            for part in parts:
                circuit_evidence._name(part)
        return True  # A declared lookup key, never a path or pattern.
    except ValueError:
        return False


@dataclass(frozen=True)
class FactCut:
    project_id: str
    pin: str
    revision: str
    generation: int
    mode: str
    event_checkpoint: str


@dataclass(frozen=True)
class FactItem:
    """Stable row id with explicitly named scalar values, not a raw record."""

    id: str
    kind: str
    subject: str
    fields: tuple[tuple[str, str | int | bool | None], ...]


@dataclass(frozen=True)
class FactCursor:
    """Comparison cursor, not authorization; independently checked per read."""

    selection_sha256: str
    prefix_sha256: str
    offset: int
    limit: int


@dataclass(frozen=True)
class FactPage:
    status: str
    target: str | None
    cut: FactCut | None = None
    items: tuple[FactItem, ...] = ()
    gaps: tuple[str, ...] = ()
    losses: tuple[str, ...] = _LOSSES
    selection_sha256: str | None = None
    start: int = 0
    total: int = 0
    next_page: FactCursor | None = None


def _hold(reason, target=None):
    return FactPage("HOLD", target, gaps=(reason,))


class _SelectionTooLarge(ValueError):
    pass


def _item(kind, subject, key="", **values):
    if any(value is not None and type(value) not in (str, int, bool) for value in values.values()):
        raise ValueError("logical fact fields must be scalar")
    if any(type(value) is str and len(value.encode("utf-8")) > _MAX_FIELD_BYTES
           for value in (subject, *values.values())):
        raise _SelectionTooLarge
    # An endpoint keeps its row ID when its net changes. The selection
    # fingerprint separately covers the current contents.
    return FactItem(digest(["forgepcb.logical-fact-item/1", kind, subject, key]), kind, subject,
                    tuple(sorted(values.items())))


def _cut(state):
    logical = state["inputs"].get("logical")
    if logical is None:
        raise ValueError("no logical input")
    task = state["task"]
    return FactCut(task.project_id, state["pin"], logical.revision, task.generation, task.mode, state["checkpoint"])


def _current(service, opened, workspace, state, *, final_check=None):
    # Rebinding a task changes the ledger, not necessarily the logical
    # revision, event checkpoint, database identity or external anchor.
    db = workspace._db
    version, = db.execute("PRAGMA main.data_version").fetchone()

    def stable():
        return (_anchor(service.origin_path) == service.workspace_origin
                and workspace._db is db and not db.in_transaction
                and os.path.samestat(opened, service.database_path.stat())
                and db.execute("PRAGMA main.data_version").fetchone() == (version,))

    live = workspace.recover(expected=state["pin"])
    if _cut(live) != _cut(state) or live["blockers"] != state["blockers"] or not stable():
        return False
    return final_check is None or (final_check() and stable())


def _basis(row):
    return row["reference"], row["revision"], row["sha256"], row.get("locator")


def _source(subject, row, association):
    reference, revision, sha256, locator = _basis(row)
    Source(reference, revision, sha256)
    return _item("source", subject, (*_basis(row), association), reference=reference, revision=revision,
                 sha256=sha256, locator=locator, association=association,
                 basis=row.get("basis", "registered_task_source"), confirmation_event=row.get("event_id"))


def _port(rows, target, sources, items, gaps):
    row = rows[target]
    assigned = (row.get("assignment") or {}).get("signals", {})
    for role, net in sorted(row["requirements"]["signals"].items()):
        pin = assigned.get(role) or {}
        if pin and pin["net"] != net:
            gaps.add("declared_and_assigned_signal_mismatch")
        items.append(_item("endpoint", target, ("configuration", role), namespace="configuration",
                           terminal=role, net=net, assigned_net=pin.get("net"), gpio=pin.get("gpio"),
                           pad=pin.get("pad"), alternate_function=pin.get("af"),
                           drive=pin.get("drive"), peer=pin.get("peer")))
    if not assigned:
        gaps.add("port_assignment_unavailable")
    lock = row.get("lock")
    if lock:
        source = sources.get(_basis(lock["source"]))
        if source is None:
            gaps.add("lock_source_unverified")
        else:
            items.append(_item("lock", target, "resource", instance=lock["instance"],
                               reference=source["reference"], source_revision=source["revision"],
                               source_sha256=source["sha256"], locator=source.get("locator"),
                               confirmation_event=source.get("event_id")))
    elif "workspace_lock_intent_source_unverified" not in gaps:
        items.append(_item("lock", target, "resource", state="no_lock_in_current_configuration"))
    for key, value in rows.items():
        if key.startswith("mode/"):
            items.append(_item("relation", target, key, related=key, relation="configured_mode",
                               resource_state=value["resource_state"]))
        elif key.startswith("pullup/"):
            items.append(_item("relation", target, key, related=key, relation="declared_pullup",
                               resistance=value, unit="ohm"))


def _case_connections(rows, target, sources, items, gaps):
    case = rows[target]["value"]
    circuit_key = "circuit/" + case["circuit"]
    circuit_row = rows.get(circuit_key) or {}
    circuit = circuit_row.get("value") or {}
    expected_source = sources.get(_basis(case["source"] | {"locator": case["locator"]}))
    observed_source = (sources.get(_basis(circuit["source"] | {"locator": circuit["locator"]}))
                       if circuit else None)

    def unable(reason):
        gaps.add(reason)
        items.append(_item("connection_comparison", target, "summary", status="NOT_EVALUATED", reason=reason,
                           authority="logical_declarations_only"))

    if not expected_source or not observed_source:
        unable("case_connection_source_unverified")
        return
    if (expected_source["sha256"] == observed_source["sha256"]
            or expected_source["reference"] == observed_source["reference"]):
        unable("case_connection_sources_not_independent")
        return
    if circuit["complete"] is not True or not circuit_row.get("depends_on"):
        unable("case_connection_circuit_incomplete")
        return
    observed = {}
    for key in circuit_row["depends_on"]:
        part = (rows.get(key) or {}).get("value")
        if not part or key != f"part/{case['circuit']}/{part['id']}":
            unable("case_connection_observed_projection_unverified")
            return
        observed.update(((key, terminal), net) for terminal, net in part["pins"])
    expected = {(f"part/{case['circuit']}/{part}", terminal): net for part, terminal, net in case["connections"]}
    source_ids = dict(
        observed_source_id=_source(circuit_key, observed_source, "exact_extraction_locator").id,
        expected_source_id=_source(target, expected_source, "exact_extraction_locator").id,
    )
    changed = 0
    for owner, terminal in sorted(observed.keys() | expected.keys()):
        before = observed.get((owner, terminal))
        want = expected.get((owner, terminal))
        if before == want:
            continue
        changed += 1
        status, code = (("MISSING_OBSERVED", "case_connection_missing_observed") if before is None else
                        ("MISSING_EXPECTED", "case_connection_missing_expected") if want is None else
                        ("NET_MISMATCH", "case_connection_net_mismatch"))
        gaps.add(f"{code}:{owner}/{terminal}")
        items.append(_item("connection_comparison", owner, (target, terminal), case=target, terminal=terminal,
                           observed_net=before, expected_net=want, status=status,
                           authority="logical_declarations_only", **source_ids))
    status = "DECLARATIONS_DIFFER" if changed else "DECLARATIONS_AGREE"
    items.append(_item("connection_comparison", target, "summary", status=status, differences=changed,
                       authority="logical_declarations_only", **source_ids))


def _logical(items, rows, target):
    for key, row in sorted(rows.items()):
        value = row.get("value")
        kind, *parts = key.split("/")
        items.append(_item("object", key, fact_kind=kind, value_ref=row["value_ref"],
                           dependency_state="UNVERIFIED" if row["depends_on"] is None else "DECLARED"))
        for dependency in row["depends_on"] or ():
            items.append(_item("relation", key, dependency, relation="declared_upstream", related=dependency))
        if kind == "part" and type(value) is dict and len(parts) == 2:
            items.append(_item("object", key, "component_value", value=value["value"], unit=value["unit"],
                               model=value["model"]))
            for terminal, net in value["pins"]:
                items.append(_item("endpoint", key, ("circuit", terminal), namespace="circuit",
                                   circuit=parts[0], terminal=terminal, net=net))
        elif kind == "case" and type(value) is dict and key == target:
            for part, terminal, net in value["connections"]:
                owner = f"part/{value['circuit']}/{part}"
                items.append(_item("endpoint", owner, ("case_expectation", key, terminal),
                                   namespace="case_expectation", case=key, circuit=value["circuit"],
                                   terminal=terminal, net=net))
        elif key == "title" and type(value) is str:
            items.append(_item("object", key, "title", title=value))


def _object(state, target, items, gaps):
    report = configuration_query.query(state, target=target)
    gaps.update(report["gaps"])
    if report["status"] != "OK" or target not in report["rows"]:
        return False
    rows = report["rows"]
    sources = {_basis(row): row for row in report["sources"]}
    if target.startswith("port/"):
        _port(rows, target, sources, items, gaps)
        items.extend(_source(target, s, "configuration_reference") for s in sources.values())
    elif target.startswith("check/"):
        policy = rows[target]["policy"]
        items.append(_item("check", target, execution=policy["execution"], required=policy["required"],
                           evidence_status=policy["evidence_status"], authority="configuration_precheck_only"))
        items.extend(_source(target, s, "configuration_policy") for s in sources.values())
    elif target == "configuration":
        # Do not deliver the whole configuration returned by the legacy API.
        items.extend(_source(target, s, "configuration_reference") for s in sources.values())
        gaps.add("request_specific_port_or_check_for_details")
    else:
        _logical(items, rows, target)
        if target.startswith("case/"):
            _case_connections(rows, target, sources, items, gaps)
        represented = set()
        for key, row in rows.items():
            value = row.get("value")
            if type(value) is dict and type(value.get("source")) is dict and type(value.get("locator")) is str:
                basis = _basis(value["source"] | {"locator": value["locator"]})
                if basis in sources:
                    represented.add(basis)
                    items.append(_source(key, sources[basis], "exact_extraction_locator"))
        items.extend(_source(target, sources[key], "context_only_not_exact_target")
                     for key in sources.keys() - represented)
    if not sources:
        gaps.add("source_locator_unavailable")
    return True


def issue_target(row):
    """Identity of a current-plan compiler issue, not a finding or access grant."""
    return "issue/" + digest(["forgepcb.logical-plan-issue/1", row])


def _plan(state, cut):
    plan = configuration_verification.read_plan(state)
    binding = plan.get("binding") or {}
    if (plan["status"] == "PLANNED" and plan.get("source")
            and (binding.get("project_id"), binding.get("revision"), binding.get("generation"),
                 binding.get("mode"), binding.get("domain")) ==
                (cut.project_id, cut.revision, cut.generation, cut.mode, "logical")):
        return plan, None
    return None, plan.get("reason") or "current_plan_unverified"


def _issue(state, cut, target, items, gaps):
    plan, reason = _plan(state, cut)
    if plan is None:
        gaps.add(reason)
        return False
    matches = [row for row in plan["issues"] if issue_target(row) == target]
    if len(matches) != 1:
        gaps.add("compiler_issue_not_uniquely_in_current_plan")
        return False
    issue, = matches
    obj = issue.get("object_id")
    detail = {key: issue[key] for key in ("metric", "unit", "lower", "upper", "missing_side", "length_nm")
              if key in issue}
    items.append(_item("issue", target, reason=issue["reason"], rule_id=issue["rule_id"],
                       rule_version=issue["version"], fragment_id=issue.get("fragment_id"),
                       object_id=obj, blocking=issue["blocking"], authority="logical_compiler_only", **detail))
    items.append(_source(target, plan["source"], "current_plan_registration"))
    if obj is None or not _target(obj) or not _object(state, obj, items, gaps):
        gaps.add("compiler_issue_object_unavailable")
    gaps.add("compiler_issue_is_not_an_accepted_finding")
    return True


def _check_scope(state, cut, target, items, gaps):
    """The current plan can be verified even when the old precheck is historical."""
    gaps.add("current_runtime_receipt_not_read")
    plan, reason = _plan(state, cut)
    if plan is None:
        gaps.add(reason)
        return False
    check_id = target.removeprefix("check/")
    related, projected = set(), []
    for section in ("obligations", "coverage_gaps", "manual_pending", "exclusions"):
        for row in plan[section]:
            activation = row["target"]
            if activation["check_id"] != check_id:
                continue
            projected.append(_item("coverage", target, (section, activation["scope"]), assessment=section,
                                   scope=activation["scope"], object_id=row["object_id"], fragment_id=row["fragment_id"],
                                   rule_id=row["rule_id"], input_hash=row["input_hash"], reason=row.get("reason"),
                                   applicability=row["applicability"], authority="current_registered_plan"))
            if row.get("reason"):
                gaps.add(row["reason"])
            if row.get("object_id") is not None:
                related.add(row["object_id"])
    for row in plan["uncovered_required_checks"]:
        if row["check_id"] == check_id:
            gaps.add(row["reason"])
            projected.append(_item("coverage", target, "uncovered_required_check",
                                   assessment="uncovered_required_check", reason=row["reason"],
                                   authority="current_registered_plan"))
    candidate_inputs = []
    for section in ("auto_candidates", "manual_candidates"):
        for row in plan[section]:
            if row["check_id"] == check_id:
                related.update(row["roots"])
                candidate_inputs.append((section, row))
    if not projected and not candidate_inputs:
        gaps.add("check_not_in_current_plan_projection")
        return False
    items.extend(projected)
    located = set()
    for obj in sorted(related):
        if not _target(obj) or not _object(state, obj, items, gaps):
            gaps.add("check_related_object_unavailable")
        else:
            located.add(obj)
    # A check may have multiple scopes and a scope may have multiple roots.
    # Keep the plan's edges, not just the union of their reachable objects.
    for section, row in candidate_inputs:
        scope, roots = row["scope"], row["roots"]
        # One known root fits the existing scalar row without another page.
        link = {"input_root": roots[0]} if len(roots) == 1 and roots[0] in located else {}
        items.append(_item("coverage", target, (section, scope), assessment=section, scope=scope,
                           input_hash=row["input_hash"], input_root_count=len(roots),
                           authority="current_registered_plan", **link))
        if len(roots) > 1:
            for root in roots:
                if root in located:
                    items.append(_item("relation", target, ("candidate_input", section, scope, root),
                                       relation="candidate_input", assessment=section, scope=scope, related=root))
    items.append(_source(target, plan["source"], "current_plan_registration"))
    return True


def _read_selected(state, cut, target):
    items, gaps = [_item("target", target, domain="logical")], set()
    if target.startswith("finding/"):
        gaps.add("independent_accepted_finding_source_not_connected")
        found = False
    elif target.startswith("issue/"):
        found = _issue(state, cut, target, items, gaps)
    else:
        found = _object(state, target, items, gaps)
        if target.startswith("check/"):
            found = _check_scope(state, cut, target, items, gaps) or found
    if found:
        relevant = {row.subject for row in items}
        relevant.update(dict(row.fields).get("object_id") for row in items if row.kind in ("coverage", "issue"))
        items.extend(_item("lock", key, "task", authority="current_task_scope", reason=reason)
                     for domain, key, reason in state["task"].locks if domain == "logical" and key in relevant)
    gaps.update(state["blockers"])
    if (len(items) > _MAX_FACTS or len(gaps) > _MAX_GAPS
            or any(len(gap.encode("utf-8")) > _MAX_FIELD_BYTES for gap in gaps)):
        raise _SelectionTooLarge
    ordered = tuple(sorted(set(items), key=lambda row: (_ORDER[row.kind], row.subject, row.id)))
    if len({row.id for row in ordered}) != len(ordered):
        return "UNKNOWN", (), ("ambiguous_fact_identity",)
    return ("PARTIAL" if gaps else "OK") if found else "UNKNOWN", ordered, tuple(sorted(gaps))


def _cursor(page):
    if page is None or type(page) is FactCursor:
        return page
    if type(page) is dict and set(page) == {field.name for field in fields(FactCursor)}:
        return FactCursor(**page)
    raise ValueError("invalid fact cursor")


def _page(cut, target, status, items, gaps, limit, page):
    wire = tuple(map(asdict, items))
    selection = digest(["forgepcb.logical-fact-selection/1", asdict(cut), target, status, gaps, _LOSSES, wire])

    def prefix(end):
        return digest(["forgepcb.logical-fact-prefix/1", selection, wire[:end]])

    start = 0
    if page is not None:
        if (page.selection_sha256 != selection or type(page.limit) is not int or page.limit != limit
                or type(page.offset) is not int or not 0 < page.offset < len(items) or page.offset % limit
                or page.prefix_sha256 != prefix(page.offset)):
            return _hold("fact_page_scope_or_prefix_mismatch", target)
        start = page.offset
    end = start + limit
    next_page = FactCursor(selection, prefix(end), end, limit) if end < len(items) else None
    return FactPage(status, target, cut, items[start:end], gaps, _LOSSES, selection, start, len(items), next_page)


def _blocked(state):
    return bool(set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"})


def read_facts(service, target, *, expected_pin, limit=32, page=None):
    """Read one selected logical object/check/compiler issue, pinned per page."""
    if type(service) is not ConfigurationService or not _target(target) or not _sha(expected_pin):
        return _hold("invalid_target_or_workspace_pin")
    if type(limit) is not int or not 1 <= limit <= _MAX_ROWS:
        return _hold("invalid_fact_page_limit", target)
    try:
        cursor = _cursor(page)
    except ValueError:
        return _hold("invalid_fact_cursor", target)
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=expected_pin)
            if _blocked(state):
                return _hold("workspace_continuity_unverified", target)
            cut = _cut(state)
            status, items, gaps = _read_selected(state, cut, target)
            result = _page(cut, target, status, items, gaps, limit, cursor)
            if _current(service, opened, workspace, state):
                return result
    except WorkspacePinMismatch:
        return _hold("workspace_pin_mismatch", target)
    except _SelectionTooLarge:
        return _hold("fact_selection_exceeds_read_budget", target)
    except _READ_ERRORS:
        pass
    return _hold("workspace_or_projection_unverified", target)


def present(page, *, format="topology"):
    """Exactly the same fact page as a topology dictionary or compact text."""
    if type(page) is not FactPage or format not in ("topology", "text"):
        raise ValueError("需要事实页及 text 或 topology 格式")
    if format == "topology":
        return asdict(page)

    def encode(value):
        wire = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        # JSON itself escapes C0. Text records also need a single line for
        # other Unicode record separators, controls and bidi markers.
        return _TEXT_ONLY_ESCAPES.sub(lambda char: "\\u%04x" % ord(char[0]), wire)

    lines = [f"{page.status} · target={encode(page.target)} · selection={page.selection_sha256}",
             "text_encoding JSON with reversible line-separator/control escapes; topology retains original values"]
    if page.cut:
        lines.append("cut " + " ".join(f"{key}={encode(value)}" for key, value in asdict(page.cut).items()))
    lines.append(f"page {page.start}+{len(page.items)}/{page.total} next={encode(asdict(page.next_page) if page.next_page else None)}")
    lines.extend("gap " + encode(gap) for gap in page.gaps)
    lines.extend("loss " + encode(loss) for loss in page.losses)
    lines.extend(f"{row.kind} {row.id} {encode(row.subject)} " +
                 " ".join(f"{key}={encode(value)}" for key, value in row.fields) for row in page.items)
    return "\n".join(lines)


@dataclass(frozen=True, repr=False)
class FragmentAccess:
    """The trusted local host's current permission for one selected source.

    The host must establish it independently, using this specific Workspace
    handle and its current scope. A displayed row id and pin are not grants.
    """

    workspace: Workspace
    cut: FactCut
    target: str
    source_id: str
    original: original_index.OriginalGrant


@dataclass(frozen=True)
class Fragment:
    status: str
    gap: str | None = None
    location: original_index.OriginalLocation | None = None
    content: bytes | None = field(default=None, repr=False)


def registered_original_binding(cut: FactCut, source: Source):
    """Construct a binding, not a grant, from an independently known Source."""
    if type(cut) is not FactCut or type(source) is not Source:
        raise ValueError("need exact logical cut and registered source")
    artifact = digest(["forgepcb.workspace-source-id/1", source.reference, source.revision])
    return original_index.OriginalBinding(cut.project_id, cut.revision, artifact, source.sha256)


def _authorization(authorize, workspace, cut, target, source_id, binding):
    try:
        access = authorize(workspace, cut, target, source_id)
    except Exception:
        return None
    if (type(access) is FragmentAccess and access.workspace is workspace
            and (access.cut, access.target, access.source_id) == (cut, target, source_id)
            and type(access.original) is original_index.OriginalGrant and access.original.binding == binding
            and access.original.allow_bytes is True):
        return access
    return None


class _FragmentDelivery:
    """One stdio frame with a pinned byte authorization and actual write lifetime."""

    def __init__(self, stack, position):
        self._stack = stack
        self._position = position
        self._pending = None
        self._current = None
        self._retire = None

    def bind(self, current, retire):
        self._current, self._retire = current, retire

    def stage(self, pending, check):
        self._stack.callback(pending.close)
        self._pending = check

    def finish(self):
        try:
            if self._pending is not None and self._pending():
                return None
        except _READ_ERRORS:
            pass
        status = "STALE" if self._current is not None and not self._current() else "HOLD"
        if self._retire is not None:
            self._retire()
        return status

    def admit(self, service, opened, origin, workspace, state, cut, still_granted):
        # This is the original reader's terminal sample, on its original
        # handle but after encoding. Never run external authority callbacks
        # once the downstream publication locks have been taken.
        if not self._current() or not _current(service, opened, workspace, state, final_check=still_granted):
            return False
        with ExitStack() as guard:
            guard.enter_context(self._position.hold(disclose=True))
            if not self._current():
                return False
            writer = guard.enter_context(service._workspace(write=True))
            writer._db.execute("PRAGMA busy_timeout=0")
            live = writer.recover(expected=cut.pin)
            if _cut(live) != cut or _blocked(live):
                return False
            guard.enter_context(writer._delivery_guard(cut.pin, cut.generation,
                                                       fixed_pin=True, require_clear=False))
            if (not self._current() or not os.path.samestat(opened, service.database_path.stat())
                    or not os.path.samestat(origin, service.origin_path.stat())
                    or _anchor(service.origin_path) != service.workspace_origin):
                return False
            self._stack.callback(guard.pop_all().close)
            return True


def read_fragment(service, target, *, expected_pin, source_id, first_line, last_line, authorize=None, _delivery=None):
    """One bounded fragment of a selected registered logical original.

    No path reader, upload, model route or native data. Only the host may
    supply current byte access for this cut, target, source and line range.
    Semantic parsing is not used to locate authorized original lines.
    """
    unavailable = Fragment("UNAVAILABLE", "selected_fragment_unavailable")
    if not callable(authorize):
        return Fragment("UNAVAILABLE", "independent_fragment_permission_unavailable")
    if (type(service) is not ConfigurationService or not _target(target) or not _sha(expected_pin)
            or not _sha(source_id) or type(first_line) is not int or type(last_line) is not int
            or not 0 < first_line <= last_line or last_line - first_line + 1 > _MAX_FRAGMENT_LINES):
        return unavailable
    try:
        opened = service.database_path.stat()
        with ExitStack() as pending:
            workspace = pending.enter_context(service._workspace())
            state = workspace.recover(expected=expected_pin)
            if _blocked(state):
                return unavailable
            cut = _cut(state)
            _, items, _ = _read_selected(state, cut, target)
            rows = [dict(row.fields) for row in items if row.kind == "source" and row.id == source_id]
            if len(rows) != 1 or rows[0]["basis"] != "registered_task_source":
                return unavailable
            located, = rows
            source = Source(located["reference"], located["revision"], located["sha256"])
            binding = registered_original_binding(cut, source)
            permission = _authorization(authorize, workspace, cut, target, source_id, binding)
            if permission is None:
                return Fragment("UNAVAILABLE", "independent_fragment_permission_unavailable")
            originals = [text for current, text in state["task"].sources if current == source]
            if len(originals) != 1:
                return unavailable
            raw = originals[0].encode("utf-8")
            grant = replace(permission.original, max_lines=min(permission.original.max_lines, _MAX_FRAGMENT_LINES),
                            max_bytes=min(permission.original.max_bytes, _MAX_FRAGMENT_BYTES))
            result = original_index.locate_original(Artifact("verified_task_source", raw, "utf-8"),
                                                     binding=binding, first_line=first_line, last_line=last_line,
                                                     authorization=grant, include_bytes=True)
            if result.gap is not None or result.content is None or result.location is None:
                return unavailable
            start = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
            if result.location.offset == start and start + result.location.length == len(raw):
                return unavailable  # Do not return an entire original, including after its BOM.
            def still_granted():
                return _authorization(authorize, workspace, cut, target, source_id, binding) == permission

            if _delivery is not None:
                origin = service.origin_path.stat()

                def admit():
                    return _delivery.admit(service, opened, origin, workspace, state, cut, still_granted)

                _delivery.stage(pending.pop_all(), admit)
                return Fragment("AVAILABLE", location=result.location, content=result.content)
            if _current(service, opened, workspace, state, final_check=still_granted):
                return Fragment("AVAILABLE", location=result.location, content=result.content)
    except _READ_ERRORS:
        pass
    return unavailable
