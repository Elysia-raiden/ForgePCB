"""T08/Y10 input review of declared mode coexistence, not firmware verification.

Only the authorized active portion of the original locked resource input is
projected. The existing solver handles supported combinations. Where the
broader input is unsupported, exact pad overlap from the existing capability
reader can still prove a local conflict between two current singleton locks.
Locks are not issued on the projection, and overlap is not inferred from names.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
from itertools import combinations
import re

from . import resource_conflicts, resources
from .project import digest
from .source_checks import Source


# Exact role vocabulary of the current resources API. This only determines
# whether an endpoint has a supported declaration; resources.solve still
# determines whether that declaration agrees with a particular mux.
_PEER_ROLES = frozenset(("in", "out", "od", "turnaround"))


def _text(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _typed(rows, cls):
    return type(rows) is tuple and all(type(row) is cls for row in rows)


@dataclass(frozen=True)
class Subject:
    project_id: str
    revision: str
    candidate_id: str
    scope: str

    def __post_init__(self):
        if not all(map(_text, (self.project_id, self.revision, self.candidate_id, self.scope))):
            raise ValueError("需要已核实的工程、修订、候选和原始资源范围")


@dataclass(frozen=True, order=True)
class Window:
    window_id: str
    phase: str  # STEADY or TRANSITION; the same modes may differ by window.
    modes: tuple[str, ...]

    def __post_init__(self):
        if (not _text(self.window_id) or self.phase not in ("STEADY", "TRANSITION")
                or type(self.modes) is not tuple or not self.modes
                or not all(map(_text, self.modes)) or len(set(self.modes)) != len(self.modes)):
            raise ValueError("需要明确的活动工况组合和稳态/切换窗口")
        for mode in self.modes:
            resources.named(mode)
        object.__setattr__(self, "modes", tuple(sorted(self.modes)))


@dataclass(frozen=True, repr=False)
class Declaration:
    subject: Subject
    window: Window
    relation: str  # COEXIST, EXCLUSIVE, UNKNOWN
    source: Source
    withdrawn: bool = False

    def __post_init__(self):
        if (type(self.subject) is not Subject or type(self.window) is not Window or type(self.source) is not Source
                or self.relation not in ("COEXIST", "EXCLUSIVE", "UNKNOWN") or type(self.withdrawn) is not bool
                or (self.relation == "EXCLUSIVE" and len(self.window.modes) < 2)):
            raise ValueError("需要独立的共存或互斥声明")

    @property
    def fingerprint(self):
        return digest(["mode-window:1", asdict(self)])


def lock_fingerprint(subject, lock):
    """Independently pin the original lock and its project/version/candidate."""
    if type(subject) is not Subject or type(lock) is not resource_conflicts.PortLock:
        raise ValueError("需要原始端口锁与声明范围")
    return digest(["mode-port-lock:1", asdict(subject), asdict(lock)])


@dataclass(frozen=True)
class WindowGrant:
    window: Window
    declaration_sha256: str | None

    def __post_init__(self):
        if (type(self.window) is not Window or
                (self.declaration_sha256 is not None and not _sha(self.declaration_sha256))):
            raise ValueError("窗口须绑定当前独立声明（缺证显式为空）")


@dataclass(frozen=True)
class LockGrant:
    port: str
    lock_sha256: str | None

    def __post_init__(self):
        resources.named(self.port)
        if self.lock_sha256 is not None and not _sha(self.lock_sha256):
            raise ValueError("需要当前获准的原始端口锁摘要")


@dataclass(frozen=True, repr=False)
class Authority:
    """Current read scope and shared solver cap from outside the offered inputs."""

    subject: Subject
    requirements_sha256: str
    library_sha256: str
    windows: tuple[WindowGrant, ...]
    ports: tuple[LockGrant, ...]
    max_attempts: int

    def __post_init__(self):
        if (type(self.subject) is not Subject or not all(map(_sha, (self.requirements_sha256, self.library_sha256)))
                or not _typed(self.windows, WindowGrant) or not _typed(self.ports, LockGrant)
                or len({g.window.window_id for g in self.windows}) != len(self.windows)
                or len({g.port for g in self.ports}) != len(self.ports)
                or type(self.max_attempts) is not int or self.max_attempts < 0):
            raise ValueError("需要独立钉住的需求、库、窗口、端口和总预算")


def _valid_locks(authority, spec, offered):
    pin_by_port = {g.port: g.lock_sha256 for g in authority.ports if g.lock_sha256 is not None}
    visible = {}
    for lock in offered:
        pin = pin_by_port.get(lock.port)
        if pin is None or lock_fingerprint(authority.subject, lock) != pin:
            continue
        actual = spec["ports"].get(lock.port)
        if (lock.requirements_sha256 == authority.requirements_sha256 and type(actual) is dict
                and actual.get("instances") == [lock.instance]):
            visible[lock.port] = lock
    return visible


def _windows(authority, declarations):
    selected = {g.window: g.declaration_sha256 for g in authority.windows if g.declaration_sha256 is not None}
    matches = {}
    for row in declarations:
        pin = selected.get(row.window)
        # An unrequested window is not hashed or carried into a user result.
        if pin is not None and row.subject == authority.subject and pin == row.fingerprint and not row.withdrawn:
            matches[row.window] = row.relation
    return matches


def _active(spec, window):
    result, unknown = set(), False
    for mode in window.modes:
        offered = spec["modes"].get(mode)
        if type(offered) is not list or any(type(name) is not str or not _text(name) for name in offered):
            unknown = True
            continue
        if len(set(offered)) != len(offered) or not set(offered) <= spec["ports"].keys():
            unknown = True
            continue
        result.update(offered)
    return result, unknown


def _projection(spec, ports):
    parts = {key: spec["ports"][key] for key in sorted(ports)}
    nets = set(spec["fixed"].values()) | {net for port in parts.values() for net in port["signals"].values()}
    scoped = {name: spec[name] for name in ("device", "package", "supply_mv", "fixed")}
    scoped.update(ports=parts, modes={"active_window": sorted(ports)},
                  pullups={k: v for k, v in spec["pullups"].items() if k in nets})
    if "port_priority" in spec:
        scoped["port_priority"] = [key for key in spec["port_priority"] if key in parts]
    return scoped


def _independent(left, right):
    return left.source.sha256 != right.source.sha256 and left.source.reference != right.source.reference


def _witnesses(projected, library, locks, actual):
    conflicts = []
    # Reuse the established exact solver-witness translation, but do not
    # publish its raw source, locator, network, candidate or solver payload.
    for raw in resource_conflicts._conflicts(projected, library, tuple(locks.values()), actual):
        lhs, rhs = raw["sides"]
        if not _independent(locks[lhs["port"]], locks[rhs["port"]]):
            continue
        ports = tuple(side["port"] for side in raw["sides"])
        conflicts.append(dict(resource="pad", pad=raw["pad"], ports=ports))
        if lhs["instance"] == rhs["instance"]:
            # Only identical native instance keys are distinguished by this
            # legacy solver. Different keys may still share a controller.
            conflicts.append(dict(resource="controller_instance", instance=lhs["instance"], ports=ports))
    fixed = set()
    mode_issues = set()
    for row in actual["rejected"]:
        if row["code"] == "pad" and row["resource"] in projected["fixed"]:
            fixed.add(row["resource"])
        if row["code"] in ("direction", "double_drive", "missing_pullup"):
            mode_issues.add(row["code"])
    conflicts.extend(dict(resource="fixed_pad", pad=pad) for pad in sorted(fixed))
    conflicts.extend(dict(resource="declared_electrical_mode", reason=code) for code in sorted(mode_issues))
    # Several pads may name the same controller witness.
    unique = {}
    for conflict in conflicts:
        unique.setdefault(digest(conflict), conflict)
    return tuple(unique.values())


def _complete_pads(group):
    """The native reader preserves partial role records; those are not locks."""
    if not group:
        return frozenset()
    pads = {mux["pad"] for mux in group.values()}
    return frozenset(pads) if None not in pads and len(pads) == len(group) else frozenset()


def _read_locked_groups(library, active_locks):
    """Observe exact native groups from an already authenticated original.

    The existing read-only parser requires a library-shaped view. Restrict
    only its function iterable, never the physical pad/alias table or other
    original fields. A complete group is read as-is. The view provides no
    new authority, never goes to the solver, and is not a valid full library.
    """
    if type(library) is not dict or type(library.get("functions")) is not dict:
        return {}
    groups = {}
    for instance in sorted({lock.instance for lock in active_locks}):
        try:
            # Do not change the schema of the underlying original, its source
            # or any native row. Each parser visit still checks all pad owners.
            native = library["functions"][instance]
            observation, _ = resources.inspect_capabilities(library | {"functions": {instance: native}})
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            continue
        groups[instance] = observation[instance]
    return groups


def _local_overlap(spec, library, capabilities, candidates):
    """Positive only: two approved singleton groups physically claim a pad.

    Validate the pair in the existing requirement contract. In particular,
    two endpoints with unsupported shared nets do not establish a supported
    pair. Do not recertify the caller's original library or derive either
    lock from this projection. This is not a feasibility or search result.
    """
    found = []
    for left, right in combinations(candidates.values(), 2):
        if not _independent(left, right):
            continue
        shared = (_complete_pads(capabilities[left.instance])
                  & _complete_pads(capabilities[right.instance]))
        if not shared:
            continue
        ports = (left.port, right.port)
        try:
            resources.validate(_projection(spec, ports), library, capabilities)
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            continue
        found.extend(dict(resource="pad", pad=pad, ports=ports) for pad in sorted(shared))
        if left.instance == right.instance:
            found.append(dict(resource="controller_instance", instance=left.instance, ports=ports))
    return tuple(found)


def _row(window, status, reason=None, *, gaps=(), conflicts=(), include_modes=True):
    return dict(window_id=window.window_id, phase=window.phase, modes=window.modes if include_modes else (),
                status=status, reason=reason, gaps=tuple(gaps), conflicts=conflicts)


def _one_window(window, relation, spec, library, capabilities, library_complete, visible, accounting):
    active, missing_modes = _active(spec, window)
    # A signed relation is not proof that its mode endpoints are registered
    # in this actual revision. No projection or solver call can repair that
    # binding; avoid echoing a mode label with no current counterpart.
    if missing_modes:
        return _row(window, "UNKNOWN", "active_modes_unverified", include_modes=False)
    if relation not in ("COEXIST", "EXCLUSIVE"):
        return _row(window, "UNKNOWN", "coexistence_unverified")
    if not active:
        if capabilities is None:
            return _row(window, "UNKNOWN", "resource_library_incomplete")
        if relation == "EXCLUSIVE":
            return _row(window, "NOT_COEXISTING", "verified_exclusive_declaration")
        return _row(window, "NO_ACTIVE_PORTS", "explicit_empty_activity")
    live_ports = sorted(active & visible.keys())
    if capabilities is None:
        capabilities = _read_locked_groups(library, (visible[port] for port in live_ports))
    candidates = {}
    for port in live_ports:
        # The legacy validator checks peer keys, not the semantic domain of
        # their values. Its direction rejection cannot distinguish an
        # unreadable role from a known incompatible role.
        peers = spec["ports"][port].get("peer")
        if (type(peers) is not dict or not peers
                or any(type(value) is not str or value not in _PEER_ROLES for value in peers.values())):
            continue
        try:
            single = _projection(spec, (port,))
            resources.validate(single, library, capabilities)
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            # One unevaluable input must not erase another independently
            # established witness. Do not disclose the inactive/hidden input.
            continue
        lock = visible[port]
        if _complete_pads(capabilities.get(lock.instance)):
            candidates[port] = lock
    incomplete = candidates.keys() != active
    if relation == "EXCLUSIVE":
        # Verify the original lock/roles of each endpoint independently.
        # In particular, do not validate a merged combination of two
        # mutually exclusive modes or ask the resource solver about it.
        if incomplete:
            return _row(window, "UNKNOWN", "active_port_coverage_unverified")
        return _row(window, "NOT_COEXISTING", "verified_exclusive_declaration")
    gaps = ["active_port_coverage_unverified"] if incomplete else []
    if not candidates:
        return _row(window, "UNKNOWN", "active_port_coverage_unverified")
    ordered = list(candidates.values())
    if (len({lock.source.reference for lock in ordered}) != len(ordered)
            or len({lock.source.sha256 for lock in ordered}) != len(ordered)):
        gaps.append("lock_source_independence_unverified")
    broad_gap = None
    if not library_complete:
        broad_gap = "resource_library_incomplete"
    else:
        try:
            projected = _projection(spec, candidates)
            resources.validate(projected, library, capabilities)
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            broad_gap = "combination_outside_resource_contract"
    if broad_gap:
        # A closed broad contract does not negate independently proven pad
        # overlap. No unsupported input or extra application uses solver
        # allowance. Even with local hits the broader evaluation is unknown.
        witnesses = _local_overlap(spec, library, capabilities, candidates)
        row = _row(window, "CONFLICT" if witnesses else "UNKNOWN", broad_gap,
                   gaps=(*gaps, broad_gap), conflicts=witnesses)
        # A raw co-claim says nothing about either endpoint's independent
        # electrical feasibility. Do not infer direction or pull-up findings.
        if witnesses:
            row["proof_scope"] = "LOCKED_PHYSICAL_ONLY"
        return row

    remaining = accounting["limit"] - accounting["accounted_attempt_budget"]
    if not remaining:
        accounting["exhausted"] = True
        return _row(window, "UNKNOWN", "not_evaluated_budget", gaps=gaps)
    try:
        result = resources.solve(projected, library, budget=remaining)
    except (RecursionError, TypeError, KeyError, ValueError, AttributeError):
        # No trustworthy visit report from this invocation; do not reissue
        # its allowance or misreport a contract error as measured exhaustion.
        accounting.update(accounted_attempt_budget=accounting["limit"], exhausted=True)
        return _row(window, "UNKNOWN", "resource_evaluation_unavailable", gaps=gaps)
    except RuntimeError:
        # On exhaustion the real solver does not return a visit count.
        # Fence the remaining allowance, without claiming it was measured.
        accounting.update(accounted_attempt_budget=accounting["limit"], exhausted=True)
        return _row(window, "UNKNOWN", "search_budget", gaps=gaps)
    if (type(result["attempts"]) is not int or not 0 <= result["attempts"] <= remaining
            or (result["requirements"], result["library"]) != (digest(projected), digest(library))):
        accounting.update(accounted_attempt_budget=accounting["limit"], exhausted=True)
        return _row(window, "UNKNOWN", "solver_binding_unverified", gaps=gaps)
    accounting["completed_attempts"] += result["attempts"]
    accounting["accounted_attempt_budget"] += result["attempts"]
    witnesses = _witnesses(projected, library, candidates, result) if result["status"] == "FAIL" else ()
    if witnesses:
        return _row(window, "CONFLICT", gaps=gaps, conflicts=witnesses)
    if result["status"] == "PASS" and not gaps:
        return _row(window, "FEASIBLE_IN_SCOPE")
    return _row(window, "UNKNOWN", "resource_evidence_incomplete", gaps=gaps)


def analyze(subject, spec, library, *, locks, declarations, authority):
    """Explain only currently authorized observed resource combinations.

    The result does not cover differently named controller aliases, clocks,
    DMA, handover timing or actual firmware. Window identities/modes come from
    the current grant only, never from an unauthenticated offered declaration.
    Each returned conflict is a supported witness, not an exhaustive list.
    A conflict with a broad-contract reason proves only the listed overlap;
    the library or combined evaluation remains unverified.
    """
    if (type(subject) is not Subject or type(authority) is not Authority
            or not _typed(locks, resource_conflicts.PortLock) or not _typed(declarations, Declaration)):
        raise ValueError("需要实际资源需求、原始锁和独立调度窗口授权")
    accounting = dict(limit=authority.max_attempts, completed_attempts=0, accounted_attempt_budget=0, exhausted=False)

    def answer(status, reason, rows=()):
        return dict(status=status, reason=reason, rows=rows, budget=accounting,
                    unverified_capabilities=("clock", "dma", "controller_alias_equivalence", "transition_timing"),
                    firmware="UNKNOWN", authorizes_write=False)

    if subject != authority.subject:
        return answer("UNKNOWN", "subject_unverified")
    if not authority.windows:
        return answer("UNKNOWN", "no_authorized_windows")
    try:
        spec, library = deepcopy(spec), deepcopy(library)
        fields = "device package supply_mv fixed ports modes pullups"
        if type(spec) is dict and "port_priority" in spec:
            fields += " port_priority"
        resources.exact(spec, fields)
        if ((digest(spec), digest(library)) != (authority.requirements_sha256, authority.library_sha256)
                or any(type(spec[k]) is not dict for k in ("fixed", "ports", "modes", "pullups"))
                or ("port_priority" in spec and (type(spec["port_priority"]) is not list
                    or len(spec["port_priority"]) != len(spec["ports"])
                    or set(spec["port_priority"]) != spec["ports"].keys()))):
            return answer("UNKNOWN", "resource_basis_unverified")
        visible = _valid_locks(authority, spec, locks)
        schedule = _windows(authority, declarations)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return answer("UNKNOWN", "resource_basis_unverified")
    try:
        caps, library_gaps = resources.inspect_capabilities(library)
        library_complete = not library_gaps
    except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
        # A fatal group error may precede any result from the full inspector.
        # No whole-library result is available; only an authorized window can
        # request separate read-only observations of its original groups.
        caps, library_complete = None, False

    rows = tuple(_one_window(g.window, schedule.get(g.window), spec, library, caps, library_complete, visible, accounting)
                 for g in sorted(authority.windows, key=lambda grant: grant.window))
    outcomes = {row["status"] for row in rows}
    status = ("CONFLICT" if "CONFLICT" in outcomes else "UNKNOWN" if "UNKNOWN" in outcomes else
              "FEASIBLE_IN_SCOPE" if "FEASIBLE_IN_SCOPE" in outcomes else "NO_ACTIVE_COEXISTENCE")
    return answer(status, None, rows)
