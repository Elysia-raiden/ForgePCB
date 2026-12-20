"""Read-only projection of an already registered logical Skill selection.

The embedding host must independently issue and retain current authority and
the exact registration Source. There is no default host integration. A caller
must not derive either from an untrusted request, a prior cut, or the bytes
being checked. The supplied reader resolves only that opaque registry ID; this
module opens no registration paths, Skill content or external services.
RECORDED is a host's selection record, neither execution nor approval. The
bounded projection covers port/check IDs and title/drawing/stackup, not general
locators or native objects.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
import sqlite3

from . import logical_continuation
from .nets import unique_object
from .project import canonical
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch


FORMAT = "forgepcb.logical-skill-selection/1"
_FAMILIES = frozenset(("engineering_behavior", "development_stage", "domain_knowledge",
                       "specialized_review", "global_design_review"))
_REASONS = frozenset(("task_goal", "current_stage", "scoped_domain",
                      "focused_review", "direction_review"))
_MAX_BYTES = 16_384
_MAX_SELECTIONS = 8
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,79}")
_REGISTRY = re.compile(r"host-skill-selection/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_SHA = re.compile(r"[0-9a-f]{64}")
_ALIAS = frozenset(("unknown", "latest", "head", "current", "default", "unversioned"))
_ERRORS = (OSError, sqlite3.Error, AttributeError, KeyError, TypeError, ValueError,
           RecursionError, OverflowError)


def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _version(value):
    return _token(value) and value.lower() not in _ALIAS


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _scope_atom(value):
    return (type(value) is str and 1 <= len(value) <= 80 and value[0].isalnum()
            and all(char.isalnum() or char in "_.-" for char in value))


def _safe_target(value):
    domain, _, identity = value.partition("/")
    return value in ("title", "drawing", "stackup") or (
        domain in ("port", "check") and _scope_atom(identity))


@dataclass(frozen=True, repr=False)
class SkillAuthority:
    """Current host scope and one independently retained registry Source."""
    access: logical_continuation.Access
    registration: Source

    def __post_init__(self):
        if (type(self.access) is not logical_continuation.Access or type(self.registration) is not Source
                or not _REGISTRY.fullmatch(self.registration.reference)
                or not _version(self.registration.revision)):
            raise ValueError("independent current Skill registration authority required")


@dataclass(frozen=True)
class Selection:
    family: str
    skill_id: str
    version: str
    skill_sha256: str
    reason_code: str
    requirement_id: str
    target: str


@dataclass(frozen=True)
class SkillBasis:
    state: str
    reason: str | None = None
    cut: logical_continuation.Cut | None = None
    registration: Source | None = None
    selections: tuple[Selection, ...] = ()


def _unverified(reason):
    return SkillBasis("UNVERIFIED", reason)


def _authority(store, lookup):
    if type(store) is not Workspace or not callable(lookup):
        return None
    try:
        entry = lookup()
    except Exception:
        return None
    return entry if type(entry) is SkillAuthority and entry.access.store is store else None


def _non_json_constant(_):
    raise ValueError("invalid JSON constant")


def _registered(source, reader):
    if not callable(reader):
        return None, "registry_unavailable"
    try:
        raw = reader(source)
    except Exception:
        return None, "registry_unavailable"
    if raw is None:
        return None, "registry_unavailable"
    if (type(raw) is not bytes or not 1 <= len(raw) <= _MAX_BYTES
            or sha256(raw).hexdigest() != source.sha256):
        return None, "registry_unverified"
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                         parse_constant=_non_json_constant)
        if (type(doc) is dict and canonical(doc).encode("utf-8") == raw
                and set(doc) == {"format", "registration_reference", "registration_revision",
                                 "origin", "cut", "mode", "selections"}
                and doc["format"] == FORMAT
                and (doc["registration_reference"], doc["registration_revision"]) ==
                    (source.reference, source.revision)):
            return doc, None
    except (TypeError, ValueError, RecursionError, OverflowError):
        pass
    return None, "registry_unverified"


def _selections(items, continuation):
    if type(items) is not list or not 1 <= len(items) <= _MAX_SELECTIONS:
        return None
    goals = {row.requirement_id for row in continuation.goals}
    targets = {row.name for row in continuation.targets if row.state == "CURRENT"}
    selections = []
    seen = set()
    fields = {"family", "skill_id", "version", "skill_sha256",
              "reason_code", "requirement_id", "target"}
    for item in items:
        if (type(item) is not dict or set(item) != fields
                or any(type(value) is not str for value in item.values())
                or item["family"] not in _FAMILIES or not _token(item["skill_id"])
                or not _version(item["version"]) or not _sha(item["skill_sha256"])
                or item["reason_code"] not in _REASONS
                or not _scope_atom(item["requirement_id"]) or not _safe_target(item["target"])
                or item["requirement_id"] not in goals or item["target"] not in targets):
            return None
        key = (item["family"], item["skill_id"], item["requirement_id"], item["target"])
        if key in seen:
            return None
        seen.add(key)
        selections.append(Selection(**item))
    return tuple(selections)


def _workspace_binding(state):
    logical = state["inputs"].get("logical")
    if (set(state["inputs"]) != {"logical"} or logical is None or state["active_operation"] is not None
            or set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"}):
        return None
    task = state["task"]
    return (state["origin"], task.project_id, state["pin"], task.generation,
            logical.revision, state["checkpoint"], task.mode, state["blockers"])


def read(store: Workspace, *, current_authority=None, read_registered=None) -> SkillBasis:
    """Read one exact current P04 cut. Unknown returns no partially trusted fields."""
    authority = _authority(store, current_authority)
    if authority is None:
        return _unverified("authorization_unavailable")

    try:
        access = authority.access
        expected = access.expected_pin
        binding = _workspace_binding(store.recover(expected=expected))
        if binding is None or binding[1] != access.project_id:
            return _unverified("workspace_unverified")
        # Ask the existing current P04 entry for its independent scope and
        # actual scoped targets. Do not use a caller-supplied prior or Z07 cursor.
        continuation = logical_continuation.read(store, current_authorization=lambda: access)
        cut = continuation.cut
        if (cut is None or not _scope_atom(cut.project_id) or not _scope_atom(cut.revision)
                or (cut.project_id, cut.pin, cut.generation, cut.revision,
                    cut.event_checkpoint) != binding[1:6]):
            return _unverified("workspace_unverified")
        if _authority(store, current_authority) != authority:
            return _unverified("authorization_changed")
        doc, reason = _registered(authority.registration, read_registered)
        if doc is None:
            return _unverified(reason)
        if (doc["origin"] != binding[0] or doc["mode"] != binding[6]
                or canonical(doc["cut"]) != canonical(asdict(cut))):
            return _unverified("registration_cut_mismatch")
        selections = _selections(doc["selections"], continuation)
        if selections is None:
            return _unverified("selection_scope_unverified")
        try:
            latest = _workspace_binding(store.recover(expected=expected))
        except WorkspacePinMismatch:
            return _unverified("workspace_moved")
        if latest != binding:
            return _unverified("workspace_moved")
        # The independent host can revoke authority during the real disk read,
        # even if the Workspace pin does not move. Nothing reads after this.
        if _authority(store, current_authority) != authority:
            return _unverified("authorization_changed")
        return SkillBasis("RECORDED", cut=cut, registration=authority.registration,
                          selections=selections)
    except _ERRORS:
        return _unverified("workspace_unverified")
