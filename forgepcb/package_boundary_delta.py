"""Y01: compare two read-only package preflights at the same position.

The trusted reader independently pins geometry and each applicable policy
fact. The trusted issuer may also independently enumerate the complete
current evidence for an exact dependency. The existing preflight is the only
process-permission decision maker. A comparison does not authorize a purchase,
a write, a release or manufacture.
"""
from dataclasses import asdict, dataclass
import re

from . import boundary
from .project import digest
from .source_checks import Source


# Coverage vocabulary of R00's current ProcessDrill contract. This does not
# derive any required process: only boundary.preflight establishes presence
# and decides permission. It says which absences can depend on the drill list.
_DRILL_KEYS = frozenset("process:" + feature for feature in (
    "via_in_pad", "plated_slot", *(span.value for span in boundary.DrillSpan
                                   if span is not boundary.DrillSpan.THROUGH)))


def _text(v):
    return type(v) is str and bool(v.strip()) and v == v.strip()


def _hex(v):
    return type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v) is not None


def _time(v):
    return type(v) is int and v >= 0


def _key(v):
    return (type(v) is tuple and len(v) == 2 and all(map(_text, v))
            and ((v[0] == "manufacturing" and v[1].startswith("process:") and len(v[1]) > len("process:"))
                 or (v[0] == "mechanical" and v[1].startswith("envelope:") and len(v[1]) > len("envelope:"))))


@dataclass(frozen=True, repr=False)
class Point:
    project_id: str
    revision: str
    mode: str
    position: str
    candidate_id: str  # Independently registered stable ID, not ProcessCandidate.name.

    def __post_init__(self):
        if not all(map(_text, (self.project_id, self.revision, self.mode, self.position, self.candidate_id))):
            raise ValueError("需要可信的工程、修订、工况、位置和候选身份")


@dataclass(frozen=True, repr=False)
class Origin:
    source: Source
    effective_from: int
    expires_at: int
    withdrawn: bool = False

    def __post_init__(self):
        if (type(self.source) is not Source or not _time(self.effective_from) or not _time(self.expires_at)
                or self.effective_from >= self.expires_at or type(self.withdrawn) is not bool):
            raise ValueError("需要原件来源和有效期")

    def active(self, instant):
        return not self.withdrawn and self.effective_from <= instant < self.expires_at


@dataclass(frozen=True, repr=False)
class Inventory:
    point: Point
    origin: Origin
    drills_complete: bool
    extras_complete: bool

    def __post_init__(self):
        if (type(self.point) is not Point or type(self.origin) is not Origin
                or type(self.drills_complete) is not bool or type(self.extras_complete) is not bool):
            raise ValueError("需要独立的几何来源及两份清单的覆盖声明")


@dataclass(frozen=True, repr=False)
class Policy:
    """Exact independent source for one actually observed Boundary.Fact."""

    point: Point
    key: tuple[str, str]
    origin: Origin

    def __post_init__(self):
        if type(self.point) is not Point or not _key(self.key) or type(self.origin) is not Origin:
            raise ValueError("需要确切工艺或位置及其独立政策来源")


def _action_matches(point, action):
    return (type(action) is boundary.ComparePackage and type(action.scope) is boundary.ActionScope
            and action.scope == boundary.ActionScope(point.project_id, point.revision, point.mode)
            and action.position == point.position)


def inventory_fingerprint(action, evidence: Inventory):
    """Pin only a source-reviewed inventory for this specific candidate."""
    if type(evidence) is not Inventory or not _action_matches(evidence.point, action):
        raise ValueError("候选与钻孔来源范围不符")
    c = action.candidate
    if (type(c) is not boundary.ProcessCandidate or c.source != evidence.origin.source.reference
            or type(c.drills) is not tuple or type(c.extra_features) is not tuple
            or any(type(d) is not boundary.ProcessDrill or type(d.span) is not boundary.DrillSpan for d in c.drills)
            or not all(map(_text, c.extra_features))):
        raise ValueError("没有可核实的规范工艺清单")
    drills = sorted((d.name, d.span.value, d.plated, d.in_pad, d.slot) for d in c.drills)
    # Candidate display name and incidental ordering are not identity.
    return digest(["package-inventory:1", asdict(evidence), drills, sorted(set(c.extra_features))])


def policy_fingerprint(fact, evidence: Policy):
    """Bind the original active fact, not the process requested by the candidate."""
    if (type(fact) is not boundary.Fact or type(evidence) is not Policy or (fact.group, fact.key) != evidence.key
            or fact.source != evidence.origin.source.reference or evidence.point.mode not in fact.modes):
        raise ValueError("工艺事实与独立政策范围不符")
    return digest(["package-policy:1", asdict(evidence), asdict(fact)])


@dataclass(frozen=True, repr=False)
class Frame:
    point: Point
    boundary: boundary.Boundary
    action: boundary.ComparePackage
    inventory: Inventory | None
    policies: tuple[Policy, ...] = ()


@dataclass(frozen=True, repr=False)
class PolicyRegistration:
    """An original fact digest bound by the independent policy issuer."""

    proof: Policy
    fact_sha256: str

    def __post_init__(self):
        if type(self.proof) is not Policy or not _hex(self.fact_sha256):
            raise ValueError("需要独立登记的工艺原件及摘要")


@dataclass(frozen=True, repr=False)
class PolicyScope:
    """The issuer's complete current original set for one readable dependency.

    An empty set is a genuine scoped declaration, not inferred from an empty
    delivery. This is supplied in the trusted Anchor, never in the Frame.
    """

    point: Point
    checked_at: int
    key: tuple[str, str]
    originals: tuple[PolicyRegistration, ...]

    def __post_init__(self):
        if (type(self.point) is not Point or not _time(self.checked_at) or not _key(self.key)
                or type(self.originals) is not tuple or any(
                    type(record) is not PolicyRegistration or record.proof.point != self.point
                    or record.proof.key != self.key for record in self.originals)
                or len({r.fact_sha256 for r in self.originals}) != len(self.originals)):
            raise ValueError("需要同版本、工况、时间和依赖项的完整原件登记")


@dataclass(frozen=True, repr=False)
class Anchor:
    """Separate point-in-time authorization, not a stamp derived by compare."""

    point: Point
    checked_at: int
    inventory_sha256: str | None
    policy_sha256: tuple[str, ...] = ()
    policy_scopes: tuple[PolicyScope, ...] = ()

    def __post_init__(self):
        if (type(self.point) is not Point or not _time(self.checked_at)
                or (self.inventory_sha256 is not None and not _hex(self.inventory_sha256))
                or type(self.policy_sha256) is not tuple or not all(map(_hex, self.policy_sha256))
                or len(set(self.policy_sha256)) != len(self.policy_sha256)
                or type(self.policy_scopes) is not tuple
                or any(type(scope) is not PolicyScope for scope in self.policy_scopes)
                or len({scope.key for scope in self.policy_scopes}) != len(self.policy_scopes)):
            raise ValueError("需要独立的前后工艺依据及审查时间")


@dataclass(frozen=True, repr=False)
class Authority:
    before: Anchor
    after: Anchor
    shared_keys: tuple[tuple[str, str], ...]

    def __post_init__(self):
        if type(self.before) is not Anchor or type(self.after) is not Anchor:
            raise ValueError("需要明确的前后授权")
        a, b = self.before.point, self.after.point
        if ((a.project_id, a.mode, a.position) != (b.project_id, b.mode, b.position)
                or self.before.checked_at > self.after.checked_at):
            raise ValueError("只能按时间比较同工程、同工况、同位置")
        if (type(self.shared_keys) is not tuple or not all(map(_key, self.shared_keys))
                or len(set(self.shared_keys)) != len(self.shared_keys)
                or any(k[0] == "mechanical" and k[1] != "envelope:" + a.position for k in self.shared_keys)):
            raise ValueError("需要明确可在两侧读取的同位置依赖")


def _unknown(reason):
    return dict(status="HOLD", dependencies=(), gaps=(reason,)), {}, (False, False)


def _policy_origins(frame, anchor, keys, pins):
    """Select current, independent candidates; completeness comes only from the anchor."""
    scoped, sources = {}, {}
    geometry = frame.inventory.origin.source

    def independent(proof):
        return (proof.origin.source.reference != geometry.reference
                and proof.origin.source.sha256 != geometry.sha256)

    def eligible(proof):
        return independent(proof) and proof.origin.active(anchor.checked_at)

    for scope in anchor.policy_scopes:
        if (scope.key not in keys or scope.point != anchor.point or scope.checked_at != anchor.checked_at
                or any(row.fact_sha256 not in pins or not independent(row.proof) for row in scope.originals)):
            continue
        current = tuple(row for row in scope.originals if row.proof.origin.active(anchor.checked_at))
        if not current:
            # An empty live set is not an approval or a counter-decision to
            # a separately verified current prohibition. A pinned withdrawn
            # or expired record contributes no current decision.
            continue
        scoped[scope.key] = {row.fact_sha256 for row in current}
        for row in current:
            proof = row.proof
            sources.setdefault((scope.key, proof.origin.source.reference), []).append((proof, row.fact_sha256))

    # A separate exact pin can authenticate a delivered current decision
    # even when this key has a usable completeness claim. That claim covers
    # affirmative authority, not the truth or withdrawal of other originals.
    # Neither a raw pin nor offered metadata certifies completeness.
    for proof in frame.policies if type(frame.policies) is tuple else ():
        if (type(proof) is Policy and proof.point == anchor.point
                and proof.key in keys and eligible(proof)):
            sources.setdefault((proof.key, proof.origin.source.reference), []).append((proof, None))
    return scoped, sources


def _approved(frame, anchor, keys):
    pins = set(anchor.policy_sha256)
    if not pins:
        return {}
    scoped, sources = _policy_origins(frame, anchor, keys, pins)
    matched = {}
    for fact in frame.boundary.facts:
        # Resolve the exact approved key, origin and active mode before
        # examining a proposed body. Other supplied facts are not evidence.
        if (type(fact) is not boundary.Fact or type(fact.group) is not str
                or type(fact.key) is not str or type(fact.source) is not str):
            continue
        key = (fact.group, fact.key)
        proofs = sources.get((key, fact.source))
        if (not proofs or type(fact.modes) is not tuple
                or any(type(mode) is not str for mode in fact.modes) or anchor.point.mode not in fact.modes
                or type(fact.value) not in (str, int, bool, type(None))):
            continue
        for proof, expected in proofs:
            try:
                original = policy_fingerprint(fact, proof)
            except (AttributeError, TypeError, ValueError, RecursionError):
                continue
            if original in pins and (expected is None or original == expected):
                matched.setdefault(key, {})[original] = (fact, digest(asdict(proof.origin)))

    accepted = {}
    for key, offered in matched.items():
        decisions = {}
        for original, (fact, basis) in sorted(offered.items()):
            try:
                # Do not hand duplicate records to R00's normalized input.
                # Only its actual single-fact decision is eligible. A valid
                # proposal, pending fact or malformed value is not a rival
                # current approval or prohibition.
                review = boundary.evaluate(
                    boundary.Boundary(anchor.point.project_id, anchor.point.revision, (fact,)),
                    anchor.point.mode, (key,))
            except (ValueError, TypeError, AttributeError, RecursionError):
                continue
            if review["status"] in ("COMPARABLE", "REJECT"):
                decisions.setdefault(review["status"], []).append((original, fact, basis))
        # Actual opposing decisions justify HOLD; one true denial can still
        # stand independently when another record is missing or unproven.
        if len(decisions) != 1:
            continue
        status, rows = next(iter(decisions.items()))
        if status == "COMPARABLE":
            if (key not in scoped or not scoped[key] <= offered.keys()
                    or len({digest(fact.value) for _, fact, _ in rows}) != 1):
                continue
            # An independently pinned but unregistered approval can expose
            # a real contradiction. It cannot replace the affirmative proof
            # that the current complete exact-key scope actually registered.
            rows = [row for row in rows if row[0] in scoped[key]]
            if not rows:
                continue
        # Deterministic representative of equivalent R00 decisions. Preserve
        # the contributing sources in the private change-comparison basis.
        _, selected, _ = rows[0]
        accepted[key] = selected, digest(sorted({basis for _, _, basis in rows}))
    return accepted


def _side(frame, anchor, keys):
    if type(frame) is not Frame or frame.point != anchor.point:
        return _unknown("frame_unverified")
    point = anchor.point
    if (type(frame.boundary) is not boundary.Boundary or type(frame.boundary.facts) is not tuple
            or (frame.boundary.project_id, frame.boundary.revision) != (point.project_id, point.revision)
            or not _action_matches(point, frame.action)):
        return _unknown("frame_unverified")
    manifest = frame.inventory
    if (type(manifest) is not Inventory or manifest.point != point or not manifest.origin.active(anchor.checked_at)
            or anchor.inventory_sha256 is None):
        return _unknown("inventory_unverified")
    try:
        if inventory_fingerprint(frame.action, manifest) != anchor.inventory_sha256:
            return _unknown("inventory_unverified")
        approved = _approved(frame, anchor, keys)
        projected = boundary.Boundary(point.project_id, point.revision,
                                      tuple(fact for fact, _ in approved.values()))
        actual = boundary.preflight(projected, frame.action)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return _unknown("package_input_unverified")

    record = frame.action.candidate
    # R00 derives plated-slot and plated-in-pad gates. Its raw success says
    # nothing about the unplated shapes; don't add a feature or grant a key.
    unsupported = any(not d.plated and (d.slot or d.in_pad) for d in record.drills)
    rows, masked = {}, False
    for row in actual["dependencies"]:
        key = (row["group"], row["key"])
        if key not in keys:
            masked = True
            continue
        status = "COMPARABLE" if row["status"] == "CONFIRMED" else row["status"]
        rows[key] = (status, approved[key][1] if key in approved else None,
                     tuple(row["reasons"]) == ("candidate.extra_features",))
    gaps = tuple(reason for condition, reason in (
        (not manifest.drills_complete or not manifest.extras_complete, "inventory_incomplete"),
        (unsupported, "not_represented_by_preflight"),
        (masked, "dependency_scope_unverified"),
    ) if condition)
    verdict = "REJECT" if actual["status"] == "REJECT" else "HOLD" if gaps else actual["status"]
    coverage = manifest.drills_complete and not unsupported, manifest.extras_complete
    return (dict(status=verdict, dependencies=tuple(dict(key=key, status=rows[key][0]) for key in sorted(rows)),
                 gaps=gaps), rows, coverage)


def _missing(key, coverage, observed):
    drills, extras = coverage
    # Use the real preflight's reason on the present side. A drill-derived
    # key may also be explicitly listed in the extra sheet, so an extra-only
    # reason alone is not sufficient to exclude R00's possible drill keys
    # from the other, incomplete inventory.
    known = (key[0] == "manufacturing" and extras
             and (drills or (observed[2] and key[1] not in _DRILL_KEYS)))
    return ("NOT_REQUIRED" if known else "UNKNOWN"), None, False


def compare(before: Frame | None, after: Frame | None, *, authority: Authority):
    """Return visible dependencies with a status for each action, never a release.

    COMPARABLE is restricted to the two independently scoped software inputs.
    If facts are hidden or evidence was withdrawn, missing facts and unavailable
    permission are indistinguishable. They are not NO_REQUIREMENT. A legacy
    digest without current exact-key completeness never proves COMPARABLE.
    """
    if type(authority) is not Authority:
        raise ValueError("需要独立授权的两组封装预检")
    keys = set(authority.shared_keys)
    b, prior, old_coverage = _side(before, authority.before, keys)
    a, current, new_coverage = _side(after, authority.after, keys)
    changes = []
    for key in sorted(prior.keys() | current.keys()):
        x, y = prior.get(key), current.get(key)
        if x is None:
            x = _missing(key, old_coverage, y)
        if y is None:
            y = _missing(key, new_coverage, x)
        if "UNKNOWN" in (x[0], y[0]):
            continue
        reason = ("dependency_changed" if "NOT_REQUIRED" in (x[0], y[0]) else "permission_state_changed"
                  if x[0] != y[0] else "policy_source_changed"
                  if x[1] is not None and y[1] is not None and x[1] != y[1] else None)
        if reason:
            changes.append(dict(key=key, before=x[0], after=y[0], reason=reason))
    statuses = {b["status"], a["status"]}
    status = "REJECT" if "REJECT" in statuses else "HOLD" if "HOLD" in statuses else "COMPARABLE"
    return dict(status=status, before=b, after=a, changes=tuple(changes), authorizes_execution=False,
                authorizes_write=False, authorizes_release=False, manufacturing="UNKNOWN")
