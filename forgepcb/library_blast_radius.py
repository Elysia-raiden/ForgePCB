"""Find authorized logical instances needing review after a library change."""

from collections import defaultdict
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
import json
import re

from . import adapters, identity, jlc_adapter, pin_review_delta, project, source_checks


_DOMAINS = ("pinout", "functions")
_ERRORS = (ArithmeticError, AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError)
_NOT_COVERED = ("instances_without_independent_version_binding", "actual_mux_use",
                "physical_pad_mapping_or_connectivity", "write_or_reuse_authority", "manufacturing")


@dataclass(frozen=True)
class Edition:
    library_id: str
    model: str
    package: str
    revision: str
    scope: str
    library_sha256: str


@dataclass(frozen=True)
class Review:
    edition: Edition
    pinout_review_sha256: str | None
    functions_review_sha256: str | None
    read_allowed: bool


@dataclass(frozen=True)
class Use:
    """Independent exact version-to-current-native-instance index entry."""
    project_id: str
    project_revision: str
    project_scope: str
    object_id: str
    instance: tuple[str, ...]
    native_id: str
    edition: Edition
    pins: tuple[str, ...]


@dataclass(frozen=True)
class Access:
    """Held by the trusted caller; mapping metadata is not a grant.

    Grant positions are addresses into this exact admitted, retained logical
    read. A position never establishes identity: the independent scoped Use
    must match the cell's native UID, instance path, package and exact pins.
    The issuer supplies fresh positions if reordering the retained read.
    Missing review pins withhold that domain. Each edition has a separate
    current whole-library read decision, even if its metadata can be used
    for the transition. No document bytes are opened here.
    """
    project_id: str
    revision: str
    scope: str
    observation: adapters.Observation = field(repr=False)
    targets: tuple[str, ...]
    positions: dict[str, int] = field(repr=False)
    use_sha256: dict[str, str] = field(repr=False)
    before: Review | None = field(default=None, repr=False)
    after: Review | None = field(default=None, repr=False)


def _text(value):
    return type(value) is str and bool(value) and value.isprintable() and value.strip() == value


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _edition(edition):
    return (type(edition) is Edition and _sha(edition.library_sha256)
            and all(map(_text, (edition.library_id, edition.model, edition.package, edition.revision, edition.scope))))


def _review(review):
    return (type(review) is Review and _edition(review.edition) and type(review.read_allowed) is bool
            and all(d is None or _sha(d) for d in (review.pinout_review_sha256, review.functions_review_sha256)))


def use_fingerprint(use: Use) -> str:
    """Canonical digest for independently verified version/instance index facts."""
    if (type(use) is not Use or not _edition(use.edition)
            or not all(map(_text, (use.project_id, use.project_revision, use.project_scope, use.object_id, use.native_id)))
            or type(use.instance) is not tuple or not all(map(_text, use.instance))
            or type(use.pins) is not tuple or not use.pins or not all(map(_text, use.pins))
            or len(set(use.pins)) != len(use.pins)):
        raise ValueError("需要独立完整的版次、实例和准确脚号登记")
    return project.digest(["forgepcb-library-instance-use/1", asdict(use) | {"pins": sorted(use.pins)}])


def _admitted(observation, access):
    if (type(access) is not Access or not all(map(_text, (access.project_id, access.revision, access.scope)))
            or type(access.targets) is not tuple or not all(map(_text, access.targets))
            or not access.targets or len(set(access.targets)) != len(access.targets)
            or type(access.positions) is not dict or type(access.use_sha256) is not dict
            or type(observation) is not adapters.Observation or access.observation is not observation
            or (observation.project_id, observation.revision) != (access.project_id, access.revision)
            or observation.action != "read" or observation.scope != jlc_adapter.LOGICAL
            or observation.profile != jlc_adapter.StaticJLC.profile or observation.status != "READ"
            or observation.capability_evidence != observation.profile.evidence_for("read", observation.scope)
            or type(observation.logical) is not identity.Snapshot
            or observation.logical.project_id != access.project_id
            or type(observation.logical.components) is not tuple):
        return None
    return observation.logical.components


def _use(index, components, access, target):
    use = index.get(target)
    anchored = access.use_sha256.get(target)
    try:
        if (not _sha(anchored) or use_fingerprint(use) != anchored
                or (use.project_id, use.project_revision, use.project_scope, use.object_id)
                != (access.project_id, access.revision, access.scope, target)):
            return None
        at = access.positions.get(target)
        if type(at) is not int or not 0 <= at < len(components):
            return None
        part = components[at]
        if (type(part) is not identity.Component or (part.instance, part.native_id, part.package)
                != (use.instance, use.native_id, use.edition.package)
                or type(part.pins) is not dict or part.pins.keys() != set(use.pins)
                or any(type(part.pins[pin]) is not identity.Pin or part.pins[pin].state == "unresolved"
                       for pin in use.pins)):
            return None
        return use
    except _ERRORS:
        return None


def _pair(before, after):
    if not _review(before) or not _review(after):
        return None
    a, b = before.edition, after.edition
    if ((a.library_id, a.model, a.package, a.scope) != (b.library_id, b.model, b.package, b.scope)
            or a.revision == b.revision):
        return None
    return a, b


def _review_input(candidate, pinned, known_library_digests, expected_type):
    if (not _sha(pinned) or type(candidate) is not expected_type or candidate.reviewed_hash != pinned
            or type(candidate.artifact) is not bytes or sha256(candidate.artifact).hexdigest() in known_library_digests):
        return None
    return candidate


def _library(version, approved, known_library_digests):
    if not approved.read_allowed:
        return None
    edition = approved.edition
    if (type(version) is not pin_review_delta.LibraryVersion
            or (version.revision, version.scope) != (edition.revision, edition.scope)
            or (version.library.get("device"), version.library.get("package")) != (edition.model, edition.package)):
        return None
    # Freeze the exact JSON data consumed for the digest and the two real
    # source checks. Nothing is copied from their returned observations into
    # the expected evidence or authorization.
    raw = project.canonical(version.library).encode()
    if sha256(raw).hexdigest() != edition.library_sha256:
        return None
    return replace(version, library=json.loads(raw),
                   pinout=_review_input(version.pinout, approved.pinout_review_sha256,
                                        known_library_digests, source_checks.LibraryPinoutReview),
                   functions=_review_input(version.functions, approved.functions_review_sha256,
                                           known_library_digests, source_checks.LibraryReview))


def _available_library(version, approved, known):
    try:
        return _library(version, approved, known)
    except _ERRORS:
        return None


def _current_only(bundle):
    # If the independently selected prior read is unavailable, do not
    # substitute the current release for it. Use the actual public current
    # verifiers and the existing verdict/coverage projection. A still-bound
    # current violation can remain visible without proving a two-edition
    # change or migrating any older verdict.
    missing = dict(compared=(), validity="UNAVAILABLE", coverage="UNKNOWN", verdict="UNKNOWN", findings=())
    result = {}
    for domain, review, verify in (
            ("pinout", bundle.pinout, source_checks.verify_library_pinout),
            ("functions", bundle.functions, source_checks.verify_library)):
        pinout = domain == "pinout"
        current = missing
        if review is not None:
            checked = verify(bundle.revision, bundle.scope, library=bundle.library, review=review)
            current = pin_review_delta._verified(checked, True, pinout=pinout)
        result[domain] = dict(previous=missing, current=current, observed_changes=None)
    return result


def _known(view, field, value):
    return (field in view["compared"] or
            (value is None and view["verdict"] == "PASS" and view["coverage"] == "COMPLETE"))


def _pins(domain, field, *values):
    if field.startswith("pad:") and _text(field[4:]):
        return {field[4:]}
    if domain == "pinout":
        return set()
    return {v["pad"] for v in values if type(v) is dict and _text(v.get("pad"))}


def _local_reasons(domain, report, pins):
    prior, current = report["previous"], report["current"]
    incomplete = any(side["validity"] != "VALID" or side["coverage"] != "COMPLETE" for side in (prior, current))
    changed, violations = set(), set()
    metadata_conflict = False
    changes = report["observed_changes"]
    if changes is None:
        incomplete = True
    else:
        for row in changes:
            field, old, new = row["field"], row["before"], row["after"]
            if not (_known(prior, field, old) and _known(current, field, new)):
                incomplete = True
                continue
            changed.update(_pins(domain, field, old, new) & pins)
    if current["verdict"] == "FAIL":
        for row in current["findings"]:
            cause = row["cause"]
            if cause in ("model", "package"):
                metadata_conflict = True
            field = "pad:" + cause[4:] if domain == "pinout" and cause.startswith("pin:") else cause
            violations.update(_pins(domain, field, row["expected"], row["observed"]) & pins)
    notes = []
    if metadata_conflict:
        notes.append(dict(code="current_library_identity_conflict", pins=()))
    if changed:
        notes.append(dict(code="independently_compared_change", pins=tuple(sorted(changed))))
    if violations:
        notes.append(dict(code="current_independent_violation", pins=tuple(sorted(violations))))
    status = "REVIEW_REQUIRED" if notes else "UNKNOWN" if incomplete else "NO_OBSERVED_CHANGE"
    return dict(status=status, coverage="INCOMPLETE" if incomplete else "COMPLETE", reasons=tuple(notes))


def audit(before: pin_review_delta.LibraryVersion | None, after: pin_review_delta.LibraryVersion | None, *,
          observation: adapters.Observation, index: dict[str, Use], access: Access | None = None):
    """Return decisions only for the caller's currently scoped stable IDs.

    No word in a reference, model display label, footprint name, or pin count
    establishes a library use. Function changes identify possible review
    obligations, not which mux is actually used or a safeness certificate.
    """
    result = dict(status="UNKNOWN", instances=[], not_covered=_NOT_COVERED, authorizes_reuse=False)
    components = _admitted(observation, access)
    if components is None or type(index) is not dict:
        return result
    pair = _pair(access.before, access.after)
    uses = {target: _use(index, components, access, target) for target in access.targets}
    # A copied stable host must not be accepted twice under two public IDs.
    hosts = defaultdict(list)
    for target, use in uses.items():
        if use is not None:
            hosts[use.instance, use.native_id].append(target)
    for members in hosts.values():
        if len(members) > 1:
            for target in members:
                uses[target] = None

    evidence = None
    if pair is not None and any(use is not None and use.edition in pair for use in uses.values()):
        known = {item.library_sha256 for item in pair}
        a = _available_library(before, access.before, known)
        b = _available_library(after, access.after, known)
        if a is not None and b is not None:
            try:
                evidence = pin_review_delta.explain(a, b)
            except _ERRORS:
                pass
        if evidence is None and b is not None:
            try:
                evidence = _current_only(b)
            except _ERRORS:
                pass

    for target in sorted(access.targets):
        use = uses[target]
        row = dict(object_id=target, status="UNKNOWN")
        result["instances"].append(row)
        if use is None:
            row["reason"] = "current_exact_library_use_unproved"
        elif pair is None:
            row["reason"] = "independent_edition_scope_unproved"
        elif use.edition not in pair:
            row.update(status="OUTSIDE_REVIEWED_TRANSITION", reason="exact_edition_not_in_transition")
        elif evidence is None:
            row["reason"] = "current_independent_library_comparison_unavailable"
        else:
            row["domains"] = {domain: _local_reasons(domain, evidence[domain], set(use.pins))
                              for domain in _DOMAINS}
            statuses = {value["status"] for value in row["domains"].values()}
            row["status"] = ("REVIEW_REQUIRED" if "REVIEW_REQUIRED" in statuses else
                             "UNKNOWN" if "UNKNOWN" in statuses else "NO_OBSERVED_CHANGE")

    statuses = {r["status"] for r in result["instances"]}
    if "REVIEW_REQUIRED" in statuses:
        result["status"] = "REVIEW_REQUIRED"
    elif "UNKNOWN" not in statuses:
        result["status"] = "NO_OBSERVED_CHANGE" if "NO_OBSERVED_CHANGE" in statuses else "OUTSIDE_REVIEWED_TRANSITION"
    return result
