"""Y01/Y05: refresh the supporting evidence of previously decided interface bounds.

The trusted caller holds the action and historical source bindings separately
from the knowledge queries. A re-question is not a configuration update.
"""
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from enum import Enum

from . import boundary, boundary_questions, knowledge, knowledge_delta
from .project import canonical, digest


def _text(x):
    return type(x) is str and bool(x.strip())


def _sha(x):
    return type(x) is str and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


@dataclass(frozen=True, repr=False)
class Frame:
    limits: boundary.Boundary
    scope: boundary.ActionScope
    lookup: knowledge_delta.LookupInput
    requests: tuple[boundary_questions.ActionRequest, ...]

    def __post_init__(self):
        if (type(self.limits) is not boundary.Boundary or type(self.scope) is not boundary.ActionScope
                or type(self.lookup) is not knowledge_delta.LookupInput or type(self.requests) is not tuple
                or not all(type(r) is boundary_questions.ActionRequest for r in self.requests)):
            raise ValueError("需要当前边界、工况、行动和实际知识查询")
        ctx = self.lookup.context
        if ((ctx.project, ctx.revision, ctx.scenario) !=
                (self.scope.project_id, self.scope.revision, self.scope.mode)
                or (self.limits.project_id, self.limits.revision) != (ctx.project, ctx.revision)):
            raise ValueError("知识与边界需绑定同工程、修订和工况")


@dataclass(frozen=True, repr=False)
class PriorBasis:
    """Independently captured at the prior decision, not from a lookup delta.

    The record digest binds the exact subject, original source/version/locator,
    document contents and privacy classification. The decision digest binds
    its actual Boundary Fact including its existing source and approval.
    """
    context: knowledge.Context
    as_of: int
    action_id: str
    interface: str
    dependency: tuple[str, str]
    decision_sha256: str
    subject: str
    record_sha256: str

    def __post_init__(self):
        if (type(self.context) is not knowledge.Context or type(self.as_of) is not int or self.as_of < 0
                or not all(_text(x) for x in (self.action_id, self.interface, self.subject))
                or type(self.dependency) is not tuple or len(self.dependency) != 2
                or not all(_text(x) for x in self.dependency)
                or not all(_sha(x) for x in (self.decision_sha256, self.record_sha256))):
            raise ValueError("需要独立绑定的既有接口决定及准确的原来源")


@dataclass(frozen=True, repr=False)
class CurrentReview:
    """Independent current adoption of an exact, now-external R00 decision.

    The holder can attest a direct current approval, or bind it to an exact
    currently readable knowledge record. A fresh observation, source-name
    change or knowledge renewal without this scope does not approve a decision.
    """
    context: knowledge.Context
    interface: str
    dependency: tuple[str, str]
    prior_exposure_sha256: str
    exposure_sha256: str
    decision_sha256: str
    reviewed_at: int
    expires_at: int
    subject: str | None = None
    record_sha256: str | None = None

    def __post_init__(self):
        if (type(self.context) is not knowledge.Context or not _text(self.interface)
                or type(self.dependency) is not tuple or len(self.dependency) != 2
                or not all(_text(v) for v in self.dependency)
                or not all(_sha(v) for v in (self.prior_exposure_sha256, self.exposure_sha256,
                                            self.decision_sha256))
                or type(self.reviewed_at) is not int or type(self.expires_at) is not int
                or not 0 <= self.reviewed_at < self.expires_at
                or not ((self.subject is None and self.record_sha256 is None)
                        or (_text(self.subject) and _sha(self.record_sha256)))):
            raise ValueError("现行外露复核须绑定确切决定、暴露变更和适用时间")


@dataclass(frozen=True)
class Authority:
    principal: str
    action_ids: tuple[str, ...]
    before_sha256: str
    current_sha256: str
    bases_sha256: str
    reviews_sha256: str | None = None

    def __post_init__(self):
        if (not _text(self.principal) or type(self.action_ids) is not tuple
                or not all(_text(x) for x in self.action_ids) or len(set(self.action_ids)) != len(self.action_ids)
                or not all(_sha(x) for x in (self.before_sha256, self.current_sha256, self.bases_sha256))
                or (self.reviews_sha256 is not None and not _sha(self.reviews_sha256))):
            raise ValueError("需要独立的边界、时间点及来源映射授权")


def _wire(value):
    if isinstance(value, Enum):
        return [type(value).__name__, value.value]
    if isinstance(value, dict):
        return {k: _wire(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_wire(v) for v in value]
    return value


def _requests(frame, actions):
    return tuple(sorted((r for r in frame.requests if r.action_id in actions), key=lambda r: r.action_id))


def frame_fingerprint(frame, action_ids):
    """Pin the authorized boundary/action envelope, not opaque knowledge data."""
    if type(frame) is not Frame:
        raise ValueError("需要已确认的边界帧")
    bounds = [asdict(f) for f in frame.limits.facts]
    return digest(["boundary-refresh/frame:1", frame.limits.project_id, frame.limits.revision,
                   sorted(bounds, key=canonical), asdict(frame.scope),
                   asdict(frame.lookup.context), frame.lookup.now,
                   [[type(r.action).__name__, _wire(asdict(r))] for r in _requests(frame, set(action_ids))]])


def bases_fingerprint(rows):
    if type(rows) is not tuple or not all(type(b) is PriorBasis for b in rows):
        raise ValueError("需要独立来源映射")
    return digest(["boundary-refresh/bases:1", [asdict(b) for b in rows]])


def reviews_fingerprint(rows):
    """Fingerprint the independently issued current approvals, not pending questions."""
    if type(rows) is not tuple or not all(type(row) is CurrentReview for row in rows):
        raise ValueError("需要独立固定的现行外露复核")
    return digest(["boundary-refresh/current-review:1", sorted((asdict(r) for r in rows), key=canonical)])


def decision_fingerprint(fact):
    """Boundary preflight serialization and the original Fact hash identically."""
    fields = asdict(fact) if type(fact) is boundary.Fact else fact
    return digest(["boundary-refresh/decision:1", fields])


def _scoped_access(view, access, principal):
    return (access if type(access) is knowledge.Access and access.principal == principal
            and access.context == view.context and access.granted_at <= view.now < access.expires_at else None)


def _exact_records(view, basis, access):
    """Reduce by independent identity, not by name/delta. Irrelevant or
    malformed foreign/private records never consume this comparison's budget.
    """
    allow = access is not None and basis.record_sha256 in access.record_hashes
    records = []
    for rec in view.records:
        if (rec.context != basis.context or rec.subject != basis.subject or type(rec.value) is not knowledge.Fact
                or (rec.private and not allow)):
            continue
        try:
            if rec.fingerprint == basis.record_sha256:
                records.append(rec)
        except (ValueError, TypeError, RecursionError):
            continue
    proof = view.evidence.get(basis.record_sha256)
    evidence = ({basis.record_sha256: proof} if type(proof) is knowledge.Evidence else {})
    return replace(view, records=tuple(records), evidence=evidence)


def _candidate(inputs, subject, access, fingerprint):
    data = knowledge.lookup(inputs.context, (subject,), now=inputs.now, channel="local",
                            records=inputs.records, evidence=inputs.evidence, access=access)
    return next((row for row in data["items"] if row["fingerprint"] == fingerprint
                 and row["status"] == "CANDIDATE" and row["authority"] == "candidate"), None)


def _eligible(inputs, subject, access, fingerprint):
    return _candidate(inputs, subject, access, fingerprint) is not None


def _basis_current(basis, before, current, prior_access, access, budget):
    old = _exact_records(before, basis, access)
    new = _exact_records(current, basis, access)
    changes = knowledge_delta.read(old, new, (basis.subject,), budget_bytes=budget,
                                   current_access=access, previous_access=prior_access)
    if changes["status"] != "COMPLETE" or any(r["action"] in ("REEVALUATE", "NEW_BASIS")
                                              for r in changes["rows"]):
        return False
    # An empty diff may mean unchanged OR not readable. Test current
    # eligibility independently; never consult old private payload merely
    # because it used to be accessible.
    if not _eligible(new, basis.subject, access, basis.record_sha256):
        return False
    return _eligible(old, basis.subject, prior_access, basis.record_sha256)


def _interface_key(action):
    # The project and mode are intrinsic to the already admitted action.
    # Revisions are separately pinned per frame; the entity spans them.
    return action.scope.project_id, action.interface, action.scope.mode


def _dependencies(frame, requests, *, previous_frame=None, previous_requests=()):
    rows, activated, unbound = {}, {}, set()
    # previous_requests has already been filtered by authority and checked
    # against the pinned frame. Several UI requests for one typed subject
    # have the same prior ReviewInterface; their labels are not identities.
    earlier = {_interface_key(r.action): r.action for r in previous_requests
               if type(r.action) is boundary.ReviewInterface}
    for r in requests:
        if type(r.action) is not boundary.ReviewInterface:
            continue
        scope = _interface_key(r.action)
        interface = r.action.interface
        prior = earlier.get(scope)
        previous = boundary.PriorAction(previous_frame.limits, prior) if prior is not None else None
        report = boundary.preflight(frame.limits, r.action, require=r.require, previous=previous)
        external = "external_interface:" + interface
        dependencies = {(item["group"], item["key"]): item for item in report["dependencies"]
                        if external in item["reasons"] or "interface_exposure" in item["reasons"]}
        rows[r.action_id] = scope, dependencies
        exposure = next((item for item in dependencies.values() if "interface_exposure" in item["reasons"]), None)
        # R00 can emit conditional reviews for a proposed exterior; those
        # are not active until the current exposure is an effective fact.
        if exposure is None or exposure["status"] != "CONFIRMED" or exposure["fact"]["value"] != "external":
            continue
        if previous_frame is not None and previous is None:
            # Externally active now, but we cannot establish a reviewed
            # prior state. Do not use non-authorized rows or claim a transition.
            unbound.update((r.action_id, key) for key, item in dependencies.items() if external in item["reasons"])
            continue
        change = report.get("exposure_change")
        if not change or exposure["key"] not in report["recheck"]:
            continue
        old, new = change["before"], change["after"]
        if new is None or (old is not None and old["state"] == "confirmed" and old["value"] == "external"):
            continue
        for key in change["active_reviews"]:
            if key in dependencies and external in dependencies[key]["reasons"]:
                activated[r.action_id, key] = (interface, old, new, dependencies[key])
    return rows, activated, unbound


def _current_review(transition, dependency, reviews, before, current, access, budget):
    interface, prior_exposure, exposure, decision = transition
    if decision["status"] != "CONFIRMED":
        return False
    hashes = (decision_fingerprint(prior_exposure), decision_fingerprint(exposure),
              decision_fingerprint(decision["fact"]))
    exact = tuple(review for review in reviews
                  if (review.context, review.interface, review.dependency) == (current.context, interface, dependency)
                  and before.now < review.reviewed_at <= current.now < review.expires_at
                  and (review.prior_exposure_sha256, review.exposure_sha256, review.decision_sha256) == hashes)
    # All these approvals bind the same confirmed decision. Unreadable
    # optional support neither contributes approval nor invalidates one that
    # the trusted holder already confirmed directly.
    if any(review.record_sha256 is None for review in exact):
        return True
    for review in exact:
        data = _exact_records(current, review, access)
        if data.records:
            candidate = _candidate(data, review.subject, access, review.record_sha256)
            if candidate is not None and len(canonical(candidate).encode("utf-8")) <= budget:
                return True
    return False


def _targets(bases, before, previous_requests, earlier, now):
    mapping, current_by_subject = defaultdict(dict), defaultdict(list)
    authorized_prior_ids = {r.action_id for r in previous_requests}
    historical_by_subject = {subject: deps for subject, deps in earlier.values()}
    for action_id, (subject, deps) in now.items():
        current_by_subject[subject].append((action_id, deps))
    for basis in bases:
        # Preserve the original authorization check for the cited action
        # label, but an independently pinned basis names its actual entity.
        # Current requests are selected through that entity, not the label.
        if (basis.action_id not in authorized_prior_ids or
                (basis.context, basis.as_of) != (before.lookup.context, before.lookup.now)):
            continue
        subject = basis.context.project, basis.interface, basis.context.scenario
        prior = historical_by_subject.get(subject, {}).get(basis.dependency)
        if (prior is None or prior["status"] != "CONFIRMED"
                or decision_fingerprint(prior["fact"]) != basis.decision_sha256):
            continue
        for action_id, deps in current_by_subject[subject]:
            existing = deps.get(basis.dependency)
            if (existing is not None and existing["status"] == "CONFIRMED"
                    and decision_fingerprint(existing["fact"]) == basis.decision_sha256):
                # Several authorized labels can cite exactly the same
                # adopted decision and source. Only distinct proof bindings
                # are ambiguous; a repeated UI label adds no new proof.
                proof = (basis.context, basis.interface, basis.as_of, basis.dependency,
                         basis.decision_sha256, basis.subject, basis.record_sha256)
                mapping[action_id, basis.dependency][proof] = basis
    return mapping


def _preview(frame, requests, reopened):
    if not reopened:
        return boundary_questions.project(frame.limits, frame.scope, requests)
    keys = {key for _, key in reopened}
    # Simulate a question only; no inferred protection or permission value
    # replaces the original facts, not even in this temporary read model.
    facts = tuple(replace(f, value=None, state="pending") if (
                  frame.scope.mode in f.modes and (f.group, f.key) in keys) else f
                  for f in frame.limits.facts)
    return boundary_questions.project(replace(frame.limits, facts=facts), frame.scope, requests)


def _result(status, reason, **report):
    return dict(status=status, reason=reason, actions=(), reask=(), authorizes_execution=False) | report


def preview(before, current, *, authority, bases, current_reviews=(), previous_access=None,
            current_access=None, budget_bytes=32_000):
    """Compare two pinned local observations; never update limits or approvals.

    A scoped re-question uses the same reason for a missing item, revoked
    access, expiry, and other unverified evidence. No source or query data is
    included. No re-question is not a certification of unmapped boundaries.
    Historical binding is by the authorized project, entity interface and
    operating mode. Missing eligible history cannot waive a current active
    external review, or be presented as a confirmed historical change.
    The caller serializes its trusted snapshots and access inputs, including
    separately pinned, still-effective approvals in current_reviews.
    """
    if (type(before) is not Frame or type(current) is not Frame or type(authority) is not Authority
            or type(budget_bytes) is not int or budget_bytes < 0
            or any(a is not None and type(a) is not knowledge.Access for a in (previous_access, current_access))):
        raise ValueError("需要受权的同工程时点、边界与只读预算")
    try:
        if bases_fingerprint(bases) != authority.bases_sha256:
            return _result("UNKNOWN", "source_mapping_unverified")
        current_digest = reviews_fingerprint(current_reviews)
        if ((current_reviews or authority.reviews_sha256 is not None) and
                current_digest != authority.reviews_sha256):
            return _result("UNKNOWN", "current_review_binding_unverified")
        old, new = before.lookup, current.lookup
        if ((old.context.project, old.context.scope, old.context.scenario) !=
                (new.context.project, new.context.scope, new.context.scenario) or old.now > new.now
                or (frame_fingerprint(before, authority.action_ids), frame_fingerprint(current, authority.action_ids))
                != (authority.before_sha256, authority.current_sha256)):
            return _result("UNKNOWN", "frame_binding_mismatch")
        if not authority.action_ids:
            return _result("PROJECTED", "no_authorized_actions")
        allowed = set(authority.action_ids)
        prior_actions, actions = _requests(before, allowed), _requests(current, allowed)
        if (len({a.action_id for a in prior_actions}) != len(prior_actions)
                or {a.action_id for a in actions} != allowed
                or any(a.action.scope != before.scope for a in prior_actions)
                or any(a.action.scope != current.scope for a in actions)):
            return _result("UNKNOWN", "action_binding_mismatch")
        # Establish the original R00 outcome independently of any re-question.
        base = boundary_questions.project(current.limits, current.scope, actions)
        earlier, _, _ = _dependencies(before, prior_actions)
        now, activated, unbound = _dependencies(current, actions, previous_frame=before, previous_requests=prior_actions)
        bases_by_action = _targets(bases, before, prior_actions, earlier, now)
        grant = _scoped_access(new, current_access, authority.principal)
        before_grant = (_scoped_access(old, previous_access, authority.principal)
                        or _scoped_access(old, grant, authority.principal))
        newly_pending, checked_reviews = set(), {}
        for target, transition in activated.items():
            dependency = target[1]
            scope = transition[0], dependency
            if scope not in checked_reviews:
                checked_reviews[scope] = _current_review(transition, dependency, current_reviews,
                                                         old, new, grant, budget_bytes)
            if not checked_reviews[scope]:
                newly_pending.add(target)
        reopened, checked_bases = newly_pending | unbound, {}
        for target, links in bases_by_action.items():
            group = frozenset(links)
            if group not in checked_bases:
                checked_bases[group] = (len(group) == 1 and _basis_current(next(iter(links.values())), old, new, before_grant,
                                                                         grant, budget_bytes))
            if not checked_bases[group]:
                reopened.add(target)
        temporary = _preview(current, actions, reopened) if reopened else base
        reopened_keys = {key for _, key in reopened}
        activated_keys = {key for _, key in newly_pending}
        unbound_keys = {key for _, key in unbound}
        stale_questions = [
            dict(dependency=question["dependency"],
                 affected_actions=tuple(a["action_id"] for a in question["affected_actions"]),
                 reason=("current_external_review_required" if question["dependency"] in activated_keys
                         else "current_interface_history_unverified" if question["dependency"] in unbound_keys
                         else "current_support_unverified"))
            for question in temporary["questions"] if question["dependency"] in reopened_keys
        ]
        projected = {row["action_id"]: row["status"] for row in temporary["actions"]}
        statuses = tuple(dict(action_id=row["action_id"], original=row["status"], preview=projected[row["action_id"]])
                         for row in base["actions"])
        return _result("PROJECTED", "review_only", actions=statuses, reask=tuple(stale_questions))
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
        return _result("UNKNOWN", "projection_unavailable")
