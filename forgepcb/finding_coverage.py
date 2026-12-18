"""X07/Y03: compare independently required evidence with the current issue display.

This read-only audit is neither a verdict nor a freeze, closure or dispatch.
"""
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace

from . import finding_digest, rules
from .project import digest
from .receipts import CheckResult, Finding, ReceiptLog, assess_evidence
from .verification_queue import VerificationQueue, from_activation


def _text(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


@dataclass(frozen=True)
class ScopeGrant:
    """Status for an exact check/scope; findings also require all their objects."""
    check_id: str
    scope: str
    objects: tuple[str, ...] = ()

    def __post_init__(self):
        if (not _text(self.check_id) or not _text(self.scope) or type(self.objects) is not tuple
                or not all(_text(x) for x in self.objects) or len(set(self.objects)) != len(self.objects)):
            raise ValueError("需要明确的检查范围和可见对象")

    @property
    def key(self):
        return self.check_id, self.scope


@dataclass(frozen=True)
class Authority:
    """Trusted current read grant; pin digests independently of the audit."""
    project_id: str
    domain: str
    revision: str
    generation: int
    mode: str
    snapshot_sha256: str
    view_sha256: str
    catalog_sha256: str
    scopes: tuple[ScopeGrant, ...] = ()
    history_sha256: tuple[str, ...] = ()

    def __post_init__(self):
        if (not all(_text(x) for x in (self.project_id, self.revision, self.mode))
                or self.domain not in rules.DOMAINS or type(self.generation) is not int or self.generation < 1
                or not all(_sha(x) for x in (self.snapshot_sha256, self.view_sha256, self.catalog_sha256))
                or type(self.scopes) is not tuple or not all(type(s) is ScopeGrant for s in self.scopes)
                or len({s.key for s in self.scopes}) != len(self.scopes)
                or type(self.history_sha256) is not tuple or not all(_sha(x) for x in self.history_sha256)
                or len(set(self.history_sha256)) != len(self.history_sha256)):
            raise ValueError("需要可信的当前项目、版本、域、工况和授权范围")


@dataclass(frozen=True, repr=False)
class PriorFrame:
    """Replay inputs for an independently retained, originally authorized rule frame.

    The current Authority pins the old authority independently. This object
    may establish earlier rule provenance, never current read permission.
    """
    view: rules.View
    catalog: tuple[rules.Rule, ...]
    authority: Authority
    exceptions: tuple[rules.ExceptionGrant, ...] = ()


def prior_authority_fingerprint(authority):
    """Digest the prior authority held by the trusted caller, not a queue's request."""
    if type(authority) is not Authority:
        raise ValueError("历史规则帧需要独立旧授权")
    return digest(["finding-coverage/prior-authority:1", asdict(authority)])


def view_fingerprint(view):
    """Capture the exact normalized rule inputs at the trusted boundary."""
    if type(view) is not rules.View:
        raise ValueError("需要真实规则视图")
    return digest(["finding-coverage/view:1", asdict(view)])


def _result(state, reason, **data):
    return (dict(status=state, reason=reason, required=(), visible=(), display_omissions=(),
                 history_unverified=(), authorizes_freeze=False) | data)


def _complete_pages(queue, snapshot, generation, limit):
    rows, seen, cursor, header = [], set(), None, None
    while True:
        page = finding_digest.page(queue, snapshot=snapshot, generation=generation, limit=limit, cursor=cursor)
        if type(page) is not finding_digest.Page or page.state != "CURRENT":
            return None
        current = page.category_totals, page.severity_totals
        if header is None:
            header = current
        elif header != current:
            return None
        total = sum(n for _, n in page.category_totals)
        if (type(page.items) is not tuple or not all(type(i) is finding_digest.Item for i in page.items)
                or len(page.items) != min(limit, total - len(rows)) or page.omitted != total - len(page.items)):
            return None
        for item in page.items:
            identity = item.category, item.origin.job_id, item.finding_id
            if identity in seen:
                return None
            seen.add(identity)
            rows.append(item)
        nxt = page.next_cursor
        if nxt is None:
            if (len(rows) != total or Counter(i.category for i in rows) != Counter(dict(page.category_totals))
                    or Counter(i.severity for i in rows if i.severity) != Counter(dict(page.severity_totals))):
                return None
            return tuple(rows)
        if (type(nxt) is not finding_digest.Cursor or nxt.offset != len(rows) or not 0 < len(rows) < total
                or (cursor is not None and nxt.binding != cursor.binding)):
            return None
        cursor = nxt


def _current(job, snapshot, generation):
    return job.request.binding.snapshot == snapshot and job.request.binding.generation == generation


def _expected_requests(snapshot, generation, compiled):
    result = {}
    for row in compiled["activations"]:
        if row["applicability"] == "NOT_APPLICABLE" or row["domain"] != snapshot.snapshot_kind:
            continue
        try:
            # Compare canonical engineering bindings, not display names/owners.
            request = from_activation(snapshot, generation, compiled, row, owner="coverage audit",
                                      priority=0, budget_micros=0, estimate_micros=0)
        except ValueError:
            # Stage obligations with no canonical request remain obligations.
            continue
        result[request.key] = request
    return result


def _accepted(job, receipt):
    return (job.state in ("DONE", "REFERENCED") and type(receipt) is CheckResult
            and (receipt.revision, receipt.key, receipt.input_hash) ==
            (job.request.binding.snapshot.revision, job.request.key, job.request.input_hash))


def _receipt_rows(snapshot, generation, expected, latest, admitted):
    current, receipts = {}, {}
    for job in latest:
        req = job.request
        canonical = expected.get(req.key)
        if (not _current(job, snapshot, generation) or canonical is None or req.binding != canonical.binding
                or req.applicability != canonical.applicability):
            continue
        current[req.key] = job
        held = admitted.get(job.job_id)
        if held is not None and held[0] == job and _accepted(job, held[1]) and not req.wait_reason:
            receipts[req.key] = held[1]
    return current, receipts


@dataclass(frozen=True)
class _OpenFinding:
    origin: finding_digest.Origin
    finding: Finding
    state: str


def _signature(req):
    return req.binding, req.rule_input_hash, req.applicability


def _admissible(req):
    return req.applicability == "APPLICABLE" and not req.wait_reason and _sha(req.rule_input_hash)


def _historical_requests(prior_frames, authority, snapshot, grants):
    """Recompile verified old inputs; an arbitrary rule_input_hash is not proof."""
    admitted = defaultdict(set)
    seen = set()
    for frame in prior_frames:
        if type(frame) is not PriorFrame or type(frame.authority) is not Authority:
            continue
        old = frame.authority
        if ((old.project_id, old.domain, old.revision, old.generation, old.mode, old.snapshot_sha256) !=
                (authority.project_id, authority.domain, authority.revision, authority.generation,
                 authority.mode, authority.snapshot_sha256)):
            continue
        pin = prior_authority_fingerprint(old)
        if pin not in authority.history_sha256 or pin in seen:
            continue
        visible = {scope.key: grants[scope.key] & set(scope.objects)
                   for scope in old.scopes if grants.get(scope.key)}
        if not any(visible.values()):
            continue
        try:
            old_view = frame.view
            if (type(old_view) is not rules.View or old_view.facts != snapshot or old_view.mode != old.mode
                    or view_fingerprint(old_view) != old.view_sha256):
                continue
            compiled = rules.precheck(old_view, frame.catalog, exceptions=frame.exceptions)
            if compiled["catalog_hash"] != old.catalog_sha256:
                continue
            reqs = _expected_requests(snapshot, old.generation, compiled)
        except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError):
            # A broken optional old frame must not erase current stage coverage.
            continue
        seen.add(pin)
        for key, scope in visible.items():
            req = reqs.get(key)
            if scope and req is not None and _admissible(req):
                admitted[_signature(req)].update(scope)
    return admitted


def _expected_design(snapshot, generation, capture, current, reqs, grants, mode, historical):
    # Validate genuine signed receipt order independent of the rendered page.
    timeline, accepted, latest, _, _, _ = capture
    _, sources, _, _ = finding_digest._existing_feedback(snapshot, generation, timeline, accepted, latest)
    feeds, offsets, unverified = {}, {}, set()
    for order, (job, receipt) in sources.items():
        req = job.request
        canonical, allowed = reqs.get(req.key), grants.get(req.key)
        if not allowed or not _current(job, snapshot, generation) or not _admissible(req):
            continue
        assessment = assess_evidence(receipt, input_hash=req.input_hash)
        # Read permission for a witnessed old finding is independent of
        # applicability in the current rule plan. If no current activation
        # represents it, only an independently pinned old frame can supply
        # provenance, and only for objects still within the current grant.
        current_match = (canonical is not None and _admissible(canonical)
                         and _signature(req) == _signature(canonical))
        permitted = allowed if current_match else historical.get(_signature(req), ())
        if not permitted:
            # A caller cannot attest earlier policy by replaying a request
            # with the same display key. At most flag unavailable proof for an
            # otherwise in-scope observation, with no finding ID or count.
            if (canonical is not None and _admissible(canonical) and req.binding == canonical.binding
                    and assessment.effective_verdict == "FAIL"
                    and any(f.mode == mode and set(f.objects) <= allowed for f in receipt.findings)):
                unverified.add(req.key)
            continue
        findings = tuple(f for f in receipt.findings if f.mode == mode and set(f.objects) <= permitted)
        if receipt.verdict == "FAIL" and not findings:
            # A projected FAIL must still contain a real scoped finding;
            # a hidden-only observation is not a local empty failure.
            continue
        # Rule input and execution epoch are independent. Neither may close
        # an observation in a different lifecycle, even with the same ID.
        realm = _signature(req), req.runtime_epoch
        if realm not in feeds:
            feeds[realm] = ReceiptLog(snapshot.revision, (req.key,))
            offsets[realm] = {}
        observed = replace(receipt, findings=findings, rechecked=receipt.rechecked if
                           job.state == "DONE" and assessment.effective_verdict == "PASS" else ())
        offsets[realm][feeds[realm].record(observed)] = order

    expected = {}
    for realm, feed in feeds.items():
        for fid in feed._active:
            _, finding, sequence = feed._worst(fid)
            order = offsets[realm][sequence]
            job, receipt = sources[order]
            if assess_evidence(receipt, input_hash=job.request.input_hash).effective_verdict != "FAIL":
                continue
            key = job.request.key
            newest = current.get(key)
            # An old rule/epoch can still require attention, not certify a
            # current result. A newly registered replacement is not a receipt.
            canonical = reqs.get(key)
            live = (canonical is not None and newest is not None and newest.state in ("DONE", "REFERENCED")
                    and _signature(job.request) == _signature(canonical)
                    and finding_digest._same_context(job, newest))
            witness = _OpenFinding(finding_digest._origin(job, order), finding,
                                   "open" if live else "pending_recheck")
            previous = expected.get((key, fid))
            if previous is None or (finding.order(), -order) < (previous.finding.order(), -previous.origin.sequence):
                expected[key, fid] = witness
    return expected, tuple(dict(check_id=key[0], scope=key[1], reason="historical_basis_unverified")
                           for key in sorted(unverified))


def _origin_job(origin, queue, snapshot, generation, current):
    if type(origin) is not finding_digest.Origin or origin.check not in current:
        return None
    job = queue.get(origin.job_id)
    newest = current[origin.check]
    x, y = job.request, newest.request
    if (not _current(job, snapshot, generation) or origin.revision != snapshot.revision
            or origin.generation != generation or origin.state != job.state or x.key != origin.check
            or origin.roots != x.binding.roots
            or (x.binding, x.input_hash, x.runtime_epoch) != (y.binding, y.input_hash, y.runtime_epoch)):
        return None
    return job


def _observed(queue, snapshot, generation, items, current, expected, grants):
    issues, attention = {}, set()
    for item in items:
        if item.category == "design_failure":
            # Never consume a different scope's aggregate primary origin,
            # severity or notices. Verify each rendered origin against the
            # separately replayed, authorized open finding it claims to show.
            for origin in item.scope_origins:
                key = origin.check, item.finding_id
                witnessed = expected.get(key)
                if witnessed is not None and origin == witnessed.origin and item.objects == witnessed.finding.objects:
                    issues[key] = witnessed
        else:
            key = item.origin.check
            if (key in grants and key in current
                    and _origin_job(item.origin, queue, snapshot, generation, current) == current[key]):
                attention.add((key, item.category))
    return issues, attention


def _coverage(gap, receipt):
    if gap is None:
        return "COVERED"
    reason = gap["reason"]
    if reason == "waiting_for_inputs":
        return "WAITING_FOR_INPUTS"
    if reason in ("stale_receipt", "receipt_stale"):
        return "STALE_RECEIPT"
    if reason == "ambiguous_receipt":
        return "AMBIGUOUS_RECEIPT"
    if receipt is None:
        return "NO_CURRENT_RECEIPT"
    if reason == "receipt_fail":
        return "CONFIRMED_FAILURE"
    if receipt.execution == "ERROR":
        return "TOOL_ERROR"
    return "COVERAGE_INSUFFICIENT"


def _compare(full, reqs, receipts, issues, expected, attention, grants):
    required = []
    missing = [(key, "design_failure", fid) for key, fid in expected.keys() - issues.keys()]
    gaps = {(g["check_id"], g["scope"]): g for g in full["gaps"]}
    blockers = defaultdict(set)
    for issue in full["issues"]:
        if issue["blocking"]:
            blockers[issue["rule_id"], issue["object_id"], issue["fragment_id"]].add(issue["reason"])
    for activation in full["activations"]:
        key = activation["check_id"], activation["scope"]
        if key not in grants or not activation["hard"]:
            continue
        location = activation["rule_id"], activation["object_id"], activation["fragment_id"]
        stage_issues = tuple(sorted(blockers.get(location, ())))
        if activation["applicability"] == "NOT_APPLICABLE":
            if stage_issues:
                required.append(dict(check_id=key[0], scope=key[1], status="STAGE_ISSUE",
                                     stage_gap=None, stage_issues=stage_issues))
            continue
        gap, receipt = gaps.get(key), receipts.get(key)
        state = _coverage(gap, receipt)
        required.append(dict(check_id=key[0], scope=key[1], status=state, stage_issues=stage_issues,
                             stage_gap=None if gap is None else gap["reason"]))
        if receipt is None or state in ("WAITING_FOR_INPUTS", "STALE_RECEIPT", "AMBIGUOUS_RECEIPT"):
            continue
        result = assess_evidence(receipt, input_hash=reqs[key].input_hash)
        if state == "TOOL_ERROR" and (key, "execution_error") not in attention:
            missing.append((key, "execution_error", ""))
        elif (state == "COVERAGE_INSUFFICIENT" or (state == "CONFIRMED_FAILURE" and result.coverage != "COMPLETE")):
            if (key, "coverage_gap") not in attention:
                missing.append((key, "coverage_gap", ""))
    visible = [
        dict(check_id=key[0], scope=key[1], category="design_failure", finding_id=fid,
             objects=witness.finding.objects, severity=witness.finding.severity, state=witness.state)
        for (key, fid), witness in sorted(issues.items())
    ]
    for key, category in sorted(attention):
        if category not in ("execution_error", "coverage_gap"):
            continue
        receipt = receipts.get(key)
        if receipt is None:
            if category != "coverage_gap":
                continue
        else:
            assessment = assess_evidence(receipt, input_hash=reqs[key].input_hash)
            if assessment.validity == "STALE":
                continue
            if category == "execution_error" and receipt.execution != "ERROR":
                continue
            if category == "coverage_gap" and (receipt.execution == "ERROR" or
                    (assessment.coverage == "COMPLETE" and assessment.effective_verdict in ("PASS", "FAIL"))):
                continue
        visible.append(dict(check_id=key[0], scope=key[1], category=category))
    omissions = []
    for key, category, fid in sorted(missing):
        entry = dict(check_id=key[0], scope=key[1], category=category, finding_id=fid or None)
        witness = expected.get((key, fid))
        if witness is not None and witness.state == "pending_recheck":
            entry["state"] = witness.state
        omissions.append(entry)
    return dict(required=tuple(sorted(required, key=lambda r: (r["check_id"], r["scope"]))),
                visible=tuple(visible), display_omissions=tuple(omissions))


def audit(queue, view, catalog, *, authority, exceptions=(), page_size=20, prior_frames=()):
    """Compare one explicitly authorized domain; invoke separately per domain.

    The caller serializes queue access. Cursors and before/after capture reject
    observable drift, not a race restoring all captured state. No global gate,
    totals, cursor, job IDs or raw evidence text are disclosed. Latest
    receipt coverage and independently open design findings are separate.
    A still-open finding from the authorized snapshot and generation can be
    visible (or omitted) as pending recheck without a current matching job.
    Same-snapshot rule rollover needs a prior frame pinned by current
    authority, even when the current selector excludes that scope. This
    never adds a current obligation. Without that proof only an existing
    current scope may receive a scope-level diagnostic.
    This compares the engineering stage, not the separate live runtime gate.
    """
    if (type(queue) is not VerificationQueue or type(view) is not rules.View or type(authority) is not Authority
            or type(page_size) is not int or page_size < 1 or type(prior_frames) is not tuple):
        raise ValueError("需要真实队列、规则视图和当前只读授权")
    snapshot, generation = view.facts, authority.generation
    try:
        if ((snapshot.project_id, snapshot.snapshot_kind, snapshot.revision, view.mode,
             snapshot.fingerprint, view_fingerprint(view)) !=
                (authority.project_id, authority.domain, authority.revision, authority.mode,
                 authority.snapshot_sha256, authority.view_sha256)
                or queue.snapshot != snapshot or queue.generation != generation):
            return _result("UNKNOWN", "authority_binding_mismatch")
        if not authority.scopes:
            return _result("COMPARED", "no_authorized_scope")
        pre = rules.precheck(view, catalog, exceptions=exceptions)
        if pre["catalog_hash"] != authority.catalog_sha256:
            return _result("UNKNOWN", "catalog_binding_mismatch")
        # Reuse the digest's existing read-only access to actual queue
        # receipts. No receipt array from the request can attest another project.
        before = finding_digest._capture(queue)
        if before[-1]:
            return _result("UNKNOWN", "display_unavailable")
        admitted = {job.job_id: (job, receipt) for job, receipt in before[1]}
        reqs = _expected_requests(snapshot, generation, pre)
        current, receipts = _receipt_rows(snapshot, generation, reqs, before[2], admitted)
        full = rules.stage_full(view, catalog, exceptions=exceptions, receipts=tuple(receipts.values()))
        if full["catalog_hash"] != authority.catalog_sha256 or full["snapshot_hash"] != snapshot.fingerprint:
            return _result("UNKNOWN", "stage_binding_mismatch")
        objects = snapshot.index().keys()
        grants = {s.key: objects & set(s.objects) for s in authority.scopes}
        historical = _historical_requests(prior_frames, authority, snapshot, grants)
        expected, unverified_history = _expected_design(snapshot, generation, before, current, reqs, grants,
                                                        view.mode, historical)
        page_rows = _complete_pages(queue, snapshot, generation, page_size)
        if page_rows is None:
            return _result("UNKNOWN", "display_unavailable")
        issues, attention = _observed(queue, snapshot, generation, page_rows, current, expected, grants)
        report = _compare(full, reqs, receipts, issues, expected, attention, grants)
        if queue.snapshot != snapshot or queue.generation != generation or finding_digest._capture(queue) != before:
            return _result("UNKNOWN", "observation_changed")
    except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError):
        return _result("UNKNOWN", "comparison_unavailable")
    return _result("COMPARED", "observation_only", history_unverified=unverified_history, **report)
