"""Trusted, read-only presentation and exact result-to-advice navigation."""
from dataclasses import dataclass

from . import logical_direction_anomaly as native
from . import logical_continuation as p04, logical_direction_review as p05
from .circuit_finding_history import ReviewClosure, ReviewFailure, ReviewOriginal
from .circuit_finding_issuer import read_issued_history
from .circuit_session import _open_ledger
from .configuration_service import ConfigurationService, _anchor
from .transactions import Workspace


@dataclass(frozen=True)
class ResultLocator:
    """A selector from a result row, not a grant and not an assertion of failure."""

    check_id: str
    scope: str
    mode: str
    object_id: str
    finding_id: str
    source_job_id: str


@dataclass(frozen=True, repr=False)
class ResultLocatorAccess:
    """Independent host permission to locate this one exact result original."""

    workspace: Workspace
    locator: ResultLocator
    archive: native.ArchiveAccess


@dataclass(frozen=True, repr=False)
class PresentationAccess:
    """A live host observation of two separate permissions, not UI input."""

    direction: native.AnomalyAccess | None
    result: ResultLocatorAccess | None = None


@dataclass(frozen=True)
class Subject:
    check_id: str
    scope: str
    mode: str
    object_id: str
    finding_id: str


@dataclass(frozen=True)
class HistoricRecheck:
    job_id: str
    repair_event_id: str


@dataclass(frozen=True)
class AnomalyPresentation:
    state: str
    reason: str
    next_action: str
    cut: p04.Cut | None = None
    subject: Subject | None = None
    recurrence: native.VerifiedRecurrence | None = None
    advice: p05.Review | None = None
    result_locator: ResultLocator | None = None
    historical_recheck: HistoricRecheck | None = None
    current_resolution: str = "UNVERIFIED"
    processing_state: str = "UNVERIFIED"
    read_only: bool = True
    authorizes_processing: bool = False
    authorizes_dispatch: bool = False
    authorizes_adoption: bool = False
    authorizes_release: bool = False


_UNKNOWN = AnomalyPresentation("UNKNOWN", "anomaly_unverified", "read_again_with_authorized_current_sources")


def _selector(locator):
    return (type(locator) is ResultLocator
            and all(p04._name(getattr(locator, key)) for key in ("check_id", "scope", "mode", "object_id"))
            and p05._sha(locator.finding_id) and p05._sha(locator.source_job_id))


def _subject(value):
    keys = ("check_id", "scope", "mode", "object_id", "finding_id")
    return Subject(*(value[key] if type(value) is dict else getattr(value, key) for key in keys))


def _exact_result(service, workspace, result, locator, archive, target):
    if (type(result) is not ResultLocatorAccess or result.workspace is not workspace or result.locator != locator
            or type(result.archive) is not native.ArchiveAccess or result.archive != archive):
        return None
    before = native._files(service, archive)
    cut = result.archive.cut
    ledger, _ = _open_ledger(archive.ledger, archive.budget, write=False, create=False, allow_missing=False)
    report = read_issued_history(workspace, ledger, archive.artifacts, archive.indexes, control_path=archive.control,
                                 expected_origin=cut.origin, expected_pin=cut.workspace_pin,
                                 include_cut=True, include_recheck_proof=True)
    failures, closures = report.get("_review_rc_failures"), report.get("_review_rc_closures")
    if (report["state"] != "VERIFIED_HISTORY" or report.get("trusted_cut") != cut
            or type(failures) is not tuple or type(closures) is not tuple
            or before != native._files(service, archive) or _anchor(service.origin_path) != workspace.origin):
        return None

    rows = []
    for row in failures:
        if type(row) is not ReviewFailure or type(row.original) is not ReviewOriginal:
            return None
        original = row.original
        if (original.job_id, original.check_id, original.scope, original.mode, original.object_id, row.finding_id) == (
                locator.source_job_id, locator.check_id, locator.scope, locator.mode, locator.object_id, locator.finding_id):
            rows.append(row)
    if len(rows) != 1 or rows[0].original.coverage != "COMPLETE":
        return None
    # A rule may legitimately change required inputs without changing its
    # displayed scope. The selected job must belong to the *same* complete
    # recurrence target, not just share its abbreviated result locator.
    selected = rows[0].original
    if any(getattr(selected, key) != (tuple(target[key]) if key == "roots" else target[key])
           for key in native._TARGET):
        return None
    linked = []
    for row in closures:
        if type(row) is not ReviewClosure:
            return None
        if row.failure == rows[0]:
            if type(row.recheck) is not ReviewOriginal or not p05._sha(row.recheck.job_id) or not p05._sha(row.repair_event_id):
                return None
            linked.append(HistoricRecheck(row.recheck.job_id, row.repair_event_id))
    if len(linked) > 1:
        return None
    return before, rows[0], linked[0] if linked else None


def read_anomaly_presentation(service: ConfigurationService, *, expected_pin,
                              authorize=None, locator=None) -> AnomalyPresentation:
    """Read an explicit host lane; do not turn a result or a selector into consent.

    The trusted callback supplies freshly observed paired permissions on the
    actual read handle. Direction permission is sufficient for a direct view.
    A selected result additionally needs its own exact live locator grant and
    proof of the original at the very same issued cut. If that proof is
    consulted, resample both permissions after the proof read. These are
    observations, not a lock across the registry, Workspace and issuer.
    The native reader and paired observation check time within the current
    request; the independent host owns continuity across requests.
    """
    if (type(service) is not ConfigurationService or not p05._sha(expected_pin)
            or not callable(authorize) or (locator is not None and not _selector(locator))):
        return _UNKNOWN
    observed = None
    refused = False

    def read_grant(workspace):
        value = authorize(workspace)
        if type(value) is not PresentationAccess or type(value.direction) is not native.AnomalyAccess:
            raise ValueError("no independent advisory grant")
        grant = value.direction
        if grant.continuation.expected_pin != expected_pin:
            raise ValueError("different live pin")
        policy, _, identity = native._capture(workspace, grant)
        return value, policy["target"], identity

    def authorize_native(workspace):
        nonlocal observed, refused
        if refused:
            return None
        try:
            value, target, identity = read_grant(workspace)
            subject, proof = _subject(target), None
            if locator is not None:
                if _subject(locator) != subject:
                    raise ValueError("result selector and advisory subject differ")
                proof = _exact_result(service, workspace, value.result, locator, value.direction.archive, target)
                if proof is None:
                    raise ValueError("independent result locator unavailable")
                # Never accept a permission sampled before reading the result
                # archive as the host's latest paired authorization.
                ending, latest_target, latest_id = read_grant(workspace)
                if (ending.result != value.result or latest_target != target or latest_id != identity
                        or ending.direction.clock.tick < value.direction.clock.tick):
                    raise ValueError("paired authorization moved")
                value = ending
            witness = (subject, identity, proof)
            if observed is not None and observed != witness:
                raise ValueError("anomaly or exact result proof moved")
            observed = witness
            return value.direction
        except Exception:
            refused = True
            return None

    native_view = native.read_anomaly(service, authorize=authorize_native)
    if (refused or observed is None or type(native_view) is not native.AnomalyFollowup
            or native_view.state != "CURRENT" or type(native_view.recurrence) is not native.VerifiedRecurrence
            or type(native_view.review) is not p05.Review or type(native_view.review.cut) is not p04.Cut
            or native_view.review.cut.pin != expected_pin or native_view.review.state not in ("RECONSIDER", "RETAIN")
            or any(c.kinds != ("ANOMALY",) for c in native_view.review.causes) or not native_view.review.causes
            or native_view.review.authorizes_dispatch or native_view.review.authorizes_adoption
            or native_view.review.authorizes_release):
        return _UNKNOWN
    subject, _, proof = observed
    return AnomalyPresentation("VERIFIED", "verified_accepted_recurrence", "inspect_current_result_separately",
        native_view.review.cut, subject, native_view.recurrence, native_view.review, locator,
        None if proof is None else proof[2])


def hosted_anomaly_reader(*, authorize):
    """Inject an independent trusted host; do not register an argv permission."""
    if not callable(authorize):
        raise TypeError("anomaly presentation requires an independent host callback")

    def read(service, *, expected_pin, locator=None):
        return read_anomaly_presentation(service, expected_pin=expected_pin, authorize=authorize, locator=locator)

    return read


def describe(report):
    """Small first-screen text; unknown is non-disclosing and never '0 次'."""
    if (type(report) is not AnomalyPresentation or report.state != "VERIFIED"
            or type(report.subject) is not Subject or type(report.recurrence) is not native.VerifiedRecurrence
            or type(report.advice) is not p05.Review or report.advice.state not in ("RECONSIDER", "RETAIN")):
        return "异常复核：未核。请由可信宿主重读当前授权与依据。"
    subject, count = report.subject, report.recurrence
    direction = "建议重新比较" if report.advice.state == "RECONSIDER" else "建议保留现状"
    reason = {
        "alternative_meets_registered_pad_objective": "备选达到已登记的目标",
        "alternative_blocked": "备选受保护边界阻断",
        "no_verified_improvement": "没有核得改善",
    }.get(report.advice.reason)
    if reason:
        direction += "：" + reason
    lines = ["异常复核：已核验的历史反复失败", f"对象 {subject.object_id} · {subject.check_id} · {subject.scope} · 工况 {subject.mode}",
             f"历史核验 {count.verified_occurrences} 次，达到登记阈值 {count.threshold} 次。", direction]
    if report.historical_recheck is not None:
        lines.append("所选历史失败已有独立核验的复验闭合。")
    lines += ["当前问题是否未解决：未核，不能从历史次数推断。", "下一步：单独核对本版当前结果。只读，不授权处理、执行或发布。"]
    return "\n".join(lines)
