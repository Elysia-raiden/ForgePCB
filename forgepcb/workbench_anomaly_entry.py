"""Direct user-facing read of a hosted anomaly result; never registers a grant."""

from .logical_direction_anomaly import VerifiedRecurrence
from .logical_direction_review import Review
from .workbench_anomaly import AnomalyPresentation, Subject, describe

_UNKNOWN = AnomalyPresentation("UNKNOWN", "anomaly_unverified", "read_again_with_authorized_current_sources")


def project(report, snapshot):
    if type(report) is not AnomalyPresentation or report.state != "VERIFIED":
        return _UNKNOWN
    cut = report.cut
    if (cut is None or type(cut.generation) is not int or report.result_locator is not None
            or report.historical_recheck is not None or report.read_only is not True
            or report.current_resolution != "UNVERIFIED" or report.processing_state != "UNVERIFIED"
            or any(flag is not False for flag in (report.authorizes_processing, report.authorizes_dispatch,
                                                   report.authorizes_adoption, report.authorizes_release))):
        return _UNKNOWN
    fields = ("project_id", "pin", "revision", "generation", "event_checkpoint")
    if any(getattr(cut, name) != snapshot[name] for name in fields):
        return _UNKNOWN
    advice, count = report.advice, report.recurrence
    if (type(report.subject) is not Subject or type(count) is not VerifiedRecurrence
            or type(count.verified_occurrences) is not int or type(count.threshold) is not int
            or count.threshold < 2 or count.verified_occurrences < count.threshold
            or type(advice) is not Review or advice.cut != cut or advice.state not in ("RECONSIDER", "RETAIN")
            or not advice.round_id or not advice.causes
            or any(cause.kinds != ("ANOMALY",) for cause in advice.causes)
            or any(flag is not False for flag in (advice.authorizes_dispatch, advice.authorizes_adoption,
                                                   advice.authorizes_release))):
        return _UNKNOWN
    return report


def render(report):
    return describe(report)


def direct(service, snapshot, *, reader=None):
    if not callable(reader):
        return _UNKNOWN
    try:
        return project(reader(service, expected_pin=snapshot["pin"]), snapshot)
    except Exception:
        # Host failures are neither advice nor a basis for disclosing history.
        return _UNKNOWN


def command(args, *, authorize=None):
    from .configuration_service import ConfigurationService
    from .workbench_anomaly import hosted_anomaly_reader

    report = _UNKNOWN
    if callable(authorize):
        try:
            service = ConfigurationService._locate(args.db, args.origin)
            snapshot = service.show(expected_pin=args.pin)
            report = direct(service, snapshot, reader=hosted_anomaly_reader(authorize=authorize))
        except Exception:
            # Unreadable source or unavailable host never discloses a partial report.
            pass
    shown = {"status": report.state, "reason": report.reason, "text": render(report),
             "current_resolution": "UNVERIFIED", "processing_state": "UNVERIFIED", "read_only": True}
    if report.state == "VERIFIED":
        from dataclasses import asdict

        shown.update(cut=asdict(report.cut), subject=asdict(report.subject),
                     recurrence=asdict(report.recurrence), next_action=report.next_action)
    return shown
