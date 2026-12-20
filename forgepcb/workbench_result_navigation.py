"""Explicit, read-only navigation from an observed SI3 row to paired advice.

A choice selects a displayed original. It is neither a result nor permission
to read, dispatch, process, or reuse it after the current cut changes.
"""
from collections import Counter
from dataclasses import dataclass
import sqlite3

from . import workbench_anomaly as anomaly, workbench_si3
from .configuration_service import ConfigurationService
from .logical_continuation import Cut as ContinuationCut
from .logical_si3_results import CheckScope, Cut, HistoricalFinding, ResultsView, _id, _sha


_FIELDS = ("project_id", "pin", "revision", "generation", "event_checkpoint")


@dataclass(frozen=True)
class NavigationChoice:
    cut: Cut
    row: HistoricalFinding

    @property
    def target(self):
        return self.row.target

    @property
    def locator(self):
        row, target = self.row, self.target
        return anomaly.ResultLocator(target.check_id, target.scope, target.mode, row.object_id,
                                     row.finding_id, row.source_job_id)


def _valid(choice):
    if type(choice) is not NavigationChoice or type(choice.cut) is not Cut or type(choice.row) is not HistoricalFinding:
        return False
    cut, row = choice.cut, choice.row
    return (all(_sha(value) for value in (cut.origin, cut.pin, cut.event_checkpoint, row.origin_pin,
                                          row.finding_id, row.source_job_id))
            and all(type(value) is str and value.strip() for value in (cut.project_id, cut.revision))
            and type(cut.generation) is int and type(row.origin_generation) is int
            and 0 < row.origin_generation <= cut.generation and type(row.target) is CheckScope
            and cut.mode == row.target.mode and _id(row.object_id) and anomaly._selector(choice.locator))


def choices_for_navigation(view) -> tuple[NavigationChoice, ...]:
    """Pure display projection: only unique original-job rows already read."""
    if (type(view) is not ResultsView or view.state != "CURRENT_VIEW" or view.read_only is not True
            or type(view.historical_failures) is not tuple
            or any(getattr(view, flag) is not False for flag in (
                "authorizes_dispatch", "authorizes_hardware", "authorizes_freeze", "authorizes_release"))):
        return ()
    eligible = tuple(choice for row in view.historical_failures
                     if _valid(choice := NavigationChoice(view.cut, row)))
    counts = Counter(choice.locator for choice in eligible)
    return tuple(choice for choice in eligible if counts[choice.locator] == 1)


def label_for_navigation(choice) -> str:
    if not _valid(choice):
        return "所选原失败未核"
    locator = choice.locator
    return (f"{locator.check_id} / {locator.scope} / {locator.mode} · {locator.object_id}"
            f" · 原作业 {locator.source_job_id[:16]}")


def read_navigation(service, snapshot, choice, *, results_authorize=None,
                    navigation_authorize=None) -> anomaly.AnomalyPresentation:
    """Freshly reread the selected result, then ask the existing paired host."""
    if (type(service) is not ConfigurationService or type(snapshot) is not dict or not _valid(choice)
            or not callable(results_authorize) or not callable(navigation_authorize)):
        return anomaly._UNKNOWN
    cut, locator = choice.cut, choice.locator
    try:
        if (service.workspace_origin != cut.origin or type(snapshot.get("generation")) is not int
                or any(snapshot.get(field) != getattr(cut, field) for field in _FIELDS)):
            return anomaly._UNKNOWN
        confirmed = workbench_si3.read_exact(service, snapshot, authorize=results_authorize, target=choice.target)
        if choice not in choices_for_navigation(confirmed):
            return anomaly._UNKNOWN
        report = anomaly.read_anomaly_presentation(
            service, expected_pin=cut.pin, locator=locator,
            authorize=lambda workspace: navigation_authorize(workspace, locator))
        if (type(report) is not anomaly.AnomalyPresentation or report.state != "VERIFIED"
                or report.result_locator != locator or type(report.cut) is not ContinuationCut
                or any(getattr(report.cut, field) != getattr(cut, field) for field in _FIELDS)
                or report.subject != anomaly.Subject(locator.check_id, locator.scope, locator.mode,
                                                       locator.object_id, locator.finding_id)):
            return anomaly._UNKNOWN
        return report
    except (OSError, sqlite3.Error, TypeError, ValueError, AttributeError, KeyError, RecursionError):
        return anomaly._UNKNOWN
