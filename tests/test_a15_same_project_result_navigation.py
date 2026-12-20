"""Two genuinely accepted older jobs, one real current seal and paired advice."""

from collections.abc import Callable
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb import boundary, configuration_compare as compare, logical_continuation as p04
from forgepcb import logical_direction_anomaly as anomaly, logical_direction_review as p05
from forgepcb import workbench_anomaly as presentation, workbench_result_navigation as navigation, workbench_si3
from forgepcb.boundary_questions import ActionRequest
from forgepcb.circuit_current_receipts import VerifierClock
from forgepcb.circuit_finding_issuer import read_issued_history
from forgepcb.configuration_service import ConfigurationService, ConfigurationSnapshot
from forgepcb.logical_si3_results import Access, CheckScope, Cut, FullCheckInputs
from forgepcb.project import canonical, digest
from forgepcb.resource_conflicts import PortLock
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode

from a07_product_replay_fixture import A07Replay, PLAN, RC, scope, source, wire


_PORTS = ("port/console", "port/debug", "port/sensor")
_CLOCK = "synthetic-independent-navigation-clock"
_LEGACY_SCOPE = ("revision", "confirmation_event", "configuration_sha256", "library", "locks")


def _confirm(test, f, earlier, draft):
    with f.read() as workspace:
        task = workspace.recover(expected=earlier["pin"])["task"]
    old, original = next(row for row in task.sources if row[0].reference == PLAN)
    plan = json.loads(original)
    for field in _LEGACY_SCOPE:
        del plan[field]
    plan["generation"] = task.generation + 2
    registered = source(PLAN, canonical(plan), "a15-navigation-current-plan")
    package = replace(task, generation=task.generation + 1,
                      sources=tuple(registered if item[0] == old else item for item in task.sources))
    authored = wire(f.authored / "navigation-registration.json", encode(package))
    test.assertEqual(f.cli("config", "replace-task", "--pin", earlier["pin"], "--task", authored),
                     {"state": "REBOUND"})
    parent = f.cli("config", "show")
    service = ConfigurationService.open(f.db, f.origin_file, expected_pin=parent["pin"])
    trial = service.preview(draft, expected_pin=parent["pin"])
    test.assertTrue(trial["can_confirm"], trial)
    committed = service.confirm(draft, expected_pin=parent["pin"], preview_digest=trial["preview_digest"],
                                actor="synthetic-configuration-owner", operation_id="a15-navigation-confirm")
    test.assertEqual(committed["state"], "COMMITTED")
    current = service.show()
    test.assertEqual(current["configuration_status"], "CONFIRMED_CURRENT")
    return current, package, parent["revision"]


def _basis(f, current, task, parent_revision, objective, draft, alternative):
    base, rev = draft["requirements"], current["revision"]
    library = json.loads(dict(task.sources)[Source(**draft["library"])])
    original = library["source"]
    upstream = Source(original["url"], original["revision"], original["sha256"])
    locks = (PortLock("console", "USART2", digest(base), f.policy, "/locks/console"),
             PortLock("debug", "SWD", digest(base), Source("forgepcb.configuration-lock-intent", parent_revision,
                                                          digest(draft)), "/locks/debug"))
    actions = tuple(ActionRequest("review-sensor-" + mode, boundary.ReviewInterface(
        boundary.ActionScope(f.project, rev, mode), "sensor")) for mode in ("reset", "run"))
    alternative_locks = tuple(replace(lock, requirements_sha256=digest(alternative)) for lock in locks)
    comparison = compare.ComparisonAuthority(f.project, rev, digest(library), upstream, base, digest(base),
        locks, actions, (compare.CaseEvidence(digest(alternative), alternative_locks),))
    protected = boundary.Fact("protection", "exposure:sensor", "internal", "confirmed", "synthetic-boundary",
                              "synthetic-owner", ("reset", "run"), "interface-selection", "before-advice")
    return p05.Basis(current["pin"], current["generation"], objective, comparison,
                     boundary.Boundary(f.project, rev, (protected,)),
                     compare.Candidate("independently-regulated-alternative", "MODEL", alternative))


@dataclass(frozen=True)
class NavigationScene:
    fixture: A07Replay
    service: ConfigurationService
    current: ConfigurationSnapshot
    results_authorize: Callable
    navigation_authorize: Callable
    locators: frozenset[presentation.ResultLocator]
    navigation_reads: list[presentation.ResultLocator]
    read_direct: Callable
    snapshot: Callable


def prepare_navigation_scene(test: TestCase, directory: Path) -> NavigationScene:
    """Author and seal one real synthetic scene before either GUI or typed reads."""
    f = A07Replay(test, Path(directory))
    previous = f.boot()
    case = f.cases[0]
    draft = json.loads((f.authored / "ready.json").read_bytes())
    draft["requirements"]["ports"]["console"]["instances"] = ["USART2"]
    draft["locks"] = {"debug": "SWD"}
    alternative = deepcopy(draft["requirements"])
    alternative["ports"]["sensor"]["instances"] = ["I2C2"]
    objective = source(p05.OBJECTIVE_REFERENCE, canonical(dict(format=p05.OBJECTIVE_FORMAT,
        goal_id="configuration", port="sensor", pads=["1", "20"], alternative_sha256=digest(alternative))),
        "a15-objective-before-both-originals")
    f.task = replace(f.task, sources=(*f.task.sources, objective))

    original, *_ = f.original["complete_phases"]
    old_jobs = set()
    for phase in (original, original | dict(label="navigation-second-failure", ohm=101)):
        previous, files = f.approve(previous, phase, retain_configuration=True)
        f.open(previous)
        f.issue_timing(previous, files, "PASS")
        for name in f.cases:
            result = f.run(previous, name, "FAIL")
            if name == case:
                old_jobs.add(result["job_id"])
        f.publish(previous)
        f.seal(previous)
    test.assertEqual(len(old_jobs), 2)

    current, task, parent_revision = _confirm(test, f, previous, draft)
    issued = f.publish(current)
    f.open(current)
    seal = f.seal(current)
    timing = f._time()
    wire(f.timing_file, dict(authority=asdict(timing.authority) | {"store_path": str(timing.authority.store_path)},
                             head=asdict(timing.head), as_of=timing.as_of))
    pin = current["pin"]
    service = ConfigurationService.open(f.db, f.origin_file, expected_pin=pin)
    cut = Cut(f.origin, f.project, pin, current["revision"], current["generation"], "run",
              current["event_checkpoint"])
    selector = CheckScope(RC, scope(case), "run")
    inputs = FullCheckInputs(f.locals[case], f.ledger_file, f.artifacts, f.rc_control, f.replicas,
        frontier_store=f.frontier_store, frontier_owner=f.owner_file, frontier_seal=f.retained_seal_file(seal),
        frontier_timing_input=f.timing_file)
    archive = anomaly.ArchiveAccess(issued["trusted_cut"], f.rc_control, f.ledger_file, f.ledger.budget,
                                   f.artifacts, f.replicas)
    object_id = "case/test/" + case

    def access(ws):
        return p04.Access(ws, f.project, pin, ("configuration",), (*_PORTS, object_id))

    with f.read() as ws:
        proof = read_issued_history(ws, f.ledger, f.artifacts, f.replicas, control_path=f.rc_control,
            expected_origin=f.origin, expected_pin=pin, include_cut=True, include_recheck_proof=True)
        disclosure = p04._scope(access(ws), f.origin)
    test.assertEqual(proof["trusted_cut"], archive.cut)
    failures = [row for row in proof["_review_rc_failures"] if row.original.scope == selector.scope]
    test.assertEqual({row.original.job_id for row in failures}, old_jobs)
    original = failures[0].original
    target = {key: getattr(original, key) for key in (
        "domain", "mode", "check_id", "checker_version", "scope", "rule_id", "object_id", "roots")}
    target["finding_id"] = failures[0].finding_id
    policy = source(anomaly.POLICY_REFERENCE, canonical(dict(format=anomaly.POLICY_FORMAT,
        origin=f.origin, project_id=f.project, disclosure_sha256=disclosure, objective_source=asdict(objective[0]),
        target=target, threshold=2, clock_domain=_CLOCK, valid_from=10, expires_at=30)), "a15-navigation-policy")
    basis = _basis(f, current, task, parent_revision, objective[0], draft, alternative)
    original_locators = {presentation.ResultLocator(row.original.check_id, row.original.scope, row.original.mode,
        row.original.object_id, row.finding_id, row.original.job_id) for row in failures}
    requests = []

    def result_grant(ws):
        return Access(ws, f.db, cut, inputs, (selector,), show_overall=True)

    def advice(ws, tick=11):
        return anomaly.AnomalyAccess(access(ws), basis, *policy, VerifierClock(_CLOCK, tick), archive)

    def paired(ws, locator, *, result=True, direction=True, tick=11):
        requests.append(locator)
        if locator not in original_locators or ws.origin != f.origin:
            return None
        return presentation.PresentationAccess(advice(ws, tick) if direction else None,
            presentation.ResultLocatorAccess(ws, locator, archive) if result else None)

    def stable():
        return (f.ledger.audit(), f.controller.notices(),
                {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in f.root.rglob("*") if p.is_file()})

    def direct():
        return presentation.read_anomaly_presentation(service, expected_pin=pin,
            authorize=lambda ws: presentation.PresentationAccess(advice(ws)))

    return NavigationScene(f, service, current, result_grant, paired, frozenset(original_locators),
                           requests, direct, stable)


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "independently pinned ngspice required to author the earlier synthetic receipts")
class A15SameProjectNavigationTests(TestCase):
    def _assert_unknown(self, report):
        self.assertEqual((report.state, report.result_locator, report.cut, report.subject, report.advice,
                          report.recurrence, report.historical_recheck), ("UNKNOWN", None, None, None, None, None, None))
        self.assertEqual((report.current_resolution, report.processing_state), ("UNVERIFIED", "UNVERIFIED"))

    def test_choose_each_actual_original_after_cold_reopen_without_new_execution(self):
        with TemporaryDirectory() as directory:
            scene = prepare_navigation_scene(self, Path(directory))
            service, current = scene.service, scene.current
            result_grant, paired = scene.results_authorize, scene.navigation_authorize
            requests = scene.navigation_reads
            before = scene.snapshot()
            result_view = workbench_si3.read_exact(service, current, authorize=result_grant)
            self.assertEqual((result_view.state, result_view.history.state, result_view.current.state,
                              result_view.review.state), ("CURRENT_VIEW", "HOLD", "HOLD", "HOLD"))
            choices = navigation.choices_for_navigation(result_view)
            self.assertEqual({choice.locator for choice in choices}, scene.locators)
            self.assertEqual(len(choices), 2)
            self.assertEqual(requests, [])  # Reading and presenting choices do not read advice.

            initial_advice = scene.read_direct()
            self.assertEqual((initial_advice.state, initial_advice.advice.state, initial_advice.recurrence,
                              initial_advice.result_locator), ("VERIFIED", "RECONSIDER", anomaly.VerifiedRecurrence(2, 2), None))
            self._assert_unknown(navigation.read_navigation(service, current, choices[0],
                                 results_authorize=None, navigation_authorize=paired))
            self.assertEqual(requests, [])
            self._assert_unknown(navigation.read_navigation(service, current, choices[0],
                                 results_authorize=lambda _workspace: None, navigation_authorize=paired))
            self.assertEqual(requests, [])
            for choice in choices:
                start = len(requests)
                report = navigation.read_navigation(service, current, choice,
                                                    results_authorize=result_grant, navigation_authorize=paired)
                self.assertEqual((report.state, report.result_locator, report.advice, report.recurrence),
                                 ("VERIFIED", choice.locator, initial_advice.advice, initial_advice.recurrence))
                self.assertEqual((report.current_resolution, report.processing_state), ("UNVERIFIED", "UNVERIFIED"))
                self.assertEqual(set(requests[start:]), {choice.locator})
                self.assertFalse(report.authorizes_processing or report.authorizes_dispatch
                                 or report.authorizes_adoption or report.authorizes_release)
            for grant in (lambda ws, loc: paired(ws, loc, result=False),
                          lambda ws, loc: paired(ws, loc, direction=False),
                          lambda ws, loc: paired(ws, loc, tick=30)):
                self._assert_unknown(navigation.read_navigation(service, current, choices[0],
                                     results_authorize=result_grant, navigation_authorize=grant))
            self.assertEqual(scene.read_direct(), initial_advice)
            self.assertEqual(scene.snapshot(), before)
