"""One real synthetic cut; independent REQUESTED, PERIODIC and MILESTONE reads."""
from contextlib import closing
from dataclasses import asdict, replace
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from unittest import TestCase

from a08_si5l_fixture import ROOT, cli_env
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Binding, Consumption, Delivery, LedgerRef, provision
from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess
from forgepcb.logical_direction_review import Cause
from forgepcb.logical_periodic_consumption import (
    PeriodicBinding, PeriodicConsumption, PeriodicDelivery, PeriodicLedgerRef,
)
from forgepcb.project import digest
from forgepcb.workbench_decisions import hosted_trigger_direction_reader
from test_a10_logical_direction_followup import retained_fixture_authorize
from test_a11_logical_direction_triggers import recovered_issuer
from test_a12_periodic_consumption import PeriodicFixture


REQUEST_ID = "a13-ordinary-current-request"


def _ref(kind, row):
    return kind(**(row | {"path": Path(row["path"]), "workspace_files": tuple(map(tuple, row["workspace_files"]))}))


def _retained_ref(ref):
    return asdict(ref) | {"path": str(ref.path)}


def _open_hosts(db, originals, retained, *, request_is_current):
    common = {name: retained[name] for name in ("project_id", "pin", "basis", "targets")}
    empty = dict(common, requested=[], periodic=None, milestone=False, causes=[])
    request_input = dict(empty, requested=[retained["request"]])
    periodic_input = dict(empty, periodic=retained["periodic"]["policy"])
    milestone_input = dict(empty, causes=[retained["milestone"]["cause"]])

    def request_authorize(store):
        if request_is_current():
            return recovered_issuer(store, request_input)
        return None

    periodic_ref = _ref(PeriodicLedgerRef, retained["periodic"]["ref"])
    b = retained["periodic"]["binding"]
    periodic_binding = PeriodicBinding(Binding(**b["project"]), b["subject_id"], b["lineage_id"], b["mode"])
    issuer = MatterAuthority(periodic_ref.ledger_id, periodic_binding.subject_id, periodic_binding.lineage_id)

    def periodic_authorize(store):
        raw = recovered_issuer(store, periodic_input)
        return PeriodicAccess(issuer, raw.continuation, raw.basis, raw.periodic, db)

    def periodic_permits(intent):
        return (intent.binding == periodic_binding and intent.action in ("READ", "HANDLE"))

    periodic = PeriodicConsumption(
        periodic_ref, binding=periodic_binding, originals=originals,
        authorize=periodic_authorize, permits=periodic_permits,
        deliver=lambda store, ask: PeriodicDelivery(ask, periodic_authorize(store), periodic_permits(ask.intent)))

    milestone_ref = _ref(LedgerRef, retained["milestone"]["ref"])
    milestone_binding = Binding(**retained["milestone"]["binding"])

    def milestone_direction(store):
        raw = retained_fixture_authorize(store, milestone_input)
        return replace(raw, continuation=replace(raw.continuation, targets=tuple(common["targets"])))

    def milestone_permits(intent):
        return (intent.binding == milestone_binding and intent.action in ("READ", "DEFER"))

    milestone = Consumption(
        milestone_ref, binding=milestone_binding, originals=originals,
        direction_authorize=milestone_direction, permits=milestone_permits,
        deliver=lambda store, ask: Delivery(ask, milestone_direction(store), milestone_permits(ask.intent)))
    return hosted_trigger_direction_reader(authorize=request_authorize), periodic, milestone


class SameCutReasonFixture:
    """Synthetic-only fixture with separate hosts and optional retained request consent."""

    def __init__(self, test):
        sample = PeriodicFixture()
        sample.setUp()
        test.addCleanup(sample.doCleanups)
        self.ws = ws = sample.ws
        self.db, self.origin = ws.db.resolve(), ws.origin.resolve()
        self.originals = sample.originals
        policy = sample.policy()
        # The same real confirmation completes a one-event PERIODIC window
        # and supplies the ordinary current configuration MILESTONE.
        sample.advance("a13-effective-check-commit", **{"circuit.early_sim": "AUTO"})
        self.head = sample.f.current
        self.scope_sha256 = sample.binding.project.scope_sha256
        self.service = ConfigurationService.open(self.db, self.origin, expected_pin=self.head["pin"])
        self.baseline = ws.snapshot()
        self.milestone_event = self.head["events"][-1]
        self.milestone_cause = Cause("MILESTONE", "commit/" + self.milestone_event["event_id"],
                                     digest(self.milestone_event), self.head["pin"])
        # Independently author a normal REQUESTED original for this exact
        # already-current cut, before reading any of the three reviews.
        request = sample.f.request(REQUEST_ID)
        self.request_source = request.source
        periodic = sample.enroll()
        milestone_binding = replace(sample.binding.project, authority_id="a13-synthetic-milestone")
        milestone = provision(sample.path.with_name("milestone.sqlite"), service=self.service,
                              binding=milestone_binding, originals=self.originals)
        self.paths = (periodic.path, milestone.path)
        self.retained = ws.write("a13-independent-current-host-inputs", dict(
            project_id=self.head["project_id"], pin=self.head["pin"], basis=asdict(sample.f.basis),
            targets=sample.f.targets, request=asdict(request),
            periodic=dict(policy=asdict(policy), binding=asdict(sample.binding), ref=_retained_ref(periodic)),
            milestone=dict(cause=asdict(self.milestone_cause), binding=asdict(milestone_binding),
                           ref=_retained_ref(milestone))))

    def open_hosts(self, *, request_is_current=lambda: True):
        """Return (published request reader, periodic controller, milestone controller)."""
        return _open_hosts(self.db, self.originals, json.loads(self.retained.read_bytes()),
                           request_is_current=request_is_current)

    def adjuncts(self):
        return tuple(self.ws._file_identity(path) for path in self.paths)


def _cold(db, origin, bundle, budget, retained, enabled):
    material = json.loads(retained.read_bytes())
    service = ConfigurationService.open(db, origin, expected_pin=material["pin"])
    request, periodic, milestone = _open_hosts(db, (bundle, budget), material, request_is_current=lambda: enabled)
    return _reports(request(service), periodic.read(service), milestone.read(service))


def _reports(request, periodic, milestone):
    # The three reviews deliberately retain separate cause and round identity.
    # This is just a test report, not a result handed back to a host as authority.
    return {"requested": asdict(request), "periodic": asdict(periodic), "milestone": asdict(milestone)}


class A13SameCutDirectionReasons(TestCase):
    def test_three_current_reasons_cold_and_request_withdrawal_do_not_cross_process(self):
        f = SameCutReasonFixture(self)
        enabled = True
        read_request, periodic, milestone = f.open_hosts(request_is_current=lambda: enabled)
        self.assertFalse(f.paths[0].samefile(f.paths[1]))
        initial = f.adjuncts()
        req = read_request(f.service)
        per, mile = periodic.read(f.service), milestone.read(f.service)
        self.assertEqual((req.state, req.consumption_state, per.state, per.item.state, mile.state),
                         ("CURRENT", "UNVERIFIED_NO_CONSUMER_LEDGER", "CURRENT", "PENDING", "PENDING"))
        self.assertEqual((req.periodic, req.progress_cut), (None, None))
        self.assertEqual((per.coverage.state, per.coverage.completed_windows, per.progress.effective_commits),
                         ("COMPLETE", 1, 1))
        self.assertEqual((per.item.ticket.version, mile.ticket.version), (0, 0))
        self.assertEqual(f.adjuncts(), initial)

        per_recorded = periodic.act(f.service, expected=per.item.ticket, action="HANDLE",
                                    operation_id="a13-periodic-handled")
        midway = f.adjuncts()
        self.assertNotEqual(midway[0], initial[0])
        self.assertEqual(midway[1], initial[1])
        mile_recorded = milestone.act(f.service, expected=mile.ticket, action="DEFER",
                                      operation_id="a13-milestone-deferred")
        marked = f.adjuncts()
        self.assertEqual(marked[0], midway[0])
        self.assertNotEqual(marked[1], midway[1])
        self.assertEqual((per_recorded.state, per_recorded.receipt.state, per_recorded.receipt.reason,
                          per_recorded.receipt.version),
                         ("RECORDED", "HANDLED", "explicit_handling_not_resolution", 1))
        self.assertEqual((mile_recorded.state, mile_recorded.receipt.state, mile_recorded.receipt.reason,
                          mile_recorded.receipt.version),
                         ("RECORDED", "DEFERRED", "defer_until_reconsidered", 1))

        per, mile = periodic.read(f.service), milestone.read(f.service)
        self.assertEqual((per.state, per.item.state, per.item.ticket.version, mile.state, mile.ticket.version),
                         ("CURRENT", "HANDLED", 1, "DEFERRED", 1))
        self.assertNotEqual(per.item.ticket.ledger_id, mile.ticket.ledger_id)
        self.assert_same_cut_and_distinct_facts(f, req, per, mile)
        self.assertEqual(read_request(f.service), req)
        self.cold(f, enabled, _reports(req, per, mile))
        request_original = f.retained.read_bytes()

        # Ordinary same-cut host withdrawal, with the immutable request
        # original retained. The other independently granted host inputs
        # and their two historical treatment records never change.
        enabled = False
        denied = read_request(f.service)
        self.assertEqual((denied.state, denied.reason, denied.consumption_state, denied.review.cut,
                          denied.review.round_id, denied.review.causes, denied.review.options),
                         ("HOLD", "current_review_authority_unavailable", "UNVERIFIED_NO_CONSUMER_LEDGER",
                          None, None, (), ()))
        self.assertEqual((periodic.read(f.service), milestone.read(f.service)), (per, mile))
        self.cold(f, enabled, _reports(denied, per, mile))
        self.assertEqual(f.retained.read_bytes(), request_original)
        self.assertEqual(f.adjuncts(), marked)
        for path, statement, record in (
            (f.paths[0], "SELECT op, action, item_sha FROM periodic_events",
             ("a13-periodic-handled", "HANDLE", per.item.ticket.item_sha)),
            (f.paths[1], "SELECT op, action, item_sha FROM consumption_actions",
             ("a13-milestone-deferred", "DEFER", mile.ticket.item_sha)),
        ):
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
                self.assertEqual(con.execute(statement).fetchall(), [record])
        self.assertEqual(f.adjuncts(), marked)
        self.assertEqual(f.ws.snapshot(), f.baseline)
        f.ws.assert_no_runtime()

    def assert_same_cut_and_distinct_facts(self, f, req, per, mile):
        cut = req.review.cut
        self.assertEqual((cut.project_id, cut.pin, cut.generation, cut.revision, cut.event_checkpoint),
                         tuple(f.head[key] for key in ("project_id", "pin", "generation", "revision", "event_checkpoint")))
        self.assertEqual(cut.scope_sha256, f.scope_sha256)
        self.assertEqual((per.review.cut, per.item.ticket.cut, mile.review.cut, mile.ticket.cut), (cut,) * 4)
        self.assertEqual((per.item.ticket.round_id, mile.ticket.round_id), (per.review.round_id, mile.review.round_id))
        reviews = (req.review, per.review, mile.review)
        self.assertEqual(len({r.round_id for r in reviews}), 3)
        self.assertEqual(len({r.options for r in reviews}), 1)
        self.assertTrue(req.review.options)
        for review in reviews:
            self.assertIn(review.state, ("RETAIN", "RECONSIDER"))
            self.assertFalse(review.authorizes_adoption or review.authorizes_dispatch or review.authorizes_release)
        request, = req.review.causes
        period, = per.review.causes
        milestone, = mile.review.causes
        self.assertEqual((request.kinds, request.fact_id, request.evidence_sha256),
                         (("REQUESTED",), "request/" + REQUEST_ID, f.request_source.sha256))
        self.assertEqual((milestone.kinds, milestone.fact_id, milestone.evidence_sha256),
                         (("MILESTONE",), f.milestone_cause.fact_id, f.milestone_cause.evidence_sha256))
        self.assertEqual(period.kinds, ("PERIODIC",))
        self.assertTrue(period.fact_id.startswith("periodic/"))
        self.assertEqual(len({fact.fact_id for fact in (request, period, milestone)}), 3)
        self.assertEqual(len({fact.evidence_sha256 for fact in (request, period, milestone)}), 3)

    def cold(self, fixture, enabled, expected):
        script = """
import json, sys
from pathlib import Path
from test_a13_same_cut_direction_reasons import _cold
print(json.dumps(_cold(*map(Path, sys.argv[1:6]), enabled=sys.argv[6] == "granted")))
"""
        child = subprocess.run(
            [sys.executable, "-B", "-c", script, *map(str, (
                fixture.db, fixture.origin, *fixture.originals, fixture.retained)), "granted" if enabled else "withdrawn"],
            cwd=ROOT, env=cli_env() | {"PYTHONPATH": str(ROOT / "tests")}, capture_output=True, text=True,
            encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stderr), (0, ""), child.stdout)
        self.assertEqual(json.loads(child.stdout), json.loads(json.dumps(expected)))
