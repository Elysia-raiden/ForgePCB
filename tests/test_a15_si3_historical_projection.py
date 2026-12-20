"""Read-only visibility of genuine old failures on a new independently sealed cut."""

from dataclasses import asdict, replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_si3_results import Access, CheckScope, Cut, FullCheckInputs
from forgepcb.project import canonical
from forgepcb.transaction_inputs import encode
from forgepcb.workbench_si3 import read_exact
from a07_product_replay_fixture import A07Replay, PLAN, RC, scope, source, wire
from test_configuration_cli import prepare_fixture


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "independently pinned ngspice required for historical originals")
class A15HistoricalProjectionTests(TestCase):
    def test_current_missing_timing_keeps_authorized_older_originals_separate(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        f = A07Replay(self, Path(directory.name))
        previous = f.boot()
        original = f.original["complete_phases"][0]
        jobs, old_cuts = {case: {} for case in f.cases}, []
        for phase in (original, original | dict(label="second-real-failure", ohm=101)):
            previous, files = f.approve(previous, phase, retain_configuration=True)
            f.open(previous)
            f.issue_timing(previous, files, "PASS")
            for case in f.cases:
                job = f.run(previous, case, "FAIL")["job_id"]
                jobs[case][job] = (previous["pin"], previous["generation"])
            f.publish(previous)
            old_cuts.append(f.seal(previous))

        with f.read() as workspace:
            prior = workspace.recover(expected=previous["pin"])
        task = prior["task"]
        old, raw = next((old, raw) for old, raw in task.sources if old.reference == PLAN)
        plan = json.loads(raw)
        for key in ("revision", "confirmation_event", "configuration_sha256", "library", "locks"):
            del plan[key]
        plan["generation"] = task.generation + 2
        registered = source(PLAN, canonical(plan), "a15-historical-projection-next-plan")
        next_task = replace(task, generation=task.generation + 1, sources=tuple(
            registered if source_id == old else (source_id, content) for source_id, content in task.sources))
        task_path = wire(f.authored / "projection-next-task.json", encode(next_task))
        self.assertEqual(f.cli("config", "replace-task", "--pin", previous["pin"], "--task", task_path),
                         {"state": "REBOUND"})
        parent = f.cli("config", "show")
        draft = json.loads((f.authored / "ready.json").read_bytes())
        draft["requirements"]["ports"]["console"]["instances"] = ["USART2"]
        draft["locks"] = {"debug": "SWD"}
        service = ConfigurationService.open(f.db, f.origin_file, expected_pin=parent["pin"])
        preview = service.preview(draft, expected_pin=parent["pin"])
        confirmed = service.confirm(draft, expected_pin=parent["pin"], preview_digest=preview["preview_digest"],
                                    actor="independent-configuration-owner", operation_id="a15-visible-history")
        self.assertEqual(confirmed["state"], "COMMITTED")
        current = service.show()
        f.publish(current)
        f.open(current)
        sealed = f.seal(current)
        timing = f._time()
        wire(f.timing_file, dict(authority=asdict(timing.authority) | {"store_path": str(timing.authority.store_path)},
                                 head=asdict(timing.head), as_of=timing.as_of))
        inputs = FullCheckInputs(f.locals[f.cases[0]], f.ledger_file, f.artifacts, f.rc_control, f.replicas,
            frontier_store=f.frontier_store, frontier_owner=f.owner_file, frontier_seal=f.retained_seal_file(sealed),
            frontier_timing_input=f.timing_file)
        stale_inputs = replace(inputs, frontier_seal=f.retained_seal_file(old_cuts[-1]))
        cut = Cut(f.origin, f.project, current["pin"], current["revision"], current["generation"],
                  "run", current["event_checkpoint"])
        targets = tuple(CheckScope(RC, scope(case), "run") for case in f.cases)

        def host(target, materials):
            def authorize(workspace):
                return (Access(workspace, f.db, cut, materials, (target,), show_overall=True)
                        if workspace.origin == cut.origin else None)
            return authorize

        elsewhere = Path(directory.name) / "other"
        prepare_fixture(elsewhere)
        other_db, other_anchor = elsewhere / "workspace.sqlite", elsewhere / "origin.txt"
        bundle = json.loads((elsewhere / "bundle.json").read_bytes())
        other = ConfigurationService.initialize(other_db, other_anchor, bundle)
        other_service = ConfigurationService.open(other_db, other_anchor, expected_pin=other["pin"])

        def stable():
            return (f.ledger.audit(), f.controller.notices(),
                    {path: (path.read_bytes(), path.stat().st_mtime_ns)
                     for path in Path(directory.name).rglob("*") if path.is_file()})

        before = stable()
        for case, target in zip(f.cases, targets, strict=True):
            authorize = host(target, inputs)
            view = read_exact(service, current, authorize=authorize)
            self.assertEqual((view.state, view.cut, view.history.state, view.history.reason,
                              view.current.state, view.review.state),
                             ("CURRENT_VIEW", cut, "HOLD", "frontier_manual_required_receipt_missing", "HOLD", "HOLD"))
            self.assertEqual(len(view.historical_failures), 2)
            self.assertEqual(view.history.evidence_state, "VERIFIED_HISTORICAL_FAILURES")
            self.assertEqual({row.target for row in view.historical_failures}, {target})
            self.assertEqual({row.source_job_id: (row.origin_pin, row.origin_generation)
                              for row in view.historical_failures}, jobs[case])
            self.assertFalse(view.authorizes_dispatch or view.authorizes_release or
                             view.authorizes_hardware or view.authorizes_freeze)
            scoped = read_exact(service, current, authorize=authorize, target=target)
            self.assertEqual(scoped.historical_failures, view.historical_failures)
            self.assertTrue(all(row.verdict is None for row in scoped.rows))

        target, other_target = targets
        for materials, reason in ((stale_inputs, "frontier_external_seal_binding_mismatch"),
                                  (replace(inputs, frontier_store=None, frontier_owner=None, frontier_seal=None,
                                           frontier_timing_input=None), "frontier_archive_missing")):
            answer = read_exact(service, current, authorize=host(target, materials))
            self.assertEqual((answer.cut, answer.history.state, answer.history.reason, answer.historical_failures),
                             (cut, "HOLD", reason, ()))
        missing_timing_source = read_exact(service, current,
            authorize=host(target, replace(inputs, frontier_timing_input=None)))
        self.assertEqual((missing_timing_source.history.state, missing_timing_source.historical_failures), ("HOLD", ()))
        current_grant = host(target, inputs)
        other_scope = read_exact(service, current, authorize=current_grant, target=other_target)
        other_workspace = read_exact(other_service, other, authorize=current_grant)
        self.assertEqual((other_scope.reason, other_scope.historical_failures), ("si3_scope_not_authorized", ()))
        self.assertEqual((other_workspace.reason, other_workspace.historical_failures), ("si3_authority_unavailable", ()))
        self.assertEqual(stable(), before)
