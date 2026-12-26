"""A11 hosted SI3 results: genuine A07 issued controls; no simulated verdict."""
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import os
from pathlib import Path
from shutil import copyfile
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_si3_results import Access, CheckScope, Cut, FullCheckInputs, RCWindow, read
from forgepcb.project import digest
from forgepcb.transactions import Workspace
from a07_product_replay_fixture import A07Replay, RC, RC_CLOCK, scope


class SI3ResultsWithoutHostTests(TestCase):
    def test_ordinary_entry_has_no_authority_or_caller_json(self):
        with TemporaryDirectory() as directory:
            f = A07Replay(self, Path(directory))
            # Where the real solver isn't installed the ordinary read boundary
            # should still be checked without opening any SI3 control files.
            from test_configuration_cli import prepare_fixture
            authored = Path(directory) / "ordinary originals"
            prepare_fixture(authored)
            import json
            bundle = json.loads((authored / "bundle.json").read_text(encoding="utf-8"))
            snapshot = ConfigurationService.initialize(f.db, f.origin_file, bundle)
            service = ConfigurationService.open(f.db, f.origin_file, expected_pin=snapshot["pin"])
            before = f.storage()
            for provider in (None, lambda _: {"state": "ELIGIBLE", "scope": "forged"}):
                view = read(service, expected_pin=snapshot["pin"], authorize=provider)
                self.assertEqual((view.state, view.reason, view.cut, view.rows, view.review),
                                 ("UNVERIFIED", "si3_authority_unavailable", None, (), None))
            self.assertEqual(f.storage(), before)


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "real independently pinned ngspice is required to author A07 originals")
class A11RealSI3ResultsTests(TestCase):
    def _authority(self, f, head, tick, seal, files):
        windows = tuple(RCWindow(scope(case), f.trusted / (case + "-validity.json"),
                                sha256((f.trusted / (case + "-validity.json")).read_bytes()).hexdigest())
                        for case in f.cases)
        inputs = FullCheckInputs(f.locals[f.cases[0]], f.ledger_file, f.artifacts, f.rc_control, f.replicas,
            frontier_store=f.frontier_store, frontier_owner=f.owner_file,
            frontier_seal=f.retained_seal_file(seal), frontier_timing_input=f.timing_file,
            timing_evidence=files.packet, timing_authority=files.anchor, timing_edge_source=files.original,
            rc_windows=windows, verifier_clock_domain=RC_CLOCK, verifier_tick=tick)
        wanted = tuple(CheckScope(row["target"]["check_id"], row["target"]["scope"], row["target"]["mode"])
                       for row in head["verification_plan"]["obligations"])
        cut = Cut(f.origin, head["project_id"], head["pin"], head["revision"], head["generation"],
                  "run", head["event_checkpoint"])
        # The expected cut and window inputs come from the independent host's
        # known Workspace and actual persisted fixture authorities, not GUI.
        return lambda store: Access(store, f.db, cut, inputs, wanted, show_overall=True)

    def _stable(self, f):
        return (f.storage(), f.ledger.audit(), f.controller.notices(), {
            p: (p.read_bytes(), p.stat().st_mtime_ns) for p in f.root.rglob("*") if p.is_file()})

    def _empty(self, got, reason):
        self.assertEqual((got.state, got.reason, got.cut, got.rows, got.historical_failures,
                          got.plan, got.history, got.current, got.review),
                         ("UNVERIFIED", reason, None, (), (), None, None, None, None))

    def test_actual_current_fail_and_other_scope_pass_while_full_rule_gate_holds(self):
        fixture = TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        f = A07Replay(self, Path(fixture.name))
        base = f.boot()
        first, second = f.cases
        case_fail, case_pass = f.original["complete_phases"][:2]
        # Author a real distinct synthetic current input for each case: only
        # the second case uses its already-fixed fast positive profile.
        phase = case_fail | dict(overrides={second: case_pass["overrides"][second]}, timing="300")
        head, files = f.approve(base, phase)
        f.open(head)
        timing_grant, timing_original = f.issue_timing(head, files, "FAIL")
        jobs = {first: f.run(head, first, "FAIL"), second: f.run(head, second, "PASS")}
        published = f.publish(head)
        self.assertEqual({item["scope"] for item in published["open_findings"]}, {scope(first)})
        sealed = f.seal(head)
        tick = f.rc_tick
        full = f.full(head, sealed, files, jobs, cut=published["trusted_cut"])
        self.assertEqual((full["state"], full["current_full_rule_stage"]["state"],
                          full["current_full_rule_stage"]["reason"], full["review_eligibility"]["state"]),
                         ("HOLD", "HOLD", "current_full_rule_gate_blocked", "HOLD"))
        authority = self._authority(f, head, tick, sealed, files)
        service = ConfigurationService.open(f.db, f.origin_file, expected_pin=head["pin"])
        before = self._stable(f)
        rc_failed = CheckScope(RC, scope(first), "run")
        rc_passed = CheckScope(RC, scope(second), "run")
        with patch("forgepcb.circuit_execution.CircuitExecution.run_one") as dispatch, patch(
                "forgepcb.circuit_spice.execute") as simulation:
            view = read(service, expected_pin=head["pin"], authorize=authority)
            self.assertEqual((view.state, view.current.state, view.review.state), ("CURRENT_VIEW", "HOLD", "HOLD"))
            rows = {row.target: row for row in view.rows}
            self.assertEqual((rows[rc_failed].verdict, rows[rc_failed].next_action),
                             ("FAIL", "inspect_verified_violation"))
            self.assertEqual((rows[rc_passed].verdict, rows[rc_passed].next_action),
                             ("PASS", "inspect_verified_scope"))
            for target, case in ((rc_failed, first), (rc_passed, second)):
                self.assertEqual(rows[target].evidence_record,
                                 digest(["forgepcb.rc-acceptance/1", f.origin, jobs[case]["job_id"]]))
            self.assertTrue(all(rows[rc].evidence_record and rows[rc].admission == "VERIFIED_CURRENT"
                                for rc in (rc_failed, rc_passed)))
            manual, = [row for row in view.rows if row.target.check_id != RC]
            self.assertEqual((manual.verdict, manual.admission, manual.next_action, manual.evidence_record),
                             ("FAIL", "VERIFIED_CURRENT", "inspect_verified_violation", timing_original.record_id))
            self.assertFalse(any(getattr(view, n) for n in (
                "authorizes_dispatch", "authorizes_release", "authorizes_hardware", "authorizes_freeze")))

            def scoped_only(ws, selected):
                grant = authority(ws)
                return replace(grant, scopes=(selected,), show_overall=False,
                               inputs=replace(grant.inputs, rc_windows=tuple(w for w in grant.inputs.rc_windows
                                                                            if w.scope == selected.scope)))

            for selected, verdict in ((rc_failed, "FAIL"), (rc_passed, "PASS"), (manual.target, "FAIL")):
                got = read(service, expected_pin=head["pin"],
                           authorize=lambda ws: scoped_only(ws, selected), target=selected)
                self.assertEqual((got.current.state, got.review.state), ("WITHHELD", "WITHHELD"))
                self.assertEqual([(row.target, row.verdict) for row in got.rows], [(selected, verdict)])
                for unauthorized in set(rows) - {selected}:
                    self.assertNotIn(unauthorized.scope, repr(got))

            def missing_window(ws):
                grant = authority(ws)
                return replace(grant, inputs=replace(grant.inputs, rc_windows=tuple(
                    w for w in grant.inputs.rc_windows if w.scope == rc_failed.scope)))

            partial = read(service, expected_pin=head["pin"], authorize=missing_window)
            by_scope = {row.target: row for row in partial.rows}
            self.assertEqual((by_scope[rc_failed].verdict, by_scope[rc_passed].admission,
                              by_scope[rc_passed].verdict, by_scope[rc_passed].evidence_record,
                              by_scope[rc_passed].gap), ("FAIL", "UNVERIFIED", None, None, "rc_validity_unasserted"))
            self.assertEqual(partial.current.state, "HOLD")

            def wrong_window(ws):
                grant = scoped_only(ws, rc_failed)
                other, = [w for w in authority(ws).inputs.rc_windows if w.scope == rc_passed.scope]
                return replace(grant, inputs=replace(grant.inputs, rc_windows=(replace(other, scope=rc_failed.scope),)))

            mismatched = read(service, expected_pin=head["pin"], authorize=wrong_window, target=rc_failed)
            only, = mismatched.rows
            self.assertEqual((only.admission, only.verdict, only.evidence_record, only.gap),
                             ("UNVERIFIED", None, None, "rc_validity_records_unmatched"))
            dispatch.assert_not_called()
            simulation.assert_not_called()
        self.assertEqual(self._stable(f), before)

        # Change the actual timing issuer at the same Workspace pin. Prepare
        # fresh independent time inputs outside browsing, never amend the seal.
        f.revoke_timing(timing_grant)
        tick = f.rc_tick
        f.full(head, sealed, files, jobs, cut=published["trusted_cut"])
        after_revoke = self._stable(f)
        checked = read(service, expected_pin=head["pin"], authorize=self._authority(f, head, tick, sealed, files))
        self.assertEqual((checked.cut, checked.current.state, checked.review.state), (view.cut, "HOLD", "HOLD"))
        by_scope = {row.target: row for row in checked.rows}
        timing_row = by_scope[manual.target]
        self.assertEqual((timing_row.admission, timing_row.verdict, timing_row.evidence_record, timing_row.gap),
                         ("UNVERIFIED", None, None, "timing_admission_revoked"))
        self.assertEqual((by_scope[rc_failed].verdict, by_scope[rc_passed].verdict), ("FAIL", "PASS"))
        self.assertEqual(self._stable(f), after_revoke)

    def test_terminal_grant_cannot_publish_results_after_a_task_or_timing_change(self):
        for change in ("task", "timing"):
            with self.subTest(change=change), TemporaryDirectory() as directory:
                f = A07Replay(self, Path(directory))
                base = f.boot()
                head, files = f.approve(base, f.original["complete_phases"][1])
                f.open(head)
                timing_grant, _ = f.issue_timing(head, files, "PASS")
                jobs = {case: f.run(head, case, "PASS") for case in f.cases}
                published = f.publish(head)
                seal = f.seal(head)
                tick = f.rc_tick
                f.full(head, seal, files, jobs, code=0, cut=published["trusted_cut"])
                authority = self._authority(f, head, tick, seal, files)
                pin = head["pin"]
                service = ConfigurationService.open(f.db, f.origin_file, expected_pin=pin)
                current = read(service, expected_pin=pin, authorize=authority)
                self.assertEqual((current.current.gate, len(current.rows)), ("READY", 3))
                calls = []

                def advance(store):
                    access = authority(store)
                    calls.append(store)
                    if len(calls) == 3:
                        if change == "timing":
                            f.revoke_timing(timing_grant)
                        else:
                            with closing(sqlite3.connect(f.db)) as db:
                                writer = Workspace(db, f.origin)
                                before = writer.recover(expected=pin)
                                task = before["task"]
                                writer.replace_task(replace(task, generation=task.generation + 1), expected=pin)
                                after = writer.recover()
                                self.assertNotEqual(after["pin"], pin)
                                self.assertEqual(after["checkpoint"], before["checkpoint"])
                    return access

                result = read(service, expected_pin=pin, authorize=advance)
                self.assertEqual(len(calls), 3)
                self._empty(result, "si3_storage_or_cut_moved")

    def test_actual_independent_timing_store_move_cannot_leave_workbench_overview_green(self):
        from forgepcb import circuit_full_check

        fixture = TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        f = A07Replay(self, Path(fixture.name))
        base = f.boot()
        phase = f.original["complete_phases"][1]
        head, files = f.approve(base, phase)
        f.open(head)
        timing_grant, _ = f.issue_timing(head, files, "PASS")
        jobs = {case: f.run(head, case, "PASS") for case in f.cases}
        published = f.publish(head)
        seal = f.seal(head)
        tick = f.rc_tick
        f.full(head, seal, files, jobs, code=0, cut=published["trusted_cut"])
        authority = self._authority(f, head, tick, seal, files)
        service = ConfigurationService.open(f.db, f.origin_file, expected_pin=head["pin"])
        engine = circuit_full_check.command
        cold_engine_results, storage_after_external_change = [], []

        def controlled_external_change(args):
            # Let the real full verifier finish on the real old cut, then an
            # independent authorized issuer appends a genuine revoke. The
            # Browse operation never controls that writer or changes Workspace.
            result = engine(args)
            cold_engine_results.append((result["current_full_rule_stage"]["state"],
                                        result["current_full_rule_stage"]["gate"],
                                        result["review_eligibility"]["state"]))
            f.revoke_timing(timing_grant)
            storage_after_external_change.append(self._stable(f))
            return result

        with patch("forgepcb.logical_si3_results.circuit_full_check.command", side_effect=controlled_external_change), patch(
                "forgepcb.circuit_execution.CircuitExecution.run_one") as dispatch, patch(
                "forgepcb.circuit_spice.execute") as simulation:
            view = read(service, expected_pin=head["pin"], authorize=authority)
            dispatch.assert_not_called()
            simulation.assert_not_called()
        self.assertEqual(cold_engine_results, [("VERIFIED", "READY", "HOLD")])
        self.assertEqual((view.state, view.cut.pin, view.current.state, view.current.gate, view.history.state,
                          view.review.state, view.historical_failures),
                         ("CURRENT_VIEW", head["pin"], "HOLD", "UNKNOWN", "HOLD", "HOLD", ()))
        self.assertEqual({view.history.reason, view.current.reason, view.review.reason},
                         {"timing_control_storage_or_head_moved"})
        self.assertEqual({row.verdict for row in view.rows if row.target.check_id == RC}, {"PASS"})
        timing_row, = [row for row in view.rows if row.target.check_id != RC]
        self.assertEqual((timing_row.admission, timing_row.verdict, timing_row.evidence_record, timing_row.gap),
                         ("UNVERIFIED", None, None, "timing_control_storage_or_head_moved"))
        self.assertEqual(storage_after_external_change, [self._stable(f)])

    def test_true_two_failures_then_one_and_both_closures_current_separate_from_history(self):
        fixture = TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        f = A07Replay(self, Path(fixture.name))
        initial = f.boot()
        failure, repair_a, repair_b = f.original["complete_phases"]
        old, material = f.approve(initial, failure)
        f.open(old)
        f.issue_timing(old, material, "PASS")
        old_jobs = {case: f.run(old, case, "FAIL") for case in f.cases}
        issues = {row["scope"]: row for row in f.publish(old)["open_findings"]}
        self.assertEqual(set(issues), set(map(scope, f.cases)))
        f.seal(old)

        for ordinal, phase in enumerate((repair_a, repair_b)):
            head, files = f.approve(old, phase)
            f.open(head)
            f.issue_timing(head, files, "PASS")
            jobs = {case: f.run(head, case, "PASS") for case in f.cases}
            f.publish(head)
            case = f.cases[ordinal]
            f.link(head, issues[scope(case)], jobs[case], case, f"a11-explicit-recheck-{ordinal}")
            history = f.publish(head)
            seal = f.seal(head)
            tick = f.rc_tick
            # Existing actual CLI is the independent comparison; it obtains
            # the same pre-fixed issuer, validity and command input files.
            actual = f.full(head, seal, files, jobs, cut=history["trusted_cut"])
            authority = self._authority(f, head, tick, seal, files)
            service = ConfigurationService.open(f.db, f.origin_file, expected_pin=head["pin"])
            # Cold browsing starts only after all real synthetic dispatch,
            # solver, settlement and issuer work above. On this side there is
            # no runner; compare actual Workspace/control/ledger bytes and
            # accounting, not a fabricated engine verdict.
            evidence_before = self._stable(f)
            with patch("forgepcb.circuit_execution.CircuitExecution.run_one") as dispatch, patch(
                    "forgepcb.circuit_spice.execute") as simulation:
                result = read(service, expected_pin=head["pin"], authorize=authority)
                dispatch.assert_not_called()
                simulation.assert_not_called()
            self.assertEqual(result.state, "CURRENT_VIEW", result)
            self.assertEqual((result.cut.pin, result.cut.event_checkpoint),
                             (head["pin"], head["event_checkpoint"]))
            self.assertEqual((result.history.state, result.history.evidence_state, result.current.gate, result.review.state),
                             ("HOLD", "COMPLETE_WITH_FAILURES", "READY", ("HOLD", "ELIGIBLE")[ordinal]))
            self.assertEqual(result.review.state, actual["review_eligibility"]["state"])
            self.assertEqual(result.read_only, True)
            self.assertFalse(any(getattr(result, field) for field in (
                "authorizes_dispatch", "authorizes_release", "authorizes_hardware", "authorizes_freeze")))
            self.assertEqual({row.target.scope for row in result.historical_failures},
                             set(map(scope, f.cases)))
            self.assertEqual({row.source_job_id for row in result.historical_failures},
                             {value["job_id"] for value in old_jobs.values()})
            self.assertEqual({row.target.scope for row in result.historical_failures if row.recheck},
                             set(map(scope, f.cases[:ordinal + 1])))
            self.assertEqual({row.target.scope for row in result.rows if row.admission == "VERIFIED_CURRENT"},
                             {row["target"]["scope"] for row in head["verification_plan"]["obligations"]})
            self.assertEqual({row.verdict for row in result.rows}, {"PASS"})
            self.assertTrue(all(row.evidence_record for row in result.rows))
            self.assertEqual(self._stable(f), evidence_before)
            old = head

        selected = CheckScope(RC, scope(f.cases[0]), "run")
        other = CheckScope(RC, scope(f.cases[1]), "run")
        detail = read(service, expected_pin=head["pin"], authorize=authority, target=selected)
        self.assertEqual(detail.history.state, "WITHHELD")
        self.assertEqual([row.target for row in detail.rows], [selected])
        self.assertEqual([row.target for row in detail.historical_failures], [selected])
        self.assertNotIn(other.scope, repr(detail))
        self._empty(read(service, expected_pin=head["pin"], authorize=authority,
                         target=replace(selected, mode="sleep")), "si3_scope_not_authorized")
        self._empty(read(service, expected_pin=initial["pin"], authorize=authority),
                    "si3_workspace_pin_mismatch")

        def limited(store):
            return replace(authority(store), scopes=(selected,), show_overall=False)
        scoped = read(service, expected_pin=head["pin"], authorize=limited)
        self.assertEqual(scoped.current.state, "WITHHELD")
        self.assertEqual(scoped.rows[0].admission, "VERIFIED_CURRENT")
        self.assertEqual((scoped.rows[0].verdict, scoped.rows[0].gap), ("PASS", None))
        self._empty(read(service, expected_pin=head["pin"], authorize=limited, target=other),
                    "si3_scope_not_authorized")

        def elapsed(store):
            grant = authority(store)
            return replace(grant, inputs=replace(grant.inputs, verifier_tick=tick + 6))
        expired = read(service, expected_pin=head["pin"], authorize=elapsed)
        self.assertEqual((expired.current.state, expired.review.state), ("HOLD", "HOLD"))
        self.assertEqual(expired.history.evidence_state, "COMPLETE_WITH_FAILURES")
        self.assertTrue(all(row.verdict is None and row.admission != "VERIFIED_CURRENT"
                            and row.gap == "rc_validity_expired" for row in expired.rows if row.target.check_id == RC))
        manual, = [row for row in expired.rows if row.target.check_id != RC]
        self.assertEqual((manual.admission, manual.verdict), ("VERIFIED_CURRENT", "PASS"))

        observed = []
        revoked = []
        def current(store):
            observed.append(1)
            if len(observed) == 2:
                def revoke_on_final_read(action, table, _column, _database, _inner):
                    if action == sqlite3.SQLITE_READ and table == "forge_transactions":
                        revoked.append(table)
                    return sqlite3.SQLITE_OK
                store._db.set_authorizer(revoke_on_final_read)
            return None if revoked else authority(store)

        self._empty(read(service, expected_pin=head["pin"], authorize=current), "si3_authority_changed")
        self.assertEqual(len(observed), 3)
        self.assertTrue(revoked)
        self.assertEqual(self._stable(f), evidence_before)

        # A byte-identical synthetic DB at another independently bound
        # locator is still not the host's authorized Workspace.
        another = f.root / "same-bytes-other-db.sqlite"
        copyfile(f.db, another)
        other_service = ConfigurationService.open(another, f.origin_file, expected_pin=head["pin"])
        self._empty(read(other_service, expected_pin=head["pin"], authorize=authority),
                    "si3_workspace_binding_unverified")
