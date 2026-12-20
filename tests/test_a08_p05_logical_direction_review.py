"""A08 P05: independently registered inputs, actual same-Workspace advisory review."""
from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from forgepcb import boundary, configuration_compare as cc, logical_continuation as p04
from forgepcb import logical_direction_review as p05
from forgepcb.boundary_questions import ActionRequest
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import digest
from forgepcb.resource_conflicts import PortLock
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from forgepcb.transactions import WorkspacePinMismatch

from a08_si5l_fixture import Si5lWorkspace, json_bytes, source


class A08P05DirectionTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)

    def prepared(self, *, name, port, option, requested_pads=("1", "20")):
        area = self.root / name
        area.mkdir()
        ws = Si5lWorkspace(self, area)
        # Independent finite requirements and desired reserve, fixed before
        # the service reads or records any proposal/comparison outcome.
        baseline_draft = ws.draft(pair=("USART2", "I2C1"), locks={"console": "USART2"})
        base = json.loads(json_bytes(baseline_draft["requirements"]))
        alternate = json.loads(json_bytes(base))
        alternate["ports"][port]["instances"] = [option]
        self.assertEqual(tuple(base["ports"]["debug"]["instances"]), ("SWD",))
        registered, raw = source(p05.OBJECTIVE_REFERENCE, json_bytes(dict(
            format=p05.OBJECTIVE_FORMAT, goal_id="configuration", port=port,
            pads=list(requested_pads), alternative_sha256=digest(alternate))).decode())
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            initial = store.recover(expected=ws.initial["pin"])["task"]
        stated = replace(initial, generation=initial.generation + 1, sources=(*initial.sources, (registered, raw)))
        ws.cli("replace-task", "--task", ws.write("p05-original-registration", encode(stated)),
               "--pin", ws.initial["pin"])
        before = ws.cli("show")
        service = ConfigurationService.open(ws.db, ws.origin, expected_pin=before["pin"])
        p = service.preview(baseline_draft, expected_pin=before["pin"])
        self.assertTrue(p["can_confirm"])
        owner = service.confirm(baseline_draft, expected_pin=before["pin"], preview_digest=p["preview_digest"],
                                actor=ws.inputs["actors"]["workbench"], operation_id="p05-human-baseline")
        current = ws.cli("show")
        self.assertEqual(current["events"], [json.loads(json_bytes(owner["event"]))])

        actual_library = json.loads((ws.public / "stm32g030f6p6.json").read_bytes())
        upstream = actual_library["source"]
        source_pin = Source(upstream["url"], upstream["revision"], upstream["sha256"])
        pin = current["pin"]
        revision = current["revision"]
        project = ws.inputs["project"]
        # Independently recoverable source pins, not manufactured from a
        # proposed option's claim about why a port should be locked.
        original_locks = (PortLock("console", "USART2", digest(base),
                               Source("forgepcb.configuration-lock-intent", before["revision"], digest(baseline_draft)),
                               "/locks/console"),
                          PortLock("debug", "SWD", digest(base), ws.policy, "/locks/debug"))
        cases = (cc.CaseEvidence(digest(alternate), tuple(
            replace(lock, requirements_sha256=digest(alternate)) for lock in original_locks)),) if (
            port == "sensor" and alternate != base) else ()
        requirements = tuple(ActionRequest(f"interface-{mode}", boundary.ReviewInterface(
            boundary.ActionScope(project, revision, mode), port)) for mode in ("reset", "run"))
        limits = boundary.Boundary(project, revision, (boundary.Fact(
            "protection", "exposure:" + port, "internal", "confirmed", "p05:independent-logical-boundary",
            "p05-fixture-owner", ("reset", "run"), "interface-selection", "before-advice"),))
        authority = cc.ComparisonAuthority(project, revision, digest(actual_library), source_pin,
                                           base, digest(base), original_locks, requirements, cases)
        basis = p05.Basis(pin, current["generation"], registered, authority, limits,
                          cc.Candidate("registered-alternative", "MODEL", alternate))
        event_key = "commit/" + current["events"][0]["event_id"]
        event_sha = digest(current["events"][0])
        causes = (p05.Cause("REQUESTED", event_key, event_sha, pin),
                  p05.Cause("MILESTONE", event_key, event_sha, pin),
                  p05.Cause("REQUESTED", event_key, event_sha, pin),
                  p05.Cause("REQUESTED", "registered-reserve-objective", registered.sha256, pin))
        return ws, service, current, basis, causes

    def query(self, ws, current, basis, causes, *, targets=None, transform=None):
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            scope = p04.Access(store, ws.inputs["project"], current["pin"], ("configuration",),
                               targets if targets is not None else ("port/debug", "port/console", "port/sensor"),
                               ("title",))
            allowed = p05.Access(scope, causes, basis)
            if transform is None:
                return p05.read(store, current_authorization=lambda: allowed)
            return p05.read(store, current_authorization=transform(allowed))

    def assert_advice_only(self, report):
        self.assertFalse(report.authorizes_adoption)
        self.assertFalse(report.authorizes_dispatch)
        self.assertFalse(report.authorizes_release)

    def test_same_parent_reconsider_only_for_verified_improvement_and_dedup_actual_causes(self):
        ws, service, current, basis, causes = self.prepared(name="positive", port="sensor", option="I2C2")
        before = ws.snapshot()
        first = self.query(ws, current, basis, causes)
        self.assertEqual((first.state, first.reason, first.goal_id, first.objective_pads),
                         ("RECONSIDER", "alternative_meets_registered_pad_objective", "configuration", ("1", "20")))
        self.assertEqual((first.cut.pin, first.cut.generation), (current["pin"], current["generation"]))
        self.assertEqual([(o.candidate_id, o.state, o.resource_reason, o.free_requested_pads) for o in first.options],
                         [("current", "FEASIBLE_IN_SCOPE", "assignment_found", ()),
                          ("registered-alternative", "FEASIBLE_IN_SCOPE", "assignment_found", ("1", "20"))])
        self.assertEqual([(r.fact_id, r.evidence_sha256, r.kinds) for r in first.causes], [
            (causes[0].fact_id, causes[0].evidence_sha256, ("MILESTONE", "REQUESTED")),
            (causes[-1].fact_id, causes[-1].evidence_sha256, ("REQUESTED",)),
        ])
        self.assertEqual(self.query(ws, current, basis, tuple(reversed(causes))), first)
        again = self.query(ws, current, basis, causes[:1])
        self.assertEqual(again.options, first.options)
        self.assertNotEqual(again.round_id, first.round_id)
        self.assertNotEqual(again.causes, first.causes)
        # Renaming an existing option, credit or requested-action label
        # cannot itself start a new round about the same evidence.
        relabeled = replace(basis, alternate=replace(basis.alternate, candidate_id="new-display-name", author="MIXED"),
                            authority=replace(basis.authority, required_actions=tuple(
                                replace(req, action_id="renamed-" + req.action_id)
                                for req in reversed(basis.authority.required_actions))))
        display = self.query(ws, current, relabeled, causes)
        self.assertEqual((display.round_id, display.state, display.causes),
                         (first.round_id, first.state, first.causes))
        self.assertEqual(display.options[1].candidate_id, "new-display-name")
        self.assert_advice_only(first)
        self.assertEqual(ws.snapshot(), before)
        self.assertEqual(service.show(expected_pin=current["pin"])["configuration"],
                         current["configuration"])
        ws.assert_no_runtime()

    def test_new_replaced_or_reclassified_trigger_evidence_changes_the_same_basis_round(self):
        ws, _, current, basis, causes = self.prepared(name="round-evidence", port="sensor", option="I2C2")
        before = ws.snapshot()
        event = causes[0]
        original = causes[-1]
        library = p05.Cause("MILESTONE", "registered-pinmux-checkpoint", ws.library.sha256, current["pin"])

        def checked(*observations):
            report = self.query(ws, current, basis, observations)
            self.assertEqual(report.state, "RECONSIDER")
            self.assertEqual(report.cut.pin, current["pin"])
            self.assert_advice_only(report)
            return report

        one = checked(event)
        added = checked(event, original)
        replaced = checked(event, library)
        self.assertEqual(len({one.round_id, added.round_id, replaced.round_id}), 3)
        self.assertEqual(checked(library, event, library), replaced)

        # Two separately verified synthetic host observations for the same
        # stable fact at the same pin. The host attests each in a separate
        # review read; this service does not measure a timer or detect events.
        before_event = dict(project=current["project_id"], pin=current["pin"], fact="host:periodic-count",
                            observed_count=2)
        after_event = before_event | {"observed_count": 3}
        seen_twice = p05.Cause("PERIODIC", before_event["fact"], digest(before_event), current["pin"])
        seen_thrice = p05.Cause("PERIODIC", after_event["fact"], digest(after_event), current["pin"])
        period_two = checked(event, seen_twice)
        period_three = checked(event, seen_thrice)
        self.assertNotEqual(period_two.round_id, period_three.round_id)
        requested = replace(seen_thrice, kind="REQUESTED")
        also_requested = checked(requested, event, seen_thrice, requested)
        self.assertNotEqual(also_requested.round_id, period_three.round_id)
        self.assertEqual(checked(event, seen_thrice, requested), also_requested)
        refused = self.query(ws, current, basis, (event, seen_twice, seen_thrice))
        self.assertEqual((refused.state, refused.reason, refused.round_id, refused.options),
                         ("HOLD", "trigger_evidence_unverified", None, ()))
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_retain_on_no_improvement_or_real_existing_user_lock(self):
        pairs = (
            ("unchanged", "sensor", "I2C1", "no_verified_improvement", "FEASIBLE_IN_SCOPE", "assignment_found", ()),
            ("locked", "console", "USART1", "alternative_blocked", "BLOCKED", "user_lock_violation", None),
        )
        for name, port, option, reason, feasibility, resource, freed in pairs:
            with self.subTest(name=name):
                ws, _, current, basis, causes = self.prepared(name=name, port=port, option=option)
                before = ws.snapshot()
                result = self.query(ws, current, basis, causes)
                self.assertEqual((result.state, result.reason), ("RETAIN", reason))
                self.assertEqual((result.options[1].state, result.options[1].resource_reason,
                                  result.options[1].free_requested_pads), (feasibility, resource, freed))
                self.assertEqual(result.options[0].free_requested_pads, ())
                self.assert_advice_only(result)
                self.assertEqual(ws.cli("show")["events"], current["events"])
                self.assertEqual(ws.snapshot(), before)
                ws.assert_no_runtime()

    def test_partial_improvement_does_not_meet_the_independent_full_objective(self):
        # Pad 9 is still owned by the genuinely locked UART2 TX; freeing
        # both I2C1 pads is only partial progress for this different objective.
        ws, _, current, basis, causes = self.prepared(name="partial", port="sensor", option="I2C2",
                                                       requested_pads=("1", "20", "9"))
        before = ws.snapshot()
        result = self.query(ws, current, basis, causes)
        self.assertEqual((result.state, result.reason, result.objective_pads),
                         ("HOLD", "partial_pad_objective_improvement_only", ("1", "20", "9")))
        self.assertEqual((result.options[0].free_requested_pads, result.options[1].free_requested_pads),
                         ((), ("1", "20")))
        self.assert_advice_only(result)
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_old_basis_and_moved_task_require_reassessment_even_at_same_logical_revision(self):
        ws, service, current, basis, causes = self.prepared(name="rebinding", port="sensor", option="I2C2")
        current_pin = current["pin"]
        read_before = self.query(ws, current, basis, causes)
        self.assertEqual(read_before.state, "RECONSIDER")
        legal = ws.draft(pair=("USART2", "I2C2"))
        old_preview = service.preview(legal, expected_pin=current_pin)
        self.assertTrue(old_preview["can_confirm"])
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            task = store.recover(expected=current_pin)["task"]
        newer = replace(task, generation=task.generation + 1, locks=(*task.locks, ("logical", "drawing", "新硬锁")))
        ws.cli("replace-task", "--task", ws.write("new-p05-assumptions", encode(newer)), "--pin", current_pin)
        new = ws.cli("show")
        self.assertEqual((new["revision"], new["event_checkpoint"], new["events"]),
                         (current["revision"], current["event_checkpoint"], current["events"]))
        after = ws.snapshot()
        aged = self.query(ws, new, basis, causes)
        self.assertEqual((aged.state, aged.reason, aged.cut, aged.options),
                         ("REASSESS", "review_basis_not_current", None, ()))
        # This time even the trusted host's entry pin is the prior real cut.
        # The live Workspace rejects it before projection, not at delivery.
        entry_aged = self.query(ws, current, basis, causes)
        self.assertEqual((entry_aged.state, entry_aged.reason, entry_aged.cut,
                          entry_aged.round_id, entry_aged.options),
                         ("REASSESS", "review_basis_not_current", None, None, ()))
        repinned = replace(basis, pin=new["pin"], generation=new["generation"])
        replay = self.query(ws, new, repinned, tuple(replace(c, expected_pin=new["pin"]) for c in causes))
        self.assertEqual((replay.state, replay.reason, replay.options),
                         ("HOLD", "current_logical_context_unverified", ()))
        with self.assertRaises(WorkspacePinMismatch):
            service.confirm(legal, expected_pin=current_pin, preview_digest=old_preview["preview_digest"],
                            actor=ws.inputs["actors"]["model"], operation_id="no-p05-adoption")
        self.assertEqual(ws.snapshot(), after)
        ws.assert_no_runtime()

    def test_actual_move_at_delivery_suppresses_an_already_computed_recommendation(self):
        ws, _, current, basis, causes = self.prepared(name="during", port="sensor", option="I2C2")
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            task = store.recover(expected=current["pin"])["task"]
        latest = replace(task, generation=task.generation + 1, locks=(*task.locks, ("logical", "drawing", "新硬锁")))
        path = ws.write("p05-competing-rebind", encode(latest))
        before = ws.snapshot()
        touches = []
        def on_return(allowed):
            def lookup():
                touches.append(1)
                if len(touches) == 2:
                    ws.cli("replace-task", "--task", path, "--pin", current["pin"])
                return allowed
            return lookup
        result = self.query(ws, current, basis, causes, transform=on_return)
        self.assertEqual(len(touches), 2)
        self.assertEqual((result.state, result.reason, result.cut, result.options),
                         ("REASSESS", "review_basis_not_current", None, ()))
        after = ws.snapshot()
        self.assertNotEqual(after[ws.db.name], before[ws.db.name])
        for fixed in (ws.origin, ws.ledger_file):
            self.assertEqual(after[fixed.name], before[fixed.name])
        self.assertEqual(ws.cli("show")["generation"], latest.generation)
        ws.assert_no_runtime()

    def test_real_invalid_journal_is_hold_not_an_assumed_old_pin(self):
        ws, _, current, basis, causes = self.prepared(name="journal-negative", port="sensor", option="I2C2")
        before = ws.snapshot()
        # Alter only this disposable synthetic journal's checkpoint. P05
        # still opens the real read-only database and trusted origin.
        with closing(sqlite3.connect(ws.db)) as conn, conn:
            changed = conn.execute("UPDATE forge_seal SET checkpoint = ?", ("0" * 64,))
            self.assertEqual(changed.rowcount, 1)
        invalid = ws.snapshot()
        self.assertNotEqual(invalid[ws.db.name], before[ws.db.name])
        got = self.query(ws, current, basis, causes)
        self.assertEqual((got.state, got.reason, got.cut, got.round_id, got.options),
                         ("HOLD", "review_inputs_unverified", None, None, ()))
        self.assertEqual(ws.snapshot(), invalid)
        self.assert_advice_only(got)
        ws.assert_no_runtime()

    def test_no_scope_under_missing_or_conflicting_authority_and_no_proposal_self_registration(self):
        ws, _, current, basis, causes = self.prepared(name="guarded", port="sensor", option="I2C2")
        before = ws.snapshot()
        without_cases = replace(basis, authority=replace(basis.authority, cases=()))
        unknown = self.query(ws, current, without_cases, causes)
        self.assertEqual((unknown.state, unknown.reason, unknown.options[1].resource_reason),
                         ("HOLD", "alternative_comparison_unverified", "candidate_lock_binding_unverified"))
        wrong = replace(basis, objective_source=replace(basis.objective_source, revision="unregistered"))
        unwitnessed = replace(basis, alternate=replace(
            basis.alternate, requirements=basis.authority.reference_requirements))
        revoked = lambda allowed: iter((allowed, None)).__next__
        for result in (self.query(ws, current, wrong, causes), self.query(ws, current, unwitnessed, causes),
                       self.query(ws, current, basis, causes, targets=("port/sensor",)),
                       self.query(ws, current, basis, causes, transform=revoked)):
            self.assertEqual((result.state, result.round_id, result.options), ("HOLD", None, ()))
            self.assert_advice_only(result)
        ambiguous = self.query(ws, current, basis, (*causes, replace(causes[0], evidence_sha256="1" * 64)))
        self.assertEqual((ambiguous.state, ambiguous.reason, ambiguous.options),
                         ("HOLD", "trigger_evidence_unverified", ()))
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
