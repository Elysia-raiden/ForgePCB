"""A10 independently retained host material and actual cold Workspace review."""
from dataclasses import asdict, replace
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from forgepcb import boundary, configuration_compare as compare, configuration_service as shared, logical_continuation as p04
from forgepcb import logical_direction_followup as followup, logical_direction_review as p05
from forgepcb.boundary_questions import ActionRequest
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.project import digest
from forgepcb.resource_conflicts import PortLock
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from forgepcb.transactions import Workspace

from a08_si5l_fixture import ROOT, cli_env, json_bytes
import test_a08_p05_logical_direction_review as authored


def retained_fixture_authorize(store, material):
    """Test-only trusted host replay of separately retained input, not of advice."""
    scope = p04.Access(store, material["project_id"], material["pin"], ("configuration",),
                       ("port/debug", "port/console", "port/sensor"), ("title",))
    review = material["basis"]
    author = review["authority"]

    def lock(row):
        return PortLock(**(row | {"source": Source(**row["source"])}))

    def action(row):
        declaration = row["action"]
        return ActionRequest(row["action_id"], boundary.ReviewInterface(
            boundary.ActionScope(**declaration["scope"]), declaration["interface"]),
            tuple(map(tuple, row["require"])))

    cases = []
    for row in author["cases"]:
        if row["extra_actions"]:
            raise ValueError("unrelated material is not part of this fixture")
        cases.append(compare.CaseEvidence(row["requirements_sha256"], tuple(map(lock, row["locks"]))))
    authority = compare.ComparisonAuthority(**(author | {
        "library_source": Source(**author["library_source"]),
        "user_locks": tuple(map(lock, author["user_locks"])),
        "required_actions": tuple(map(action, author["required_actions"])), "cases": tuple(cases)}))
    limits = review["limits"]
    boundary_basis = boundary.Boundary(**(limits | {"facts": tuple(
        boundary.Fact(**(row | {"modes": tuple(row["modes"])})) for row in limits["facts"])}))
    basis = p05.Basis(review["pin"], review["generation"], Source(**review["objective_source"]),
                      authority, boundary_basis, compare.Candidate(**review["alternate"]))
    return p05.Access(scope, tuple(p05.Cause(**row) for row in material["causes"]), basis)


class A10LogicalDirectionFollowup(unittest.TestCase):
    def setUp(self):
        fixture = authored.A08P05DirectionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.ws, self.service, self.current, self.basis, _ = fixture.prepared(
            name="a10-advisory", port="sensor", option="I2C2")
        event, = self.current["events"]
        self.cause = p05.Cause("MILESTONE", "commit/" + event["event_id"], digest(event), self.current["pin"])

    def grant(self, store, *, causes=None, basis=None, pin=None):
        access = p04.Access(store, self.ws.inputs["project"], pin or self.current["pin"], ("configuration",),
                            ("port/debug", "port/console", "port/sensor"), ("title",))
        return p05.Access(access, (self.cause,) if causes is None else causes, basis or self.basis)

    def assert_not_disclosed(self, result, reason):
        self.assertEqual(result.reason, reason)
        self.assertEqual(result.consumption_state, "UNVERIFIED_NO_CONSUMER_LEDGER")
        self.assertEqual((result.review.cut, result.review.round_id, result.review.causes, result.review.options),
                         (None, None, (), ()))

    def test_hosted_milestone_uses_current_event_and_real_p04_p05_and_recomputes_cold(self):
        ws = self.ws
        before = ws.snapshot()
        first = followup.read_milestone(self.service, authorize=self.grant)
        self.assertEqual((first.state, first.reason, first.consumption_state),
                         ("CURRENT", "verified_milestone_recomputed", "UNVERIFIED_NO_CONSUMER_LEDGER"))
        self.assertEqual(first.review, self.service.direction_review(authorize=self.grant))
        self.assertEqual((first.review.state, first.review.cut.pin), ("RECONSIDER", self.current["pin"]))
        self.assertEqual((first.review.causes[0].fact_id, first.review.causes[0].evidence_sha256),
                         (self.cause.fact_id, self.cause.evidence_sha256))
        self.assertEqual(len(self.current["events"]), 1)
        self.assertEqual(followup.read_milestone(
            self.service, authorize=lambda s: self.grant(s, causes=(self.cause, self.cause))), first)
        self.assertFalse(first.review.authorizes_adoption or first.review.authorizes_dispatch
                         or first.review.authorizes_release)

        # Simulate the local trusted host retaining its already authorized
        # material, not a previous output/ack/cursor. A fresh interpreter then
        # opens the actual DB + anchor and recomputes through the production API.
        path = ws.write("independent-retained-p05-host-input", dict(
            project_id=ws.inputs["project"], pin=self.current["pin"], basis=asdict(self.basis),
            causes=[asdict(self.cause)]))
        script = """
from dataclasses import asdict
import json
from pathlib import Path
import sys
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_followup import read_milestone
from test_a10_logical_direction_followup import retained_fixture_authorize
db, origin, original = map(Path, sys.argv[1:])
material = json.loads(original.read_bytes())
service = ConfigurationService.open(db, origin, expected_pin=material["pin"])
result = read_milestone(service, authorize=lambda store: retained_fixture_authorize(store, material))
print(json.dumps(asdict(result), ensure_ascii=True))
"""
        env = cli_env()
        env["PYTHONPATH"] = str(ROOT / "tests")
        child = subprocess.run([sys.executable, "-B", "-c", script, str(ws.db), str(ws.origin), str(path)],
                               cwd=ROOT, env=env, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stderr), (0, ""), child.stdout)
        self.assertEqual(json.loads(child.stdout), json.loads(json_bytes(asdict(first))))
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_a_label_or_stale_event_does_not_make_a_milestone_and_mixed_causes_do_not_slip_through(self):
        ws = self.ws
        before = ws.snapshot()
        for altered in (replace(self.cause, fact_id="commit/" + "0" * 64),
                        replace(self.cause, evidence_sha256="0" * 64),
                        replace(self.cause, expected_pin="0" * 64)):
            rejected = followup.read_milestone(self.service, authorize=lambda s: self.grant(s, causes=(altered,)))
            self.assertEqual(rejected.state, "HOLD")
            self.assert_not_disclosed(rejected, "milestone_not_verified")
        for kind in ("ANOMALY", "PERIODIC", "REQUESTED"):
            with self.subTest(kind=kind):
                external = replace(self.cause, kind=kind)
                denied = followup.read_milestone(self.service, authorize=lambda s: self.grant(
                    s, causes=(self.cause, external)))
                self.assertEqual(denied.state, "HOLD")
                self.assert_not_disclosed(denied, "independent_trigger_source_unavailable")
        self.assert_not_disclosed(followup.read_milestone(self.service, authorize=None),
                                  "current_review_authority_unavailable")
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_actual_competing_task_edit_during_delivery_does_not_keep_the_prior_milestone(self):
        ws = self.ws
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            task = store.recover(expected=self.current["pin"])["task"]
        new = replace(task, generation=task.generation + 1,
                      locks=(*task.locks, ("logical", "drawing", "交付前真实外部锁")))
        candidate = ws.write("delivery-competing-lock", encode(new))
        before = ws.snapshot()
        callbacks = []

        def current(store):
            callbacks.append(store)
            if len(callbacks) == 2:
                ws.cli("replace-task", "--task", candidate, "--pin", self.current["pin"])
            return self.grant(store)

        result = followup.read_milestone(self.service, authorize=current)
        self.assertEqual(len(callbacks), 2)
        self.assertEqual(result.state, "REASSESS")
        self.assert_not_disclosed(result, "review_basis_not_current")
        after = ws.cli("show")
        self.assertEqual((after["generation"], after["events"]), (new.generation, self.current["events"]))
        finished = ws.snapshot()
        self.assertNotEqual(finished[ws.db.name], before[ws.db.name])
        for fixed in (ws.origin, ws.ledger_file):
            self.assertEqual(finished[fixed.name], before[fixed.name])
        ws.assert_no_runtime()

    def _probe_after_real_terminal_recovery(self, changed, *, mutate=None):
        recover, anchor = Workspace.recover, shared._anchor
        order, reads = [], []
        after_second = []
        shifted = False

        def authorize(store):
            order.append("grant")
            reads.append(store)
            granted = self.grant(store)
            return changed(granted) if shifted else granted

        def real_recover(store, *args, **kwargs):
            nonlocal shifted
            result = recover(store, *args, **kwargs)
            order.append("recovered")
            if len(reads) == 2:
                self.assertIs(store, reads[0])
                after_second.append(result["pin"])
                if len(after_second) == 2:
                    # First completed replay is the milestone's own check;
                    # second is P05's actual terminal replay. The real P0
                    # pin and all engineering facts are unchanged.
                    shifted = True
                    if mutate is not None:
                        mutate()
            return result

        def read_anchor(path):
            found = anchor(path)
            order.append("anchor checked")
            return found

        with patch.object(Workspace, "recover", real_recover), patch.object(shared, "_anchor", read_anchor):
            actual = followup.read_milestone(self.service, authorize=authorize)
        self.assertTrue(shifted)
        self.assertEqual(after_second, [self.current["pin"]] * 2)
        self.assertTrue(all(handle is reads[0] for handle in reads))
        return actual, order, len(reads)

    def test_same_pin_authority_revoked_during_real_terminal_recovery_cannot_deliver_review(self):
        before = self.ws.snapshot()
        result, order, calls = self._probe_after_real_terminal_recovery(lambda _: None)
        self.assertEqual(result.state, "HOLD")
        self.assert_not_disclosed(result, "current_review_authority_unavailable")
        self.assertEqual(calls, 3)
        self.assertEqual(order[-3:], ["recovered", "anchor checked", "grant"])
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_terminal_grant_availability_cannot_replace_the_proven_scope_basis_or_cause(self):
        def changed_scope(old):
            return replace(old, continuation=replace(old.continuation, targets=("port/console",)))

        def changed_basis(old):
            # Change the host's original mutable nested input in place, not
            # just the reference. No new proposed candidate may authorize a
            # body already computed for the original one.
            old.basis.alternate.requirements["ports"]["sensor"]["instances"] = ["I2C1"]
            return old

        def changed_cause(old):
            return replace(old, causes=(replace(self.cause, evidence_sha256="f" * 64),))

        original = self.basis.alternate.requirements["ports"]["sensor"]["instances"][:]
        before = self.ws.snapshot()
        for edit in (changed_scope, changed_basis, changed_cause):
            with self.subTest(edit=edit.__name__):
                try:
                    actual, order, calls = self._probe_after_real_terminal_recovery(edit)
                    self.assert_not_disclosed(actual, "current_review_authority_unavailable")
                    self.assertEqual((actual.state, calls), ("HOLD", 3))
                    self.assertEqual(order[-3:], ["recovered", "anchor checked", "grant"])
                finally:
                    self.basis.alternate.requirements["ports"]["sensor"]["instances"] = original[:]
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_terminal_anchor_change_is_withheld_before_asking_for_delivery_authority(self):
        before = self.ws.snapshot()
        def replace_anchor():
            self.ws.origin.write_bytes(b"0" * 64 + b"\n")

        actual, order, calls = self._probe_after_real_terminal_recovery(lambda grant: grant, mutate=replace_anchor)
        self.assert_not_disclosed(actual, "workspace_binding_unavailable")
        self.assertEqual((actual.state, calls), ("HOLD", 2))
        self.assertEqual(order[-2:], ["recovered", "anchor checked"])
        after = self.ws.snapshot()
        anchor = self.ws.origin.name
        self.assertNotEqual(before.pop(anchor), after.pop(anchor))
        self.assertEqual(before, after)
        self.ws.assert_no_runtime()

    def test_current_host_revocation_or_new_real_task_lock_cannot_deliver_the_old_review(self):
        ws = self.ws
        before = ws.snapshot()
        calls = []
        def revoked(store):
            calls.append(store)
            return self.grant(store) if len(calls) == 1 else None
        denied = followup.read_milestone(self.service, authorize=revoked)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        self.assert_not_disclosed(denied, "current_review_authority_unavailable")
        self.assertEqual(ws.snapshot(), before)

        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            task = store.recover(expected=self.current["pin"])["task"]
        rebind = replace(task, generation=task.generation + 1,
                         locks=(*task.locks, ("logical", "drawing", "新版明确保护图面事实")))
        ws.cli("replace-task", "--pin", self.current["pin"], "--task", ws.write("new-lock", encode(rebind)))
        after = ws.cli("show")
        self.assertEqual((after["revision"], after["events"]), (self.current["revision"], self.current["events"]))
        stable = ws.snapshot()
        moved = followup.read_milestone(self.service, authorize=self.grant)
        self.assertEqual(moved.state, "REASSESS")
        self.assert_not_disclosed(moved, "review_basis_not_current")
        repinned = followup.read_milestone(self.service, authorize=lambda s: self.grant(
            s, pin=after["pin"], causes=(replace(self.cause, expected_pin=after["pin"]),),
            basis=replace(self.basis, pin=after["pin"], generation=after["generation"])))
        self.assertEqual(repinned.state, "HOLD")
        self.assert_not_disclosed(repinned, "milestone_not_verified")
        self.assertEqual(ws.snapshot(), stable)
        ws.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
