"""A11 host-sourced trigger facts through real configuration P05/Workspace."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

from a08_si5l_fixture import ROOT, cli_env, json_bytes
from forgepcb import configuration_service as shared, logical_continuation as p04
from forgepcb import logical_direction_review as p05, logical_direction_triggers as triggers
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from forgepcb.transactions import Workspace
import test_a08_p05_logical_direction_review as authored
from test_a10_logical_direction_followup import retained_fixture_authorize


_PORTS = ("port/debug", "port/console", "port/sensor")
_CHECKS = ("check/power.timing", "check/circuit.early_sim")


def original(reference, body, revision="host-asset-1"):
    text = json_bytes(body).decode("utf-8")
    return triggers.RegisteredTrigger(Source(reference, revision, sha256(text.encode("utf-8")).hexdigest()), text)


def revise(row, *, revision="host-asset-2", **fields):
    return original(row.source.reference, json.loads(row.text) | fields, revision=revision)


def recovered_issuer(store, material):
    """Test-only independently retained host inputs, not previously rendered advice."""
    base = retained_fixture_authorize(store, material)
    access = replace(base.continuation, targets=tuple(material["targets"]))

    def registered(row):
        return triggers.RegisteredTrigger(Source(**row["source"]), row["text"])

    return triggers.TriggerAccess(access, base.basis, tuple(map(registered, material["requested"])),
                                  registered(material["periodic"]) if material["periodic"] else None,
                                  material["milestone"])


class A11DirectionTriggers(TestCase):
    def setup_project(self, port="sensor", option="I2C2", requested_pads=("1", "20")):
        fixture = authored.A08P05DirectionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.ws, self.service, self.current, self.basis, _ = fixture.prepared(
            name="a11-independent", port=port, option=option, requested_pads=requested_pads)
        self.targets = (*_PORTS, *_CHECKS)
        self.baseline = self.current.copy()

    def grant(self, workspace, *, requested=(), periodic=None, milestone=False, targets=None):
        access = p04.Access(workspace, self.ws.inputs["project"], self.current["pin"], ("configuration",),
                            targets if targets is not None else self.targets, ("title",))
        return triggers.TriggerAccess(access, self.basis, requested, periodic, milestone)

    def scope(self):
        # For the test, this is the host's independent control inputs fixed
        # before the UI/read request. Nothing is signed from a returned review.
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            access = self.grant(store).continuation
            return store.origin, triggers.trigger_scope_sha256(access, mode="run",
                                                               objective_source=self.basis.objective_source)

    def request(self, id="host-request-1"):
        origin, scope = self.scope()
        head = self.current
        return original(triggers.REQUEST_REFERENCE, dict(format=triggers.REQUEST_FORMAT, request_id=id,
                        cut=dict(origin=origin, project_id=head["project_id"], pin=head["pin"], mode="run",
                                 generation=head["generation"], revision=head["revision"],
                                 event_checkpoint=head["event_checkpoint"], scope_sha256=scope)))

    def policy(self, *, threshold=2, targets=("check/power.timing",), head=None):
        _, scope = self.scope()
        head = head or self.baseline
        return original(triggers.PERIODIC_REFERENCE, dict(format=triggers.PERIODIC_FORMAT, policy_id="host-period",
                        threshold=threshold, targets=targets, scope_sha256=scope,
                        baseline=dict(workspace_pin=head["pin"], revision=head["revision"],
                                      sequence=len(head["events"]), generation=head["generation"],
                                      event_checkpoint=head["event_checkpoint"])))

    def read(self, **kwargs):
        return triggers.read_triggers(self.service, authorize=lambda workspace: self.grant(workspace, **kwargs))

    def rebase(self):
        """Issuer independently reissues the same material for a real new cut."""
        self.current = self.ws.cli("show")
        revision, authority = self.current["revision"], self.basis.authority
        actions = tuple(replace(req, action=replace(req.action, scope=replace(req.action.scope, revision=revision)))
                        for req in authority.required_actions)
        self.basis = replace(self.basis, pin=self.current["pin"], generation=self.current["generation"],
                             limits=replace(self.basis.limits, revision=revision),
                             authority=replace(authority, revision=revision, required_actions=actions))

    def confirmation(self, action, **check_changes):
        snap = self.current
        draft = self.ws.draft(pair=("USART2", "I2C1"))
        draft["checks"] = {key: row["execution"] for key, row in snap["configuration"]["checks"].items()
                           if row["setting_source"] == "draft"} | check_changes
        probe = self.service.preview(draft, expected_pin=snap["pin"])
        self.assertTrue(probe["can_confirm"], probe["confirmation_blockers"])
        receipt = self.service.confirm(draft, expected_pin=snap["pin"], preview_digest=probe["preview_digest"],
                                       actor="fixture-current-operator", operation_id=action)
        self.assertEqual(receipt["state"], "COMMITTED")
        self.rebase()
        return (draft, snap["pin"], probe["preview_digest"], receipt)

    def assert_no_material(self, result, reason=None):
        if reason:
            self.assertEqual(result.reason, reason)
        self.assertEqual((result.review.cut, result.review.causes, result.review.options, result.review.round_id),
                         (None, (), (), None))
        self.assertEqual(result.consumption_state, "UNVERIFIED_NO_CONSUMER_LEDGER")

    def test_registered_requests_merge_real_milestone_and_retain_no_adoption(self):
        self.setup_project()
        before = self.ws.snapshot()
        request, second = self.request(), self.request("host-request-2")
        yes = self.read(requested=(request, second, request), milestone=True)
        self.assertEqual((yes.state, yes.review.state), ("CURRENT", "RECONSIDER"))
        self.assertEqual(yes.review.cut.pin, self.current["pin"])
        causes = {row.fact_id: row for row in yes.review.causes}
        self.assertEqual(len(causes), 3)
        self.assertEqual(causes["request/host-request-1"].evidence_sha256, request.source.sha256)
        self.assertEqual(causes["request/host-request-2"].kinds, ("REQUESTED",))
        self.assertEqual(causes["commit/" + self.current["events"][0]["event_id"]].kinds, ("MILESTONE",))
        self.assertEqual(yes, self.read(requested=(second, request), milestone=True))
        # A display-only candidate ID is not independent new evidence.
        old_basis = self.basis
        self.basis = replace(self.basis, alternate=replace(self.basis.alternate, candidate_id="relabeled-for-display"))
        renamed = self.read(requested=(request, second), milestone=True)
        self.assertEqual(renamed.review.round_id, yes.review.round_id)
        self.assertEqual(renamed.review.causes, yes.review.causes)
        self.basis = old_basis
        self.assertFalse(yes.review.authorizes_adoption or yes.review.authorizes_dispatch or yes.review.authorizes_release)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

        self.setup_project(port="console", option="USART1")
        rejected_change = self.read(requested=(self.request(),))
        self.assertEqual((rejected_change.state, rejected_change.review.state, rejected_change.review.reason),
                         ("CURRENT", "RETAIN", "alternative_blocked"))
        self.assertFalse(rejected_change.review.authorizes_adoption)
        self.ws.assert_no_runtime()

    def test_wrong_scope_pin_or_false_original_does_not_publish_even_with_true_milestone(self):
        self.setup_project()
        actual = self.request()
        claims = json.loads(actual.text)["cut"]
        initial = self.ws.snapshot()
        for item, value in (("origin", "0" * 64), ("pin", "0" * 64), ("project_id", "other"),
                            ("scope_sha256", "0" * 64), ("generation", True), ("mode", "sleep"),
                            ("event_checkpoint", "0" * 64), ("revision", "wrong")):
            with self.subTest(field=item):
                forged = revise(actual, cut=claims | {item: value})
                self.assert_no_material(self.read(requested=(forged,), milestone=True),
                                        "requested_cut_or_scope_unverified")
        forged_source = replace(actual, text=actual.text + " ")
        self.assert_no_material(self.read(requested=(forged_source,), milestone=True),
                                "independent_trigger_original_unverified")
        unsupported = triggers.TriggerAccess(None, self.basis, (actual,))
        self.assert_no_material(triggers.read_triggers(self.service, authorize=lambda _: unsupported),
                                "current_review_authority_unavailable")
        self.assert_no_material(self.read(), "independent_trigger_source_unavailable")
        # Two registered originals reusing a stable request identity but
        # disagreeing in exact bytes cannot coalesce into a valid cause.
        altered_text = actual.text + "\n"
        alternate = triggers.RegisteredTrigger(
            Source(actual.source.reference, "independent-conflicting-copy",
                   sha256(altered_text.encode()).hexdigest()), altered_text)
        self.assert_no_material(self.read(requested=(actual, alternate)), "conflicting_or_invalid_trigger_evidence")
        self.assertEqual(self.ws.snapshot(), initial)

    def test_effective_scoped_config_commits_not_tasks_unrelated_check_preview_or_retry(self):
        self.setup_project()
        threshold = self.policy()
        start = self.read(periodic=threshold)
        self.assert_no_material(start, "periodic_threshold_not_reached")
        self.assertEqual(start.periodic, triggers.PeriodicProgress("WAITING", 0, 2, 0))
        self.assertEqual((start.progress_cut.project_id, start.progress_cut.pin, start.progress_cut.revision,
                          start.progress_cut.generation, start.progress_cut.event_checkpoint),
                         tuple(self.current[field] for field in
                               ("project_id", "pin", "revision", "generation", "event_checkpoint")))
        self.assertIsNone(start.review.cut)

        # An actual configuration event on another (authorized read) check
        # is not an event in the threshold's own approved count scope.
        self.confirmation("outside-count-scope", **{"circuit.early_sim": "AUTO"})
        unrelated = self.read(periodic=threshold)
        self.assertEqual(unrelated.periodic, start.periodic)
        self.assertEqual(unrelated.reason, start.reason)

        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=self.current["pin"])["task"]
        new = replace(task, generation=task.generation + 1)
        self.ws.cli("replace-task", "--task", self.ws.write("not-an-effective-commit", encode(new)),
                    "--pin", self.current["pin"])
        self.rebase()
        rotated = self.read(periodic=threshold)
        self.assertEqual(rotated.periodic, start.periodic)
        self.assertEqual(rotated.progress_cut.pin, self.current["pin"])
        self.assertNotEqual(rotated.progress_cut, start.progress_cut)

        draft, pin, preview, committed = self.confirmation("first-in-scope", **{"power.timing": "DISABLED"})
        first = self.read(periodic=threshold)
        self.assertEqual(first.periodic, triggers.PeriodicProgress("WAITING", 1, 2, 0))
        before = self.ws.snapshot()
        retry = self.service.confirm(draft, expected_pin=pin, preview_digest=preview,
                                     actor="fixture-current-operator", operation_id="first-in-scope")
        self.assertEqual(retry, committed)
        abandoned = self.ws.draft(pair=("USART2", "I2C1"))
        self.service.preview(abandoned, expected_pin=self.current["pin"])
        self.assertEqual(self.read(periodic=threshold).periodic, first.periodic)
        self.assertEqual(self.ws.snapshot(), before)

        self.confirmation("second-in-scope", **{"power.timing": "MANUAL"})
        due = self.read(periodic=threshold)
        self.assertEqual((due.state, due.review.state), ("CURRENT", "RECONSIDER"))
        self.assertEqual(due.periodic, triggers.PeriodicProgress("DUE", 2, 2, 1))
        self.assertEqual(due.progress_cut, due.review.cut)
        reason, = due.review.causes
        self.assertEqual(reason.kinds, ("PERIODIC",))
        self.assertEqual(due, self.read(periodic=threshold))

        joint = self.read(periodic=threshold, requested=(self.request(),))
        self.assertEqual({row.kinds for row in joint.review.causes}, {("PERIODIC",), ("REQUESTED",)})
        self.assertIn(reason, joint.review.causes)
        last_due_pin = due.review.cut.pin
        self.confirmation("irrelevant-when-due", **{"circuit.early_sim": "DISABLED"})
        same_evidence = self.read(periodic=threshold)
        self.assertNotEqual(same_evidence.review.cut.pin, last_due_pin)
        self.assertEqual((same_evidence.review.causes, same_evidence.periodic), (due.review.causes, due.periodic))

        self.confirmation("third-in-scope", **{"power.timing": "DISABLED"})
        partial = self.read(periodic=threshold)
        self.assertEqual(partial.periodic, triggers.PeriodicProgress("DUE", 3, 2, 1))
        self.assertEqual(partial.review.causes, due.review.causes)
        self.confirmation("fourth-in-scope", **{"power.timing": "MANUAL"})
        newest = self.read(periodic=threshold)
        self.assertEqual(newest.periodic, triggers.PeriodicProgress("DUE", 4, 2, 2))
        self.assertNotEqual(newest.review.causes, due.review.causes)
        self.ws.assert_no_runtime()

    def test_policy_count_scope_and_exact_baseline_must_be_verifiable(self):
        self.setup_project()
        valid = self.policy()
        old = json.loads(valid.text)["baseline"]
        fixes = (
            (revise(valid, baseline=old | {"workspace_pin": "0" * 64}), "periodic_baseline_unverified"),
            (revise(valid, baseline=old | {"event_checkpoint": "0" * 64}), "periodic_baseline_unverified"),
            (revise(valid, baseline=old | {"sequence": True}), "periodic_baseline_unverified"),
            (revise(valid, baseline=old | {"sequence": 0}), "periodic_baseline_unverified"),
            (revise(valid, scope_sha256="0" * 64), "periodic_scope_or_threshold_unverified"),
            (revise(valid, threshold=True), "periodic_scope_or_threshold_unverified"),
            (revise(valid, targets=["configuration"]), "periodic_scope_or_threshold_unverified"),
            (revise(valid, targets=["port/not-approved"]), "periodic_scope_or_threshold_unverified"),
        )
        files = self.ws.snapshot()
        for bogus, reason in fixes:
            self.assert_no_material(self.read(periodic=bogus), reason)
        # Permission to name a stable check cannot prove that it exists in
        # the recovered scoped facts. Do not report a false zero count.
        self.targets += ("check/not-registered",)
        missing = self.read(periodic=self.policy(threshold=1, targets=("check/not-registered",)))
        self.assert_no_material(missing, "periodic_scope_trace_unverified")
        self.assertIsNone(missing.periodic)
        self.assertEqual(self.ws.snapshot(), files)
        self.ws.assert_no_runtime()

    def test_replaced_objective_withholds_due_and_waiting_registered_policy_progress(self):
        self.setup_project()
        due, waiting = self.policy(threshold=1), self.policy(threshold=2)
        self.confirmation("effective-before-delist", **{"power.timing": "DISABLED"})
        self.assertEqual(self.read(periodic=due).periodic, triggers.PeriodicProgress("DUE", 1, 1, 1))
        self.assertEqual(self.read(periodic=waiting).periodic,
                         triggers.PeriodicProgress("WAITING", 1, 2, 0))
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=self.current["pin"])["task"]
        still_registered = replace(task, generation=task.generation + 1)
        self.ws.cli("replace-task", "--task", self.ws.write("carry-current-objective", encode(still_registered)),
                    "--pin", self.current["pin"])
        self.rebase()
        withheld_due = self.read(periodic=due)
        self.assert_no_material(withheld_due, "current_logical_context_unverified")
        self.assertIsNone(withheld_due.periodic)
        self.assertIsNone(withheld_due.progress_cut)
        below = self.read(periodic=waiting)
        self.assertEqual(below.periodic, triggers.PeriodicProgress("WAITING", 1, 2, 0))
        self.assertEqual(below.progress_cut.pin, self.current["pin"])
        task = still_registered
        registered = self.basis.objective_source
        self.assertIn(registered, {source for source, _ in task.sources})
        changed = replace(task, generation=task.generation + 1,
                          sources=tuple(row for row in task.sources if row[0] != registered))
        old_pin, old_revision = self.current["pin"], self.current["revision"]
        self.ws.cli("replace-task", "--task", self.ws.write("delist-current-objective", encode(changed)),
                    "--pin", old_pin)
        self.rebase()
        self.assertNotEqual(self.current["pin"], old_pin)
        self.assertEqual(self.current["revision"], old_revision)
        self.assertEqual(self.current["generation"], task.generation + 1)
        # The trusted test host extends the same scope to the new pin and
        # still supplies both genuine policies, but the task no longer does.
        before = self.ws.snapshot()
        for policy in (due, waiting):
            with self.subTest(threshold=json.loads(policy.text)["threshold"]):
                hold = self.read(periodic=policy)
                self.assertIsNone(hold.periodic, hold)
                self.assertIsNone(hold.progress_cut)
                self.assert_no_material(hold, "review_inputs_unverified")
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_same_pin_terminal_revocation_holds_request_or_verified_waiting_count(self):
        self.setup_project()
        recover, anchor = Workspace.recover, shared._anchor
        for fields, revoke_after in (({"requested": (self.request(),)}, 2), ({"periodic": self.policy()}, 1)):
            with self.subTest(fields=tuple(fields)):
                calls, reads, order = [], [], []
                allowed = True

                def authorize(store):
                    calls.append(store)
                    order.append("authorize")
                    return self.grant(store, **fields) if allowed else None

                def recover_then_revoke(store, *args, **kwargs):
                    nonlocal allowed
                    restored = recover(store, *args, **kwargs)
                    if len(calls) == revoke_after:
                        reads.append(restored["pin"])
                        if len(reads) == 2:
                            allowed = False
                    order.append("recover")
                    return restored

                def anchor_order(path):
                    original = anchor(path)
                    order.append("custody")
                    return original

                initial = self.ws.snapshot()
                with (patch.object(Workspace, "recover", recover_then_revoke),
                      patch.object(shared, "_anchor", anchor_order)):
                    revoked = triggers.read_triggers(self.service, authorize=authorize)
                self.assertEqual(reads, [self.current["pin"]] * 2)
                self.assertEqual(len(calls), revoke_after + 1)
                self.assertEqual(order[-3:], ["recover", "custody", "authorize"])
                self.assertIsNone(revoked.periodic)
                self.assert_no_material(revoked, "current_review_authority_unavailable")
                self.assertEqual(self.ws.snapshot(), initial)
                self.ws.assert_no_runtime()

    def test_cold_host_reads_same_request_and_due_threshold_without_consumption(self):
        self.setup_project()
        old = self.ws.initial  # First independently established cut (before initial config).
        policy = self.policy(threshold=1, targets=("port/sensor",), head=old)
        request = self.request()
        actual = self.read(periodic=policy, requested=(request,), milestone=True)
        self.assertEqual(actual.periodic, triggers.PeriodicProgress("DUE", 1, 1, 1))
        self.assertEqual(actual.review.state, "RECONSIDER")
        before = self.ws.snapshot()
        path = self.ws.write("independent-a11-registered-input", dict(
            project_id=self.ws.inputs["project"], pin=self.current["pin"], targets=self.targets,
            basis=asdict(self.basis), causes=[], requested=[asdict(request)], periodic=asdict(policy), milestone=True))
        child = """
from dataclasses import asdict
import json
from pathlib import Path
import sys
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_triggers import read_triggers
from test_a11_logical_direction_triggers import recovered_issuer
db, origin, contract = map(Path, sys.argv[1:])
registry = json.loads(contract.read_bytes())
service = ConfigurationService.open(db, origin, expected_pin=registry["pin"])
result = read_triggers(service, authorize=lambda store: recovered_issuer(store, registry))
print(json.dumps(asdict(result), ensure_ascii=True))
"""
        env = cli_env()
        env["PYTHONPATH"] = str(ROOT / "tests")
        result = subprocess.run([sys.executable, "-B", "-c", child, str(self.ws.db), str(self.ws.origin), str(path)],
                                cwd=ROOT, env=env, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((result.returncode, result.stderr), (0, ""), result.stdout)
        self.assertEqual(json.loads(result.stdout), json.loads(json_bytes(asdict(actual))))
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()
