"""Independently scoped P04 re-open over an actual shared-service Workspace."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access, Cut, read
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from forgepcb.transactions import WorkspacePinMismatch

from a08_si5l_fixture import ROOT, Si5lWorkspace, cli_env, json_bytes


TARGETS = ("port/console", "port/debug", "port/sensor", "check/power.timing")
PROTECTED = ("title", "drawing")


class A08P04ContinuationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name)
        self.ws = Si5lWorkspace(self, self.stage)
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=self.ws.initial["pin"])
        draft = self.ws.draft(pair=self.ws.inputs["primary_pair"],
                             locks={"console": self.ws.inputs["locked_console"]})
        p0 = self.ws.initial["pin"]
        preview = self.service.preview(draft, expected_pin=p0)
        self.first = self.service.confirm(draft, expected_pin=p0, preview_digest=preview["preview_digest"],
                                          actor=self.ws.inputs["actors"]["workbench"], operation_id="p04-initial")
        self.current = self.ws.cli("show")

    def authority(self, ws, snapshot, **override):
        args = dict(project_id=self.ws.inputs["project"], expected_pin=snapshot["pin"],
                    requirement_ids=("configuration",), targets=TARGETS, protected_objects=PROTECTED)
        return Access(ws, **(args | override))

    def context(self, current, prior=None, **scope):
        # Actual existing audit opener uses an independent anchor and mode=ro.
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as workspace:
            grant = self.authority(workspace, current, **scope)
            return read(workspace, current_authorization=lambda: grant, prior=prior)

    def external_cold_context(self, current, prior):
        code = """
from dataclasses import asdict
import json, sys
from pathlib import Path
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.logical_continuation import Access, Cut, read
db, anchor, packed = sys.argv[1:]
payload = json.loads(packed)
with open_circuit_audit_workspace(Path(db), Path(anchor)) as store:
    grant = Access(store, payload["project_id"], payload["pin"], ("configuration",),
                   tuple(payload["targets"]), tuple(payload["protected"]))
    print(json.dumps(asdict(read(store, current_authorization=lambda: grant,
                                prior=Cut(**payload["prior"]))), ensure_ascii=True))
"""
        packed = json_bytes(dict(project_id=self.ws.inputs["project"], pin=current["pin"],
                                 targets=TARGETS, protected=PROTECTED, prior=asdict(prior))).decode()
        proc = subprocess.run([sys.executable, "-S", "-B", "-c", code,
            str(self.ws.db), str(self.ws.origin), packed], cwd=ROOT, env=cli_env(),
            capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""))
        return json.loads(proc.stdout)

    def supplement(self):
        draft = self.ws.draft(pair=self.ws.inputs["supplement_pair"])
        pin = self.current["pin"]
        preview = self.service.preview(draft, expected_pin=pin)
        saved = self.service.confirm(draft, expected_pin=pin, preview_digest=preview["preview_digest"],
                                     actor=self.ws.inputs["actors"]["model"], operation_id="p04-related-edit")
        return saved, self.ws.cli("show")

    def test_fresh_and_duplicate_reads_then_related_delta_from_a_true_host_supplement(self):
        ws = self.ws
        before = ws.snapshot()
        prior = self.context(self.current)
        self.assertEqual((prior.state, prior.reasons), ("CONTEXT", ()))
        self.assertEqual((prior.cut.pin, prior.cut.generation, prior.cut.event_checkpoint),
                         (self.current["pin"], self.current["generation"], self.current["event_checkpoint"]))
        self.assertEqual([(row.requirement_id, row.text) for row in prior.goals],
                         [("configuration", "在独立来源与父版约束下配置接口")])
        self.assertEqual([(row.object_id, row.reason) for row in prior.object_locks], [("title", "不得修改图签")])
        resources = {row.port: row for row in prior.resource_locks}
        self.assertEqual({port: (item.state, item.instance) for port, item in resources.items()},
                         {"console": ("CURRENT", "USART2"), "debug": ("CURRENT", "SWD"),
                          "sensor": ("NO_LOCK_IN_CURRENT_CONFIGURATION", None)})
        loc = resources["console"].source
        self.assertEqual((loc.locator, loc.confirmation_event),
                         ("/locks/console", self.first["event"]["event_id"]))
        self.assertEqual(resources["debug"].source.sha256, ws.policy.sha256)
        self.assertEqual((prior.workspace_next_action, prior.next_action),
                         ("fresh_approval_and_preflight", "inspect_required_evidence_without_dispatch"))
        self.assertEqual(self.context(self.current), prior)
        repeated = self.context(self.current, prior.cut)
        self.assertEqual(repeated.state, "CONTEXT")
        self.assertTrue(all(item.changed_ids == () and item.events == () for item in repeated.targets))
        self.assertEqual(self.context(self.current, prior.cut), repeated)
        self.assertEqual(ws.snapshot(), before)

        edit, latest = self.supplement()
        stable = ws.snapshot()
        for fixed in (ws.origin, ws.ledger_file):
            self.assertEqual(before[fixed.name], stable[fixed.name])
        got = self.context(latest, prior.cut)
        self.assertEqual((got.state, got.reasons, got.next_action),
                         ("REASSESS", ("task_generation_changed", "related_input_changed"),
                          "reassess_current_inputs_before_proposing"))
        self.assertEqual(got.cut.generation, prior.cut.generation + 1)
        targets = {item.name: item for item in got.targets}
        sensor, = targets["port/sensor"].events
        self.assertEqual(sensor.event_id, edit["event"]["event_id"])
        self.assertEqual(set(sensor.changed_ids), {"port/sensor", "mode/run"})
        for other in ("port/console", "port/debug", "check/power.timing"):
            self.assertEqual((targets[other].changed_ids, targets[other].events), ((), ()))
        self.assertEqual(got.resource_locks, prior.resource_locks)
        self.assertEqual(self.external_cold_context(latest, prior.cut), json.loads(json_bytes(asdict(got))))
        self.assertEqual(self.context(latest, prior.cut), got)
        self.assertEqual(ws.snapshot(), stable)
        ws.assert_no_runtime()

    def test_real_same_revision_task_replacement_surfaces_new_goal_and_hard_lock_not_old_authority(self):
        ws = self.ws
        prior = self.context(self.current)
        old_proposal = ws.draft(pair=ws.inputs["supplement_pair"])
        old_preview = self.service.preview(old_proposal, expected_pin=prior.cut.pin)
        self.assertTrue(old_preview["can_confirm"])
        with open_circuit_audit_workspace(ws.db, ws.origin) as workspace:
            old = workspace.recover(expected=prior.cut.pin)["task"]
        old_policy = next(text for key, text in old.sources if key == ws.policy)
        policy = json.loads(old_policy)
        policy["checks"][ws.inputs["optional"]]["default"] = "MANUAL"
        raw = json_bytes(policy)
        authority = Source(ws.policy.reference, "p04-independent-replacement", sha256(raw).hexdigest())
        updated = replace(old, generation=old.generation + 1,
                          requirements=(("configuration", "检查更改后的复用来源"),
                                        ("unrequested", "PRIVATE_UNRELATED_GOAL")),
                          locks=(*old.locks, ("logical", "drawing", "新任务硬锁：图纸对象")),
                          sources=tuple((key, text) for key, text in old.sources if key != ws.policy)
                                  + ((authority, raw.decode()),))
        ws.cli("replace-task", "--task", ws.write("p04-rebind", encode(updated)), "--pin", prior.cut.pin)
        latest = ws.cli("show")
        self.assertEqual((latest["revision"], latest["event_checkpoint"], latest["events"]),
                         (self.current["revision"], self.current["event_checkpoint"], self.current["events"]))
        accepted = ws.snapshot()
        with self.assertRaises(WorkspacePinMismatch):
            self.service.confirm(old_proposal, expected_pin=prior.cut.pin, preview_digest=old_preview["preview_digest"],
                                 actor=ws.inputs["actors"]["model"], operation_id="p04-discard-old-suggestion")
        self.assertEqual(ws.snapshot(), accepted)
        changed = self.context(latest, prior.cut)
        self.assertEqual(changed.state, "REASSESS")
        self.assertEqual(set(changed.reasons), {"task_generation_changed", "task_goal_changed",
                                              "task_locks_changed", "task_sources_changed",
                                              "target_projection_unverified"})
        self.assertEqual([row.text for row in changed.goals], ["检查更改后的复用来源"])
        self.assertEqual({row.object_id: row.reason for row in changed.object_locks},
                         {"title": "不得修改图签", "drawing": "新任务硬锁：图纸对象"})
        self.assertTrue(all(row.state == "UNVERIFIED" and row.source is None for row in changed.resource_locks))
        self.assertTrue(all(row.changed_ids is None and row.events is None for row in changed.targets))
        self.assertNotIn("PRIVATE_UNRELATED_GOAL", str(changed))
        self.assertEqual(self.external_cold_context(latest, prior.cut), json.loads(json_bytes(asdict(changed))))
        self.assertEqual(ws.snapshot(), accepted)

        # Restore exactly the earlier task assumptions, without deleting the
        # real intervening rebind. Comparing only endpoint TaskPackages would
        # wrongly claim that neither the goals, sources nor locks moved.
        restored = replace(old, generation=updated.generation + 1)
        ws.cli("replace-task", "--task", ws.write("p04-rebound-back", encode(restored)), "--pin", latest["pin"])
        again = ws.cli("show")
        self.assertEqual((again["revision"], again["events"]), (self.current["revision"], self.current["events"]))
        round_trip = self.context(again, prior.cut)
        self.assertEqual(round_trip.state, "REASSESS")
        self.assertTrue({"task_goal_changed", "task_locks_changed", "task_sources_changed"} <= set(round_trip.reasons))
        self.assertEqual(round_trip.goals, prior.goals)
        ws.assert_no_runtime()

    def test_related_a_to_b_to_a_keeps_both_real_events_even_with_no_net_difference(self):
        ws = self.ws
        old = self.context(self.current)
        middle, after = self.supplement()
        back = ws.draft(pair=ws.inputs["primary_pair"])
        actual = self.service.preview(back, expected_pin=after["pin"])
        self.assertTrue(actual["can_confirm"])
        latest_commit = self.service.confirm(back, expected_pin=after["pin"],
                                             preview_digest=actual["preview_digest"],
                                             actor=ws.inputs["actors"]["model"], operation_id="p04-return-sensor")
        latest = ws.cli("show")
        before = ws.snapshot()
        recovered = self.context(latest, old.cut)
        target = next(item for item in recovered.targets if item.name == "port/sensor")
        self.assertEqual(target.changed_ids, ())
        self.assertEqual([e.event_id for e in target.events],
                         [middle["event"]["event_id"], latest_commit["event"]["event_id"]])
        self.assertEqual(recovered.state, "REASSESS")
        self.assertIn("related_input_changed", recovered.reasons)
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_real_competing_commit_after_projection_does_not_release_a_moved_cut(self):
        ws = self.ws
        old = self.context(self.current)
        before = ws.snapshot()
        genuine = []
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            grant = self.authority(store, self.current)
            permissions = iter(("initial", "final"))

            def authorized():
                if next(permissions) == "final":
                    # An independent actual service commit between projection
                    # and delivery, not a mutated or supplied event dict.
                    genuine.append(self.supplement())
                return grant

            got = read(store, current_authorization=authorized, prior=old.cut)
        (real_event, current), = genuine
        self.assertEqual((got.state, got.reasons, got.cut, got.targets),
                         ("UNAVAILABLE", ("workspace_unverified",), None, ()))
        self.assertEqual(current["events"], [self.first["event"],
                                             json.loads(json_bytes(real_event["event"]))])
        after = ws.snapshot()
        self.assertNotEqual(after[ws.db.name], before[ws.db.name])
        for fixed in (ws.origin, ws.ledger_file):
            self.assertEqual(after[fixed.name], before[fixed.name])
        ws.assert_no_runtime()

    def test_untrusted_or_stale_authority_and_prior_cannot_be_promoted(self):
        ws = self.ws
        old = self.context(self.current)
        baseline = ws.snapshot()
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            good = self.authority(store, self.current)
            for lookup in (None, lambda: old.cut, lambda: self.authority(store, self.current, project_id="wrong")):
                reply = read(store, current_authorization=lookup, prior=old.cut)
                self.assertEqual((reply.state, reply.cut, reply.goals, reply.targets), ("UNAVAILABLE", None, (), ()))
            changed = iter((good, None))
            revoked = read(store, current_authorization=lambda: next(changed), prior=old.cut)
            self.assertEqual((revoked.state, revoked.cut), ("UNAVAILABLE", None))
            bogus = replace(old.cut, pin="0" * 64, generation=True)
            check = read(store, current_authorization=lambda: good, prior=bogus)
            self.assertEqual((check.state, check.reasons), ("REASSESS", ("prior_cut_unverified",)))
            self.assertTrue(all(row.changed_ids is None for row in check.targets))
            with self.assertRaises(ValueError):
                self.authority(store, self.current, targets=("configuration",))
        narrowed = self.context(self.current, old.cut, targets=("port/console",), protected_objects=())
        self.assertEqual(narrowed.reasons, ("prior_cut_unverified",))
        self.assertEqual((narrowed.object_locks, [item.name for item in narrowed.targets]), ((), ["port/console"]))

        other_dir = self.stage / "same project name independent Workspace"
        other_dir.mkdir()
        other = Si5lWorkspace(self, other_dir)
        with open_circuit_audit_workspace(other.db, other.origin) as independent:
            wrong_store = self.authority(independent, self.current)
            with open_circuit_audit_workspace(ws.db, ws.origin) as store:
                self.assertEqual(read(store, current_authorization=lambda: wrong_store, prior=old.cut).state,
                                 "UNAVAILABLE")
            real_grant = self.authority(independent, other.initial)
            bad_prior = read(independent, current_authorization=lambda: real_grant, prior=old.cut)
            self.assertIn("prior_cut_unverified", bad_prior.reasons)
            self.assertNotEqual(bad_prior.cut.scope_sha256, old.cut.scope_sha256)
        self.assertEqual(ws.snapshot(), baseline)
        _, latest = self.supplement()
        before = ws.snapshot()
        self.assertEqual(self.context(self.current, old.cut).state, "UNAVAILABLE")
        self.assertEqual(self.context(latest, old.cut).state, "REASSESS")
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()


if __name__ == "__main__":
    unittest.main()
