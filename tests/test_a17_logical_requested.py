"""Ordinary /2 continuity using independently retained synthetic host originals."""
from contextlib import closing
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
from unittest import TestCase

from forgepcb import logical_direction_triggers as triggers, logical_requested as request
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import digest
from forgepcb.source_checks import Source

import test_a11_logical_direction_triggers as synthetic


class RequestedScene:
    """Test host only; no production reader accepts this database or a locator."""

    def __init__(self, test):
        self.sample = synthetic.A11DirectionTriggers()
        self.sample.setup_project()
        test.addCleanup(self.sample.doCleanups)
        self.sample.targets = tuple(name for name in self.sample.targets if name != "check/power.timing")
        self.db = self.sample.ws.authored / "trusted synthetic request registry.sqlite"
        self.owner = request.RequestOwner("synthetic-authority", "requests-A", "subject-A", "initiator-A", "lineage-A")
        self.observations = []
        self.enabled = True
        self.retained_head = None
        with closing(sqlite3.connect(self.db)) as registry, registry:
            registry.executescript("""
                CREATE TABLE source(seq INTEGER PRIMARY KEY, slot TEXT, kind TEXT, original TEXT NOT NULL);
                CREATE TABLE permit(slot TEXT PRIMARY KEY, body TEXT NOT NULL);
            """)

    def snapshot(self):
        return self.sample.ws.snapshot(), self.db.read_bytes(), self.db.stat().st_mtime_ns

    def cut(self):
        f = self.sample
        origin, scope = f.scope()
        head = f.current
        return dict(origin=origin, project_id=head["project_id"], mode="run", pin=head["pin"],
                    generation=head["generation"], revision=head["revision"], event_checkpoint=head["event_checkpoint"],
                    scope_sha256=scope)

    def _rows(self, registry):
        return registry.execute("SELECT seq, slot, kind, original FROM source ORDER BY seq").fetchall()

    def register(self, slot, kind, row):
        with closing(sqlite3.connect(self.db)) as registry, registry:
            registry.execute("INSERT INTO source(slot,kind,original) VALUES(?,?,?)", (slot, kind, json.dumps(asdict(row))))
            head = digest(self._rows(registry))
        self.retained_head = head  # fixed by the owner after append, never learned from a read request

    def original(self, slot, *, reason_text="compare the sensor pad reserve"):
        cut = self.cut()
        reason = synthetic.original(request.REASON_REFERENCE, {"text": reason_text}, revision=slot)
        intent = synthetic.original(request.INTENT_REFERENCE, dict(format=request.INTENT_FORMAT,
            owner=asdict(self.owner), request_id=slot, target=dict(goal_id="configuration", port="sensor"),
            payload="compare the chosen sensor configuration", reason=asdict(reason.source), initial_cut=cut,
            **{key: cut[key] for key in ("origin", "project_id", "mode", "scope_sha256")}), revision=slot)
        self.register(slot, "reason", reason)
        self.register(slot, "intent", intent)
        return intent

    def issue(self, slot, intent, previous=None):
        cut = self.cut()
        row = synthetic.original(request.ISSUANCE_REFERENCE, dict(format=request.ISSUANCE_FORMAT,
            intent=asdict(intent.source), previous=None if previous is None else asdict(previous.source), cut=cut),
            revision=slot + "-" + str(cut["generation"]))
        self.register(slot, "issue", row)
        return row

    def permit(self, slot, intent, issued):
        permission = request.RequestPermission(self.owner, self.retained_head, intent.source, issued.source, self.cut()["pin"])
        with closing(sqlite3.connect(self.db)) as registry, registry:
            registry.execute("INSERT OR REPLACE INTO permit VALUES(?,?)", (slot, json.dumps(asdict(permission))))

    def observe(self, slot):
        def observe(store):
            self.observations.append(store)
            if not self.enabled:
                return None
            # One held independent source/permission observation. No fields
            # from the current display are inputs to the registry lookup.
            with closing(sqlite3.connect(self.db.resolve().as_uri() + "?mode=ro", uri=True)) as registry:
                registry.execute("BEGIN")
                raw = self._rows(registry)
                row = registry.execute("SELECT body FROM permit WHERE slot=?", (slot,)).fetchone()
            head = digest(raw)
            if row is None or head != self.retained_head:
                return None
            permit = json.loads(row[0])
            if permit["head_sha256"] != head:
                return None
            kinds = {"intent": [], "reason": [], "issue": []}
            for _, item, kind, original in raw:
                if item == slot:
                    record = json.loads(original)
                    kinds[kind].append(triggers.RegisteredTrigger(Source(**record["source"]), record["text"]))
            if len(kinds["intent"]) != 1 or len(kinds["reason"]) != 1:
                return None
            grant = self.sample.grant(store)
            originals = request.RequestOriginals(head, kinds["intent"][0], kinds["reason"][0], tuple(kinds["issue"]))
            return request.RequestedAccess(grant.continuation, grant.basis, self.sample.ws.db.resolve(), originals,
                request.RequestPermission(request.RequestOwner(**permit["owner"]), head,
                                          Source(**permit["intent"]), Source(**permit["issuance"]), permit["expected_pin"]))
        return observe

    def reopened(self):
        return ConfigurationService.open(self.sample.ws.db, self.sample.ws.origin,
                                         expected_pin=self.sample.current["pin"])


class A17RequestedReadTests(TestCase):
    def assert_held(self, read):
        self.assertIsNone(read.subject)
        self.assertEqual((read.followup.review.cut, read.followup.review.causes, read.followup.review.options),
                         (None, (), ()))
        self.assertEqual(read.followup.consumption_state, "UNVERIFIED_NO_CONSUMER_LEDGER")

    def test_registered_initial_and_explicit_next_generation_recompute_same_request(self):
        scene = RequestedScene(self)
        slot = "ordinary-req"
        intent = scene.original(slot)
        first = scene.issue(slot, intent)
        self.assert_held(request.read_requested(scene.reopened(), observe=scene.observe(slot)))  # no active permit
        scene.permit(slot, intent, first)
        fixed = scene.snapshot()
        initial = request.read_requested(scene.reopened(), observe=scene.observe(slot))
        self.assertEqual((initial.followup.state, initial.subject.state, initial.subject.issued_generations),
                         ("CURRENT", "INITIAL", 1))
        self.assertEqual(initial.followup.review.state, "RECONSIDER")
        self.assert_held(request.read_requested(scene.reopened(), observe=scene.observe("not-registered")))
        self.assertEqual(scene.snapshot(), fixed)

        scene.sample.confirmation("unrelated-to-request", **{"power.timing": "DISABLED"})
        self.assert_held(request.read_requested(scene.reopened(), observe=scene.observe(slot)))
        successor = scene.issue(slot, intent, first)
        self.assert_held(request.read_requested(scene.reopened(), observe=scene.observe(slot)))
        scene.permit(slot, intent, successor)
        fixed = scene.snapshot()
        scene.observations.clear()
        current = request.read_requested(scene.reopened(), observe=scene.observe(slot))
        self.assertEqual((current.followup.state, current.subject.state, current.subject.issued_generations),
                         ("CURRENT", "CONTINUED", 2))
        self.assertEqual(current.subject.item_sha, initial.subject.item_sha)
        self.assertNotEqual((current.subject.cut, current.subject.round_id), (initial.subject.cut, initial.subject.round_id))
        self.assertEqual(current.subject.cut.pin, scene.sample.current["pin"])
        cause, = current.followup.review.causes
        self.assertEqual((cause.kinds, cause.fact_id, cause.evidence_sha256),
                         (("REQUESTED",), initial.followup.review.causes[0].fact_id, successor.source.sha256))
        self.assertEqual(current.followup.consumption_state, "UNVERIFIED_NO_CONSUMER_LEDGER")
        self.assertFalse(current.followup.review.authorizes_adoption or current.followup.review.authorizes_dispatch
                         or current.followup.review.authorizes_release)
        self.assertGreaterEqual(len(scene.observations), 3)
        self.assertTrue(all(value is scene.observations[0] for value in scene.observations))
        self.assertEqual(scene.snapshot(), fixed)
        scene.sample.ws.assert_no_runtime()

    def test_skipped_generation_holds_and_separately_registered_new_request_can_read(self):
        scene = RequestedScene(self)
        slot = "earlier-request"
        intent = scene.original(slot)
        initial = scene.issue(slot, intent)
        scene.permit(slot, intent, initial)
        earlier = request.read_requested(scene.reopened(), observe=scene.observe(slot))
        self.assertEqual(earlier.subject.state, "INITIAL")
        scene.sample.confirmation("unrelated-first-step", **{"power.timing": "DISABLED"})
        scene.sample.confirmation("unrelated-second-step", **{"power.timing": "MANUAL"})
        endpoint = scene.issue(slot, intent, initial)
        scene.permit(slot, intent, endpoint)
        self.assert_held(request.read_requested(scene.reopened(), observe=scene.observe(slot)))
        new_slot = "independently-new-request"
        new_intent = scene.original(new_slot)  # same intent text, distinct registered request
        scene.permit(new_slot, new_intent, scene.issue(new_slot, new_intent))
        fresh = request.read_requested(scene.reopened(), observe=scene.observe(new_slot))
        self.assertEqual(fresh.subject.state, "INITIAL")
        self.assertNotEqual(fresh.subject.item_sha, earlier.subject.item_sha)

    def test_terminal_withdrawal_hides_current_request_without_altering_legacy(self):
        scene = RequestedScene(self)
        slot = "withdrawn-request"
        intent = scene.original(slot)
        scene.permit(slot, intent, scene.issue(slot, intent))
        observe = scene.observe(slot)
        fixed = scene.snapshot()
        first = request.read_requested(scene.reopened(), observe=observe)
        self.assertEqual(first.subject.state, "INITIAL")
        terminal = len(scene.observations)
        scene.observations.clear()

        def no_delivery(store):
            if len(scene.observations) + 1 == terminal:
                scene.enabled = False
            return observe(store)

        self.assert_held(request.read_requested(scene.reopened(), observe=no_delivery))
        self.assertEqual(len(scene.observations), terminal)
        self.assert_held(request.read_requested(scene.reopened()))
        legacy = scene.sample.request("ordinary-legacy")
        self.assertEqual(scene.sample.read(requested=(legacy,)).state, "CURRENT")
        self.assertEqual(scene.snapshot(), fixed)
