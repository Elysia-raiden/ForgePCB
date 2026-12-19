"""Real constrained hot publication, using only independently fixed fixture originals."""

from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, rule_inputs, timing_admission as hot, timing_obligation
from forgepcb.configuration_verification import dispatch_inputs
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult
from forgepcb.source_checks import Source
import test_a03_timing_link as reviewed


class TimingAdmissionTests(TestCase):
    def setUp(self):
        self.fixture = reviewed.TimingLinkTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture._build()
        self.root, self.db, origin, self.pin, self.anchor, self.catalog, self.inputs = self.fixture.scenario
        self.authority, self.head = hot.create(self.root / "timing-private.sqlite", issuer_id="synthetic-timing-control",
            origin=origin, project_id="demo", clock_domain="independent-fixture-ticks")
        self.store = self.authority.store_path

    def _clock(self, tick):
        return hot.TimingClock(self.authority.clock_domain, tick)

    def _write(self, fn, tick, **kwargs):
        with closing(sqlite3.connect(self.db)) as db:
            workspace = self.fixture._workspace(db)
            return fn(workspace, authority=self.authority, expected_head=self.head, clock=self._clock(tick), **kwargs)

    def _cold(self, fn, pin, **kwargs):
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            return fn(self.fixture._workspace(db), expected_pin=pin, authority=self.authority,
                      expected_head=self.head, **kwargs)

    def _grant(self, pin, anchor, evidence, name, *, open_at=1, close_at=50, expiry=100):
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            state = self.fixture._workspace(db).recover(expected=pin)
        plan, catalog, _ = dispatch_inputs(state)
        bound = plan["binding"]
        cut = hot.TimingCut(state["origin"], pin, state["checkpoint"], len(state["events"]),
            state["task"].generation, bound["project_id"], bound["revision"], bound["domain"],
            bound["mode"], bound["snapshot_sha256"], bound["catalog_sha256"])
        loaded = rule_inputs.precheck(state["inputs"]["logical"], catalog)
        row, = loaded["activations"]
        activation = check_plan.activation_key(loaded, row, generation=cut.task_generation)
        raw = canonical(reviewed._document(evidence)).encode("utf-8")
        source = Source("external-edge-original:" + name, "fixture:1", sha256(raw).hexdigest())
        return hot.ObservationGrant(name, cut, activation, anchor, source, open_at, close_at, expiry), raw

    def _register(self, grant, raw, tick):
        reply = self._write(hot.register, tick, grant=grant, edge_bytes=raw)
        self.assertEqual(reply["state"], "REGISTERED", reply)
        self.head = reply["head"]

    def _observe(self, grant, tick):
        reply = self._write(hot.observe, tick, expected_pin=grant.cut.workspace_pin, operation=grant.operation)
        self.assertEqual(reply["state"], "ACCEPTED", reply)
        self.head = reply["head"]
        result = self._cold(hot.read_observation, grant.cut.workspace_pin, operation=grant.operation)
        self.assertIs(type(result), hot.TimingAdmission)
        self.assertIs(type(result.result), CheckResult)
        self.assertEqual((result.cut, result.activation, result.anchor_source, result.edge_source, result.accepted_at),
                         (grant.cut, grant.activation, grant.anchor_source, grant.edge_source, tick))
        self.assertEqual(result.result_sha256, digest(asdict(result.result)))
        self.assertLess(result.registration_order, result.observation_order)
        return result

    def test_hot_registration_separates_source_observation_and_revoke_without_rewriting(self):
        root_before, budget = self.db.read_bytes(), self.fixture.ledger.audit()
        first, exact = self._grant(self.pin, self.anchor, self.inputs, "external-500")
        genesis = self.head
        empty = self._cold(hot.read_inventory, self.pin)
        self.assertEqual((empty.pending_operations, empty.observations), ((), ()))
        self.assertEqual(self._write(hot.observe, 2, expected_pin=self.pin, operation=first.operation)["reason"],
                         "timing_registration_unavailable")
        with patch.object(timing_obligation, "read", side_effect=AssertionError("registration evaluated outcome")):
            self._register(first, exact, 2)
        registered = self._cold(hot.read_inventory, self.pin)
        self.assertEqual((registered.head, registered.pending_operations, registered.observations),
                         (self.head, (first.operation,), ()))
        pass500 = self._observe(first, 4)
        self.assertEqual((pass500.result.verdict, pass500.registration_order, pass500.observation_order),
                         ("PASS", 1, 2))
        self.assertEqual(self._write(hot.observe, 4, expected_pin=self.pin, operation=first.operation),
                         dict(state="REPLAY", reason=None, head=self.head))
        self.assertEqual(self._cold(hot.read_inventory, self.pin).pending_operations, ())
        observed_head = self.head
        withdrawn = self._write(hot.revoke, 8, expected_cut=first.cut, operation=first.operation)
        self.assertEqual(withdrawn["state"], "REVOKED")
        self.head = withdrawn["head"]
        self.assertIsNone(hot.read_head(authority=self.authority, expected_head=observed_head))
        for before in (genesis, registered.head, observed_head, self.head):
            self.assertTrue(hot.verify_prefix(authority=self.authority, expected_head=self.head, prefix=before))
        self.assertFalse(hot.verify_prefix(authority=self.authority, expected_head=self.head,
                                           prefix=replace(observed_head, sha256="b" * 64)))
        self.assertFalse(hot.verify_prefix(authority=self.authority, expected_head=observed_head, prefix=genesis))
        self.assertEqual(self._cold(hot.read_observation, self.pin, operation=first.operation),
                         replace(pass500, revoked_at=8))
        self.assertEqual(self._write(hot.observe, 9, expected_pin=self.pin, operation=first.operation)["reason"],
                         "timing_registration_unavailable")
        self.assertEqual((self.db.read_bytes(), self.fixture.ledger.audit()), (root_before, budget))

        next_pin, source, packet = self.fixture._publish(self.pin, profile="300")
        second, exact = self._grant(next_pin, source, packet, "external-300")
        self._register(second, exact, 10)
        fail300 = self._observe(second, 11)
        issue, = fail300.result.findings
        self.assertEqual((fail300.result.verdict, issue.margin), ("FAIL", -200))
        report = hot.read_history(authority=self.authority, expected_head=self.head)
        self.assertEqual(report.observations, (replace(pass500, revoked_at=8), fail300))
        self.assertEqual(self._cold(hot.read_inventory, next_pin).observations, (fail300,))
        self.assertIsNone(self._cold(hot.read_inventory, self.pin))
        self.assertIsNone(hot.read_head(authority=replace(self.authority, issuer_id="foreign"), expected_head=self.head))

    def test_empty_wrong_generation_wrong_source_and_late_never_launder_a_receipt(self):
        exact, raw = self._grant(self.pin, self.anchor, self.inputs, "ordinary", close_at=10)
        cold = self._cold(hot.read_inventory, self.pin)
        checks = (
            (exact, raw + b"\n", "timing_edge_original_unverified"),
            (replace(exact, cut=replace(exact.cut, task_generation=21)), raw, "timing_cut_mismatch"),
            (replace(exact, activation=replace(exact.activation, generation=21)), raw,
             "timing_registration_unverified"),
            (replace(exact, edge_source=Source("empty", "1", sha256(b"").hexdigest())),
             b"", "timing_edge_original_unverified"),
        )
        for grant, data, reason in checks:
            self.assertEqual(self._write(hot.register, 2, grant=grant, edge_bytes=data)["reason"], reason)
            self.assertEqual(self._cold(hot.read_inventory, self.pin), cold)
        empty, data = self._grant(self.pin, self.anchor, self.inputs | {"traces": ()}, "no-observation")
        self.assertEqual(self._write(hot.register, 2, grant=empty, edge_bytes=data)["reason"],
                         "timing_edge_observation_empty")
        substituted, data = self._grant(self.pin, self.anchor, self.inputs | {
            "traces": self.inputs["traces"][:-1]}, "different-packet-same-anchor")
        self._register(substituted, data, 2)
        self.assertEqual(self._write(hot.observe, 3, expected_pin=self.pin, operation=substituted.operation)["reason"],
                         "review_originals_mismatch")
        withdrawn = self._write(hot.revoke, 4, expected_cut=substituted.cut, operation=substituted.operation)
        self.head = withdrawn["head"]
        self.assertEqual(self._cold(hot.read_inventory, self.pin).observations, ())
        self._register(exact, raw, 5)
        self.assertEqual(self._write(hot.observe, 10, expected_pin=self.pin, operation=exact.operation)["reason"],
                         "timing_observation_outside_window")
        self.assertEqual(self._cold(hot.read_inventory, self.pin).pending_operations, (exact.operation,))
        withdrawn = self._write(hot.revoke, 11, expected_cut=exact.cut, operation=exact.operation)
        self.head = withdrawn["head"]
        self.assertEqual(self._cold(hot.read_inventory, self.pin).pending_operations, ())

        begin, authority, packet = self.fixture._publish(self.pin, profile="missing")
        missing, data = self._grant(begin, authority, packet, "independent-missing")
        self._register(missing, data, 12)
        admitted = self._observe(missing, 13)
        self.assertEqual(admitted.result.verdict, "UNKNOWN")
        self.assertIn("missing_trace", admitted.result.gap)

    def test_real_competing_config_commit_between_evaluation_and_hot_append_is_rejected(self):
        grant, raw = self._grant(self.pin, self.anchor, self.inputs, "race")
        self._register(grant, raw, 2)
        head, pending = self.head, self.store.read_bytes()
        evaluate = timing_obligation.read
        newer = []

        def advance_after_evaluation(*args, **kwargs):
            result = evaluate(*args, **kwargs)
            self.assertEqual(result["status"], "PASS")
            newer.append(self.fixture._publish(self.pin, profile="300")[0])
            return result

        # The only hook forces a real external config CLI mutation between
        # actual timing evaluation and acquisition of the actual SQLite guard.
        with patch.object(timing_obligation, "read", side_effect=advance_after_evaluation):
            reply = self._write(hot.observe, 4, expected_pin=self.pin, operation=grant.operation)
        self.assertEqual(reply, {"state": "HOLD", "reason": "timing_workspace_pin_not_current", "head": None})
        self.assertEqual(self.store.read_bytes(), pending)
        self.assertEqual(hot.read_head(authority=self.authority, expected_head=head), head)
        self.assertEqual(self._cold(hot.read_inventory, newer[0]).observations, ())
        self.assertEqual(hot.read_history(authority=self.authority, expected_head=head).pending_operations,
                         (grant.operation,))
