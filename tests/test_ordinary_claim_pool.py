"""Versioned ordinary claim tests; genuine synthetic Workspace and one real budget file."""
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
import shutil
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import rule_inputs
from forgepcb.context_ledger import Ledger
from forgepcb.project import digest
from forgepcb.source_checks import Source
from forgepcb.transactions import Workspace
from forgepcb.verification_service import ClaimAuthority, ClaimGrant, ClaimTerminal
import test_verification_service as public


class OrdinaryClaimTests(TestCase):
    def setUp(self, *, budget=public.BUDGET, steps=()):
        from tempfile import TemporaryDirectory
        location = TemporaryDirectory()
        self.addCleanup(location.cleanup)
        self.root = Path(location.name)
        self.path = self.root / "only-pool.db"
        self.fixture = public.ServiceTests()
        self.fixture.path = self.root
        self.fixture.db = self.root / "ws.db"
        self.fixture.conn = sqlite3.connect(self.fixture.db)
        self.addCleanup(self.fixture.conn.close)
        self.workspace = self.fixture.workspace(*steps)
        self.budget = budget
        self.ledger = Ledger.create_claim_pool(self.path, self.budget, origin=self.workspace.origin)
        self.pool = self.ledger.claim_pool
        self.scene = "current:A"
        self.rules = (public.NATIVE,)
        self.control = None
        self.issue_from_independent_fixture()

    def issue_from_independent_fixture(self):
        # The holder has its own Workspace connection, exact known tail, and
        # preselected public rules. No values are filled from service jobs.
        pinned = self.workspace.recover()["pin"]
        with closing(sqlite3.connect(self.fixture.db)) as connection:
            holder = Workspace(connection, self.workspace.origin)
            owned = holder.recover(expected=pinned)
            data = owned["inputs"]["native"]
            plan = rule_inputs.precheck(data, self.rules, mode=owned["task"].mode)
            grants = []
            for row in plan["activations"]:
                if row["execution"] != "READY":
                    continue
                source = Source("local pre-held eligibility record", "1",
                                digest(["fixture control grant", pinned, row["scope"], self.scene]))
                grants.append(ClaimGrant("native", row["check_id"], row["scope"], row["validator_version"],
                                         row["input_hash"], digest(["forgepcb.ordinary-runtime/2", []]), source))
            self.control = ClaimAuthority(self.pool, pinned, digest(asdict(owned["task"])), self.scene, tuple(grants))

    def service(self, *, workspace=None, ledger=None, policy=public.POLICY):
        return public.start(workspace or self.workspace, ledger or self.ledger, self.rules,
                            observe=lambda: self.scene, runtime=None, policy=policy,
                            ordinary_authority=lambda: self.control)

    def reopen(self):
        return Ledger(self.path, self.budget, expected=self.ledger.audit()["checkpoint"], claim_pool=self.pool)

    def test_same_obligation_after_controller_rebuild_and_recost_cannot_reissue(self):
        warm = self.service()
        for scene in ("current:B", "current:A"):
            self.scene = scene
            self.issue_from_independent_fixture()
            warm.sync()
        old, wire = warm.claim()
        opened = self.ledger.audit()
        self.assertEqual(len(opened["actions"]), 1)
        with closing(sqlite3.connect(self.fixture.db)) as connection:
            cold = self.service(workspace=Workspace(connection, self.workspace.origin),
                                ledger=self.reopen(), policy=replace(public.POLICY, estimate_micros=7))
            self.assertIsNone(cold.claim())
            self.assertEqual(cold.claim_status["status"], "RECONCILE")
            self.assertEqual(cold.finish(old, public.response(wire)), "not_dispatched_or_duplicate")
        self.assertEqual(self.ledger.audit(), opened)
        self.assertEqual((opened["calls"], opened["held_micros"], opened["rows"][0]["state"]),
                         (1, 5, "RESERVED"))

    def test_skips_unresolved_but_leaves_separate_real_target_available(self):
        case_other = replace(public.NATIVE, rule_id="W-OTHER", selector=replace(public.NATIVE.selector, objects=("copper/route-b",)))
        self.rules = (public.NATIVE, case_other)
        self.issue_from_independent_fixture()
        self.assertEqual(len(self.control.grants), 2)
        first = self.service().claim()
        self.assertIsNotNone(first)
        with closing(sqlite3.connect(self.fixture.db)) as connection:
            cold = self.service(workspace=Workspace(connection, self.workspace.origin), ledger=self.reopen())
            second = cold.claim()
            self.assertIsNotNone(second)
            self.assertNotEqual(first, second)
            self.assertEqual(cold.claim_status["status"], "CLAIMED")
        audit = self.ledger.audit()
        self.assertEqual(audit["calls"], 2)
        self.assertEqual(len({a["slot"] for a in audit["actions"]}), 2)

    def test_independent_current_authority_and_original_pool_binding(self):
        originally = self.control
        self.control = None
        service = self.service()
        self.assertIsNone(service.claim())
        self.assertEqual(service.claim_status["status"], "AUTHORITY")
        self.control = replace(originally, pin="1" * 64)
        self.assertIsNone(service.claim())
        self.assertEqual(service.claim_status["status"], "AUTHORITY")
        self.control = originally
        alternate = self.root / "byte-copy.db"
        shutil.copyfile(self.path, alternate)
        with self.assertRaises(ValueError):
            Ledger(alternate, self.budget, expected=self.ledger.audit()["checkpoint"], claim_pool=self.pool)
        with self.assertRaises(ValueError):
            Ledger(self.path, self.budget)
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_after_commit_withdraws_ticket_without_retry_or_refund(self):
        service = self.service()
        old = self.control
        actual_reserve = self.ledger._reserve_claim

        def lose_authority(*args, **kwargs):
            actual_reserve(*args, **kwargs)
            self.control = None
        with patch.object(self.ledger, "_reserve_claim", side_effect=lose_authority):
            self.assertIsNone(service.claim())
        self.assertEqual(service.claim_status, {"status": "RECONCILE", "reason": "committed_without_delivery"})
        held = self.ledger.audit()
        self.assertEqual((held["calls"], held["held_micros"], len(held["actions"])), (1, 5, 1))
        self.assertEqual(len(service._running), 0)
        self.control = old
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit(), held)

    def test_live_retry_and_independent_termination_are_not_cold_replay(self):
        warm = self.service()
        job, payload = warm.claim()
        (grant,) = self.control.grants
        self.control = replace(self.control, grants=(replace(grant, kind="retry", previous=digest(job)),))
        with closing(sqlite3.connect(self.fixture.db)) as connection:
            cold = self.service(workspace=Workspace(connection, self.workspace.origin), ledger=self.reopen())
            self.assertIsNone(cold.claim())
            self.assertEqual(cold.claim_status["reason"], "live_retry_not_verified")
        warm.cancel(job)
        warm.retry(job)
        successor, second = warm.claim()
        self.assertNotEqual(job, successor)
        self.assertEqual(self.ledger.audit()["held_micros"], 10)
        self.assertEqual(warm.finish(job, public.response(payload)), "not_current_running")
        result = public.response(second)
        self.assertEqual(warm.finish(successor, result), "ACCEPTED")
        recheck = ClaimTerminal(digest(successor), digest(asdict(result)),
                                Source("separate holder's approved terminal receipt", "1", digest("approved offline terminal")))
        self.control = replace(self.control, grants=(replace(grant, kind="recheck", previous=digest(successor),
                                                          terminal=recheck),))
        with closing(sqlite3.connect(self.fixture.db)) as connection:
            cold = self.service(workspace=Workspace(connection, self.workspace.origin), ledger=self.reopen())
            third, _ = cold.claim()
            self.assertNotEqual(third, successor)
            self.assertIsNone(cold.claim())
            self.assertEqual(cold.finish(successor, result), "not_dispatched_or_duplicate")
        trail = self.ledger.audit()
        self.assertEqual([x["kind"] for x in trail["actions"]], ["first", "retry", "recheck"])
        self.assertEqual((trail["calls"], trail["held_micros"]), (3, 9))


class TightOrdinaryClaimTests(TestCase):
    def test_stale_precheck_followed_by_known_budget_denial_is_budget(self):
        bank = OrdinaryClaimTests()
        bank.setUp(budget=replace(public.BUDGET, max_cost_micros=5))
        self.addCleanup(bank.doCleanups)
        one = public.NATIVE
        two = replace(one, rule_id="W-OTHER", selector=replace(one.selector, objects=("copper/route-b",)))
        bank.rules = (one, two)
        bank.issue_from_independent_fixture()
        ours = public.start(bank.workspace, bank.ledger, (one,), observe=lambda: bank.scene, runtime=None,
                            ordinary_authority=lambda: bank.control)
        competitor_ledger = bank.reopen()
        actual = bank.ledger._reserve_claim
        attempts = []
        other_ticket = []

        def real_elsewhere_before_first_reserve(*args, **kwargs):
            attempts.append(kwargs["expected"])
            if len(attempts) == 1:
                with closing(sqlite3.connect(bank.fixture.db)) as db:
                    other = public.start(Workspace(db, bank.workspace.origin), competitor_ledger, (two,),
                                         observe=lambda: bank.scene, runtime=None,
                                         ordinary_authority=lambda: bank.control)
                    other_ticket.append(other.claim())
                    self.assertIsNotNone(other_ticket[0])
            return actual(*args, **kwargs)

        with patch.object(bank.ledger, "_reserve_claim", side_effect=real_elsewhere_before_first_reserve):
            self.assertIsNone(ours.claim())
        self.assertEqual(ours.claim_status, {"status": "BUDGET", "reason": "budget_reservation_denied"})
        self.assertEqual(len(set(attempts)), 2)
        saved = bank.ledger.audit()
        self.assertEqual((saved["calls"], saved["held_micros"], len(saved["actions"])), (1, 5, 1))
        self.assertEqual(saved["rows"][0]["operation"], digest(other_ticket[0][0]))


class PublicationCutTests(TestCase):
    def test_real_workspace_advance_before_local_publication_retains_only_reservation(self):
        bank = OrdinaryClaimTests()
        bank.setUp(steps=("prepared title edit",))
        self.addCleanup(bank.doCleanups)
        old_pin = bank.control.pin
        new_pin = []
        reserved = []
        real_reserve = bank.ledger._reserve_claim

        def observe():
            if reserved and not new_pin:
                with closing(sqlite3.connect(bank.fixture.db)) as db:
                    writer = Workspace(db, bank.workspace.origin)
                    target, approval = bank.fixture.approvals[0]
                    writer.commit_logical(target, replace(approval, pin=old_pin))
                    new_pin.append(writer.recover()["pin"])
            return bank.scene

        service = public.start(bank.workspace, bank.ledger, bank.rules, observe=observe, runtime=None,
                               ordinary_authority=lambda: bank.control)

        def after_durable_reservation(*args, **kwargs):
            real_reserve(*args, **kwargs)
            reserved.append(bank.ledger.audit())

        with patch.object(bank.ledger, "_reserve_claim", side_effect=after_durable_reservation):
            self.assertIsNone(service.claim())
        self.assertEqual(new_pin, [bank.workspace.recover()["pin"]])
        self.assertNotEqual(new_pin[0], old_pin)
        self.assertEqual(service.claim_status, {"status": "RECONCILE", "reason": "committed_without_delivery"})
        self.assertFalse(service._running)
        self.assertEqual(len(reserved), 1)
        after = bank.ledger.audit()
        self.assertEqual(after, reserved[0])
        self.assertEqual((after["calls"], len(after["actions"]), after["held_micros"]), (1, 1, 5))


class ClaimObservationFailureTests(TestCase):
    def test_ordinary_reader_failure_before_and_after_commit_has_a_fresh_status(self):
        bank = OrdinaryClaimTests()
        bank.setUp()
        self.addCleanup(bank.doCleanups)
        failing = []

        def observe():
            if failing:
                raise RuntimeError("synthetic observer is temporarily unavailable")
            return bank.scene

        service = public.start(bank.workspace, bank.ledger, bank.rules, observe=observe, runtime=None,
                               ordinary_authority=lambda: bank.control)
        failing.append("before")
        empty = bank.ledger.audit()
        self.assertIsNone(service.claim())
        self.assertEqual(service.claim_status, {"status": "AUTHORITY", "reason": "current_cut_unverified"})
        self.assertEqual(bank.ledger.audit(), empty)

        failing.clear()
        real_reserve = bank.ledger._reserve_claim

        def then_lose_observation(*args, **kwargs):
            real_reserve(*args, **kwargs)
            failing.append("after")

        with patch.object(bank.ledger, "_reserve_claim", side_effect=then_lose_observation):
            self.assertIsNone(service.claim())
        self.assertEqual(service.claim_status, {"status": "RECONCILE", "reason": "committed_without_delivery"})
        self.assertFalse(service._running)
        held = bank.ledger.audit()
        self.assertEqual((held["calls"], len(held["actions"]), held["held_micros"]), (1, 1, 5))
        failing.clear()
        self.assertIsNone(service.claim())
        self.assertEqual(bank.ledger.audit(), held)


class WarmRetryChainTests(TestCase):
    def setUp(self):
        bank = self.bank = OrdinaryClaimTests()
        bank.setUp()
        self.addCleanup(bank.doCleanups)
        self.service = bank.service()
        self.first = self.service.claim()
        assert self.first is not None
        self.original, = bank.control.grants

    def retry(self, ticket, ordinal):
        bank = self.bank
        previous = ticket[0]
        assert self.service.cancel(previous).state == "CANCELLED"
        next_job = self.service.retry(previous)
        source = Source("independent local retry decision", str(ordinal), digest(["retry", ordinal, previous]))
        bank.control = replace(bank.control, grants=(replace(self.original, kind="retry",
                               previous=digest(previous), source=source),))
        return next_job.job_id

    def test_each_local_retry_link_can_claim_and_late_results_keep_their_bookings(self):
        bank = self.bank
        tickets = [self.first]
        for n in (1, 2, 3):
            want = self.retry(tickets[-1], n)
            fresh = self.service.claim()
            self.assertIsNotNone(fresh)
            self.assertEqual(fresh[0], want)
            tickets.append(fresh)
            audit = bank.ledger.audit()
            self.assertEqual((audit["calls"], audit["held_micros"]), (n + 1, (n + 1) * 5))
            self.assertTrue(all(r["actual"] is None and r["state"] == "RESERVED" for r in audit["rows"]))
            self.assertIsNone(self.service.claim())
        actions = bank.ledger.audit()["actions"]
        self.assertEqual([a["previous"] for a in actions], [None, *(digest(t[0]) for t in tickets[:-1])])
        for i, fee in ((1, 1), (0, 2), (2, 3)):
            old, wire = tickets[i]
            self.assertEqual(self.service.finish(old, public.response(wire, cost=fee)), "not_current_running")
            self.assertEqual(self.service.get(tickets[-1][0]).state, "RUNNING")
        self.assertEqual(self.service.finish(tickets[-1][0], public.response(tickets[-1][1], cost=4)), "ACCEPTED")
        audit = bank.ledger.audit()
        self.assertEqual((audit["held_micros"], [r["actual"] for r in audit["rows"]]), (10, [2, 1, 3, 4]))
        self.assertEqual(len(actions), len(audit["actions"]))

    def test_cold_or_incomplete_or_wrong_order_is_not_a_live_retry(self):
        bank = self.bank
        self.retry(self.first, 1)
        second = self.service.claim()
        self.assertIsNotNone(second)
        want = self.retry(second, 2)
        two = bank.ledger.audit()
        with closing(sqlite3.connect(bank.fixture.db)) as connection:
            cold = bank.service(workspace=Workspace(connection, bank.workspace.origin), ledger=bank.reopen())
            self.assertIsNone(cold.claim())
            self.assertEqual(cold.claim_status["reason"], "live_retry_not_verified")
        a, b = digest(self.first[0]), digest(second[0])
        reserve = bank.ledger._reserve_claim
        for invalid in ((b,), (a, b), (b, a, b)):
            def broken(row, **kwargs):
                return reserve(row, **(kwargs | {"live_retry_chain": invalid}))
            with patch.object(bank.ledger, "_reserve_claim", side_effect=broken):
                self.assertIsNone(self.service.claim())
            self.assertEqual(self.service.claim_status["reason"], "retry_lineage_unverified")
            self.assertEqual(bank.ledger.audit(), two)
        self.assertEqual(self.service.claim()[0], want)

    def test_earlier_uncertain_action_is_not_waived_by_a_live_chain(self):
        bank = self.bank
        self.retry(self.first, 1)
        second = self.service.claim()
        self.assertIsNotNone(second)
        bank.ledger._finish(digest(self.first[0]), None, None)
        before = bank.ledger.audit()
        self.retry(second, 2)
        self.assertIsNone(self.service.claim())
        self.assertEqual(self.service.claim_status["reason"], "matching_unresolved_claim")
        self.assertEqual(bank.ledger.audit(), before)
