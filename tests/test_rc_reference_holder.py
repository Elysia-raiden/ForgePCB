"""Synthetic checks for local RC run consumption and card publication."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from hashlib import sha256
import math
from threading import Barrier, Event
import unittest
from unittest.mock import patch

from forgepcb._rc_reference import holder
from forgepcb._rc_reference.rc_measure import Branch, Intersection, Point, Result, Source
from forgepcb._rc_reference.reference_view import Phase, Selection
from forgepcb._rc_reference.run_port import RunPort


RUN = "a1" * 16
NEXT = "a2" * 16
WAIT = 5


def digest(data):
    return sha256(data).hexdigest()


def role_digest(run, role):
    return digest(f"synthetic retained rows for {run} / {role}".encode("ascii"))


def result_for(run):
    """Supply already-measured shapes; never call the numerical measurement."""
    ac_source = Source(f"{run}/ac/result.tsv", role_digest(run, "ac"))
    step_source = Source(f"{run}/step/result.tsv", role_digest(run, "step"))
    ac = Intersection("ac_minus_3db", ac_source, "Hz", "V/V", "magnitude",
                      1 / math.sqrt(2), Point(0, 1, (1, 0)), Point(1, 2, (0, 0)))
    names = (("step_input_50", "source_voltage", 0.5),
             ("step_output_63_2", "output_voltage", -math.expm1(-1)),
             ("step_output_90", "output_voltage", 0.9),
             ("step_output_99", "output_voltage", 0.99))
    step = tuple(Intersection(name, step_source, "s", "V", channel, threshold,
                              Point(2*i, 2*i, (0, 0)), Point(2*i+1, 2*i+1, (1, 1)))
                 for i, (name, channel, threshold) in enumerate(names))
    return Result("MEASURED", None, None, Branch("MEASURED", intersections=(ac,)),
                  Branch("MEASURED", intersections=step))


@dataclass(frozen=True)
class Profile:
    source: bytes
    revision: str = "synth-rev-1"
    board: str = "synthetic RC"
    page: str = "page 1"


@dataclass(frozen=True)
class Part:
    run_id: str
    role: str
    launch_id: str


class Owner:
    def __init__(self, identity="local-owner"):
        self.identity = identity
        self.profile = Profile(b"independent synthetic source")
        self.runs = {}
        self.pairs = {}
        self.results = {}
        self.observations = []
        self.on_observe = None
        self.reason = "gate_read"
        for run in (RUN, NEXT):
            self.runs[run] = dict(phase="COMPLETE", owner_id=self.identity, run_id=run)
            self.pairs[run] = (Part(run, "ac", "ac:1"), Part(run, "step", "step:2"))
            self.results[run] = result_for(run)

    def parts(self, run):
        return self.pairs[run]

    def observe(self, run, ac, step):
        self.observations.append((run, ac.role, step.role))
        if self.on_observe:
            self.on_observe()
        return self.results[run], self.reason


def select(display, owner, run=RUN, phase=Phase.NOMINAL, expected=None):
    p = owner.profile
    selection = Selection(p.revision, p.board, p.page, digest(p.source), run, phase)
    if expected is None:
        expected = (role_digest(run, "ac"), role_digest(run, "step"))
    return display.select(owner, selection, *expected)


class RunPortTests(unittest.TestCase):
    def test_single_issue_across_concurrent_ports_and_successor(self):
        owner = Owner()
        barrier = Barrier(2)

        def issue():
            port = RunPort(owner)
            barrier.wait(WAIT)
            return port, port.bind(RUN)

        with ThreadPoolExecutor(max_workers=2) as workers:
            attempts = [workers.submit(issue) for _ in range(2)]
            outcomes = [f.result(WAIT) for f in attempts]
        tickets = [(p, t) for p, t in outcomes if t is not None]
        self.assertEqual(len(tickets), 1)
        port, ticket = tickets[0]
        other = next(p for p, t in outcomes if t is None)
        self.assertIsNone(other.take(ticket))
        self.assertFalse(other.revoke(ticket))
        self.assertEqual(owner.observations, [])
        self.assertIs(port.take(ticket), owner.results[RUN])
        self.assertIsNone(port.take(ticket))
        self.assertIsNone(RunPort(owner).bind(RUN))
        self.assertIsNotNone(other.bind(NEXT))
        independent = RunPort(Owner("independent-owner"))
        self.assertIsNotNone(independent.bind(RUN))
        self.assertEqual(owner.observations, [(RUN, "ac", "step")])

    def test_revoke_during_take_suppresses_value_and_does_not_reissue(self):
        owner = Owner()
        port, peer = RunPort(owner), RunPort(owner)
        ticket = port.bind(RUN)
        self.assertIsNotNone(ticket)
        entered, proceed = Event(), Event()

        def block():
            entered.set()
            if not proceed.wait(WAIT):
                raise TimeoutError("test release not received")

        owner.on_observe = block
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(port.take, ticket)
            try:
                self.assertTrue(entered.wait(WAIT))
                self.assertIsNone(port.take(ticket))
                self.assertIsNone(peer.bind(RUN))
                self.assertTrue(port.revoke(ticket))
            finally:
                proceed.set()
            self.assertIsNone(pending.result(WAIT))
        self.assertFalse(port.revoke(ticket))
        self.assertIsNone(port.take(ticket))
        self.assertIsNone(peer.bind(RUN))
        self.assertEqual(owner.observations, [(RUN, "ac", "step")])

    def test_pair_role_and_identity_checks_before_and_after_observe(self):
        owner = Owner()
        port = RunPort(owner)
        ac, step = owner.pairs[RUN]
        owner.pairs[RUN] = (step, ac)
        self.assertIsNone(port.bind(RUN))
        owner.pairs[RUN] = (ac, step)
        owner.runs[RUN]["owner_id"] = "a different owner"
        self.assertIsNone(port.bind(RUN))
        self.assertEqual(owner.observations, [])
        owner.runs[RUN]["owner_id"] = owner.identity
        ticket = port.bind(RUN)
        self.assertIsNotNone(ticket)
        # A value-equivalent pair is not the object pair captured at issuance.
        owner.on_observe = lambda: owner.pairs.__setitem__(RUN, (replace(ac), step))
        self.assertIsNone(port.take(ticket))
        self.assertIsNone(port.bind(RUN))
        self.assertEqual(owner.observations, [(RUN, "ac", "step")])


class CardHolderTests(unittest.TestCase):
    def test_real_projection_matches_distinct_selected_role_digests(self):
        display, owner = holder.CardHolder(), Owner()
        stamp = select(display, owner)
        card = display.card(stamp)
        self.assertIsNotNone(card)
        self.assertEqual(card["status"], "REFERENCE_ONLY")
        self.assertTrue(card["read_only"])
        self.assertFalse(card["engineering_approval"])
        self.assertFalse(card["authorizes_dispatch"])
        self.assertFalse(card["authorizes_release"])
        self.assertEqual(card["local_reference"]["retained_source_sha256"],
                         digest(owner.profile.source))
        self.assertEqual(card["local_reference"]["experiment_run"], RUN)
        for role in ("ac", "step"):
            self.assertEqual(card["measurements"][role]["retained_samples_sha256"],
                             role_digest(RUN, role))
        self.assertIsNone(display.card(stamp))
        self.assertIsNone(display.card(select(display, owner)))
        self.assertEqual(owner.observations, [(RUN, "ac", "step")])

    def test_wrong_role_digest_does_not_publish_or_reissue(self):
        expected_ac, expected_step = role_digest(RUN, "ac"), role_digest(RUN, "step")
        wrong_digest = digest(b"other retained capture")
        for expected in ((expected_step, expected_ac), (wrong_digest, expected_step),
                         (expected_ac, wrong_digest)):
            with self.subTest(expected=expected):
                display, owner = holder.CardHolder(), Owner()
                self.assertIsNone(display.card(select(display, owner, expected=expected)))
                self.assertEqual(owner.observations, [(RUN, "ac", "step")])
                self.assertIsNone(display.card(select(display, owner)))
                self.assertEqual(owner.observations, [(RUN, "ac", "step")])

    def test_reselect_rejects_unread_stamp_without_spending_current_run(self):
        display, owner = holder.CardHolder(), Owner()
        stale = select(display, owner)
        current = select(display, owner, phase=Phase.RESTORE)
        self.assertIsNone(display.card(stale))
        self.assertFalse(display.withdraw(stale))
        self.assertEqual(owner.observations, [])
        self.assertEqual(display.card(current)["phase"], "RESTORED_REFERENCE")
        self.assertEqual(owner.observations, [(RUN, "ac", "step")])

    def test_withdraw_or_reselect_after_projection_rejects_in_flight_card(self):
        real_project = holder.project
        for action in ("withdraw", "reselect"):
            with self.subTest(action=action):
                display, owner = holder.CardHolder(), Owner()
                stale = select(display, owner)
                projected, proceed = Event(), Event()
                produced = []

                def blocked_projection(*args, **kwargs):
                    card = real_project(*args, **kwargs)
                    produced.append(card)
                    projected.set()
                    if not proceed.wait(WAIT):
                        raise TimeoutError("test release not received")
                    return card

                with patch.object(holder, "project", blocked_projection):
                    with ThreadPoolExecutor(max_workers=1) as worker:
                        pending = worker.submit(display.card, stale)
                        try:
                            self.assertTrue(projected.wait(WAIT))
                            self.assertIsNotNone(produced[0])
                            if action == "withdraw":
                                self.assertTrue(display.withdraw(stale))
                            else:
                                current = select(display, owner, NEXT, Phase.WHAT_IF)
                        finally:
                            proceed.set()
                        self.assertIsNone(pending.result(WAIT))
                self.assertIsNone(display.card(stale))
                self.assertFalse(display.withdraw(stale))
                if action == "withdraw":
                    current = select(display, owner, NEXT, Phase.WHAT_IF)
                fresh = display.card(current)
                self.assertIsNotNone(fresh)
                self.assertEqual(fresh["phase"], "WHAT_IF_ONLY")
                self.assertEqual(fresh["local_reference"]["experiment_run"], NEXT)
                self.assertEqual(owner.observations, [(RUN, "ac", "step"), (NEXT, "ac", "step")])
