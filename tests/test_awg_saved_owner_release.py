"""Portable saved-owner card checks with analytical, entirely synthetic samples."""
from dataclasses import dataclass, replace
from hashlib import sha256
from math import atan, cos, exp, expm1, hypot, pi, sin
import unittest

from forgepcb._rc_reference import holder, rc_measure as rc
from forgepcb._rc_reference.reference_view import Phase, Selection


def digest(data):
    return sha256(data).hexdigest()


@dataclass(frozen=True)
class Profile:
    source: bytes
    revision: str
    board: str = "test-board"
    page: str = "test-page"


@dataclass(frozen=True)
class Part:
    run_id: str
    role: str
    launch_id: str
    sample_digest: str


def synthetic_points(ohms):
    tau = ohms * .68e-6
    fc = 1 / (2 * pi * tau)
    q = 1.041
    freqs = tuple(.03 * fc * q**i for i in range(180))
    def transfer(frequency):
        ratio = frequency / fc
        angle = -atan(ratio)
        amp = 1 / hypot(1, ratio)
        return frequency, amp * cos(angle), amp * sin(angle)

    delay, rise, stop = tau / 5, tau / 125, 7.2 * tau
    times = sorted({0.0, delay, delay + rise / 2, delay + rise,
                    *(stop*i/384 for i in range(1, 385))})
    def step(t):
        x = t - delay
        if x <= 0:
            return t, 0.0, 0.0
        if x < rise:
            return t, x / rise, (x + tau * expm1(-x / tau)) / rise
        charging = -expm1(-rise / tau) / (rise / tau)
        return t, 1.0, 1 - charging * exp(-(x - rise) / tau)

    return (tuple(map(transfer, freqs)), tuple(map(step, times)),
            rc.ACWindow(freqs[0], freqs[-1], q),
            rc.StepWindow(stop, tau / 48, delay, rise, 1))


def sample_hash(points):
    encoded = '\n'.join(' '.join(float(x).hex() for x in row) for row in points)
    return digest(encoded.encode('ascii'))


class SyntheticOwner:
    """Trusted in-process fixture, not a capture issuer."""
    def __init__(self, key, ohms):
        self.run_id = f'{key:032x}'
        source = f'synthetic saved page {key}, R = {ohms}'.encode()
        self.profile = Profile(source, digest(b'revision:' + source))
        self.identity = digest(b'owner:' + source)[:32]
        self.runs = {self.run_id: dict(run_id=self.run_id, owner_id=self.identity, phase='COMPLETE')}
        self.ohms = ohms
        self.ac, self.step, self.aw, self.sw = synthetic_points(ohms)
        self.pins = tuple(map(sample_hash, (self.ac, self.step)))
        self.pair = tuple(Part(self.run_id, role, f'{self.run_id}:{role}', mark)
                          for role, mark in zip(('ac', 'step'), self.pins))
        self.read_count = 0
        self.on_read = None

    def parts(self, run):
        self.runs[run]
        return self.pair

    def observe(self, run, ac, step):
        self.read_count += 1
        if self.on_read is not None:
            self.on_read()
        ac_src = rc.Source(f'{run}/ac/result.tsv', sample_hash(self.ac))
        step_src = rc.Source(f'{run}/step/result.tsv', sample_hash(self.step))
        result = rc.measure(rc.IdealRC(self.ohms, .68e-6, 0, 'open'),
                            ac=rc.ACCapture(ac_src, self.ac), ac_window=self.aw,
                            step=rc.StepCapture(step_src, self.step), step_window=self.sw)
        return result, 'gate_read'

    def selection(self, phase):
        p = self.profile
        return Selection(p.revision, p.board, p.page, digest(p.source), self.run_id, phase)


def marked_owner(key, ohms):
    marker = getattr(holder, 'SavedOwner', None)
    if marker is None:
        # This allows the parent to demonstrate actual mislabel admission in the
        # dedicated negative test, instead of failing while importing the suite.
        return SyntheticOwner(key, ohms)
    class Marked(marker, SyntheticOwner):
        pass
    return Marked(key, ohms)


def saved(owner, phase):
    selected = owner.selection(phase)
    return (holder.SavedRun(owner.identity, selected, *owner.pins), selected, *owner.pins)


class SavedOwnerReleaseTests(unittest.TestCase):
    def test_saved_created_owner_cannot_use_legacy_what_if(self):
        owner = marked_owner(2, 8200)
        selected = owner.selection(Phase.WHAT_IF)
        self.assertFalse(hasattr(owner, 'saved_registration'))
        with self.assertRaises(ValueError):
            holder.CardHolder().select(owner, selected, *owner.pins)
        self.assertEqual(owner.read_count, 0)

    def test_saved_edit_and_scope_of_single_consume(self):
        owner = marked_owner(2, 8200)
        display = holder.CardHolder()
        registration = saved(owner, Phase.SAVED_EDIT)
        stamp = display.select_saved(owner, *registration)
        card = display.card(stamp)
        self.assertEqual((card['status'], card['phase']), ('REFERENCE_ONLY', 'SAVED_EDIT_REFERENCE'))
        self.assertTrue(card['read_only'])
        self.assertTrue(all(card[k] is False for k in ('engineering_approval','authorizes_dispatch','authorizes_release')))
        self.assertEqual(card['local_reference']['experiment_run'], owner.run_id)
        self.assertEqual(card['local_reference']['retained_source_sha256'], digest(owner.profile.source))
        self.assertEqual({role:len(data['brackets']) for role,data in card['measurements'].items()},
                         {'ac':1,'step':4})
        self.assertIsNone(display.card(stamp))
        peer = holder.CardHolder()
        self.assertIsNone(peer.card(peer.select_saved(owner, *registration)))
        self.assertEqual(owner.read_count, 1)
        # This remains a historical view: a different owner object is not a
        # persistent anti-replay ledger, even when the trusted pin is equal.
        reconstructed = marked_owner(2, 8200)
        self.assertEqual(registration, saved(reconstructed, Phase.SAVED_EDIT))
        self.assertEqual(peer.card(peer.select_saved(reconstructed, *registration)), card)

    def test_identical_samples_do_not_authorize_another_run_or_phase(self):
        baseline = marked_owner(1, 4700)
        restored = marked_owner(3, 4700)
        self.assertEqual(baseline.pins, restored.pins)
        self.assertNotEqual(baseline.run_id, restored.run_id)
        pin, selected, ac, step = saved(restored, Phase.RESTORE)
        display = holder.CardHolder()
        for forged in (replace(selected, run=baseline.run_id), replace(selected, phase=Phase.WHAT_IF),
                       replace(selected, source_sha256=digest(baseline.profile.source))):
            with self.subTest(forged=forged), self.assertRaises(ValueError):
                display.select_saved(restored, pin, forged, ac, step)
        with self.assertRaises(ValueError):
            display.select_saved(restored, replace(pin, selection=replace(selected, phase=Phase.WHAT_IF)),
                                 replace(selected, phase=Phase.WHAT_IF), ac, step)
        with self.assertRaises(ValueError):
            display.select_saved(restored, pin, selected, step, ac)
        restored.pair = (baseline.pair[0], restored.pair[1])
        stamp = display.select_saved(restored, pin, selected, ac, step)
        self.assertIsNone(display.card(stamp))
        self.assertEqual(restored.read_count, 0)

    def test_replaced_or_withdrawn_registration_does_not_deliver(self):
        owner = marked_owner(1, 4700)
        display = holder.CardHolder()
        pin, selected, ac, step = saved(owner, Phase.NOMINAL)
        old = display.select_saved(owner, pin, selected, ac, step)
        fresh = display.select_saved(owner, replace(pin), selected, ac, step)
        self.assertIsNone(display.card(old))
        self.assertEqual(owner.read_count, 0)
        withdrawals = []
        owner.on_read = lambda: withdrawals.append(display.withdraw(fresh))
        self.assertIsNone(display.card(fresh))
        self.assertEqual(withdrawals, [True])
        self.assertEqual(owner.read_count, 1)

    def test_legacy_historical_owner_is_not_a_saved_issuer(self):
        owner = SyntheticOwner(4, 8200)
        display = holder.CardHolder()
        with self.assertRaises(ValueError):
            display.select_saved(owner, *saved(owner, Phase.SAVED_EDIT))
        legacy = owner.selection(Phase.WHAT_IF)
        card = display.card(display.select(owner, legacy, *owner.pins))
        self.assertEqual((card['status'], card['phase']), ('REFERENCE_ONLY', 'WHAT_IF_ONLY'))
