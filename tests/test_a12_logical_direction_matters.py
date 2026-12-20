"""Real synthetic Workspace commits and independent host controls for A12 matters."""
import json
from dataclasses import replace
from shutil import copyfile
from unittest import TestCase

from forgepcb import configuration_query, logical_direction_matters as matters
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import digest
from forgepcb.transaction_inputs import encode
import test_a11_logical_direction_triggers as fixture


_RELATED = "circuit.early_sim"  # optional; an exact logical comparison is possible
_OTHER = "power.timing"  # required, outside this related scope


class PeriodicMatterTests(TestCase):
    def setUp(self):
        self.f = fixture.A11DirectionTriggers()
        self.f.setup_project()
        self.addCleanup(self.f.doCleanups)
        # The logic of the periodic policy and P05 review does not use the
        # other check. Make that independent authorization explicit.
        self.f.targets = (*fixture._PORTS, "check/" + _RELATED)
        self.authority = matters.MatterAuthority("real-test-host-ledger", "synthetic-owner", "continuous-1")

    def grant(self, store, policy, *, authority=None, database=None):
        native = self.f.grant(store, periodic=policy)
        return matters.PeriodicAccess(authority or self.authority, native.continuation,
                                      native.basis, policy, database or self.f.ws.db)

    def observe(self, policy, *, authority=None, service=None, final=None):
        return matters.read_periodic(service or self.f.service,
                                     authorize=lambda store: self.grant(store, policy, authority=authority),
                                     final_authorize=final)

    def actual(self, name, check, mode):
        committed = self.f.confirmation(name, **{check: mode})
        event = self.f.current["events"][-1]
        return matters.EffectiveEvent(event["event_id"], digest(event)), committed

    def empty(self, view, reason=None):
        self.assertEqual((view.state, view.review.cut, view.review.round_id, view.windows,
                          view.progress, view.coverage, view.subject), ("HOLD", None, None, (), None, None, None))
        if reason:
            self.assertEqual(view.reason, reason)

    def test_effective_window_order_retry_unrelated_advance_and_real_new_window(self):
        baseline = self.f.current["configuration"]["checks"][_RELATED]["execution"]
        self.assertEqual(baseline, "DISABLED")
        policy = self.f.policy(threshold=2, targets=("check/" + _RELATED,))
        waiting = self.observe(policy)
        self.assertEqual(waiting.progress, fixture.triggers.PeriodicProgress("WAITING", 0, 2, 0))
        self.assertEqual(waiting.coverage, matters.PeriodicCoverage("COMPLETE", 0, None, 0))
        self.assertEqual((waiting.windows, waiting.subject.item_seal, waiting.subject.basis_seal),
                         ((), None, None))

        one, (draft, old_pin, preview_sha, receipt) = self.actual("one-effective", _RELATED, "AUTO")
        snapshot = self.f.ws.snapshot()
        self.assertEqual(self.f.service.confirm(
            draft, expected_pin=old_pin, preview_digest=preview_sha, actor="fixture-current-operator",
            operation_id="one-effective"), receipt)
        self.assertEqual(self.observe(policy).progress, fixture.triggers.PeriodicProgress("WAITING", 1, 2, 0))
        self.assertEqual(self.f.ws.snapshot(), snapshot)

        two, _ = self.actual("two-effective", _RELATED, "DISABLED")
        first = self.observe(policy)
        self.assertEqual(first.review, self.f.read(periodic=policy).review)
        self.assertEqual((first.state, first.review.state, first.progress.completed_windows),
                         ("CURRENT", "RECONSIDER", 1))
        original, = first.windows
        self.assertEqual((original.number, original.events, original.current), (1, (one, two), True))

        self.assertIsNotNone(original.basis_seal)
        original_basis = self.f.basis
        self.f.basis = replace(original_basis, alternate=replace(original_basis.alternate, candidate_id="just-a-label"))
        renamed = self.observe(policy)
        self.assertEqual((renamed.windows, renamed.subject.cut, renamed.review.round_id),
                         (first.windows, first.subject.cut, first.review.round_id))
        self.assertNotEqual(renamed.subject.source_sha, first.subject.source_sha)
        self.f.basis = original_basis
        self.actual("unrelated-outside-policy-and-p05", _OTHER, "DISABLED")
        unrelated = self.observe(policy)
        self.assertNotEqual((unrelated.subject.cut.pin, unrelated.review.round_id),
                            (first.subject.cut.pin, first.review.round_id))
        self.assertEqual(unrelated.progress, first.progress)
        self.assertEqual(unrelated.windows[0].item_seal, original.item_seal)
        self.assertEqual(unrelated.windows[0].basis_seal, original.basis_seal)

        three, _ = self.actual("three-effective", _RELATED, "AUTO")
        interim = self.observe(policy)
        self.assertEqual((interim.progress.effective_commits, interim.progress.completed_windows,
                          interim.subject.item_seal), (3, 1, original.item_seal))
        self.assertIsNotNone(interim.subject.basis_seal)
        self.assertNotEqual(interim.subject.basis_seal, first.subject.basis_seal)

        four, _ = self.actual("four-effective", _RELATED, "DISABLED")
        after_actual_writes = self.f.ws.snapshot()
        newest = self.observe(policy)
        former, latter = newest.windows
        self.assertEqual((former.item_seal, former.events, former.current, former.basis_seal),
                         (original.item_seal, (one, two), False, None))
        self.assertEqual((latter.number, latter.events, latter.current), (2, (three, four), True))
        self.assertNotEqual(latter.item_seal, original.item_seal)
        self.assertEqual(newest.coverage, matters.PeriodicCoverage("COMPLETE", 2, 1, 0))
        self.assertFalse(any((newest.review.authorizes_adoption, newest.review.authorizes_dispatch,
                              newest.review.authorizes_release)))
        self.assertEqual(self.f.ws.snapshot(), after_actual_writes)
        self.f.ws.assert_no_runtime()

    def test_exact_issuer_revocation_physically_copied_workspace_and_new_subject(self):
        policy = self.f.policy(threshold=1, targets=("check/" + _RELATED,))
        self.actual("first-valid-window", _RELATED, "AUTO")
        before = self.f.ws.snapshot()
        current = self.observe(policy)
        old = current.subject
        self.assertEqual((current.state, current.progress.completed_windows), ("CURRENT", 1))
        self.assertIsNotNone(old.item_seal)
        self.assertIsNotNone(old.basis_seal)
        self.assertEqual(old.mode, "run")
        self.assertRegex(old.source_sha, r"^[0-9a-f]{64}$")
        observed = []
        paired = self.observe(policy, final=lambda store, expected: observed.append(expected)
                              or self.grant(store, policy))
        self.assertEqual(paired, current)
        self.assertEqual(observed, [old])
        self.empty(self.observe(policy, final=lambda _store, _subject: None),
                   "current_matter_authority_unavailable")
        self.empty(self.observe(policy, final=lambda store, _subject: self.grant(
            store, policy, authority=replace(self.authority, lineage_id="fallacious-terminal-switch"))),
                   "current_matter_authority_unavailable")
        for different in (replace(self.authority, subject_id="different-owner"),
                          replace(self.authority, lineage_id="new-grant-after-revocation"),
                          replace(self.authority, ledger_id="different-host-ledger")):
            renewed = self.observe(policy, authority=different)
            self.assertNotEqual(renewed.subject.item_seal, old.item_seal)
            self.assertNotEqual(renewed.subject.source_sha, old.source_sha)
            self.assertEqual(renewed.review, current.review)
            self.assertEqual(renewed.subject.basis_seal, old.basis_seal)
        self.empty(self.observe(fixture.revise(policy, baseline=json.loads(policy.text)["baseline"]
                                              | {"workspace_pin": "0" * 64})), "periodic_baseline_unverified")

        duplicate = self.f.ws.authored / "same bytes not independently enrolled.sqlite"
        copyfile(self.f.ws.db, duplicate)
        foreign = ConfigurationService.open(duplicate, self.f.ws.origin, expected_pin=self.f.current["pin"])
        self.empty(self.observe(policy, service=foreign), "matter_workspace_binding_unverified")
        self.assertEqual(self.f.ws.snapshot(), before)
        self.f.ws.assert_no_runtime()

    def test_action_renames_and_order_are_not_changed_comparison_behavior(self):
        policy = self.f.policy(threshold=1, targets=("check/" + _RELATED,))
        self.actual("label-independent-issue", _RELATED, "AUTO")
        previous = self.observe(policy)
        self.assertIsNotNone(previous.subject.basis_seal)
        before = self.f.ws.snapshot()
        original = self.f.basis.authority
        cosmetic = tuple(replace(request, action_id="label-" + request.action_id)
                         for request in reversed(original.required_actions))
        self.f.basis = replace(self.f.basis, authority=replace(original, required_actions=cosmetic))
        renamed = self.observe(policy)
        self.assertEqual((renamed.review, renamed.subject.cut, renamed.subject.item_seal),
                         (previous.review, previous.subject.cut, previous.subject.item_seal))
        self.assertNotEqual(renamed.subject.source_sha, previous.subject.source_sha)
        self.assertEqual(renamed.subject.basis_seal, previous.subject.basis_seal)
        changed_action = replace(cosmetic[0], require=(("electrical", "new-required-meaningful-fact"),))
        self.f.basis = replace(self.f.basis, authority=replace(original,
                               required_actions=(changed_action, *cosmetic[1:])))
        changed = self.observe(policy)
        self.assertEqual(changed.review.state, "HOLD")
        self.assertEqual(changed.windows[0].item_seal, previous.subject.item_seal)
        self.assertIsNone(changed.subject.basis_seal)
        self.assertEqual(self.f.ws.snapshot(), before)

    def test_actual_direct_and_upstream_lock_changes_unlisted_in_display_need_reassessment(self):
        target, root = "model/supply-model", "circuit/synthetic"
        common = self.f.targets
        self.f.targets = (*common, target)
        direct = self.f.policy(threshold=1, targets=("check/" + _RELATED,))
        self.f.targets = (*common, root)
        upstream = self.f.policy(threshold=1, targets=("check/" + _RELATED,))
        self.actual("observed-before-additional-related-lock", _RELATED, "AUTO")

        def read_at(selected, policy):
            self.f.targets = (*common, selected)
            return self.observe(policy)

        direct_before, upstream_before = read_at(target, direct), read_at(root, upstream)
        self.assertTrue(direct_before.subject.basis_seal and upstream_before.subject.basis_seal)
        with open_circuit_audit_workspace(self.f.ws.db, self.f.ws.origin) as store:
            initial = store.recover(expected=self.f.current["pin"])
            query = configuration_query.query(initial, target=root)
            self.assertEqual(query["status"], "OK")
            self.assertIn(target, query["rows"])
            self.assertNotIn(target, self.f.grant(store).continuation.protected_objects)
            task = initial["task"]
        changed = replace(task, generation=task.generation + 1, locks=task.locks + (
            ("logical", target, "actual new related hard lock"),))
        self.f.ws.cli("replace-task", "--pin", self.f.current["pin"],
                      "--task", self.f.ws.write("add-independent-model-lock", encode(changed)))
        self.f.rebase()
        self.actual("confirm-with-unrelated-check-only", _OTHER, "DISABLED")
        after_disk = self.f.ws.snapshot()
        with open_circuit_audit_workspace(self.f.ws.db, self.f.ws.origin) as store:
            recovered = store.recover(expected=self.f.current["pin"])
            self.assertIn(("logical", target, "actual new related hard lock"), recovered["task"].locks)
        for selected, policy, old in ((target, direct, direct_before), (root, upstream, upstream_before)):
            with self.subTest(selected=selected):
                new = read_at(selected, policy)
                self.assertEqual(new.review.state, old.review.state)
                self.assertEqual((new.subject.item_seal, new.progress), (old.subject.item_seal, old.progress))
                self.assertNotEqual((new.subject.cut, new.review.round_id), (old.subject.cut, old.review.round_id))
                self.assertIsNotNone(new.subject.basis_seal)
                self.assertNotEqual(new.subject.basis_seal, old.subject.basis_seal)
        self.assertEqual(self.f.ws.snapshot(), after_disk)

        # The other direction matters as well: according to TaskPackage, a
        # lock on a declared circuit also constrains the selected upstream
        # model, even with no active change to its own model-lock row.
        direct_now = read_at(target, direct)
        current_task = recovered["task"]
        with_parent = replace(current_task, generation=current_task.generation + 1, locks=current_task.locks + (
            ("logical", root, "actual lock on dependant with upstream protection"),))
        self.f.ws.cli("replace-task", "--pin", self.f.current["pin"],
                      "--task", self.f.ws.write("add-independent-parent-lock", encode(with_parent)))
        self.f.rebase()
        self.actual("confirm-parent-lock-with-other-check-only", _OTHER, "MANUAL")
        final_disk = self.f.ws.snapshot()
        inherited = read_at(target, direct)
        self.assertEqual(inherited.subject.item_seal, direct_now.subject.item_seal)
        self.assertEqual(inherited.progress, direct_now.progress)
        self.assertIsNotNone(inherited.subject.basis_seal)
        self.assertNotEqual(inherited.subject.basis_seal, direct_now.subject.basis_seal)
        self.assertEqual(self.f.ws.snapshot(), final_disk)
        self.f.ws.assert_no_runtime()

    def test_real_incomplete_related_check_does_not_attest_comparison_equivalence(self):
        self.f.targets = (*fixture._PORTS, "check/" + _OTHER)
        policy = self.f.policy(threshold=1, targets=("check/" + _OTHER,))
        effective, _ = self.actual("actual-required-check-setting", _OTHER, "DISABLED")
        before = self.f.ws.snapshot()
        got = self.observe(policy)
        self.assertEqual((got.state, got.reason, got.review.state),
                         ("CURRENT", "periodic_current_comparison_not_comparable", "RECONSIDER"))
        only, = got.windows
        self.assertEqual((only.events, only.current, only.basis_seal, got.subject.basis_seal),
                         ((effective,), True, None, None))
        self.assertIsNotNone(got.subject.item_seal)
        self.assertEqual(self.f.ws.snapshot(), before)
        self.f.ws.assert_no_runtime()

    def test_offline_crossing_reports_every_retained_window_and_exact_omission_count(self):
        policy = self.f.policy(threshold=1, targets=("check/" + _RELATED,))
        originals = []
        for number in range(1, 10):
            event, _ = self.actual(f"real-offline-event-{number}", _RELATED, "AUTO" if number % 2 else "DISABLED")
            originals.append(event)
        before = self.f.ws.snapshot()
        read = self.observe(policy)
        self.assertEqual(read.progress, fixture.triggers.PeriodicProgress("DUE", 9, 1, 9))
        self.assertEqual(read.coverage, matters.PeriodicCoverage("TRUNCATED", 9, 2, 1))
        self.assertEqual([window.number for window in read.windows], list(range(2, 10)))
        self.assertEqual([window.events for window in read.windows], [(event,) for event in originals[1:]])
        self.assertEqual([window.number for window in read.windows if window.current], [9])
        self.assertTrue(all(window.basis_seal is None for window in read.windows[:-1]))
        self.assertEqual(len({window.item_seal for window in read.windows}), 8)
        self.assertEqual(read, self.observe(policy))
        self.assertEqual(self.f.ws.snapshot(), before)
        self.f.ws.assert_no_runtime()
