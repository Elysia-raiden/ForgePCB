"""Reassessment is current evidence, not copied advice or processing state."""
from dataclasses import replace
from unittest import TestCase

from forgepcb import logical_requested as request
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.project import digest
from forgepcb.transaction_inputs import encode
from test_a17_logical_requested import RequestedScene


class A17RequestedBasisTests(TestCase):
    def _issue(self, scene, slot, intent, predecessor=None):
        issuance = scene.issue(slot, intent, predecessor)
        scene.permit(slot, intent, issuance)
        stable = scene.snapshot()
        current = request.read_requested(scene.reopened(), observe=scene.observe(slot))
        self.assertEqual(current.followup.state, "CURRENT", current)
        self.assertEqual(current.followup.review.cut, current.subject.cut)
        self.assertEqual(current.followup.consumption_state, "UNVERIFIED_NO_CONSUMER_LEDGER")
        self.assertEqual(scene.snapshot(), stable)
        return issuance, current

    def _replace_title_lock(self, fixture):
        with open_circuit_audit_workspace(fixture.ws.db, fixture.ws.origin) as store:
            prior = store.recover(expected=fixture.current["pin"])["task"]
        new = replace(prior, generation=prior.generation + 1, locks=tuple(
            (domain, key, "retain the title under the newly approved logical lock")
            if (domain, key) == ("logical", "title") else (domain, key, reason)
            for domain, key, reason in prior.locks))
        self.assertNotEqual(new.locks, prior.locks)
        self.assertEqual(fixture.ws.cli("replace-task", "--pin", fixture.current["pin"], "--task",
                         fixture.ws.write("a17-relevant-lock", encode(new))), {"state": "REBOUND"})
        fixture.rebase()

    def _change_sensor(self, fixture):
        prior = fixture.current
        assignments = prior["configuration"]["assignment"]["assignments"]
        self.assertEqual(assignments["sensor"]["instance"], "I2C1")
        draft = fixture.ws.draft(pair=("USART2", "I2C2"))
        draft["checks"] = {key: row["execution"] for key, row in prior["configuration"]["checks"].items()
                           if row["setting_source"] == "draft"}
        # The host fixes the new comparison baseline from independently
        # authored declarations, not from a returned proposal or Review.
        reference = draft["requirements"]
        trial = fixture.service.preview(draft, expected_pin=prior["pin"])
        self.assertTrue(trial["can_confirm"], trial)
        saved = fixture.service.confirm(draft, expected_pin=prior["pin"], preview_digest=trial["preview_digest"],
            actor="independent-synthetic-operator", operation_id="a17-relevant-resource")
        self.assertEqual(saved["state"], "COMMITTED")
        fixture.rebase()
        fresh = fixture.current["configuration"]["assignment"]["assignments"]
        self.assertEqual((fresh["sensor"]["instance"], fresh["console"], fresh["debug"]),
                         ("I2C2", assignments["console"], assignments["debug"]))
        authority = fixture.basis.authority
        locks = tuple(replace(lock, requirements_sha256=digest(reference)) for lock in authority.user_locks)
        fixture.basis = replace(fixture.basis, authority=replace(authority, reference_requirements=reference,
                                reference_sha256=digest(reference), user_locks=locks))

    def test_unrelated_change_is_comparable_but_real_lock_and_resource_changes_require_reassessment(self):
        scene = RequestedScene(self)
        slot = "same-verified-request"
        intent = scene.original(slot)
        first, initial = self._issue(scene, slot, intent)
        self.assertEqual(initial.basis_evidence.reason, "related_basis_verified")
        scene.sample.confirmation("outside-request-scope", **{"power.timing": "DISABLED"})
        second, unchanged = self._issue(scene, slot, intent, first)
        self.assertEqual(request.compare_bases(initial, unchanged).relation, "UNCHANGED")
        self.assertNotEqual(initial.subject.cut, unchanged.subject.cut)
        self.assertNotEqual(initial.subject.round_id, unchanged.subject.round_id)
        self.assertNotEqual(initial.followup.review.causes, unchanged.followup.review.causes)

        self._replace_title_lock(scene.sample)
        lock_registration = scene.issue(slot, intent, second)
        scene.permit(slot, intent, lock_registration)
        scene.sample.confirmation("confirm-after-relevant-lock", **{"power.timing": "MANUAL"})
        lock_proof, locked = self._issue(scene, slot, intent, lock_registration)
        self.assertEqual(request.compare_bases(unchanged, locked).relation, "CHANGED")
        self.assertEqual((locked.followup.review.state, locked.followup.review.options),
                         (unchanged.followup.review.state, unchanged.followup.review.options))

        self._change_sensor(scene.sample)
        _, resource = self._issue(scene, slot, intent, lock_proof)
        self.assertEqual(request.compare_bases(locked, resource).relation, "CHANGED")
        self.assertEqual(resource.followup.review.state, "RETAIN")
        self.assertEqual({item.subject.item_sha for item in (initial, unchanged, locked, resource)},
                         {initial.subject.item_sha})
        scene.sample.ws.assert_no_runtime()

    def test_new_request_reason_is_distinct_not_equivalent_to_existing_request(self):
        scene = RequestedScene(self)
        first_id, next_id = "first-purpose", "separately-approved-purpose"
        first = scene.original(first_id, reason_text="compare pad reserve for maintenance")
        _, previous = self._issue(scene, first_id, first)
        next_intent = scene.original(next_id, reason_text="compare pad reserve for diagnostics")
        _, current = self._issue(scene, next_id, next_intent)
        self.assertEqual(current.subject.state, "INITIAL")
        self.assertEqual(current.followup.review.options, previous.followup.review.options)
        self.assertEqual(request.compare_bases(previous, current).relation, "DISTINCT_REQUEST")

    def test_verified_advice_with_missing_scoped_evidence_is_not_equivalence(self):
        scene = RequestedScene(self)
        scene.sample.targets = (*scene.sample.targets, "check/power.timing")
        slot = "request-including-unobserved-manual-check"
        intent = scene.original(slot)
        _, first = self._issue(scene, slot, intent)
        current = request.read_requested(scene.reopened(), observe=scene.observe(slot))
        self.assertEqual(current, first)
        self.assertEqual((current.followup.state, current.basis_evidence.reason, current.basis_evidence.sha256),
                         ("CURRENT", "related_fact_or_lock_unverified", None))
        self.assertEqual(request.compare_bases(first, current).relation, "UNVERIFIED")
