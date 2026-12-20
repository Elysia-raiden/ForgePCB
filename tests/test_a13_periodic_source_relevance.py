"""Scope-bound source comparison over genuine periodic Workspace/host records."""
from dataclasses import replace
from hashlib import sha256

from a08_si5l_fixture import source
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.logical_direction_matters import read_periodic
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from test_a12_periodic_consumption import PeriodicFixture


class A13PeriodicSourceRelevance(PeriodicFixture):
    def register(self, name, *, add=(), remove=(), extra_locks=()):
        before = self.f.current["pin"]
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            original = store.recover(expected=before)["task"]
        task = replace(original, generation=original.generation + 1,
                       sources=tuple(row for row in original.sources if row[0] not in remove) + tuple(add),
                       locks=(*original.locks, *extra_locks))
        self.ws.cli("replace-task", "--task", self.ws.write("task-" + name, encode(task)), "--pin", before)
        self.f.rebase()
        return original

    def handled(self, *, actual_start=True, policy=None):
        if policy is None:
            policy = self.policy()
        ref = self.enroll()
        host = self.host(ref, policy=policy)
        if actual_start:
            self.advance("first-effective-window", **{"circuit.early_sim": "AUTO"})
        before = host.read(self.service).item
        self.assertEqual(before.state, "PENDING")
        written = self.act(host, before.ticket, "HANDLE", "handled-before-source-change")
        self.assertEqual(written.receipt.state, "HANDLED")
        return host, policy, before.ticket

    def test_unused_distinct_display_original_does_not_reprompt_actual_handled_window(self):
        host, _, original = self.handled()
        previous = host.read(self.service)
        before = self.path.read_bytes()
        # This row has no typed use in the real scope or input objects; its
        # generic label and contents are not an exclusion criterion.
        self.register("distinct-source", add=(source("a13:standalone-note", "独立展示定位说明"),))
        self.advance("actual-outside-policy-confirmation", **{"power.timing": "DISABLED"})
        fixed = self.ws.snapshot()
        after = host.read(self.service)
        self.assertEqual((after.state, after.item.state), ("CURRENT", "HANDLED"))
        self.assertEqual((after.basis_evidence.state, after.basis_evidence.reason),
                         ("PROVEN", "related_source_membership_verified"))
        self.assertEqual((after.item.ticket.item_sha, after.item.ticket.basis_sha, after.item.ticket.facts_sha),
                         (original.item_sha, original.basis_sha, original.facts_sha))
        self.assertEqual((after.progress, after.coverage, after.review.options),
                         (previous.progress, previous.coverage, previous.review.options))
        self.assertNotEqual(after.item.ticket.cut, original.cut)
        self.assertNotEqual(after.item.ticket.round_id, original.round_id)
        self.assertEqual(self.act(host, original, "HANDLE", "stale-unrelated-ticket").state, "HOLD")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.ws.snapshot(), fixed)
        self.ws.assert_no_runtime()

    def test_same_reference_new_revision_is_not_excluded_even_if_blob_is_equivalent(self):
        host, _, original = self.handled()
        objective = self.f.basis.objective_source
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=self.f.current["pin"])["task"]
        text = dict(task.sources)[objective]
        competing = replace(objective, revision="a13-competing-objective-registration")
        before = self.path.read_bytes()
        self.register("same-reference-second-version", add=((competing, text),))
        self.advance("confirmation-after-multiple-versions", **{"power.timing": "DISABLED"})
        view = host.read(self.service)
        self.assertEqual((view.item.state, view.item.ticket.item_sha), ("REASSESS", original.item_sha))
        self.assertEqual((view.basis_evidence.state, view.basis_evidence.reason),
                         ("CONSERVATIVE", "source_reference_ambiguous"))
        self.assertNotEqual(view.item.ticket.basis_sha, original.basis_sha)
        self.assertEqual(self.path.read_bytes(), before)
        self.ws.assert_no_runtime()

    def test_a_protected_upstream_summary_without_closed_source_scope_stays_conservative(self):
        # The genuine drawing lock constrains its related upstream title.
        # It is not a closed, source-free configuration dependency.
        self.register("drawing-lock", extra_locks=(("logical", "drawing", "合成图面的真正保护"),))
        self.advance("reconfirm-with-drawing-lock", **{"power.timing": "DISABLED"})
        host, _, original = self.handled()
        first = host.read(self.service)
        self.assertEqual((first.basis_evidence.state, first.basis_evidence.reason),
                         ("CONSERVATIVE", "source_dependency_scope_not_closed"))
        data = self.path.read_bytes()
        self.register("distinct-source-with-open-dependencies", add=(source("a13:otherwise-note", "独立说明"),))
        self.advance("confirm-cannot-exclude-source-impact", **{"power.timing": "MANUAL"})
        second = host.read(self.service)
        self.assertEqual((second.item.state, second.item.ticket.item_sha), ("REASSESS", original.item_sha))
        self.assertEqual(second.basis_evidence, first.basis_evidence)
        self.assertNotEqual(second.item.ticket.basis_sha, original.basis_sha)
        self.assertEqual(self.path.read_bytes(), data)
        self.ws.assert_no_runtime()

    def test_removing_the_registered_comparison_original_does_not_reuse_old_status(self):
        host, policy, original = self.handled()
        before = self.path.read_bytes()
        self.register("remove-authored-comparison", remove=(self.f.basis.objective_source,))
        self.advance("real-confirmation-without-objective", **{"power.timing": "DISABLED"})
        observed = read_periodic(self.service, authorize=lambda store: self.host_grant(store, policy, original))
        self.assertEqual((observed.state, observed.reason, observed.subject), ("HOLD", "review_inputs_unverified", None))
        current = host.read(self.service)
        self.assertEqual((current.state, current.item, current.review, current.basis_evidence), ("HOLD", None, None, None))
        self.assertEqual(self.path.read_bytes(), before)
        self.ws.assert_no_runtime()

    def host_grant(self, store, policy, ticket):
        from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess
        native = self.f.grant(store, periodic=policy)
        return PeriodicAccess(MatterAuthority(ticket.ledger_id, self.binding.subject_id, self.binding.lineage_id),
                              native.continuation, native.basis, policy, self.ws.db.resolve())

    def test_policy_and_selected_library_pins_still_participate_in_basis(self):
        import json
        from dataclasses import asdict
        from a08_si5l_fixture import json_bytes

        policy = self.policy(threshold=3)
        for number, setting in enumerate(("AUTO", "DISABLED", "AUTO"), 1):
            self.advance(f"effect-window-one-{number}", **{"circuit.early_sim": setting})
        host, _, first = self.handled(actual_start=False, policy=policy)
        data = self.path.read_bytes()

        def replace_policy(new_policy_text, label, *, library=None):
            old_policy = self.ws.policy
            new_policy_text = json_bytes(new_policy_text).decode()
            minted = Source(old_policy.reference, "a13-" + label, sha256(new_policy_text.encode()).hexdigest())
            add = ((minted, new_policy_text),)
            if library is not None:
                add += (library,)
                self.ws.library = library[0]
            self.register(label, add=add, remove=(old_policy,))
            self.ws.policy = minted
            self.advance("confirmed-" + label, **{"power.timing": "DISABLED"})

            def refresh_lock(lock):
                return replace(lock, source=minted) if lock.source == old_policy else lock

            authority = self.f.basis.authority
            self.f.basis = replace(self.f.basis, authority=replace(
                authority, user_locks=tuple(map(refresh_lock, authority.user_locks)),
                cases=tuple(replace(case, locks=tuple(map(refresh_lock, case.locks))) for case in authority.cases)))

        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=self.f.current["pin"])["task"]
        document = json.loads(dict(task.sources)[self.ws.policy])
        document["checks"]["power.timing"]["default"] = "DISABLED"
        replace_policy(document, "eligible-config-policy")
        policy_change = host.read(self.service)
        self.assertEqual((policy_change.item.state, policy_change.item.ticket.item_sha),
                         ("REASSESS", first.item_sha))
        self.assertNotEqual(policy_change.item.ticket.basis_sha, first.basis_sha)
        self.assertEqual((policy_change.progress.effective_commits, policy_change.progress.completed_windows), (4, 1))
        self.assertEqual(policy_change.basis_evidence.state, "PROVEN")
        self.assertEqual(self.path.read_bytes(), data)
        self.assertEqual(self.act(host, policy_change.item.ticket, "HANDLE", "handle-policy-change").receipt.state,
                         "HANDLED")

        # Keep the previous library original available for the saved lock
        # provenance. The real policy now selects the exact other revision.
        previous_library = self.ws.library
        authored_library = dict(task.sources)[previous_library]
        updated_library = replace(previous_library, revision="a13-other-library-version")
        document["library"] = asdict(updated_library)
        replaced_data = self.path.read_bytes()
        replace_policy(document, "selected-library-revision", library=(updated_library, authored_library))
        comparison = host.read(self.service)
        self.assertEqual((comparison.item.state, comparison.item.ticket.item_sha),
                         ("REASSESS", first.item_sha))
        self.assertNotEqual(comparison.item.ticket.basis_sha, policy_change.item.ticket.basis_sha)
        self.assertEqual((comparison.progress.effective_commits, comparison.progress.completed_windows), (5, 1))
        self.assertEqual(comparison.basis_evidence.reason, "source_reference_ambiguous")
        self.assertEqual(self.path.read_bytes(), replaced_data)
        self.ws.assert_no_runtime()
