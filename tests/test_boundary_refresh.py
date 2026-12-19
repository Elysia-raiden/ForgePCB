"""Real R03b read, delta and R00 question projection with synthetic approvals."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary as b, boundary_questions as q, boundary_refresh as r
from forgepcb import knowledge as k, knowledge_delta as kd
from forgepcb.source_checks import Source
from test_boundary_questions import (BASIC, DEFENCE, DENSE, ENVELOPE, EXPOSURE, GROUND, PROCESS,
                                     SCOPE, SIGNAL, cost, economics, fact)


CONTEXT = k.Context(SCOPE.project_id, SCOPE.revision, "I/O", SCOPE.mode, "proto", "CHIP-07-A", "FIT")
SOURCE = Source("private proof original", "rev:2a", "9" * 64)
PRIVATE = k.Record("same-note", "port protection", CONTEXT, SOURCE, "private loc #2",
                   k.Fact("measurement", "private scoped measurement ref"))
INTERNAL_EXPOSURE = "protection", "exposure:internal-port"
INTERNAL_DEFENCE = "protection", "responsibility:internal-port:external"

LIMITS = (
    fact(EXPOSURE, "external"), fact(DEFENCE, "owner confirmed", source="independently picked source"),
    fact(GROUND, "owner confirmed grounding"), fact(SIGNAL, "owner confirmed strategy"),
    fact(INTERNAL_EXPOSURE, "internal"), fact(INTERNAL_DEFENCE, "not relevant internally"),
    fact(ENVELOPE, "fit"), fact(PROCESS, "forbidden"),
)
ACTIONS = (
    q.ActionRequest("external", b.ReviewInterface(SCOPE, "external-port")),
    q.ActionRequest("external-other-review", b.ReviewInterface(SCOPE, "external-port")),
    q.ActionRequest("internal", b.ReviewInterface(SCOPE, "internal-port")),
    q.ActionRequest("via", b.ComparePackage(SCOPE, "place-A", DENSE)),
    q.ActionRequest("regular", b.ComparePackage(SCOPE, "place-A", BASIC)),
)


def frame(*records, now, context=CONTEXT, facts=LIMITS, requests=ACTIONS, proofs=None):
    if proofs is None:
        proofs = {rec.fingerprint: k.Evidence(rec.source, rec.locator, 1, 100, False) for rec in records}
    scope = b.ActionScope(context.project, context.revision, context.scenario)
    limits = b.Boundary(scope.project_id, scope.revision, facts)
    requests = tuple(replace(a, action=replace(a.action, scope=scope)) for a in requests)
    return r.Frame(limits, scope, kd.LookupInput(context, now, tuple(records), proofs), requests)


def basis(before, record=PRIVATE, *, key=DEFENCE, action="external", interface="external-port"):
    original, = [f for f in before.limits.facts if (f.group, f.key) == key]
    # Independent synthetic prior record consumed by this dated approval,
    # not recovered from the diff under test.
    return r.PriorBasis(before.lookup.context, before.lookup.now, action, interface, key,
                        r.decision_fingerprint(original), record.subject, record.fingerprint)


def grant(*records, context=CONTEXT, start=1, expiry=100, principal="controller"):
    return k.Access(principal, context, tuple(rec.fingerprint for rec in records), start, expiry)


def law(before, current, links, actions=None):
    chosen = tuple(a.action_id for a in current.requests) if actions is None else tuple(actions)
    return r.Authority("controller", chosen, r.frame_fingerprint(before, chosen),
                       r.frame_fingerprint(current, chosen), r.bases_fingerprint(links))


def statuses(report):
    return {a["action_id"]: (a["original"], a["preview"]) for a in report["actions"]}


def refresh(before, current, links=None, actions=None, **kw):
    links = (basis(before),) if links is None else links
    return r.preview(before, current, authority=law(before, current, links, actions), bases=links, **kw)


def prior_internal(now=18):
    return frame(now=now, facts=tuple(replace(f, value="internal") if (f.group, f.key) == EXPOSURE
                                      else f for f in LIMITS))


def current_review(old, new, key, *, record=None, reviewed_at=19, expires_at=30):
    def original(frame, dependency):
        return next(f for f in frame.limits.facts if (f.group, f.key) == dependency)

    # Separate test authority records adopted current approvals, not a
    # fingerprint obtained from boundary_refresh's projected output.
    prior = original(old, EXPOSURE)
    exposed = original(new, EXPOSURE)
    decision = original(new, key)
    return r.CurrentReview(new.lookup.context, "external-port", key, r.decision_fingerprint(prior),
                           r.decision_fingerprint(exposed), r.decision_fingerprint(decision),
                           reviewed_at, expires_at, record.subject if record is not None else None,
                           record.fingerprint if record is not None else None)


def with_reviews(before, current, approvals, **kwargs):
    authority = replace(law(before, current, ()), reviews_sha256=r.reviews_fingerprint(approvals))
    return r.preview(before, current, authority=authority, bases=(), current_reviews=approvals, **kwargs)


class BoundaryRefreshTests(TestCase):
    def test_actual_expiry_requestions_only_external_protection_and_keeps_hard_reject(self):
        valid_until_now = {PRIVATE.fingerprint: k.Evidence(SOURCE, PRIVATE.locator, 1, 20, False)}
        before, current = (frame(PRIVATE, now=now, proofs=valid_until_now) for now in (19, 20))
        guard = grant(PRIVATE)
        approved = (basis(before), basis(before, key=INTERNAL_DEFENCE, action="internal", interface="internal-port"))
        old_facts, old_actions, old_proofs = current.limits.facts, current.requests, current.lookup.evidence.copy()
        with (patch.object(kd, "read", wraps=kd.read) as real_delta,
              patch.object(q, "project", wraps=q.project) as real_questions):
            out = refresh(before, current, approved, previous_access=guard, current_access=guard)
        self.assertEqual((real_delta.call_count, real_questions.call_count), (1, 2))
        self.assertEqual(real_delta.call_args.args[:2], (before.lookup, current.lookup))
        self.assertEqual(q.project(current.limits, current.scope, current.requests)["can_continue"],
                         ("external", "external-other-review", "internal", "regular"))
        self.assertEqual(statuses(out), {
            "external": ("COMPARABLE", "HOLD"), "external-other-review": ("COMPARABLE", "HOLD"),
            "internal": ("COMPARABLE", "COMPARABLE"), "regular": ("COMPARABLE", "COMPARABLE"),
            "via": ("REJECT", "REJECT"),
        })
        self.assertEqual(out["reask"], (dict(dependency=DEFENCE, affected_actions=("external", "external-other-review"),
                                            reason="current_support_unverified"),))
        self.assertFalse(out["authorizes_execution"])
        self.assertEqual((current.limits.facts, current.requests, current.lookup.evidence),
                         (old_facts, old_actions, old_proofs))
        for hidden in (PRIVATE.id, PRIVATE.locator, PRIVATE.value.ref, PRIVATE.fingerprint, SOURCE.reference):
            self.assertNotIn(hidden, repr(out))

    def test_unchanged_real_basis_and_valid_renewal_do_not_reopen(self):
        old_proof = k.Evidence(SOURCE, PRIVATE.locator, 1, 30, False)
        before = frame(PRIVATE, now=10, proofs={PRIVATE.fingerprint: old_proof})
        access = grant(PRIVATE)
        for new_proof in (old_proof, replace(old_proof, reviewed_at=18, expires_at=80)):
            with self.subTest(new_proof=new_proof.reviewed_at):
                current = frame(PRIVATE, now=20, proofs={PRIVATE.fingerprint: new_proof})
                actual = k.lookup(current.lookup.context, (PRIVATE.subject,), now=20, channel="local",
                                  records=current.lookup.records, evidence=current.lookup.evidence, access=access)
                self.assertEqual(actual["items"][0]["fingerprint"], PRIVATE.fingerprint)
                out = refresh(before, current, current_access=access, previous_access=access)
                self.assertEqual(out["reask"], ())
                self.assertEqual(statuses(out)["external"], ("COMPARABLE", "COMPARABLE"))
        self.assertFalse(out["authorizes_execution"])

    def test_process_suffix_and_revision_do_not_use_an_unbound_new_sheet(self):
        public = replace(PRIVATE, private=False)
        before = frame(public, now=10)
        fixed = (basis(before, public),)
        for axis, value in (("process", "assembly-line-new"), ("model", "CHIP-07-B"),
                            ("revision", "saved-18")):
            with self.subTest(axis=axis):
                new_ctx = replace(CONTEXT, **{axis: value})
                new_record = replace(public, context=new_ctx, value=k.Fact("fact", "new unadopted sheet"))
                current = frame(public, new_record, now=20, context=new_ctx)
                args = before.lookup, current.lookup, (public.subject,)
                real = kd.read(*args, budget_bytes=20_000)
                self.assertEqual(real["context_changes"], (axis,))
                self.assertTrue(any(e["action"] == "NEW_BASIS" for e in real["rows"]))
                out = refresh(before, current, fixed)
                self.assertEqual([x["dependency"] for x in out["reask"]], [DEFENCE])
                self.assertEqual(statuses(out)["internal"], ("COMPARABLE", "COMPARABLE"))
                self.assertNotIn("new unadopted sheet", repr(out))

    def test_revocation_missing_wrong_principal_wrong_time_are_indistinguishable(self):
        before = frame(PRIVATE, now=10)
        previous = grant(PRIVATE)
        current = frame(PRIVATE, now=20)
        absent = frame(now=20)
        valid = refresh(before, current, previous_access=previous, current_access=previous)
        self.assertEqual(valid["reask"], ())
        expected = refresh(before, absent, previous_access=previous)
        self.assertEqual(len(expected["reask"]), 1)
        for now, access in (
                (current, None),
                (current, grant(PRIVATE, expiry=20)),
                (current, grant(PRIVATE, principal="someone else")),
                (current, grant(PRIVATE, start=21)),
                (current, grant(PRIVATE, context=replace(CONTEXT, assembly="DNP"))),
                (frame(PRIVATE, now=20, proofs={PRIVATE.fingerprint:
                        k.Evidence(SOURCE, PRIVATE.locator, 1, 100, True)}), previous),
                (frame(PRIVATE, now=20, proofs={PRIVATE.fingerprint:
                        k.Evidence(replace(SOURCE, revision="false"), PRIVATE.locator, 1, 100, False)}), previous),
        ):
            with self.subTest(access=access is not None):
                self.assertEqual(refresh(before, now, previous_access=previous, current_access=access), expected)
        # A fresh entitlement alone does not prove that the old decision was
        # based on a privately readable record at the independent prior time.
        self.assertEqual(refresh(before, current, current_access=grant(PRIVATE, start=20)), expected)
        self.assertEqual(refresh(before, current, current_access=grant(PRIVATE, start=20),
                                 previous_access=previous), valid)

    def test_unrelated_and_same_name_foreign_rows_cannot_perturb_budget_or_output(self):
        public = replace(PRIVATE, private=False)
        before, current = frame(public, now=10), frame(public, now=20)
        chosen = ("external",)
        links = (basis(before, public),)
        foreign = replace(public, context=replace(CONTEXT, project="unrelated synthetic project"),
                          value=k.Fact("fact", "foreign label private-ish"))
        illegal_same_label = replace(PRIVATE, locator="ungranted locator", value=k.Fact("fact", ("hidden html " * 2000).strip()))
        wrong_scope = replace(public, context=replace(CONTEXT, scope="another I/O group"))
        same_provenance_display = replace(public, source=replace(SOURCE, revision="different version suffix"))
        hidden_bad_public = replace(foreign, locator="unknown unicode\ud800")
        variants = (foreign, illegal_same_label, wrong_scope, same_provenance_display, hidden_bad_public)
        noisy_old = replace(before, lookup=replace(before.lookup, records=variants + (public,)))
        noisy_new = replace(current, lookup=replace(current.lookup, records=(public,) + variants[::-1]))
        for budget in (0, 1, 300, 32_000):
            with self.subTest(budget=budget):
                baseline = refresh(before, current, links, chosen, budget_bytes=budget)
                result = refresh(noisy_old, noisy_new, links, chosen, budget_bytes=budget,
                                 current_access=grant(illegal_same_label))
                self.assertEqual(result, baseline)
                self.assertEqual(len(result["actions"]), 1)
                self.assertNotIn("foreign", repr(result))
                self.assertNotIn("ungranted", repr(result))
        foreign_link = replace(links[0], context=foreign.context, record_sha256=foreign.fingerprint)
        self.assertEqual(refresh(before, current, (foreign_link, *links), chosen),
                         refresh(before, current, links, chosen))

    def test_wrong_action_scope_or_mixed_project_refuses_before_looking_up(self):
        before, current = frame(PRIVATE, now=10), frame(PRIVATE, now=20)
        foreign = frame(now=20, context=replace(CONTEXT, project="unrelated synthetic project"))
        wrong_action = replace(before.requests[0], action=replace(before.requests[0].action,
                               scope=replace(before.scope, mode="elsewhere")))
        invalid_before = replace(before, requests=(wrong_action, *before.requests[1:]))
        links = (basis(before),)
        configs = ((before, foreign, law(before, foreign, links)),
                   (invalid_before, current, law(invalid_before, current, links)),
                   (before, foreign, law(before, current, links)))
        for first, second, authority in configs:
            with patch.object(kd, "read", side_effect=AssertionError("unverified scope must not be queried")):
                out = r.preview(first, second, authority=authority, bases=links)
            self.assertEqual((out["status"], out["actions"], out["reask"]), ("UNKNOWN", (), ()))
            self.assertNotIn("unrelated synthetic project", repr(out))

    def test_new_explicit_decision_and_internal_counterpart_are_not_overwritten(self):
        before = frame(PRIVATE, now=10)
        old_decision = next(f for f in LIMITS if (f.group, f.key) == DEFENCE)
        new = replace(old_decision, value="new approved decision", source="new independent source")
        refreshed = tuple(new if f == old_decision else f for f in LIMITS)
        retained = refresh(before, frame(now=20, facts=refreshed))
        self.assertEqual(retained["reask"], ())
        self.assertEqual(statuses(retained)["external"], ("COMPARABLE", "COMPARABLE"))
        internal = tuple(replace(f, value="internal") if (f.group, f.key) == EXPOSURE else f for f in LIMITS)
        item = refresh(before, frame(now=20, facts=internal))
        self.assertEqual(item["reask"], ())
        self.assertEqual(statuses(item)["external"], ("COMPARABLE", "COMPARABLE"))

    def test_fresh_public_record_needs_prior_proof_and_bound_original_not_similar_reference(self):
        public = replace(PRIVATE, private=False)
        same_label = replace(public, source=replace(SOURCE, revision="rev:2b"))
        before = frame(public, now=10)
        fixed = (basis(before, public),)
        self.assertEqual(len(refresh(before, frame(same_label, now=20), fixed)["reask"]), 1)
        unproven = replace(before, lookup=replace(before.lookup, evidence={}))
        self.assertEqual(len(refresh(unproven, frame(public, now=20), fixed)["reask"]), 1)
        current = frame(public, now=20)
        forged = (replace(fixed[0], record_sha256=same_label.fingerprint),)
        result = r.preview(before, current, authority=law(before, current, fixed), bases=forged)
        self.assertEqual((result["status"], result["reason"]), ("UNKNOWN", "source_mapping_unverified"))
        self.assertEqual(refresh(before, current, fixed)["reask"], ())

    def test_actual_outward_activation_reasks_dormant_roles_without_changing_hard_limits(self):
        actions = (*ACTIONS, q.ActionRequest("hard-lot", cost()))
        exterior = LIMITS + economics(hard=84)
        interior = tuple(replace(f, value="internal") if (f.group, f.key) == EXPOSURE else f for f in exterior)
        first = frame(now=18, facts=interior, requests=actions)
        for revision in (CONTEXT.revision, "verified-followup-revision"):
            with self.subTest(revision=revision):
                ctx = replace(CONTEXT, revision=revision)
                scope = b.ActionScope(ctx.project, ctx.revision, ctx.scenario)
                current_cost = replace(cost(), basis=replace(cost().basis, scope=scope))
                second = frame(now=20, context=ctx, facts=exterior,
                               requests=(*ACTIONS, q.ActionRequest("hard-lot", current_cost)))
                previous = b.PriorAction(first.limits, first.requests[0].action)
                direct = b.preflight(second.limits, second.requests[0].action, previous=previous)
                self.assertEqual(direct["recheck"][EXPOSURE[1]], ["protection", "grounding", "signal"])
                due = set(direct["exposure_change"]["active_reviews"])
                self.assertEqual(due, {DEFENCE, GROUND, SIGNAL})
                self.assertEqual(direct["status"], "COMPARABLE")
                pristine = first.limits, second.limits, first.requests, second.requests
                with (patch.object(b, "preflight", wraps=b.preflight) as actual,
                      patch.object(k, "lookup", side_effect=AssertionError("no scoped evidence to read"))):
                    report = refresh(first, second, ())
                self.assertTrue(any(call.kwargs.get("previous") == previous for call in actual.call_args_list))
                self.assertEqual(statuses(report), {
                    "external": ("COMPARABLE", "HOLD"),
                    "external-other-review": ("COMPARABLE", "HOLD"),
                    "internal": ("COMPARABLE", "COMPARABLE"),
                    "regular": ("COMPARABLE", "COMPARABLE"),
                    "via": ("REJECT", "REJECT"),
                    "hard-lot": ("REJECT", "REJECT"),
                })
                self.assertEqual({row["dependency"] for row in report["reask"]}, due)
                self.assertTrue(all(row["affected_actions"] == ("external", "external-other-review")
                                    for row in report["reask"]))
                self.assertFalse(report["authorizes_execution"])
                self.assertEqual(pristine, (first.limits, second.limits, first.requests, second.requests))

    def test_swapping_request_ids_does_not_rebind_entity_history_or_fresh_approvals(self):
        left, right = "external-port", "independent-jack"
        right_keys = tuple((group, key.replace(left, right)) for group, key in (DEFENCE, GROUND, SIGNAL))
        whole = (*LIMITS, fact(("protection", "exposure:" + right), "external"),
                 *(fact(key, "already externally reviewed") for key in right_keys), *economics(hard=84))
        old_facts = tuple(replace(f, value="internal") if (f.group, f.key) == EXPOSURE else f for f in whole)

        def requests(a, b_port):
            return (q.ActionRequest("alpha", b.ReviewInterface(SCOPE, a)), q.ActionRequest("beta", b.ReviewInterface(SCOPE, b_port)),
                    q.ActionRequest("lot", cost()))

        old = frame(now=17, facts=old_facts, requests=requests(left, right))
        exchanged = frame(now=17, facts=old_facts, requests=requests(right, left)[::-1])
        current = frame(now=20, facts=whole, requests=requests(left, right))
        actual, = [req.action for req in exchanged.requests if req.action_id == "beta"]
        prior = b.PriorAction(exchanged.limits, actual)
        first = current.requests[0].action
        self.assertEqual(set(b.preflight(current.limits, first, previous=prior)["exposure_change"]["active_reviews"]),
                         {DEFENCE, GROUND, SIGNAL})
        approval = current_review(old, current, DEFENCE, reviewed_at=18)
        with patch.object(b, "preflight", wraps=b.preflight) as real:
            result = with_reviews(exchanged, current, (approval,))
        self.assertEqual(result, with_reviews(old, current, (approval,)))
        self.assertIn(prior, [invocation.kwargs.get("previous") for invocation in real.call_args_list])
        self.assertEqual(statuses(result), {"alpha": ("COMPARABLE", "HOLD"), "beta": ("COMPARABLE", "COMPARABLE"),
                                            "lot": ("REJECT", "REJECT")})
        self.assertEqual({item["dependency"]: item["affected_actions"] for item in result["reask"]},
                         {GROUND: ("alpha",), SIGNAL: ("alpha",)})

    def test_no_authorized_prior_entity_gets_neutral_review_not_hidden_history(self):
        alpha = q.ActionRequest("alpha", b.ReviewInterface(SCOPE, "external-port"))
        beta = q.ActionRequest("beta", b.ReviewInterface(SCOPE, "internal-port"))
        hard = q.ActionRequest("lot", cost())
        hidden = replace(alpha, action_id="hidden-prior-request")
        other = replace(beta, action_id="alpha")  # same label, different entity
        limits = (*LIMITS, *economics(hard=84))
        now = frame(PRIVATE, now=20, facts=limits, requests=(alpha, beta, hard))
        known = frame(now=18, facts=limits, requests=(alpha, beta, hard))
        self.assertEqual(refresh(known, now, ())["reask"], ())  # genuinely known prior exterior
        hidden_exterior = frame(PRIVATE, now=18, facts=limits, requests=(other, beta, hard, hidden))
        hidden_interior = replace(hidden_exterior, limits=replace(hidden_exterior.limits, facts=tuple(
            replace(f, value="internal") if (f.group, f.key) == EXPOSURE else f for f in limits)))
        no_prior = replace(hidden_exterior, requests=(other, beta, hard))
        proof = current_review(hidden_interior, now, DEFENCE, reviewed_at=19)
        historical_support = basis(hidden_exterior, action=hidden.action_id)
        for before in (hidden_exterior, hidden_interior, no_prior):
            authorized = replace(law(before, now, (historical_support,)),
                                 reviews_sha256=r.reviews_fingerprint((proof,)))
            with (patch.object(k, "lookup", side_effect=AssertionError("ungranted history must not be used")),
                  patch.object(b, "preflight", wraps=b.preflight) as real):
                report = r.preview(before, now, authority=authorized, bases=(historical_support,),
                                   current_reviews=(proof,), current_access=grant(PRIVATE))
            self.assertEqual(statuses(report)["alpha"], ("COMPARABLE", "HOLD"))
            self.assertEqual(statuses(report)["lot"], ("REJECT", "REJECT"))
            self.assertEqual({(x["dependency"], x["affected_actions"], x["reason"]) for x in report["reask"]},
                             {(dep, ("alpha",), "current_interface_history_unverified")
                              for dep in (DEFENCE, GROUND, SIGNAL)})
            self.assertNotIn("hidden-prior", repr(report))
            self.assertFalse(any(call.kwargs.get("previous") is not None
                                 and call.kwargs["previous"].action.interface == "external-port"
                                 for call in real.call_args_list))
        suggested = replace(now, limits=replace(now.limits, facts=tuple(
            replace(f, state="proposed") if (f.group, f.key) == EXPOSURE else f for f in limits)))
        self.assertEqual(refresh(no_prior, suggested, ())["reask"], ())

    def test_already_active_expired_support_follows_entity_not_historical_request_id(self):
        pub = replace(PRIVATE, private=False)
        a = q.ActionRequest("alpha", b.ReviewInterface(SCOPE, "external-port"))
        b_port = q.ActionRequest("beta", b.ReviewInterface(SCOPE, "internal-port"))
        clone = replace(a, action_id="also-exterior")
        old = frame(pub, now=17, requests=(a, b_port, clone))
        swapped = replace(old, requests=(replace(a, action_id="beta"), replace(b_port, action_id="alpha"), clone))
        external_basis = basis(old, pub, action="alpha")
        revoked = frame(now=20, requests=(a, b_port, clone))
        with patch.object(kd, "read", wraps=kd.read) as used:
            result = refresh(swapped, revoked, (external_basis,))
        self.assertEqual(used.call_count, 1)
        self.assertEqual(result, refresh(old, revoked, (external_basis,)))
        self.assertEqual(result["reask"], (dict(dependency=DEFENCE, affected_actions=("alpha", "also-exterior"),
                                                reason="current_support_unverified"),))
        retained = frame(pub, now=20, requests=(a, b_port, clone))
        repeated = replace(external_basis, action_id=clone.action_id)
        with patch.object(kd, "read", wraps=kd.read) as used:
            self.assertEqual(refresh(swapped, retained, (external_basis, repeated))["reask"], ())
        self.assertEqual(used.call_count, 1)

    def test_actual_current_approvals_resolve_only_their_exact_fresh_exterior_duties(self):
        old, current = prior_internal(), frame(now=20)
        implicit = refresh(old, current, ())
        self.assertEqual({row["dependency"] for row in implicit["reask"]}, {DEFENCE, GROUND, SIGNAL})
        approvals = tuple(current_review(old, current, key) for key in (DEFENCE, GROUND, SIGNAL))
        with patch.object(k, "lookup", side_effect=AssertionError("explicit decision does not need unrelated knowledge")):
            half = with_reviews(old, current, approvals[:1])
            valid = with_reviews(old, current, approvals)
        self.assertEqual({row["dependency"] for row in half["reask"]}, {GROUND, SIGNAL})
        self.assertEqual((valid["reask"], statuses(valid)["external"]), ((), ("COMPARABLE", "COMPARABLE")))
        self.assertFalse(valid["authorizes_execution"])
        for bad in (replace(approvals[0], reviewed_at=old.lookup.now),
                    replace(approvals[0], expires_at=current.lookup.now),
                    replace(approvals[0], prior_exposure_sha256="a"*64),
                    replace(approvals[0], exposure_sha256="b"*64),
                    replace(approvals[0], decision_sha256="c"*64),
                    replace(approvals[0], interface="internal-port"),
                    replace(approvals[0], context=replace(CONTEXT, revision="current-looking-other-revision"))):
            with self.subTest(review=bad.reviewed_at, expiry=bad.expires_at, scope=bad.context.revision):
                self.assertEqual(with_reviews(old, current, (bad,)), implicit)
        tampered = r.preview(old, current, bases=(), authority=law(old, current, ()), current_reviews=approvals)
        self.assertEqual((tampered["status"], tampered["reason"], tampered["actions"]),
                         ("UNKNOWN", "current_review_binding_unverified", ()))

        repackaged = tuple(replace(f, source="no independent outside approval of this renamed source")
                           if (f.group, f.key) == DEFENCE else f for f in LIMITS)
        self.assertEqual(refresh(old, frame(now=20, facts=repackaged), ()), implicit)
        self.assertEqual(with_reviews(old, frame(now=20, facts=repackaged), approvals[:1]), implicit)

        # Missing grounding remains a genuine R00 HOLD even if someone
        # supplies the corresponding approval from a different fact envelope.
        absent = frame(now=20, facts=tuple(f for f in LIMITS if (f.group, f.key) != GROUND))
        retained = with_reviews(old, absent, approvals)
        self.assertEqual(statuses(retained)["external"], ("HOLD", "HOLD"))
        self.assertEqual(tuple(row["dependency"] for row in retained["reask"]), (GROUND,))

    def test_knowledge_backed_exterior_renewal_uses_exact_current_authorized_original(self):
        old, current = prior_internal(), frame(PRIVATE, now=20, proofs={PRIVATE.fingerprint:
                        k.Evidence(PRIVATE.source, PRIVATE.locator, 19, 40, False)})
        approval = current_review(old, current, DEFENCE, record=PRIVATE)
        access = grant(PRIVATE)
        with patch.object(k, "lookup", wraps=k.lookup) as lookup:
            allowed = with_reviews(old, current, (approval,), current_access=access)
        lookup.assert_called_once()
        self.assertEqual(lookup.call_args.kwargs["access"], access)
        self.assertEqual({row["dependency"] for row in allowed["reask"]}, {GROUND, SIGNAL})
        concealed = with_reviews(old, frame(now=20), (approval,), current_access=access)
        for exact_now, right, budget in (
                (current, None, 32_000), (current, grant(PRIVATE, expiry=20), 32_000),
                (current, grant(PRIVATE, principal="not-appointed"), 32_000), (current, access, 0),
                (frame(PRIVATE, now=20, proofs={PRIVATE.fingerprint:
                        replace(current.lookup.evidence[PRIVATE.fingerprint], withdrawn=True)}), access, 32_000)):
            with self.subTest(access=right is not None, budget=budget):
                withheld = with_reviews(old, exact_now, (approval,), current_access=right, budget_bytes=budget)
                self.assertEqual(withheld, concealed)
        direct = replace(approval, subject=None, record_sha256=None)
        with patch.object(k, "lookup", side_effect=AssertionError("an unneeded private source is not consulted")):
            self.assertEqual(with_reviews(old, current, (direct, approval)), with_reviews(old, current, (direct,)))
        for candidate in (allowed, concealed):
            for secret in (PRIVATE.id, PRIVATE.fingerprint, PRIVATE.locator, SOURCE.reference, PRIVATE.value.ref):
                self.assertNotIn(secret, repr(candidate))

    def test_already_exposed_metadata_and_conditional_suggestion_are_not_new_effective_exposure(self):
        old = prior_internal()
        proposal = frame(now=20, facts=tuple(replace(f, state="proposed") if (f.group, f.key) == EXPOSURE
                                            else f for f in LIMITS))
        pending = refresh(old, proposal, ())
        self.assertEqual((statuses(pending)["external"], pending["reask"]), (("HOLD", "HOLD"), ()))
        updated = frame(now=20, facts=tuple(replace(f, source="administrative-enclosure-alias-only")
                                           if (f.group, f.key) == EXPOSURE else f for f in LIMITS))
        a = frame(now=18)
        base_r00 = b.preflight(updated.limits, updated.requests[0].action,
                               previous=b.PriorAction(a.limits, a.requests[0].action))
        self.assertTrue(base_r00["recheck"])
        retained = refresh(a, updated, ())
        self.assertEqual((statuses(retained)["external"], retained["reask"]), (("COMPARABLE", "COMPARABLE"), ()))
        approved = refresh(frame(now=18, facts=proposal.limits.facts), updated, ())
        self.assertEqual({row["dependency"] for row in approved["reask"]}, {DEFENCE, GROUND, SIGNAL})
        chosen = refresh(old, updated, (), actions=("external", "regular"))
        self.assertEqual(set(statuses(chosen)), {"external", "regular"})
        self.assertTrue(all(row["affected_actions"] == ("external",) for row in chosen["reask"]))

    def test_expired_exposure_support_does_not_guess_exposure_or_grant_protection(self):
        visible = replace(PRIVATE, private=False)
        before = frame(visible, now=10)
        after = frame(now=20)
        only = (basis(before, visible, key=EXPOSURE), basis(before, visible))
        result = refresh(before, after, only)
        self.assertEqual([x["dependency"] for x in result["reask"]], [EXPOSURE])
        self.assertEqual(statuses(result)["external"], ("COMPARABLE", "HOLD"))
        self.assertFalse(result["authorizes_execution"])

    def test_requestion_cannot_release_a_real_hard_budget_or_forgive_via_in_pad(self):
        public = replace(PRIVATE, private=False)
        actions = tuple(replace(a, require=(DEFENCE,)) if a.action_id == "via" else a for a in ACTIONS)
        actions += (q.ActionRequest("lot under blocked budget", cost(), require=(DEFENCE,)),)
        facts = LIMITS + economics(hard=84)
        before = frame(public, now=10, facts=facts, requests=actions)
        current = frame(now=20, facts=facts[::-1], requests=actions[::-1])
        independent = q.project(current.limits, current.scope, current.requests)
        self.assertEqual(next(a for a in independent["actions"] if a["action_id"] == "lot under blocked budget")
                         ["blockers"][0]["kind"], "hard_budget")
        result = refresh(before, current, (basis(before, public),))
        self.assertEqual(statuses(result)["lot under blocked budget"], ("REJECT", "REJECT"))
        self.assertEqual(statuses(result)["via"], ("REJECT", "REJECT"))
        self.assertEqual(result["reask"][0]["affected_actions"], ("external", "external-other-review"))
        self.assertFalse(result["authorizes_execution"])

    def test_different_authorized_supports_do_not_inherit_each_others_evidence(self):
        public = replace(PRIVATE, private=False)
        secondary = replace(public, id="independent grounding source", subject="return path")
        before = frame(public, secondary, now=10)
        links = basis(before, public), basis(before, secondary, key=GROUND)
        proof = k.Evidence(SOURCE, public.locator, 1, 20, False)
        proofs = {public.fingerprint: proof, secondary.fingerprint: replace(proof, expires_at=90)}
        current = frame(public, secondary, now=20, proofs=proofs)
        got = refresh(before, current, links)
        self.assertEqual([x["dependency"] for x in got["reask"]], [DEFENCE])
        # An independently attested but conflicting mapping for the same
        # decision does not select an arbitrary surviving source.
        conflicting = replace(links[1], decision_sha256=links[0].decision_sha256, dependency=DEFENCE)
        good = frame(public, secondary, now=20)
        ambiguous = refresh(before, good, (*links, conflicting))
        self.assertEqual([x["dependency"] for x in ambiguous["reask"]], [DEFENCE])
        self.assertNotIn(secondary.id, repr(ambiguous))
        self.assertEqual(refresh(before, good, links)["reask"], ())
