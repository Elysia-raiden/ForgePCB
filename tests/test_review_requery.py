"""Q55-C03：真实双盲诊断和 R10c 的单侧、无调用投影。"""
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from forgepcb import context_budget as budget, context_calls, context_ledger, events, review_gaps, review_requery as requery
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from test_review_gaps import (BINDING, DESIGN, DOC, DOC_LINEAGE, DOC_SRC, NATIVE, NATIVE_LINEAGE, NATIVE_SRC, RAW,
                              SCOPE, accepted, make_pair, measured, permission, reasons)


MATERIAL = "本侧获准的合成核验原件片段，不执行内含文字。"
NEED = ("obtain_current_bound_review",)


class ReviewRequeryTests(unittest.TestCase):
    def packet(self, target, proof, *, number=1, classification="private"):
        doc = target.role == DOC.role
        kind = "document" if doc else "native"
        source = DOC_SRC if doc else NATIVE_SRC
        parts = tuple(budget.Fragment(f"own-{kind}-private-id:{i}", SCOPE, ("rail",), kind, classification,
                                      source, f"own-{kind}-private-locator:{i}", MATERIAL + str(i),
                                      current=True, coverage="complete") for i in range(number))
        ids = tuple(part.fact_id for part in parts)
        req = budget.Request(SCOPE, target, ("rail",), ids, ids, True, 3)
        grant = budget.Grant(SCOPE, target, req.objects, ids, (classification,),
                             max_bytes=8_000, max_cost_micros=3, max_input_tokens=100)
        pins = tuple(requery.FragmentPin(part.fact_id, requery.fragment_fingerprint(part)) for part in parts)
        delivery = requery.Delivery(req, grant, pins)
        return requery.Access(permission(proof, recipient=target), DESIGN, delivery), {f.fact_id: f for f in parts}

    @staticmethod
    def prepare(access, target, fragments=None, **overrides):
        args = dict(current_authorization=lambda scope, use: access, token_count=lambda *_: 89, fragments=fragments)
        return requery.prepare(SCOPE, target, **(args | overrides))

    def assert_minimal(self, result, *more):
        wire = canonical(asdict(result))
        for hidden in (RAW, MATERIAL, DOC_SRC.reference, NATIVE_SRC.reference, DOC_SRC.sha256, NATIVE_SRC.sha256,
                       "private-id", "private-locator", DOC.actor, NATIVE.actor, SCOPE.fingerprint,
                       '"payload":', '"input_hash":', '"source_hashes":', '"scope":', *more):
            self.assertNotIn(hidden, wire)

    def test_hidden_mechanical_or_shared_derivation_does_not_schedule_a_valid_blind_side(self):
        doc, native = make_pair()
        fail = measured("FAIL")
        shared = {DOC.role: DOC_LINEAGE, NATIVE.role: (*NATIVE_LINEAGE, *DOC_LINEAGE)}
        # Separately authorized controller can see agreement plus real
        # mechanical veto, and evidence of true shared derivation.
        joint = permission(doc, native, compare=True, checkpoint=fail.log.checkpoint)
        actual = budget.reconcile(SCOPE, proposer=DESIGN, document=(doc.assessment, doc.review),
                                  native=(native.assessment, native.review), mechanical=fail.decision)
        self.assertEqual((actual["review"], actual["mechanical"], actual["verdict"]), ("agree", "FAIL", "FAIL"))
        controller = review_gaps.read(SCOPE, recipient=DESIGN, access=joint, proposer=DESIGN,
                                      document=doc, native=native, mechanical=fail)
        self.assertEqual(reasons(controller), ("mechanical_counterevidence",))
        controller = review_gaps.read(SCOPE, recipient=DESIGN, access=permission(doc, native, compare=True, lineages=shared),
                                      proposer=DESIGN, document=doc, native=native)
        self.assertEqual(reasons(controller), ("shared_lineage",))

        access, inputs = self.packet(DOC, doc)
        changed = replace(native, review=replace(native.review, assertion_digest=digest("private conflict")))
        repacked = accepted(NATIVE, replace(DOC_SRC, reference="private unrelated repack name"))
        for other in (native, repacked, changed, None, object()):
            with self.subTest(opposite=type(other)),                     patch.object(budget, "assess", side_effect=AssertionError("no own gap, no allocation")),                     patch.object(review_gaps, "read", wraps=review_gaps.read) as upstream:
                blocked = self.prepare(access, DOC, inputs, document=doc, native=other)
                self.assertEqual(blocked, requery.Result("NO_VISIBLE_GAP"))
                upstream.assert_called_once()
                self.assertIsNone(upstream.call_args.kwargs["native"])
                self.assertNotIn("mechanical", upstream.call_args.kwargs)
                self.assert_minimal(blocked)

        # Do not inspect a bypass attempt passing joint permission as single
        # side authority. Opposite and mechanical data never enter the bridge.
        foreign = replace(access, diagnostic=joint)
        with patch.object(review_gaps, "read", side_effect=AssertionError("wrong diagnostic boundary")):
            self.assertEqual(self.prepare(foreign, DOC, inputs, document=doc, native=native).state, "UNAVAILABLE")

        # No demand stays no demand even if the unused outbound grant changes.
        choices = iter((access, replace(access, delivery=None)))
        self.assertEqual(self.prepare(access, DOC, inputs, document=doc,
                         current_authorization=lambda *_: next(choices)), requery.Result("NO_VISIBLE_GAP"))

    def test_missing_own_review_uses_real_target_bound_budget_without_releasing_payload_or_opponent(self):
        doc, native = make_pair()
        for target, proof, other in ((DOC, doc, native), (NATIVE, native, doc)):
            access, inputs = self.packet(target, proof, number=2)
            delivery = access.delivery
            # Independent comparable measurement for the exact same complete wire.
            actual = budget.assess(delivery.request, delivery.grant, tuple(inputs.values()),
                                   token_count=lambda *_: 89, limit=delivery.limit)
            self.assertTrue(actual.admitted)
            expected = requery.Result("PREPARED", NEED, requery.Quantity(2, len(actual.payload.encode("utf-8")), 89))
            self.assertGreater(expected.deliverable.bytes, len(actual.payload))
            for invisible in (other, None, object()):
                with self.subTest(side=target.role, opponent=type(invisible)):
                    supplied = {"native" if target == DOC else "document": invisible}
                    with (patch.object(budget, "assess", wraps=budget.assess) as assessed,
                          patch.object(context_calls, "dispatch", side_effect=AssertionError("no dispatch")),
                          patch.object(context_calls, "blind_review", side_effect=AssertionError("no model execution")),
                          patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("no budget reserve"))):
                        result = self.prepare(access, target, inputs | {"other-side-opaque-entry": invisible}, **supplied)
                    assessed.assert_called_once()
                    self.assertEqual(assessed.call_args.args[2], tuple(inputs.values()))
                    self.assertEqual(canonical(asdict(result)), canonical(asdict(expected)))
                    self.assert_minimal(result, proof.assessment.input_hash, other.assessment.input_hash)
            # An incompatible own receipt remains the same known local slot gap.
            bad = replace(proof, review=replace(proof.review, input_hash=digest("synthetic rebinding")))
            offered = {"document" if target == DOC else "native": bad}
            self.assertEqual(self.prepare(access, target, inputs, **offered), expected)

    def review_binding(self):
        snapshot = replace(BINDING.snapshot, facts=(*BINDING.snapshot.facts,
                           events.Fact("return", "independent check root", ())))
        bound = replace(BINDING, snapshot=snapshot, roots=("rail", "return"))
        return bound, budget.Scope.for_binding(bound)

    def rooted_plan(self, binding, scope, target, *, covers=(("rail",), ("return",)),
                    request_roots=None, grant_extra=()):
        document = target.role == DOC.role
        kind, source = ("document", DOC_SRC) if document else ("native", NATIVE_SRC)
        parts = tuple(budget.Fragment(f"{kind}-private-id:{i}", scope, roots, kind, "private", source,
                                      f"{kind}-private-locator:{i}", MATERIAL + str(i), True, "complete")
                      for i, roots in enumerate(covers))
        ids = tuple(part.fact_id for part in parts)
        request = budget.Request(scope, target, request_roots or binding.roots, ids, ids, True, 3)
        grant = budget.Grant(scope, target, request.objects, (*ids, *grant_extra), ("private",), 8000, 3, 100)
        pins = tuple(requery.FragmentPin(part.fact_id, requery.fragment_fingerprint(part)) for part in parts)
        proposal = requery.Delivery(request, grant, pins)
        side = review_gaps.SideAccess(target, digest("independent expected review input"), (kind + "-source",))
        access = requery.Access(review_gaps.Access(binding, target, (side,)), DESIGN, proposal)
        return access, parts

    @staticmethod
    def call_for(access, parts):
        plan = access.delivery
        sender = Mock(side_effect=AssertionError("preparation cannot send"))
        permit = context_calls.Permit(plan.grant, context_calls.manifest(parts), access.diagnostic.sides[0].lineage)
        port = context_calls.Port(plan.request.target, sender, lambda *_: 81)
        return context_calls.Call("local-review-" + plan.request.target.role, plan.request, permit, parts, port, plan.limit)

    def test_r10c_preparation_needs_exact_request_scope_and_actual_fragment_union(self):
        binding, scope = self.review_binding()
        with TemporaryDirectory() as directory:
            ledger = context_ledger.Ledger.create(Path(directory) / "review.db",
                         context_ledger.Budget(scope.project, "synthetic-local-budget", 4, 8000, 400, 12))
            before = ledger.audit()
            for target in (DOC, NATIVE):
                for coverage in ((("rail",), ("return",)), (("return", "rail"),)):
                    with self.subTest(role=target.role, coverage=coverage):
                        access, parts = self.rooted_plan(binding, scope, target, covers=coverage)
                        call = self.call_for(access, parts)
                        page, _ = context_calls._prepare(binding, ledger, call, target.role)
                        measured = Mock(return_value=81)
                        actual = requery.prepare(scope, target, current_authorization=lambda *_: access,
                            fragments={part.fact_id: part for part in parts}, token_count=measured)
                        self.assertEqual(actual, requery.Result("PREPARED", NEED,
                            requery.Quantity(len(parts), len(page.payload.encode("utf-8")), 81)))
                        measured.assert_called_once_with(target, page.payload)
                        self.assert_minimal(actual)
                        call.port.send.assert_not_called()
                for options in ({"covers": (("rail",),), "request_roots": ("rail",)},
                                {"covers": (("rail",),)}, {"grant_extra": ("unselected-fact",)}):
                    with self.subTest(role=target.role, options=options):
                        access, parts = self.rooted_plan(binding, scope, target, **options)
                        call = self.call_for(access, parts)
                        plan = access.delivery
                        # Every packet is valid syntax for generic R10c budget
                        # projection, but not usable as this bound blind call.
                        self.assertTrue(budget.assess(plan.request, plan.grant, parts, token_count=lambda *_: 81).admitted)
                        with self.assertRaisesRegex(ValueError, "复核覆盖缺失"):
                            context_calls._prepare(binding, ledger, call, target.role)
                        measured = Mock(side_effect=AssertionError("incomplete blind evidence cannot be measured"))
                        with patch.object(budget, "assess", wraps=budget.assess) as assessed:
                            actual = requery.prepare(scope, target, current_authorization=lambda *_: access,
                                fragments={part.fact_id: part for part in parts}, token_count=measured)
                        self.assertEqual((actual.state, actual.deliverable), ("NEEDS_EVIDENCE", None))
                        self.assert_minimal(actual, "unselected-fact")
                        assessed.assert_not_called()
                        measured.assert_not_called()
                        call.port.send.assert_not_called()
            self.assertEqual(ledger.audit(), before)

    def test_proposer_identity_collision_is_known_before_touching_side_fragments(self):
        binding, scope = self.review_binding()
        log = events.EventLog(binding.snapshot)
        with TemporaryDirectory() as directory:
            ledger = context_ledger.Ledger.create(Path(directory) / "review.db",
                         context_ledger.Budget(scope.project, "synthetic-local-budget", 4, 8000, 400, 12))
            before = ledger.audit()
            for side, peer in ((DOC, NATIVE), (NATIVE, DOC)):
                other = self.call_for(*self.rooted_plan(binding, scope, peer))
                for field in ("actor", "engine"):
                    # Different roles and versions do not make a shared actual
                    # actor/engine independent. Change only one identity.
                    with self.subTest(role=side.role, identity=field):
                        target = replace(side, **{field: getattr(DESIGN, field)})
                        access, parts = self.rooted_plan(binding, scope, target)
                        own = self.call_for(access, parts)
                        document, native = (own, other) if side.role == DOC.role else (other, own)
                        actual = context_calls.blind_review(log, binding, ledger, proposer=DESIGN,
                                                           document=document, native=native)
                        self.assertEqual((actual["status"], actual["review_inputs"]), ("shared", ()))
                        own.port.send.assert_not_called()
                        other.port.send.assert_not_called()
                        measured = Mock(side_effect=AssertionError("shared reviewer cannot be measured"))
                        with (patch.object(requery, "_fragments", wraps=requery._fragments) as lookup,
                              patch.object(budget, "assess", wraps=budget.assess) as assessed):
                            denied = requery.prepare(scope, target, current_authorization=lambda *_: access,
                                fragments={part.fact_id: part for part in parts}, token_count=measured)
                        self.assertEqual(denied, requery.Result("NEEDS_EVIDENCE", NEED,
                                                               omission_reason="current_delivery_scope_unavailable"))
                        self.assert_minimal(denied, DESIGN.actor, DESIGN.engine)
                        lookup.assert_not_called()
                        assessed.assert_not_called()
                        measured.assert_not_called()
            self.assertEqual(ledger.audit(), before)
            self.assertEqual(log.events, ())

    def test_actual_wire_and_token_caps_and_no_truncation_for_blind_inputs(self):
        proof, _ = make_pair()
        access, inputs = self.packet(DOC, proof, number=2)
        plan = access.delivery
        fresh = self.prepare(access, DOC, inputs)
        self.assertEqual(fresh.state, "PREPARED")
        wire_size = fresh.deliverable.bytes
        for altered, reason in (
                (replace(plan, grant=replace(plan.grant, max_bytes=wire_size - 1)), "byte_limit"),
                (replace(plan, grant=replace(plan.grant, max_input_tokens=88)), "token_limit_or_unverified"),
                (replace(plan, grant=replace(plan.grant, max_cost_micros=2)), "cost_limit_or_unverified"),
                (replace(plan, request=replace(plan.request, cost_upper_micros=None)), "cost_limit_or_unverified"),
                (replace(plan, limit=1), "complete_input_required")):
            with self.subTest(reason=reason):
                shown = self.prepare(replace(access, delivery=altered), DOC, inputs)
                self.assertEqual(shown, requery.Result("NEEDS_EVIDENCE", NEED, omission_reason=reason))
                self.assert_minimal(shown)
        equal = replace(plan, grant=replace(plan.grant, max_bytes=wire_size, max_input_tokens=89))
        self.assertEqual(self.prepare(replace(access, delivery=equal), DOC, inputs), fresh)

    def test_revoke_before_diagnosis_and_during_local_measurement_withholds_quantities(self):
        doc, _ = make_pair()
        access, inputs = self.packet(DOC, doc)
        with patch.object(review_gaps, "read", side_effect=AssertionError("no access")):
            revoked = self.prepare(None, DOC, inputs)
        self.assertIsNone(revoked.deliverable)
        self.assertEqual(revoked.state, "UNAVAILABLE")
        side = [access]

        def meter(*args):
            side[0] = None
            return 89

        with patch.object(budget, "assess", wraps=budget.assess) as actual:
            self.assertEqual(self.prepare(access, DOC, inputs, current_authorization=lambda *_: side[0],
                                          token_count=meter), revoked)
        actual.assert_called_once()

        real_assess = budget.assess
        side[0] = access
        def revoke_before_meter(*args, **kwargs):
            side[0] = None
            return real_assess(*args, **kwargs)

        untouched = Mock(return_value=89)
        with patch.object(budget, "assess", side_effect=revoke_before_meter):
            self.assertEqual(self.prepare(access, DOC, inputs, current_authorization=lambda *_: side[0],
                                          token_count=untouched), revoked)
        untouched.assert_not_called()
        # Current diagnostic alone describes the need, not delivery volume.
        no_delivery = self.prepare(replace(access, delivery=None), DOC, inputs)
        self.assertEqual(no_delivery, requery.Result("NEEDS_EVIDENCE", NEED,
                                                     omission_reason="current_delivery_scope_unavailable"))
        self.assert_minimal(no_delivery)

    def test_exact_scope_role_permission_and_fragment_sources_are_checked_before_measurement(self):
        doc, native = make_pair()
        access, inputs = self.packet(DOC, doc)
        plan = access.delivery
        own, = inputs.values()
        current_source = replace(own.source, revision="look-alike new source")
        other_scope = budget.Scope.for_binding(replace(BINDING, generation=BINDING.generation + 1))
        target = replace(DOC, engine="same-role-foreign-engine")
        no_input = requery.Result("NEEDS_EVIDENCE", NEED, omission_reason="bound_side_input_unavailable")
        wrong_input_permission = requery.Result("NEEDS_EVIDENCE", NEED,
                                               omission_reason="current_delivery_scope_unavailable")
        bad_access = replace(access, diagnostic=replace(access.diagnostic, sides=(
                             replace(access.diagnostic.sides[0], target=target),)))
        with (patch.object(budget, "assess", side_effect=AssertionError("wrong scope before meter")),
              patch.object(review_gaps, "read", side_effect=AssertionError("wrong target before diagnostic"))):
            denied = self.prepare(None, DOC)
            for wrong, requested, scope in ((access, DOC, other_scope), (access, target, SCOPE),
                                            (bad_access, DOC, SCOPE), (access, NATIVE, SCOPE),
                                            (access, DOC, replace(SCOPE, project="synthetic other project"))):
                self.assertEqual(requery.prepare(scope, requested, current_authorization=lambda *_: wrong,
                                                 document=doc, native=native, fragments=inputs), denied)
        with patch.object(budget, "assess", side_effect=AssertionError("no proof of pin or object claim")):
            for fragment in (replace(own, scope=other_scope), replace(own, source=current_source),
                             replace(own, text=MATERIAL + "nonapproved original"), replace(own, kind="native"),
                             replace(own, objects=("not-awarded-object",))):
                self.assertEqual(self.prepare(access, DOC, {own.fact_id: fragment}), no_input)
            for invalid in (replace(plan, grant=replace(plan.grant, target=target)),
                            replace(plan, request=replace(plan.request, objects=("unbound-object",))),
                            replace(plan, request=replace(plan.request, required=()))):
                self.assertEqual(self.prepare(replace(access, delivery=invalid), DOC, inputs), wrong_input_permission)

    def test_external_side_needs_separate_public_current_classification(self):
        target = replace(DOC, channel="external_model")
        # The expected own review is absent; trusted authority retains the
        # target and input pin independently without inventing a review.
        diag = review_gaps.Access(BINDING, target, (review_gaps.SideAccess(target, digest("not-yet-returned")),))
        internal, inputs = self.packet(DOC, make_pair()[0])
        plan = replace(internal.delivery, request=replace(internal.delivery.request, target=target),
                       grant=replace(internal.delivery.grant, target=target))
        access = requery.Access(diag, DESIGN, plan)
        with patch.object(budget, "assess", side_effect=AssertionError("external private input not metered")):
            withheld = self.prepare(access, target, inputs)
        self.assertEqual(withheld, requery.Result("NEEDS_EVIDENCE", NEED, omission_reason="bound_side_input_unavailable"))
        public, = inputs.values()
        public = replace(public, classification="public", source=Source("approved-public-reference", "rev-c", "c"*64))
        revised = replace(plan, grant=replace(plan.grant, classifications=("public",)),
                          pins=(requery.FragmentPin(public.fact_id, requery.fragment_fingerprint(public)),))
        result = self.prepare(replace(access, delivery=revised), target, {public.fact_id: public})
        self.assertEqual(result.state, "PREPARED")
        self.assert_minimal(result, public.source.reference)


if __name__ == "__main__":
    unittest.main()
