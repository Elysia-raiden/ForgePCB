"""Actual local assembly resolve and scoped budget comparison with synthetic evidence."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_cost_delta as bridge, assembly_demand, assembly_plan, boundary, budget_compare
from forgepcb import cost_inputs, knowledge
import test_assembly_demand as asm
import test_cost_inputs as supply


P, MODE, PART, TAPE = "test-project", asm.MODE, asm.PART, asm.SUFFIX
BASIS = "full batch including explicitly known fees"
THREE = (boundary.Demand("ModuleA", PART, 1, 1), boundary.Demand("ModuleB", PART, 2))
TWO = (boundary.Demand("ModuleA", PART, 1, 1), boundary.Demand("ModuleB", PART, 1))


def data(revision, *, dnp_hand=False, empty=False, variant=None):
    d = asm.design()
    d["revision"] = d["assembly"]["revision"] = revision
    if variant is not None:
        d["variant"] = d["assembly"]["variant"] = variant
    for item in d["assembly"]["items"]:
        if item["state"] == "FIT" and (empty or dnp_hand and item["installation"] == "hand"):
            item.update(state="DNP", installation=None)
    return d


def quote(revision, *, currency="CNY", material=PART, **options):
    ctx = replace(asm.context(material), revision=revision)
    default = dict(quote=replace(supply._QUOTE, currency=currency))
    return supply.record(ctx=ctx, **(default | options))


def make(revision="rev-5", *, records=None, quantity=4, currency="CNY", hard=120,
         dnp_hand=False, empty=False, variant=None, fees=None, loss=None, mapping=None, as_of=20):
    original = data(revision, dnp_hand=dnp_hand, empty=empty, variant=variant)
    registry = replace(asm.materials(), revision=revision, variant=original["variant"])
    if mapping is not None:
        registry = replace(registry, objects=mapping)
    if loss is not None:
        registry = replace(registry, loss=loss)
    if empty:
        registry = replace(registry, objects=(), loss=())
    pins = assembly_demand.NativeObservation(P, revision, tuple(asm.NATIVE.items()))
    limits = supply.limits(count=quantity, hard=hard)
    limits = replace(limits, revision=revision, facts=tuple(
        replace(f, value=currency) if f.key == "currency" else f for f in limits.facts))
    default_fee = replace(supply._FEES, currency=currency)
    if records is None:
        records = () if empty else (quote(revision, currency=currency),)
    original_proofs = supply.proof_for(*records)
    recorded = tuple(budget_compare.RecordAt(rec.fingerprint, rec, original_proofs[rec.fingerprint])
                     for rec in records)
    queries = []
    for material in sorted({item.material for item in registry.loss}):
        ctx = replace(asm.context(material), revision=revision)
        historical = tuple(rec.fingerprint for rec in records if rec.context == ctx)
        token = knowledge.Access("past cost reviewer", ctx, historical, 14, 31) if historical else None
        queries.append(cost_inputs.MaterialQuery(ctx, "part-schema:" + material, token))
    return bridge.Frame(original, pins, registry, limits, MODE, BASIS, as_of, fees or default_fee,
                        tuple(queries), recorded)


def fresh(frame):
    return tuple(knowledge.Access("current authorized reviewer", q.context, q.access.record_hashes, 32, 40)
                 for q in frame.queries if q.access is not None)


def auth(before, after, left, right, *, before_access=None, after_access=None, now=33):
    # Deliberately accept independently enumerated expected quantities here.
    # Don't sign the result of the demand projection being tested.
    old = asm.authority(before.design, before.material_map, dict(before.native.identities))
    new = asm.authority(after.design, after.material_map, dict(after.native.identities))
    permit = budget_compare.Authority(P, bridge.valuation_fingerprint(before, left),
                                     bridge.valuation_fingerprint(after, right), now,
                                     fresh(before) if before_access is None else before_access,
                                     fresh(after) if after_access is None else after_access)
    return bridge.Authority(old, new, permit)


SPLIT = (*TWO, boundary.Demand("ModuleB", TAPE, 1))


def split_frame(*, hard=52, competitors=(), fees=None):
    rev = "rev-split"
    mapped = tuple(replace(row, material=TAPE) if row.object_id == "native-hand" else row
                   for row in asm.materials().objects)
    return make(rev, mapping=mapped, hard=hard, fees=fees,
                loss=(assembly_demand.BatchLoss(PART, 1), assembly_demand.BatchLoss(TAPE, 0)),
                records=(quote(rev, name="approved base"),
                         quote(rev, material=TAPE, name="approved exact tape", stock=1,
                               quote=knowledge.Quote("CNY", 10, 30, 1, ((1, 6),))), *competitors))


def replace_body(frame, damaged, *, claims=None):
    body = replace(damaged.record, id="private nonmatching body", context=claims or damaged.record.context,
                   value=replace(damaged.record.value, stock=817123490, quote=replace(
                       damaged.record.value.quote, tiers=((1, 96233148),))))
    altered = replace(frame, records=tuple(replace(row, record=body) if row is damaged else row
                                           for row in frame.records))
    return altered, body


class AssemblyCostDeltaTests(TestCase):
    def test_actual_hand_to_dnp_uses_real_two_budget_snapshots_and_one_pooled_loss(self):
        before = make(quantity=8)
        after = make("rev-6", quantity=8, dnp_hand=True, as_of=23)
        authority = auth(before, after, THREE, TWO)
        with (patch.object(assembly_plan, "resolve", wraps=assembly_plan.resolve) as resolve,
              patch.object(assembly_demand, "project", wraps=assembly_demand.project) as demand,
              patch.object(budget_compare, "compare", wraps=budget_compare.compare) as costs,
              patch.object(boundary, "estimate", wraps=boundary.estimate) as total):
            report = bridge.compare(before, after, authority=authority)
        self.assertEqual((resolve.call_count, demand.call_count, costs.call_count, total.call_count), (2, 2, 1, 2))
        self.assertEqual([call.args[2] for call in total.call_args_list], [THREE, TWO])
        self.assertEqual(report["status"], "COMPARED")
        self.assertEqual((report["before"]["total"], report["after"]["total"]), (115, 95))
        self.assertEqual(report["differences"], dict(per_board_material=-2, procurement=-20, total=-20,
                                                     hard_limit=0, target=0))
        self.assertFalse(report["quantity_changed"])
        self.assertFalse(report["authorizes_purchase"])
        for hidden in ("ModuleA", "ModuleB", "native-hand", "private-location", "quote-review",
                       before.records[0].fingerprint):
            self.assertNotIn(hidden, repr(report))

    def test_real_batch_moq_step_and_quantity_change_do_not_mix_with_per_board_use(self):
        before, after = make(quantity=4), make("rev-6", quantity=8)
        permit = auth(before, after, THREE, THREE)
        result = bridge.compare(before, after, authority=permit)
        self.assertEqual((result["status"], result["quantity_changed"]), ("COMPARED", True))
        self.assertEqual((result["before"]["per_board_material"], result["after"]["per_board_material"]), (15, 12))
        self.assertEqual((result["before"]["procurement"], result["after"]["procurement"]), (50, 80))
        self.assertEqual(result["differences"]["total"], 30)

    def test_true_empty_order_still_has_known_fees_and_can_be_rejected(self):
        before = make()
        after = make("rev-6", empty=True, hard=34)
        permission = auth(before, after, THREE, ())
        with patch.object(knowledge, "lookup", wraps=knowledge.lookup) as read:
            result = bridge.compare(before, after, authority=permission)
        self.assertTrue(read.call_args_list)
        self.assertTrue(all(call.args[0].revision == "rev-5" for call in read.call_args_list))
        self.assertEqual((result["before"]["total"], result["after"]["total"]), (85, 35))
        self.assertEqual((result["after"]["assembly"], result["after"]["status"], result["after"]["known_lower_bound"]),
                         ("EMPTY", "REJECT", 35))
        self.assertEqual(result["differences"], dict(per_board_material=-15, procurement=-50, total=-50,
                                                      hard_limit=-86, target=0))
        self.assertFalse(result["authorizes_purchase"])

    def test_both_empty_unpriced_fee_is_not_zero_and_known_fee_overrun_survives(self):
        one = make(empty=True)
        other = make("rev-6", empty=True, hard=24, fees=replace(supply._FEES, assembly=None))
        with (patch.object(knowledge, "lookup", side_effect=AssertionError("not a material inquiry")),
              patch.object(boundary, "estimate", side_effect=AssertionError("do not manufacture a dummy line"))):
            report = bridge.compare(one, other, authority=auth(one, other, (), ()))
        self.assertEqual((report["status"], report["after"]["status"]), ("PARTIAL", "REJECT"))
        self.assertEqual((report["after"]["known_lower_bound"], report["after"]["total"]), (25, None))
        self.assertEqual((report["differences"]["per_board_material"], report["differences"]["procurement"],
                          report["differences"]["total"]), (0, 0, None))
        self.assertIn("fees:assembly", report["after"]["pending"])

    def test_supplied_wrong_state_is_not_retagged_even_when_variant_is_named_dnp(self):
        before = make(hard=84)
        after = make("rev-6", variant="DNP")
        old = after.queries[0]
        wrong_ctx = replace(old.context, assembly="DNP")
        wrong = replace(old, context=wrong_ctx, access=replace(old.access, context=wrong_ctx))
        changed = replace(after, queries=(wrong,))
        permission = auth(before, changed, THREE, THREE)
        with patch.object(knowledge, "lookup", wraps=knowledge.lookup) as read:
            result = bridge.compare(before, changed, authority=permission)
        self.assertTrue(all(call.args[0].revision == "rev-5" for call in read.call_args_list))
        self.assertEqual((result["before"]["status"], result["before"]["known_lower_bound"]), ("REJECT", 85))
        # The query is still denied and yields no stock/quote. Independently
        # pinned project quantity and batch fees remain known.
        self.assertEqual((result["after"]["status"], result["after"]["known_lower_bound"],
                          result["after"]["quantity"], result["after"]["total"]), ("UNKNOWN", 35, 4, None))
        self.assertEqual(result["after"]["material_gaps"],
                         (dict(material=PART, gaps=("cost_query_unavailable",), source_issues=()),))
        intended = bridge.compare(before, after, authority=auth(before, after, THREE, THREE))
        self.assertEqual(intended["after"]["assembly"], "READY")
        self.assertEqual(intended["after"]["total"], 85)

    def test_withdrawn_quote_and_revoked_current_access_remain_local_unknowns(self):
        before, after = make(), make("rev-6")
        unavailable = after.records[0]
        withdrawn = replace(after, records=(replace(unavailable, evidence=replace(unavailable.evidence, withdrawn=True)),))
        denied = bridge.compare(before, withdrawn, authority=auth(before, withdrawn, THREE, THREE))
        self.assertEqual((denied["before"]["total"], denied["after"]["total"], denied["after"]["known_lower_bound"]),
                         (85, None, 35))
        self.assertIsNone(denied["differences"]["total"])
        self.assertIn("withdrawn", denied["after"]["material_gaps"][0]["source_issues"])
        perm = auth(before, after, THREE, THREE, after_access=())
        original = knowledge.Record.fingerprint.fget

        def guard(rec):
            self.assertIsNot(rec, unavailable.record, "revoked original must not be hashed or read")
            return original(rec)

        with patch.object(knowledge.Record, "fingerprint", property(guard)):
            result = bridge.compare(before, after, authority=perm)
        self.assertEqual((result["after"]["status"], result["after"]["procurement"]), ("UNKNOWN", None))
        self.assertNotIn(unavailable.fingerprint, repr(result))
        self.assertNotIn(unavailable.record.locator, repr(result))

    def test_valid_price_overrun_survives_withholding_the_other_real_fitted_part(self):
        before = make(hard=84)
        mapping = tuple(replace(r, material=TAPE) if r.object_id == "native-hand" else r
                        for r in asm.materials().objects)
        after = make("rev-6", hard=84, mapping=mapping,
                     loss=(assembly_demand.BatchLoss(PART, 1), assembly_demand.BatchLoss(TAPE, 0)),
                     records=(quote("rev-6"), quote("rev-6", material=TAPE, name="withheld tape price")))
        right = (*TWO, boundary.Demand("ModuleB", TAPE, 1))
        grant_a, = tuple(p for p in fresh(after) if p.context.model == PART)
        result = bridge.compare(before, after, authority=auth(before, after, THREE, right, after_access=(grant_a,)))
        self.assertEqual((result["after"]["status"], result["after"]["known_lower_bound"], result["after"]["total"]),
                         ("REJECT", 85, None))
        self.assertEqual(result["before"]["total"], 85)
        self.assertIsNone(result["differences"]["total"])
        self.assertNotIn("withheld tape price", repr(result))

    def test_missing_or_wrong_query_preserves_other_exact_material_and_fees(self):
        before = make("old")
        records = (quote("new"), quote("new", material=TAPE, name="private shadow", stock=1,
                                       quote=knowledge.Quote("CNY", 10, 30, 1, ((1, 6),))))
        right = (*TWO, boundary.Demand("ModuleB", TAPE, 1))
        whole = make("new", hard=84, records=records,
                     mapping=tuple(replace(r, material=TAPE) if r.object_id == "native-hand" else r
                                   for r in asm.materials().objects),
                     loss=(assembly_demand.BatchLoss(PART, 1), assembly_demand.BatchLoss(TAPE, 0)))
        complete = auth(before, whole, THREE, right)
        self.assertEqual(bridge.compare(before, whole, authority=complete)["after"]["total"], 103)
        fit, tape = whole.queries
        raw_a, raw_b = whole.records
        # Independently price the unchanged basket using only actual A
        # knowledge to check the expected floor and R00's whole-basket gap.
        allowed, = knowledge.lookup(fit.context, (fit.subject,), now=whole.as_of, channel="local",
                                     records=(raw_a.record,), access=fit.access,
                                     evidence={raw_a.fingerprint: raw_a.evidence})["items"]
        bill = boundary.estimate(whole.limits, MODE, right, {PART: allowed["stock"]},
                                 {PART: boundary.Quote("CNY", str(allowed["quote"]["as_of"]),
                                                       allowed["quote"]["minimum"], allowed["quote"]["tiers"])},
                                 whole.fees)
        self.assertEqual((bill["status"], bill["known_spend"], bill["total"]), ("REJECT", 85, None))

        untouched = replace(whole, queries=(fit,))
        admitted = auth(before, untouched, THREE, right)
        out = bridge.compare(before, untouched, authority=admitted)
        self.assertEqual((out["after"]["status"], out["after"]["known_lower_bound"], out["after"]["total"]),
                         ("REJECT", 85, None))
        self.assertEqual(out["after"]["material_gaps"],
                         (dict(material=TAPE, gaps=("cost_query_unavailable",), source_issues=()),))
        stale = bridge.compare(before, untouched, authority=complete)
        self.assertEqual((stale["after"]["reason"], stale["after"]["known_lower_bound"]),
                         ("snapshot_binding_mismatch", None))

        original = knowledge.Record.fingerprint.fget
        for field, value in (("assembly", "DNP"), ("scenario", "maintenance"),
                             ("revision", "obsolete"), ("project", "foreign")):
            with self.subTest(field=field):
                wrong_context = replace(tape.context, **{field: value})
                shadow = replace(raw_b.record, context=wrong_context, value=replace(
                    raw_b.record.value, stock=912345, quote=knowledge.Quote("CNY", 10, 30, 1, ((1, 987654),))))
                record = replace(raw_b, record=shadow, fingerprint=shadow.fingerprint)
                wrong_query = replace(tape, context=wrong_context, access=replace(
                    tape.access, context=wrong_context, record_hashes=(record.fingerprint,)))
                changed = replace(whole, queries=(wrong_query, fit), records=(record, raw_a))
                permit = auth(before, changed, THREE, right)

                def guard(row):
                    self.assertIsNot(row, shadow, "wrong-scope record must not be opened")
                    return original(row)

                with (patch.object(knowledge.Record, "fingerprint", property(guard)),
                      patch.object(knowledge, "lookup", wraps=knowledge.lookup) as lookup):
                    result = bridge.compare(before, changed, authority=permit)
                self.assertEqual(result, out)
                self.assertIsNone(result["differences"]["total"])
                self.assertIsNone(result["after"]["procurement"])
                self.assertIsNone(result["after"]["per_board_material"])
                self.assertNotIn("987654", repr(result))
                self.assertNotIn("912345", repr(result))
                self.assertNotIn(record.fingerprint, repr(result))
                self.assertTrue(all(call.args[0].model == PART for call in lookup.call_args_list))

        # Removing current A rights really makes A unknown; the asserted B
        # gap never licenses it or manufactures a hard reject.
        revoked = auth(before, untouched, THREE, right, after_access=())
        denied = bridge.compare(before, untouched, authority=revoked)
        self.assertEqual((denied["after"]["status"], denied["after"]["known_lower_bound"],
                          denied["after"]["total"]), ("UNKNOWN", 35, None))

    def test_confirmed_batch_fee_floor_with_no_present_price_query(self):
        before = make("old", empty=True)
        original = make("new", hard=84, fees=replace(supply._FEES, board=100))
        after = replace(original, queries=())
        permit = auth(before, after, (), THREE)
        with (patch.object(knowledge, "lookup", side_effect=AssertionError("no query was established")),
              patch.object(knowledge.Record, "fingerprint", side_effect=AssertionError("no quote body read")),
              patch.object(boundary, "estimate", wraps=boundary.estimate) as cost):
            result = bridge.compare(before, after, authority=permit)
        cost.assert_called_once_with(after.limits, MODE, THREE, {}, {}, after.fees)
        self.assertEqual((result["after"]["status"], result["after"]["known_lower_bound"],
                          result["after"]["hard_limit"]), ("REJECT", 115, 84))
        self.assertEqual((result["after"]["per_board_material"], result["after"]["procurement"],
                          result["after"]["total"]), (None, None, None))
        self.assertEqual((result["before"]["total"], result["differences"]["total"]), (35, None))
        self.assertFalse(result["authorizes_purchase"])

    def test_only_the_pinned_slice_is_quarantined_regardless_of_body_claim_or_record_order(self):
        before, after = make(), split_frame()
        permit = auth(before, after, THREE, SPLIT)
        self.assertEqual(bridge.compare(before, after, authority=permit)["after"]["total"], 103)
        for idx, floor in ((0, 53), (1, 85)):
            damaged, sibling = after.records[idx], after.records[1 - idx]
            broken, corrupt = replace_body(after, damaged, claims=sibling.record.context)
            for ordered in (broken, replace(broken, records=tuple(reversed(broken.records)))):
                with (self.subTest(damaged=damaged.record.context.model),
                      patch.object(knowledge, "lookup", wraps=knowledge.lookup) as queries,
                      patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate):
                    fetched = bridge.compare(before, ordered, authority=permit)
                self.assertTrue(all(all(row is not corrupt for row in call.kwargs["records"])
                                    for call in queries.call_args_list))
                self.assertTrue(all(call.args[2] == tuple(d for d in SPLIT if d.material == sibling.record.context.model)
                                    for call in estimate.call_args_list if call.args[0] == after.limits))
                self.assertEqual((fetched["after"]["status"], fetched["after"]["known_lower_bound"],
                                  fetched["after"]["total"], fetched["differences"]["total"]),
                                 ("REJECT", floor, None, None))
                self.assertEqual(fetched["after"]["material_gaps"], (dict(
                    material=damaged.record.context.model, gaps=("cost_original_unverified",), source_issues=()),))
                for secret in (corrupt.id, damaged.fingerprint, "96233148", "817123490"):
                    self.assertNotIn(secret, repr(fetched))
            absent_declaration = replace(after, records=(sibling,))
            stale = bridge.compare(before, absent_declaration, authority=permit)
            self.assertEqual((stale["after"]["reason"], stale["after"]["known_lower_bound"]),
                             ("snapshot_binding_mismatch", None))

    def test_unresolved_competing_body_is_not_unique_but_independent_dead_proof_is_not_a_competitor(self):
        before = make()
        competing = quote("rev-split", material=TAPE, name="independent competing tape",
                          stock=1, quote=knowledge.Quote("CNY", 9, 19, 1, ((1, 2),)))
        after = split_frame(hard=84, competitors=(competing,))
        # Quote itself is expired in this *authentic* baseline. This fact
        # cannot be recovered from a body that failed its independent pin.
        authentic = bridge.compare(before, after, authority=auth(before, after, THREE, SPLIT))
        self.assertEqual(authentic["after"]["total"], 103)
        damaged = after.records[-1]
        broken, _ = replace_body(after, damaged)
        unknown = bridge.compare(before, broken, authority=auth(before, after, THREE, SPLIT))
        self.assertEqual((unknown["after"]["known_lower_bound"], unknown["after"]["total"]), (85, None))
        self.assertEqual(unknown["after"]["material_gaps"][0]["gaps"], ("cost_original_unverified",))
        live = replace(competing, value=replace(competing.value, quote=replace(competing.value.quote, expires_at=30)))
        live_case = split_frame(hard=84, competitors=(live,))
        known_conflict = bridge.compare(before, live_case, authority=auth(before, live_case, THREE, SPLIT))
        self.assertEqual(known_conflict["after"]["material_gaps"][0]["gaps"], ("ambiguous_quote",))
        corrupt_live, _ = replace_body(live_case, live_case.records[-1])
        unresolved = bridge.compare(before, corrupt_live, authority=auth(before, live_case, THREE, SPLIT))
        self.assertEqual((unresolved["after"]["known_lower_bound"], unresolved["after"]["total"]), (85, None))
        for proof in (None, replace(damaged.evidence, withdrawn=True),
                      replace(damaged.evidence, expires_at=20), replace(damaged.evidence, reviewed_at=21)):
            with self.subTest(proof=proof):
                fixed_manifest = replace(after, records=(*after.records[:-1], replace(damaged, evidence=proof)))
                bad_body, _ = replace_body(fixed_manifest, fixed_manifest.records[-1])
                known = bridge.compare(before, bad_body, authority=auth(before, fixed_manifest, THREE, SPLIT))
                self.assertEqual((known["after"]["status"], known["after"]["known_lower_bound"],
                                  known["after"]["total"], known["differences"]["total"]), ("REJECT", 103, 103, 18))

    def test_removing_explicitly_ineligible_body_does_not_restore_narrowed_current_right(self):
        before = make()
        extra = quote("rev-split", material=TAPE, name="withdrawn declared row", stock=1)
        case = split_frame(competitors=(extra,))
        a, b, damaged = case.records
        old_a, old_b = case.queries
        broader_history = replace(old_a, access=replace(
            old_a.access, record_hashes=(a.fingerprint, damaged.fingerprint)))
        case = replace(case, records=(a, b, replace(damaged, evidence=replace(damaged.evidence, withdrawn=True))),
                       queries=(broader_history, old_b))
        permit = auth(before, case, THREE, SPLIT, after_access=tuple(
            replace(token, record_hashes=(a.fingerprint,)) if token.context.model == PART else token
            for token in fresh(case)))
        broken, _ = replace_body(case, case.records[-1])
        hash_record = knowledge.Record.fingerprint.fget

        def no_read_ungranted(row):
            self.assertIsNot(row, a.record, "narrowed material slice must not be read")
            return hash_record(row)

        with patch.object(knowledge.Record, "fingerprint", property(no_read_ungranted)):
            original = bridge.compare(before, case, authority=permit)
            outcome = bridge.compare(before, broken, authority=permit)
        self.assertEqual(outcome, original)
        self.assertEqual((outcome["after"]["status"], outcome["after"]["known_lower_bound"],
                          outcome["after"]["total"]), ("REJECT", 53, None))

    def test_unknown_batch_fees_are_not_zero_and_do_not_hide_verified_material_payment(self):
        before = make()
        fees = boundary.Fees("CNY", "no-current-batch-fee-proof", None, None, None, None)
        after = split_frame(hard=49, fees=fees)
        base, tape = after.records
        permit = auth(before, after, THREE, SPLIT)
        broken, _ = replace_body(after, tape)
        known = bridge.compare(before, broken, authority=permit)["after"]
        self.assertEqual((known["status"], known["known_lower_bound"], known["procurement"], known["total"]),
                         ("REJECT", 50, None, None))
        self.assertTrue({"fees:board", "fees:assembly", "fees:stencil", "fees:one_off"}.issubset(known["pending"]))
        both, _ = replace_body(broken, base)
        unknown = bridge.compare(before, both, authority=permit)["after"]
        self.assertEqual((unknown["status"], unknown["known_lower_bound"], unknown["procurement"], unknown["total"]),
                         ("UNKNOWN", 0, None, None))

    def test_different_accounting_currency_no_subtraction_or_exchange(self):
        a, b = make(currency="CNY"), make("rev-6", currency="USD")
        report = bridge.compare(a, b, authority=auth(a, b, THREE, THREE))
        self.assertEqual((report["status"], report["reason"]), ("UNKNOWN", "different_currency"))
        self.assertEqual((report["before"]["currency"], report["after"]["currency"]), ("CNY", "USD"))
        self.assertTrue(all(d is None for d in report["differences"].values()))
        self.assertEqual((report["before"]["total"], report["after"]["total"]), (85, 85))

    def test_quantity_version_project_and_unobserved_material_are_not_self_attested(self):
        before, after = make(hard=84), make("rev-6")
        approval = auth(before, after, THREE, THREE)
        false_design = deepcopy(after.design)
        false_design["project"] = "foreign"
        wrong_limit = replace(after.limits, facts=tuple(
            replace(f, value=987654321) if f.key == "quantity" else f for f in after.limits.facts))
        false_map = replace(after.material_map, objects=after.material_map.objects[1:])
        other_native = replace(after.native, revision="unexpected revision")
        variants = (replace(after, design=false_design), replace(after, limits=wrong_limit),
                    replace(after, material_map=false_map), replace(after, native=other_native))
        for replacement, expected in zip(variants, ("assembly_boundary_mismatch", "snapshot_binding_mismatch",
                                                     "assembly_demand_unverified", "assembly_demand_unverified")):
            with self.subTest(expected=expected), patch.object(knowledge, "lookup", wraps=knowledge.lookup) as read:
                report = bridge.compare(before, replacement, authority=approval)
                self.assertTrue(all(call.args[0].revision == "rev-5" for call in read.call_args_list))
                self.assertEqual((report["after"]["reason"], report["after"]["quantity"], report["after"]["revision"]),
                                 (expected, None, None))
                self.assertEqual(report["before"]["status"], "REJECT")
                self.assertIsNone(report["differences"]["total"])
                self.assertNotIn("987654321", repr(report))
        unrelated = replace(after, limits=replace(after.limits, project_id="unrelated private project"))
        with patch.object(assembly_demand, "project", side_effect=AssertionError("foreign project inspected")):
            denied = bridge.compare(before, unrelated, authority=approval)
        self.assertEqual((denied["reason"], denied["before"], denied["after"]), ("project_mismatch", None, None))

    def test_pooled_loss_carrier_and_reordered_raw_objects_do_not_change_cost(self):
        a = make()
        b = make()
        new = replace(b.material_map,
                      objects=tuple(replace(item, module="0earlier-module") if item.object_id == "native-hand" else item
                                    for item in reversed(b.material_map.objects)))
        unlabeled = deepcopy(b.design)
        unlabeled["parts"].reverse()
        unlabeled["assembly"]["items"].reverse()
        unlabeled.pop("project")
        after = replace(b, design=unlabeled, material_map=new)
        moved = (boundary.Demand("0earlier-module", PART, 1, 1),
                 boundary.Demand("ModuleA", PART, 1), boundary.Demand("ModuleB", PART, 1))
        out = bridge.compare(a, after, authority=auth(a, after, THREE, moved))
        self.assertEqual((out["status"], out["differences"]["total"]), ("COMPARED", 0))
        self.assertFalse(out["quantity_changed"])
        self.assertNotIn("0earlier-module", repr(out))

    def test_empty_material_authority_pins_fee_dimensions_and_does_not_read_unused_records(self):
        first = make(empty=True)
        second = make("rev-6", empty=True, fees=replace(supply._FEES, currency="USD", board=912345))
        grant = auth(first, second, (), ())
        known = bridge.compare(first, second, authority=grant)
        self.assertEqual((known["after"]["known_lower_bound"], known["after"]["total"],
                          known["after"]["fee_gap"]), (0, None, "fee_currency_mismatch"))
        self.assertEqual(known["differences"]["procurement"], 0)
        self.assertIsNone(known["differences"]["total"])
        row = quote("rev-6", name="not used by the empty order")
        envelope = budget_compare.RecordAt(row.fingerprint, row, supply.proof_for(row)[row.fingerprint])
        with patch.object(knowledge.Record, "fingerprint", side_effect=AssertionError("unused body read")):
            self.assertEqual(bridge.compare(first, replace(second, records=(envelope,)), authority=grant), known)
        bogus = replace(second, fees=replace(second.fees, currency="CNY", board=0))
        rejected = bridge.compare(first, bogus, authority=grant)
        self.assertEqual((rejected["after"]["reason"], rejected["after"]["quantity"], rejected["after"]["total"]),
                         ("snapshot_binding_mismatch", None, None))
        self.assertEqual(rejected["before"]["total"], 35)
        self.assertNotIn("912345", repr(rejected))

    def test_missing_plan_rows_do_not_turn_into_a_fee_only_zero_material_claim(self):
        before = make(hard=84)
        after = make("rev-6", empty=True)
        permit = auth(before, after, THREE, ())
        incomplete = deepcopy(after.design)
        incomplete["assembly"]["items"] = []
        candidate = replace(after, design=incomplete)
        report = bridge.compare(before, candidate, authority=permit)
        self.assertEqual((report["before"]["status"], report["after"]["status"], report["after"]["assembly"]),
                         ("REJECT", "UNKNOWN", "UNKNOWN"))
        self.assertEqual((report["after"]["procurement"], report["after"]["total"]), (None, None))
