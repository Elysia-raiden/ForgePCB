"""Y01/Y02 actual cost and knowledge entry points with public synthetic sources only."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary, budget_compare as comparison, cost_inputs, knowledge
import test_cost_inputs as supply


P, MODE = "test-project", "prototype"
BASIS = "materials-plus-batch-fees:tax-inclusive"


def priced(*, revision="rev-5", **changes):
    return supply.record(ctx=replace(supply.context(), revision=revision), **changes)


def snapshot(rows, *, as_of=20, count=4, hard=120, basis=BASIS, revision="rev-5", fees=None,
             currency="CNY", history=None, proof=None, quantity_state="confirmed"):
    rows = tuple(rows)
    budget = supply.limits(count=count, hard=hard, quantity_state=quantity_state)
    limits = replace(budget, revision=revision, facts=tuple(
        replace(f, value=currency) if f.key == "currency" else f for f in budget.facts))
    ctx = replace(supply.context(), revision=revision)
    if history is None:
        keys = tuple(r.fingerprint for r in rows)
        history = knowledge.Access("recorded-operator", ctx, keys, 13, 27) if keys else None
    if proof is None:
        proof = supply.proof_for(*rows)
    query = cost_inputs.MaterialQuery(ctx, "part-schema:R-01", history)
    records = tuple(comparison.RecordAt(r.fingerprint, r, proof.get(r.fingerprint)) for r in rows)
    return comparison.CostSnapshot(limits, MODE, basis, as_of, supply._DEMANDS,
                                   fees or replace(supply._FEES, currency=currency), (query,), records)


def fresh(frame, *, grant_from=30, expires=40, context=None):
    ctx = frame.queries[0].context if context is None else context
    if not frame.records:
        return ()
    return (knowledge.Access("current-reviewer", ctx, tuple(r.fingerprint for r in frame.records),
                             grant_from, expires),)


def auth(before, after, *, now=33, old=None, new=None):
    return comparison.Authority(P, before.fingerprint, after.fingerprint, now,
                                fresh(before) if old is None else old, fresh(after) if new is None else new)


def compare(before, after, **opts):
    return comparison.compare(before, after, authority=auth(before, after, **opts))


class BudgetCompareTests(TestCase):
    def test_two_real_estimates_cross_moq_tier_without_mixing_board_and_order(self):
        original = priced()
        before = snapshot((original,), as_of=20, count=4)
        after = snapshot((original,), as_of=25, count=8)
        permit = auth(before, after)
        with (patch.object(cost_inputs, "estimate", wraps=cost_inputs.estimate) as price,
              patch.object(knowledge, "lookup", wraps=knowledge.lookup) as lookup,
              patch.object(boundary, "estimate", wraps=boundary.estimate) as ledger):
            result = comparison.compare(before, after, authority=permit)
        self.assertEqual(price.call_count, 2)
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(ledger.call_count, 2)
        self.assertEqual([c.kwargs["now"] for c in price.call_args_list], [20, 25])
        self.assertEqual([c.kwargs["now"] for c in lookup.call_args_list], [20, 25])
        self.assertEqual([c.kwargs["access"].principal for c in lookup.call_args_list], ["recorded-operator"] * 2)
        self.assertEqual([c.args[3] for c in ledger.call_args_list], [{"R-01": 5}, {"R-01": 5}])
        a, b = result["before"], result["after"]
        self.assertEqual((a["quantity"], a["per_board_material"], a["procurement"], a["total"]), (4, 15, 50, 85))
        self.assertEqual((b["quantity"], b["per_board_material"], b["procurement"], b["total"]), (8, 12, 80, 115))
        self.assertEqual((a["known_lower_bound"], b["known_lower_bound"]), (85, 115))
        self.assertEqual(result["status"], "COMPARED")
        self.assertTrue(result["quantity_changed"])
        self.assertEqual(result["differences"], dict(per_board_material=-3, procurement=30, total=30,
                                                      hard_limit=0, target=0))

    def test_inventory_shortage_and_moq_are_each_side_own(self):
        plenty = priced(stock=13, name="historical-inventory", revision="rev-5")
        scarce = priced(stock=5, name="current-inventory", revision="rev-6")
        before = snapshot((plenty,), revision="rev-5")
        after = snapshot((scarce,), revision="rev-6")
        with patch.object(boundary, "estimate", wraps=boundary.estimate) as calc:
            result = compare(before, after)
        self.assertEqual([call.args[3] for call in calc.call_args_list], [{"R-01": 13}, {"R-01": 5}])
        self.assertFalse(result["quantity_changed"])
        self.assertEqual((result["before"]["procurement"], result["after"]["procurement"]), (0, 50))
        self.assertEqual(result["differences"]["total"], 50)
        self.assertEqual(result["differences"]["per_board_material"], 0)

    def test_withdrawal_never_fills_from_the_other_case_or_subtracts_bounds(self):
        old, new = priced(), priced(revision="rev-6")
        before = snapshot((old,))
        revoked = {new.fingerprint: replace(supply.proof_for(new)[new.fingerprint], withdrawn=True)}
        after = snapshot((new,), revision="rev-6", proof=revoked)
        result = compare(before, after)
        self.assertEqual(result["before"]["total"], 85)
        side = result["after"]
        self.assertEqual((result["status"], side["status"], side["known_lower_bound"], side["total"]),
                         ("UNKNOWN", "UNKNOWN", 35, None))
        self.assertEqual(side["material_gaps"][0]["source_issues"], ("withdrawn",))
        self.assertIsNone(result["differences"]["total"])
        self.assertIsNone(result["differences"]["procurement"])
        self.assertIsNone(result["differences"]["per_board_material"])
        self.assertNotIn(old.source.reference, json.dumps(result))

    def test_missing_fee_still_permits_two_material_metrics_not_total(self):
        row = priced()
        before = snapshot((row,))
        after = snapshot((row,), fees=replace(supply._FEES, board=None))
        result = compare(before, after)
        self.assertEqual((result["status"], result["reason"]), ("PARTIAL", "incomplete_cost_evidence"))
        self.assertEqual((result["differences"]["per_board_material"], result["differences"]["procurement"]),
                         (0, 0))
        self.assertIsNone(result["differences"]["total"])
        self.assertEqual(result["after"]["known_lower_bound"], 65)
        self.assertIn("fees:board", result["after"]["pending"])

    def test_hard_limit_changes_remain_and_same_stock_foreign_quote_does_not_obscure_reject(self):
        row = priced()
        old = snapshot((row,), hard=85)
        tightened = snapshot((row,), hard=84)
        control = compare(old, tightened)
        usd = priced(name="secondary-foreign", quote=replace(supply._QUOTE, currency="USD",
                                                            tiers=((1, 1234567),)))
        alternative = snapshot((usd, row), hard=84)
        actual = compare(old, alternative)
        self.assertEqual(actual, control)
        self.assertEqual((actual["before"]["status"], actual["after"]["status"]), ("COMPARABLE", "REJECT"))
        self.assertEqual((actual["after"]["known_lower_bound"], actual["differences"]["hard_limit"],
                          actual["differences"]["total"]), (85, -1, 0))
        self.assertNotIn("1234567", json.dumps(actual))
        same_qty_different_fact = replace(usd, source=replace(usd.source, reference="unrelated warehouse"))
        unknown = compare(old, snapshot((row, same_qty_different_fact), hard=84))
        self.assertEqual((unknown["after"]["known_lower_bound"], unknown["after"]["status"]),
                         (35, "UNKNOWN"))
        self.assertIn("ambiguous_stock", unknown["after"]["material_gaps"][0]["gaps"])
        self.assertIsNone(unknown["differences"]["total"])

    def test_licensed_but_inapplicable_records_do_not_mask_the_real_material_lower_bound(self):
        item = priced()
        before = snapshot((item,), hard=85)
        baseline = snapshot((item,), hard=84)
        control = compare(before, baseline)
        self.assertEqual((control["after"]["status"], control["after"]["procurement"],
                          control["after"]["known_lower_bound"]), ("REJECT", 50, 85))

        for extra in (
            replace(item, subject="private unrelated topic"),
            replace(item, context=replace(item.context, revision="older catalog")),
            replace(item, context=replace(item.context, assembly="DNP")),
        ):
            with self.subTest(subject=extra.subject, context=extra.context):
                side = snapshot((item, extra), hard=84)
                queries = {q.context.model: q for q in side.queries}
                directly = cost_inputs.estimate(side.limits, side.mode, side.demands, side.fees,
                    queries=queries, records=(item, extra), evidence=supply.proof_for(item, extra),
                    now=side.as_of, channel="local")
                self.assertEqual((directly["status"], directly["known_spend"]), ("REJECT", 85))
                self.assertEqual(compare(before, side), control)

                # Once the exact permitted digest is false, it is no longer
                # safe to dismiss the original as merely outside this quote.
                substituted = replace(extra, value=replace(extra.value, stock=987654))
                bad = replace(side, records=(side.records[0], replace(side.records[1], record=substituted)))
                self.assertEqual(bad.fingerprint, side.fingerprint)
                bad_result = comparison.compare(before, bad, authority=auth(before, side))
                self.assertEqual(bad_result["after"]["reason"], "cost_snapshot_unverified")
                self.assertIsNone(bad_result["after"]["total"])
                self.assertNotIn("987654", json.dumps(bad_result))

    def test_another_queries_license_cannot_restore_a_narrowed_material_projection(self):
        r = priced(name="r only lawful input")
        ctx_c = supply.context("C-1")
        # Same topic and scope, but the original material models are distinct.
        c = replace(supply.record(name="c withheld competitor", ctx=ctx_c), subject=r.subject)
        base = snapshot((r, c), hard=84)
        history_c = knowledge.Access("recorded-operator", ctx_c, (r.fingerprint, c.fingerprint), 13, 27)
        second_query = cost_inputs.MaterialQuery(ctx_c, r.subject, history_c)
        first_query, = base.queries
        first_query = replace(first_query, access=replace(first_query.access, record_hashes=(r.fingerprint,)))
        both = replace(base, demands=(*base.demands, boundary.Demand("ModuleC", "C-1", 1)),
                       queries=(first_query, second_query))
        current_r = replace(fresh(both)[0], record_hashes=(r.fingerprint,))
        current_c = knowledge.Access("current-reviewer", ctx_c, (r.fingerprint, c.fingerprint), 30, 40)
        narrowed_c = replace(current_c, record_hashes=(r.fingerprint,))
        visible = compare(both, both, old=(current_r, current_c), new=(current_r, current_c))
        self.assertEqual((visible["after"]["status"], visible["after"]["total"]), ("REJECT", 85))
        permit = auth(both, both, old=(current_r, narrowed_c), new=(current_r, narrowed_c))
        original = knowledge.Record.fingerprint.fget

        def guard(rec):
            self.assertIsNot(rec, c, "an unlicensed competing original is never read")
            return original(rec)

        with (patch.object(knowledge.Record, "fingerprint", property(guard)),
              patch.object(knowledge, "lookup", wraps=knowledge.lookup) as look):
            result = comparison.compare(both, both, authority=permit)
        after_calls = look.call_args_list[2:]
        lookup_c = next(call for call in after_calls if call.args[0] == ctx_c)
        self.assertIsNone(lookup_c.kwargs["access"])
        self.assertEqual(lookup_c.kwargs["records"], (r,))
        gap, = result["after"]["material_gaps"]
        self.assertEqual((gap["material"], gap["source_issues"]), ("C-1", ()))
        self.assertEqual((result["after"]["status"], result["after"]["known_lower_bound"],
                          result["after"]["total"]), ("REJECT", 85, None))
        self.assertIsNone(result["differences"]["total"])
        self.assertNotIn(c.id, json.dumps(result))

    def test_currency_and_basis_require_semantic_compatibility_no_exchange(self):
        original = priced()
        before = snapshot((original,), basis=BASIS)
        usd_quote = priced(quote=replace(supply._QUOTE, currency="USD", tiers=((1, 4),)))
        alternative = snapshot((usd_quote,), currency="USD")
        same_currency_wrong_basis = snapshot((original,), basis="materials-plus-batch-fees:tax-exclusive")
        for after, why, right in ((alternative, "different_currency", 75),
                                  (same_currency_wrong_basis, "different_accounting_basis", 85)):
            with self.subTest(reason=why):
                result = compare(before, after)
                self.assertEqual((result["status"], result["reason"]), ("UNKNOWN", why))
                self.assertEqual((result["before"]["total"], result["after"]["total"]), (85, right))
                self.assertTrue(all(d is None for d in result["differences"].values()))

    def test_past_authorization_does_not_read_price_without_current_rights(self):
        secret = priced(name="private-old-only")
        allowed = priced(revision="rev-6", name="comparison-visible")
        before, after = snapshot((secret,)), snapshot((allowed,), revision="rev-6")
        expired = fresh(before, grant_from=30, expires=33)
        wrong_context = fresh(before, context=replace(before.queries[0].context, revision="rev-outsider"))
        permitted = auth(before, after, old=fresh(before))
        needed = knowledge.Record.fingerprint.fget

        def guarded(record):
            self.assertIsNot(record, secret, "unauthorized old price must not even be hashed")
            return needed(record)

        for token in ((), expired, wrong_context):
            with self.subTest(token=bool(token)):
                locked = auth(before, after, old=token)
                with patch.object(knowledge.Record, "fingerprint", property(guarded)):
                    result = comparison.compare(before, after, authority=locked)
                self.assertEqual((result["before"]["status"], result["before"]["known_lower_bound"],
                                  result["before"]["total"], result["after"]["total"]), ("UNKNOWN", 35, None, 85))
                self.assertIsNone(result["differences"]["total"])
                self.assertNotIn(secret.id, json.dumps(result))
        restored = comparison.compare(before, after, authority=permitted)
        self.assertEqual((restored["before"]["total"], restored["after"]["total"]), (85, 85))
        # A current token cannot backfill an original valuation never authorized then.
        no_historical_right = replace(before, queries=(replace(before.queries[0], access=fresh(before)[0]),))
        self.assertIsNone(compare(no_historical_right, after)["before"]["total"])

    def test_restricted_snapshot_cannot_turn_ambiguous_material_into_unique_quote(self):
        known = priced(stock=None, name="visible-cny")
        hidden = priced(stock=None, name="hidden-competing-cny",
                        quote=replace(supply._QUOTE, tiers=((1, 13),)))
        stock = priced(quote=None, name="verified-stock")
        before = snapshot((known, hidden, stock))
        good = snapshot((known, stock))
        control = compare(before, good)
        self.assertIn("ambiguous_quote", control["before"]["material_gaps"][0]["gaps"])
        now = replace(fresh(before)[0], record_hashes=(known.fingerprint, stock.fingerprint))
        allowed = auth(before, good, old=(now,))
        real = knowledge.Record.fingerprint.fget

        def guarded(record):
            self.assertIsNot(record, hidden)
            return real(record)

        with patch.object(knowledge.Record, "fingerprint", property(guarded)):
            result = comparison.compare(before, good, authority=allowed)
        self.assertEqual((result["before"]["status"], result["before"]["known_lower_bound"],
                          result["before"]["total"], result["after"]["total"]), ("UNKNOWN", 35, None, 85))
        self.assertIsNone(result["differences"]["total"])
        self.assertNotIn("hidden-competing-cny", json.dumps(result))

    def test_same_declared_digest_with_changed_original_refuses_active_case(self):
        original = priced()
        after = before = snapshot((original,))
        permit = auth(before, after)
        changed = replace(original, value=replace(original.value, stock=99))
        malformed = replace(after, records=(replace(after.records[0], record=changed),))
        self.assertEqual(malformed.fingerprint, after.fingerprint, "anchor checks declarations, not raw private values")
        result = comparison.compare(before, malformed, authority=permit)
        self.assertEqual((result["before"]["total"], result["after"]["reason"], result["after"]["total"]),
                         (85, "cost_snapshot_unverified", None))
        self.assertEqual(result["reason"], "comparison_inputs_unverified")
        self.assertNotIn("99", json.dumps(result))

    def test_bound_snapshots_cannot_be_mixed_and_loss_of_quantity_does_not_read_prices(self):
        row = priced()
        before, after = snapshot((row,)), snapshot((row,), count=8)
        permit = auth(before, after)
        change = replace(after, basis="unbound-basis")
        switched = comparison.compare(before, change, authority=permit)
        self.assertEqual((switched["before"]["total"], switched["after"]["reason"], switched["status"]),
                         (85, "snapshot_binding_mismatch", "UNKNOWN"))
        other = replace(after, limits=replace(after.limits, project_id="other project"))
        with patch.object(cost_inputs, "estimate") as cost:
            result = comparison.compare(before, other, authority=permit)
        cost.assert_not_called()
        self.assertEqual((result["reason"], result["before"], result["after"]), ("project_mismatch", None, None))
        pending = snapshot((row,), quantity_state="pending")
        permit = auth(pending, pending)
        with patch.object(knowledge.Record, "fingerprint",
                          property(lambda _: self.fail("must not inspect unusable price"))):
            unknown = comparison.compare(pending, pending, authority=permit)
        self.assertEqual((unknown["before"]["quantity"], unknown["before"]["known_lower_bound"],
                          unknown["before"]["total"]), (None, None, None))
        self.assertIn("quantity", unknown["before"]["pending"])

    def test_unconfirmed_future_valuation_and_wrong_query_do_not_get_a_cost(self):
        row = priced()
        before = snapshot((row,), as_of=20)
        future = snapshot((row,), as_of=36)
        result = compare(before, future, now=33)
        self.assertEqual((result["after"]["status"], result["after"]["reason"]), ("UNKNOWN", "future_valuation"))
        mixed = replace(before, queries=(replace(before.queries[0],
                                                context=replace(before.queries[0].context, revision="mixed")),))
        result = compare(mixed, before)
        self.assertEqual((result["before"]["status"], result["before"]["reason"], result["after"]["total"]),
                         ("UNKNOWN", "query_outside_snapshot", 85))
