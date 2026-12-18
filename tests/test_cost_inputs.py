"""Y02 的真实知识授权与边界成本消费；所有来源均为公开合成记录。"""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary, cost_inputs, knowledge
from forgepcb.source_checks import Source


_MODE = "prototype"
_FEES = boundary.Fees("CNY", "synthetic:fee-date", 20, 10, 2, 3)
_DEMANDS = (boundary.Demand("ModuleA", "R-01", 1, loss=1), boundary.Demand("ModuleB", "R-01", 2))
_QUOTE = knowledge.Quote("CNY", 10, 30, 10, ((1, 8), (10, 5), (20, 4)))
_BOUNDARY_SOURCE = "fixture:budget"


def limits(*, count=4, hard=85, quantity_state="confirmed", currency_state="confirmed"):
    facts = tuple(boundary.Fact("economic", key, amount, state, _BOUNDARY_SOURCE,
                                "owner", (_MODE,), "requirement_changed", "before_comparing")
                  for key, amount, state in (
                      ("currency", "CNY", currency_state), ("quantity", count, quantity_state),
                      ("hard_limit", hard, "confirmed"), ("target", 80, "confirmed"),
                      ("reserve", 40, "confirmed"), ("allocation:ModuleB", 6, "confirmed")))
    return boundary.Boundary("test-project", "rev-5", facts)


def context(model="R-01"):
    return knowledge.Context("test-project", "rev-5", "material-estimate", _MODE, "p2", model, "FIT")


def record(*, stock=5, stock_at=11, quote=_QUOTE, name="PRIVATE_SUPPLY", ctx=None):
    where = ctx if ctx is not None else context()
    return knowledge.Record(name, "part-schema:" + where.model, where,
                            Source("synthetic-private-price-file", "quote-review-v2", "a" * 64),
                            "private-location-18", knowledge.Material(stock, stock_at, quote,
                                                                     (("UNREQUESTED_SUBSTITUTE", "not approved"),)))


def proof_for(*rows):
    return {row.fingerprint: knowledge.Evidence(row.source, row.locator, 12, 40, False) for row in rows}


def authorized(ctx, *rows):
    hashes = tuple(r.fingerprint for r in rows if r.context == ctx)
    return knowledge.Access("synthetic-owner", ctx, hashes, 13, 41) if hashes else None


class CostInputTests(TestCase):
    def run_cost(self, rows=(), *, demands=_DEMANDS, fees=_FEES, budget=None, tokens=None,
                 evidence=None, now=20, channel="local"):
        if tokens is None:
            tokens = {
                item: cost_inputs.MaterialQuery(context(item), "part-schema:" + item, authorized(context(item), *rows))
                for item in {d.material for d in demands}
            }
        return cost_inputs.estimate(budget or limits(), _MODE, demands, fees, queries=tokens, records=rows,
                                    evidence=proof_for(*rows) if evidence is None else evidence, now=now, channel=channel)

    def test_authorized_material_maps_once_and_keeps_cross_module_moq_stock_loss_and_fees(self):
        original = record()
        with patch.object(knowledge, "lookup", wraps=knowledge.lookup) as search, \
                patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate:
            result = self.run_cost((original,))
            search.assert_called_once()
            estimate.assert_called_once()
            self.assertEqual(search.call_args.args, (context(), ("part-schema:R-01",)))
            self.assertEqual(estimate.call_args.args[3], {"R-01": 5})
            self.assertEqual(estimate.call_args.args[4], {"R-01": boundary.Quote("CNY", "10", 10, _QUOTE.tiers)})
        self.assertEqual((result["status"], result["per_board_material"], result["procurement"], result["total"]),
                         ("COMPARABLE", 15, 50, 85))
        (item,) = result["items"]
        self.assertEqual((item["modules"], item["required"], item["loss"], item["reused"], item["buy"]),
                         (["ModuleA", "ModuleB"], 13, 1, 5, 10))
        self.assertEqual((item["payment"], result["fees"]["one_off"]), (50, 3))
        self.assertNotIn("unit_price", item)
        self.assertNotIn("quote", item)
        (source,) = result["reconciliation"]
        self.assertEqual(source["quote_source"]["fingerprint"], original.fingerprint)
        self.assertEqual(source["quote_source"]["source_sha256"], original.source.sha256)
        self.assertEqual(source["stock_source"]["as_of"], 11)
        self.assertNotIn("private-location-18", repr(result))
        self.assertNotIn("UNREQUESTED_SUBSTITUTE", repr(result))
        self.assertEqual(self.run_cost((original,), budget=limits(count=8))["procurement"], 80)
        all_stock = self.run_cost((replace(original, value=replace(original.value, stock=13)),))
        self.assertEqual((all_stock["items"][0]["buy"], all_stock["per_board_material"],
                          all_stock["procurement"], all_stock["total"]),
                         (0, 15, 0, 35))

    def test_expiry_withdrawal_and_future_stock_preserve_unknown_and_hard_lower_bound(self):
        original = record()
        cases = (
            (dict(now=30), "quote_out_of_date", None),
            (dict(evidence={original.fingerprint: replace(proof_for(original)[original.fingerprint],
                                                        withdrawn=True)}), "quote_unavailable", "withdrawn"),
            (dict(now=40), "quote_unavailable", "out_of_date"),
        )
        for changes, gap, cause in cases:
            with self.subTest(changes=changes):
                got = self.run_cost((original,), **changes)
                self.assertEqual((got["status"], got["total"], got["procurement"], got["known_spend"]),
                                 ("UNKNOWN", None, None, 35))
                recognized = got["reconciliation"][0]
                self.assertIn(gap, recognized["gaps"])
                self.assertIsNone(recognized["quote_source"])
                if cause:
                    self.assertIn(cause, recognized["visible_source_issues"])
        # 只要可信下界已过硬线，无需缺失金额也必须拒。
        rejected = self.run_cost((original,), now=30, budget=limits(hard=34))
        self.assertEqual((rejected["status"], rejected["known_spend"], rejected["total"]), ("REJECT", 35, None))
        future = self.run_cost((record(stock_at=21),))
        self.assertIsNone(future["items"][0]["stock"])
        self.assertIn("stock_not_yet_valid", future["reconciliation"][0]["gaps"])
        self.assertIsNone(future["procurement"])

    def test_foreign_currency_is_not_converted_and_never_erases_same_currency_lower_bound(self):
        r = record()
        c = record(ctx=context("C-1"), quote=replace(_QUOTE, currency="USD"), name="foreign-quote")
        demand = (*_DEMANDS, boundary.Demand("ModuleC", "C-1", 1))
        for hard, expected in ((84, "REJECT"), (200, "UNKNOWN")):
            with self.subTest(hard=hard):
                with patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate:
                    result = self.run_cost((r, c), demands=demand, budget=limits(hard=hard))
                    self.assertEqual(set(estimate.call_args.args[4]), {"R-01"})
                rare = next(row for row in result["reconciliation"] if row["material"] == "C-1")
                self.assertIn("quote_currency_mismatch", rare["gaps"])
                self.assertIsNone(rare["quote_source"])
                self.assertEqual((result["status"], result["known_spend"], result["total"]), (expected, 85, None))
        mixed_fees = replace(_FEES, currency="USD", board=500)
        fees = self.run_cost((r,), fees=mixed_fees, budget=limits(hard=49))
        self.assertEqual((fees["status"], fees["known_spend"], fees["fee_gap"]),
                         ("REJECT", 50, "fee_currency_mismatch"))
        self.assertEqual(fees["fees"]["currency"], "CNY")
        self.assertIsNone(fees["fees"]["board"])
        self.assertIsNone(fees["total"])

    def test_only_project_currency_quotes_compete_for_the_same_material(self):
        stock = record(quote=None, name="verified-stock")
        domestic = record(stock=None, name="verified-cny")
        foreign = record(stock=None, name="visible-usd", quote=replace(_QUOTE, currency="USD"))
        competing = record(stock=None, name="other-cny", quote=replace(_QUOTE, tiers=((1, 6),)))
        hard = limits(hard=84)
        baseline = self.run_cost((stock, domestic), budget=hard)
        with patch.object(boundary, "estimate", wraps=boundary.estimate) as estimator:
            mixed = self.run_cost((foreign, domestic, stock), budget=hard)
            estimator.assert_called_once()
            self.assertEqual(estimator.call_args.args[3], {"R-01": 5})
            self.assertEqual(estimator.call_args.args[4],
                             {"R-01": boundary.Quote("CNY", "10", 10, _QUOTE.tiers)})
        self.assertEqual(mixed, baseline)
        self.assertEqual((mixed["status"], mixed["per_board_material"], mixed["procurement"],
                          mixed["total"], mixed["known_spend"]), ("REJECT", 15, 50, 85, 85))
        (source,) = mixed["reconciliation"]
        self.assertEqual((source["stock_source"]["fingerprint"], source["quote_source"]["fingerprint"]),
                         (stock.fingerprint, domestic.fingerprint))

        # 多个真正同币的报价仍不允许择一；没有同币就不成立，不论有几条异币报价。
        conflicting = self.run_cost((stock, domestic, foreign, competing), budget=hard)
        self.assertEqual((conflicting["status"], conflicting["known_spend"]), ("UNKNOWN", 35))
        self.assertEqual(conflicting["reconciliation"][0]["gaps"], ("ambiguous_quote",))
        usd_and_eur = replace(foreign, id="visible-eur", value=replace(
            foreign.value, quote=replace(foreign.value.quote, currency="EUR")))
        no_local_price = self.run_cost((stock, foreign, usd_and_eur), budget=hard)
        self.assertEqual((no_local_price["status"], no_local_price["known_spend"]), ("UNKNOWN", 35))
        (source,) = no_local_price["reconciliation"]
        self.assertEqual(source["stock_source"]["fingerprint"], stock.fingerprint)
        self.assertEqual(source["gaps"], ("quote_currency_mismatch",))
        self.assertIsNone(source["quote_source"])
        self.assertIsNone(no_local_price["procurement"])

        # 可见 USD 只能影响可见方的币种缺口，未授权及外部通道不能知道它存在。
        ctx = context()
        stock_only = {"R-01": cost_inputs.MaterialQuery(ctx, stock.subject, authorized(ctx, stock))}
        self.assertEqual(self.run_cost((stock, foreign), tokens=stock_only),
                         self.run_cost((stock,), tokens=stock_only))
        self.assertEqual(self.run_cost((stock, foreign), channel="external"),
                         self.run_cost((stock,), channel="external"))

    def test_same_proven_stock_on_two_quote_rows_is_consumed_once(self):
        domestic = record()
        foreign = record(name="visible-usd", quote=replace(_QUOTE, currency="USD", tiers=((1, 123456789),)))
        hard = limits(hard=84)
        alone = self.run_cost((domestic,), budget=hard)
        self.assertEqual((alone["status"], alone["known_spend"]), ("REJECT", 85))
        repeated = (domestic, foreign)
        token = {"R-01": cost_inputs.MaterialQuery(context(), domestic.subject, authorized(context(), *repeated))}
        outcomes = []
        for rows in (repeated, repeated[::-1], (*repeated, foreign)):
            with self.subTest(rows=len(rows)), patch.object(knowledge, "lookup", wraps=knowledge.lookup) as lookup, \
                    patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate:
                result = self.run_cost(rows, tokens=token, budget=hard)
                lookup.assert_called_once()
                estimate.assert_called_once()
                self.assertEqual(estimate.call_args.args[3], {"R-01": 5})
                self.assertEqual(estimate.call_args.args[4],
                                 {"R-01": boundary.Quote("CNY", "10", 10, _QUOTE.tiers)})
            self.assertEqual((result["status"], result["known_spend"], result["total"],
                              result["per_board_material"], result["procurement"]), ("REJECT", 85, 85, 15, 50))
            item, = result["items"]
            self.assertEqual((item["required"], item["stock"], item["reused"], item["buy"], item["payment"]),
                             (13, 5, 5, 10, 50))
            source, = result["reconciliation"]
            self.assertEqual({row["fingerprint"] for row in source["stock_sources"]},
                             {domestic.fingerprint, foreign.fingerprint})
            self.assertEqual({row["as_of"] for row in source["stock_sources"]}, {11})
            self.assertEqual(source["quote_source"]["fingerprint"], domestic.fingerprint)
            self.assertIn(source["stock_source"], source["stock_sources"])
            self.assertNotIn("private-location-18", repr(source))
            self.assertNotIn("123456789", repr(result))
            outcomes.append(result)
        self.assertTrue(all(result == outcomes[0] for result in outcomes))

        no_stock = replace(foreign, value=replace(foreign.value, stock=None))
        self.assertEqual(self.run_cost((domestic, no_stock), budget=hard), alone)
        # Stock dedup does not merge two equally priced current CNY offers.
        second_domestic = replace(foreign, value=replace(foreign.value, quote=_QUOTE))
        prices_in_conflict = self.run_cost((domestic, second_domestic), budget=hard)
        self.assertEqual((prices_in_conflict["status"], prices_in_conflict["known_spend"]), ("UNKNOWN", 35))
        conflict, = prices_in_conflict["reconciliation"]
        self.assertEqual(conflict["gaps"], ("ambiguous_quote",))
        self.assertEqual(len(conflict["stock_sources"]), 2)

    def test_same_amount_is_not_stock_lineage_and_same_lineage_does_not_hide_conflicting_count(self):
        domestic = record()
        foreign = record(name="separate-usd", quote=replace(_QUOTE, currency="USD"))
        different = (
            ("different original reference", replace(foreign, source=replace(foreign.source, reference="other-store"))),
            ("different source revision", replace(foreign, source=replace(foreign.source, revision="other-revision"))),
            ("different document bytes", replace(foreign, source=replace(foreign.source, sha256="b" * 64))),
            ("different stock row", replace(foreign, locator="different-stock-row")),
            ("different stock observation time", replace(foreign, value=replace(foreign.value, stock_at=12))),
            ("same fact source but contradictory stock", replace(foreign, value=replace(foreign.value, stock=6))),
        )
        for label, alternative in different:
            with self.subTest(label=label), patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate:
                result = self.run_cost((domestic, alternative), budget=limits(hard=84))
                self.assertEqual(estimate.call_args.args[3], {})
                self.assertEqual(set(estimate.call_args.args[4]), {"R-01"})
                self.assertEqual((result["status"], result["known_spend"], result["total"]), ("UNKNOWN", 35, None))
                basis, = result["reconciliation"]
                self.assertEqual(basis["gaps"], ("ambiguous_stock",))
                self.assertEqual(basis["stock_sources"], ())
                self.assertIsNone(basis["stock_source"])

    def test_stock_dedup_observes_current_source_validity_and_access_before_grouping(self):
        domestic = record()
        foreign = record(name="visible-usd", quote=replace(_QUOTE, currency="USD", expires_at=20))
        now = 20
        hard = limits(hard=84)
        rows = (domestic, foreign)
        grant = proof_for(*rows)
        ready = self.run_cost(rows, budget=hard, now=now)
        # An expired quote isn't a stock revocation: the separately checked stock is still current.
        self.assertEqual((ready["status"], ready["known_spend"]), ("REJECT", 85))
        self.assertEqual(len(ready["reconciliation"][0]["stock_sources"]), 2)
        for replacement, issue in ((replace(grant[foreign.fingerprint], expires_at=now), "out_of_date"),
                                   (replace(grant[foreign.fingerprint], withdrawn=True), "withdrawn"),
                                   (replace(grant[foreign.fingerprint], locator="another-proof-location"), "unverified")):
            with self.subTest(issue=issue):
                got = self.run_cost(rows, budget=hard, now=now, evidence=grant | {foreign.fingerprint: replacement})
                self.assertEqual((got["status"], got["known_spend"]), ("REJECT", 85))
                basis, = got["reconciliation"]
                self.assertEqual([row["fingerprint"] for row in basis["stock_sources"]], [domestic.fingerprint])
                self.assertEqual(basis["visible_source_issues"], (issue,))
        lost = self.run_cost(rows, budget=hard, now=now,
                             evidence=grant | {domestic.fingerprint: replace(grant[domestic.fingerprint],
                                                                            withdrawn=True)})
        self.assertEqual((lost["status"], lost["known_spend"]), ("UNKNOWN", 35))
        self.assertEqual(lost["reconciliation"][0]["stock_source"]["fingerprint"], foreign.fingerprint)
        self.assertIsNone(lost["reconciliation"][0]["quote_source"])

        only_domestic = {"R-01": cost_inputs.MaterialQuery(context(), domestic.subject, authorized(context(), domestic))}
        self.assertEqual(self.run_cost(rows, tokens=only_domestic, budget=hard),
                         self.run_cost((domestic,), tokens=only_domestic, budget=hard))
        self.assertEqual(self.run_cost(rows, channel="external", budget=hard),
                         self.run_cost((), channel="external", budget=hard))

    def test_stock_fact_binding_is_material_scoped_and_key_order_independent(self):
        domestic = record()
        foreign = record(name="visible-usd", quote=replace(_QUOTE, currency="USD"))
        # Same file/locator/time and value are not a licence to transfer facts across material contexts.
        alternate = record(name="different-material", ctx=context("R-2"))
        demand = (*_DEMANDS, boundary.Demand("ModuleC", "R-2", 1))
        tokens = {r.context.model: cost_inputs.MaterialQuery(r.context, r.subject,
                                                            authorized(r.context, domestic, foreign, alternate))
                  for r in (domestic, alternate)}
        rows = (domestic, foreign, alternate)
        with patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate:
            result = self.run_cost(rows, demands=demand, tokens=tokens)
            self.assertEqual(estimate.call_args.args[3], {"R-01": 5, "R-2": 5})
        reordered = self.run_cost(rows[::-1], demands=demand[::-1], tokens=dict(reversed(tuple(tokens.items()))))
        self.assertEqual(result, reordered)
        scopes = {row["material"]: row for row in result["reconciliation"]}
        self.assertEqual({s["fingerprint"] for s in scopes["R-01"]["stock_sources"]},
                         {domestic.fingerprint, foreign.fingerprint})
        self.assertEqual([s["fingerprint"] for s in scopes["R-2"]["stock_sources"]], [alternate.fingerprint])

    def test_denied_expired_access_and_external_results_are_independent_of_private_records(self):
        original = record(quote=replace(_QUOTE, tiers=((5, 123456789),)))
        ctx = context()
        grant = authorized(ctx, original)
        for channel, token in (("local", None), ("external", grant),
                               ("local", replace(grant, expires_at=20)),
                               ("local", replace(grant, context=replace(ctx, process="another")))):
            with self.subTest(channel=channel, token=token):
                queries = {"R-01": cost_inputs.MaterialQuery(ctx, original.subject, token)}
                left = self.run_cost((), tokens=queries, channel=channel)
                right = self.run_cost((original,), tokens=queries, channel=channel)
                self.assertEqual(left, right)
                self.assertEqual((right["status"], right["known_spend"]), ("UNKNOWN", 35))
                self.assertIsNone(right["items"][0]["stock"])
                self.assertIsNone(right["items"][0]["payment"])
                self.assertNotIn("123456789", repr(right))
                self.assertNotIn(original.fingerprint, repr(right))
                self.assertNotIn(original.id, repr(right))

    def test_unique_complementary_sources_and_conflicts_never_double_count_or_choose_price(self):
        stock = record(quote=None, name="stock-only")
        quote = record(stock=None, name="quote-only")
        got = self.run_cost((stock, quote))
        self.assertEqual(got["total"], 85)
        self.assertEqual(got, self.run_cost((quote, stock)))
        match = got["reconciliation"][0]
        self.assertEqual((match["stock_source"]["record_id"], match["quote_source"]["record_id"]),
                         ("stock-only", "quote-only"))
        conflicting_stock = record(stock=25, quote=None, name="other-stock")
        conflicting_quote = record(stock=None, quote=replace(_QUOTE, tiers=((10, 2),)), name="other-price")
        for third, gap in ((conflicting_stock, "ambiguous_stock"), (conflicting_quote, "ambiguous_quote")):
            with self.subTest(gap=gap):
                result = self.run_cost((stock, quote, third))
                self.assertIn(gap, result["reconciliation"][0]["gaps"])
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertIsNone(result["total"])

    def test_exact_model_and_current_context_must_match_before_any_material_queries(self):
        good = record()
        for changed in (dict(project="other"), dict(revision="older"), dict(scenario="other"), dict(model="R-1")):
            ctx = replace(context(), **changed)
            with self.subTest(changed=changed), patch.object(knowledge, "lookup") as search:
                with self.assertRaisesRegex(ValueError, "精确料号不符"):
                    self.run_cost((good,), tokens={"R-01": cost_inputs.MaterialQuery(ctx, good.subject)})
                search.assert_not_called()
        obsolete = record(ctx=replace(context(), revision="rev-old"), name="obsolete")
        query = cost_inputs.MaterialQuery(context(), obsolete.subject, knowledge.Access(
            "synthetic-owner", context(), (obsolete.fingerprint,), 13, 41))
        result = self.run_cost((obsolete,), tokens={"R-01": query})
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("inapplicable", result["reconciliation"][0]["visible_source_issues"])
        with patch.object(knowledge, "lookup") as search:
            pending = self.run_cost((good,), budget=limits(quantity_state="pending"))
            self.assertEqual(pending["pending"], ["quantity"])
            search.assert_not_called()
