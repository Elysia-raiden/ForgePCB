"""Y02 through actual assembly_plan.resolve, knowledge.lookup and boundary.estimate."""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_demand as demand, assembly_plan, boundary, cost_inputs, knowledge
from forgepcb.source_checks import Source
import test_cost_inputs as supply


MODE = "prototype"
VARIANT = "variant-controlled"
PART = "R-01"
SUFFIX = "R-01-TAPE"
NATIVE = {"R1": "native-a", "R2": "native-b", "R3": "native-hand",
          "R4": "native-dnp", "TP1": "native-pad"}


def design():
    # Intentionally similar footprints and a misleading part hint: neither
    # is individually licensed material evidence.
    return {
        "revision": "rev-5", "variant": VARIANT, "project": "test-project",
        "parts": [{"id": label, "object_id": uid, "footprint": {"name": "same-package"},
                   "manufacturer_part": "not-an-authorized-part"} for label, uid in NATIVE.items()],
        "pcb": {"place": {label: [10 * n, n, 0] for n, label in enumerate(NATIVE)}},
        "assembly": {
            "revision": "rev-5", "variant": VARIANT,
            "coordinates": {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
            "items": [
                {"object_id": uid, "state": role, "installation": style, "layer": side}
                for uid, role, style, side in (
                    ("native-a", "FIT", "machine", "T"), ("native-b", "FIT", "machine", "B"),
                    ("native-hand", "FIT", "hand", "T"), ("native-dnp", "DNP", None, "T"),
                    ("native-pad", "PAD", None, "B"),
                )],
        },
    }


def materials(*, extra=(), loss=None):
    return demand.MaterialMap(
        "test-project", "rev-5", VARIANT, MODE, Source("public-synthetic-material-register", "v3", "3" * 64),
        (demand.ObjectMaterial("native-a", "ModuleA", PART),
         demand.ObjectMaterial("native-b", "ModuleB", PART),
         demand.ObjectMaterial("native-hand", "ModuleB", PART),
         *extra), (demand.BatchLoss(PART, 1),) if loss is None else loss)


def authority(native_design, map_, native=None):
    actual = assembly_plan.resolve(native_design, native=NATIVE if native is None else native,
                                   fingerprint=map_.revision)
    return demand.Authority(map_.project_id, map_.revision, map_.variant, map_.mode,
                            demand.plan_digest(actual), map_.fingerprint)


def context(material=PART, assembly="FIT"):
    return replace(supply.context(material), assembly=assembly)


def priced(*, material=PART, **kwargs):
    return supply.record(ctx=context(material), **kwargs)


def estimate(rows, *, current=None, registry=None, budget=None, auth=None, native=None,
             queries=None, evidence=None, now=20):
    current = design() if current is None else current
    registry = materials() if registry is None else registry
    native = NATIVE if native is None else native
    auth = authority(current, registry, native) if auth is None else auth
    budget = supply.limits() if budget is None else budget
    if type(native) is dict:
        native = demand.NativeObservation(budget.project_id, budget.revision, tuple(native.items()))
    if queries is None:
        queries = {k: cost_inputs.MaterialQuery(context(k), "part-schema:" + k,
                                                supply.authorized(context(k), *rows))
                   for k in {x.material for x in registry.loss}}
    return demand.estimate(budget, MODE, current, native, registry, supply._FEES, authority=auth,
                           queries=queries, records=tuple(rows), now=now,
                           evidence=supply.proof_for(*rows) if evidence is None else evidence)


class AssemblyDemandTests(TestCase):
    def test_actual_assembly_and_cost_count_hand_and_exclude_dnp_pad(self):
        current = design()
        registry = materials(extra=(demand.ObjectMaterial("native-dnp", "ModuleA", PART),
                                    demand.ObjectMaterial("native-pad", "unbought", "PAD-ONLY-MPN")))
        auth = authority(current, registry)
        original = priced()
        with (patch.object(assembly_plan, "resolve", wraps=assembly_plan.resolve) as resolve,
              patch.object(cost_inputs, "estimate", wraps=cost_inputs.estimate) as costing,
              patch.object(knowledge, "lookup", wraps=knowledge.lookup) as look,
              patch.object(boundary, "estimate", wraps=boundary.estimate) as base):
            result = estimate((original,), current=current, registry=registry, auth=auth)
        self.assertEqual(resolve.call_count, 1)
        self.assertEqual(resolve.call_args.kwargs, {"native": NATIVE, "fingerprint": "rev-5"})
        want = (boundary.Demand("ModuleA", PART, 1, 1), boundary.Demand("ModuleB", PART, 2))
        self.assertEqual(costing.call_args.args[2], want)
        self.assertEqual(base.call_args.args[2:4], (want, {PART: 5}))
        look.assert_called_once()
        self.assertEqual(look.call_args.args, (context(), ("part-schema:" + PART,)))
        self.assertEqual(result["demand"]["demands"], want)
        self.assertEqual({r["object_id"]: r["state"] for r in result["demand"]["excluded"]},
                         {"native-dnp": "DNP", "native-pad": "PAD"})
        cost = result["cost"]
        item, = cost["items"]
        self.assertEqual((item["per_board"], item["loss"], item["required"], item["stock"],
                          item["buy"], item["payment"]), (3, 1, 13, 5, 10, 50))
        self.assertEqual((result["status"], cost["per_board_material"], cost["procurement"], cost["total"]),
                         ("COMPARABLE", 15, 50, 85))
        self.assertNotIn("PAD-ONLY", repr(result))
        self.assertNotIn("not-an-authorized-part", repr(result))
        self.assertNotIn("private-location-18", repr(result))
        self.assertNotIn("unit_price", item)

    def test_explicit_full_suffix_never_merges_and_each_loss_is_charged_once(self):
        current = design()
        current["parts"].append({"id": "R5", "object_id": "native-tape", "footprint": {"name": "same-package"}})
        current["assembly"]["items"].append(
            {"object_id": "native-tape", "state": "FIT", "installation": "hand", "layer": "T"})
        current["pcb"]["place"]["R5"] = [3, 4, 0]
        native = NATIVE | {"R5": "native-tape"}
        registry = materials(extra=(demand.ObjectMaterial("native-tape", "ModuleB", SUFFIX),),
                             loss=(demand.BatchLoss(PART, 1), demand.BatchLoss(SUFFIX, 0)))
        other = priced(material=SUFFIX, name="tape-price-stock", stock=1,
                       quote=knowledge.Quote("CNY", 10, 30, 1, ((1, 3),)))
        with patch.object(knowledge, "lookup", wraps=knowledge.lookup) as lookup:
            result = estimate((priced(), other), current=current, native=native, registry=registry,
                              budget=supply.limits(hard=100))
        self.assertEqual({call.args[0].model for call in lookup.call_args_list}, {PART, SUFFIX})
        self.assertEqual(lookup.call_count, 2)
        items = {r["material"]: r for r in result["cost"]["items"]}
        self.assertEqual((items[PART]["required"], items[PART]["loss"]), (13, 1))
        self.assertEqual((items[SUFFIX]["required"], items[SUFFIX]["buy"], items[SUFFIX]["payment"]),
                         (4, 3, 9))
        self.assertEqual((result["cost"]["per_board_material"], result["cost"]["procurement"],
                          result["cost"]["total"]), (18, 59, 94))
        self.assertEqual(result["status"], "COMPARABLE")
        # One data change: an authorized, unusable foreign quote cannot erase
        # the known hard rejection driven by the independently priced part.
        unrelated = replace(other, value=replace(other.value, quote=replace(other.value.quote, currency="USD")))
        blocked = estimate((priced(), unrelated), current=current, native=native, registry=registry,
                           budget=supply.limits(hard=84))
        self.assertEqual((blocked["status"], blocked["cost"]["known_spend"], blocked["cost"]["total"]),
                         ("REJECT", 85, None))

    def test_same_stock_evidence_once_in_any_order_and_equal_foreign_lineage_stays_unknown(self):
        domestic = priced()
        duplicate_stock = priced(name="secondary-usd-row", quote=replace(supply._QUOTE, currency="USD"))
        budget = supply.limits(hard=84)
        original = estimate((domestic,), budget=budget)["cost"]
        self.assertEqual((original["status"], original["known_spend"]), ("REJECT", 85))
        for rows in ((domestic, duplicate_stock), (duplicate_stock, domestic, duplicate_stock)):
            with self.subTest(records=len(rows)):
                # Access restricts IDs and forbids repeats; the stable budget
                # outcome must also survive a duplicate object in input records.
                query = cost_inputs.MaterialQuery(context(), domestic.subject,
                                                  supply.authorized(context(), domestic, duplicate_stock))
                result = estimate(rows, budget=budget, queries={PART: query})
                cost = result["cost"]
                item, = cost["items"]
                sources, = cost["reconciliation"]
                self.assertEqual((result["status"], cost["known_spend"], cost["total"], item["stock"],
                                  item["buy"], item["loss"]), ("REJECT", 85, 85, 5, 10, 1))
                self.assertEqual(len(sources["stock_sources"]), 2)
        other_source = replace(duplicate_stock, source=replace(duplicate_stock.source, reference="another store"))
        result = estimate((domestic, other_source), budget=budget)
        item, = result["cost"]["items"]
        rec, = result["cost"]["reconciliation"]
        self.assertEqual((result["status"], result["cost"]["total"], result["cost"]["known_spend"]),
                         ("UNKNOWN", None, 35))
        self.assertIsNone(item["stock"])
        self.assertIn("ambiguous_stock", rec["gaps"])

    def test_missing_fitted_mapping_or_losses_never_prices_partial_demand(self):
        current, registry = design(), materials()
        cases = (
            (replace(registry, objects=registry.objects[:2]), "fitted_material_mapping_missing",
             ({"object_id": "native-hand"},)),
            (replace(registry, loss=()), "batch_loss_missing", ({"material": PART},)),
            (replace(registry, loss=(*registry.loss, demand.BatchLoss("PAD-BATCH", 1))),
             "batch_loss_outside_fitted_materials", ()),
        )
        for changed, why, gaps in cases:
            with self.subTest(why=why), patch.object(cost_inputs, "estimate") as cost:
                result = estimate((priced(),), current=current, registry=changed,
                                  auth=authority(current, changed), budget=supply.limits(hard=84))
                cost.assert_not_called()
                self.assertEqual((result["status"], result["reason"], result["cost"]), ("UNKNOWN", why, None))
                self.assertEqual(result["demand"]["demands"], ())
                self.assertEqual(result["demand"]["gaps"], gaps)
        # Zero loss is a known policy, rather than a missing or inferred value.
        explicit_zero = replace(registry, loss=(demand.BatchLoss(PART, 0),))
        row, = estimate((priced(),), registry=explicit_zero)["cost"]["items"]
        self.assertEqual((row["required"], row["loss"]), (12, 0))

    def test_changed_authorized_mapping_or_assembly_plan_cannot_take_old_anchors(self):
        current, registry = design(), materials()
        auth = authority(current, registry)
        changed = deepcopy(current)
        changed["assembly"]["items"][2].update(state="DNP", installation=None)
        remapped = replace(registry, objects=(replace(registry.objects[0], material=SUFFIX), *registry.objects[1:]))
        cases = ((changed, registry, NATIVE, "assembly_anchor_mismatch"),
                 (current, remapped, NATIVE, "mapping_anchor_mismatch"),
                 (current, replace(registry, variant="other-variant"), NATIVE, "mapping_outside_scope"),
                 (current, registry, NATIVE | {"R1": "other-board-same-designator"}, "assembly_inputs_unverified"),
                 (current, registry, demand.NativeObservation("different-project", auth.revision,
                                                             tuple(NATIVE.items())),
                  "native_observation_outside_scope"),
                 (current, registry, demand.NativeObservation(auth.project_id, "different-revision",
                                                             tuple(NATIVE.items())),
                  "native_observation_outside_scope"))
        for candidate, source, native, expected in cases:
            with self.subTest(why=expected), patch.object(cost_inputs, "estimate") as cost:
                out = estimate((priced(),), current=candidate, registry=source, native=native, auth=auth)
                cost.assert_not_called()
                self.assertEqual((out["status"], out["reason"], out["cost"]), ("UNKNOWN", expected, None))
                self.assertNotIn("other-board", json.dumps(out))
        with patch.object(assembly_plan, "resolve") as compile_plan:
            wrong_boundary = replace(supply.limits(), revision="old")
            result = estimate((priced(),), auth=auth, budget=wrong_boundary)
            compile_plan.assert_not_called()
            self.assertEqual(result["reason"], "cost_boundary_mismatch")

    def test_identity_survives_designator_relabel_with_new_independent_plan_check(self):
        current, registry = design(), materials()
        standard = estimate((priced(),), current=current, registry=registry)
        relabel = {"R1": "Q8", "R2": "Q9", "R3": "U7", "R4": "R99", "TP1": "TP50"}
        reordered = deepcopy(current)
        reordered["parts"] = list(reversed([part | dict(id=relabel[part["id"]]) for part in current["parts"]]))
        reordered["pcb"]["place"] = {relabel[k]: v for k, v in current["pcb"]["place"].items()}
        reordered["assembly"]["items"].reverse()
        native = {relabel[label]: uid for label, uid in NATIVE.items()}
        source = replace(registry, objects=tuple(reversed(registry.objects)))
        self.assertEqual(registry.fingerprint, source.fingerprint)
        self.assertEqual(estimate((priced(),), current=reordered, native=native, registry=source), standard)
        still_wrong = estimate((priced(),), current=reordered, native=native, registry=source,
                               auth=authority(current, registry))
        self.assertEqual(still_wrong["reason"], "assembly_anchor_mismatch")

    def test_no_fitted_items_are_known_empty_but_not_a_zero_whole_order(self):
        current = design()
        for row in current["assembly"]["items"]:
            if row["state"] == "FIT":
                row.update(state="DNP", installation=None)
        registry = replace(materials(), objects=(), loss=())
        with patch.object(cost_inputs, "estimate") as forbidden:
            result = estimate((), current=current, registry=registry)
        forbidden.assert_not_called()
        self.assertEqual((result["status"], result["reason"], result["cost"]),
                         ("UNKNOWN", "no_assembly_material_demand", None))
        self.assertEqual((result["demand"]["status"], result["demand"]["demands"]), ("EMPTY", ()))
        self.assertEqual(len(result["demand"]["excluded"]), 5)

    def test_unknown_or_wrong_scope_quote_never_becomes_purchase_price(self):
        original = priced()
        no_auth = {PART: cost_inputs.MaterialQuery(context(), original.subject)}
        unknown = estimate((original,), queries=no_auth)
        self.assertEqual((unknown["status"], unknown["cost"]["procurement"], unknown["cost"]["total"]),
                         ("UNKNOWN", None, None))
        self.assertNotIn(original.id, repr(unknown))
        wrong = priced(name="wrong-assembly-private-record")
        wrong = replace(wrong, context=context(assembly="DNP"))
        wrong_query = cost_inputs.MaterialQuery(wrong.context, wrong.subject, supply.authorized(wrong.context, wrong))
        with patch.object(knowledge, "lookup") as read:
            result = estimate((wrong,), queries={PART: wrong_query})
            self.assertEqual((result["status"], result["reason"], result["cost"]),
                             ("UNKNOWN", "cost_query_assembly_scope_unverified", None))
        read.assert_not_called()
        expired = estimate((original,), now=30)
        self.assertEqual((expired["status"], expired["cost"]["known_spend"], expired["cost"]["total"]),
                         ("UNKNOWN", 35, None))

    def test_actual_fitted_scope_is_independent_of_candidate_variant_name(self):
        for variant in ("prototype-demo", "DNP", "FIT"):
            with self.subTest(variant=variant):
                candidate = design()
                candidate["variant"] = candidate["assembly"]["variant"] = variant
                registry = replace(materials(), variant=variant)
                auth = authority(candidate, registry)
                fitted = priced()
                with patch.object(knowledge, "lookup", wraps=knowledge.lookup) as used:
                    accepted = estimate((fitted,), current=candidate, registry=registry,
                                        auth=auth, budget=supply.limits(hard=84))
                used.assert_called_once()
                self.assertEqual(used.call_args.args[0].assembly, "FIT")
                self.assertEqual((accepted["status"], accepted["cost"]["total"],
                                  accepted["demand"]["pricing_states"]), ("REJECT", 85, ((PART, "FIT"),)))
                wrong = replace(fitted, context=context(assembly="DNP"))
                wrong_query = cost_inputs.MaterialQuery(wrong.context, wrong.subject,
                                                        supply.authorized(wrong.context, wrong))
                with patch.object(knowledge, "lookup", side_effect=AssertionError("out-of-state lookup")):
                    denied = estimate((wrong,), current=candidate, registry=registry, auth=auth,
                                      queries={PART: wrong_query}, budget=supply.limits(hard=84))
                self.assertEqual((denied["status"], denied["reason"], denied["cost"]),
                                 ("UNKNOWN", "cost_query_assembly_scope_unverified", None))

    def test_foreign_state_quote_or_access_cannot_be_retagged_by_valid_query(self):
        wrong = replace(priced(name="secret-DNP-cost"), context=context(assembly="DNP"))
        wrong_grant = supply.authorized(wrong.context, wrong)
        fitted_query = cost_inputs.MaterialQuery(context(), wrong.subject, wrong_grant)
        with patch.object(knowledge, "lookup", wraps=knowledge.lookup) as read:
            result = estimate((wrong,), queries={PART: fitted_query}, budget=supply.limits(hard=84))
        read.assert_called_once()
        self.assertEqual(read.call_args.args[0].assembly, "FIT")
        self.assertEqual(read.call_args.kwargs["access"], wrong_grant)
        self.assertEqual((result["status"], result["cost"]["known_spend"], result["cost"]["total"]),
                         ("UNKNOWN", 35, None))
        self.assertNotIn(wrong.id, repr(result))

    def test_foreign_objects_and_duplicate_registry_rows_are_not_demand(self):
        registry = materials(extra=(demand.ObjectMaterial("unknown-object", "ModuleA", PART),))
        with patch.object(cost_inputs, "estimate") as cost:
            outcome = estimate((), registry=registry)
            cost.assert_not_called()
        self.assertEqual(outcome["reason"], "unobserved_mapping_object")
        self.assertNotIn("unknown-object", json.dumps(outcome))
        good = materials()
        with self.assertRaises(ValueError):
            replace(good, objects=(*good.objects, good.objects[0]))
        with self.assertRaises(ValueError):
            replace(good, loss=(*good.loss, demand.BatchLoss(PART, 2)))
