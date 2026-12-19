"""Two real authorized assembly lots, synthetic catalogs and process originals."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_cost_delta, assembly_demand, assembly_exposure as exposure
from forgepcb import assembly_reconcile, boundary, knowledge, package_boundary_delta as process
from forgepcb.source_checks import Source
import test_assembly_cost_delta as costs
import test_assembly_reconcile as deliver
import test_package_boundary_delta as pkg


ALT = costs.PART
PKG = "alternate-component:v2"
UIDS = ("native-a", "native-b", "native-hand", "native-dnp", "native-pad")
KEY = ("mechanical", "envelope:native-a")
WHEN = 33


def make(revision, *, variant="baseline", quantity=4, hand="hand", records=None, process_value="allowed",
         hard=200, empty=False, packaging=True, designator=None, rotation=None, changed_value=None):
    cost = costs.make(revision, quantity=quantity, variant=variant, empty=empty, hard=hard, records=records,
                      dnp_hand=hand == "dnp")
    original = deepcopy(cost.design)
    for part in original["parts"]:
        part["value"] = "1k"
        part["pins"] = {"1": "KNOWN", "2": None}  # independent complete intent for the normal controls
    by_uid = {row["object_id"]: row for row in original["assembly"]["items"]}
    if hand == "machine":
        by_uid["native-hand"]["installation"] = "machine"
    native = cost.native
    if designator is not None:
        original["parts"][0]["id"] = designator
        original["pcb"]["place"][designator] = original["pcb"]["place"].pop("R1")
        native = replace(native, identities=tuple((designator if ref == "R1" else ref, uid)
                                                  for ref, uid in native.identities))
    if rotation is not None:
        original["pcb"]["place"][designator or "R1"][2] = rotation
    if changed_value is not None:
        original["parts"][0]["value"] = changed_value
    cost = replace(cost, design=original, native=native)
    point = process.Point(costs.P, revision, costs.MODE, "native-a", PKG)
    shapes = (replace(pkg.NORMAL[0], in_pad=True),)
    frame = pkg.frame(point, shapes, facts=(pkg.fact(point, KEY, "verified envelope"),
                                            pkg.fact(point, pkg.VIA, process_value)))
    return exposure.Scenario(cost, frame if packaging else None)


def approve(case, expected, *, cost_grants=None, process_keys=(KEY, pkg.VIA)):
    c = case.costs
    assembly = costs.asm.authority(c.design, c.material_map, dict(c.native.identities))
    granted = costs.fresh(c) if cost_grants is None else cost_grants
    anchor = None if case.package is None else pkg.grant(case.package, WHEN, complete=process_keys)
    return exposure.Review(assembly, exposure.design_fingerprint(c.design),
                           assembly_cost_delta.valuation_fingerprint(c, expected), granted, anchor, process_keys)


def authority(a, b, left=costs.THREE, right=costs.THREE, **sides):
    old = sides.get("before", approve(a, left))
    new = sides.get("after", approve(b, right))
    return exposure.Authority(costs.P, ALT, PKG, UIDS, WHEN, old, new)


class AssemblyExposureTests(TestCase):
    def test_real_installed_same_material_pooled_once_in_each_independent_lot(self):
        a = make("design-a")
        b = make("design-b", variant="other independent assembly", quantity=8, hand="dnp")
        grant = authority(a, b, right=costs.TWO)
        before_inputs = deepcopy((a, b, grant))
        with (patch.object(assembly_cost_delta, "compare", wraps=assembly_cost_delta.compare) as bridge,
              patch.object(boundary, "estimate", wraps=boundary.estimate) as estimate,
              patch.object(process, "compare", wraps=process.compare) as fabrication):
            output = exposure.explain(a, b, authority=grant)
        self.assertEqual((a, b, grant), before_inputs)
        bridge.assert_called_once()
        self.assertEqual(fabrication.call_count, 2)
        self.assertEqual([call.args[2:4] for call in estimate.call_args_list],
                         [(costs.THREE, {ALT: 5}), (costs.TWO, {ALT: 5})])
        self.assertEqual(output["status"], "EXPLAINED")
        self.assertEqual(output["before"]["placement"], dict(machine=2, hand=1, dnp=1, pad=1))
        self.assertEqual(output["after"]["placement"], dict(machine=2, hand=0, dnp=2, pad=1))
        self.assertEqual((output["before"]["cost"]["known_lower_bound"], output["after"]["cost"]["known_lower_bound"]),
                         (85, 95))
        self.assertEqual(output["exact_cost_delta"], dict(per_board_material=-5, procurement=10, total=10))
        self.assertEqual(output["tables_to_recheck"], {})
        self.assertEqual(output["intent_recheck"], ("placement_intent_changed",))
        self.assertEqual(output["joint_procurement"], "UNKNOWN")  # neither stock nor payment is summed across lots
        self.assertFalse(output["authorizes_purchase"] or output["authorizes_manufacturing"])

    def test_machine_to_hand_and_pose_vs_cost_only_require_different_table_reviews(self):
        standard = make("v1", hand="machine")
        manual = make("v2", hand="hand")
        priced = make("v2", quantity=8)
        turned = make("v3", rotation=90)
        out = exposure.explain(standard, manual, authority=authority(standard, manual))
        self.assertEqual(out["tables_to_recheck"], dict.fromkeys(
            ("assembly-bom.tsv", "assembly-positions.tsv"), ("machine_membership_changed",)))
        self.assertEqual(out["exact_cost_delta"]["total"], 0)
        turn = exposure.explain(manual, turned, authority=authority(manual, turned))
        self.assertEqual(turn["tables_to_recheck"], dict.fromkeys(
            ("positions.tsv", "assembly-positions.tsv"), ("pose_changed",)))
        self.assertEqual(turn["exact_cost_delta"]["total"], 0)
        amount = exposure.explain(manual, priced, authority=authority(manual, priced))
        self.assertEqual(amount["tables_to_recheck"], {})
        self.assertEqual(amount["exact_cost_delta"]["total"], 30)

    def test_unchanged_material_code_cannot_prove_same_stock_location_or_fill_missing_quote(self):
        a = make("earlier", hard=34)
        original = costs.quote("later", name="stock-with-price")
        other = replace(original, id="stock-only", locator="another-independent-stock-location",
                        source=Source("synthetic-other-stock", "v1", "7" * 64),
                        value=replace(original.value, quote=None))
        b = make("later", records=(original, other), process_value="forbidden")
        grant = authority(a, b)
        out = exposure.explain(a, b, authority=grant)
        self.assertEqual(out["status"], "REJECT")
        self.assertEqual(out["before"]["cost"]["status"], "REJECT")
        self.assertEqual(out["after"]["process"], "REJECT")
        self.assertEqual(out["after"]["hard_prohibitions"], ("process:via_in_pad",))
        self.assertEqual(out["after"]["cost"]["status"], "UNKNOWN")
        self.assertEqual(out["after"]["cost"]["known_lower_bound"], 35)
        self.assertIsNone(out["after"]["cost"]["procurement"])
        self.assertIsNone(out["exact_cost_delta"]["total"])
        for token in (other.locator, other.source.reference, other.fingerprint, original.fingerprint, UIDS[0]):
            self.assertNotIn(token, repr(out))

        no_quote = make("later", records=(replace(original, value=replace(original.value, quote=None)),))
        actual = exposure.explain(a, no_quote, authority=authority(a, no_quote))
        self.assertEqual(actual["after"]["cost"]["known_lower_bound"], 35)
        self.assertIsNone(actual["after"]["cost"]["total"])

    def test_current_quote_grant_absent_no_hidden_quote_reads_and_table_and_denial_still_visible(self):
        a = make("v1", hand="machine")
        b = make("v2", process_value="forbidden")
        grant = authority(a, b, after=approve(b, costs.THREE, cost_grants=()))
        private = b.costs.records[0].record
        getter = knowledge.Record.fingerprint.fget

        def visible(record):
            self.assertIsNot(record, private, "no read or digest of denied quote")
            return getter(record)

        with patch.object(knowledge.Record, "fingerprint", property(visible)):
            out = exposure.explain(a, b, authority=grant)
        self.assertEqual(out["status"], "REJECT")
        self.assertEqual(out["after"]["process"], "REJECT")
        self.assertEqual(out["after"]["cost"]["known_lower_bound"], 35)
        self.assertEqual(out["tables_to_recheck"]["assembly-bom.tsv"], ("machine_membership_changed",))
        self.assertIsNone(out["after"]["cost"]["total"])
        self.assertNotIn(private.locator, repr(out))

    def test_unapproved_or_wrong_bound_side_preserves_only_independent_arms(self):
        a = make("v1")
        b = make("v2", process_value="forbidden")
        grant = authority(a, b)
        # Keep the budget+process grants but swap the independently pinned
        # assembly frame on the right. Real process evidence survives on its
        # own, while the missing pair cannot assert no affected table.
        out = exposure.explain(a, replace(b, costs=a.costs), authority=grant)
        self.assertEqual(out["after"]["process"], "REJECT")
        self.assertEqual(out["before"]["cost"]["total"], 85)
        self.assertIsNone(out["after"]["cost"]["quantity"])
        self.assertIsNone(out["tables_to_recheck"])
        denied = replace(grant, after=None)
        with patch.object(knowledge.Record, "fingerprint", property(lambda _: self.fail("read beyond both scopes"))):
            self.assertEqual(exposure.explain(a, b, authority=None),
                             exposure.explain(a, a, authority=None))
        one = exposure.explain(a, b, authority=denied)
        self.assertEqual(one, exposure.explain(a, None, authority=denied))
        self.assertEqual(one["before"]["cost"]["total"], 85)
        self.assertEqual(one["after"]["process"], "UNKNOWN")
        self.assertIsNone(one["after"]["placement"])

    def test_reordered_input_and_stable_renumbering_not_a_material_or_pose_change(self):
        a = make("v1")
        b = make("v2", designator="R9")
        grant = authority(a, b)
        orig = exposure.explain(a, b, authority=grant)
        self.assertEqual(orig["tables_to_recheck"], dict.fromkeys(
            ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv"),
            ("designator_changed",)))
        self.assertEqual(orig["exact_cost_delta"]["total"], 0)
        altered = deepcopy(b.costs.design)
        altered["parts"].reverse()
        altered["assembly"]["items"].reverse()
        permuted = replace(b, costs=replace(b.costs, design=altered))
        # Reordering of the original, independently retained assembly design
        # changes its bytes; only an independently approved changed pin is read.
        wrong = exposure.explain(a, permuted, authority=grant)
        self.assertIsNone(wrong["tables_to_recheck"])
        replay = exposure.explain(a, permuted, authority=authority(a, permuted))
        self.assertEqual(replay, orig)

    def test_exact_alternative_material_and_independently_pinned_visible_value(self):
        a = make("v1")
        b = make("v2", changed_value="2k")
        grant = authority(a, b)
        out = exposure.explain(a, b, authority=grant)
        self.assertEqual(out["tables_to_recheck"], dict.fromkeys(
            ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv"),
            ("component_value_changed",)))
        for wrong in (ALT + "-TAPE", ALT.casefold()):
            with self.subTest(wrong=wrong):
                unreviewed = exposure.explain(a, b, authority=replace(grant, material=wrong))
                self.assertIsNone(unreviewed["before"]["placement"])
                self.assertIsNone(unreviewed["tables_to_recheck"])
                self.assertIsNone(unreviewed["exact_cost_delta"]["total"])
                self.assertEqual(unreviewed["status"], "UNKNOWN")

    def test_empty_dnp_batch_still_has_fees_and_excludes_all_machine_rows(self):
        a = make("v1")
        b = make("v2", empty=True, hard=34)
        out = exposure.explain(a, b, authority=authority(a, b, right=()))
        self.assertEqual(out["after"]["placement"], dict(machine=0, hand=0, dnp=4, pad=1))
        self.assertEqual(out["after"]["cost"]["known_lower_bound"], 35)
        self.assertEqual(out["after"]["cost"]["procurement"], 0)
        self.assertEqual(out["after"]["cost"]["status"], "REJECT")
        self.assertEqual(out["tables_to_recheck"], dict.fromkeys(
            ("assembly-bom.tsv", "assembly-positions.tsv"), ("machine_membership_changed",)))

    def test_package_authority_expired_wrong_point_or_hidden_never_invents_hard_forbid_or_permission(self):
        a = make("v1")
        b = make("v2", process_value="forbidden")
        right = approve(b, costs.THREE)
        builds = (replace(right, package=replace(right.package, checked_at=WHEN-1)),
                  replace(right, package=replace(right.package, point=replace(right.package.point,
                                                                              candidate_id="other"))),
                  approve(b, costs.THREE, process_keys=(KEY,)))
        for item in builds:
            with self.subTest(item=item.process_keys):
                out = exposure.explain(a, b, authority=authority(a, b, after=item))
                self.assertEqual(out["after"]["cost"]["total"], 85)
                self.assertEqual(out["after"]["process"], "UNKNOWN")
                self.assertEqual(out["after"]["hard_prohibitions"], ())
                self.assertEqual(out["status"], "UNKNOWN")


    def test_actual_table_consumer_changes_only_machine_tables_with_same_saved_shape(self):
        # Existing synthetic collector acquires the true four UTF-16 tables
        # through the same delivery API. No real CAM or production order.
        modified = [("J1", "FIT", "hand"), *deliver.fixture.MIXED[1:]]
        with TemporaryDirectory() as temp:
            local = type("SyntheticDelivery", (), {"root": Path(temp),
                    "export": deliver.fixture.AssemblyExportTests.export,
                    "assertEqual": staticmethod(self.assertEqual)})()
            old = deliver.AssemblyReconcileTests.evidence(local, "old", rows=deliver.fixture.MIXED)
            new = deliver.AssemblyReconcileTests.evidence(local, "new", rows=modified, reorder=True)
            cases = []
            batch = (boundary.Demand("cassette", ALT, 2, 1), boundary.Demand("handfeed", ALT, 1))
            ids = tuple((ref, f"native:{i}") for i, (ref, _, _) in enumerate(deliver.fixture.MIXED, 1))
            selected = tuple(uid for _, uid in ids)
            for design, tables, report, binding, _ in (old, new):
                check = assembly_reconcile.reconcile(design, tables, report=report, **binding)
                self.assertEqual(check["status"], "MATCH")
                base = make(design["revision"], variant=design["variant"])
                fixed_map = replace(base.costs.material_map, objects=(
                    assembly_demand.ObjectMaterial("native:1", "cassette", ALT),
                    assembly_demand.ObjectMaterial("native:5", "cassette", ALT),
                    assembly_demand.ObjectMaterial("native:2", "handfeed", ALT),
                ))
                native = assembly_demand.NativeObservation(costs.P, design["revision"], ids)
                cases.append(exposure.Scenario(replace(base.costs, design=design, native=native,
                                                        material_map=fixed_map)))
            a, b = cases
            permit = replace(authority(a, b, batch, batch), objects=selected)
            result = exposure.explain(a, b, authority=permit)
            self.assertEqual(result["tables_to_recheck"], dict.fromkeys(
                ("assembly-bom.tsv", "assembly-positions.tsv"), ("machine_membership_changed",)))
            self.assertEqual(result["exact_cost_delta"]["total"], 0)
            for filename in deliver._NAMES:
                _, arows = deliver.text_rows(old[1][filename])
                _, brows = deliver.text_rows(new[1][filename])
                self.assertEqual({r["Designator"] for r in arows} - {r["Designator"] for r in brows},
                                 {"J1"} if filename in result["tables_to_recheck"] else set())
            stale = assembly_reconcile.reconcile(new[0], old[1], report=old[2],
                                         expected_fingerprint=new[3]["expected_fingerprint"],
                                         expected_report_sha256=old[3]["expected_report_sha256"])
            self.assertEqual(stale["status"], "MISMATCH")
            self.assertFalse(result["authorizes_manufacturing"])

    def test_exact_string_pins_and_incomplete_declared_fields_split_the_four_tables(self):
        old = make("v1")
        base = make("v2")
        same = exposure.explain(old, base, authority=authority(old, base))
        self.assertEqual((same["status"], same["tables_to_recheck"]), ("EXPLAINED", {}))
        self.assertEqual(same["table_coverage"], dict.fromkeys(
            deliver._NAMES, dict(status="COMPARED", gaps=())))

        def change(**fields):
            source = deepcopy(base.costs.design)
            target = next(p for p in source["parts"] if p["object_id"] == "native-a")
            for attr, value in fields.items():
                if value is ...:
                    del target[attr]
                else:
                    target[attr] = value
            current = replace(base, costs=replace(base.costs, design=source))
            # This is a separate independently pinned partial view: no old
            # digest is recycled to claim the narrower view is complete.
            return exposure.explain(old, current, authority=authority(old, current))

        positions = ("positions.tsv", "assembly-positions.tsv")
        added = change(pins={"1": "KNOWN", "01": "OTHER", "2": None})
        self.assertEqual(added["status"], "EXPLAINED")
        self.assertEqual(added["tables_to_recheck"], dict.fromkeys(positions, ("pin_count_changed",)))

        for absent in (..., None, [], True, {1: "KNOWN"}):
            with self.subTest(projection=absent):
                gap = change(pins=absent)
                self.assertEqual(gap["status"], "UNKNOWN")
                self.assertEqual(gap["tables_to_recheck"], dict.fromkeys(positions, ("pin_count_unverified",)))
                self.assertEqual(gap["table_coverage"]["bom.tsv"], dict(status="COMPARED", gaps=()))
                self.assertEqual(gap["table_coverage"]["assembly-bom.tsv"], dict(status="COMPARED", gaps=()))
                for name in positions:
                    self.assertEqual(gap["table_coverage"][name], dict(status="UNKNOWN",
                                                                      gaps=("pin_count_unverified",)))
                self.assertEqual(gap["after"]["cost"]["known_lower_bound"], 85)
                self.assertEqual(gap["exact_cost_delta"]["total"], 0)
                self.assertEqual(gap["after"]["process"], "REVIEWED")
        missing_value = change(value=..., pins={"1": "KNOWN", "01": "OTHER", "2": None})
        self.assertEqual(missing_value["status"], "UNKNOWN")
        self.assertEqual(missing_value["table_coverage"], dict.fromkeys(
            deliver._NAMES, dict(status="UNKNOWN", gaps=("value_unverified",))))
        self.assertEqual(missing_value["tables_to_recheck"], dict.fromkeys(
            ("bom.tsv", "assembly-bom.tsv"), ("value_unverified",)) |
            dict.fromkeys(positions, ("pin_count_changed", "value_unverified")))
        self.assertEqual(missing_value["after"]["cost"]["total"], 85)
        explicit_empty = change(value="")
        self.assertEqual(explicit_empty["status"], "EXPLAINED")
        self.assertEqual(explicit_empty["tables_to_recheck"], dict.fromkeys(
            deliver._NAMES, ("component_value_changed",)))

    def test_unknown_pins_only_affect_visible_rows_and_do_not_hide_denial_or_actual_pose(self):
        old = make("v1", hand="machine")
        later = make("v2", hand="dnp", rotation=90, process_value="forbidden", hard=34)
        projected = deepcopy(later.costs.design)
        del next(p for p in projected["parts"] if p["object_id"] == "native-hand")["pins"]
        later = replace(later, costs=replace(later.costs, design=projected))
        grant = authority(old, later, right=costs.TWO)
        v = exposure.explain(old, later, authority=grant)
        self.assertEqual(v["status"], "REJECT")
        self.assertEqual(v["after"]["process"], "REJECT")
        self.assertEqual(v["after"]["cost"]["status"], "REJECT")
        self.assertEqual(v["after"]["cost"]["known_lower_bound"], 85)
        self.assertEqual(v["table_coverage"]["positions.tsv"], dict(status="UNKNOWN", gaps=("pin_count_unverified",)))
        self.assertEqual(v["table_coverage"]["assembly-positions.tsv"], dict(status="COMPARED", gaps=()))
        self.assertEqual(v["tables_to_recheck"], {
            "positions.tsv": ("pin_count_unverified", "pose_changed"),
            "assembly-bom.tsv": ("machine_membership_changed",),
            "assembly-positions.tsv": ("machine_membership_changed", "pose_changed"),
        })
        # Projecting only another independently approved object doesn't read
        # the absent pin field as if that object belonged to this explanation.
        scope = replace(grant, objects=("native-a",))
        narrow = exposure.explain(old, later, authority=scope)
        self.assertEqual(narrow["table_coverage"], dict.fromkeys(
            deliver._NAMES, dict(status="COMPARED", gaps=())))
        self.assertEqual(narrow["tables_to_recheck"], dict.fromkeys(
            ("positions.tsv", "assembly-positions.tsv"), ("pose_changed",)))

    def test_machine_membership_remains_an_exact_fact_when_included_row_missing_pins(self):
        old = make("v1", hand="machine")
        later = make("v2", hand="hand")
        original = deepcopy(old.costs.design)
        next(part for part in original["parts"] if part["object_id"] == "native-hand")["pins"] = None
        earlier = replace(old, costs=replace(old.costs, design=original))
        review = exposure.explain(earlier, later, authority=authority(earlier, later))
        self.assertEqual(review["status"], "UNKNOWN")
        self.assertEqual(review["tables_to_recheck"], {
            "positions.tsv": ("pin_count_unverified",),
            "assembly-bom.tsv": ("machine_membership_changed",),
            "assembly-positions.tsv": ("machine_membership_changed", "pin_count_unverified"),
        })
        self.assertEqual(review["table_coverage"]["assembly-bom.tsv"], dict(status="COMPARED", gaps=()))
        self.assertEqual(review["table_coverage"]["assembly-positions.tsv"],
                         dict(status="UNKNOWN", gaps=("pin_count_unverified",)))
        self.assertEqual((review["before"]["process"], review["after"]["process"]),
                         ("REVIEWED", "REVIEWED"))
        self.assertEqual(review["exact_cost_delta"]["total"], 0)
