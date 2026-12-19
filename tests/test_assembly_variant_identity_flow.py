"""Real saved identities, variant/table review, and independent batch evidence."""
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from forgepcb import (assembly_demand, assembly_plan, assembly_reconcile, assembly_variant_delta,
                      cost_inputs, fabrication, native_poses, project, variant_table_impact)
from forgepcb.source_checks import Source

if __package__:
    from . import test_assembly_variant_delta as saved
    from . import test_variant_table_impact as table
    from . import test_cost_inputs as supply
else:
    import test_assembly_variant_delta as saved
    import test_variant_table_impact as table
    import test_cost_inputs as supply


U, V, W = saved.UIDS
REPLACEMENT = "independently-placed-replacement"
MAT_A, MAT_B = "R-01", "R-01-TAPE"
BOTH = (assembly_demand.ObjectMaterial(U, "ModuleA", MAT_A),
        assembly_demand.ObjectMaterial(V, "ModuleB", MAT_A))
REPLACED = (assembly_demand.ObjectMaterial(U, "ModuleA", MAT_A),
            assembly_demand.ObjectMaterial(REPLACEMENT, "ModuleB", MAT_B))
IDENTITIES = {ref: uid for uid, ref in saved.REFS.items()}


class AssemblyVariantIdentityFlowTests(unittest.TestCase):
    def setUp(self):
        self.fixture = table.VariantTableImpactTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def measure(self, scene, mapping=BOTH, *, reviewed_ids=IDENTITIES, revoked=(), actual_ids=None):
        delivery, review = scene
        design = json.loads(delivery.candidate.design)
        anchor = review.anchors
        # Fixture-authored map and intent are separately approved outside
        # the checked producer; do not pin the map yielded by read_poses.
        registry = assembly_demand.MaterialMap(
            anchor.project_id, anchor.fingerprint, anchor.variant, "prototype",
            Source("synthetic controlled allocation", "1", "a" * 64),
            mapping, tuple(assembly_demand.BatchLoss(mat, 1 if mat == MAT_A else 0)
                           for mat in sorted({item.material for item in mapping})))
        expected = assembly_plan.resolve(design, native=reviewed_ids, fingerprint=anchor.fingerprint)
        authority = assembly_demand.Authority(
            registry.project_id, registry.revision, registry.variant, registry.mode,
            assembly_demand.plan_digest(expected), registry.fingerprint)
        raw = project.snapshot(delivery.candidate.root)
        observed = native_poses.read_poses(delivery.candidate.root, fingerprint=anchor.fingerprint,
                                          observations=delivery.candidate.observations)
        identities = tuple((item["ref"], item["object_id"]) for item in observed)
        self.assertEqual(dict(identities), reviewed_ids)
        # Counterfactual observation in the adversarial arm is explicitly a
        # different identity assertion, not a modification of native evidence.
        handle = assembly_demand.NativeObservation(
            anchor.project_id, anchor.fingerprint, identities if actual_ids is None else actual_ids)
        limits = replace(supply.limits(count=8, hard=105),
                         project_id=anchor.project_id, revision=anchor.fingerprint)
        records, queries = [], {}
        for loss in registry.loss:
            material = loss.material
            scope = replace(supply.context(material), project=anchor.project_id, revision=anchor.fingerprint)
            quote = supply._QUOTE if material == MAT_A else replace(supply._QUOTE, minimum=1, tiers=((1, 7),))
            record = supply.record(ctx=scope, stock=5 if material == MAT_A else 0, quote=quote,
                                   name="synthetic-offer/" + material)
            records.append(record)
            access = None if material in revoked else supply.authorized(scope, record)
            queries[material] = cost_inputs.MaterialQuery(scope, record.subject, access)
        cost = assembly_demand.estimate(
            limits, registry.mode, design, handle, registry, supply._FEES, authority=authority,
            queries=queries, records=tuple(records), evidence=supply.proof_for(*records), now=20)
        self.assertEqual(raw, project.snapshot(delivery.candidate.root))
        return cost

    def replacement(self, old):
        # Create a completely new stable native object at the same designator,
        # pose, physical pads and display fields. Change exact material only
        # for this independently authorized replacement.
        def translated(rows):
            return {(REPLACEMENT if uid == V else uid): value for uid, value in rows.items()}

        mpn = translated(saved.MPNS) | {REPLACEMENT: MAT_B}
        intent = {"roles":translated(saved.BASE_ROLES), "places":translated(saved.DESIGN_PLACES),
                  "pads":translated(saved.DESIGN_PADS), "pins":translated(saved.DESIGN_PINS),
                  "names":translated(saved.NAMES), "values":translated(saved.VALUES)}
        candidate, anchor = self.fixture.fixture.fixture(
            name=old[1].anchors.variant, refs=translated(saved.REFS), native_poses=translated(saved.NATIVE_POSES),
            native_pads=translated(saved.NATIVE_PADS), native_packages=translated(saved.NAMES),
            obs_pins=translated(saved.DESIGN_PINS), mpns={"sch":mpn, "pcb":mpn}, intent=intent)
        return self.legacy_delivery(candidate, anchor, old[0].tables)

    def legacy_delivery(self, candidate, anchor, originals):
        # Real legacy table contract: rows may omit Unique ID. Hold geometry
        # and display bytes fixed and produce actual assembly-only subtables.
        folder = self.fixture.home / f"legacy-{self.fixture.count}"
        self.fixture.count += 1
        folder.mkdir()
        tables = {}
        for file, fields in zip(table.WHOLE[:2], (table.BOM_HEADER, table.POS_HEADER)):
            rows = table.table_rows(originals[file])
            for row in rows:
                row.pop("Unique ID", None)
            tables[file] = table.table(tuple(field for field in fields if field != "Unique ID"), rows)
            (folder / file).write_bytes(tables[file])
        design = json.loads(candidate.design)
        tables.update(fabrication.assembly(folder, design))
        report = table.report_bytes(design, tables)
        return (variant_table_impact.Delivery(candidate, report, tables),
                variant_table_impact.Review(candidate.root, anchor, table.sha(report), table.WHOLE))

    def review(self, before, after):
        delta = assembly_variant_delta.compare(before[0].candidate, after[0].candidate,
                                              before_anchors=before[1].anchors, after_anchors=after[1].anchors)
        self.assertFalse(delta["authorizes_manufacturing"])
        audit, rows = self.fixture.audit(before, after)
        self.assertFalse(audit.authorizes_manufacturing)
        return delta, audit, rows

    def assert_identity_swap_rejected(self, before, after):
        _, audit, rows = self.review(before, after)
        self.assertEqual(audit.status, "MISMATCH")
        self.assertEqual(rows["bom.tsv"].after.reason, "table_content_mismatch")
        self.assertEqual(rows["positions.tsv"].after.status, "MATCH")

    def test_same_count_uid_swap_is_rejected_even_with_independently_pinned_tables(self):
        first = self.fixture.make(roles=saved.BASE_ROLES)
        base, pin = first
        bad = table.table_rows(base.tables["bom.tsv"])
        bad[0]["Unique ID"], bad[1]["Unique ID"] = bad[1]["Unique ID"], bad[0]["Unique ID"]
        self.assertEqual(len(bad), len(table.table_rows(base.tables["bom.tsv"])))
        tables = base.tables | {"bom.tsv":table.table(table.BOM_HEADER, bad)}
        report = table.report_bytes(json.loads(base.candidate.design), tables)
        current = replace(base, report=report, tables=tables), replace(pin, report_sha256=table.sha(report))
        self.assert_identity_swap_rejected(first, current)
        # Test-local weak consumer keeps the real parse and original pins,
        # but treats all rows as legacy display-only. The original rejection
        # assertion must turn red on the *same* bad candidate and table.
        parse = assembly_reconcile._read_table

        def display_only(raw, *, bom):
            return [(line, {key:value for key, value in row.items() if key != "Unique ID"})
                    for line, row in parse(raw, bom=bom)]

        with patch.object(assembly_reconcile, "_read_table", side_effect=display_only):
            _, weak, _ = self.review(first, current)
            self.assertNotEqual(weak.status, "MISMATCH")
            with self.assertRaises(AssertionError):
                self.assert_identity_swap_rejected(first, current)
        cost = self.measure(first, actual_ids=(("R1", V), ("R2", U), ("TP1", W)))
        self.assertEqual((cost["status"], cost["reason"], cost["cost"]),
                         ("UNKNOWN", "assembly_inputs_unverified", None))

    def test_hand_to_dnp_only_changes_batch_not_legacy_tables_or_saved_pose(self):
        first = self.fixture.make(name="fixed-variant", roles=saved.BASE_ROLES)
        last = self.fixture.make(name="fixed-variant", roles=saved.BASE_ROLES | {V:("DNP", None, "B")})
        self.assertEqual(first[1].anchors.fingerprint, last[1].anchors.fingerprint)
        self.assertNotEqual(first[1].anchors.design_sha256, last[1].anchors.design_sha256)
        self.assertEqual(first[0].tables, last[0].tables)
        delta, audit, rows = self.review(first, last)
        self.assertEqual((delta["status"], audit.status), ("CHANGED", "MATCH"))
        change, = delta["changes"]
        self.assertEqual(change, {"object_id":V,
                                  "assembly":{"before":{"state":"FIT", "installation":"hand"},
                                              "after":{"state":"DNP", "installation":None}}})
        self.assertTrue(all(row.prior_use == "MATCH" for row in rows.values()))
        old, new = self.measure(first), self.measure(last)
        self.assertEqual((sum(d.per_board for d in old["demand"]["demands"]),
                          sum(d.per_board for d in new["demand"]["demands"])), (2, 1))
        self.assertEqual((old["cost"]["total"], new["cost"]["total"]), (95, 85))

    def test_bound_legacy_tables_same_bytes_do_not_carry_replacement_identity_or_old_cost(self):
        source = self.fixture.make(roles=saved.BASE_ROLES)
        old = self.legacy_delivery(source[0].candidate, source[1].anchors, source[0].tables)
        new = self.replacement(old)
        self.assertEqual(old[0].tables, new[0].tables)
        delta, audit, rows = self.review(old, new)
        self.assertEqual((delta["status"], audit.status), ("ENGINEERING_CHANGE", "REVIEW"))
        self.assertEqual({(row["object_id"], row["kind"]) for row in delta["engineering_changes"]},
                         {(V, "component_removed"), (REPLACEMENT, "component_added")})
        self.assertEqual(delta["changes"], ())  # never a carried-over pose for the old instance
        self.assertTrue(all(row.byte_relation == "SAME" and row.prior_use == "RECHECK"
                            for row in rows.values() if not row.table.startswith("assembly-")))
        current_ids = IDENTITIES | {"R2":REPLACEMENT}
        first = self.measure(old)
        unbound = self.measure(new, (BOTH[0],), reviewed_ids=current_ids)
        self.assertEqual((unbound["status"], unbound["reason"], unbound["cost"]),
                         ("UNKNOWN", "fitted_material_mapping_missing", None))
        recovered = self.measure(new, REPLACED, reviewed_ids=current_ids)
        self.assertEqual(sum(d.per_board for d in first["demand"]["demands"]),
                         sum(d.per_board for d in recovered["demand"]["demands"]))
        self.assertEqual((first["cost"]["total"], recovered["cost"]["total"]), (95, 141))
        self.assertEqual({r.material for r in recovered["demand"]["demands"]}, {MAT_A, MAT_B})
        lost = self.measure(new, REPLACED, reviewed_ids=current_ids, revoked=(MAT_B,))
        self.assertEqual((lost["status"], lost["cost"]["total"], lost["cost"]["known_spend"]),
                         ("UNKNOWN", None, 85))
        self.assertNotIn("synthetic-offer/" + MAT_B, repr(lost))
        self.assertEqual(lost["demand"]["demands"], recovered["demand"]["demands"])
        self.assertEqual(self.review(old, new)[0], delta)

    def test_rotation_only_pins_production_pose_separately_from_batch_and_report(self):
        first = self.fixture.make()
        last = self.fixture.make(rotate=90)
        delta, audit, rows = self.review(first, last)
        self.assertEqual((delta["status"], audit.status), ("CHANGED", "REVIEW"))
        item, = delta["changes"]
        self.assertEqual(item["object_id"], V)
        self.assertNotIn("assembly", item)
        self.assertEqual((item["pose"]["before"]["rotation_mdeg"], item["pose"]["after"]["rotation_mdeg"]),
                         (270000, 90000))
        self.assertEqual({name for name, row in rows.items() if row.prior_use == "STALE"}, set(table.POS))
        self.assertEqual(self.measure(first)["cost"]["total"], self.measure(last)["cost"]["total"])
        current, review = last
        no_report = replace(current, report=None), replace(review, report_sha256=None)
        observed, unavailable, where = self.review(first, no_report)
        self.assertEqual(observed, delta)
        self.assertEqual(unavailable.status, "UNKNOWN")
        self.assertTrue(all(r.after.status == "UNKNOWN" for r in where.values()))
        self.assertTrue(all(where[name].prior_use == "STALE" for name in table.POS))
