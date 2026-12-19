"""Actual saved-candidate and assembly-table consumers, with public synthetic originals."""

import csv
from dataclasses import asdict, replace
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import (assembly_plan, assembly_reconcile, assembly_variant_delta, fabrication, project,
                      variant_table_impact as impact)

if __package__:
    from . import test_assembly_variant_delta as native
else:
    import test_assembly_variant_delta as native


WHOLE = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")
BOMS, POS = WHOLE[::2], WHOLE[1::2]
U, V, W = native.UIDS
MACHINE = native.BASE_ROLES | {V: ("FIT", "machine", "B")}
UNKNOWN = impact.Report("UNKNOWN", reason="current_authority_unavailable")
BOM_HEADER = ("Designator", "Unique ID", "Value", "Footprint", "Quantity")
POS_HEADER = (*BOM_HEADER[:-1], "Mid X", "Mid Y", "Layer", "Rotation", "Pins")


def sha(data):
    return sha256(data).hexdigest()


def table(headers, rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=headers, delimiter="\t")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-16")


def table_rows(raw):
    return list(csv.DictReader(io.StringIO(raw.decode("utf-16"), newline=""), delimiter="\t"))


def report_bytes(design, tables):
    # Synthetic independent producer fixture. Production does not issue,
    # update or derive this pin from candidate-supplied deliveries.
    plan = assembly_plan.resolve(design)
    return project.canonical({"status":"PASS", "scope":"timer_export_checks", "release":"REVIEW",
                             "fingerprint":design["revision"], "assembly":plan,
                             "assembly_parts":sum(row["included"] for row in plan["items"]),
                             "files":{name:sha(raw) for name, raw in tables.items()}}).encode()


class VariantTableImpactTests(unittest.TestCase):
    def setUp(self):
        context = TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.home = Path(context.name).resolve()
        self.fixture = native.AssemblyVariantDeltaTests()
        self.fixture.setUp()
        self.fixture.root = self.home / "private-saved"
        self.fixture.root.mkdir()
        self.addCleanup(self.fixture.doCleanups)
        self.count = 0

    def make(self, *, name="before", roles=MACHINE, rotate=None, reorder=False, native_reorder=False,
             mpns=None, claims=None, project_id="independent engineering project"):
        source_pos = native.NATIVE_POSES.copy()
        places = native.DESIGN_PLACES.copy()
        if rotate is not None:
            x,y,_,layer = source_pos[V]
            source_pos[V], places[V] = (x,y,rotate,layer), [x,y,rotate]
        scoped_material = None if mpns is None else dict.fromkeys(("sch","pcb"), mpns)
        candidate, anchors = self.fixture.fixture(name=name, intent={"roles":roles, "places":places},
            native_poses=source_pos, reversed_rows=native_reorder, mpns=scoped_material, native_claims=claims,
            project_id=project_id)
        design = json.loads(candidate.design)
        output = self.home / f"private-delivery-{self.count}"
        self.count += 1
        output.mkdir()
        parts = design["parts"][::-1] if reorder else design["parts"]
        materials, positions = [], []
        for part in parts:
            ref, uid = part["id"], part["object_id"]
            base = {"Designator":ref,"Unique ID":uid,"Value":part["value"],"Footprint":part["footprint"]["name"]}
            x, y, angle = places[uid]
            materials.append(base | {"Quantity":"1"})
            positions.append(base | {"Mid X":f"{x}mil", "Mid Y":f"{y}mil", "Layer":roles[uid][2],
                                     "Rotation":str(angle), "Pins":str(len(part["pins"]))})
        raw = {"bom.tsv":table(BOM_HEADER[::-1] if reorder else BOM_HEADER, materials),
               "positions.tsv":table(POS_HEADER[::-1] if reorder else POS_HEADER, positions)}
        for path, data in raw.items():
            (output / path).write_bytes(data)
        raw.update(fabrication.assembly(output, design))  # actual software filter, no CAM process
        report = report_bytes(design, raw)
        published = impact.Delivery(candidate, report, raw)
        review = impact.Review(candidate.root, anchors, sha(report), WHOLE)
        return published, review

    def protected(self, result, *sources):
        self.assertFalse(result.authorizes_manufacturing)
        serialized = json.dumps(asdict(result))
        for delivery, grant in sources:
            for value in (str(grant.root), grant.anchors.fingerprint, grant.anchors.observations_sha256,
                          grant.report_sha256, U, V, W, *native.REFS.values()):
                if value:
                    self.assertNotIn(value, serialized)
        return serialized

    def audit(self, first, last):
        left, granted = first
        right, current = last
        snapshot = project.snapshot(left.candidate.root), project.snapshot(right.candidate.root)
        result = impact.audit(left, right, authorize=lambda: impact.Authority(granted,current))
        self.protected(result, first, last)
        self.assertEqual(snapshot, (project.snapshot(left.candidate.root), project.snapshot(right.candidate.root)))
        return result, {row.table:row for row in result.tables}

    def test_legitimate_complete_pair_calls_real_consumers_and_exposes_no_row_metadata(self):
        first, last = self.make(), self.make(name="second")
        with (patch.object(assembly_variant_delta, "compare", wraps=assembly_variant_delta.compare) as delta,
              patch.object(assembly_reconcile, "reconcile", wraps=assembly_reconcile.reconcile) as reconcile):
            result, rows = self.audit(first,last)
        delta.assert_called_once_with(first[0].candidate, last[0].candidate, before_anchors=first[1].anchors,
                                      after_anchors=last[1].anchors)
        self.assertEqual(reconcile.call_count, 2)
        self.assertEqual(result.status,"MATCH")
        self.assertEqual(tuple(rows),WHOLE)
        for row in rows.values():
            self.assertEqual((row.before.status,row.after.status,row.byte_relation,row.prior_use,row.impact),
                             ("MATCH","MATCH","SAME","MATCH",()))
        self.assertEqual({r["Unique ID"] for r in table_rows(last[0].tables["assembly-bom.tsv"])}, {U,V})

    def test_machine_to_hand_stales_only_machine_subtables_and_hand_to_dnp_can_leave_all_current(self):
        first = self.make()
        only_hand = MACHINE | {V: ("FIT","hand","B")}
        last = self.make(name="hand", roles=only_hand)
        result, rows = self.audit(first,last)
        self.assertEqual(result.status,"REVIEW")
        self.assertEqual(set(row.table for row in rows.values() if row.prior_use=="STALE"), set(WHOLE[2:]))
        for name in WHOLE[2:]:
            self.assertEqual((rows[name].after.status,rows[name].impact,rows[name].byte_relation),
                             ("MATCH",("machine_membership_changed",),"DIFFERENT"))
            self.assertEqual({r["Unique ID"] for r in table_rows(last[0].tables[name])},{U})
        for name in WHOLE[:2]:
            self.assertEqual((rows[name].byte_relation,rows[name].prior_use),("SAME","MATCH"))
        dnp = self.make(name="dnp",roles=only_hand | {V: ("DNP",None,"B")})
        unchanged, rows = self.audit(last,dnp)
        self.assertEqual(unchanged.status,"MATCH")
        self.assertTrue(all(row.prior_use=="MATCH" and not row.impact for row in rows.values()))

    def test_old_machine_bytes_fail_new_report_and_missing_report_does_not_erase_known_staleness(self):
        first = self.make()
        actual = self.make(name="hand", roles=MACHINE | {V:("FIT","hand","B")})
        last = (replace(actual[0],tables=first[0].tables), actual[1])
        result, rows = self.audit(first,last)
        self.assertEqual(result.status,"MISMATCH")
        self.assertEqual([rows[k].after.reason for k in WHOLE[2:]], ["table_digest_mismatch"]*2)
        self.assertEqual([rows[k].prior_use for k in WHOLE[2:]], ["STALE"]*2)
        missing, matrix = self.audit(first,(replace(actual[0],report=None),actual[1]))
        self.assertEqual(missing.status,"UNKNOWN")
        self.assertTrue(all(row.after.reason=="missing_report_binding" and row.byte_relation=="UNKNOWN"
                            for row in matrix.values()))
        self.assertEqual([matrix[k].prior_use for k in WHOLE[2:]], ["STALE"]*2)

    def test_bottom_orientation_reconciles_in_native_top_and_invalidates_only_position_tables(self):
        first, last = self.make(), self.make(name="rotated-bottom",rotate=90)
        self.assertEqual([r["Rotation"] for r in table_rows(first[0].tables["assembly-positions.tsv"])
                          if r["Unique ID"] == V],["270"])
        self.assertEqual([r["Rotation"] for r in table_rows(last[0].tables["assembly-positions.tsv"])
                          if r["Unique ID"] == V],["90"])
        result, rows = self.audit(first,last)
        self.assertEqual(result.status,"REVIEW")
        for name in POS:
            self.assertEqual((rows[name].after.status,rows[name].prior_use),("MATCH","STALE"))
            self.assertIn("pose_changed",rows[name].impact)
        for name in BOMS:
            self.assertEqual((rows[name].after.status,rows[name].prior_use,rows[name].byte_relation),
                             ("MATCH","MATCH","SAME"))

    def test_bound_identical_table_bytes_do_not_clear_real_same_count_mpn_swap(self):
        changed = native.MPNS | {U:"material-X", V:"material-Y"}
        previous = native.MPNS | {U:"material-Y", V:"material-X"}
        def native_claims(mpns):
            return {(domain, uid):({"Manufacturer Part":mpns[uid]}, {}, {})
                    for domain in ("SCH_PAGE","PCB") for uid in native.UIDS}
        left = self.make(mpns=previous,claims=native_claims(previous))
        right = self.make(name="same-value-other-material",mpns=changed,claims=native_claims(changed))
        self.assertEqual(left[0].tables,right[0].tables)
        result, rows = self.audit(left,right)
        self.assertEqual(result.status,"REVIEW")
        for name in BOMS:
            self.assertEqual((rows[name].before.status,rows[name].after.status,rows[name].prior_use,
                              rows[name].byte_relation,rows[name].impact),
                             ("MATCH","MATCH","RECHECK","SAME",("material_changed",)))
        for name in POS:
            self.assertEqual((rows[name].prior_use,rows[name].impact),("MATCH",()))
        hand = native.BASE_ROLES
        left = self.make(roles=hand)
        last = self.make(name="excluded-material",roles=hand,mpns=native.MPNS | {V:"hand-only-new"})
        _, scoped = self.audit(left,last)
        self.assertEqual(scoped["bom.tsv"].impact,("material_changed",))
        self.assertEqual(scoped["assembly-bom.tsv"].impact,())
        self.assertEqual(scoped["assembly-bom.tsv"].prior_use,"MATCH")

    def test_equal_count_identity_swap_in_bound_table_not_hidden_by_other_missing_report(self):
        # The wrong table is independently bound by the synthetic publisher,
        # so the genuine stable identity check, not a digest alone, must stop it.
        left = self.make()
        right = self.make(name="new")
        scrambled = table_rows(right[0].tables["bom.tsv"])
        scrambled[0]["Unique ID"], scrambled[1]["Unique ID"] = scrambled[1]["Unique ID"], scrambled[0]["Unique ID"]
        bad_tables = right[0].tables | {"bom.tsv":table(BOM_HEADER,scrambled)}
        published = report_bytes(json.loads(right[0].candidate.design),bad_tables)
        wrong = (replace(right[0],report=published,tables=bad_tables),
                 replace(right[1],report_sha256=sha(published)))
        result, rows = self.audit((replace(left[0],report=None),left[1]),wrong)
        self.assertEqual(result.status,"MISMATCH")
        self.assertEqual(rows["bom.tsv"].after,impact.Check("MISMATCH","table_content_mismatch"))
        self.assertEqual(rows["bom.tsv"].before,impact.Check("UNKNOWN","missing_report_binding"))
        self.assertEqual(rows["assembly-bom.tsv"].after,impact.Check("UNKNOWN","source_table_unverified"))
        self.assertEqual(rows["positions.tsv"].after,impact.Check("MATCH"))

    def test_reorder_with_new_pins_is_current_not_old_byte_reuse_and_stale_report_rejects(self):
        left, right = self.make(), self.make(name="reordered",reorder=True,native_reorder=True)
        result, rows = self.audit(left,right)
        self.assertEqual(result.status,"REVIEW")
        for row in rows.values():
            self.assertEqual((row.after.status,row.byte_relation,row.prior_use,row.impact),
                             ("MATCH","DIFFERENT","NOT_CURRENT_BYTES",()))
        stale = (replace(right[0],report=left[0].report),replace(right[1],report_sha256=left[1].report_sha256))
        separate, rows = self.audit(left,stale)
        self.assertEqual(separate.status,"MISMATCH")
        self.assertTrue(all(r.after.reason=="candidate_version_mismatch" for r in rows.values()))

    def test_local_unknown_material_does_not_cancel_a_proved_table_membership_change(self):
        first = self.make()
        claims = {("PCB",U):({"Value":None},{},{})}
        last = self.make(name="membership-with-material-gap",roles=MACHINE | {V:("FIT","hand","B")},claims=claims)
        result, rows = self.audit(first,last)
        self.assertEqual(result.status,"REVIEW")
        self.assertEqual(rows["bom.tsv"].impact,("material_unverified",))
        self.assertEqual(rows["bom.tsv"].prior_use,"RECHECK")
        self.assertEqual(rows["assembly-bom.tsv"].prior_use,"STALE")
        self.assertEqual(rows["assembly-positions.tsv"].prior_use,"STALE")

    def test_current_intersection_never_delivers_hidden_table_bytes_to_reconcile(self):
        left, right = self.make(), self.make(name="one-public-table")
        first = (left[0],replace(left[1],tables=("bom.tsv","positions.tsv")))
        end = replace(right[1],tables=("bom.tsv","assembly-bom.tsv"))
        reports = []
        for hidden in (b"defective hidden bytes", b"different unapproved evidence"):
            raw = {"bom.tsv":right[0].tables["bom.tsv"],"positions.tsv":hidden}
            new_report = report_bytes(json.loads(right[0].candidate.design),raw)
            candidate = replace(right[0],report=new_report,tables=raw)
            grant = replace(end,report_sha256=sha(new_report))
            with patch.object(assembly_reconcile,"reconcile",wraps=assembly_reconcile.reconcile) as examined:
                result, rows = self.audit(first,(candidate,grant))
            self.assertEqual([tuple(call.args[1]) for call in examined.call_args_list], [("bom.tsv",)]*2)
            self.assertEqual(tuple(rows),("bom.tsv",))
            self.assertEqual(result.status,"MATCH")
            reports.append(result)
        self.assertEqual(reports[0],reports[1])
        machine = "assembly-bom.tsv"
        scoped, rows = self.audit((left[0],replace(left[1],tables=(machine,))),
                                  (right[0],replace(right[1],tables=(machine,))))
        self.assertEqual(tuple(rows),(machine,))
        self.assertEqual(scoped.status,"UNKNOWN")
        self.assertEqual(rows[machine].after,impact.Check("UNKNOWN","source_table_unverified"))

    def test_revocation_or_disjoint_scope_releases_no_rows_and_stops_at_real_boundary(self):
        left, right = self.make(), self.make(name="revoked",rotate=90)
        approved = impact.Authority(left[1],right[1])
        for authority in (None, impact.Authority(replace(left[1],tables=("bom.tsv",)),
                                                 replace(right[1],tables=("positions.tsv",)))):
            with (patch.object(project,"snapshot",side_effect=AssertionError("no candidate read")),
                  patch.object(assembly_reconcile,"reconcile",side_effect=AssertionError("no table read"))):
                self.assertEqual(impact.audit(left[0],right[0],authorize=lambda:authority),UNKNOWN)
        actual = assembly_reconcile.reconcile
        for count in (1,2):
            admitted, read = [approved], []
            def revoke_after(*args,**kwargs):
                answer = actual(*args,**kwargs)
                read.append(args[0]["variant"])
                if len(read)==count:
                    admitted[0] = None
                return answer
            with patch.object(assembly_reconcile,"reconcile",side_effect=revoke_after):
                outcome = impact.audit(left[0],right[0],authorize=lambda:admitted[0])
            self.assertEqual(len(read),count)
            self.assertEqual(outcome,UNKNOWN)
            self.protected(outcome,left,right)

    def test_independently_admitted_but_different_projects_cannot_compare_table_bytes(self):
        left = self.make()
        foreign = self.make(name="cross-project", project_id="other-independent-project")
        self.assertEqual(left[0].tables,foreign[0].tables)
        result, rows = self.audit(left,foreign)
        self.assertEqual((result.status,result.reason),("MISMATCH","candidate_comparison_unverified"))
        for row in rows.values():
            self.assertEqual((row.before.status,row.after.status,row.byte_relation,row.prior_use),
                             ("MATCH","MATCH","UNKNOWN","UNKNOWN"))

    def test_redirected_root_or_wrong_independent_intent_cannot_be_substituted(self):
        left, right = self.make(), self.make(name="redirect-test")
        alias = self.home/"redirect"
        try:
            alias.symlink_to(right[0].candidate.root,target_is_directory=True)
        except (OSError, NotImplementedError):
            pass
        else:
            candidate = replace(right[0].candidate,root=alias)
            with patch.object(project,"snapshot",side_effect=AssertionError("redirect is not a reviewed root")):
                outcome = impact.audit(left[0],replace(right[0],candidate=candidate),
                    authorize=lambda:impact.Authority(left[1],replace(right[1],root=alias)))
            self.assertEqual(outcome,impact.Report("UNKNOWN",reason="candidate_scope_unverified"))
        swapped = replace(right[0],candidate=replace(right[0].candidate,design=left[0].candidate.design))
        result, rows = self.audit(left,(swapped,right[1]))
        self.assertEqual(result.status,"MISMATCH")
        self.assertTrue(all(row.after.reason=="intent_digest_mismatch" for row in rows.values()))
