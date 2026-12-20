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
             mpns=None, side_mpns=None, claims=None, refs=native.REFS,
             project_id="independent engineering project", native_options=None):
        source_pos = native.NATIVE_POSES.copy()
        places = native.DESIGN_PLACES.copy()
        if rotate is not None:
            x,y,_,layer = source_pos[V]
            source_pos[V], places[V] = (x,y,rotate,layer), [x,y,rotate]
        scoped_material = side_mpns if side_mpns is not None else (
            None if mpns is None else dict.fromkeys(("sch","pcb"), mpns))
        candidate, anchors = self.fixture.fixture(name=name, refs=refs, intent={"roles":roles, "places":places},
            native_poses=source_pos, reversed_rows=native_reorder, mpns=scoped_material, native_claims=claims,
            project_id=project_id, **(native_options or {}))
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

    @staticmethod
    def direct_claims(sch, pcb, *, uid=V):
        return ({("SCH_PAGE",uid): ({},{"Manufacturer Part":sch},{})} if sch is not None else {}) | (
                 {("PCB",uid): ({"Manufacturer Part":pcb},{},{})} if pcb is not None else {})

    def test_same_bound_bom_bytes_do_not_hide_direct_same_save_conflict(self):
        stable = native.MPNS | {V:None}
        left = self.make(roles=native.BASE_ROLES, mpns=stable)
        for sch, pcb, only_sch in (("LEFT","RIGHT",False), ("LEFT","RIGHT",True),
                                    ("LEFT","LEFT",False), ("LEFT",None,False)):
            with self.subTest(sch=sch, pcb=pcb, only_sch=only_sch):
                right = self.make(name="dnp", roles=native.BASE_ROLES | {V:("DNP",None,"B")},
                                  side_mpns={"sch":stable | ({V:sch} if only_sch else {}),
                                             "pcb":stable}, claims=self.direct_claims(sch,pcb))
                self.assertEqual(left[0].tables, right[0].tables)
                report, matrix = self.audit(left,right)
                direct_conflict = pcb == "RIGHT"
                self.assertEqual(report.status, "MISMATCH" if direct_conflict else "REVIEW")
                bom = matrix["bom.tsv"]
                self.assertEqual((bom.before.status,bom.after.status,bom.byte_relation,bom.prior_use),
                                 ("MATCH","MATCH","SAME","RECHECK"))
                self.assertEqual("material_conflict" in bom.impact, direct_conflict)
                if not direct_conflict:
                    self.assertEqual(bom.impact,("material_unverified",))
                for row in (matrix[name] for name in WHOLE if name != "bom.tsv"):
                    self.assertEqual((row.prior_use,row.impact),("MATCH",()))
                for value in ("LEFT","RIGHT","Manufacturer Part"):
                    self.assertNotIn(value,self.protected(report,left,right))
                if direct_conflict:
                    delta = self.fixture.compare((left[0].candidate,left[1].anchors),
                                                 (right[0].candidate,right[1].anchors))
                    change, = delta["changes"]
                    self.assertEqual(change["assembly"]["after"]["state"],"DNP")

    def test_conflict_cannot_cross_a_bom_side_or_position_only_permission(self):
        blank = native.MPNS | {V:None}
        previous = self.make(mpns=blank)
        current = self.make(name="hand-with-direct-conflict", mpns=blank, roles=native.BASE_ROLES,
                            claims=self.direct_claims("LEFT","RIGHT"))
        result, rows = self.audit(previous,current)
        self.assertEqual(result.status,"MISMATCH")
        self.assertIn("material_conflict",rows["bom.tsv"].impact)
        self.assertEqual(rows["assembly-bom.tsv"].impact,
                         ("machine_membership_changed","material_unverified"))
        self.assertEqual(rows["assembly-bom.tsv"].prior_use,"STALE")
        self.assertEqual(rows["assembly-positions.tsv"].impact,("machine_membership_changed",))
        for names in (POS,("positions.tsv",),("bom.tsv","positions.tsv")):
            limited = lambda pair: (pair[0],replace(pair[1],tables=names))
            report, matrix = self.audit(limited(previous),limited(current))
            if "bom.tsv" in names:
                self.assertEqual(report.status,"MISMATCH")
                self.assertIn("material_conflict",matrix["bom.tsv"].impact)
            else:
                self.assertEqual(report.status,"REVIEW" if len(names) == 2 else "MATCH")
                self.assertTrue(all("material_conflict" not in r.impact for r in matrix.values()))

        earlier = self.make(name="machine-with-direct-conflict", mpns=blank,
                            claims=self.direct_claims("LEFT","RIGHT"))
        later = self.make(name="hand-no-direct-conflict", mpns=blank, roles=native.BASE_ROLES)
        positions_only = lambda pair: (pair[0],replace(pair[1],tables=("positions.tsv",)))
        self.assertEqual(self.audit(positions_only(previous),positions_only(current))[0],
                         self.audit(positions_only(previous),positions_only(later))[0])
        _, both = self.audit(earlier,later)
        self.assertIn("material_conflict",both["assembly-bom.tsv"].impact)
        self.assertEqual(both["assembly-bom.tsv"].prior_use,"STALE")

    def test_conflict_keeps_known_bottom_pose_when_other_report_is_missing_or_stale(self):
        blank = native.MPNS | {V:None}
        left = self.make(mpns=blank)
        right = self.make(name="bottom-moved", rotate=90, native_reorder=True, mpns=blank,
                          claims=self.direct_claims("LEFT","RIGHT"))
        initial, coverage = self.audit(left, right)
        self.assertEqual(initial.status,"MISMATCH")
        physical = ("physical_pad_projection_changed", "pose_changed")
        for name in POS:
            self.assertEqual(coverage[name].impact,physical)
            self.assertEqual(coverage[name].byte_relation,"DIFFERENT")
        for supplied, digest, reason in ((None,right[1].report_sha256,"missing_report_binding"),
                                          (left[0].report,left[1].report_sha256,"candidate_version_mismatch")):
            with self.subTest(reason=reason):
                current = (replace(right[0],report=supplied),replace(right[1],report_sha256=digest))
                result, matrix = self.audit(left,current)
                self.assertEqual(result.status,"MISMATCH")
                self.assertIn("material_conflict",matrix["bom.tsv"].impact)
                self.assertEqual(matrix["bom.tsv"].byte_relation,"UNKNOWN")
                for name in POS:
                    self.assertEqual(matrix[name].after.reason,reason)
                    self.assertEqual(matrix[name].impact,physical)
                    self.assertEqual(matrix[name].prior_use,"STALE")

    def test_reused_display_designator_does_not_join_material_across_uid_or_version(self):
        names = native.REFS | {U:native.REFS[V], V:native.REFS[U]}
        blank = native.MPNS | {U:None,V:None}
        earlier = self.make(mpns=blank, claims=self.direct_claims("LEFT",None))
        current = self.make(name="renumber", refs=names, mpns=blank,
                            claims=self.direct_claims(None,"RIGHT",uid=U))
        report, matrix = self.audit(earlier,current)
        self.assertEqual(report.status,"REVIEW")
        self.assertIn("designator_changed",matrix["bom.tsv"].impact)
        self.assertIn("material_unverified",matrix["bom.tsv"].impact)
        self.assertTrue(all("material_conflict" not in r.impact for r in matrix.values()))

    def mixed_saved_pair(self, *, on_before=False, include_cross=True, pcb_material="beta"):
        materials = native.MPNS | {U:None,V:None}
        claims = {("PCB",U): ({"Manufacturer Part":"local-first"},
                             {"Manufacturer Part":"local-second"},{})}
        if include_cross:
            claims |= self.direct_claims("alpha",pcb_material)
        parent_roles = MACHINE | {U:("FIT","hand","T")}
        final_roles = native.BASE_ROLES | {U:("FIT","hand","T"), V:("DNP",None,"B")}
        before = self.make(name="before", roles=parent_roles, mpns=materials,
                           claims=claims if on_before else None)
        after = self.make(name="after", roles=final_roles, mpns=materials, native_reorder=True,
                          rotate=90, claims=None if on_before else claims)
        return before, after

    def test_mixed_diagnostics_do_not_open_old_incomparable_request(self):
        before, after = self.mixed_saved_pair()
        joint, rows = self.audit(before,after)
        self.assertEqual((joint.status,joint.reason),("MISMATCH","candidate_comparison_unverified"))
        self.assertIn("material_conflict",rows["bom.tsv"].impact)
        self.assertTrue(all("material_unverified" not in row.impact for row in rows.values()))
        self.assertEqual((rows["bom.tsv"].before,rows["bom.tsv"].after),
                         (impact.Check("MATCH"),impact.Check("MATCH")))
        self.assertTrue(all((row.byte_relation,row.prior_use)==("UNKNOWN","UNKNOWN") for row in rows.values()))
        scopes = lambda pair, tables: (pair[0],replace(pair[1],tables=tables))
        pos, matrix = self.audit(scopes(before,("positions.tsv","assembly-bom.tsv")),
                                 scopes(after,("positions.tsv","bom.tsv")))
        self.assertEqual((pos.status,pos.reason),("UNKNOWN","candidate_comparison_unverified"))
        self.assertEqual(tuple(matrix),("positions.tsv",))
        self.assertEqual(matrix["positions.tsv"].impact,("physical_pad_projection_changed","pose_changed"))
        self.assertNotIn("material_conflict",self.protected(pos,before,after))

    def test_mixed_material_requires_same_side_machine_membership_and_native_table_permission(self):
        for on_before in (False, True):
            with self.subTest(on_before=on_before):
                before, after = self.mixed_saved_pair(on_before=on_before)
                limit = lambda pair, tables: (pair[0],replace(pair[1],tables=tables))
                report, matrix = self.audit(before,after)
                self.assertEqual(report.status,"MISMATCH")
                machine = matrix["assembly-bom.tsv"]
                self.assertIn("machine_membership_changed",machine.impact)
                self.assertEqual("material_conflict" in machine.impact,on_before)
                self.assertEqual(machine.byte_relation,"UNKNOWN")
                only = ("assembly-bom.tsv",)
                report, matrix = self.audit(limit(before,only),limit(after,only))
                self.assertEqual(report.status,"UNKNOWN")
                self.assertEqual(matrix[only[0]].after.reason,"source_table_unverified")
                self.assertNotIn("material_conflict",matrix[only[0]].impact)

    def test_mixed_affected_table_must_bind_before_disclosing_material(self):
        before, after = self.mixed_saved_pair()
        right, grant = after
        scrambled = table_rows(right.tables["bom.tsv"])
        scrambled[0]["Unique ID"], scrambled[1]["Unique ID"] = scrambled[1]["Unique ID"], scrambled[0]["Unique ID"]
        invalid_rows = right.tables | {"bom.tsv":table(BOM_HEADER,scrambled)}
        bound_bad_report = report_bytes(json.loads(right.candidate.design),invalid_rows)
        controls = (
            (replace(right,report=bound_bad_report,tables=invalid_rows),
             replace(grant,report_sha256=sha(bound_bad_report)), "table_content_mismatch","MISMATCH"),
            (replace(right,report=None),grant,"missing_report_binding","UNKNOWN"),
            (replace(right,report=right.report+b" "),grant,"report_digest_mismatch","MISMATCH"),
            (replace(right,report=before[0].report),replace(grant,report_sha256=before[1].report_sha256),
             "candidate_version_mismatch","MISMATCH"),
            (replace(right,tables=right.tables | {"bom.tsv":right.tables["bom.tsv"]+b" "}),grant,
             "table_digest_mismatch","MISMATCH"),
            (replace(right,tables={key:raw for key,raw in right.tables.items() if key!="bom.tsv"}),grant,
             "table_binding_unavailable","UNKNOWN"),
        )
        for delivery, authority, reason, expected in controls:
            with self.subTest(reason=reason):
                result, matrix = self.audit(before,(delivery,authority))
                self.assertEqual(result.status,expected)
                self.assertEqual(matrix["bom.tsv"].after.reason,reason)
                self.assertNotIn("material_conflict",matrix["bom.tsv"].impact)
                self.assertIn("pose_changed",matrix["positions.tsv"].impact)
        before, after = self.mixed_saved_pair(on_before=True)
        result, matrix = self.audit(before,(replace(after[0],report=None),after[1]))
        self.assertEqual(result.status,"MISMATCH")
        self.assertIn("material_conflict",matrix["bom.tsv"].impact)
        self.assertEqual(matrix["bom.tsv"].after.reason,"missing_report_binding")

    def test_new_located_same_domain_only_keeps_legacy_unknown_and_no_native_values(self):
        before, after = self.mixed_saved_pair(include_cross=False)
        result,matrix = self.audit(before,after)
        self.assertEqual(result.status,"UNKNOWN")
        self.assertIn("material_conflict",matrix["bom.tsv"].impact)
        self.assertNotIn("material_conflict",matrix["positions.tsv"].impact)
        self.assertTrue(all(r.byte_relation=="UNKNOWN" and r.prior_use=="UNKNOWN" for r in matrix.values()))
        encoded = self.protected(result,before,after)
        for term in ("local-first","local-second","Manufacturer Part","b.epcb2","s.esch2"):
            self.assertNotIn(term,encoded)

    def test_retained_direct_conflict_does_not_override_unrelated_blocker_severity(self):
        blank = native.MPNS | {V:None}
        first = self.make(mpns=blank)
        x,y,a,layer = native.NATIVE_POSES[V]
        bad_pose = native.NATIVE_POSES | {V:(x+3,y,a,layer)}
        pin,net,dx,dy,width,height = native.NATIVE_PADS[V][0]
        bad_pads = native.NATIVE_PADS | {V:((pin,net,dx,dy,width+1,height), *native.NATIVE_PADS[V][1:])}
        controls = (
            ({"obs_poses":bad_pose},"saved_pose_or_intent_unverified","UNKNOWN"),
            ({"native_pads":bad_pads},"saved_pad_vs_independent_design_mismatch","MISMATCH"),
        )
        for options, reason, original_status in controls:
            with self.subTest(reason=reason):
                last = self.make(name="later", mpns=blank, claims=self.direct_claims("alpha","beta"),
                                 native_options=options)
                native_result = self.fixture.compare((first[0].candidate,first[1].anchors),
                                                      (last[0].candidate,last[1].anchors))
                self.assertEqual(native_result["issues"][0]["reason"],reason)
                self.assertEqual(native_result["changes"],())
                full, tables = self.audit(first,last)
                self.assertEqual(full.status,"MISMATCH")
                self.assertIn("material_conflict",tables["bom.tsv"].impact)
                self.assertEqual(tables["bom.tsv"].byte_relation,"UNKNOWN")
                restricted = lambda pair: (pair[0],replace(pair[1],tables=("positions.tsv",)))
                pos, matrix = self.audit(restricted(first),restricted(last))
                self.assertEqual(pos.status,original_status)
                self.assertEqual(matrix["positions.tsv"].impact,())
                self.assertEqual(matrix["positions.tsv"].prior_use,"UNKNOWN")

    def test_other_side_late_error_never_makes_bom_disclosure_depend_on_argument_order(self):
        with_mpns = native.MPNS | {V:None}
        stable = self.make(name="stable-material-side", mpns=with_mpns,
                           claims=self.direct_claims("alpha","beta"))
        x,y,a,layer = native.NATIVE_POSES[V]
        pin,net,dx,dy,width,height = native.NATIVE_PADS[V][0]
        controls = (
            ({"obs_poses":native.NATIVE_POSES | {V:(x+3,y,a,layer)}}, "UNKNOWN"),
            ({"native_pads":native.NATIVE_PADS | {
                V:((pin,net,dx,dy,width+1,height), *native.NATIVE_PADS[V][1:])}}, "MISMATCH"),
        )
        for options, old in controls:
            blocked = self.make(name="independent-layout-blocker", mpns=with_mpns, native_options=options)
            for first, last, side in ((blocked,stable,"before"),(stable,blocked,"after")):
                with self.subTest(legacy=old, blocker_side=side):
                    native_report = self.fixture.compare((first[0].candidate,first[1].anchors),
                                                         (last[0].candidate,last[1].anchors))
                    self.assertEqual(native_report["issues"][0]["side"],side)
                    self.assertEqual(native_report["issues"][0].get("status"),old)
                    full, tables = self.audit(first,last)
                    self.assertEqual(full.status,"MISMATCH")
                    self.assertIn("material_conflict",tables["bom.tsv"].impact)
                    self.assertEqual(tables["bom.tsv"].byte_relation,"UNKNOWN")
                    self.assertEqual(tables["bom.tsv"].prior_use,"UNKNOWN")
                    restrict = lambda pair: (pair[0],replace(pair[1],tables=("positions.tsv",)))
                    positions, matrices = self.audit(restrict(first),restrict(last))
                    self.assertEqual((positions.status,matrices["positions.tsv"].impact),(old,()))

    def test_incomparable_diagnostics_stop_when_either_saved_candidate_changes_during_table_reads(self):
        reconcile = assembly_reconcile.reconcile
        for scenario in ("affected-material", "opposite-page", "independent-table-error",
                         "stale-native-pad-refusal"):
            with self.subTest(scenario=scenario):
                if scenario == "stale-native-pad-refusal":
                    blank = native.MPNS | {V:None}
                    pin,net,dx,dy,width,height = native.NATIVE_PADS[V][0]
                    bad_pads = native.NATIVE_PADS | {
                        V:((pin,net,dx,dy,width+1,height), *native.NATIVE_PADS[V][1:])}
                    before = self.make(mpns=blank)
                    after = self.make(name="older-pad-blocker", mpns=blank,
                                      claims=self.direct_claims("alpha","omega"),
                                      native_options={"native_pads":bad_pads})
                else:
                    before, after = self.mixed_saved_pair(pcb_material="omega")
                a, first = before
                b, second = after
                approvals = impact.Authority(first,second)
                other = scenario == "opposite-page"
                if other:
                    selected = a.candidate.root/"s.esch2"
                    original, revised = b'"value":"R1"', b'"value":"R9"'
                else:
                    selected = b.candidate.root/"b.epcb2"
                    original, revised = b'"Manufacturer Part":"omega"', b'"Manufacturer Part":"alpha"'
                raw = selected.read_bytes()
                self.assertEqual(raw.count(original),1)
                changed = raw.replace(original,revised,1)
                self.assertEqual(len(raw),len(changed))
                self.assertNotEqual(raw,changed)

                if scenario == "independent-table-error":
                    # The separately pinned table report predates these
                    # supplied copies; table reconciliation rejects the bytes.
                    b = replace(b,tables=b.tables | {"bom.tsv": b.tables["bom.tsv"]+b" "})
                read = []
                def save_between_reads(*args,**kwargs):
                    found = reconcile(*args,**kwargs)
                    read.append(args[0]["variant"])
                    if len(read) == 2:
                        selected.write_bytes(changed)
                    return found

                prior = tuple(project.snapshot(x.candidate.root) for x in (a,b))
                with (patch.object(assembly_reconcile,"reconcile",side_effect=save_between_reads),
                      patch.object(assembly_variant_delta,"compare",wraps=assembly_variant_delta.compare) as comparison):
                    result = impact.audit(a,b,authorize=lambda:approvals)
                after_state = tuple(project.snapshot(x.candidate.root) for x in (a,b))
                for i, (old, current) in enumerate(zip(prior,after_state,strict=True)):
                    diff = {key for key in old.keys() | current.keys() if old.get(key) != current.get(key)}
                    self.assertEqual(diff,{selected.name} if i == (0 if other else 1) else set())
                self.assertEqual(len(read),2)
                self.assertEqual(result.status,"MISMATCH" if scenario == "independent-table-error" else "UNKNOWN")
                matrix = {row.table:row for row in result.tables}
                self.assertEqual(tuple(matrix),WHOLE)
                self.assertTrue(all(not row.impact for row in matrix.values()))
                self.assertTrue(all((row.byte_relation,row.prior_use)==("UNKNOWN","UNKNOWN")
                                    for row in matrix.values()))
                self.assertEqual(matrix["bom.tsv"].after,
                                  impact.Check("MISMATCH","table_digest_mismatch") if scenario == "independent-table-error"
                                  else impact.Check("MATCH"))
                self.protected(result,before,after)
                self.assertEqual(comparison.call_count,2)

    def test_terminal_read_applies_only_if_new_incomparable_facts_would_be_reported(self):
        before, after = self.mixed_saved_pair()
        with patch.object(assembly_variant_delta,"compare",wraps=assembly_variant_delta.compare) as compare:
            state, rows = self.audit(before,after)
        self.assertEqual(compare.call_count,2)
        self.assertEqual(state.status,"MISMATCH")
        self.assertIn("material_conflict",rows["bom.tsv"].impact)

        old = self.make(name="a35-before")
        newer = self.make(name="a35-comparable", mpns=native.MPNS | {V:None},
                          claims=self.direct_claims("alpha","beta"))
        with patch.object(assembly_variant_delta,"compare",wraps=assembly_variant_delta.compare) as compare:
            state, rows = self.audit(old,newer)
        compare.assert_called_once()
        self.assertIn("material_conflict",rows["bom.tsv"].impact)

        # Scoped local conflict, no independent changes to disclose, and no BOM
        # permission: the legacy unknown report does not trigger a new read.
        only = lambda pair: (pair[0],replace(pair[1],tables=("positions.tsv",)))
        clean = self.make(name="position-only-clean")
        local = self.make(name="local-only-same-position", mpns=native.MPNS | {U:None},
                          claims={("PCB",U): ({"Manufacturer Part":"one"},
                                               {"Manufacturer Part":"two"},{})})
        with patch.object(assembly_variant_delta,"compare",wraps=assembly_variant_delta.compare) as compare:
            state, rows = self.audit(only(clean),only(local))
        compare.assert_called_once()
        self.assertEqual((state.status,rows["positions.tsv"].impact),("UNKNOWN",()))

        live, reads = [impact.Authority(before[1],after[1])], []
        reconcile = assembly_reconcile.reconcile
        def lose_current_permission(*args,**kwargs):
            result = reconcile(*args,**kwargs)
            reads.append(args[0]["variant"])
            if len(reads) == 2:
                live[0] = None
            return result
        with (patch.object(assembly_reconcile,"reconcile",side_effect=lose_current_permission),
              patch.object(assembly_variant_delta,"compare",wraps=assembly_variant_delta.compare) as compare):
            result = impact.audit(before[0],after[0],authorize=lambda:live[0])
        self.assertEqual(len(reads),2)
        compare.assert_called_once()
        self.assertEqual(result,UNKNOWN)

    def test_fresh_same_side_pad_failure_survives_other_side_resave_only_if_reproved(self):
        blank = native.MPNS | {V:None}
        pin, net, dx, dy, width, height = native.NATIVE_PADS[V][0]
        pads = native.NATIVE_PADS | {
            V:((pin,net,dx,dy,width+1,height), *native.NATIVE_PADS[V][1:])}
        pad_reason = "saved_pad_vs_independent_design_mismatch"
        source_reason = "saved_candidate_mismatch"
        actual_reconcile = assembly_reconcile.reconcile
        actual_compare = assembly_variant_delta.compare
        cases = (
            ("material-side", False, ("material",), False, False, WHOLE, "MISMATCH", pad_reason),
            ("reverse", True, ("material",), False, False, WHOLE, "UNKNOWN", source_reason),
            ("pad-side", False, ("pad",), False, False, WHOLE, "UNKNOWN", source_reason),
            ("both-sides", False, ("material","pad"), False, False, WHOLE, "UNKNOWN", source_reason),
            ("damaged-position-table", True, ("material",), True, False, WHOLE, "MISMATCH", source_reason),
            ("withdrawn", False, ("material",), False, True, WHOLE, "UNKNOWN", None),
            ("positions-only", False, ("material",), False, False, ("positions.tsv",), "MISMATCH", None),
            ("neither-side", False, (), False, False, WHOLE, "MISMATCH", pad_reason),
        )
        for label, reverse, saves, damaged, revoke, tables, expected, closing in cases:
            with self.subTest(label=label):
                pad = self.make(name="pad-width",mpns=blank,native_options={"native_pads":pads})
                material = self.make(name="mpn",mpns=blank,claims=self.direct_claims("alpha","omega"))
                first, last = (material,pad) if reverse else (pad,material)
                before, previous = first
                after, present = last
                if damaged:
                    raw = after.tables["positions.tsv"]
                    after = replace(after,tables=after.tables | {"positions.tsv":raw+b" "})
                authority = impact.Authority(replace(previous,tables=tables),replace(present,tables=tables))
                approved = [authority]
                snapshots = [project.snapshot(d.candidate.root) for d in (before,after)]
                edited = {
                    "material": (material[0].candidate.root/"b.epcb2",
                                 b'"Manufacturer Part":"omega"',b'"Manufacturer Part":"alpha"'),
                    "pad": (pad[0].candidate.root/"s.esch2", b'"value":"R1"',b'"value":"R9"'),
                }
                calls, native_reads = [], []
                def resave_after_second_table(*args,**kwargs):
                    result = actual_reconcile(*args,**kwargs)
                    calls.append("table")
                    if calls.count("table") == 2:
                        for key in saves:
                            path, old, new = edited[key]
                            data = path.read_bytes()
                            self.assertEqual(data.count(old),1)
                            self.assertEqual(len(old),len(new))
                            path.write_bytes(data.replace(old,new,1))
                        if revoke:
                            approved[0] = None
                    return result
                def read_current_native(*args,**kwargs):
                    calls.append("native")
                    result = actual_compare(*args,**kwargs)
                    native_reads.append(result)
                    return result
                with (patch.object(assembly_reconcile,"reconcile",side_effect=resave_after_second_table),
                      patch.object(assembly_variant_delta,"compare",side_effect=read_current_native)):
                    report = impact.audit(before,after,authorize=lambda:approved[0])
                self.assertEqual(calls,["native","table","table"] + (["native"] if closing else []))
                pad_side = "after" if reverse else "before"
                if closing:
                    issue = native_reads[-1]["issues"][0]
                    self.assertEqual(issue["reason"],closing)
                    self.assertEqual(issue["side"],pad_side if closing == pad_reason else "before")
                    if saves and closing == pad_reason:
                        self.assertEqual(native_reads[-1]["issues"],({"side":pad_side,"reason":pad_reason},))
                        self.assertEqual(native_reads[-1]["status"],"MISMATCH")
                for candidate, original in zip((before,after),snapshots,strict=True):
                    root = candidate.candidate.root
                    current = project.snapshot(root)
                    expected_changes = {edited[key][0].name for key in saves if edited[key][0].parent == root}
                    self.assertEqual({key for key in original if original[key]!=current[key]},expected_changes)
                if revoke:
                    self.assertEqual(report,UNKNOWN)
                    continue
                self.assertEqual(report.status,expected)
                self.assertEqual(report.reason,"candidate_comparison_unverified")
                self.assertTrue(all((row.byte_relation,row.prior_use)==("UNKNOWN","UNKNOWN")
                                    for row in report.tables))
                rows = {row.table:row for row in report.tables}
                if "bom.tsv" in rows:
                    self.assertEqual("material_conflict" in rows["bom.tsv"].impact,label == "neither-side")
                else:
                    self.assertEqual(tuple(rows),("positions.tsv",))
                if saves:
                    self.assertTrue(all(not row.impact for row in report.tables))
                self.assertEqual(rows["positions.tsv"].after,
                                 impact.Check("MISMATCH","table_digest_mismatch") if damaged
                                 else impact.Check("MATCH"))
                encoded = self.protected(report,first,last)
                self.assertNotIn("saved_pad_vs_independent_design_mismatch",encoded)
                self.assertNotIn("Manufacturer Part",encoded)
                self.assertNotIn("omega",encoded)
