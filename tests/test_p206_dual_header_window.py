"""Dual ordered synthetic held windows: only bound header errors gain a window."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_dual_archive as dual, assembly_workbook as wb
import test_assembly_dual_archive as archive
import test_assembly_workbook as books
import test_assembly_window_contract as window


class DualHeaderWindowTests(TestCase):
    def pair(self, first=None, second=None):
        a=archive._archive(61)
        b=archive._archive(62)
        for replacement,which in ((first,"first"),(second,"second")):
            if replacement is None:
                continue
            source=a if which=="first" else b
            artifacts=dict(source.artifacts)
            artifacts[replacement[0]]=replacement[1]
            held,journal=window.bind(source.held,artifacts)
            source=replace(source,held=held,artifacts=artifacts,journal=journal)
            if which=="first":
                a=source
            else:
                b=source
        return a,b

    def evaluate(self,a,b,rows=None):
        trace=archive._wire(archive._log(a,b) if rows is None else rows)
        pin=dual.HeldArchiveSequence(archive.digest(trace),a.held.session,b.held.session)
        return dual.compare_closed_archive_windows(pin,a,b,trace=trace)

    def test_exact_bound_header_window_only(self):
        bad_bom=books.workbook((wb.BOM_HEAD[1],wb.BOM_HEAD[0],*wb.BOM_HEAD[2:]),(books.bom_row(),))
        bad_pnp=books.workbook((wb.PNP_HEAD[0],wb.PNP_HEAD[0],*wb.PNP_HEAD[2:]),(books.pnp_row(),))
        generic="archive lineage or single-window evidence rejected: BOM/PNP header unsupported, reordered, duplicated or missing"
        for first,second,role,side in (
                (("BOM",bad_bom),None,"BOM","FIRST"),
                (None,("PNP",bad_pnp),"PNP","SECOND"),
                (("PNP",bad_pnp),("BOM",bad_bom),"PNP","FIRST")):
            with self.subTest(role=role,side=side):
                a,b=self.pair(first,second)
                with self.assertRaises(dual.ArchiveMismatch) as caught:
                    self.evaluate(a,b)
                want=generic+" [role="+role+"] [window="+side+"]"
                self.assertEqual(caught.exception.args,(want,))

    def test_earlier_order_and_other_error_keep_old_contract(self):
        bad=books.workbook((wb.BOM_HEAD[1],wb.BOM_HEAD[0],*wb.BOM_HEAD[2:]),(books.bom_row(),))
        a,b=self.pair(("BOM",bad))
        rows=archive._log(a,b)
        position={tag:i for i,(tag,_) in enumerate(rows)}
        i,j=position["FIRST_CLOSED"],position["SECOND_SESSION"]
        rows[i],rows[j]=rows[j],rows[i]
        with patch.object(dual.single,"review_single_window",wraps=dual.single.review_single_window) as review:
            with self.assertRaises(dual.ArchiveMismatch) as caught:
                self.evaluate(a,b,rows)
            self.assertEqual(caught.exception.args,("reopen raw observations are out of order",))
            review.assert_not_called()
        a,b=self.pair(("BOM",books.bom(books.bom_row(qty=3))))
        with self.assertRaises(dual.ArchiveMismatch) as caught:
            self.evaluate(a,b)
        self.assertEqual(caught.exception.args,(
            "archive lineage or single-window evidence rejected: BOM quantity does not equal explicit designators [role=BOM, row=2]",))

    def test_normal_literal_row_difference_and_no_rights(self):
        a,b=self.pair(second=("BOM",books.bom(books.bom_row(supplier="synthetic-P206-cell"))))
        result=self.evaluate(a,b)
        self.assertEqual(result["status"],"REFERENCE_ONLY")
        self.assertFalse(result["same_source"])
        self.assertEqual(result["workbook_deltas"]["BOM"]["literal_worksheet"]["changed_refs"]["R42"]["cells"],
                         [{"first":("I2","empty_text",""),"second":("I2","text","synthetic-P206-cell")}])
        self.assertTrue(result["same_placement_findings"])
        self.assertFalse(any(result[k] for k in ("authorizes_write","authorizes_release","live_grant","engineering_approval")))
