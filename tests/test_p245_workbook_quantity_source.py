"""Post-header quantity errors keep existing literal policy and typed source row."""
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_workbook as a,assembly_window_contract as w,assembly_cut as cut
import test_assembly_workbook as fx
import test_assembly_window_contract as window


def pnp_with_pins(pins,ref="R42"):
    row=list(fx.pnp_row(ref=ref))
    row[9]=pins
    return tuple(row)


class P245QuantitySourceTests(TestCase):
    def rejected(self,fn,raw,message,role,row):
        with self.assertRaises(a.WorkbookError) as caught:
            fn(raw)
        e=caught.exception
        self.assertIs(type(e),a.WorkbookError)
        self.assertEqual(e.args,(message,))
        self.assertEqual(str(e),message)
        self.assertEqual(e._source_row,(role,row))
        self.assertFalse(hasattr(e,"_source_header_role"))
        return e

    def test_bom_quantity_text_and_blank_give_current_row_not_old_one(self):
        for value in ("opaque-synthetic-qty",fx.BLANK):
            with self.subTest(kind=type(value).__name__):
                b=fx.bom(fx.bom_row(),fx.bom_row(no=2,qty=value,ref="R43"))
                self.rejected(a.parse_bom,b,"expected numeric cell, not text","BOM",3)

    def test_pnp_pins_text_and_blank_give_current_row(self):
        for value in ("opaque-synthetic-pins",fx.BLANK):
            p=fx.pnp(fx.pnp_row(),pnp_with_pins(value,ref="R43"))
            self.rejected(a.parse_pick_place,p,"expected numeric cell, not text","PNP",3)

    def test_existing_numeric_literal_and_range_policy_stays_exact(self):
        for role,fn,make in (("BOM",a.parse_bom,lambda q:fx.bom(fx.bom_row(qty=q))),
                             ("PNP",a.parse_pick_place,lambda q:fx.pnp(pnp_with_pins(q)))):
            for qty,msg in ((1.5,"nonliteral integer"),(0,"integer outside contract")):
                self.rejected(fn,make(qty),msg,role,2)

    def test_header_and_earlier_bom_row_number_never_gain_quantity_row(self):
        for role,fn,head,row in (("BOM",a.parse_bom,a.BOM_HEAD,fx.bom_row()),
                                  ("PNP",a.parse_pick_place,a.PNP_HEAD,fx.pnp_row())):
            bad=list(head);bad[1]="unsupported-synthetic-header"
            with self.assertRaises(a.WorkbookError) as caught:
                fn(fx.workbook(tuple(bad),(row,)))
            e=caught.exception
            self.assertEqual(e.args,("BOM/PNP header unsupported, reordered, duplicated or missing",))
            self.assertEqual(e._source_header_role,role)
            self.assertFalse(hasattr(e,"_source_row"))
        with self.assertRaises(a.WorkbookError) as caught:
            a.parse_bom(fx.bom(fx.bom_row(no="opaque-earlier-row-no")))
        self.assertEqual(caught.exception.args,("expected numeric cell, not text",))
        self.assertFalse(hasattr(caught.exception,"_source_row"))

    def test_existing_window_projection_only_after_bound_roles(self):
        for role,make in (("BOM",lambda x:fx.bom(fx.bom_row(qty=x))),
                          ("PNP",lambda x:fx.pnp(pnp_with_pins(x)))):
            for value in ("opaque-synthetic-no-return",fx.BLANK):
                h,r,files,art=window.inputs()
                art[role]=make(value)
                pin,journal=window.bind(h,art)
                with self.assertRaises(a.WorkbookError) as caught:
                    w.review_single_window(pin,r,files=files,artifacts=art,journal=journal)
                self.assertEqual(caught.exception.args,("expected numeric cell, not text [role="+role+", row=2]",))
                self.assertFalse(hasattr(caught.exception,"_source_row"))
                self.assertNotIn("opaque-synthetic",str(caught.exception))

    def test_unbound_workbook_stops_before_both_actual_parsers(self):
        h,r,files,art=window.inputs()
        pin,journal=window.bind(h,art)
        art["BOM"]=fx.bom(fx.bom_row(qty="other-synthetic-unbound"))
        with (patch.object(a,"parse_bom",wraps=a.parse_bom) as b,
              patch.object(a,"parse_pick_place",wraps=a.parse_pick_place) as p):
            with self.assertRaisesRegex(cut.CutMismatch,"single-window role digest mismatch: BOM"):
                w.review_single_window(pin,r,files=files,artifacts=art,journal=journal)
        b.assert_not_called();p.assert_not_called()

    def test_normal_tables_preserve_numeric_value_and_kind(self):
        bom=a.parse_bom(fx.bom())
        pnp=a.parse_pick_place(fx.pnp())
        self.assertEqual((bom.groups[0].quantity,bom.groups[0].cells[1].kind),(1,"number"))
        self.assertEqual((pnp.placements[0].pins,pnp.placements[0].cells[9].kind),(2,"number"))
