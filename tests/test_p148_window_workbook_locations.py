"""Only the independently held same-window reader localizes workbook row refusals."""
from dataclasses import replace
from unittest import TestCase, mock

from forgepcb import assembly_cut as cut, assembly_workbook as wb, assembly_window_contract as window
from test_assembly_window_contract import inputs, bind
from test_assembly_workbook import bom, bom_row, pnp, pnp_row


class HeldWorkbookLocations(TestCase):
    def call(self, h, registration, files, artifacts, journal):
        return window.review_single_window(h, registration, files=files, artifacts=artifacts, journal=journal)

    def test_bound_rows_and_unbound_raw_errors_remain_distinct(self):
        h, registration, files, originals = inputs()
        held, journal = bind(h, originals)
        report = self.call(held, registration, files, originals, journal)
        self.assertEqual(report["status"], "REFERENCE_ONLY")
        self.assertFalse(report["live_grant"] or report["engineering_approval"] or report["authorizes_write"]
                         or report["authorizes_release"])
        cases = [
            ("BOM", bom(bom_row(), bom_row(2, 2, "R73")), 3,
             "BOM quantity does not equal explicit designators", wb.parse_bom),
            ("PNP", pnp(pnp_row(), pnp_row("R42", "B", 180)), 3,
             "repeated or case-conflicting designator: R42", wb.parse_pick_place),
        ]
        for role, raw, row, reason, parser in cases:
            with self.subTest(role=role):
                # Standalone strings/types/args stay exactly old.
                with self.assertRaises(wb.WorkbookError) as plain:
                    parser(raw)
                self.assertIs(type(plain.exception), wb.WorkbookError)
                self.assertEqual(plain.exception.args, (reason,))
                self.assertEqual(str(plain.exception), reason)
                art = {**originals, role: raw}
                own, journal = bind(h, art)
                with self.assertRaises(wb.WorkbookError) as bound:
                    self.call(own, registration, files, art, journal)
                self.assertIs(type(bound.exception), wb.WorkbookError)
                self.assertEqual(str(bound.exception), reason + f" [role={role}, row={row}]")
                # Another unbound comparison cannot select the public row projector.
                scope = {k: files[k] for k in {registration.inventory.entry,
                                               *(d.path for d in registration.inventory.documents)}}
                with self.assertRaises(wb.WorkbookError) as ordinary:
                    wb.compare_workbook_references(registration, h.requested, scope, h.session,
                                                   (art["PRE_SCH"], art["PRE_PCB"]),
                                                   bom_raw=art["BOM"], pnp_raw=art["PNP"])
                self.assertEqual(str(ordinary.exception), reason)

    def test_unbound_same_bytes_never_parse_or_relabel(self):
        h, registration, files, originals = inputs()
        held, journal = bind(h, originals)
        incorrect = {k: v for k, v in originals.items() if k != "PNP"}
        incorrect["PNP_PREVIOUS"] = originals["PNP"]
        wrong_held = replace(held, artifact_roles=tuple(
            replace(stamp, name="PNP_PREVIOUS") if stamp.name == "PNP" else stamp
            for stamp in held.artifact_roles))
        with (mock.patch.object(wb, "parse_bom", wraps=wb.parse_bom) as bom_read,
              mock.patch.object(wb, "parse_pick_place", wraps=wb.parse_pick_place) as pnp_read):
            with self.assertRaises(window.WindowMismatch) as missing:
                self.call(held, registration, files, incorrect, journal)
            self.assertEqual(str(missing.exception), "missing independently retained artifacts: PNP")
            with self.assertRaises(cut.CutMismatch) as missing_pin:
                self.call(wrong_held, registration, files, incorrect, journal)
            self.assertEqual(str(missing_pin.exception),
                             "wrong retained export roles; missing independently retained workbook roles: PNP")
            with self.assertRaises(cut.CutMismatch) as digest:
                self.call(held, registration, files, {**originals, "BOM": originals["PNP"]}, journal)
            self.assertEqual(str(digest.exception), "single-window role digest mismatch: BOM")
            bom_read.assert_not_called()
            pnp_read.assert_not_called()
