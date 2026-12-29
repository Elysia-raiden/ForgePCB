from unittest import TestCase

from forgepcb import assembly_reconcile as audit


class ProcurementReviewTests(TestCase):
    def test_same_catalogue_number_needs_value_review_not_a_replacement(self):
        def compare(a, b, number="C123"):
            return audit._catalogue_reviews({
                "R25": {"Supplier Part": number, "Value": b},
                "R20": {"Supplier Part": "C123", "Value": a},
                "X1": {"Value": "other"},
            })

        conflict, = compare("4.7kΩ", "5.1kΩ")
        self.assertEqual(conflict, dict(reason="shared_supplier_part_different_values",
                                        table="bom.tsv", designators=("R20", "R25")))
        for same in ("4700Ω", "4.70 kΩ", "4.7kΩ"):
            self.assertEqual(compare("4.7kΩ", same), ())
        for other in ("", "C321", " C123", "c123"):
            self.assertEqual(compare("4.7kΩ", "5.1kΩ", other), ())
        self.assertTrue(compare("4.7mΩ", "4.7MΩ"))
        self.assertTrue(compare("4.7kΩ", "4.7kΩ ±5%"))

    def test_number_is_local_to_supplier(self):
        rows = {name: {"Supplier": name, "Supplier Part": "1", "Value": name}
                for name in ("A", "B")}
        self.assertEqual(audit._catalogue_reviews(rows), ())
