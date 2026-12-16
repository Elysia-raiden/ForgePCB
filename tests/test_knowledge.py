"""R03b 仅用合成记录，未调用私库、外部工具或实际采购。"""
from dataclasses import replace
import unittest

from forgepcb import boundary, knowledge as k
from forgepcb.source_checks import Source


DESIGN = k.Context("demo", "r7", "io", "normal", "p2", "D-A", "FIT")
MANUAL = Source("demo-manual", "m1", "a" * 64)
BOOK = Source("synthetic-manifest", "q1", "b" * 64)
FACT = k.Record("pins", "i2c", DESIGN, MANUAL, "p.1", k.Fact("fact", "proof:pin-map"), False)
PART = k.Record("supply", "i2c", DESIGN, BOOK, "row.1",
                k.Material(3, 10, k.Quote("CNY", 10, 30, 5, ((10, 8), (5, 11))),
                           (("D-B", "需重新核实脚序"),)))
RETAINED = k.Record("decision1", "i2c", DESIGN, MANUAL, "p.2",
                    k.Decision("retained", "保留防护", "室内单工况", "对外暴露时重评"), False)
REJECTED = k.Record("decision2", "i2c", replace(DESIGN, revision="r6"), MANUAL, "p.3",
                    k.Decision("rejected", "旧方案切断反馈", "拓扑保持", "补回反馈并复核"), False)
RECORDS = (FACT, PART, RETAINED, REJECTED)
GRANT = k.Access("test-user", DESIGN, (PART.fingerprint,), 12, 60)


def evidence(rows):
    return {r.fingerprint: k.Evidence(r.source, r.locator, 11, 70, False) for r in rows}


def query(records=RECORDS, **changes):
    options = dict(context=DESIGN, subjects=("i2c",), now=20, channel="local",
                   records=records, evidence=evidence(records), access=GRANT)
    return k.lookup(**(options | changes))


class KnowledgeTests(unittest.TestCase):
    def test_private_permissions_fail_closed_without_leaking_metadata(self):
        denied = query(records=(FACT, RETAINED, REJECTED))
        for authority, channel in [(None, "local"), (GRANT, "external"),
                                    (replace(GRANT, expires_at=20), "local"),
                                    (replace(GRANT, granted_at=21), "local"),
                                    (replace(GRANT, context=replace(DESIGN, scope="other")), "local"),
                                    (replace(GRANT, record_hashes=(FACT.fingerprint,)), "local")]:
            with self.subTest(authority=authority, channel=channel):
                self.assertEqual(query(access=authority, channel=channel),
                                 denied | dict(channel=channel))
        report = query()
        part = report["items"][1]
        self.assertEqual((part["stock"], part["stock_at"], part["status"]), (3, 10, "RECORDED"))
        self.assertEqual(part["quote"]["as_of"], 10)
        self.assertEqual(part["quote"]["minimum"], 5)
        self.assertEqual(part["quote"]["tiers"], ((5, 11), (10, 8)))
        self.assertEqual(part["substitutes"], (("D-B", "需重新核实脚序"),))

    def test_correct_scope_and_exact_record_revision(self):
        changed = replace(PART, value=replace(PART.value, stock=18))
        baseline = query()
        self.assertEqual(query(RECORDS + (changed,)), baseline)
        for field in ("project", "scope"):
            result = query(context=replace(DESIGN, **{field: "foreign"}))
            self.assertFalse(result["items"] or result["reminders"] or result["filtered"])
        result = query(subjects=("unrelated",))
        self.assertFalse(result["items"] or result["reminders"] or result["filtered"])

    def test_scenario_manufacturing_model_and_assembly_change(self):
        for field in ("revision", "scenario", "process", "model", "assembly"):
            with self.subTest(field=field):
                context = replace(DESIGN, **{field: "changed"})
                access = replace(GRANT, context=context)
                report = query(context=context, access=access)
                self.assertFalse(report["items"])
                self.assertEqual(len(report["filtered"]), 2)
                for item in report["filtered"]:
                    self.assertEqual((item["reason"], item["changed"]), ("inapplicable", (field,)))
                reminder = report["reminders"][1]
                self.assertEqual(reminder["context"], query()["context"])
                self.assertEqual(reminder["reason"], RETAINED.value.reason)
                self.assertEqual(reminder["reconsider_if"], RETAINED.value.reconsider_if)
                self.assertEqual((reminder["action"], reminder["changed"]), ("REEVALUATE", (field,)))

    def test_prior_decision_order_and_warning(self):
        report = query()
        self.assertEqual(query(RECORDS[::-1]), report)
        rejected, retained = report["reminders"]
        self.assertEqual(rejected["action"], "REEVALUATE")
        self.assertEqual(rejected["changed"], ("revision",))
        self.assertEqual(rejected["reason"], REJECTED.value.reason)
        self.assertEqual(rejected["reconsider_if"], REJECTED.value.reconsider_if)
        self.assertEqual(retained["action"], "RETAIN_REASON")
        self.assertEqual(retained["retain_if"], RETAINED.value.retain_if)
        self.assertEqual(retained["evidence"]["source"]["revision"], "m1")
        returned = query((replace(REJECTED, context=DESIGN),))
        self.assertEqual(returned["reminders"][0]["changed"], ())
        self.assertEqual(returned["reminders"][0]["action"], "REEVALUATE")

    def test_evidence_binding_expiry_and_withdrawal(self):
        valid = evidence(RECORDS)
        for changes, reason in [(dict(withdrawn=True), "withdrawn"),
                                (dict(expires_at=20), "out_of_date"),
                                (dict(reviewed_at=21), "out_of_date"),
                                (dict(locator="wrong"), "unverified"),
                                (dict(source=replace(MANUAL, revision="m2")), "unverified"),
                                (dict(source=replace(MANUAL, sha256="c" * 64)), "unverified")]:
            with self.subTest(changes=changes):
                new_proof = replace(valid[REJECTED.fingerprint], **changes)
                report = query(evidence=valid | {REJECTED.fingerprint: new_proof})
                self.assertEqual(len(report["reminders"]), 1)
                self.assertEqual(report["filtered"][0]["reason"], reason)
                self.assertNotIn(REJECTED.value.reason, repr(report))
        altered = replace(FACT, value=k.Fact("fact", "proof:modified"))
        report = query((altered,), evidence=valid)
        self.assertFalse(report["items"])
        self.assertEqual(report["filtered"][0]["reason"], "unverified")

    def test_quote_expires_missing_prices_are_unknown(self):
        report = query(now=30)
        self.assertIsNone(report["items"][1]["quote"])
        self.assertEqual(report["items"][1]["status"], "UNKNOWN")
        self.assertEqual(report["items"][1]["stock"], 3)
        for material in (replace(PART.value, quote=None), replace(PART.value, stock=None),
                         replace(PART.value, stock_at=21),
                         replace(PART.value, quote=replace(PART.value.quote, as_of=21))):
            record = replace(PART, value=material)
            report = query((record,), access=replace(GRANT, record_hashes=(record.fingerprint,)))
            self.assertEqual(report["items"][0]["status"], "UNKNOWN")
        report = query(evidence=evidence(RECORDS) |
                       {PART.fingerprint: replace(evidence(RECORDS)[PART.fingerprint], withdrawn=True)})
        self.assertEqual(len(report["items"]), 1)
        self.assertEqual(report["filtered"][0]["reason"], "withdrawn")
        self.assertNotIn("D-B", repr(report))

    def test_y02_pass_unknown_and_hard_cost_limit_via_r00(self):
        def estimate(report, hard_limit):
            facts = tuple(boundary.Fact("economic", key, value, "confirmed", "test",
                                        "test-user", ("normal",), "order", "before buying")
                          for key, value in (("quantity", 2), ("currency", "CNY"), ("hard_limit", hard_limit)))
            demand = (boundary.Demand("a", "D-A", 1), boundary.Demand("b", "D-A", 1))
            entry = report["items"][1]
            quote = entry["quote"]
            quotes = {"D-A": boundary.Quote(quote["currency"], str(quote["as_of"]),
                                           quote["minimum"], quote["tiers"])} if quote else {}
            return boundary.estimate(boundary.Boundary("demo", "r7", facts), "normal",
                                     demand, {"D-A": entry["stock"]}, quotes,
                                     boundary.Fees("CNY", "20", 0, 0, 0, 0))

        cost = estimate(query(), 60)
        self.assertEqual(cost["status"], "COMPARABLE")
        self.assertEqual(len(cost["items"]), 1)
        self.assertEqual(cost["items"][0]["required"], 4)
        self.assertEqual(cost["items"][0]["buy"], 5)
        self.assertEqual((cost["per_board_material"], cost["procurement"]), (22, 55))
        unknown = estimate(query(now=30), 60)
        self.assertIsNone(unknown["procurement"])
        self.assertEqual(unknown["status"], "UNKNOWN")
        self.assertEqual(estimate(query(), 54)["status"], "REJECT")

    def test_strict_inputs(self):
        with self.assertRaises(ValueError):
            replace(PART, private=False)
        with self.assertRaises(ValueError):
            replace(DESIGN, scope="")
        with self.assertRaises(ValueError):
            replace(PART.value.quote, expires_at=PART.value.quote.as_of)
        with self.assertRaises(ValueError):
            replace(PART.value.quote, tiers=((6, 5),))
        with self.assertRaises(ValueError):
            query(subjects=())
        with self.assertRaises(ValueError):
            query(channel="unregistered")
        with self.assertRaises(ValueError):
            query(access={"authenticated": True})
