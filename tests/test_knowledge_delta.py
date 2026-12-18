"""Q43-C04 使用真实 R03b 查询，只用公开合成资料。"""
from dataclasses import replace
import unittest
from unittest.mock import patch

from forgepcb import knowledge as k, knowledge_delta as kd
from forgepcb.project import canonical
from forgepcb.source_checks import Source


CONTEXT = k.Context("synth-board", "r4", "I/O", "normal", "proto", "IC-01-A", "FIT")
SOURCE = Source("公开样例手册", "a1", "a" * 64)
FACT = k.Record("pin-map", "interface", CONTEXT, SOURCE, "7:1 引脚表",
                k.Fact("fact", "公开: 脚位表 A"), False)
DECISION = k.Record("anchor", "interface", CONTEXT, SOURCE, "附录 B",
                    k.Decision("retained", "保留保护支路", "同工艺和装配", "料号或工艺变更时复查"), False)
PRIVATE_SOURCE = Source("受限库存标题-合成", "private-rev-x", "7" * 64)
PART = k.Record("restricted-key-01", "interface", CONTEXT, PRIVATE_SOURCE, "计价表内部#9",
                k.Material(300, 8, k.Quote("XTS", 8, 30, 5, ((5, 9938771),)),
                           (("IC-01-HIDDEN", "不可打印的合成条件"),)))


def view(records=(), *, context=CONTEXT, now=20, proofs=None):
    if proofs is None:
        proofs = {rec.fingerprint: k.Evidence(rec.source, rec.locator, 9, 80, False) for rec in records}
    return kd.LookupInput(context, now, records, proofs)


def grant(records, *, context=CONTEXT, principal="local-agent", start=0, end=65):
    return k.Access(principal, context, tuple(row.fingerprint for row in records), start, end)


def audit(before, current, *, budget=32_000, **options):
    return kd.read(before, current, ("interface",), budget_bytes=budget, **options)


def lookup(inputs, *, access=None, channel="local"):
    return k.lookup(inputs.context, ("interface",), now=inputs.now, channel=channel,
                    records=inputs.records, evidence=inputs.evidence, access=access)


class KnowledgeDeltaTests(unittest.TestCase):
    def test_actual_lookup_new_and_changed_current_evidence_only(self):
        update = replace(FACT, source=replace(SOURCE, revision="a2"), locator="8:2 新表",
                         value=k.Fact("fact", "公开: 脚位表 B"))
        added = replace(FACT, id="cap-note", locator="20:1", value=k.Fact("experience", "另查电容"))
        before, current = view((FACT,), now=17), view((update, added))
        frozen = (before.records, before.evidence.copy(), current.records, current.evidence.copy())
        with patch.object(k, "lookup", wraps=k.lookup) as actual:
            result = audit(before, current)
        self.assertEqual(actual.call_count, 3)
        self.assertEqual([row["action"] for row in result["rows"]], ["NEW_BASIS", "CHANGED_BASIS"])
        self.assertEqual(tuple(row["current"] for row in result["rows"]), lookup(current)["items"])
        change = result["rows"][1]
        self.assertEqual(change["reasons"], ("basis_changed",))
        self.assertNotIn(FACT.fingerprint, canonical(result))
        self.assertNotIn(FACT.value.ref, canonical(result))
        self.assertEqual(result, audit(before, current))
        self.assertEqual((before.records, before.evidence, current.records, current.evidence), frozen)

    def test_process_assembly_and_exact_model_suffix_do_not_inherit_old_basis(self):
        before = view((FACT, DECISION), now=16)
        for field, new_value in (("process", "mass"), ("assembly", "DNP"), ("model", "IC-01-B")):
            with self.subTest(field=field):
                new_context = replace(CONTEXT, **{field: new_value})
                fresh = replace(FACT, id="matching-sheet", context=new_context, locator="对应新料页",
                                value=k.Fact("fact", "当前适用资料"))
                current = view((FACT, DECISION, fresh), context=new_context)
                report = lookup(current)
                self.assertEqual(report["items"][0]["fingerprint"], fresh.fingerprint)
                result = audit(before, current)
                self.assertEqual(result["context_changes"], (field,))
                rows = {row["current"]["record_id"]: row for row in result["rows"]}
                self.assertEqual((rows[FACT.id]["action"], rows[FACT.id]["reasons"]),
                                 ("REEVALUATE", ("inapplicable",)))
                self.assertEqual(rows[FACT.id]["current"], report["filtered"][0])
                self.assertNotIn(FACT.value.ref, canonical(result))
                self.assertEqual(rows[DECISION.id]["current"], report["reminders"][0])
                self.assertEqual(rows[DECISION.id]["reasons"], ("historical_context",))
                self.assertEqual(rows[DECISION.id]["current"]["authority"], "advisory")
                self.assertEqual((rows[fresh.id]["action"], rows[fresh.id]["current"]),
                                 ("NEW_BASIS", report["items"][0]))

    def test_reevaluation_of_prior_rejection_and_evidence_changes(self):
        rejected = replace(DECISION, context=replace(CONTEXT, revision="r3"),
                           value=replace(DECISION.value, state="rejected"))
        first = audit(view(), view((rejected,)))["rows"][0]
        self.assertEqual(first["reasons"], ("historical_context", "historical_rejection"))
        self.assertEqual(first["current"]["reconsider_if"], rejected.value.reconsider_if)
        before = view((FACT,), now=18)
        revised = replace(before.evidence[FACT.fingerprint], reviewed_at=20)
        current = replace(view((FACT,)), evidence={FACT.fingerprint: revised})
        result = audit(before, current)["rows"][0]
        self.assertEqual((result["action"], result["reasons"]), ("CHANGED_BASIS", ("evidence_changed",)))
        self.assertEqual(result["current"], lookup(current)["items"][0])

    def test_knowledge_proof_exact_expiry_withdrawal_or_missing_refuses_old_payload(self):
        before = view((FACT,), now=19)
        proof = before.evidence[FACT.fingerprint]
        for entry, reason in ((replace(proof, expires_at=20), "out_of_date"),
                              (replace(proof, withdrawn=True), "withdrawn"),
                              (replace(proof, locator="wrong"), "unverified"),
                              (None, "unverified")):
            with self.subTest(reason=reason):
                prior = replace(before, evidence={FACT.fingerprint: replace(proof, expires_at=20)})
                current = view((FACT,), proofs={FACT.fingerprint: entry} if entry else {})
                result = audit(prior, current)
                self.assertEqual(result["rows"], (dict(action="REEVALUATE", reasons=(reason,),
                                                       current=lookup(current)["filtered"][0]),))
                self.assertNotIn(FACT.value.ref, canonical(result))
                self.assertEqual(audit(current, current)["rows"], ())

    def test_private_material_quote_expiry_and_replacement_need_current_grant(self):
        before = view((PART,), now=29)
        current = view((PART,), now=30)
        permission = grant((PART,))
        self.assertEqual(lookup(before, access=permission)["items"][0]["quote"]["tiers"], ((5, 9938771),))
        row, = audit(before, current, current_access=permission)["rows"]
        self.assertEqual(row["reasons"], ("quote_out_of_date",))
        self.assertEqual(row["current"], lookup(current, access=permission)["items"][0])
        self.assertIsNone(row["current"]["quote"])
        self.assertNotIn("9938771", canonical(row))
        new_quote = replace(PART.value.quote, as_of=30, expires_at=55, tiers=((5, 783),))
        updated = replace(PART, source=replace(PRIVATE_SOURCE, revision="private-current"),
                          value=replace(PART.value, quote=new_quote))
        replacement = view((updated,), now=30)
        new_only = audit(before, replacement, current_access=grant((updated,)), previous_access=permission)
        row, = new_only["rows"]
        self.assertEqual(row["action"], "NEW_BASIS")
        self.assertEqual(row["current"]["quote"]["tiers"], ((5, 783),))
        self.assertNotIn(PART.fingerprint, canonical(new_only))
        self.assertNotIn("9938771", canonical(new_only))
        # 授权仍列旧摘要时，只有独立当前证据也确认旧依据，才允许比较。
        evidenced = replace(replacement, evidence=replacement.evidence | before.evidence)
        both = audit(before, evidenced, current_access=grant((PART, updated), start=30),
                     previous_access=permission)
        self.assertEqual(both["rows"][0]["action"], "CHANGED_BASIS")
        self.assertEqual(both["rows"][0]["current"], row["current"])
        self.assertEqual(audit(view(now=29), replacement, current_access=grant((updated,)),
                               previous_access=permission), new_only)

    def test_privacy_revocation_scope_and_hidden_count_have_same_observable_result(self):
        private_history = replace(PART, id="hidden decision ID", value=k.Decision(
            "rejected", "私有标题与理由", "隐藏保留条件", "隐藏重评条件"))
        hidden_collisions = tuple(replace(PART, id=FACT.id, locator=f"隐藏第 {i} 行") for i in range(45))
        public_new = replace(FACT, value=k.Fact("fact", "可见当前依据"))
        baseline_before = view((FACT,), now=19)
        baseline_current = view((public_new,))
        current_public_only = grant((public_new,))
        old_access = grant((PART, private_history, *hidden_collisions))
        full_before = view((FACT, PART, private_history, *hidden_collisions), now=19)
        variations = (None, current_public_only, replace(old_access, expires_at=20),
                      replace(old_access, granted_at=21),
                      replace(old_access, context=replace(CONTEXT, model="IC-01-B")))
        for channel in ("local", "external"):
            for permission in (*variations, *((old_access,) if channel == "external" else ())):
                for budget in (0, 300, 32_000):
                    with self.subTest(channel=channel, permission=permission, budget=budget):
                        expected = audit(baseline_before, baseline_current, budget=budget, channel=channel)
                        for current in (baseline_current, view((public_new, PART, *hidden_collisions))):
                            result = audit(full_before, current, budget=budget, channel=channel,
                                           current_access=permission, previous_access=old_access)
                            self.assertEqual(canonical(result), canonical(expected))
        self.assertNotIn(PRIVATE_SOURCE.reference, repr(full_before))

    def test_inactive_current_proof_erases_private_membership_even_with_grant(self):
        old = replace(FACT, id="shared-basis", private=True, source=PRIVATE_SOURCE,
                      locator="私料原行", value=k.Fact("fact", "旧私有正文"))
        public = replace(FACT, id=old.id, value=k.Fact("fact", "当前公开资料"))
        other = replace(PART, id="另一旧报价")
        historical = view((old, other), now=19)
        current = view((public, old, other))
        permission = grant((old, other))
        old_proof = current.evidence[old.fingerprint]
        good_only = replace(current, records=(public,))
        confirmed, = audit(historical, good_only, current_access=permission)["rows"]
        self.assertEqual(confirmed["action"], "CHANGED_BASIS")
        self.assertNotIn(old.fingerprint, canonical(confirmed))
        for name, ineffective in (
                ("withdrawn", replace(old_proof, withdrawn=True)),
                ("expires-now", replace(old_proof, expires_at=20)),
                ("absent", None),
                ("future-review", replace(old_proof, reviewed_at=21)),
                ("wrong-source", replace(old_proof, source=SOURCE)),
                ("wrong-locator", replace(old_proof, locator="错绑定位"))):
            with self.subTest(proof_state=name):
                ledger = {public.fingerprint: current.evidence[public.fingerprint]}
                if ineffective is not None:
                    ledger[old.fingerprint] = ineffective
                    ledger[other.fingerprint] = replace(ineffective, locator="未绑定报价来源")
                expected = audit(view(now=19), replace(current, records=(public,), evidence=ledger),
                                 current_access=permission, previous_access=permission)
                row, = expected["rows"]
                self.assertEqual(row["action"], "NEW_BASIS")
                for prior in (view(now=19), historical):
                    for snapshot in ((public,), (old, public, other), (other, public, old)):
                        refreshed = replace(current, records=snapshot, evidence=ledger)
                        # 整份响应、由可见行决定的预算和此前的私用资格均不可被暗示。
                        for budget in (0, 100, 32_000):
                            clean = audit(view(now=19), replace(good_only, evidence=ledger), budget=budget,
                                          current_access=permission, previous_access=permission)
                            got = audit(prior, refreshed, budget=budget,
                                        current_access=permission, previous_access=permission)
                            self.assertEqual(canonical(got), canonical(clean))
                for hidden in (old.fingerprint, PRIVATE_SOURCE.reference, old.locator, old.value.ref,
                               other.id, str(other.value.quote.tiers[0][1])):
                    self.assertNotIn(hidden, canonical(expected))

    def test_current_valid_private_proof_preserves_inapplicability_not_old_payload(self):
        context = replace(CONTEXT, process="new-process")
        prior = view((PART,), now=19)
        current = view((PART,), context=context)
        old_access = grant((PART,))
        new_access = grant((PART,), context=context, start=20)
        result = audit(prior, current, current_access=new_access, previous_access=old_access)
        row, = result["rows"]
        self.assertEqual(row["action"], "REEVALUATE")
        self.assertEqual(row["reasons"], ("inapplicable",))
        self.assertEqual(row["current"], lookup(current, access=new_access)["filtered"][0])
        self.assertEqual(row["current"]["changed"], ("process",))
        self.assertNotIn("9938771", canonical(row))
        self.assertNotIn("stock", row["current"])
        self.assertEqual(audit(prior, replace(current, evidence={}), current_access=new_access,
                               previous_access=old_access)["rows"], ())

    def test_historical_missing_private_proof_does_not_create_prior_match(self):
        prior = view((PART,), now=19, proofs={})
        current = view((PART,))
        permission = grant((PART,))
        expected = audit(view(now=19), current, current_access=permission)
        self.assertEqual(expected["rows"][0]["action"], "NEW_BASIS")
        self.assertEqual(audit(prior, current, current_access=permission), expected)

    def test_unaddressable_private_record_cannot_change_output_or_error(self):
        # 这些字段通过 R03b 字符串形状检查，但不是可规范编码的源记录。
        hidden = replace(PART, id="unaddressable-private-key\ud800")
        baseline_before = view((FACT,), now=19)
        baseline_current = view((FACT,))
        old = replace(baseline_before, records=(hidden, FACT))
        current = replace(baseline_current, records=(FACT, hidden))
        # 无关的活跃私料授权也不能使坏私料触发另一条异常路径。
        other = grant((PART,))
        self.assertEqual(audit(old, current, current_access=other), audit(baseline_before, baseline_current))

    def test_historical_cross_context_requires_current_and_same_principal_permission(self):
        private = replace(DECISION, private=True)
        new_context = replace(CONTEXT, assembly="DNP")
        before, current = view((private,), now=15), view((private,), context=new_context)
        old = grant((private,))
        new = grant((private,), context=new_context, start=19)
        self.assertEqual(audit(before, current, previous_access=old)["rows"], ())
        both = audit(before, current, current_access=new, previous_access=old)
        row, = both["rows"]
        self.assertEqual(row["reasons"], ("historical_context",))
        self.assertEqual(row["current"], lookup(current, access=new)["reminders"][0])
        no_comparison = audit(view(now=15), current, current_access=new)
        self.assertEqual(audit(before, current, current_access=new,
                               previous_access=replace(old, principal="other")), no_comparison)

    def test_reordered_no_change_duplicate_and_unrelated_rows(self):
        elsewhere = replace(FACT, context=replace(CONTEXT, scope="elsewhere"))
        unused = replace(FACT, subject="other")
        before = view((FACT, DECISION, elsewhere), now=19)
        current = view((unused, FACT, DECISION, FACT, elsewhere, PART))
        expected = dict(status="COMPLETE", rows=(), context_changes=())
        self.assertEqual(audit(before, current, budget=0), expected)
        self.assertEqual(audit(replace(before, records=before.records[::-1]),
                               replace(current, records=current.records[::-1]), budget=0), expected)

    def test_ambiguous_visible_record_id_is_not_a_replacement_assertion(self):
        fact_2 = replace(FACT, source=replace(SOURCE, revision="a2"))
        fact_3 = replace(FACT, source=replace(SOURCE, revision="a3"))
        current = view((fact_3,), now=20)
        for rows in ((FACT, fact_2), (fact_2, FACT)):
            result, = audit(view(rows, now=19), current)["rows"]
            self.assertEqual((result["action"], result["current"]),
                             ("NEW_BASIS", lookup(current)["items"][0]))

    def test_exact_utf8_budget_keeps_reevaluation_ahead_of_basis_without_partial_rows(self):
        later = replace(FACT, id="a-first-sorting", value=k.Fact("fact", "肯定不能切一半"))
        old_proof = k.Evidence(SOURCE, FACT.locator, 10, 20, False)
        before = view((FACT,), now=19, proofs={FACT.fingerprint: old_proof})
        current = view((later, FACT), proofs={FACT.fingerprint: old_proof,
                                             later.fingerprint: replace(old_proof, expires_at=21)})
        full = audit(before, current)
        first, second = full["rows"]
        first_size = len(canonical(first).encode("utf-8"))
        total = first_size + len(canonical(second).encode("utf-8"))
        self.assertEqual(first["action"], "REEVALUATE")
        self.assertEqual(second["action"], "NEW_BASIS")
        self.assertEqual(audit(before, current, budget=first_size - 1), full | dict(status="TRUNCATED", rows=()))
        self.assertEqual(audit(before, current, budget=first_size), full | dict(status="TRUNCATED", rows=(first,)))
        self.assertEqual(audit(before, current, budget=total), full)
        self.assertEqual(audit(before, replace(current, records=current.records[::-1]), budget=total), full)

    def test_validation_does_not_echo_hidden_data(self):
        before = view((PART,), now=19)
        for kwargs in (dict(budget=True), dict(budget=-1), dict(current_access={"key": PART.id}),
                       dict(previous_access={"key": PART.id}), dict(channel=PART.id)):
            with self.assertRaises(ValueError) as exc:
                audit(before, view((PART,)), **kwargs)
            self.assertNotIn(PART.id, str(exc.exception))
        for context in (replace(CONTEXT, project="foreign"), replace(CONTEXT, scope="foreign")):
            with self.assertRaises(ValueError):
                audit(before, view((PART,), context=context))
        with self.assertRaises(ValueError):
            audit(before, view((PART,), now=18))
        with self.assertRaises(ValueError):
            audit(lookup(before), view())


if __name__ == "__main__":
    unittest.main()
