"""Q46-C01：公开合成原件、真实 R10c 预检/复核及实际 R04a 机械签收。"""
from dataclasses import asdict, replace
import unittest
from unittest.mock import patch

from forgepcb import context_budget as budget, context_calls, events, review_gaps as gaps
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding
from forgepcb.source_checks import Source


SNAP = events.Snapshot("synthetic board", "v4", "native", (events.Fact("rail", "engineering observation", ()),))
BINDING = events.Binding(SNAP, "mechanical-width", "stability", "bench:v3", ("rail",), 2)
SCOPE = budget.Scope.for_binding(BINDING)
DESIGN = budget.Target("design", "local_model", "organizer", "proposer-adapter", "v2")
DOC = budget.Target("document_review", "local_model", "blind-document", "doc-adapter", "v1")
NATIVE = budget.Target("native_review", "local_model", "blind-native", "native-adapter", "v3")
DOC_SRC = Source("private-test-doc-key", "私有文档版本", "1" * 64)
NATIVE_SRC = Source("private-test-native-key", "私有原生版本", "2" * 64)
RAW = "这是一段不应外发的原件原文和路径 /private/test-sentinel"
DOC_LINEAGE = ("provider-private-document",)
NATIVE_LINEAGE = ("provider-private-native",)
SEMANTIC = digest("measured-common-reading")


def accepted(target, source, *, assertion=SEMANTIC, retained="", scope=SCOPE):
    kind = "document" if target.role == DOC.role else "native"
    identifier = "private-fact-id:" + kind
    fragment = budget.Fragment(identifier, scope, ("rail",), kind, "private", source,
                               "private-source-locator:" + kind, RAW + kind,
                               current=True, coverage="complete")
    request = budget.Request(scope, target, fragment.objects, (identifier,), (identifier,), True, 3)
    grant = budget.Grant(scope, target, fragment.objects, (identifier,), ("private",),
                         max_bytes=8_000, max_cost_micros=3, max_input_tokens=700)
    projected = budget.assess(request, grant, (fragment,), token_count=lambda *_: 120)
    assert projected.admitted, projected.reason
    return gaps.ReviewInput(projected, budget.Review(projected.input_hash, target.actor, target.engine, target.version,
                                                     assertion, retained or "private-evidence-ref:" + kind))


def make_pair():
    return accepted(DOC, DOC_SRC), accepted(NATIVE, NATIVE_SRC)


def permission(*proofs, recipient=DESIGN, compare=False, checkpoint=None, binding=BINDING, lineages=None):
    # 合成可信控制端另存原件链，不从实际回执取派生链。
    chains = {DOC.role: DOC_LINEAGE, NATIVE.role: NATIVE_LINEAGE} if lineages is None else lineages
    approved = tuple(gaps.SideAccess(proof.assessment.target, proof.assessment.input_hash,
                                     chains.get(proof.assessment.target.role)) for proof in proofs)
    return gaps.Access(binding, recipient, approved, compare, checkpoint)


def measured(verdict="PASS", *, gap="", binding=BINDING, log=None):
    if log is None:
        log = events.EventLog(binding.snapshot)
    finding = Finding("fixed mechanical check", ("rail",), "stable", "negative clearance", "blocking")
    receipt = CheckResult(binding.snapshot.revision, binding.check_id, binding.scope,
                          "COMPLETED", verdict, ("private-mechanical-evidence",),
                          (finding,) if verdict == "FAIL" else (), gap=gap, input_hash=binding.dependency_digest)
    result = log.receive(binding, binding, receipt, applicable=True, cancelled=False)
    assert result.state == "CURRENT"
    return gaps.MechanicalInput(log, result)


def read(permit, *, document=None, native=None, mechanical=None, scope=SCOPE, recipient=DESIGN, proposer=DESIGN):
    return gaps.read(scope, recipient=recipient, access=permit, proposer=proposer,
                     document=document, native=native, mechanical=mechanical)


def reasons(report):
    return tuple(item.reason for item in report.gaps)


class ReviewGapsTests(unittest.TestCase):
    def assert_public(self, report, *extra):
        wire = canonical(asdict(report))
        for hidden in (RAW, "private-", "input_hash", "objects", "omitted", "severity_totals", "elapsed", "locator",
                       "evidence_ref", "mechanical_width", DOC.actor, NATIVE.engine, SEMANTIC, SCOPE.fingerprint,
                       *DOC_LINEAGE, *NATIVE_LINEAGE, *extra):
            self.assertNotIn(hidden, wire)

    def test_real_independent_agreement_and_mechanical_pass_is_no_visible_gap_not_a_permit(self):
        doc, native = make_pair()
        proof = measured()
        permit = permission(doc, native, compare=True, checkpoint=proof.log.checkpoint)
        actual_upstream = budget.reconcile(SCOPE, proposer=DESIGN, document=(doc.assessment, doc.review),
                                           native=(native.assessment, native.review), mechanical=proof.decision)
        self.assertEqual((actual_upstream["review"], actual_upstream["verdict"]), ("agree", "PASS"))
        with patch.object(budget, "reconcile", wraps=budget.reconcile) as actual, \
                patch.object(context_calls, "dispatch", side_effect=AssertionError("never dispatch")), \
                patch.object(context_calls, "blind_review", side_effect=AssertionError("no model or ledger")):
            presentation = read(permit, document=doc, native=native, mechanical=proof)
        self.assertEqual(presentation, gaps.Report("NO_VISIBLE_GAP"))
        self.assertEqual(actual.call_count, 3)  # 两侧单独归属，第三次才在获许时联合核对。
        self.assertIs(actual.call_args.kwargs["mechanical"], proof.decision)
        self.assert_public(presentation, doc.assessment.input_hash, native.assessment.input_hash)
        self.assertEqual(set(asdict(presentation)), {"state", "gaps"})

    def test_same_bytes_repack_and_distinct_hashes_with_shared_derivation_report_source_only(self):
        doc, normal = make_pair()
        rebased = accepted(NATIVE, replace(DOC_SRC, reference="private-repacked-filename", revision="repack"))
        reported = read(permission(doc, rebased, compare=True), document=doc, native=rebased)
        self.assertEqual(reasons(reported), ("shared_original",))
        self.assertEqual(reported.gaps[0].category, "independence")
        self.assert_public(reported, DOC_SRC.sha256, rebased.assessment.input_hash)
        shared_history = {DOC.role: DOC_LINEAGE, NATIVE.role: (*NATIVE_LINEAGE, *DOC_LINEAGE)}
        result = read(permission(doc, normal, compare=True, lineages=shared_history), document=doc, native=normal)
        self.assertEqual(reasons(result), ("shared_lineage",))
        self.assert_public(result, DOC_SRC.sha256, NATIVE_SRC.sha256)

    def test_independent_conflict_is_a_request_to_recheck_not_vote_or_reuse(self):
        doc, primary = make_pair()
        native = replace(primary, review=replace(primary.review, assertion_digest=digest("different native reading")))
        permit = permission(doc, native, compare=True)
        actual = budget.reconcile(SCOPE, proposer=DESIGN, document=(doc.assessment, doc.review),
                                  native=(native.assessment, native.review))
        self.assertEqual((actual["review"], actual["verdict"]), ("conflict", "UNKNOWN"))
        report = read(permit, document=doc, native=native)
        self.assertEqual(report, gaps.Report("GAPS", (gaps.Gap("comparison", "independent_readings_conflict",
                                                                "recheck_document_and_native_separately"),)))
        self.assert_public(report, native.review.assertion_digest)
        without_lineage = permission(doc, native, compare=True, lineages={DOC.role: DOC_LINEAGE})
        self.assertEqual(reasons(read(without_lineage, document=doc, native=native)), ("lineage_unverified",))
        isolated = permission(doc, native, compare=False)
        self.assertEqual(read(isolated, document=doc, native=native), read(isolated, document=doc, native=primary))

    def test_shared_reviewer_or_receipt_identifies_categories_without_handles(self):
        doc, native = make_pair()
        same_actor = accepted(replace(NATIVE, actor=DOC.actor), NATIVE_SRC,
                              retained=doc.review.evidence_ref)
        for suspect, expected in ((same_actor, ("shared_reviewer", "shared_receipt")),
                                  (replace(native, review=replace(native.review, evidence_ref=doc.review.evidence_ref)),
                                   ("shared_receipt",))):
            report = read(permission(doc, suspect, compare=True), document=doc, native=suspect)
            self.assertEqual(reasons(report), expected)
            self.assert_public(report, doc.review.evidence_ref)

    def test_current_mechanical_counterexample_keeps_priority_with_agreement_conflict_or_absence(self):
        doc, native = make_pair()
        fail = measured("FAIL", gap="作用域外仍有私有缺口")
        permit = permission(doc, native, compare=True, checkpoint=fail.log.checkpoint)
        variants = (native, None, replace(native, review=replace(native.review, assertion_digest=digest("conflicting"))))
        expected = ((), ("bound_review_unavailable",), ("independent_readings_conflict",))
        for versioning, tails in zip(variants, expected, strict=True):
            with self.subTest(other_report=versioning is not None):
                with patch.object(budget, "reconcile", wraps=budget.reconcile) as upstream:
                    report = read(permit, document=doc, native=versioning, mechanical=fail)
                self.assertIs(upstream.call_args.kwargs["mechanical"], fail.decision)
                self.assertEqual(reasons(report), ("mechanical_counterevidence", *tails))
                self.assert_public(report, "作用域外仍有私有缺口")
        mechanical_only = permission(checkpoint=fail.log.checkpoint)
        self.assertEqual(reasons(read(mechanical_only, mechanical=fail)), ("mechanical_counterevidence",))
        self.assertEqual(read(mechanical_only, mechanical=fail, document=doc, native=native),
                         read(mechanical_only, mechanical=fail))

    def test_missing_new_input_or_invalid_payload_is_a_single_safe_slot_gap(self):
        doc, native = make_pair()
        permit = permission(doc, native, compare=True)
        reference = read(permit, document=doc)
        self.assertEqual(reference.gaps, (gaps.Gap(NATIVE.role, "bound_review_unavailable", "obtain_current_bound_review"),))
        for changed in (accepted(NATIVE, replace(NATIVE_SRC, sha256="3" * 64)),
                        replace(native, assessment=replace(native.assessment, payload="private-unparseable-payload")),
                        replace(native, review=replace(native.review, input_hash=digest("another input"))),
                        replace(native, assessment=replace(native.assessment, admitted=False))):
            self.assertEqual(read(permit, document=doc, native=changed), reference)
        self.assert_public(reference, native.assessment.input_hash)

    def test_failed_combined_analysis_cannot_mask_verified_mechanical_refutation(self):
        doc, native = make_pair()
        proof = measured("FAIL")
        permit = permission(doc, native, compare=True, checkpoint=proof.log.checkpoint)
        original = budget.reconcile

        def failed_joint(scope, *, proposer, document, native, mechanical):
            if document is not None and native is not None:
                raise ValueError(RAW)
            return original(scope, proposer=proposer, document=document, native=native, mechanical=mechanical)

        with patch.object(budget, "reconcile", side_effect=failed_joint):
            result = read(permit, document=doc, native=native, mechanical=proof)
        self.assertEqual(reasons(result), ("mechanical_counterevidence", "comparison_unavailable"))
        self.assert_public(result)

    def test_hidden_native_and_mechanical_changes_never_enter_own_side_diagnostics(self):
        doc, native = make_pair()
        permit = permission(doc, recipient=DOC)
        a = read(permit, recipient=DOC, document=doc)
        strange = replace(native, assessment=replace(native.assessment, payload="malformed-hidden-private-ref"))
        hidden_raw_error = object()
        fail = measured("FAIL")
        for proof in (native, strange, None, hidden_raw_error):
            with patch.object(budget, "reconcile", wraps=budget.reconcile) as actual:
                output = read(permit, recipient=DOC, document=doc, native=proof, mechanical=fail)
            self.assertEqual(output, a)
            actual.assert_called_once()
            self.assertIsNone(actual.call_args.kwargs["native"])
            self.assertIsNone(actual.call_args.kwargs["mechanical"])
        with self.assertRaises(ValueError):
            permission(doc, native, recipient=DOC, compare=True)
        with self.assertRaises(ValueError):
            permission(doc, recipient=DOC, checkpoint=fail.log.checkpoint)
        self.assert_public(a)

    def test_current_revocation_wrong_recipient_and_same_snapshot_new_task_do_not_touch_upstream(self):
        doc, native = make_pair()
        first = permission(doc, native, compare=True)
        next_scope = budget.Scope.for_binding(replace(BINDING, generation=3))
        with patch.object(budget, "reconcile", side_effect=AssertionError("not authorised to inspect")):
            shown = read(None, document=doc, native=native)
            self.assertEqual(shown, read(first, recipient=DOC, document=doc, native=native))
            self.assertEqual(shown, read(first, scope=next_scope, document=doc, native=native))
            self.assertEqual(shown, read(permission(), document=doc, native=native))
        self.assertEqual(shown.state, "UNAVAILABLE")
        self.assert_public(shown)
        reduced = permission(doc)
        self.assertEqual(read(reduced, document=doc, native=native), read(reduced, document=doc))

    def test_unverified_wrong_generation_or_recreated_mechanical_receipt_does_not_qualify(self):
        actual = measured("FAIL")
        permit = permission(checkpoint=actual.log.checkpoint)
        unavailable = read(permit)
        self.assertEqual(reasons(unavailable), ("mechanical_evidence_unavailable",))
        self.assertEqual(read(permit, mechanical=replace(actual, decision=replace(actual.decision))), unavailable)
        replayed = events.EventLog.loads(actual.log.dumps(), expected=actual.log.checkpoint)
        self.assertEqual(read(permit, mechanical=replace(actual, log=replayed)), unavailable)
        new = replace(BINDING, generation=3)
        new_scope = budget.Scope.for_binding(new)
        self.assertEqual(read(permission(checkpoint=actual.log.checkpoint, binding=new), mechanical=actual,
                              scope=new_scope), unavailable)
        wrong = permission(checkpoint="f" * 64)
        self.assertEqual(read(wrong, mechanical=actual), unavailable)
        self.assert_public(unavailable)

    def test_upstream_error_never_echoes_private_input_or_produces_agreement(self):
        doc, _ = make_pair()
        permit = permission(doc)
        with patch.object(budget, "reconcile", side_effect=ValueError(RAW + DOC_SRC.reference + DOC_SRC.sha256)):
            refusal = read(permit, document=doc)
        self.assertEqual(refusal, read(permit))
        self.assert_public(refusal, DOC_SRC.sha256)


if __name__ == "__main__":
    unittest.main()
