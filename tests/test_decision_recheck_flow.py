"""Q83-C02: a current disputed premise requests review; it never chooses or unlocks."""
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import adapters, context_budget, decision_basis_delta as reevaluate
from forgepcb import decision_revisit, events, evidence_dispute_focus as focus
from forgepcb import fact_disagreement, fragment_delivery, knowledge, original_index, pin_review_delta, resource_recheck
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source

from test_decision_basis_delta import CONTEXT, PAD20, PRIOR, READER, TIME, compatible
from test_resource_conflicts import authentic_locks, inputs
from test_resource_recheck import bundle


A, B, OTHER = "candidate-a", "candidate-b", "candidate-not-linked"
CLEARANCE, WIDTH = "clearance-premise", "trace-width-premise"
SLOTS = {
    CLEARANCE: ("local connector contour evidence", "clearance-limit"),
    WIDTH: ("separate trace evidence", "trace-limit"),
}
PARSER = context_budget.Target("parser", "local_parser", "fixture parser", "deterministic local",
                               "public-test-v1")
QUESTION = "VERIFY_DISPUTED_PREMISE"
GAP = "OBTAIN_CURRENT_COMPARABLE_EVIDENCE"


@dataclass(frozen=True)
class Entry:
    record: knowledge.Record
    evidence: knowledge.Evidence
    permit: fact_disagreement.Permit
    artifact: adapters.Artifact


@dataclass(frozen=True)
class CandidateInput:
    identity: reevaluate.Candidate
    library: pin_review_delta.LibraryVersion
    access: reevaluate.ResourceAccess
    past: reevaluate.History
    basis: reevaluate.HistoricalBasis
    history_access: knowledge.Access

    @property
    def fixed_ref(self):
        return digest(["independent current candidate register", asdict(self.identity),
                       asdict(self.access.context), self.access.lock_sha256, self.access.library_sha256])


class Fixture:
    def __init__(self):
        self.spec, _ = inputs()
        self.locks = authentic_locks(self.spec)
        self.old = bundle(PRIOR.revision, scope=PRIOR.scope)
        self.registry = {
            A: self.candidate(A, bundle(CONTEXT.revision, scope=CONTEXT.scope)),
            B: self.candidate(B, compatible()),
        }
        self.snapshot = events.Snapshot(CONTEXT.project, CONTEXT.revision, "logical", (
            events.Fact(CLEARANCE, "independent clearance question", ()),
            events.Fact(WIDTH, "independent trace question", ()),
            events.Fact(A, self.registry[A].fixed_ref, (CLEARANCE,)),
            events.Fact(B, self.registry[B].fixed_ref, (WIDTH,)),
            events.Fact(OTHER, self.registry[A].fixed_ref, ()),  # Same value is not a declared dependency.
        ))
        self.binding = events.Binding(self.snapshot, "review current two-candidate set", CONTEXT.scope,
                                      "read-only selector v1", (A, B, OTHER, CLEARANCE, WIDTH), 2)
        self.scope = context_budget.Scope.for_binding(self.binding)
        self.options = (OTHER, B, A)

    def candidate(self, uid, library):
        identity = reevaluate.Candidate(uid, "independently registered-" + uid)

        def access(context, selected):
            return reevaluate.ResourceAccess(identity, context, READER, 30, 60,
                resource_recheck.lock_digest(self.spec, self.locks),
                resource_recheck.library_digest(selected))

        subject = "same fixture choice subject"
        record = knowledge.Record(uid + "-private-old-choice", subject, PRIOR,
            Source("separate trusted archive-" + uid, "saved-old", sha256(uid.encode()).hexdigest()),
            "unreturned archive location (" + uid + ")", knowledge.Decision(
                "rejected", "old conflict description not parsed", "retained action", "revisit if process changes"), True)
        pinned = decision_revisit.RecordAt(record.fingerprint, record)
        prior_proof = knowledge.Evidence(record.source, record.locator, 30, 60, False)
        basis = reevaluate.HistoricalBasis(access(PRIOR, self.old), subject, record.fingerprint, PAD20)
        permit = knowledge.Access(READER, CONTEXT, (record.fingerprint,), 30, 60)
        return CandidateInput(identity, library, access(CONTEXT, library),
                              reevaluate.History(pinned, prior_proof, self.old), basis, permit)

    def make(self, premise, alias, value, unit, *, lineage, private=False):
        subject, fact = SLOTS[premise]
        raw = ("separately registered " + alias + "\n" + canonical(
            {"fact": fact, "value": value, "unit": unit}) + "\n").encode("utf-8")
        location = "synthetic-source-label#" + premise + "/" + alias
        artifact = adapters.Artifact(location, raw, "utf-8")
        binding = original_index.OriginalBinding(CONTEXT.project, CONTEXT.revision, "manual-" + alias,
                                                 sha256(raw).hexdigest())
        grant = original_index.OriginalGrant(binding, 2, 2, 1, 600, True)
        excerpt = original_index.locate_original(artifact, binding=binding, first_line=2, last_line=2,
                                                 authorization=grant, include_bytes=False)
        if excerpt.location is None or excerpt.content is not None:
            raise AssertionError("needs a genuine exact line from the separately held original")
        src = Source("source-" + alias, "declared-current", binding.sha256)
        record = knowledge.Record("catalog-private-label-" + alias, subject, CONTEXT, src, location + ":2",
                                  knowledge.Fact("measurement", "normalized length " + premise), private)
        proof = knowledge.Evidence(src, record.locator, 30, 70, False)
        fact_id = "fig-" + alias
        classification = "private" if private else "public"
        outbound = context_budget.Grant(self.scope, PARSER, (premise,), (fact_id,), (classification,), 5000, 0)
        authorization = fragment_delivery.CurrentPermission(excerpt.location, grant, outbound, fact_id,
                                                            (premise,), "document", classification, "utf-8")
        provenance = fact_disagreement.Provenance(src, lineage)
        return Entry(record, proof, fact_disagreement.Permit(alias, record.fingerprint, private,
                                                               provenance, authorization), artifact)

    def inspect(self, premise, sources):
        subject, fact = SLOTS[premise]
        query = fact_disagreement.Query(CONTEXT, READER, subject, fact, "length", premise, self.scope, PARSER, TIME)
        prior_keys = tuple(e.permit.record_sha256 for e in sources if e.permit.private)
        # Keep the catalogue authorization unchanged in the revoked-evidence
        # arm. Actual lookup must enforce the independent current evidence.
        knowledge_access = knowledge.Access(READER, CONTEXT, prior_keys, 30, 60) if prior_keys else None
        access = fact_disagreement.Access(query, tuple(e.permit for e in sources), knowledge_access)
        frame = focus.Current(self.binding, focus.Premise(premise, CONTEXT, subject, fact, "length"),
                              self.options, access)
        return focus.read(query, current=lambda _: frame,
                          records={e.permit.record_sha256: e.record for e in sources},
                          evidence={e.permit.record_sha256: e.evidence for e in sources},
                          artifacts={e.permit.fragment.location.binding: e.artifact for e in sources})

    def check_candidate(self, key):
        candidate = self.registry[key]
        # Join an opaque option through the separately pinned exact current
        # graph and registry. An advisory report cannot supply lock inputs.
        if self.snapshot.index()[key].value_ref != candidate.fixed_ref:
            raise AssertionError("no authoritative candidate correspondence")
        return reevaluate.review(candidate.identity, context=CONTEXT, principal=READER, now=TIME,
                                 spec=self.spec, locks=self.locks, current=candidate.library,
                                 current_access=candidate.access, budget=24, history=candidate.past,
                                 historical_basis=candidate.basis, history_access=candidate.history_access)

    def reviews_for(self, report):
        # Test-local orchestration only: call the real recheck for report
        # targets, not a production dispatcher or a new gate/acceptance API.
        return {key: self.check_candidate(key) for key in report.affected_options}

    def fingerprint(self):
        return deepcopy((self.spec, self.locks, self.old, self.registry, self.binding))


class DecisionRecheckFlowTests(unittest.TestCase):
    def assert_hard_conflict(self, report):
        self.assertEqual(report, reevaluate.Report(reevaluate.Current("CONFLICT_CONFIRMED", (PAD20,)),
                                                  "PRIOR_CONTENTION_PERSISTS"))

    def test_same_conclusion_independent_sources_vs_same_origin_restatement(self):
        w = Fixture()
        a = w.make(CLEARANCE, "drawing-a", "1", "mil", lineage=("root-drawing",))
        b = w.make(CLEARANCE, "measure-b", "0.0254", "mm", lineage=("root-measurement",))
        same_origin = replace(b, permit=replace(b.permit, provenance=replace(
            b.permit.provenance, lineage=("root-drawing", "normalization-copy"))))
        actual = w.fingerprint()
        with patch.object(reevaluate, "review", wraps=reevaluate.review) as local:
            independent = w.inspect(CLEARANCE, (a, b))
            restated = w.inspect(CLEARANCE, (a, same_origin))
            self.assertEqual(w.reviews_for(independent), {})
            self.assertEqual(w.reviews_for(restated), {})
            local.assert_not_called()
        self.assertEqual(independent, focus.Report("CONSISTENT", CLEARANCE))
        self.assertEqual(restated, focus.Report("UNKNOWN", CLEARANCE, question="VERIFY_INDEPENDENT_ORIGINS"))
        # Neither agreement nor lack of independent proof releases the hard lock.
        self.assert_hard_conflict(w.check_candidate(A))
        self.assertEqual(w.fingerprint(), actual)

    def test_same_source_majority_does_not_settle_an_independent_contradiction(self):
        w = Fixture()
        left = w.make(CLEARANCE, "original-a", "1", "mil", lineage=("a-unique-root",))
        right = w.make(CLEARANCE, "original-b", "0.0508", "mm", lineage=("b-unique-root",))
        copies = tuple(w.make(CLEARANCE, name, "0.0254", "mm", lineage=("a-unique-root", name))
                       for name in ("typed-copy", "scanned-copy", "translation-copy"))
        baseline = w.inspect(CLEARANCE, (left, right))
        artifacts = (left, right, *copies)
        pre = tuple(row.artifact.raw for row in artifacts), w.fingerprint()
        self.assertEqual(len({row.artifact.sha256 for row in artifacts}), 5)
        with (patch.object(reevaluate, "review", wraps=reevaluate.review) as reviews,
              patch.object(resource_recheck, "recheck", wraps=resource_recheck.recheck) as hard_check):
            supported = w.inspect(CLEARANCE, (right, *copies, left))
            current_review = w.reviews_for(supported)
        self.assertEqual(supported, focus.Report("DISAGREEMENT", CLEARANCE, (A,), QUESTION))
        self.assertEqual(supported, baseline)
        self.assertEqual(w.inspect(CLEARANCE, artifacts[::-1]), supported)
        self.assertEqual(tuple(current_review), (A,))
        self.assert_hard_conflict(current_review[A])
        reviews.assert_called_once()
        self.assertEqual(reviews.call_args.args, (w.registry[A].identity,))
        self.assertTrue(hard_check.call_args_list)
        for call in hard_check.call_args_list:
            self.assertEqual(call.kwargs["locks"], w.locks)
            self.assertNotIn("allowed", call.kwargs)
        public_wire = canonical(asdict(supported))
        for candidate in artifacts:
            for hidden in (candidate.record.source.sha256, candidate.record.source.reference,
                           candidate.record.locator, candidate.record.id, candidate.permit.alias):
                self.assertNotIn(hidden, public_wire)
        self.assertEqual((tuple(row.artifact.raw for row in artifacts), w.fingerprint()), pre)

    def test_withdrawal_only_removes_one_premise_review_and_never_lifts_the_lock(self):
        w = Fixture()
        a = w.make(CLEARANCE, "clear-left", "0.4", "mm", lineage=("clear-lab-a",))
        lost = w.make(CLEARANCE, "clear-right", "0.5", "mm", lineage=("clear-lab-b",), private=True)
        b = w.make(WIDTH, "width-left", "42", "mil", lineage=("width-lab-a",))
        c = w.make(WIDTH, "width-right", "1.3", "mm", lineage=("width-lab-b",))
        all_entries = (a, lost, b, c)
        before_input = w.fingerprint(), tuple(e.artifact.raw for e in all_entries)
        baseline = w.inspect(CLEARANCE, (a, lost)), w.inspect(WIDTH, (b, c))
        self.assertEqual(baseline, (focus.Report("DISAGREEMENT", CLEARANCE, (A,), QUESTION),
                                    focus.Report("DISAGREEMENT", WIDTH, (B,), QUESTION)))
        first_a = w.reviews_for(baseline[0])[A]
        first_b = w.reviews_for(baseline[1])[B]
        self.assert_hard_conflict(first_a)
        self.assertEqual(first_b, reevaluate.Report(reevaluate.Current("ASSIGNMENT_FOUND"),
                                                    "PRIOR_CONTENTION_CLEARED"))
        removed = replace(lost, evidence=replace(lost.evidence, withdrawn=True))
        original = adapters.Artifact.__getattribute__
        touched = []

        def observe(artifact, name):
            if name == "raw":
                touched.append(id(artifact))
            return original(artifact, name)

        with (patch.object(adapters.Artifact, "__getattribute__", observe),
              patch.object(reevaluate, "review", wraps=reevaluate.review) as actual):
            after_a = w.inspect(CLEARANCE, (a, removed))
            after_b = w.inspect(WIDTH, (b, c))
            self.assertEqual(w.reviews_for(after_a), {})
            keep = w.reviews_for(after_b)
        self.assertNotIn(id(lost.artifact), touched)
        self.assertEqual(set(touched), {id(x.artifact) for x in (a, b, c)})
        self.assertEqual(after_a, focus.Report("UNKNOWN", CLEARANCE, question=GAP))
        self.assertEqual(after_a, w.inspect(CLEARANCE, (a,)))  # Withdrawal is not a disclosure channel.
        self.assertEqual((after_b, keep), (baseline[1], {B: first_b}))
        actual.assert_called_once()
        self.assertEqual(actual.call_args.args, (w.registry[B].identity,))
        self.assert_hard_conflict(w.check_candidate(A))
        # Assignment found is only the present basis for a possible decision.
        # Neither the review nor the focus report has an adoption/write result.
        self.assertEqual(set(asdict(keep[B])), {"current", "revision_reason"})
        self.assertEqual(set(asdict(after_b)), {"state", "premise_id", "affected_options", "question"})
        self.assertEqual((w.fingerprint(), tuple(e.artifact.raw for e in all_entries)), before_input)


if __name__ == "__main__":
    unittest.main()
