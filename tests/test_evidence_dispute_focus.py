"""Public synthetic originals, separately registered design links, real readers."""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import adapters, context_budget, events, evidence_dispute_focus as focus
from forgepcb import fact_disagreement as disagreement, fragment_delivery, knowledge, original_index
from forgepcb.project import canonical
from forgepcb.source_checks import Source


CONTEXT = knowledge.Context("focus-example", "rev-7", "cold-fit", "cold", "p3", "ABC-01A", "FIT")
PREMISE, SUBJECT, FACT = "pad-width", "pad-fit-evidence", "cold-width"
A, B, OTHER, INDIRECT = "option-a", "option-b", "option-c", "option-via-b"
PATH = r"C:\public-synthetic-private-label\fixture"
TARGET = context_budget.Target("parser", "local_parser", "local-review", "bounded-parser", "v1")


@dataclass(frozen=True)
class Entry:
    record: knowledge.Record
    evidence: knowledge.Evidence
    permit: disagreement.Permit
    artifact: adapters.Artifact


class World:
    def __init__(self, *, generation=7, links=(PREMISE,)):
        facts = (events.Fact(PREMISE, "specified-width-constraint", ()),
                 events.Fact(A, "option-path-alpha", (PREMISE,)),
                 events.Fact(B, "option-path-beta", links),
                 events.Fact(OTHER, "specified-width-constraint", ()),  # Same label/value-ref, not a link.
                 events.Fact(INDIRECT, "option-path-indirect", (B,)))
        snapshot = events.Snapshot(CONTEXT.project, CONTEXT.revision, "logical", facts)
        self.binding = events.Binding(snapshot, "review-fit-alternatives", CONTEXT.scope, "focus-v1",
                                      (PREMISE, A, B, OTHER, INDIRECT), generation)
        self.scope = context_budget.Scope.for_binding(self.binding)
        self.query = disagreement.Query(CONTEXT, "synthetic-reader", SUBJECT, FACT, "length", PREMISE,
                                        self.scope, TARGET, 10)
        self.premise = focus.Premise(PREMISE, CONTEXT, SUBJECT, FACT, "length")

    def source(self, alias, quantity, unit="mm", *, private=False, ancestors=None, context=CONTEXT,
               expires=30, withdrawn=False, edition="m1", manual=None, source_ref=None,
               encoding="utf-8", salt="outside"):
        body = canonical(dict(fact=FACT, value=quantity, unit=unit))
        raw = (salt + alias + "\n" + body + "\n").encode(encoding)
        transport = PATH + ":" + alias
        artifact = adapters.Artifact(transport, raw, encoding)
        binding = original_index.OriginalBinding(context.project, context.revision,
                                                 "unreturned-artifact-" + alias, sha256(raw).hexdigest())
        open_line = original_index.OriginalGrant(binding, 2, 2, 1, 4_096, True)
        exact = original_index.locate_original(artifact, binding=binding, first_line=2, last_line=2,
                                               authorization=open_line, include_bytes=False)
        assert exact.location is not None and exact.content is None
        source = Source(source_ref or "hidden-source-" + alias, edition, binding.sha256)
        record = knowledge.Record("hidden-catalogue-" + alias, SUBJECT, context, source,
                                  transport + ":2", knowledge.Fact("measurement", "held-" + alias), private)
        proof = knowledge.Evidence(source, record.locator, 0, expires, withdrawn)
        name = "fragment-" + alias
        sensitivity = "private" if private else "public"
        local = context_budget.Grant(self.scope, TARGET, (PREMISE,), (name,), (sensitivity,), 4_096, 0)
        read = fragment_delivery.CurrentPermission(exact.location, open_line, local, name,
                                                   (PREMISE,), "document", sensitivity, encoding)
        provenance = disagreement.Provenance(source, ancestors or ("root-" + alias,), manual)
        return Entry(record, proof, disagreement.Permit(alias, record.fingerprint, private, provenance, read), artifact)

    def inputs(self, *entries, permitted=None, options=(OTHER, B, A, INDIRECT), catalogue=True):
        picked = entries if permitted is None else permitted
        private = tuple(row.permit.record_sha256 for row in picked if row.permit.private)
        grant = (knowledge.Access(self.query.principal, CONTEXT, private, 0, 20)
                 if private and catalogue else None)
        existing_access = disagreement.Access(self.query, tuple(row.permit for row in picked), grant)
        frame = focus.Current(self.binding, self.premise, options, existing_access)
        return frame, dict(records={row.permit.record_sha256: row.record for row in entries},
                           evidence={row.permit.record_sha256: row.evidence for row in entries},
                           artifacts={row.permit.fragment.location.binding: row.artifact for row in entries})

    def read(self, *entries, **kwargs):
        frame, arguments = self.inputs(*entries, **kwargs)
        return focus.read(self.query, current=lambda _: frame, **arguments)


class EvidenceDisputeFocusTests(unittest.TestCase):
    def test_independent_current_dispute_yields_only_known_direct_options(self):
        w = World()
        a = w.source("manual_one", "1", "mil", encoding="utf-16")
        b = w.source("manual_two", "0.0508")
        input_raw = (a.artifact.raw, b.artifact.raw)
        with (patch.object(disagreement, "read", wraps=disagreement.read) as real,
              patch.object(knowledge, "lookup", wraps=knowledge.lookup) as catalogue,
              patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as decoder):
            result = w.read(a, b)
        real.assert_called_once()
        self.assertGreaterEqual(catalogue.call_count, 1)
        self.assertEqual(decoder.call_count, 2)
        self.assertEqual(result, focus.Report("DISAGREEMENT", PREMISE, (A, B), "VERIFY_DISPUTED_PREMISE"))
        self.assertEqual(w.read(b, a, options=(INDIRECT, A, OTHER, B)), result)
        self.assertEqual(w.read(a, b, options=(OTHER, B, INDIRECT)),
                         replace(result, affected_options=(B,)))
        self.assertEqual((a.artifact.raw, b.artifact.raw), input_raw)
        public = canonical(asdict(result))
        for row in (a, b):
            for hidden in (row.permit.alias, row.permit.record_sha256, row.record.id, row.record.locator,
                           row.record.source.sha256, row.record.source.reference, "0.0508", PATH):
                self.assertNotIn(hidden, public)

    def test_exact_unit_conversion_is_not_a_dispute(self):
        w = World()
        a, b = w.source("imperial", "1", "mil"), w.source("metric", "0.0254")
        self.assertEqual(w.read(a, b), focus.Report("CONSISTENT", PREMISE))
        self.assertEqual(w.read(a, w.source("near", "0.02540000001")).state, "DISAGREEMENT")
        self.assertEqual(w.read(a, w.source("wrong-unit", "1", "deg")),
                         focus.Report("UNKNOWN", PREMISE, question="VERIFY_QUANTITY_AND_UNIT"))

    def test_same_origin_wrappers_are_not_votes_and_distinct_editions_are_not_origins(self):
        w = World()
        a = w.source("wrap_a", "8", ancestors=("shared-original",))
        b = w.source("wrap_b", "9", ancestors=("shared-original", "rerender"))
        control = w.source("same_as_a", "8", ancestors=("shared-original", "transcript"))
        self.assertEqual(w.read(a, b, control),
                         focus.Report("UNKNOWN", PREMISE, question="VERIFY_INDEPENDENT_ORIGINS"))

        history = w.source("released_a", "8", manual="actual-series", source_ref="same-series", edition="2024")
        update = w.source("released_b", "9", manual="actual-series", source_ref="same-series", edition="2025")
        self.assertEqual(w.read(history, update),
                         focus.Report("UNKNOWN", PREMISE, question="VERIFY_APPLICABLE_EDITION"))
        independent = w.source("third", "9")
        self.assertEqual(w.read(history, update, independent).state, "DISAGREEMENT")

    def test_expired_wrong_revision_or_missing_sources_do_not_become_current_evidence(self):
        w = World()
        a = w.source("current", "8")
        base = w.read(a)
        self.assertEqual(base, focus.Report("UNKNOWN", PREMISE, question="OBTAIN_CURRENT_COMPARABLE_EVIDENCE"))
        for row in (w.source("expired", "9", expires=10),
                    w.source("old", "9", context=replace(CONTEXT, revision="rev-6")),
                    w.source("other-mode", "9", context=replace(CONTEXT, scenario="warm")),
                    w.source("withdrawn", "9", withdrawn=True)):
            with self.subTest(entry=row.permit.alias):
                with patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as reading:
                    self.assertEqual(w.read(a, row), base)
                reading.assert_called_once()
                self.assertIs(reading.call_args.args[0], a.artifact)
        vanished = w.source("missing-bytes", "9")
        frame, args = w.inputs(a, vanished)
        del args["artifacts"][vanished.permit.fragment.location.binding]
        self.assertEqual(focus.read(w.query, current=lambda _: frame, **args), base)
        current = w.source("renewed", "9", expires=11)
        self.assertEqual(w.read(a, current).state, "DISAGREEMENT")

    def test_changed_generations_premise_rebinding_wrong_scope_and_wrong_recipient_do_not_read(self):
        w = World()
        a, b = w.source("one", "8"), w.source("two", "9")
        frame, args = w.inputs(a, b)
        old = World(generation=6)
        different = World(links=())
        cases = (
            replace(frame, binding=old.binding),
            replace(frame, binding=different.binding),  # Same revision name, different actual graph.
            replace(frame, premise=replace(w.premise, fact="some-other-quantity")),
            replace(frame, premise=replace(w.premise, context=replace(CONTEXT, scenario="warm"))),
            replace(frame, options=(A, "not-a-registered-root")),
            replace(frame, options=(A, A)),
            replace(frame, comparison=replace(frame.comparison,
                    query=replace(w.query, principal="another-recipient"))),
            None,
        )
        for stale in cases:
            with patch.object(disagreement, "read", wraps=disagreement.read) as called:
                self.assertEqual(focus.read(w.query, current=lambda _: stale, **args), focus.Report("UNAVAILABLE"))
                called.assert_not_called()
        live_a, live_b = different.source("one", "8"), different.source("two", "9")
        self.assertEqual(different.read(live_a, live_b),
                         focus.Report("DISAGREEMENT", PREMISE, (A,), "VERIFY_DISPUTED_PREMISE"))
        self.assertEqual(canonical(asdict(different.read(live_a, live_b, options=(A,)))),
                         canonical(asdict(w.read(a, b, options=(A,)))))

    def test_unauthorized_private_changes_do_not_read_or_shape_the_report(self):
        w = World()
        a, b = w.source("one", "8"), w.source("two", "9")
        hidden = w.source("hidden", "999", private=True)
        different = w.source("hidden", "3141", private=True, salt="hidden extent change ")
        baseline = canonical(asdict(w.read(a, b, options=(A,))))
        for row in (hidden, different):
            frame, args = w.inputs(a, b, row, catalogue=False, options=(A,))
            with patch.object(fragment_delivery, "prepare", wraps=fragment_delivery.prepare) as reading:
                seen = canonical(asdict(focus.read(w.query, current=lambda _: frame, **args)))
            self.assertEqual(seen, baseline)
            self.assertEqual([c.args[0] for c in reading.call_args_list], [a.artifact, b.artifact])
        self.assertEqual(w.read(a, hidden, options=(A,)).state, "DISAGREEMENT")
        self.assertEqual(w.read(a, hidden, catalogue=False, options=(A,)), w.read(a, options=(A,)))

    def test_live_option_scope_or_source_revocation_yields_neutral_result(self):
        w = World()
        a, b = w.source("a", "8"), w.source("b", "9", private=True)
        frame, args = w.inputs(a, b, options=(A, B))
        for fresh in (replace(frame, options=(A,)), replace(frame, options=(B, A)),
                      replace(frame, comparison=replace(frame.comparison, catalogue=None)), None):
            current = [frame]
            real = original_index.locate_original

            def open_original(artifact, **kwargs):
                located = real(artifact, **kwargs)
                if artifact is b.artifact:
                    current[0] = fresh
                return located

            with patch.object(original_index, "locate_original", wraps=open_original) as opened:
                observed = focus.read(w.query, current=lambda _: current[0], **args)
                self.assertEqual(opened.call_count, 2)
            if fresh is not None and fresh.options == (B, A):
                self.assertEqual(observed,
                                 focus.Report("DISAGREEMENT", PREMISE, (A, B), "VERIFY_DISPUTED_PREMISE"))
            else:
                self.assertEqual(observed, focus.Report("UNAVAILABLE"))

    def test_known_dispute_survives_a_separate_evidence_gap(self):
        w = World()
        a, b, not_here = w.source("a", "1"), w.source("b", "2"), w.source("missing", "9")
        frame, args = w.inputs(a, b, not_here)
        del args["artifacts"][not_here.permit.fragment.location.binding]
        observed = focus.read(w.query, current=lambda _: frame, **args)
        self.assertEqual(observed, w.read(a, b))
