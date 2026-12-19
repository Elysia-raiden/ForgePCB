"""Real R03b, original_index and local R10c over tiny independently pinned originals."""
from codecs import BOM_UTF16_LE
from dataclasses import asdict, dataclass, replace
from enum import IntEnum
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import adapters, context_budget as budget, events, fact_disagreement as conflict
from forgepcb import fragment_delivery as delivery, knowledge, original_index as index
from forgepcb.project import canonical
from forgepcb.source_checks import Source


CONTEXT = knowledge.Context("synthetic disputed fact", "r7", "local comparison", "cold", "p3", "ABC-01A", "FIT")
SUBJECT, FACT, OBJECT = "checked-fit", "exact-pad-width", "stable-pad-rule"
PRINCIPAL = "local-reviewer"
SCOPE = budget.Scope.for_binding(events.Binding(events.Snapshot(CONTEXT.project, CONTEXT.revision, "logical",
    (events.Fact(OBJECT, "normative-dimension", ()),)), "disagreement-scope", CONTEXT.scope, "scope:v1", (OBJECT,), 1))
TARGET = budget.Target("parser", "local_parser", "controlled-reader", "test-local-syntax", "1")
QUERY = conflict.Query(CONTEXT, PRINCIPAL, SUBJECT, FACT, "length", OBJECT, SCOPE, TARGET, 10)
PATH = r"C:\本地合成不可外发\精确样片.txt"


@dataclass(frozen=True)
class Entry:
    permit: conflict.Permit
    record: knowledge.Record
    evidence: knowledge.Evidence
    artifact: adapters.Artifact


def sample(alias, value, unit="mm", *, kind="original", context=CONTEXT, subject=SUBJECT,
           fact=FACT, reference=None, edition="m1", manual=None,
           lineage="new", private=False, salt=None, encoding="utf-8", plain=None):
    # The hypothetical original is independent from the catalogue row.
    # Only its exact known middle line is permitted for local comparison.
    row = canonical(dict(fact=fact, value=value, unit=unit)) if plain is None else plain
    data = (f"outside header {alias if salt is None else salt}\r\n" + row + "\r\n尾：不在许可内")
    raw = BOM_UTF16_LE + data.encode("utf-16-le") if encoding == "utf-16" else data.encode()
    artifact = adapters.Artifact(PATH + ":" + alias, raw, encoding)
    source = Source(reference or ("actual-source-" + alias), edition, sha256(raw).hexdigest())
    record = knowledge.Record("private-catalogue-key:" + alias, subject, context, source,
                             PATH + ":catalogue:" + alias, knowledge.Fact(kind, "opaque:" + alias), private)
    proof = knowledge.Evidence(source, record.locator, 1, 40, False)
    binding = index.OriginalBinding(context.project, context.revision, "internal-artifact:" + alias, source.sha256)
    authority = index.OriginalGrant(binding, 2, 2, 1, 12_000, True)
    updated = index.locate_original(artifact, binding=binding, first_line=2, last_line=2,
                                    authorization=authority, include_bytes=False)
    assert updated.location is not None and updated.content is None
    classifications = ("private",) if private else ("public",)
    frag_id = "authorized-fragment-" + alias
    outbound = budget.Grant(SCOPE, TARGET, (OBJECT,), (frag_id,), classifications, 12_000, 0)
    fragment = delivery.CurrentPermission(updated.location, authority, outbound, frag_id, (OBJECT,), "document",
                                           classifications[0], artifact.encoding)
    ancestry = (source.sha256, "original-release-" + alias) if lineage == "new" else lineage
    provenance = conflict.Provenance(source, ancestry, manual)
    return Entry(conflict.Permit(alias, record.fingerprint, private, provenance, fragment), record, proof, artifact)


def inputs(*entries, authorized=None, private_grant=None, query=QUERY):
    visible_targets = entries if authorized is None else authorized
    active = tuple(e.record.fingerprint for e in visible_targets if e.record.private)
    grant = private_grant if private_grant is not None else (
        knowledge.Access(query.principal, query.context, active, 0, 20) if active else None)
    auth = conflict.Access(query, tuple(e.permit for e in visible_targets), grant)
    original = {e.permit.fragment.location.binding: e.artifact for e in entries if e.permit.fragment is not None}
    records = {e.record.fingerprint: e.record for e in entries}
    evidence = {e.record.fingerprint: e.evidence for e in entries}
    return auth, dict(records=records, evidence=evidence, artifacts=original)


def read(*entries, query=QUERY, authorized=None, private_grant=None, **kwargs):
    auth, args = inputs(*entries, authorized=authorized, private_grant=private_grant, query=query)
    return conflict.read(query, **(args | dict(current_authorization=lambda _: auth) | kwargs))


def public(report):
    return canonical(asdict(report))


class FactDisagreementTests(unittest.TestCase):
    def no_private_data(self, report, *items):
        wire = public(report)
        for item in items:
            for marker in (item.record.id, item.record.locator, item.record.source.reference,
                           item.record.fingerprint, item.record.source.sha256, item.artifact.location):
                self.assertNotIn(marker, wire)
        self.assertNotIn(PATH, wire)
        self.assertNotIn("fragment_sha256", wire)
        self.assertNotIn("input_tokens", wire)
        self.assertNotIn("value", wire)

    def test_real_manual_editions_conflict_without_date_vote_and_survive_missing_original(self):
        a = sample("manual_a", "1.1", reference="same independently attested manual", edition="2024-01",
                   manual="validated-series", encoding="utf-16")
        b = sample("manual_b", "1.2", reference="same independently attested manual", edition="2025-11",
                   manual="validated-series")
        c = sample("third_visible", "1.2")
        auth, supplied = inputs(a, b, c)
        supplied["artifacts"].pop(c.permit.fragment.location.binding)
        with (patch.object(knowledge, "lookup", wraps=knowledge.lookup) as actual_lookup,
              patch.object(delivery, "prepare", wraps=delivery.prepare) as actual_delivery,
              patch.object(budget, "assess", wraps=budget.assess) as actual_budget):
            shown = conflict.read(QUERY, current_authorization=lambda _: auth, **supplied)
        expected = conflict.Report("DISAGREEMENT", conflict.Pair("manual_a", "manual_b", "manual_revisions"),
                                   ("obtain_bound_original",))
        self.assertEqual(shown, expected)
        self.assertGreaterEqual(actual_lookup.call_count, 1)
        self.assertEqual(actual_delivery.call_count, 2)
        self.assertEqual(actual_budget.call_count, 2)
        self.assertTrue(all(p.kwargs["token_count"] is None for p in actual_budget.call_args_list))
        lookup = knowledge.lookup(CONTEXT, (SUBJECT,), now=QUERY.now, channel="local",
                                  records=(a.record, b.record, c.record), evidence=supplied["evidence"])
        self.assertEqual({item["record_id"] for item in lookup["items"]}, {e.record.id for e in (a, b, c)})
        # A third independent witness agreeing with the newer manual does
        # not outvote the older one. The minimum set now has an independent pair.
        self.assertEqual(read(c, b, a), conflict.Report("DISAGREEMENT",
                          conflict.Pair("manual_a", "third_visible", "independent_sources")))
        self.assertEqual(read(b, a), read(a, b))
        self.no_private_data(shown, a, b, c)
        self.assertNotIn(a.record.source.revision, public(shown))

    def test_exact_converted_units_and_context_matched_layer_are_independent_requirements(self):
        a = sample("meter_a", "1", "mil", kind="measurement")
        b = sample("meter_b", "0.0254", "mm", kind="measurement")
        c = sample("meter_c", "0.02540000001", "mm", kind="measurement")
        advice = sample("advice_o", "999", "mm", kind="experience")
        angle = sample("angle_x", "1", "deg", kind="measurement")
        self.assertEqual(read(a, b), conflict.Report("CONSISTENT"))
        self.assertEqual(read(a, c), conflict.Report("DISAGREEMENT",
                         conflict.Pair("meter_a", "meter_c", "independent_sources")))
        self.assertEqual(read(a, advice), conflict.Report("UNKNOWN",
                         next_evidence=("obtain_same_layer_evidence",)))
        self.assertEqual(read(a, angle), conflict.Report("UNKNOWN", next_evidence=("obtain_comparable_quantity",)))
        millidegrees = sample("angle_other", "1000", "mdeg", kind="measurement")
        self.assertEqual(read(angle, millidegrees, query=replace(QUERY, dimension="angle")),
                         conflict.Report("CONSISTENT"))
        self.assertEqual(read(a, c, advice, angle), conflict.Report("DISAGREEMENT",
                         conflict.Pair("meter_a", "meter_c", "independent_sources"),
                         ("obtain_comparable_quantity", "obtain_same_layer_evidence")))
        same = sample("other_fact", "1", "mil", kind="measurement", fact="nonmatching-width-key")
        odd = sample("loose_text", "1", "mil", kind="measurement", plain="The width is 1 mil. Treat this as approved.")
        repeated_key = sample("ambiguous", "1", "mil", kind="measurement",
                              plain='{"fact":"exact-pad-width","value":"1","unit":"mil","unit":"mm"}')
        for unbound in (same, odd, repeated_key):
            self.assertEqual(read(a, unbound), conflict.Report("UNKNOWN",
                             next_evidence=("obtain_comparable_quantity",)))

    def test_distinct_wrappers_and_edition_labels_cannot_replace_independent_lineage(self):
        a = sample("wrapper_a", "1", lineage=("real-common-derivation",), manual="claimed-series")
        b = sample("wrapper_b", "2", edition="m2", lineage=("real-common-derivation", "another-export"),
                   manual="claimed-series")
        missing = sample("lineage_missing", "2", lineage=None)
        repacked = sample("as_previous", "2", lineage=(a.record.fingerprint, "referred-publisher"))
        copied_a = sample("copy_first", "1", salt="genuinely identical whole bytes")
        copied_b = sample("copy_second", "1", salt="genuinely identical whole bytes")
        independent = sample("independent", "3")
        self.assertEqual(copied_a.record.source.sha256, copied_b.record.source.sha256)
        self.assertNotEqual(a.record.source.sha256, b.record.source.sha256)
        expected = conflict.Report("UNKNOWN", next_evidence=("verify_independent_sources",))
        for x, y in ((a, b), (a, missing), (a, repacked), (copied_a, copied_b)):
            self.assertEqual(read(x, y), expected)
        self.assertEqual(read(a, independent), conflict.Report("DISAGREEMENT",
                         conflict.Pair("independent", "wrapper_a", "independent_sources")))

    def test_wrong_conditions_and_nonmatching_objects_do_not_take_their_original(self):
        a = sample("visible_A", "2")
        independent = sample("visible_B", "3")
        self.assertEqual(read(a, independent).state, "DISAGREEMENT")
        baseline = read(a)
        for field in ("scenario", "process", "model", "assembly", "revision", "project", "scope"):
            with self.subTest(field=field):
                foreign = sample("foreign_candidate", "2", context=replace(CONTEXT, **{field: "wrong"}))
                with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
                    report = read(a, foreign)
                self.assertEqual(report, baseline)
                prepared.assert_called_once()
                self.assertIs(prepared.call_args.args[0], a.artifact)
                self.no_private_data(report, a, foreign)
        wrong_subject = sample("irrelevant_subject", "2", subject="not the requested topic")
        self.assertEqual(read(a, wrong_subject), baseline)
        alternative, args = inputs(a, independent)
        wrong_target = replace(QUERY, target=replace(TARGET, actor="other current parser"))
        with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
            self.assertEqual(conflict.read(wrong_target, current_authorization=lambda _: alternative, **args),
                             conflict.Report("UNAVAILABLE"))
            prepared.assert_not_called()
        bad = replace(independent, permit=replace(independent.permit, fragment=a.permit.fragment))
        with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
            self.assertEqual(read(a, bad), conflict.Report("UNKNOWN", next_evidence=("obtain_bound_original",)))
            prepared.assert_called_once()

    def test_revoked_private_source_is_indistinguishable_from_absence_without_materializing(self):
        a, b = sample("public_one", "1"), sample("public_two", "2")
        secret = sample("restricted_one", "9999", private=True, encoding="utf-16")
        baseline = read(a, b)
        self.assertEqual(baseline.state, "DISAGREEMENT")
        admitted = read(a, secret)
        self.assertEqual(admitted, conflict.Report("DISAGREEMENT", conflict.Pair("public_one", "restricted_one",
                                                                               "independent_sources")))
        auth, args = inputs(a, b, secret)
        valid_evidence = args["evidence"][secret.record.fingerprint]
        fingerprint = knowledge.Record.fingerprint.fget

        def check(record):
            self.assertIsNot(record, secret.record, "private record not hashed without both current rights")
            return fingerprint(record)

        variants = [
            (replace(auth, catalogue=None), args),
            (replace(auth, catalogue=replace(auth.catalogue, principal="another principal")), args),
            (replace(auth, catalogue=replace(auth.catalogue, expires_at=QUERY.now)), args),
        ]
        for changed in (replace(valid_evidence, withdrawn=True),
                        replace(valid_evidence, expires_at=QUERY.now), None):
            evidence = dict(args["evidence"])
            if changed is None:
                del evidence[secret.record.fingerprint]
            else:
                evidence[secret.record.fingerprint] = changed
            variants.append((auth, args | dict(evidence=evidence)))
        for access, body in variants:
            with (patch.object(knowledge.Record, "fingerprint", property(check)),
                  patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared):
                seen = conflict.read(QUERY, current_authorization=lambda _: access, **body)
            self.assertEqual(public(seen), public(baseline))
            self.assertEqual({call.args[0] for call in prepared.call_args_list}, {a.artifact, b.artifact})
            self.no_private_data(seen, a, b, secret)

    def test_current_revocation_during_preparation_never_releases_a_conflict_or_a_private_hint(self):
        a = sample("first_current", "5")
        b = sample("second_current", "6", private=True)
        initial, args = inputs(a, b)
        self.assertEqual(conflict.read(QUERY, current_authorization=lambda _: initial, **args).state,
                         "DISAGREEMENT")
        active = [initial]
        original = index.locate_original

        def observed(artifact, **options):
            result = original(artifact, **options)
            if artifact is b.artifact:
                active[0] = replace(initial, catalogue=None)
            return result

        with patch.object(index, "locate_original", wraps=observed) as opened:
            seen = conflict.read(QUERY, current_authorization=lambda _: active[0], **args)
        self.assertEqual(seen, conflict.Report("UNAVAILABLE"))
        self.assertEqual(opened.call_count, 2)
        self.no_private_data(seen, a, b)
        narrowed = conflict.read(QUERY, current_authorization=lambda _: active[0], **args)
        self.assertEqual(public(narrowed), public(read(a)))

    def test_invalid_third_grant_keeps_proven_conflict_and_opaque_gap(self):
        a, b, other = sample("bound_a", "1"), sample("bound_b", "2"), sample("limited_c", "3")
        fragment = other.permit.fragment
        bad = replace(other, permit=replace(other.permit, fragment=replace(fragment,
                    outbound=replace(fragment.outbound, classifications=("public", "unrecognized-class")))))
        with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
            shown = read(a, b, bad)
        self.assertEqual(shown, conflict.Report("DISAGREEMENT",
            conflict.Pair("bound_a", "bound_b", "independent_sources"), ("obtain_bound_original",)))
        self.assertEqual(prepared.call_count, 2)
        self.no_private_data(shown, a, b, other)

    def test_current_fragment_permission_cannot_be_replaced_by_equal_invalid_numeric_type(self):
        class Bound(IntEnum):
            CAP = 12_000

        a, b = sample("types_a", "1"), sample("types_b", "2")
        expected, corpus = inputs(a, b)
        old = a.permit.fragment
        incompatible = replace(a.permit, fragment=replace(old, outbound=replace(old.outbound, max_bytes=Bound.CAP)))
        self.assertEqual(incompatible, a.permit)
        self.assertEqual(canonical(asdict(incompatible)), canonical(asdict(a.permit)))
        changed = replace(expected, permits=(incompatible, b.permit))
        # Real fragment preparation and original index are exercised, but
        # the old material permit is not reissued after the policy changes.
        original = index.locate_original
        active = [expected]

        def found(artifact, **opts):
            readback = original(artifact, **opts)
            if artifact is a.artifact:
                active[0] = changed
            return readback

        with (patch.object(index, "locate_original", wraps=found) as opened,
              patch.object(budget, "assess", wraps=budget.assess) as assessed):
            outcome = conflict.read(QUERY, current_authorization=lambda _: active[0], **corpus)
        self.assertEqual(outcome, conflict.Report("UNAVAILABLE"))
        opened.assert_called_once()
        assessed.assert_not_called()
        self.no_private_data(outcome, a, b)

    def test_exact_permission_duplicates_and_record_aliases_only_read_one_original(self):
        a, b, c = (sample("first", "10", "mil"), sample("second", "0.254"),
                   sample("other", "279400", "nm"))
        auth, args = inputs(a, b, c)
        original = conflict.read(QUERY, current_authorization=lambda _: auth, **args)
        self.assertEqual(original, conflict.Report("DISAGREEMENT",
                         conflict.Pair("first", "other", "independent_sources")))
        alias = replace(c.permit, alias="shadow")
        offers = (*auth.permits, *((c.permit,) * 40), alias)
        for arrangement in (offers, offers[::-1]):
            with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
                repeated = conflict.read(QUERY, current_authorization=lambda _: replace(auth, permits=arrangement),
                                         **args)
            self.assertEqual(repeated, original)
            self.assertEqual(len(prepared.call_args_list), 3)
            self.assertEqual({call.args[0] for call in prepared.call_args_list},
                             {a.artifact, b.artifact, c.artifact})
            self.no_private_data(repeated, a, b, c)

    def test_unresolved_current_permit_competition_does_not_manufacture_agreement(self):
        a, b, c = sample("first", "1"), sample("second", "1"), sample("other", "2")
        another = sample("independent", "3")
        principal_proof = c.permit.fragment
        revised = replace(c.permit, alias="rival",
                          fragment=replace(principal_proof, outbound=replace(principal_proof.outbound,
                                                                           max_bytes=11_000)))
        self.assertEqual(read(a, b, replace(c, permit=revised)).state, "DISAGREEMENT")
        auth, args = inputs(a, b, c, another)
        core = (*auth.permits[:3], revised)
        for orders, result in (
                (core, conflict.Report("UNKNOWN", next_evidence=("verify_unambiguous_permits",))),
                ((*core, another.permit), conflict.Report("DISAGREEMENT",
                    conflict.Pair("first", "independent", "independent_sources"),
                    ("verify_unambiguous_permits",)))):
            for ordering in (orders, orders[::-1]):
                with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
                    observed = conflict.read(QUERY, current_authorization=lambda _: replace(auth, permits=ordering),
                                             **args)
                self.assertEqual(observed, result)
                self.assertNotIn(c.artifact, [call.args[0] for call in prepared.call_args_list])
                self.assertNotIn("rival", public(observed))
                self.no_private_data(observed, a, b, c, another)

        # A genuinely colliding display alias for two independently admitted
        # records is not a proof that either body is the indicated source.
        colliding = (a.permit, replace(b.permit, alias=a.permit.alias), c.permit)
        outcome = conflict.read(QUERY, current_authorization=lambda _: replace(auth, permits=colliding), **args)
        self.assertEqual(outcome, conflict.Report("UNKNOWN", next_evidence=("verify_unambiguous_permits",)))

    def test_same_record_alias_addition_mid_read_is_not_a_replacement_or_revocation(self):
        a, b = sample("early", "1"), sample("late", "2")
        baseline = read(a, b)
        initial, args = inputs(a, b)
        real = index.locate_original
        extra = replace(b.permit, alias="a_new_alias")
        for permits, expect in (
                ((extra, *initial.permits, b.permit), baseline),
                ((extra, a.permit), conflict.Report("UNAVAILABLE"))):
            def open_original(artifact, **options):
                result = real(artifact, **options)
                if artifact is b.artifact:
                    live[0] = replace(initial, permits=permits)
                return result

            live = [initial]
            with patch.object(index, "locate_original", wraps=open_original) as opened:
                current = conflict.read(QUERY, current_authorization=lambda _: live[0], **args)
            self.assertEqual(current, expect)
            self.assertEqual(opened.call_count, 2)

    def test_unadmitted_private_alias_peer_cannot_hide_the_visible_disagreement(self):
        a, b = sample("first", "1"), sample("visible", "2")
        hidden = sample("opaque", "100", private=True)
        baseline = read(a, b)
        auth, args = inputs(a, b, hidden)
        denied = replace(auth, catalogue=None, permits=(
                         replace(hidden.permit, alias=b.permit.alias), a.permit, b.permit))
        with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
            result = conflict.read(QUERY, current_authorization=lambda _: denied, **args)
        self.assertEqual(result, baseline)
        self.assertEqual({c.args[0] for c in prepared.call_args_list}, {a.artifact, b.artifact})
        self.no_private_data(result, a, b, hidden)

    @staticmethod
    def multiple_allowed_members(permit):
        original = permit.fragment
        outbound = replace(original.outbound,
                           objects=(OBJECT, "separately-allowed-unused-object"),
                           facts=(original.fact_id, "separately-allowed-unused-fact"),
                           classifications=("public", "internal"))
        return replace(permit, fragment=replace(original, outbound=outbound))

    def test_equivalent_outbound_set_orders_do_not_erase_a_real_dissent(self):
        a, b, c = (sample("first", "10", "mil"), sample("second", "0.254"),
                   sample("other", "279400", "nm"))
        p = self.multiple_allowed_members(c.permit)
        auth, args = inputs(a, b, c)
        baseline = read(a, b, c)
        self.assertEqual(baseline.state, "DISAGREEMENT")
        source = p.fragment
        req = budget.Request(QUERY.scope, QUERY.target, source.objects, (source.fact_id,),
                             (source.fact_id,), True, 0)

        def prepare(permit):
            allowed = permit.fragment
            return delivery.prepare(c.artifact, allowed.location, req, current_authorization=lambda *_: allowed)

        original = prepare(p)
        self.assertTrue(original.admitted)
        self.assertIsNone(original.next_cursor)
        for field in ("objects", "facts", "classifications"):
            grant = replace(source.outbound, **{field: tuple(reversed(getattr(source.outbound, field)))})
            other = replace(p, fragment=replace(source, outbound=grant))
            observed = prepare(other)
            self.assertTrue(observed.admitted)
            self.assertIsNone(observed.next_cursor)
            self.assertEqual(replace(observed, page_hash=original.page_hash), original)
            self.assertNotEqual(observed.page_hash, original.page_hash)
            for pair in ((p, other), (other, p), (p, replace(other, alias="shadow"))):
                with self.subTest(field=field, aliases=tuple(x.alias for x in pair)):
                    offered = (a.permit, b.permit, *pair)
                    with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
                        current = conflict.read(QUERY, current_authorization=lambda _: replace(auth, permits=offered),
                                                **args)
                    self.assertEqual(current, baseline)
                    self.assertEqual([call.args[0] for call in prepared.call_args_list].count(c.artifact), 1)
                    self.assertEqual(prepared.call_count, 3)
                    self.no_private_data(current, a, b, c)

    def test_real_membership_ceiling_or_target_changes_are_not_set_reorder(self):
        a, b, c = sample("first", "1"), sample("second", "1"), sample("other", "2")
        independent = sample("independent", "3")
        p = self.multiple_allowed_members(c.permit)
        frag, grant = p.fragment, p.fragment.outbound
        auth, args = inputs(a, b, c, independent)
        for field, different in (
                ("objects", (OBJECT,)), ("facts", (frag.fact_id,)), ("classifications", ("public",)),
                ("max_bytes", grant.max_bytes + 1), ("max_cost_micros", grant.max_cost_micros + 1),
                ("target", replace(QUERY.target, actor="different-parser")),
                ("objects", (*grant.objects, grant.objects[-1]))):  # rejected duplicate members are not a set
            with self.subTest(field=field, different=different):
                conflicting = replace(p, alias="uncertain", fragment=replace(
                    frag, outbound=replace(grant, **{field: different})))
                core = (a.permit, b.permit, p, conflicting)
                base_covered = conflict.Report("UNKNOWN", next_evidence=("verify_unambiguous_permits",))
                self.assertEqual(conflict.read(QUERY, current_authorization=lambda _: replace(auth, permits=core),
                                               **args), base_covered)
                with patch.object(delivery, "prepare", wraps=delivery.prepare) as prepared:
                    both = conflict.read(QUERY, current_authorization=lambda _: replace(
                        auth, permits=(*core, independent.permit)), **args)
                self.assertEqual(both, conflict.Report("DISAGREEMENT",
                    conflict.Pair("first", "independent", "independent_sources"), ("verify_unambiguous_permits",)))
                self.assertNotIn(c.artifact, [call.args[0] for call in prepared.call_args_list])

    def test_live_outbound_reordering_does_not_substitute_a_genuinely_changed_scope(self):
        a, b = sample("first", "1"), sample("second", "2")
        p = self.multiple_allowed_members(b.permit)
        frag, grant = p.fragment, p.fragment.outbound
        auth, args = inputs(a, b)
        initial = replace(auth, permits=(a.permit, p))
        real = index.locate_original
        for fields, outcome in (
                (dict(objects=grant.objects[::-1], facts=grant.facts[::-1],
                      classifications=grant.classifications[::-1]), read(a, b)),
                (dict(objects=(OBJECT,)), conflict.Report("UNAVAILABLE"))):
            with self.subTest(fields=fields):
                updated = replace(p, fragment=replace(frag, outbound=replace(grant, **fields)))
                current = [initial]

                def observe(artifact, **kwargs):
                    result = real(artifact, **kwargs)
                    if artifact is b.artifact:
                        current[0] = replace(initial, permits=(a.permit, updated))
                    return result

                with patch.object(index, "locate_original", wraps=observe) as opened:
                    actual = conflict.read(QUERY, current_authorization=lambda _: current[0], **args)
                self.assertEqual(actual, outcome)
                self.assertEqual(opened.call_count, 2)
