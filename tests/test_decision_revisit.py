"""Real local knowledge.lookup with publicly synthetic, independently pinned records."""
from dataclasses import asdict, replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import decision_revisit as revisit, knowledge as k
from forgepcb.source_checks import Source


CONTEXT = k.Context("project:a", "r7", "protection", "normal", "P2", "ESD-01-T", "FIT")
SUBJECT, PROCESS = "stable:input-protection", "stable:reviewed-process"
USER, NOW = "local decision reader", 40
RECORD_SOURCE = Source("synthetic historical notebook", "notes-r4", "a" * 64)
PROCESS_SOURCE = Source("synthetic controlled process card", "p2-v1", "b" * 64)


def decision(*, context=CONTEXT, subject=SUBJECT, identity="choice-1", private=False, state="retained"):
    return k.Record(identity, subject, context, RECORD_SOURCE, "historical-location:12",
                    k.Decision(state, "notebook sentence, not an action",
                               "plain historical condition", "recheck the design yourself"), private)


def process(*, context=CONTEXT, source=PROCESS_SOURCE, identity="observed-process-1",
            layer="fact", private=False):
    return k.Record(identity, PROCESS, context, source, "process-card:9",
                    k.Fact(layer, "signed process observation"), private)


def setup(*records, current=None, context=CONTEXT, subjects=(SUBJECT,), process_anchor=None):
    rows = tuple(revisit.RecordAt(r.fingerprint, r) for r in records)
    proof = {r.fingerprint: k.Evidence(r.source, r.locator, 30, 60, False) for r in records}
    query = revisit.Current(context, USER, NOW, subjects, PROCESS,
                            current.fingerprint if current is not None else process_anchor)
    return query, rows, proof


def permit(context, *records, principal=USER, granted_at=35, expires_at=50):
    return k.Access(principal, context, tuple(r.fingerprint for r in records), granted_at, expires_at)


def link(history, basis):
    return revisit.Basis(history.fingerprint, basis.fingerprint)


def run(case, *, history=(), access=None, **overrides):
    query, entries, proofs = case
    return revisit.revisit(query, **(dict(records=entries, evidence=proofs,
                                         historical_basis=history, current_access=access) | overrides))


def one(report):
    row, = report.reminders
    return row


def public(report):
    return json.dumps(asdict(report), ensure_ascii=False)


class DecisionRevisitTests(TestCase):
    def test_same_exact_context_and_verified_process_is_only_a_reference_through_real_lookup(self):
        prior, observed = decision(), process()
        case = setup(prior, observed, current=observed)
        with patch.object(k, "lookup", wraps=k.lookup) as actual:
            result = run(case, history=(link(prior, observed),))
        self.assertEqual(actual.call_count, 2)
        self.assertTrue(all(c.args[0] == CONTEXT and c.kwargs["channel"] == "local"
                            for c in actual.call_args_list))
        self.assertEqual(actual.call_args_list[0].args[1], (SUBJECT,))
        self.assertEqual(actual.call_args_list[0].kwargs["records"], (prior,))
        self.assertEqual(actual.call_args_list[1].args[1], (PROCESS,))
        self.assertEqual(actual.call_args_list[1].kwargs["records"], (observed,))
        shown = one(result)
        self.assertEqual((shown.outcome, shown.reasons, shown.changed, shown.gaps),
                         ("REFERENCE_ONLY", ("same_context_and_verified_process",), (), ()))
        self.assertEqual((shown.record_id, shown.decision_sha256, shown.prior_revision, shown.historical_state),
                         (prior.id, prior.fingerprint, CONTEXT.revision, "retained"))
        for value in (prior.locator, observed.locator, observed.value.ref, observed.source.sha256, prior.value.reason,
                      prior.value.retain_if, prior.value.reconsider_if):
            self.assertNotIn(value, public(result))

    def test_context_changes_are_actual_lookup_fields_including_full_exact_suffix(self):
        prior, old = decision(), process()
        for field, value in (("revision", "r8"), ("process", "P3"), ("model", "ESD-01-TR"),
                             ("scenario", "exposure"), ("assembly", "DNP")):
            with self.subTest(field=field):
                current = replace(CONTEXT, **{field: value})
                observed = replace(old, context=current)
                case = setup(prior, old, observed, context=current, current=observed)
                direct = k.lookup(current, (SUBJECT,), now=NOW, channel="local", records=(prior,),
                                  evidence=case[2])
                self.assertEqual(direct["reminders"][0]["changed"], (field,))
                shown = one(run(case, history=(link(prior, old),)))
                self.assertEqual((shown.outcome, shown.reasons, shown.changed, shown.gaps),
                                 ("REEVALUATE", ("context_changed",), (field,), ()))

    def test_same_name_different_project_or_scope_cannot_affect_any_reminder(self):
        prior, observed = decision(), process()
        baseline = run(setup(prior, observed, current=observed), history=(link(prior, observed),))
        for field, value in (("project", "project:b"), ("scope", "independent protection area")):
            elsewhere = replace(prior, context=replace(CONTEXT, **{field: value}))
            case = setup(prior, elsewhere, observed, current=observed)
            with self.subTest(field=field):
                self.assertEqual(run(case, history=(link(prior, observed), link(elsewhere, observed))), baseline)
                no_local = run(setup(elsewhere, observed, current=observed), history=(link(elsewhere, observed),))
                self.assertEqual(no_local, revisit.Report("UNKNOWN", "no_visible_history"))

    def test_changed_independently_verified_process_with_same_context_requires_reevaluation(self):
        prior, old = decision(), process()
        actual = replace(old, source=replace(old.source, revision="p2-v2", sha256="c" * 64))
        self.assertEqual((old.id, old.value.ref, old.context), (actual.id, actual.value.ref, actual.context))
        case = setup(prior, old, actual, current=actual)
        shown = one(run(case, history=(link(prior, old),)))
        self.assertEqual((shown.outcome, shown.changed, shown.reasons, shown.gaps),
                         ("REEVALUATE", (), ("process_evidence_changed",), ()))
        # An unrelated second currently valid record is not a replacement for
        # the explicitly pinned actual process, and the old proof is not new.
        no_current = replace(case[0], process_sha256=None), case[1], case[2]
        shown = one(run(no_current, history=(link(prior, old),)))
        self.assertEqual((shown.outcome, shown.reasons, shown.gaps),
                         ("UNKNOWN", (), ("current_process_unverified",)))

    def test_missing_expired_withdrawn_wrong_and_experience_process_evidence_is_a_gap(self):
        prior, old = decision(), process()
        actual = replace(old, source=replace(old.source, revision="p2-v2", sha256="c" * 64))
        case = setup(prior, old, actual, current=actual)
        proof = case[2][actual.fingerprint]
        for bad in (None, replace(proof, expires_at=NOW), replace(proof, withdrawn=True),
                    replace(proof, reviewed_at=NOW + 1), replace(proof, locator="other line"),
                    replace(proof, source=old.source)):
            with self.subTest(bad=bad):
                evidence = {**case[2], actual.fingerprint: bad}
                shown = one(run(case, history=(link(prior, old),), evidence=evidence))
                self.assertEqual((shown.outcome, shown.reasons, shown.gaps),
                                 ("UNKNOWN", (), ("current_process_unverified",)))
        experience = replace(actual, value=k.Fact("experience", "unverified handbook suggestion"))
        extra = setup(prior, old, experience, current=experience)
        lookup = k.lookup(CONTEXT, (PROCESS,), now=NOW, channel="local", records=(experience,),
                          evidence=extra[2])
        self.assertEqual(lookup["items"][0]["authority"], "advisory")
        shown = one(run(extra, history=(link(prior, old),)))
        self.assertEqual((shown.outcome, shown.gaps), ("UNKNOWN", ("current_process_unverified",)))

    def test_privacy_absence_revocation_expiry_and_wrong_reader_or_version_are_indistinguishable(self):
        visible, actual = decision(), process()
        secret = decision(identity="revoked-private-choice", private=True)
        secret_process = replace(actual, id="private-process-source", private=True,
                                 value=k.Fact("measurement", "private result 9132467"))
        paid = k.Record("internal costly material", SUBJECT, CONTEXT, RECORD_SOURCE, "private supply row",
                        k.Material(22, 30, k.Quote("CNY", 30, 60, 10, ((1, 9132467),))))
        baseline = run(setup(visible, actual, current=actual), history=(link(visible, actual),))
        case = setup(visible, actual, secret, secret_process, paid, current=actual)
        both = (link(visible, actual), link(secret, secret_process))
        old = replace(CONTEXT, revision="r6")
        original = k.Record.fingerprint.fget

        def denied(record):
            self.assertNotIn(id(record), (id(secret), id(secret_process), id(paid)),
                             "denied bodies must not be read or hashed")
            return original(record)

        candidates = (None, permit(old, secret, secret_process, paid),
                      permit(CONTEXT, secret, secret_process, paid, principal="other reviewer"),
                      permit(CONTEXT, secret, secret_process, paid, expires_at=NOW),
                      permit(CONTEXT, secret, secret_process, paid, granted_at=NOW + 1))
        for token in candidates:
            with self.subTest(token=token), patch.object(k.Record, "fingerprint", property(denied)):
                self.assertEqual(run(case, history=both, access=token), baseline)

        authorized = permit(CONTEXT, secret, secret_process, paid)
        current = run(case, history=both, access=authorized)
        self.assertEqual({row.record_id for row in current.reminders}, {visible.id, secret.id})
        for withheld in (None, replace(case[2][secret.fingerprint], withdrawn=True),
                         replace(case[2][secret.fingerprint], expires_at=NOW),
                         replace(case[2][secret.fingerprint], locator="incorrect history location")):
            proof = {**case[2], secret.fingerprint: withheld}
            self.assertEqual(run(case, history=both, access=authorized, evidence=proof), baseline)
        for content in (secret_process.id, paid.id, paid.locator, "9132467"):
            self.assertNotIn(content, public(current))

    def test_no_admitted_private_history_leaves_no_count_or_process_lookup(self):
        history, actual = decision(private=True), process()
        case = setup(history, actual, current=actual)
        withdrawn = replace(case[2][history.fingerprint], withdrawn=True)
        evidence = {**case[2], history.fingerprint: withdrawn}
        with patch.object(k, "lookup", wraps=k.lookup) as actual_lookup:
            report = run(case, history=(link(history, actual),), access=permit(CONTEXT, history),
                         evidence=evidence)
        actual_lookup.assert_called_once()
        self.assertEqual(report, run(setup(actual, current=actual)))
        self.assertEqual(report, revisit.Report("UNKNOWN", "no_visible_history"))
        self.assertNotIn(history.id, public(report))

    def test_fresh_current_access_can_admit_old_private_history_but_old_access_cannot(self):
        old_context = replace(CONTEXT, revision="r6")
        old = process(context=old_context, private=True)
        prior = decision(context=old_context, private=True)
        actual = replace(old, context=CONTEXT)
        case = setup(prior, old, actual, current=actual)
        self.assertEqual(run(case, history=(link(prior, old),), access=permit(old_context, prior, old)),
                         revisit.Report("UNKNOWN", "no_visible_history"))
        current = permit(CONTEXT, prior, old, actual)
        shown = one(run(case, history=(link(prior, old),), access=current))
        self.assertEqual((shown.outcome, shown.changed, shown.gaps), ("REEVALUATE", ("revision",), ()))
        # The already visible decision can report a gap without exposing
        # whether the old process proof was never present or now withheld.
        narrowed = permit(CONTEXT, prior, actual)
        blocked_basis = run(case, history=(link(prior, old),), access=narrowed)
        blocked_absent = run(setup(prior, actual, current=actual), history=(link(prior, old),), access=narrowed)
        self.assertEqual(blocked_basis, blocked_absent)
        self.assertEqual(one(blocked_basis).gaps, ("historical_process_unverified",))

    def test_unbound_or_wrong_scope_process_cannot_become_the_actual_witness(self):
        prior = decision()
        wrong = process(context=replace(CONTEXT, model="ESD-01-WRONG"))
        actual = process()
        candidate = setup(prior, wrong, actual, current=wrong)
        shown = one(run(candidate, history=(link(prior, wrong),)))
        self.assertEqual((shown.outcome, shown.gaps),
                         ("UNKNOWN", ("historical_process_unverified", "current_process_unverified")))
        strong = setup(prior, wrong, actual, current=actual)
        shown = one(run(strong, history=(link(prior, wrong), link(prior, actual))))
        self.assertEqual(shown.gaps, ("historical_process_unverified",))
        tampered = replace(actual, value=k.Fact("fact", "rewritten unpinned content"))
        swapped = replace(strong[1][-1], record=tampered)
        shown = one(run(strong, history=(link(prior, actual),), records=(*strong[1][:-1], swapped)))
        self.assertEqual((shown.outcome, shown.gaps),
                         ("UNKNOWN", ("historical_process_unverified", "current_process_unverified")))

    def test_stable_record_and_key_order_never_promotes_historical_rejection(self):
        rejected = decision(state="rejected", identity="a-rejected")
        retained = decision(identity="z-retained")
        extra_subject = "stable:other requested slot"
        another = decision(subject=extra_subject, identity="similar nickname")
        actual = process()
        current, rows, proofs = setup(rejected, retained, another, actual, current=actual,
                                       subjects=(SUBJECT, extra_subject))
        bindings = (link(rejected, actual), link(retained, actual), link(another, actual))
        first = run((current, rows, proofs), history=bindings)
        second = run((replace(current, subjects=(extra_subject, SUBJECT)), tuple(reversed(rows)),
                      dict(reversed(tuple(proofs.items())))), history=tuple(reversed(bindings)))
        self.assertEqual(first, second)
        selected = {r.record_id: r for r in first.reminders}
        self.assertEqual((selected[rejected.id].outcome, selected[rejected.id].reasons),
                         ("REEVALUATE", ("historical_rejection",)))
        self.assertEqual(selected[retained.id].outcome, "REFERENCE_ONLY")
        self.assertNotIn("current_decision", public(first))
