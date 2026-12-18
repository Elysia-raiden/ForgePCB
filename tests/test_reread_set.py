"""Pinned public synthetic snapshots, actual committed EventLog and impact."""
from dataclasses import asdict, replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import events, reread_set as reread
from forgepcb.event_delta import Access as CursorAccess, Anchor, Cursor, Window
from forgepcb.project import digest


BOARD = "public demo"
T, B, D = "part/trace-A", "part/other-B", "part/deleted-D"
N, M, U = "fact/near-consumer", "fact/middle", "fact/shared-outside-targets"
START = "revision-0"


def fact(key, value=None, deps=()):
    return events.Fact(key, value or ("read:" + key), deps)


def snap(revision, *facts, project=BOARD, domain="native"):
    return events.Snapshot(project, revision, domain, tuple(facts))


def change(prior, revision, *replacement, delete=()):
    new = prior.index()
    for key in delete:
        del new[key]
    new.update((f.object_id, f) for f in replacement)
    return snap(revision, *new.values(), project=prior.project_id, domain=prior.snapshot_kind)


def commit(log, after):
    last = log.events[-1].event_id if log.events else None
    n = len(log.events) + 1
    entry = events.EngineeringEvent(f"event:{n}", f"operation:{n}", n, "public:edit", log.head(after.snapshot_kind),
                                    after, last)
    return log.append(entry)


def read(snapshot, target, *actually_read):
    return reread.Read(target, actually_read, reread.read_fingerprint(snapshot, target, actually_read))


def scenario(before, *rest, targets, records=(), evidence=(), references=None, reader="local-agent"):
    log = events.EventLog(before)
    for after in rest:
        commit(log, after)
    current = log.head(before.snapshot_kind)
    window = Window(Anchor.of(before), Anchor.of(current))
    inventory = reread.Inventory(reader, 1, window.since, records)
    ids = tuple(t.object_id for t in targets)
    access = reread.Access(reader, 2, window, log.checkpoint, targets, evidence,
                           ids if references is None else references, inventory.fingerprint)
    return log, current, inventory, access


def compare(case, **overrides):
    log, current, inventory, access = case
    return reread.compare(log, current, **({"current_access": access, "prior_reads": inventory} | overrides))


def rows(result):
    return {r.object_id: r for r in result.rows}


def public(result):
    return json.dumps(asdict(result), ensure_ascii=False)


class RereadSetTests(TestCase):
    def test_real_mid_dependency_deletion_invalidates_old_read_and_does_not_leak_middle(self):
        before = snap(START, fact(T, deps=(N,)), fact(N, deps=(M,)), fact(M, deps=(U,)), fact(U), fact(B), fact(D))
        after = change(before, "revision-1", fact(N, deps=(U,)), delete=(M, D))
        targets = tuple(reread.Target(k) for k in (B, D, T))
        witness = (read(before, targets[2], T, N, M, U), read(before, targets[1], D), read(before, targets[0], B))
        case = scenario(before, after, targets=targets, records=witness, evidence=(U, M, N))
        log, actual, _, _ = case
        pin = log.checkpoint
        with patch.object(events, "impact", wraps=events.impact) as impact:
            shown = compare(case)
        self.assertEqual(shown.status, "REVIEWED")
        self.assertTrue(any(c.args[:2] == (before, after) for c in impact.call_args_list))
        exact = events.impact(before, after)
        self.assertIn(M, exact.changed_ids)
        self.assertNotIn(T, exact.changed_ids)
        self.assertIn(T, exact.observe_ids)
        self.assertEqual(rows(shown), {
            B: reread.Row(B, "OBSERVED", "REUSABLE", "verified_unchanged_read"),
            D: reread.Row(D, "ABSENT", "REREAD", "target_changed"),
            T: reread.Row(T, "OBSERVED", "REREAD", "read_dependencies_changed"),
        })
        for hidden in (M, U, N, pin, "event:1", "operation:1", "read:" + B):
            self.assertNotIn(hidden, public(shown))
        self.assertEqual(log.head("native"), actual)
        self.assertEqual(log.checkpoint, pin)
        self.assertEqual(len(log.events), 1)

    def test_shared_extra_root_outside_targets_invalidates_with_equal_target_and_no_local_edge(self):
        before = snap(START, fact(T), fact(B), fact(U, deps=(M,)), fact(M))
        after = change(before, "revision-1", fact(M, "new authority value"))
        primary, other = reread.Target(T, (U,)), reread.Target(B)
        case = scenario(before, after, targets=(primary, other),
                        records=(read(before, primary, T, U, M), read(before, other, B)), evidence=(M, U))
        self.assertEqual(before.index()[T], after.index()[T])
        impact = events.impact(before, after)
        self.assertNotIn(T, impact.observe_ids)
        self.assertIn(U, impact.observe_ids)
        shown = compare(case)
        self.assertEqual(rows(shown)[T], reread.Row(T, "OBSERVED", "REREAD", "read_dependencies_changed"))
        self.assertEqual(rows(shown)[B].outcome, "REUSABLE")
        self.assertNotIn(U, public(shown))
        self.assertNotIn(M, public(shown))

        other_now = replace(case[3], evidence_ids=(U,))
        withheld = compare(case, current_access=other_now)
        self.assertEqual(rows(withheld)[T],
                         reread.Row(T, "OBSERVED", "UNKNOWN", "dependency_evidence_unavailable"))

    def test_mid_window_aba_invalidates_even_when_the_current_closure_matches(self):
        before = snap(START, fact(T, deps=(N,)), fact(N, deps=(M,)), fact(M, deps=(U,)), fact(U), fact(B))
        between = change(before, "revision-1", fact(N, deps=(U,)), delete=(M,))
        after = change(between, "revision-2", fact(N, deps=(M,)), fact(M, deps=(U,)))
        target, other = reread.Target(T), reread.Target(B)
        case = scenario(before, between, after, targets=(target, other),
                        records=(read(before, target, M, U, T, N), read(before, other, B)), evidence=(U, M, N))
        self.assertEqual(events.impact(before, after).observe_ids, ())
        self.assertEqual(reread.read_fingerprint(before, target, (T, N, M, U)),
                         reread.read_fingerprint(after, target, (T, N, M, U)))
        shown = compare(case)
        self.assertEqual(rows(shown)[T].outcome, "REREAD")
        self.assertEqual(rows(shown)[B].outcome, "REUSABLE")

        # The same graph and most recent event are not a complete old window.
        _, current, inventory, scope = case
        incomplete = events.EventLog(between)
        commit(incomplete, current)
        false_window = replace(scope, checkpoint=incomplete.checkpoint)
        self.assertEqual(reread.compare(incomplete, current, current_access=false_window, prior_reads=inventory),
                         reread.Report("UNKNOWN", "history_unverified"))

    def test_authorized_independent_root_aba_requires_reread_without_revealing_the_root(self):
        extra = "fact/independent-read-root"
        before = snap(START, fact(T, deps=(M,)), fact(M, deps=(U,)), fact(U), fact(extra), fact(B))
        between = change(before, "revision-1", fact(B, "only unrelated text"), delete=(extra,))
        after = change(between, "revision-2", before.index()[extra])
        stable = change(before, "revision-1", fact(B, "only unrelated text"))
        target = reread.Target(T, (extra,))
        witness = read(before, target, T, M, U, extra)
        case = scenario(before, between, after, targets=(target,), records=(witness,), evidence=(M, U, extra))
        control = scenario(before, stable, targets=(target,), records=(witness,), evidence=(M, U, extra))
        for transition in ((before, between), (between, after)):
            impact = events.impact(*transition)
            self.assertFalse(impact.full_recheck)
            self.assertIn(extra, impact.changed_ids)
            self.assertNotIn(T, impact.observe_ids)
        self.assertEqual(reread.read_fingerprint(after, target, witness.dependencies), witness.facts_sha256)
        expected = reread.Row(T, "OBSERVED", "REREAD", "read_dependencies_changed")
        self.assertEqual(rows(compare(control))[T].outcome, "REUSABLE")
        report = compare(case)
        self.assertEqual(rows(report), {T: expected})
        self.assertNotIn(extra, public(report))
        self.assertNotIn(before.index()[extra].value_ref, public(report))
        log, current, inventory, access = case
        restored = events.EventLog.loads(log.dumps(), expected=access.checkpoint)
        self.assertEqual(reread.compare(restored, current, current_access=access, prior_reads=inventory), report)

    def test_authorized_reportable_and_supporting_roles_are_equivalent_during_root_aba(self):
        extra = "fact/authorized-independent-plan"
        old_root = fact(extra)
        before = snap(START, fact(T, deps=(M,)), fact(M), old_root, fact(B))
        between = change(before, "revision-1", fact(B, "updated"), delete=(extra,))
        after = change(between, "revision-2", old_root)
        clean = change(before, "revision-1", fact(B, "updated"))
        target, reportable = reread.Target(T, (extra,)), reread.Target(extra)
        witness = (read(before, target, T, M, extra), read(before, reportable, extra))
        case = scenario(before, between, after, targets=(target,), records=witness, evidence=(M, extra))
        self.assertTrue(all(item.complete for item in (before, between, after)))
        self.assertIn(extra, events.impact(before, between).changed_ids)
        self.assertNotIn(T, events.impact(before, between).observe_ids)
        self.assertEqual(reread.read_fingerprint(after, target, (T, M, extra)), witness[0].facts_sha256)

        support = compare(case)
        self.assertEqual(rows(support)[T], reread.Row(T, "OBSERVED", "REREAD", "read_dependencies_changed"))
        self.assertNotIn(extra, public(support))
        direct = replace(case[3], targets=(target, reportable), reference_ids=(T, extra), evidence_ids=(M,))
        with_both_roles = replace(direct, evidence_ids=(M, extra))
        detected = compare(case, current_access=direct)
        self.assertEqual(detected, compare(case, current_access=with_both_roles))
        self.assertEqual(rows(detected)[T], rows(support)[T])
        self.assertEqual(rows(detected)[extra], reread.Row(extra, "OBSERVED", "REREAD", "target_changed"))
        self.assertNotIn(old_root.value_ref, public(detected))

        normal = scenario(before, clean, targets=(target, reportable), records=witness, evidence=(M,))
        self.assertEqual({r.outcome for r in compare(normal).rows}, {"REUSABLE"})
        unapproved = compare(case, current_access=replace(case[3], evidence_ids=(M,)))
        self.assertEqual(rows(unapproved)[T].reason, "dependency_evidence_unavailable")
        self.assertNotIn(extra, public(unapproved))
        missing_old = replace(case[2], reads=(witness[1],))
        result = compare(case, prior_reads=missing_old, current_access=replace(direct,
                         prior_sha256=missing_old.fingerprint))
        self.assertEqual(rows(result)[T].reason, "prior_read_unverified")

    def test_independent_root_aba_without_current_authority_or_full_window_witness_stays_unknown(self):
        extra, hidden = "fact/independent-read-root", "fact/hidden-middle"
        before = snap(START, fact(T, deps=(M,)), fact(M), fact(extra), fact(hidden), fact(B))
        between = change(before, "revision-1", fact(B, "only unrelated text"), delete=(extra,))
        after = change(between, "revision-2", before.index()[extra])
        target = reread.Target(T, (extra,))
        witness = read(before, target, T, M, extra)
        evidence = (M, extra)
        case = scenario(before, between, after, targets=(target,), records=(witness,), evidence=evidence)
        log, current, inventory, access = case
        unpinned = replace(access, prior_sha256=None)
        wrong_scope = reread.Target(T)
        wrong_target = read(before, wrong_scope, T, M)
        narrowed = replace(access, evidence_ids=(M,))
        for old in (replace(inventory, reads=(replace(witness, dependencies=(T, M)),)),
                    replace(inventory, reads=(replace(witness, facts_sha256=digest("wrong witness")),)),
                    replace(inventory, reads=(wrong_target,)),
                    replace(inventory, snapshot=Anchor.of(between))):
            with self.subTest(old=old):
                pinned = replace(access, prior_sha256=old.fingerprint)
                self.assertEqual(rows(compare(case, prior_reads=old, current_access=pinned))[T],
                                 reread.Row(T, "OBSERVED", "UNKNOWN", "prior_read_unverified"))
        for grant in (unpinned, narrowed):
            result = compare(case, current_access=grant)
            self.assertEqual(rows(result)[T].outcome, "UNKNOWN")
            self.assertNotIn(extra, public(result))

        # Complete snapshots and legitimate deletion do not permit ignoring a
        # hidden intermediate edge on any still-present root.
        for middle in ((change(between, between.revision, fact(M, deps=(hidden,))),),
                       (change(before, "revision-new-edge", fact(extra, deps=(hidden,))), between)):
            self.assertTrue(all(snapshot.complete for snapshot in middle))
            unresolved = scenario(before, *middle, after, targets=(target,), records=(witness,), evidence=evidence)
            result = compare(unresolved)
            self.assertEqual(rows(result)[T],
                             reread.Row(T, "OBSERVED", "UNKNOWN", "dependency_evidence_unavailable"))
            self.assertNotIn(hidden, public(result))
            self.assertNotIn(extra, public(result))

        lost = scenario(before, between, targets=(target,), records=(witness,), evidence=evidence)
        self.assertEqual(rows(compare(lost))[T].outcome, "UNKNOWN")
        recent = events.EventLog(between)
        commit(recent, current)
        self.assertEqual(reread.compare(recent, current, current_access=replace(access, checkpoint=recent.checkpoint),
                                        prior_reads=inventory), reread.Report("UNKNOWN", "history_unverified"))
        gap = events.EngineeringEvent("lost-parent", "op", 4, "edit", current,
                                      change(current, "revision-3", fact(B, "a new title")), log.events[-1].event_id)
        with self.assertRaises(ValueError):
            log.append(gap)
        self.assertEqual(compare(case), reread.Report("UNKNOWN", "history_unverified"))

    def test_unrelated_large_net_not_selected_and_results_independent_of_order(self):
        net = "outside/large-net"
        many = tuple(fact(f"outside/consumer/{i:04}", deps=(net,)) for i in range(800))
        before = snap(START, fact(T, deps=(M,)), fact(M), fact(net), fact(B), *many)
        after = change(before, "revision-1", fact(net, "outside confidential value"))
        impact = events.impact(before, after)
        self.assertEqual(len(impact.observe_ids), 801)
        target, other = reread.Target(T), reread.Target(B)
        records = (read(before, target, T, M), read(before, other, B))
        case = scenario(before, after, targets=(target, other), records=records, evidence=(M,))
        opposite = scenario(replace(before, facts=tuple(reversed(before.facts))),
                            replace(after, facts=tuple(reversed(after.facts))), targets=(other, target),
                            records=tuple(reversed(records)), evidence=(M,))
        expected = compare(case)
        self.assertEqual(expected, compare(opposite))
        self.assertEqual({r.outcome for r in expected.rows}, {"REUSABLE"})
        self.assertNotIn("outside/", public(expected))
        self.assertNotIn("801", public(expected))

    def test_pinned_partial_or_wrong_old_read_is_not_evidence_of_unchanged_content(self):
        before = snap(START, fact(T, deps=(M,)), fact(M, deps=(U,)), fact(U), fact(B))
        after = change(before, "revision-1", fact(B, "unrelated"))
        target = reread.Target(T)
        complete = read(before, target, T, M, U)
        case = scenario(before, after, targets=(target,), records=(complete,), evidence=(M, U))
        self.assertEqual(rows(compare(case))[T].outcome, "REUSABLE")
        self.assertEqual(reread.read_fingerprint(before, target, (T, M, U)), complete.facts_sha256)
        with self.assertRaises(ValueError):
            reread.read_fingerprint(before, target, (T, M))
        for records in ((replace(complete, dependencies=(T, M)),),
                        (replace(complete, facts_sha256=digest("wrong old digest")),),
                        (replace(complete, dependencies=(T, M, U, B)),), ()):
            with self.subTest(records=records):
                partial = replace(case[2], reads=records)
                observed = compare(case, prior_reads=partial,
                                   current_access=replace(case[3], prior_sha256=partial.fingerprint))
                self.assertEqual(rows(observed)[T], reread.Row(T, "OBSERVED", "UNKNOWN", "prior_read_unverified"))
        other_reader = replace(case[2], reader_id="separate agent")
        self.assertEqual(rows(compare(case, prior_reads=other_reader,
                                      current_access=replace(case[3], prior_sha256=other_reader.fingerprint)))[T].outcome,
                         "UNKNOWN")
        new_target = reread.Target(T, (B,))
        changed_roots = replace(case[3], targets=(new_target,), evidence_ids=(M, U, B))
        self.assertEqual(rows(compare(case, current_access=changed_roots))[T].outcome, "REREAD")

    def test_cycles_are_stable_and_unknown_relations_never_make_reuse(self):
        before = snap(START, fact(T, deps=(M,)), fact(M, deps=(T,)), fact(B), fact(U))
        after = change(before, "revision-1", fact(B, "outside"), fact(U, "unknown private value", None))
        target = reread.Target(T)
        witness = (read(before, target, M, T),)
        normal = scenario(before, change(before, "revision-1", fact(B, "outside")),
                          targets=(target,), records=witness, evidence=(M,))
        self.assertEqual(rows(compare(normal))[T].outcome, "REUSABLE")
        case = scenario(before, after, targets=(target,), records=witness, evidence=(M,))
        self.assertTrue(events.impact(before, after).full_recheck)
        result = compare(case)
        self.assertEqual(rows(result)[T], reread.Row(T, "OBSERVED", "UNKNOWN", "dependency_evidence_unavailable"))
        self.assertNotIn(U, public(result))
        self.assertNotIn("private value", public(result))

    def test_hidden_relevant_facts_are_not_exposed_through_positive_or_negative_classification(self):
        before = snap(START, fact(T, deps=(U,)), fact(U), fact(B))
        target = reread.Target(T)
        witness = (read(before, target, T, U),)
        cases = (scenario(before, change(before, "revision-1", fact(U, "inaccessible changed")),
                          targets=(target,), records=witness),
                 scenario(before, change(before, "revision-1", fact(B, "inaccessible unrelated changed")),
                          targets=(target,), records=witness))
        one, two = tuple(compare(case) for case in cases)
        self.assertEqual(one, two)
        self.assertEqual(rows(one)[T].outcome, "UNKNOWN")
        self.assertNotIn(U, public(one))

    def test_current_permission_revocation_or_narrowing_does_not_restore_it_from_old_receipts_or_cursor(self):
        before = snap(START, fact(T, deps=(M,)), fact(M), fact(B), fact(U))
        after = change(before, "revision-1", fact(U, "edit"))
        target, other = reread.Target(T), reread.Target(B)
        case = scenario(before, after, targets=(other, target), evidence=(M,),
                        records=(read(before, target, M, T), read(before, other, B)))
        _, _, _, grant = case
        for non_grant in (None, Cursor(digest("old"), 3, digest("position")),
                          CursorAccess("local-agent", 2, grant.window, (T, B))):
            with self.subTest(non_grant=non_grant):
                with patch.object(events, "impact", side_effect=AssertionError("cannot use old proof as access")):
                    self.assertEqual(compare(case, current_access=non_grant),
                                     reread.Report("BLOCKED", "current_access_unavailable"))
        narrowed = replace(grant, targets=(target,), reference_ids=(T,), evidence_ids=())
        result = compare(case, current_access=narrowed)
        self.assertNotIn(B, public(result))
        self.assertEqual(rows(result)[T],
                         reread.Row(T, "OBSERVED", "UNKNOWN", "dependency_evidence_unavailable"))
        read_only = replace(grant, reference_ids=())
        current = compare(case, current_access=read_only)
        self.assertEqual(rows(current)[T], reread.Row(T, "OBSERVED", "REREAD", "current_read_only"))
        empty = replace(grant, targets=(), reference_ids=())
        self.assertEqual(compare(case, current_access=empty), reread.Report("REVIEWED", "selected_targets"))

    def test_real_gap_wrong_fingerprint_and_cold_replay_require_the_independent_history_pin(self):
        before = snap(START, fact(T), fact(B))
        after = change(before, "revision-1", fact(B, "only B changed"))
        target = reread.Target(T)
        log, current, inventory, authority = scenario(before, after, targets=(target,),
                                                      records=(read(before, target, T),))
        restored = events.EventLog.loads(log.dumps(), expected=authority.checkpoint)
        self.assertEqual(reread.compare(restored, current, current_access=authority, prior_reads=inventory),
                         reread.compare(log, current, current_access=authority, prior_reads=inventory))
        different = change(after, after.revision, fact(B, "same revision name different data"))
        self.assertEqual(reread.compare(log, different, current_access=authority, prior_reads=inventory),
                         reread.Report("BLOCKED", "current_scope_mismatch"))
        wrong_pin = replace(authority, checkpoint=digest("old checkpoint"))
        self.assertEqual(reread.compare(log, current, current_access=wrong_pin, prior_reads=inventory),
                         reread.Report("UNKNOWN", "history_unverified"))
        later = change(after, "revision-2", fact(B, "actual future data"))
        gap = events.EngineeringEvent("next", "another operation", 3, "public edit", after, later, "event:1")
        with self.assertRaises(ValueError):
            log.append(gap)
        self.assertEqual(log.head("native"), current)
        self.assertEqual(reread.compare(log, current, current_access=authority, prior_reads=inventory),
                         reread.Report("UNKNOWN", "history_unverified"))

    def test_pinned_same_revision_with_no_events_still_needs_prior_reads_and_no_cross_domain(self):
        before = snap(START, fact(T))
        target = reread.Target(T)
        case = scenario(before, targets=(target,), records=(read(before, target, T),))
        self.assertEqual(rows(compare(case))[T].outcome, "REUSABLE")
        self.assertEqual(rows(compare(case, prior_reads=None))[T].outcome, "UNKNOWN")
        elsewhere = snap(START, fact(T), domain="logical")
        self.assertEqual(reread.compare(case[0], elsewhere, current_access=case[3], prior_reads=case[2]),
                         reread.Report("BLOCKED", "current_scope_mismatch"))
        future_read = replace(case[2], generation=3)
        mismatched = replace(case[3], prior_sha256=future_read.fingerprint)
        self.assertEqual(rows(compare(case, current_access=mismatched, prior_reads=future_read))[T].outcome,
                         "UNKNOWN")
