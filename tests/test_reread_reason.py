"""Public synthetic committed records, independent read and event pins."""
from dataclasses import asdict, replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import events, impact_trace, reread_reason as reason, reread_set
from forgepcb.event_delta import Anchor, Window
from forgepcb.project import canonical, digest


TARGET = "visible/target"
ROOT = "visible/source"
OTHER = "visible/untouched"
EXTRA = "visible/shared-policy"
MIDDLE = "visible/middle"


def fact(key, deps=(), value="base"):
    return events.Fact(key, value, deps)


def snap(*facts, project="public project", domain="native", revision="base"):
    return events.Snapshot(project, revision, domain, tuple(facts))


def edit(before, revision, *facts, remove=()):
    index = before.index()
    for key in remove:
        del index[key]
    index.update((f.object_id, f) for f in facts)
    return replace(before, revision=revision, facts=tuple(index.values()))


def commit(log, after, label):
    item = events.EngineeringEvent(label, "operation:" + label, len(log.events) + 1,
                                   "synthetic action", log.head(after.snapshot_kind), after,
                                   log.events[-1].event_id if log.events else None)
    log.append(item)
    return item


def event_pin(item, display=True):
    return reason.EventPin(item.sequence, sha256(item.dumps().encode("utf-8")).hexdigest(), display)


def data(first, last, log, specs, *, evidence=(), visible=(), pins=None, sources=None):
    window = Window(Anchor.of(first), Anchor.of(last))
    inventory = reread_set.Inventory("public reader", 3, window.since, tuple(
        reread_set.Read(target, keys, reread_set.read_fingerprint(first, target, keys))
        for target, keys in specs))
    access = reread_set.Access(inventory.reader_id, 4, window, log.checkpoint,
                               tuple(t for t, _ in specs), evidence,
                               tuple(t.object_id for t, _ in specs), inventory.fingerprint)
    proof = reason.Disclosure(access.reader_id, access.generation, window, access.checkpoint,
                              tuple(event_pin(e) for e in log.events if e.after.snapshot_kind == first.snapshot_kind)
                              if pins is None else pins, visible, sources)
    return reason.Access(access, proof), inventory


def run(log, current, inputs, **kwargs):
    scope, inventory = inputs
    return reason.read(log, current, **({"current_access": scope, "prior_reads": inventory} | kwargs))


def row(result, key=TARGET):
    return next(r for r in result.rows if r.object_id == key)


def show(report):
    return canonical(asdict(report))


class RereadReasonTests(unittest.TestCase):
    def test_deleted_then_restored_earliest_is_committed_deletion_not_latest(self):
        base = snap(fact(TARGET), fact(OTHER))
        gone = edit(base, "delete-v", remove=(TARGET,))
        again = edit(gone, "restore-v", fact(TARGET))
        logical = snap(fact(OTHER), domain="logical")
        log = events.EventLog(base, logical)
        foreign = commit(log, edit(logical, "silent-other-domain", fact(OTHER, value="v2")), "hidden-domain-event")
        first = commit(log, gone, "known-delete")
        commit(log, again, "known-restore")
        inputs = data(base, again, log, ((reread_set.Target(TARGET), (TARGET,)),
                                         (reread_set.Target(OTHER), (OTHER,))), visible=(TARGET, OTHER))
        self.assertEqual(events.impact(base, again).changed_ids, ())
        stored = log.dumps()
        sign = log.checkpoint
        rebuilt = events.EventLog.loads(stored, expected=sign)
        for actual in (log, rebuilt):
            with patch.object(reread_set, "compare", wraps=reread_set.compare) as compare, \
                 patch.object(impact_trace, "explain", wraps=impact_trace.explain) as trace:
                result = run(actual, again, inputs)
            compare.assert_called_once()
            trace.assert_called_once()
            self.assertEqual(trace.call_args.args[0], first)
            self.assertEqual(row(result), reason.Row(TARGET, "OBSERVED", "REREAD",
                reason.Cause("known-delete", TARGET, "changed", "deleted",
                             (impact_trace.Locator("before", "base", TARGET),), None)))
            self.assertEqual(row(result, OTHER), reason.Row(OTHER, "OBSERVED", "REUSABLE"))
            self.assertNotIn(foreign.event_id, show(result))
            self.assertNotIn("known-restore", show(result))
            self.assertNotIn(sign, show(result))
            self.assertEqual(actual.dumps(), stored)

    def test_window_starts_at_the_real_old_read_not_at_project_genesis(self):
        genesis = snap(fact(TARGET), fact(OTHER), revision="genesis")
        before = edit(genesis, "read", fact(TARGET, value="old read"))
        after = edit(before, "next", fact(TARGET, value="changed"))
        log = events.EventLog(genesis)
        initial = commit(log, before, "operation-before-old-read")
        next_event = commit(log, after, "valid-window-cause")
        inputs = data(before, after, log, ((reread_set.Target(TARGET), (TARGET,)),),
                      visible=(TARGET,), pins=(event_pin(next_event),))
        result = run(log, after, inputs)
        self.assertEqual(row(result).first_cause.event_id, next_event.event_id)
        self.assertNotIn(initial.event_id, show(result))

    def test_same_revision_labels_on_other_branch_domain_or_project_are_not_proof(self):
        before = snap(fact(TARGET), fact(OTHER))
        after = edit(before, "same-v", fact(TARGET, value="changed"))
        log = events.EventLog(before)
        entry = commit(log, after, "visible-cause")
        inputs = data(before, after, log, ((reread_set.Target(TARGET), (TARGET,)),), visible=(TARGET,))
        authority, inventory = inputs
        for twin in (edit(before, after.revision, fact(TARGET, value="different content")),
                     replace(after, project_id="close but different"),
                     replace(after, snapshot_kind="logical")):
            with self.subTest(twin=twin.project_id, domain=twin.snapshot_kind):
                self.assertEqual(run(log, twin, inputs), reason.Report("BLOCKED", "current_scope_mismatch"))
        alternate = events.EventLog(before)
        commit(alternate, after, "same-snapshots-different-operation")
        self.assertEqual(run(alternate, after, inputs), reason.Report("UNKNOWN", "history_unverified"))
        # Even the correct position and snapshots do not make an independent
        # event pin from the other branch a matching disclosure.
        foreign_pin = event_pin(alternate.events[0])
        incomplete = replace(authority, disclosure=replace(authority.disclosure, events=(foreign_pin,)))
        self.assertEqual(run(log, after, inputs, current_access=incomplete),
                         reason.Report("REVIEWED", "selected_targets", (reason.Row(TARGET, "OBSERVED", "REREAD"),)))
        self.assertEqual(row(run(log, after, inputs)).first_cause.event_id, entry.event_id)
        self.assertEqual(row(run(log, after, inputs, prior_reads=None)), reason.Row(TARGET, "OBSERVED", "REREAD"))
        wrong_row = replace(inventory.reads[0], facts_sha256=digest("independently pinned, but wrong"))
        wrong_inventory = replace(inventory, reads=(wrong_row,))
        new_scope = replace(authority, compare=replace(authority.compare, prior_sha256=wrong_inventory.fingerprint))
        self.assertEqual(row(run(log, after, inputs, current_access=new_scope, prior_reads=wrong_inventory)),
                         reason.Row(TARGET, "OBSERVED", "REREAD"))

    def test_unopened_or_undisclosable_prefix_and_incomplete_graph_never_claim_later_first(self):
        base = snap(fact(TARGET, (MIDDLE,)), fact(MIDDLE, (ROOT,)), fact(ROOT), fact(OTHER))
        ordinary = edit(base, "r1", fact(OTHER, value="irrelevant first"))
        affected = edit(base, "r1", fact(ROOT, value="changed first"))
        incomplete = edit(base, "r1", events.Fact(OTHER, "unproved dependencies", None))
        scopes = ((reread_set.Target(TARGET), (TARGET, ROOT, MIDDLE)),)
        for between, first_matters in ((ordinary, False), (affected, True), (incomplete, True)):
            with self.subTest(first_matters=first_matters, between=between):
                last = edit(between, "r2", fact(TARGET, (MIDDLE,), "new target"),
                            fact(OTHER, value="closing restored state"))
                log = events.EventLog(base)
                first = commit(log, between, "not-listed-or-disclosed")
                latter = commit(log, last, "known-later")
                scope, inventory = data(base, last, log, scopes, evidence=(ROOT, MIDDLE),
                                        visible=(TARGET, ROOT, MIDDLE), pins=(event_pin(latter),))
                native_dumps = events.EngineeringEvent.dumps

                def refuses_unopened(event):
                    if event == first:
                        raise AssertionError("ungranted event body examined")
                    return native_dumps(event)

                with patch.object(events.EngineeringEvent, "dumps", refuses_unopened):
                    hidden = run(log, last, (scope, inventory))
                self.assertEqual(row(hidden), reason.Row(TARGET, "OBSERVED", "REREAD"))
                authorized = replace(scope, disclosure=replace(scope.disclosure,
                                     events=(event_pin(first, False), event_pin(latter))))
                shown = run(log, last, (authorized, inventory))
                if first_matters:
                    self.assertEqual(shown, hidden)
                else:
                    self.assertEqual(row(shown).first_cause.event_id, latter.event_id)
                self.assertNotIn(first.event_id, show(shown))
                self.assertNotIn("irrelevant first", show(shown))

    def test_true_gap_invalidates_the_history_even_if_the_current_head_still_matches(self):
        base = snap(fact(TARGET), fact(OTHER))
        after = edit(base, "r1", fact(TARGET, value="change"))
        log = events.EventLog(base)
        entry = commit(log, after, "expected")
        inputs = data(base, after, log, ((reread_set.Target(TARGET), (TARGET,)),), visible=(TARGET,))
        self.assertEqual(row(run(log, after, inputs)).first_cause.event_id, entry.event_id)
        gap = events.EngineeringEvent("not signed", "later edit", 3, "test", after,
                                      edit(after, "gap-head", fact(OTHER, value="changed")), entry.event_id)
        with self.assertRaises(ValueError):
            log.append(gap)
        self.assertEqual(log.head("native"), after)
        with patch.object(impact_trace, "explain", side_effect=AssertionError("unverified history")):
            self.assertEqual(run(log, after, inputs), reason.Report("UNKNOWN", "history_unverified"))

    def test_hidden_bridge_varies_without_changing_authorized_output(self):
        rendered = []
        for hidden in (("private/middle-one",), ("private/middle-different", "private/second-bridge")):
            bridge = tuple(fact(key, ((ROOT, *hidden)[i],), value="private fact")
                           for i, key in enumerate(hidden))
            base = snap(fact(TARGET, (hidden[-1],)), fact(ROOT), *bridge)
            after = edit(base, "r1", fact(ROOT, value="source changes"))
            log = events.EventLog(base)
            event = commit(log, after, "event-with-restricted-graph")
            specs = ((reread_set.Target(TARGET), (TARGET, ROOT, *hidden)),)
            authority, inventory = data(base, after, log, specs, evidence=(ROOT, *hidden),
                                        visible=(TARGET, ROOT))
            opaque = run(log, after, (authority, inventory))
            self.assertEqual(row(opaque), reason.Row(TARGET, "OBSERVED", "REREAD"))
            granted = replace(authority, disclosure=replace(authority.disclosure, visible_ids=(TARGET, ROOT, *hidden)))
            observed = row(run(log, after, (granted, inventory))).first_cause
            self.assertEqual(observed.event_id, event.event_id)
            self.assertEqual(tuple(e.consumer_id for e in observed.witness.edges), (*hidden, TARGET))
            self.assertNotIn(event.event_id, show(opaque))
            self.assertNotIn("private", show(opaque))
            rendered.append(show(opaque))
        self.assertEqual(*rendered)

    def test_actual_merged_only_witness_is_not_a_physical_old_or_new_path(self):
        r, x, y = ROOT, "visible/X", "visible/Y"
        old = snap(fact(r), fact(x, (r,)), fact(y), fact(TARGET, (y,)))
        new = edit(old, "r1", fact(r, value="change"), fact(x), fact(y, (x,)))
        log = events.EventLog(old)
        entry = commit(log, new, "union-only")
        inputs = data(old, new, log, ((reread_set.Target(TARGET), (TARGET, y)),),
                      evidence=(r, x, y), visible=(r, x, y, TARGET), sources=(r,))
        result = run(log, new, inputs, edge_limit=3)
        from_union = row(result).first_cause
        self.assertEqual(from_union.event_id, entry.event_id)
        self.assertEqual(from_union.witness.temporal_support, "merged_only")
        self.assertEqual([(e.source_id, e.consumer_id, tuple(loc.side for loc in e.evidence))
                          for e in from_union.witness.edges],
                         [(r, x, ("before",)), (x, y, ("after",)), (y, TARGET, ("before", "after"))])
        self.assertFalse(any(r in [loc.object_id for loc in e.evidence] for e in from_union.witness.edges))
        self.assertEqual(row(run(log, new, inputs, edge_limit=2)), reason.Row(TARGET, "OBSERVED", "REREAD"))

    def test_independent_read_root_delete_restore_is_not_a_fictitious_edge_to_the_target(self):
        base = snap(fact(TARGET), fact(EXTRA))
        gone = edit(base, "r1", remove=(EXTRA,))
        current = edit(gone, "r2", fact(EXTRA))
        log = events.EventLog(base)
        entry = commit(log, gone, "shared-fact-withdrawn")
        commit(log, current, "read-root-restored")
        target = reread_set.Target(TARGET, (EXTRA,))
        inputs = data(base, current, log, ((target, (EXTRA, TARGET)),),
                      evidence=(EXTRA,), visible=(EXTRA, TARGET))
        self.assertNotIn(TARGET, events.impact(base, gone).observe_ids)
        report = run(log, current, inputs)
        cause = row(report).first_cause
        self.assertEqual(cause, reason.Cause(entry.event_id, EXTRA, "changed", "deleted",
                                            (impact_trace.Locator("before", "base", EXTRA),), None))
        withdrawn = replace(inputs[0], disclosure=replace(inputs[0].disclosure, visible_ids=(TARGET,)))
        self.assertEqual(row(run(log, current, inputs, current_access=withdrawn)),
                         reason.Row(TARGET, "OBSERVED", "REREAD"))

    def test_additional_unrelated_large_network_does_not_add_rows_or_change_witness(self):
        reports = []
        for n in (0, 360):
            net = "unapproved/net-root"
            injected = tuple(fact(f"unapproved/{i:04}", (net,)) for i in range(n))
            base = snap(fact(TARGET, (ROOT,)), fact(ROOT), fact(net), *injected)
            middle = edit(base, "r1", fact(net, value="irrelevant change"))
            last = edit(middle, "r2", fact(net, value="different again"), fact(ROOT, value="relevant"))
            log = events.EventLog(base)
            # First event is authorized for verification only; no output reason depends on its name.
            preceding = commit(log, middle, f"do-not-display-noise-{n}")
            cause = commit(log, last, "same-public-cause")
            inputs = data(base, last, log, ((reread_set.Target(TARGET), (TARGET, ROOT)),),
                          evidence=(ROOT,), visible=(TARGET, ROOT),
                          pins=(event_pin(preceding, False), event_pin(cause)))
            reports.append(show(run(log, last, inputs)))
            self.assertEqual(len(events.impact(middle, last).observe_ids), n + 3)
            self.assertNotIn("unapproved", reports[-1])
            self.assertNotIn("do-not-display", reports[-1])
        self.assertEqual(*reports)

    def test_permission_epoch_or_window_mismatch_cannot_reuse_old_disclosure(self):
        base = snap(fact(TARGET), fact(OTHER))
        new = edit(base, "r1", fact(TARGET, value="edit"))
        log = events.EventLog(base)
        commit(log, new, "only-disclose-when-current")
        authority, inventory = data(base, new, log, ((reread_set.Target(TARGET), (TARGET,)),), visible=(TARGET,))
        self.assertIsNotNone(row(run(log, new, (authority, inventory))).first_cause)
        proof = authority.disclosure
        candidates = (None, replace(proof, reader_id="different reader"),
                      replace(proof, generation=authority.compare.generation - 1),
                      replace(proof, checkpoint=digest("different checkpoint")),
                      replace(proof, window=Window(proof.window.through, proof.window.through)))
        with patch.object(impact_trace, "explain", side_effect=AssertionError("no current event disclosure")):
            self.assertEqual(run(log, new, (authority, inventory), current_access=None),
                             reason.Report("BLOCKED", "current_access_unavailable"))
            for candidate in candidates:
                result = run(log, new, (replace(authority, disclosure=candidate), inventory))
                self.assertEqual(row(result), reason.Row(TARGET, "OBSERVED", "REREAD"))
            empty = replace(authority.compare, targets=(), reference_ids=())
            self.assertEqual(run(log, new, (replace(authority, compare=empty), inventory)),
                             reason.Report("REVIEWED", "selected_targets"))
        read_only = replace(authority.compare, reference_ids=())
        self.assertEqual(row(run(log, new, (replace(authority, compare=read_only), inventory))),
                         reason.Row(TARGET, "OBSERVED", "REREAD"))
        self.assertEqual(log.head("native"), new)
