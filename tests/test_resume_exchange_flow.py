"""Q80-C02: two successive tasks exchange read requests on one isolated project."""
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from forgepcb import event_delta, events, recovery_brief, reread_set, resume_digest, resume_window
from forgepcb import revision_resume_brief as brief
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, encode, input_digest, parse, review_text
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue

from test_event_inputs import design
from test_transaction_workspace import FIRST, SECOND, SOURCES, SYMBOL


FULL = ("stackup", "title")
NARROW = ("title",)
NO_PAGE = brief.Brief("REBUILD", "rebuild_revision_window")
NO_SCOPE = brief.Brief("HOLD", "current_scope_unavailable")


class ResumeExchangeFlowTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.db = self.connect("project.sqlite")
        self.base = design(title="起始图签", thickness=5)
        self.a_target = design("2", title="任务甲", thickness=6)
        self.b_target = design("3", title="任务乙", thickness=7)
        self.a_task, self.a_reviews = self.plan("A", 1, self.base, self.a_target)
        self.w = Workspace.create(self.db, self.a_task, logical=self.base, native=FIRST)
        self.cold = Workspace(self.connect("project.sqlite"), self.w.origin)
        self.active = {}  # Synthetic trusted controller; never initialized from an earlier cursor.
        self.a_start = self.cold.recover()
        self.a_seen = self.retain(self.a_start, self.base)

    def connect(self, name):
        connection = sqlite3.connect(self.home / name)
        self.addCleanup(connection.close)
        return connection

    def plan(self, task_id, generation, before, target):
        task = TaskPackage("demo", generation, ((task_id, f"独立任务 {task_id}"),), (), SOURCES,
                           "local-fixture-v1", "run", (("logical", "stackup"), ("logical", "title"),
                                                       ("native", SYMBOL)))
        plan = ((task, before, target, f"{task_id}-commit", FULL),)
        if task_id == "B":
            plan += ((replace(task, generation=generation + 1), FIRST, SECOND,
                      "B-unconfirmed-native", (SYMBOL,)),)
        approvals, sources = {}, []
        for frame, parent, candidate, operation, objects in plan:
            rationale = "公开合成改版确认"
            raw = review_text(frame, parent, candidate, operation_id=operation, requirement_id=task_id,
                              rationale=rationale, whitelist=objects)
            evidence = Source("test-review/" + operation, str(frame.generation),
                              sha256(raw.encode("utf-8")).hexdigest())
            sources.append((evidence, raw))
            approvals[operation] = Approval("", input_digest(candidate), operation, task_id,
                                            rationale, evidence, objects)
        return replace(task, sources=SOURCES + tuple(sources)), approvals

    def retain(self, actual, known_design):
        # Retained at the original parent, before its task changes the design.
        self.assertEqual(actual["inputs"]["logical"], known_design)
        return brief.PreviouslyRead(self.w.origin, actual["task"].generation, actual["checkpoint"],
                                    event_delta.Anchor.of(known_design.snapshot()))

    def open_scope(self, reader, seen, saved, expected_design, *, ids=FULL, epoch=1, store=None):
        store = self.cold if store is None else store
        self.assertEqual(saved["inputs"]["logical"], expected_design)
        head = expected_design.snapshot()
        window = event_delta.Window(seen.anchor, event_delta.Anchor.of(head))
        pin, generation, checkpoint = saved["pin"], saved["task"].generation, saved["checkpoint"]
        grant = resume_digest.Access(event_delta.Access(reader, epoch, window, ids), checkpoint, generation)
        # Independent object list and a real empty queue for the scoped check set.
        scoped = replace(head, facts=tuple(f for f in head.facts if f.object_id in ids))
        queue = VerificationQueue(scoped, f"local-scene/{reader}", generation=generation)
        finding_scope = resume_digest.FindingScope(grant, queue, event_delta.Anchor.of(scoped))
        findings = resume_window.Findings(self.w.origin, finding_scope, digest(["empty-catalog", reader, ids]))
        recovery = recovery_brief.ReadAccess(store, "demo", ("parents", "generation", "pending", "actions"),
                                             domains=("logical",), workspace_pin=pin,
                                             operation_ids=("B-unconfirmed-native",) if reader == "B" else ())
        context = recovery_brief.CurrentContext("demo", generation, "local-model", "local-model", workspace_pin=pin)
        window_access = resume_window.Access(recovery, context, grant, seen.anchor, findings)
        scope = reread_set.Access(reader, generation, window, checkpoint, tuple(reread_set.Target(x) for x in ids))
        grant = brief.Access(window_access, seen, scope)
        self.active[reader] = grant
        return grant

    def read(self, reader, access, *, store=None, **kwargs):
        actual = self.cold if store is None else store
        return brief.read(actual, access.resume.changes.events.window,
                          current_authorization=lambda: self.active.get(reader), **kwargs)

    def book(self, saved):
        return events.EventLog.loads(saved["event_log"], expected=saved["checkpoint"])

    @staticmethod
    def change_page(log, access, **kwargs):
        grant = access.resume.changes
        return event_delta.read(log, grant.events.window, current_access=grant.events,
                                trusted_checkpoint=grant.checkpoint, **kwargs)

    def all_bytes(self):
        return {p.name: p.read_bytes() for p in self.home.iterdir() if p.is_file()}

    def apply_a(self):
        op = "A-commit"
        self.assertEqual(self.w.commit_logical(self.a_target, replace(self.a_reviews[op], pin=self.a_start["pin"]))
                         ["state"], "COMMITTED")
        after = self.cold.recover()
        self.assertEqual(tuple(e.operation_id for e in after["events"]), (op,))
        return after

    def apply_b(self, a_saved):
        task, approvals = self.plan("B", a_saved["task"].generation + 1, self.a_target, self.b_target)
        self.assertEqual(self.w.replace_task(task, expected=a_saved["pin"])["state"], "REBOUND")
        started = self.cold.recover()
        self.assertEqual((started["checkpoint"], started["event_log"]), (a_saved["checkpoint"], a_saved["event_log"]))
        self.assertNotEqual(started["pin"], a_saved["pin"])
        seen = self.retain(started, self.a_target)
        op = "B-commit"
        self.assertEqual(self.w.commit_logical(self.b_target, replace(approvals[op], pin=started["pin"]))
                         ["state"], "COMMITTED")
        after = self.cold.recover()
        a, b = self.book(after).events
        self.assertEqual((a.sequence, b.sequence, a.operation_id, b.operation_id), (1, 2, "A-commit", op))
        self.assertEqual((b.parent_event_id, b.before, b.after), (a.event_id, self.a_target.snapshot(),
                                                                 self.b_target.snapshot()))
        return seen, after, approvals

    def assert_no_new_prior(self, reader, access, expected, *, keep=None, **kwargs):
        retained = []
        result = self.read(reader, access, prior=keep, retain_prior=retained.append, **kwargs)
        self.assertEqual(result, expected)
        self.assertEqual(retained, [])

    def test_alternating_tasks_separate_identical_public_page_and_already_read_marker(self):
        a_saved = self.apply_a()
        a_scope = self.open_scope("A", self.a_seen, a_saved, self.a_target)
        before_read = self.all_bytes()
        a_kept = []
        a_first = self.read("A", a_scope, limit=1, retain_prior=a_kept.append)
        a_tail = self.read("A", a_scope, limit=1, query=a_first.next_query, prior=a_kept[0],
                           retain_prior=a_kept.append)
        a_done = a_kept[-1]
        self.assertEqual((a_first.state, a_first.changes, a_tail.state, a_tail.changes, a_tail.next_query),
                         ("READ", (brief.Change("stackup", "updated"),), "READ",
                          (brief.Change("title", "updated"),), None))
        self.assertIsNotNone(a_first.next_query)
        self.assertIsNotNone(a_done.upstream.known_view)
        self.assertEqual(self.read("A", a_scope, known_view=a_done.upstream.known_view, prior=a_done).state,
                         "NO_CHANGE")
        a_ledger = self.change_page(self.book(a_saved), a_scope, limit=1)
        self.assertEqual(a_ledger.changes[0].event_id, a_saved["events"][0].event_id)
        self.assertIsNotNone(a_ledger.next_cursor)
        self.assertEqual(self.all_bytes(), before_read)

        b_seen, b_saved, _ = self.apply_b(a_saved)
        b_scope = self.open_scope("B", b_seen, b_saved, self.b_target)
        before_read = self.all_bytes()
        b_kept = []
        b_first = self.read("B", b_scope, limit=1, retain_prior=b_kept.append)
        # Same page offset and visible content on purpose. No distinct public
        # view hash is needed to keep the independently retained task reads apart.
        self.assertEqual(b_first, a_first)
        self.assert_no_new_prior("B", b_scope, NO_PAGE, keep=a_kept[0], query=a_first.next_query, limit=1)
        self.assert_no_new_prior("B", b_scope, NO_PAGE, keep=a_done, known_view=a_done.upstream.known_view)
        self.assert_no_new_prior("A", a_scope, NO_PAGE, keep=b_kept[0], query=b_first.next_query, limit=1)
        self.assert_no_new_prior("A", a_scope, NO_PAGE, keep=a_kept[0], query=a_first.next_query, limit=1)

        b_tail = self.read("B", b_scope, limit=1, query=b_first.next_query, prior=b_kept[0],
                           retain_prior=b_kept.append)
        self.assertEqual(b_tail, a_tail)
        self.assertEqual(b_kept[-1].upstream.known_view, a_done.upstream.known_view)
        self.assertEqual(self.read("B", b_scope, prior=b_kept[-1], known_view=a_done.upstream.known_view).state,
                         "NO_CHANGE")
        b_log = self.book(b_saved)
        self.assertEqual(self.change_page(b_log, b_scope, limit=1, cursor=a_ledger.next_cursor),
                         event_delta.Page("STALE", "cursor_binding_mismatch"))
        b_ledger = self.change_page(b_log, b_scope, limit=1)
        last = self.change_page(b_log, b_scope, limit=1, cursor=b_ledger.next_cursor)
        self.assertEqual(b_ledger.changes + last.changes, tuple(
            event_delta.Change(key, b_saved["events"][1].event_id, "2", "3", "updated") for key in FULL))
        self.assertEqual(last.complete_through, b_scope.resume.changes.events.window.through)
        self.assertEqual(self.all_bytes(), before_read)

        # A currently admitted history window can span the two commits in
        # the raw ledger, but B's task continuation cannot borrow A's read.
        old_start = self.open_scope("B", self.a_seen, b_saved, self.b_target)
        whole = self.change_page(b_log, old_start)
        self.assertEqual(tuple(x.event_id for x in whole.changes),
                         (a_saved["events"][0].event_id,) * 2 + (b_saved["events"][1].event_id,) * 2)
        self.assert_no_new_prior("B", old_start, NO_PAGE)
        self.assertEqual(self.all_bytes(), before_read)

    def test_pending_write_is_not_a_commit_and_narrow_reopen_is_not_a_resume(self):
        b_seen, saved, approvals = self.apply_b(self.apply_a())
        full = self.open_scope("B", b_seen, saved, self.b_target)
        kept = []
        first = self.read("B", full, limit=1, retain_prior=kept.append)
        self.assertIsNotNone(first.next_query)
        self.assertEqual(first.pending_effect, "NONE")
        raw_cursor = self.change_page(self.book(saved), full, limit=1).next_cursor
        self.assertIsNotNone(raw_cursor)
        op = "B-unconfirmed-native"
        staged = self.w.write_native(SECOND, replace(approvals[op], pin=saved["pin"]))
        self.assertEqual(staged["state"], "READBACK_REQUIRED")
        current = self.cold.recover()
        self.assertEqual(current["active_operation"], op)
        staged_native = parse(self.w.copy_path(staged["copy_id"]).read_text(encoding="utf-8"))["native"]
        self.assertEqual(canonical(staged_native), canonical(encode(SECOND)))
        self.assertNotEqual(current["pin"], saved["pin"])
        self.assertEqual((current["events"], current["event_log"], current["checkpoint"]),
                         (saved["events"], saved["event_log"], saved["checkpoint"]))
        for domain in ("logical", "native"):
            self.assertEqual(input_digest(current["inputs"][domain]), input_digest(saved["inputs"][domain]))
        self.assertEqual(len(self.book(current).events), 2)
        baseline = self.all_bytes()

        self.assert_no_new_prior("B", full, NO_PAGE, keep=kept[0], query=first.next_query, limit=1)
        current_full = self.open_scope("B", b_seen, current, self.b_target)
        current_kept = []
        before_narrow = self.read("B", current_full, limit=1, retain_prior=current_kept.append)
        self.assertEqual(before_narrow.pending_effect, "UNKNOWN")
        self.assertEqual(before_narrow.next_query, first.next_query)
        valid_tail = self.read("B", current_full, limit=1, query=before_narrow.next_query, prior=current_kept[0])
        self.assertEqual((valid_tail.state, valid_tail.changes, valid_tail.pending_effect),
                         ("READ", (brief.Change("title", "updated"),), "UNKNOWN"))

        narrow = self.open_scope("B", b_seen, current, self.b_target, ids=NARROW, epoch=2)
        self.assert_no_new_prior("B", narrow, NO_PAGE, keep=current_kept[0], query=before_narrow.next_query, limit=1)
        narrow_kept = []
        fresh = self.read("B", narrow, limit=1, retain_prior=narrow_kept.append)
        self.assertEqual((fresh.state, fresh.changes, fresh.pending_effect, fresh.next_query),
                         ("READ", (brief.Change("title", "updated"),), "UNKNOWN", None))
        self.assertEqual(fresh.reads, (brief.ReadDecision("title", "OBSERVED", "REREAD", "target_changed"),))
        self.assertEqual(len(narrow_kept), 1)
        narrow_log = self.book(current)
        self.assertEqual(self.change_page(narrow_log, narrow, limit=1, cursor=raw_cursor),
                         event_delta.Page("STALE", "cursor_binding_mismatch"))
        page = self.change_page(narrow_log, narrow)
        self.assertEqual(page.changes, (event_delta.Change("title", current["events"][1].event_id, "2", "3",
                                                          "updated"),))
        for hidden in ("stackup", op, staged["copy_id"], saved["pin"], current["checkpoint"],
                       self.w.origin, current["events"][1].event_id):
            self.assertNotIn(hidden, canonical(asdict(fresh)))

        del self.active["B"]
        self.assert_no_new_prior("B", narrow, NO_SCOPE)
        self.assertEqual(event_delta.read(narrow_log, narrow.resume.changes.events.window, current_access=None,
                                          trusted_checkpoint=current["checkpoint"]),
                         event_delta.Page("BLOCKED", "access_revoked_or_missing"))
        self.assertEqual(self.all_bytes(), baseline)
        after_reads = self.cold.recover(expected=current["pin"])
        self.assertEqual((after_reads["events"], after_reads["active_copy"]),
                         (current["events"], staged["copy_id"]))

    def test_missing_middle_history_is_not_an_empty_or_completed_read(self):
        b_seen, saved, _ = self.apply_b(self.apply_a())
        good = self.open_scope("B", b_seen, saved, self.b_target)
        self.assertEqual(self.read("B", good).changes, tuple(brief.Change(key, "updated") for key in FULL))
        # In a disposable copy, lose only the restored A-commit journal row.
        # Keep the current trusted tail, all remaining rows, and exact original.
        backup = self.connect("missing.sqlite")
        self.db.backup(backup)
        with backup:
            self.assertEqual(backup.execute("DELETE FROM forge_transactions WHERE seq = 3").rowcount, 1)
        missing = Workspace(backup, self.w.origin)
        with self.assertRaisesRegex(ValueError, "事务缺号"):
            missing.recover(expected=saved["pin"])
        gap_scope = self.open_scope("B", b_seen, saved, self.b_target, store=missing)
        baseline = self.all_bytes()
        kept = []
        self.assertEqual(self.read("B", gap_scope, store=missing, retain_prior=kept.append), NO_PAGE)
        self.assertEqual(kept, [])
        # The actual second committed event is not a valid prefix by itself.
        broken_log = events.EventLog(self.base.snapshot(), FIRST.snapshot())
        with self.assertRaisesRegex(ValueError, "序号缺口"):
            broken_log.append(saved["events"][1])
        self.assertEqual(self.change_page(broken_log, gap_scope),
                         event_delta.Page("BLOCKED", "history_not_replayable"))
        self.assertEqual(self.all_bytes(), baseline)
        self.assertEqual(self.cold.recover(expected=saved["pin"])["event_log"], saved["event_log"])


if __name__ == "__main__":
    unittest.main()
