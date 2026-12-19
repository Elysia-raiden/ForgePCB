"""Q66-C10: real isolated Workspace history, existing cursors, and independently held read facts."""

from dataclasses import asdict, replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import event_delta, events, recovery_brief, reread_set, resume_digest, resume_window
from forgepcb import revision_resume_brief as handoff
from forgepcb.project import canonical, digest
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue

from test_recovery_brief import workspace_access, workspace_current
from test_resume_digest import finish, isolated, issue, request
from test_transaction_workspace import B, FIRST, LOGIC, SECOND, SOURCES, TASK, approve, review


LOCK = "an independent synthetic fixture lock reason"
ACTUAL_TASK = replace(TASK, locks=(
    ("logical", "stackup", LOCK), ("native", "net/n", "other-domain fixture lock"),
), sources=SOURCES)
ACTUAL_TASK = replace(ACTUAL_TASK, sources=SOURCES + (
    review(ACTUAL_TASK, B, "op"), review(replace(ACTUAL_TASK, generation=2), SECOND, "next"),
))
READER = "fixture stored reader"
WANTED = ("drawing", "stackup", "title")
OBLIGATIONS = tuple(reread_set.Target(key) for key in WANTED)


class RevisionResumeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def connection(self, key):
        con = sqlite3.connect(self.home / key)
        self.addCleanup(con.close)
        return con

    def files(self):
        return {p.relative_to(self.home): p.read_bytes() for p in self.home.rglob("*") if p.is_file()}

    def recorded(self, key, *, advance=True):
        hot = Workspace.create(self.connection(key), ACTUAL_TASK, logical=LOGIC, native=FIRST)
        first = hot.recover()
        snapshot = first["inputs"]["logical"].snapshot()
        # The tested controller fixture has actually read these known sets
        # from the independently accepted initial generation before the edit.
        selected = (("drawing", "title"), ("stackup",), ("title",))
        inventory = reread_set.Inventory(READER, first["task"].generation, event_delta.Anchor.of(snapshot), tuple(
            reread_set.Read(target, keys, reread_set.read_fingerprint(snapshot, target, keys))
            for target, keys in zip(OBLIGATIONS, selected, strict=True)
        ))
        retained = handoff.PreviouslyRead(hot.origin, first["task"].generation, first["checkpoint"], inventory.snapshot)
        if advance:
            result = hot.commit_logical(B, approve(first["pin"], task=ACTUAL_TASK))
            self.assertEqual(result["state"], "COMMITTED")
        return hot, Workspace(self.connection(key), hot.origin), retained, inventory

    def frame(self, cold, retained, inventory, *, ids=WANTED, epoch=3, sections=None, saved=None):
        saved = cold.recover() if saved is None else saved
        log = events.EventLog.loads(saved["event_log"], expected=saved["checkpoint"])
        snapshot = log.head(retained.anchor.domain)
        window = event_delta.Window(retained.anchor, event_delta.Anchor.of(snapshot))
        generation = saved["task"].generation
        changes = resume_digest.Access(event_delta.Access(READER, epoch, window, ids), saved["checkpoint"], generation)
        if sections is None:
            sections = ("parents", "generation", "protected", "actions", "pending")
        recovery = workspace_access(cold, saved["pin"], sections=sections, domains=("logical", "native"),
                                    lock_objects=(("logical", "stackup"), ("native", "net/n")),
                                    operation_ids=("next",))
        current = workspace_current(saved["pin"], generation=generation)
        queue, proof = isolated(changes, snapshot) if ids else (None, None)
        finding = resume_window.Findings(cold.origin, proof, digest("independent fixed scoped catalog")) if ids else None
        a = resume_window.Access(recovery, current, changes, retained.anchor, finding)
        reread = reread_set.Access(READER, generation, window, saved["checkpoint"],
                                   tuple(t for t in OBLIGATIONS if t.object_id in ids),
                                   reference_ids=ids, prior_sha256=inventory.fingerprint)
        return window, handoff.Access(a, retained, reread), queue

    @staticmethod
    def read(cold, frame, inventory=None, **kwargs):
        window, access, _ = frame
        return handoff.read(cold, window, prior_reads=inventory,
                            **(dict(current_authorization=lambda: access) | kwargs))

    def test_revision_change_real_locks_and_read_reasons_are_separate_and_read_only(self):
        hot, cold, retained, inventory = self.recorded("actual.sqlite")
        world = self.frame(cold, retained, inventory)
        before = self.files()
        original = hot.recover()
        with (patch.object(resume_window, "read", wraps=resume_window.read) as actual,
              patch.object(reread_set, "compare", wraps=reread_set.compare) as reread,
              patch.object(cold, "_append", side_effect=AssertionError("not a writer")),
              patch.object(cold, "_publish", side_effect=AssertionError("no original modifications")),
              patch.object(cold, "reconcile", side_effect=AssertionError("not a reconciler")),
              patch.object(VerificationQueue, "request", side_effect=AssertionError("not a dispatcher"))):
            result = self.read(cold, world, inventory)
        self.assertGreaterEqual(actual.call_count, 1)
        reread.assert_called_once()
        self.assertEqual(reread.call_args.args[0].dumps(), original["event_log"])
        self.assertEqual(result, handoff.Brief(
            "READ", "committed_read_only", (handoff.Change("title", "updated"),), ("stackup",),
            (handoff.ReadDecision("drawing", "OBSERVED", "REREAD", "read_dependencies_changed"),
             handoff.ReadDecision("stackup", "OBSERVED", "REUSABLE", "verified_unchanged_read"),
             handoff.ReadDecision("title", "OBSERVED", "REREAD", "target_changed")), "NONE"))
        self.assertEqual(self.read(cold, world, inventory), result)
        self.assertEqual(self.files(), before)
        self.assertEqual(hot.recover()["events"], original["events"])
        public = canonical(asdict(result))
        for hidden in (str(self.home), cold.origin, original["pin"], original["checkpoint"], LOCK,
                       "other-domain fixture lock", "net/n", inventory.fingerprint, "operation_id"):
            self.assertNotIn(hidden, public)

    def test_pending_effect_is_anonymous_and_neither_read_nor_retried(self):
        hot, cold, retained, inventory = self.recorded("pending.sqlite")
        pin = hot.recover()["pin"]
        pending = hot.write_native(SECOND, approve(pin, SECOND, "next", task=ACTUAL_TASK))
        before = self.files()
        frame = self.frame(cold, retained, inventory)
        with (patch.object(cold, "_read", wraps=cold._read) as opened,
              patch.object(cold, "write_native", side_effect=AssertionError("no retry")),
              patch.object(cold, "reconcile", side_effect=AssertionError("no reconciliation"))):
            result = self.read(cold, frame, inventory)
        self.assertEqual((result.state, result.pending_effect, result.changes),
                         ("READ", "UNKNOWN", (handoff.Change("title", "updated"),)))
        self.assertEqual({call.args for call in opened.call_args_list}, {("base",)})
        self.assertNotIn(pending["copy_id"], canonical(asdict(result)))
        self.assertEqual(self.files(), before)
        withheld = self.frame(cold, retained, inventory, sections=("parents", "generation", "protected", "actions"))
        self.assertEqual(self.read(cold, withheld, inventory), replace(result, pending_effect=None))

    def test_independent_old_inventory_must_be_currently_admitted_per_object(self):
        _, cold, retained, inventory = self.recorded("inventory.sqlite")
        window, full, _ = self.frame(cold, retained, inventory)
        wrong = replace(inventory, generation=2)
        with patch.object(reread_set, "compare", side_effect=AssertionError("no unbound prior read")):
            for value in (None, wrong):
                result = handoff.read(cold, window, current_authorization=lambda: full, prior_reads=value)
                self.assertEqual((result.state, result.reason, result.reads, result.next_query),
                                 ("HOLD", "scoped_evidence_incomplete", None, None))
                self.assertEqual(result.changes, (handoff.Change("title", "updated"),))
                self.assertEqual(result.protected, ("stackup",))
        # A separate current scope can admit a smaller independently held
        # inventory, never the previous full set repackaged as narrow.
        title = replace(inventory, reads=tuple(r for r in inventory.reads if r.target.object_id == "title"))
        narrow = self.frame(cold, retained, title, ids=("title",), epoch=4,
                            sections=("parents", "generation", "actions"))
        ok = self.read(cold, narrow, title)
        self.assertEqual(ok, handoff.Brief(
            "READ", "committed_read_only", (handoff.Change("title", "updated"),), None,
            (handoff.ReadDecision("title", "OBSERVED", "REREAD", "target_changed"),), None))
        self.assertEqual(self.read(cold, narrow, inventory).state, "HOLD")
        self.assertNotIn("stackup", repr(ok))

    def test_existing_cursor_works_only_in_its_original_live_task_and_scope(self):
        _, cold, retained, inventory = self.recorded("live.sqlite")
        world = self.frame(cold, retained, inventory)
        finish(world[2], request(world[2], "independent-task-check", ("title",)), "FAIL",
               items=(issue("title"),))
        receipts = []
        first = self.read(cold, world, inventory, limit=1, retain_prior=receipts.append)
        self.assertEqual((first.state, first.changes, len(receipts)), ("READ", (), 1))
        self.assertIsNotNone(first.next_query)
        query, proof = first.next_query, receipts[0]
        next_page = self.read(cold, world, inventory, limit=1, query=query, prior=proof, retain_prior=receipts.append)
        self.assertEqual((next_page.state, next_page.changes, next_page.next_query),
                         ("READ", (handoff.Change("title", "updated"),), None))
        final = self.read(cold, world, inventory, known_view=receipts[-1].upstream.known_view, prior=receipts[-1])
        self.assertEqual((final.state, final.changes), ("NO_CHANGE", ()))

        _, other, its_read, its_inventory = self.recorded("other.sqlite")
        rival = self.frame(other, its_read, its_inventory)
        chosen = replace(inventory, reads=tuple(row for row in inventory.reads if row.target.object_id == "title"))
        reduced = self.frame(cold, retained, chosen, ids=("title",), epoch=4)
        original = world[1].resume.recovery
        withhold_locks = replace(original, sections=tuple(s for s in original.sections if s != "protected"))
        lock_only_change = (world[0], replace(world[1], resume=replace(world[1].resume, recovery=withhold_locks)),
                            world[2])
        marked = []
        with patch.object(reread_set, "compare", side_effect=AssertionError("do not continue stale requests")):
            for store, frame, material, options in (
                (cold, world, inventory, dict(query=query)),
                (cold, world, inventory, dict(query=query, prior=proof.upstream)),
                (other, rival, its_inventory, dict(query=query, prior=proof)),
                (cold, reduced, chosen, dict(query=query, prior=proof)),
                (cold, lock_only_change, inventory, dict(query=query, prior=proof)),
            ):
                self.assertEqual(self.read(store, frame, material, limit=1, retain_prior=marked.append, **options),
                                 handoff.Brief("REBUILD", "rebuild_revision_window"))
        self.assertEqual(marked, [])
        fresh = self.read(cold, lock_only_change, inventory)
        self.assertEqual((fresh.state, fresh.protected, fresh.changes),
                         ("READ", None, (handoff.Change("title", "updated"),)))

    def test_real_replacement_task_cannot_reuse_even_a_still_correct_old_event_anchor(self):
        hot, cold, seen, inventory = self.recorded("retasked.sqlite")
        before = hot.recover()
        advanced = replace(before["task"], generation=before["task"].generation + 1)
        self.assertEqual(hot.replace_task(advanced, expected=before["pin"])["state"], "REBOUND")
        after = hot.recover()
        self.assertEqual(after["checkpoint"], before["checkpoint"])
        self.assertEqual(after["inputs"]["logical"], before["inputs"]["logical"])
        world = self.frame(cold, seen, inventory)
        with patch.object(reread_set, "compare", side_effect=AssertionError("not the original task")):
            self.assertEqual(self.read(cold, world, inventory), handoff.Brief("REBUILD", "rebuild_revision_window"))

    def test_true_empty_history_does_not_certify_disconnected_history(self):
        _, cold, seen, inventory = self.recorded("genesis.sqlite", advance=False)
        world = self.frame(cold, seen, inventory)
        self.assertEqual(self.read(cold, world, inventory).state, "NO_CHANGE")
        bad = Workspace(self.connection("empty.sqlite"), cold.origin)
        grant = world[1]
        mismatched = replace(grant, resume=replace(grant.resume, recovery=replace(grant.resume.recovery, store=bad)))
        with patch.object(reread_set, "compare", side_effect=AssertionError("detached storage is not a history")):
            result = handoff.read(bad, world[0], current_authorization=lambda: mismatched, prior_reads=inventory)
        self.assertEqual(result, handoff.Brief("REBUILD", "rebuild_revision_window"))

    def test_current_narrowing_during_preparation_withholds_every_prepared_arm(self):
        _, cold, seen, inventory = self.recorded("revoked.sqlite")
        window, live, _ = self.frame(cold, seen, inventory)
        title = replace(inventory, reads=tuple(r for r in inventory.reads if r.target.object_id == "title"))
        narrow = self.frame(cold, seen, title, ids=("title",), epoch=4)[1]
        active = [live]
        genuine = recovery_brief.read
        donated = []

        def protected(store, *, access, current=None):
            report = genuine(store, access=access, current=current)
            if access.sections == ("protected",):
                active[0] = narrow
            return report

        with (patch.object(recovery_brief, "read", protected),
              patch.object(reread_set, "compare", side_effect=AssertionError("decision withdrawn before reread"))):
            after = handoff.read(cold, window, current_authorization=lambda: active[0],
                                 prior_reads=inventory, retain_prior=donated.append)
        denied = handoff.Brief("HOLD", "current_scope_unavailable")
        self.assertEqual(after, denied)
        self.assertEqual(donated, [])
        with patch.object(cold, "recover", side_effect=AssertionError("no ungranted recovery")):
            self.assertEqual(handoff.read(cold, window, current_authorization=lambda: None), denied)
