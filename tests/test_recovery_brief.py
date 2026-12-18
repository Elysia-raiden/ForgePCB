"""Q44-C02 使用公开合成版本、真正 SQLite 恢复和本地临时隔离副本。"""
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import recovery_brief as brief
from forgepcb.project import canonical, digest
from forgepcb.transaction_inputs import encode, parse
from forgepcb.transactions import Journal, Live, Workspace
from test_transaction_workspace import B, FIRST, LOGIC, SECOND, TASK as PACKAGE, approve
from test_transactions import BASE, PLAN, TASK as LEGACY_TASK


SECTIONS = ("parents", "generation", "protected", "pending", "actions")
MODEL = "synthetic-local:model:v1"


def workspace_access(store, pin, **overrides):
    return brief.ReadAccess(**(dict(store=store, project_id=PACKAGE.project_id, sections=SECTIONS,
                                   workspace_pin=pin, domains=("logical", "native"),
                                   lock_objects=(("native", "net/n"),), operation_ids=("op",)) | overrides))


def workspace_current(pin, generation=1, **overrides):
    return brief.CurrentContext(**(dict(project_id=PACKAGE.project_id, generation=generation,
                                       bound_model=MODEL, observed_model=MODEL, workspace_pin=pin) | overrides))


def journal_access(store, **overrides):
    return brief.ReadAccess(**(dict(store=store, project_id=BASE.project_id, sections=SECTIONS,
                                   domains=("native",), operation_ids=(PLAN.operation_id,)) | overrides))


def journal_live(task=LEGACY_TASK, **overrides):
    # 合成现场独立于 recover 的 expected_live，不拿期望字段充当实测。
    return Live(**(dict(project_id=BASE.project_id, parent_hash=BASE.fingerprint, scene_ref="scene:fixture",
                        task_hash=digest(asdict(task))) | overrides))


def journal_current(task=LEGACY_TASK, **live_overrides):
    return brief.CurrentContext(BASE.project_id, task.generation, MODEL, MODEL, journal_live(task, **live_overrides))


class RecoveryBriefTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def connect(self, key):
        connection = sqlite3.connect(self.home / key)
        self.addCleanup(connection.close)
        return connection

    def workspace(self, key, task=PACKAGE):
        store = Workspace.create(self.connect(key), task, logical=LOGIC, native=FIRST)
        return store, store.recover()["pin"]

    def test_empty_denied_wrong_store_and_cannot_pass_self_reported_result(self):
        self.assertEqual(brief.read(None), brief.Brief("UNKNOWN", ("no_session",)))
        store, pin = self.workspace("good.sqlite")
        other, _ = self.workspace("other.sqlite")
        granted = workspace_access(store, pin)
        with patch.object(Workspace, "recover", side_effect=AssertionError("must not read unapproved store")):
            self.assertEqual(brief.read(store), brief.Brief("UNKNOWN", ("not_authorized",)))
            self.assertEqual(brief.read(other, access=granted), brief.Brief("UNKNOWN", ("not_authorized",)))
            self.assertEqual(brief.read(dict(head=FIRST, pending=False), access=granted),
                             brief.Brief("UNKNOWN", ("not_authorized",)))
            self.assertEqual(brief.read(store, access=replace(granted, workspace_pin=None)),
                             brief.Brief("UNKNOWN", ("workspace_checkpoint_missing",)))
        empty = Workspace(self.connect("empty.sqlite"), store.origin)
        self.assertEqual(brief.read(empty, access=workspace_access(empty, pin)),
                         brief.Brief("UNKNOWN", ("recovery_unverified",)))

    def test_real_workspace_clean_reopen_projects_only_approved_metadata(self):
        store, pin = self.workspace("workspace.sqlite")
        cold = Workspace(self.connect("workspace.sqlite"), store.origin)
        authorized = workspace_access(cold, pin)
        path = self.home / "workspace.sqlite"
        before = path.read_bytes(), store.copy_path("base").read_bytes()
        with patch.object(cold, "recover", wraps=cold.recover) as actual, \
                patch.object(cold, "_publish", side_effect=AssertionError("not a writer")), \
                patch.object(cold, "_save", side_effect=AssertionError("not a journal append")), \
                patch.object(cold, "reconcile", side_effect=AssertionError("no signing off")):
            result = brief.read(cold, access=authorized, current=workspace_current(pin))
        actual.assert_called_once_with(expected=pin)
        self.assertEqual(result, brief.Brief(
            "READY_FOR_PREFLIGHT", parents=(brief.Parent("logical", LOGIC.snapshot().revision, LOGIC.snapshot().fingerprint),
                                           brief.Parent("native", FIRST.snapshot().revision, FIRST.snapshot().fingerprint)),
            generation=1, protected=(("native", "net/n"),), pending=(), actions=("fresh_approval_and_preflight",)))
        self.assertEqual(before, (path.read_bytes(), store.copy_path("base").read_bytes()))
        self.assertEqual(brief.read(cold, access=authorized, current=workspace_current(pin)), result)
        for private in (str(path), str(store.copy_path("base")), store.origin, pin, MODEL,
                        PACKAGE.requirements[0][1], PACKAGE.locks[0][2], PACKAGE.sources[-1][1]):
            self.assertNotIn(private, repr(result))

    def test_already_committed_new_parent_is_visible_not_a_resend(self):
        store, pin = self.workspace("new-parent.sqlite")
        self.assertEqual(store.commit_logical(B, approve(pin))["state"], "COMMITTED")
        current_pin = store.recover()["pin"]
        reopened = Workspace(self.connect("new-parent.sqlite"), store.origin)
        result = brief.read(reopened, access=workspace_access(reopened, current_pin),
                            current=workspace_current(current_pin, generation=2))
        self.assertEqual((result.status, result.generation, result.pending), ("READY_FOR_PREFLIGHT", 2, ()))
        self.assertEqual(result.parents[0], brief.Parent("logical", B.snapshot().revision, B.snapshot().fingerprint))
        self.assertEqual(result.parents[1].fingerprint, FIRST.snapshot().fingerprint)
        self.assertEqual(result.actions, ("fresh_approval_and_preflight",))

    def test_interrupted_initialization_is_inspection_only_not_retry_create(self):
        conn = self.connect("initialization.sqlite")
        origin = "1" * 64
        with patch("forgepcb.transactions.secrets.token_hex", return_value=origin), \
                patch.object(Workspace, "_publish", side_effect=OSError("initialization interrupted")):
            with self.assertRaises(OSError):
                Workspace.create(conn, PACKAGE, logical=LOGIC, native=FIRST)
        cold = Workspace(self.connect("initialization.sqlite"), origin)
        initial = cold.recover()
        self.assertEqual(initial["next_action"], "retry_exact_create")
        with patch.object(Workspace, "create", side_effect=AssertionError("do not replay create")), \
                patch.object(cold, "_publish", side_effect=AssertionError("not a writer")):
            result = brief.read(cold, access=workspace_access(cold, initial["pin"]),
                                current=workspace_current(initial["pin"]))
        self.assertEqual((result.status, result.reasons, result.actions),
                         ("UNKNOWN", ("initialization_pending",), ("verify_initialization_evidence",)))
        self.assertIsNone(result.parents)
        self.assertFalse(cold.copy_path("base").exists())

    def test_workspace_disconnect_before_or_after_actual_isolated_write_remains_unknown(self):
        script = """
import os, sqlite3, sys
sys.path.insert(0, 'tests')
from forgepcb.transactions import Workspace
from test_transaction_workspace import SECOND, approve
w = Workspace(sqlite3.connect(sys.argv[1]), sys.argv[2])
original_publish = w._publish
def interrupt(key, text, *, new):
    if not new and sys.argv[4] == 'before':
        os._exit(73)
    original_publish(key, text, new=new)
    if not new:
        os._exit(73)
w._publish = interrupt
w.write_native(SECOND, approve(sys.argv[3], SECOND))
"""
        for stage in ("before", "after"):
            with self.subTest(stage=stage):
                name = stage + ".sqlite"
                store, pin = self.workspace(name)
                proc = subprocess.run([sys.executable, "-B", "-c", script, str(self.home / name), store.origin, pin, stage],
                                      capture_output=True, text=True, timeout=20)
                self.assertEqual(proc.returncode, 73, proc.stderr)
                restored = store.recover()
                self.assertEqual(restored["events"], ())
                copy = store.copy_path(restored["active_copy"])
                staged = copy.read_bytes()
                self.assertEqual(canonical(parse(staged.decode())["native"]),
                                 canonical(encode(SECOND if stage == "after" else FIRST)))
                cold = Workspace(self.connect(name), store.origin)
                before = (self.home / name).read_bytes(), staged
                with patch.object(cold, "_read", wraps=cold._read) as upstream, \
                        patch.object(cold, "reconcile", side_effect=AssertionError("no acknowledgement")), \
                        patch.object(cold, "write_native", side_effect=AssertionError("no repeat")):
                    result = brief.read(cold, access=workspace_access(cold, restored["pin"]),
                                        current=workspace_current(restored["pin"]))
                self.assertEqual([c.args for c in upstream.call_args_list], [("base",)])
                self.assertEqual(before, ((self.home / name).read_bytes(), copy.read_bytes()))
                self.assertEqual(result.status, "UNKNOWN")
                self.assertEqual(result.pending, (brief.PendingWrite("op", 1, False),))
                self.assertEqual(result.reasons, ("pending_write_effect_unknown",))
                self.assertEqual(result.actions, ("inspect_isolated_copy",))
                self.assertNotIn(restored["active_copy"], repr(result))
                self.assertEqual(result.parents[-1].fingerprint, FIRST.snapshot().fingerprint)

    def test_task_replacement_does_not_adopt_old_write_or_old_model_generation(self):
        store, pin = self.workspace("rebound.sqlite")
        store.write_native(SECOND, approve(pin, SECOND))
        pending = store.recover()
        store.replace_task(replace(PACKAGE, generation=2, blockers=("PRIVATE-task-blocker",)), expected=pending["pin"])
        latest = store.recover()["pin"]
        cold = Workspace(self.connect("rebound.sqlite"), store.origin)
        auth = workspace_access(cold, latest)
        result = brief.read(cold, access=auth, current=workspace_current(latest, generation=2))
        self.assertEqual(result.generation, 2)
        self.assertEqual(result.pending, (brief.PendingWrite("op", 1, True),))
        self.assertEqual(result.reasons, ("pending_write_effect_unknown", "pending_previous_generation", "task_blocked"))
        self.assertEqual(result.actions, ("inspect_isolated_copy", "resolve_task_blockers"))
        self.assertNotIn("PRIVATE-task-blocker", repr(result))
        old = brief.read(cold, access=auth, current=workspace_current(pending["pin"]))
        self.assertIn("task_generation_drift", old.reasons)
        self.assertNotIn("fresh_approval_and_preflight", old.actions)
        self.assertEqual(brief.read(cold, access=replace(auth, workspace_pin=pending["pin"])),
                         brief.Brief("UNKNOWN", ("recovery_unverified",)))
        # 只有现有独立事务流程的实际旧代签收可解除待定，不是摘要自行推断或签收。
        self.assertEqual(store.reconcile("op")["state"], "STALE")
        now = store.recover()["pin"]
        resolved = brief.read(cold, access=workspace_access(cold, now), current=workspace_current(now, generation=2))
        self.assertEqual(resolved.pending, ())
        self.assertEqual(resolved.parents[-1].fingerprint, FIRST.snapshot().fingerprint)
        self.assertEqual(resolved.reasons, ("task_blocked",))

    def test_workspace_real_parent_model_and_context_binding_drift_have_distinct_actions(self):
        store, pin = self.workspace("drift.sqlite")
        access = workspace_access(store, pin)
        for current, gap in ((None, "current_context_missing"),
                             (workspace_current(pin, observed_model=None), "model_unverified"),
                             (workspace_current(pin, observed_model="UNKNOWN", bound_model="UNKNOWN"), "model_unverified"),
                             (workspace_current(pin, observed_model="engine-new-v2"), "model_drift"),
                             (workspace_current("f" * 64), "current_binding_unverified")):
            with self.subTest(reason=gap):
                result = brief.read(store, access=access, current=current)
                self.assertEqual(result.status, "UNKNOWN")
                self.assertEqual(result.reasons, (gap,))
                self.assertEqual(result.actions, ("refresh_execution_context",))
                self.assertNotIn("engine-new-v2", repr(result))
        base = store.copy_path("base")
        actual = base.read_bytes()
        base.write_bytes(actual + b" ")
        drifted = brief.read(store, access=access, current=workspace_current(pin))
        self.assertEqual((drifted.status, drifted.reasons, drifted.actions),
                         ("UNKNOWN", ("parent_drift",), ("verify_fresh_parent",)))
        self.assertEqual(drifted.parents[-1].fingerprint, FIRST.snapshot().fingerprint)
        self.assertEqual(base.read_bytes(), actual + b" ")
        self.assertEqual(store.recover()["pin"], pin)
        blocker, later = self.workspace("blocked.sqlite", replace(PACKAGE, blockers=("parent_drift",)))
        not_live_drift = brief.read(blocker, access=workspace_access(blocker, later), current=workspace_current(later))
        self.assertEqual(not_live_drift.reasons, ("task_blocked",))

    def test_explicit_fields_objects_and_pending_ids_are_not_substituted(self):
        store, pin = self.workspace("redact.sqlite")
        local = dict(sections=("parents", "protected"), domains=("logical",),
                     lock_objects=(("logical", "drawing"),), operation_ids=())
        before = brief.read(store, access=workspace_access(store, pin, **local))
        self.assertEqual(before, brief.Brief("AVAILABLE", parents=(
            brief.Parent("logical", LOGIC.snapshot().revision, LOGIC.snapshot().fingerprint),), protected=()))
        store.write_native(SECOND, approve(pin, SECOND))
        active_pin = store.recover()["pin"]
        self.assertEqual(brief.read(store, access=workspace_access(store, active_pin, **local)), before)
        hidden = brief.read(store, access=workspace_access(store, active_pin, sections=("pending",), operation_ids=()))
        self.assertEqual(hidden, brief.Brief("AVAILABLE", pending=(brief.PendingWrite(None, None, None),)))

    def test_workspace_hidden_generation_cannot_change_pending_or_action_projection(self):
        name = "private-next-generation.sqlite"
        store, first_pin = self.workspace(name)
        store.write_native(SECOND, approve(first_pin, SECOND))
        first = store.recover()
        cold = Workspace(self.connect(name), store.origin)
        first_context = workspace_current(first["pin"])
        choices = (("pending",), ("actions",), ("actions", "pending"), ("parents", "protected", "pending", "actions"))

        def restricted(pin, context, sections, operation_ids):
            return brief.read(cold, access=workspace_access(cold, pin, sections=sections,
                                                           operation_ids=operation_ids), current=context)

        snapshots = {(sections, ids): restricted(first["pin"], first_context, sections, ids)
                     for sections in choices for ids in ((), ("op",))}
        initial = brief.read(cold, access=workspace_access(cold, first["pin"]), current=first_context)
        self.assertEqual(initial.pending, (brief.PendingWrite("op", 1, False),))
        # Only advance the hidden generation. Leave the task roles, protected objects,
        # parent facts, actual isolated write and permissions for metadata unchanged.
        store.replace_task(replace(PACKAGE, generation=2), expected=first["pin"])
        now = store.recover()
        self.assertEqual(now["active_operation"], first["active_operation"])
        self.assertEqual({d: canonical(encode(v)) for d, v in now["inputs"].items()},
                         {d: canonical(encode(v)) for d, v in first["inputs"].items()})
        new_context = workspace_current(now["pin"], generation=2)
        db, isolated = self.home / name, store.copy_path(now["active_copy"])
        bytes_before = db.read_bytes(), isolated.read_bytes()
        with (patch.object(cold, "write_native", side_effect=AssertionError("no empirical write")),
              patch.object(cold, "reconcile", side_effect=AssertionError("not a sign-off")),
              patch.object(cold, "_append", side_effect=AssertionError("no log append")),
              patch.object(brief, "_workspace_pending", side_effect=AssertionError("not allowed to derive age"))):
            for (sections, ids), previous in snapshots.items():
                for context in (first_context, new_context):
                    with self.subTest(sections=sections, identities=ids, context=context.generation):
                        current = restricted(now["pin"], context, sections, ids)
                        self.assertEqual(asdict(current), asdict(previous))
                        self.assertIsNone(current.generation)
                        if "pending" in sections:
                            self.assertEqual(current.pending, (brief.PendingWrite("op" if ids else None, None, None),))
                        if "actions" in sections:
                            self.assertEqual(current.status, "UNKNOWN")
                            self.assertIn("inspect_isolated_copy", current.actions)
                            self.assertIn("refresh_execution_context", current.actions)
                            self.assertNotIn("task_generation_drift", current.reasons)
        self.assertEqual(bytes_before, (db.read_bytes(), isolated.read_bytes()))
        full = brief.read(cold, access=workspace_access(cold, now["pin"]), current=new_context)
        self.assertEqual((full.generation, full.pending), (2, (brief.PendingWrite("op", 1, True),)))
        self.assertEqual(full.reasons, ("pending_write_effect_unknown", "pending_previous_generation"))
        self.assertEqual(full.actions, ("inspect_isolated_copy",))
        allowed_anonymous = restricted(now["pin"], new_context, ("pending", "generation"), ())
        self.assertEqual(allowed_anonymous.pending, (brief.PendingWrite(None, 1, True),))
        self.assertEqual(allowed_anonymous.generation, 2)

    def test_journal_hidden_generation_and_task_hash_cannot_change_approved_projection(self):
        name = "journal-private-generation.sqlite"
        saved = Journal.create(self.connect(name), BASE, "scene:fixture", LEGACY_TASK)
        saved.acquire(PLAN, journal_live())
        cold = Journal(self.connect(name))
        first_context = journal_current()
        choices = (("pending",), ("actions",), ("pending", "actions"), ("parents", "actions", "pending"))

        def restricted(context, sections, ids):
            return brief.read(cold, access=journal_access(cold, sections=sections, operation_ids=ids), current=context)

        snapshots = {(sections, ids): restricted(first_context, sections, ids)
                     for sections in choices for ids in ((), (PLAN.operation_id,))}
        initial = brief.read(cold, access=journal_access(cold), current=first_context)
        self.assertEqual(initial.pending, (brief.PendingWrite(PLAN.operation_id, 1, False),))
        new_task = replace(LEGACY_TASK, generation=LEGACY_TASK.generation + 1)
        saved.replace_task(new_task)
        current = journal_current(new_task)
        bytes_before = (self.home / name).read_bytes()
        with (patch.object(cold, "acquire", side_effect=AssertionError("no reissue")),
              patch.object(cold, "reconcile", side_effect=AssertionError("not a sign-off")),
              patch.object(cold, "_append", side_effect=AssertionError("no log append")),
              patch.object(brief, "_journal_pending", side_effect=AssertionError("not allowed to derive age"))):
            for (sections, ids), first in snapshots.items():
                for context in (first_context, current):
                    with self.subTest(sections=sections, identities=ids, context=context.generation):
                        after = restricted(context, sections, ids)
                        self.assertEqual(asdict(after), asdict(first))
                        self.assertIsNone(after.generation)
                        if "pending" in sections:
                            self.assertEqual(after.pending, (brief.PendingWrite(PLAN.operation_id if ids else None,
                                                                              None, None),))
                        if "actions" in sections:
                            self.assertIn("inspect_isolated_copy", after.actions)
                            self.assertIn("recover_task_history", after.actions)
                            self.assertIn("refresh_execution_context", after.actions)
                            self.assertNotIn("live_task_drift", after.reasons)
            drift = restricted(journal_current(new_task, parent_hash="actual drift"), ("actions",), ())
            self.assertIn("parent_drift", drift.reasons)
            self.assertIn("verify_fresh_parent", drift.actions)
        self.assertEqual((self.home / name).read_bytes(), bytes_before)
        exact = brief.read(cold, access=journal_access(cold), current=current)
        self.assertEqual(exact.pending, (brief.PendingWrite(PLAN.operation_id, 1, True),))
        self.assertIn("pending_previous_generation", exact.reasons)
        self.assertNotIn("execution_context_unverified", exact.reasons)
        old = brief.read(cold, access=journal_access(cold), current=first_context)
        self.assertIn("task_generation_drift", old.reasons)
        self.assertIn("live_task_drift", old.reasons)

    def test_action_only_without_pending_cannot_probe_generation_through_readiness(self):
        store, old_pin = self.workspace("clean-private-generation.sqlite")
        old_context = workspace_current(old_pin)

        def action(pin, context):
            return brief.read(store, access=workspace_access(store, pin, sections=("actions",)),
                              current=context)

        initial = action(old_pin, old_context)
        self.assertEqual(initial, brief.Brief("UNKNOWN", ("execution_context_unverified",),
                                             actions=("refresh_execution_context",)))
        store.replace_task(replace(PACKAGE, generation=2), expected=old_pin)
        pin = store.recover()["pin"]
        reproven = workspace_current(pin, generation=2)
        self.assertEqual(action(pin, old_context), initial)
        self.assertEqual(action(pin, reproven), initial)
        full = brief.read(store, access=workspace_access(store, pin), current=reproven)
        self.assertEqual((full.status, full.actions), ("READY_FOR_PREFLIGHT", ("fresh_approval_and_preflight",)))

    def test_legacy_without_task_preserves_parent_but_cannot_fill_history_or_lock_scope(self):
        saved = Journal.create(self.connect("legacy.sqlite"), BASE, "scene:fixture")
        cold = Journal(self.connect("legacy.sqlite"))
        with patch.object(cold, "recover", wraps=cold.recover) as actual:
            result = brief.read(cold, access=journal_access(cold))
        actual.assert_called_once_with()
        self.assertEqual(result, brief.Brief("UNKNOWN", ("task_history_missing", "prior_history_missing"),
                         (brief.Parent("native", BASE.revision, BASE.fingerprint),), pending=(),
                         actions=("recover_task_history",)))
        self.assertEqual(len(saved.recover()["entries"]), 1)

    def test_actual_legacy_journal_pending_generation_and_fresh_parent_input(self):
        saved = Journal.create(self.connect("journal.sqlite"), BASE, "scene:fixture", LEGACY_TASK)
        saved.acquire(PLAN, journal_live())
        new = replace(LEGACY_TASK, generation=4, execution_ref="different-model-and-tool-binding")
        saved.replace_task(new)
        cold = Journal(self.connect("journal.sqlite"))
        auth = journal_access(cold)
        with patch.object(cold, "acquire", side_effect=AssertionError("not a writer")), \
                patch.object(cold, "reconcile", side_effect=AssertionError("not an acknowledgement")), \
                patch.object(cold, "_append", side_effect=AssertionError("not a new entry")):
            known = brief.read(cold, access=auth, current=journal_current(new))
            drift = brief.read(cold, access=auth, current=journal_current(new, parent_hash="different-parent"))
            unseen = brief.read(cold, access=auth)
        self.assertEqual(known.generation, 4)
        self.assertEqual(known.pending, (brief.PendingWrite(PLAN.operation_id, 1, True),))
        self.assertEqual(known.actions, ("inspect_isolated_copy", "recover_task_history"))
        self.assertIsNone(known.protected)
        self.assertIn("parent_drift", drift.reasons)
        self.assertNotIn("parent_drift", known.reasons)
        self.assertIn("live_parent_unverified", unseen.reasons)
        self.assertEqual(unseen.pending, known.pending)
        self.assertNotIn(PLAN.copy_id, repr(known))
        self.assertNotIn(new.execution_ref, repr(known))
        self.assertEqual(len(saved.recover()["entries"]), 3)

    def test_missing_or_corrupt_history_never_claims_no_writes_and_exceptions_do_not_leak(self):
        active, pin = self.workspace("corrupt.sqlite")
        access = workspace_access(active, pin)
        with patch.object(active, "recover", side_effect=OSError("PRIVATE-REFERENCE /path/file")):
            self.assertEqual(brief.read(active, access=access), brief.Brief("UNKNOWN", ("recovery_unverified",)))
        with closing(sqlite3.connect(self.home / "corrupt.sqlite")) as conn:
            conn.execute("UPDATE forge_transactions SET seq = 7 WHERE seq = 2")
            conn.commit()
        failed = brief.read(active, access=access, current=workspace_current(pin))
        self.assertEqual(failed, brief.Brief("UNKNOWN", ("recovery_unverified",)))
        self.assertIsNone(failed.pending)  # 不能把历史缺失写成「没有待决写入」。


if __name__ == "__main__":
    unittest.main()
