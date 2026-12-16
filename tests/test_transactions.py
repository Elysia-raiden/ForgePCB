"""只使用合成数据与临时 SQLite，不访问真实项目或 EDA。"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

from forgepcb.events import Fact, Snapshot
from forgepcb.transactions import Journal, Plan, Readback, Task


def snapshot(revision="base", r="10k"):
    return Snapshot("project:1", revision, "native", (Fact("R", r, ()), Fact("sim", "mode:v1", ("R",))))


TASK = Task(1, "requirements:1", "locks:1", "sources:1", "decisions:1", "execution:1")
BASE = snapshot()
CANDIDATE = snapshot("candidate", "22k")
PLAN = Plan("op:1", "copy:1", CANDIDATE, ("R",), "preflight:1", "source-check:1", "PASS", "PASS")
READBACK = Readback("op:1", "project:1", "copy:1", CANDIDATE,
                    "readback:1", "independent:1", "PASS", True)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "test.sqlite"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.journal = Journal.create(self.conn, BASE, "scene:1", TASK)
        self.live = self.journal.recover()["expected_live"]

    def test_normal_atomic_candidate_invalidation_and_dependent_input(self):
        grant = self.journal.acquire(PLAN, self.live)
        self.assertEqual(grant, dict(operation_id="op:1", copy_id="copy:1", state="ACQUIRED"))
        self.assertEqual(self.journal.recover()["head"], BASE)
        result = self.journal.reconcile(READBACK, self.live)
        self.assertEqual(result["state"], "VERIFIED_CANDIDATE")
        self.assertEqual(result["event"]["snapshot_hash"], CANDIDATE.fingerprint)
        self.assertEqual(result["invalidation"]["observe_ids"], ("R", "sim"))
        self.assertEqual(result["invalidation"]["outside_whitelist"], ())
        restored = self.journal.recover()
        self.assertEqual(restored["initial"], BASE)
        self.assertEqual(restored["head"], CANDIDATE)
        self.assertEqual(restored["entries"][-1]["payload"]["observed"]["evidence_ref"], "readback:1")
        self.assertEqual(restored["entries"][-1]["result"]["event"]["revision"], "candidate")
        self.assertIsNone(restored["active_operation"])
        second = replace(PLAN, operation_id="op:2", copy_id="copy:2", candidate=snapshot("second", "15k"))
        self.journal.acquire(second, restored["expected_live"])
        result = self.journal.reconcile(replace(READBACK, operation_id="op:2", copy_id="copy:2",
                                                snapshot=second.candidate), restored["expected_live"])
        self.assertEqual(result["event"]["parent_event_id"], "op:1")
        self.assertEqual(result["event"]["sequence"], 2)

    def test_cold_start_does_not_reissue_write(self):
        self.journal.acquire(PLAN, self.live)
        self.conn.close()  # 持久化已签发，模拟执行后失联，尚无回执
        with closing(sqlite3.connect(self.db)) as connection:
            restored = Journal(connection)
            saved = restored.recover()
            self.assertEqual(saved["task"], TASK)
            self.assertEqual(saved["active_operation"], PLAN.operation_id)
            self.assertEqual(saved["next_action"], "reopen_isolated_copy_for_readback")
            with self.assertRaises(ValueError):
                restored.acquire(PLAN, self.live)
            outcome = restored.reconcile(READBACK, self.live)
            self.assertEqual(outcome["state"], "VERIFIED_CANDIDATE")
            self.assertEqual(restored.reconcile(READBACK, self.live)["state"], "LATE_ARCHIVED")
            self.assertEqual(restored.recover()["head"], CANDIDATE)

    def test_missing_or_running_readback_keeps_single_writer_reserved(self):
        with closing(sqlite3.connect(self.db)) as connection:
            rival = Journal(connection)
            self.journal.acquire(PLAN, self.live)
            another = replace(PLAN, operation_id="op:2", copy_id="copy:2")
            for read in (replace(READBACK, snapshot=None, independent_verdict="UNKNOWN"),
                         replace(READBACK, quiescent=False)):
                self.assertEqual(rival.reconcile(read, self.live)["state"], "READBACK_REQUIRED")
                with self.assertRaisesRegex(ValueError, "未归结"):
                    rival.acquire(another, self.live)
            self.assertEqual(rival.recover()["head"], BASE)
            self.assertEqual(rival.reconcile(replace(READBACK, snapshot=BASE), self.live)["state"], "NOT_APPLIED")
            with self.assertRaisesRegex(ValueError, "已使用"):
                rival.acquire(PLAN, self.live)
            self.assertIsNone(rival.recover()["active_operation"])
            self.assertEqual(rival.recover()["initial"], BASE)

    def test_concurrent_connections_can_only_acquire_one_writer(self):
        ready = Barrier(2)

        def compete(plan):
            with closing(sqlite3.connect(self.db)) as connection:
                journal = Journal(connection)
                ready.wait(timeout=5)
                try:
                    return journal.acquire(plan, self.live)["state"]
                except ValueError:
                    return "BLOCKED"

        other = replace(PLAN, operation_id="op:2", copy_id="copy:2")
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(compete, (PLAN, other)), ("ACQUIRED", "BLOCKED"))
        self.assertEqual(len(self.journal.recover()["entries"]), 2)

    def test_explicit_transaction_also_commits_for_autocommit_connection(self):
        with closing(sqlite3.connect(self.db, isolation_level=None)) as connection:
            Journal(connection).acquire(PLAN, self.live)
            self.assertFalse(connection.in_transaction)
        self.assertEqual(self.journal.recover()["active_operation"], "op:1")

    def test_cross_project_or_copy_and_missing_operation_reject(self):
        for changed in (dict(project_id="other"), dict(scene_ref="wrong"), dict(parent_hash="stale"),
                        dict(task_hash="other")):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.journal.acquire(PLAN, replace(self.live, **changed))
        self.journal.acquire(PLAN, self.live)
        for observed in (replace(READBACK, copy_id="wrong"), replace(READBACK, operation_id="op:2"),
                         replace(READBACK, project_id="other", snapshot=replace(CANDIDATE, project_id="other"))):
            with self.subTest(observed=observed), self.assertRaises(ValueError):
                self.journal.reconcile(observed, self.live)
        self.assertEqual(self.journal.recover()["active_operation"], "op:1")
        self.assertEqual(len(self.journal.recover()["entries"]), 2)

    def test_generation_and_input_change_stales_prior_candidate(self):
        self.journal.acquire(PLAN, self.live)
        new = replace(TASK, generation=2, execution_ref="execution:v2")
        self.journal.replace_task(new)
        result = self.journal.reconcile(READBACK, self.live)
        self.assertEqual(result["state"], "STALE")
        self.assertIsNone(result["event"])
        self.assertEqual(self.journal.recover()["task"], new)
        self.assertEqual(self.journal.recover()["head"], BASE)

    def test_fresh_readback_cannot_cover_parent_or_scene_drift(self):
        self.journal.acquire(PLAN, self.live)
        drifted = replace(self.live, scene_ref="scene:external", parent_hash="parent:external")
        result = self.journal.reconcile(READBACK, drifted)
        self.assertEqual(result["state"], "STALE")
        self.assertIsNone(result["event"])
        self.assertEqual(self.journal.recover()["head"], BASE)

    def test_no_write_after_failed_preflight_or_outside_whitelist(self):
        for plan in (replace(PLAN, whitelist=("sim",)), replace(PLAN, copy_id="scene:1"),
                     replace(PLAN, preflight_verdict="FAIL"), replace(PLAN, source_verdict="UNKNOWN"),
                     replace(PLAN, candidate=replace(CANDIDATE, snapshot_kind="logical")),
                     replace(PLAN, candidate=replace(BASE, revision="noop"))):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                self.journal.acquire(plan, self.live)
        self.assertEqual(len(self.journal.recover()["entries"]), 1)
        self.assertEqual(self.journal.acquire(PLAN, self.live)["state"], "ACQUIRED")

    def test_verification_failure_keeps_base_and_late_pass_never_promotes(self):
        self.journal.acquire(PLAN, self.live)
        verdict = self.journal.reconcile(replace(READBACK, independent_verdict="FAIL"), self.live)
        self.assertEqual(verdict["state"], "REJECTED")
        self.assertEqual(self.journal.reconcile(READBACK, self.live)["state"], "LATE_ARCHIVED")
        self.assertEqual(self.journal.recover()["head"], BASE)
        self.assertEqual(self.journal.recover()["outcomes"], {"op:1": "REJECTED"})
        with self.assertRaises(ValueError):
            self.journal.acquire(replace(PLAN, operation_id="op:2", copy_id="copy:2"), self.live)

    def test_mismatched_readback_is_quarantined_despite_a_pass(self):
        self.journal.acquire(PLAN, self.live)
        result = self.journal.reconcile(replace(READBACK, snapshot=snapshot("candidate", "33k")), self.live)
        self.assertEqual(result["state"], "QUARANTINED")
        self.assertEqual(self.journal.recover()["head"], BASE)

    def test_readback_without_independent_confirmation_is_quarantined(self):
        self.journal.acquire(PLAN, self.live)
        result = self.journal.reconcile(replace(READBACK, independent_check_ref=PLAN.preflight_ref), self.live)
        self.assertEqual(result["state"], "QUARANTINED")

    def test_legacy_native_only_has_no_task_or_historical_authority(self):
        with closing(sqlite3.connect(Path(self.temp.name) / "legacy.sqlite")) as connection:
            journal = Journal.create(connection, BASE, "scene:1")
            legacy = journal.recover()
            self.assertEqual(legacy["native_snapshot"], "AVAILABLE")
            self.assertEqual(legacy["task_index"], "MISSING")
            self.assertEqual(legacy["history_before_initial"], "NOT_PROVIDED")
            self.assertEqual(legacy["next_action"], "recover_task_history")
            with self.assertRaises(ValueError):
                journal.acquire(PLAN, self.live)
            with self.assertRaises(ValueError):
                journal.replace_task(TASK)

    def test_partial_transaction_rolls_back_without_consuming_write_or_event(self):
        original = self.journal._append

        def interrupted(*args):
            original(*args)
            raise OSError("模拟提交前中断")

        with patch.object(self.journal, "_append", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.journal.acquire(PLAN, self.live)
        self.journal.acquire(PLAN, self.live)
        with patch.object(self.journal, "_append", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.journal.reconcile(READBACK, self.live)
        with closing(sqlite3.connect(self.db)) as connection:
            journal = Journal(connection)
            saved = journal.recover()
            self.assertEqual((saved["head"], saved["active_operation"]), (BASE, "op:1"))
            self.assertEqual(len(saved["entries"]), 2)
            self.assertEqual(journal.reconcile(READBACK, self.live)["event"]["sequence"], 1)

    def test_existing_db_is_not_overwritten_and_corrupt_history_fails_closed(self):
        with self.assertRaises(ValueError):
            Journal.create(self.conn, BASE, "scene:1", TASK)
        self.journal.acquire(PLAN, self.live)
        self.conn.execute("UPDATE forge_transactions SET seq = 4 WHERE seq = 2")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "缺口"):
            self.journal.recover()

    def test_reject_unsafe_db_modes(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            with self.assertRaises(ValueError):
                Journal.create(connection, BASE, "scene:1", TASK)
        self.conn.execute("PRAGMA synchronous=OFF")
        with self.assertRaises(ValueError):
            self.journal.acquire(PLAN, self.live)


if __name__ == "__main__":
    unittest.main()
