"""T01/X04：仅合成版本包、本地临时文件及独立 Python 进程。"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

from forgepcb.event_inputs import record_commit
from forgepcb.events import EventLog
from forgepcb.project import canonical, digest
from forgepcb.transactions import Approval, Journal, TaskPackage, Workspace, input_digest
from forgepcb.transaction_inputs import review_text
from forgepcb.source_checks import Source
from forgepcb.verification_queue import VerificationQueue
from test_event_inputs import design, native, native_child, native_root, source


LOGIC = design()
B = design("2", title="B")
FIRST, SECOND = native()
SYMBOL = next(f.object_id for f in FIRST.snapshot().facts if f.object_id.startswith("symbol/")
              and f != SECOND.snapshot().index()[f.object_id])
REVIEW = "图签及别名更正"
SOURCES = tuple((source(name), name) for name in (
    "logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask", "capture-1"
)) + ((SECOND.physical.source, "2"),)
TASK = TaskPackage("demo", 1, (("D1", "改图签和位号，不改网"),),
                   (("native", "net/n", "保护目标网络"),), SOURCES, "tool:7", "run",
                   (("logical", "title"), ("native", SYMBOL)))


def review(task, target, op):
    logic = target is B
    text = review_text(task, LOGIC if logic else FIRST, target, operation_id=op,
                       requirement_id="D1", rationale=REVIEW, whitelist=("title",) if logic else (SYMBOL,))
    return Source("review:" + op + ":" + input_digest(target), str(task.generation),
                  sha256(text.encode()).hexdigest()), text


TASK = replace(TASK, sources=SOURCES + (
    review(TASK, B, "op"), review(TASK, B, "logic"), review(TASK, SECOND, "op"),
    review(replace(TASK, generation=2), SECOND, "next")))


def approve(pin, target=B, op="op", task=TASK):
    names = ("title",) if target is B else (SYMBOL,)
    if op == "next":
        task = replace(task, generation=2)
    return Approval(pin, input_digest(target), op, "D1", REVIEW, review(task, target, op)[0], names)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "demo.sqlite"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.store = Workspace.create(self.conn, TASK, logical=LOGIC, native=FIRST)
        self.origin = self.store.origin
        self.pin = self.store.recover()["pin"]
        self.approval = approve(self.pin, SECOND)
        self.base = self.store.copy_path("base")

    def child(self, code, *args, status=0):
        child = subprocess.run([sys.executable, "-B", "-c", code, self.db, self.origin, *args],
                               capture_output=True, text=True, timeout=20)
        self.assertEqual(child.returncode, status, child.stderr)
        return child.stdout

    def test_both_domains_share_exact_r04a_history_and_cold_task_contents(self):
        a = approve(self.pin)
        result = self.store.commit_logical(B, a)
        self.assertEqual(result["impact"]["observe_ids"], ("drawing", "title"))
        mid = self.store.recover()
        b = approve(mid["pin"], SECOND, "next")
        key = self.store.write_native(SECOND, b)["copy_id"]
        self.assertEqual(self.store.recover()["checkpoint"], mid["checkpoint"])
        self.store.reconcile("next")
        saved = self.store.recover()
        log = EventLog(LOGIC.snapshot(), FIRST.snapshot())
        for n, (before, after, approval, kind) in enumerate([
                (LOGIC, B, a, "logic_committed"), (FIRST, SECOND, b, "native_readback")], 1):
            event, _ = record_commit(log, before, after, kind=kind, operation_id=approval.operation_id,
                                     cause_id=digest(vars(approval) | {"evidence": vars(approval.evidence)}),
                                     sequence=n, parent_event_id=log.events[-1].event_id if n > 1 else None)
            self.assertIsNone(log.append(event))
        self.assertEqual(saved["event_log"], log.dumps())
        self.assertEqual(saved["events"], log.events)
        self.assertEqual(saved["versions"][1]["parent_pin"], self.pin)
        self.assertEqual(saved["versions"][2]["event"].before, FIRST.snapshot())
        self.assertEqual(saved["versions"][0]["task"], TASK)
        self.conn.close()
        # 新进程没有夹具、目标或任务对象，只传数据库位置、可信工程锚点与最新尾针。
        code = """
import json, sqlite3, sys
from forgepcb.transactions import Workspace
from forgepcb.events import EventLog
s = Workspace(sqlite3.connect(sys.argv[1]), sys.argv[2]).recover(expected=sys.argv[3])
log = EventLog.loads(s['event_log'], expected=s['checkpoint'])
t = s['task']
n = s['inputs']['native']
assert log.head('native') == n.snapshot()
assert log.head('logical') == s['inputs']['logical'].snapshot()
print(json.dumps([t.generation, t.requirements, t.locks, t.tool_version, t.mode, t.rules,
                  dict(t.sources)[s['decisions']['next'].evidence], s['decisions']['next'].rationale,
                  s['inputs']['logical'].title, n.observation()['parent'], n.physical.traces[0].width_nm,
                  s['evidence'][-1]['payload']['copy'], s['blockers'], s['next_action']]))
"""
        output = self.child(code, saved["pin"])
        actual = self.store.copy_path(key).read_text()
        self.assertEqual(canonical(json.loads(output)), canonical([
            3, TASK.requirements, TASK.locks, "tool:7", "run", TASK.rules, dict(TASK.sources)[b.evidence], b.rationale,
            "B", vars(FIRST.expected), 4, actual, (), "fresh_approval_and_preflight"]))

    def test_single_domain_committed_stream_drives_existing_queue_once(self):
        with closing(sqlite3.connect(self.db.with_name("logic.db"))) as db:
            task = replace(TASK, locks=(), rules=(("logical", "title"),))
            task = replace(task, sources=SOURCES + (review(task, B, "op"),))
            store = Workspace.create(db, task, logical=LOGIC)
            pin = store.recover()["pin"]
            committed = store.commit_logical(B, approve(pin, task=task))
            self.assertEqual(store.commit_logical(B, approve(pin, task=task)), committed)
            event, = store.recover()["events"]
            queue = VerificationQueue(LOGIC.snapshot(), "scene")
            self.assertIsNotNone(queue.committed(event))
            self.assertIsNone(queue.committed(event))
            self.assertEqual((queue.snapshot, queue.generation), (B.snapshot(), 2))

    def crash(self, when):
        code = """
import os, sqlite3, sys
sys.path.insert(0, 'tests')
from test_transaction_workspace import SECOND, approve
from forgepcb.transactions import Workspace
w = Workspace(sqlite3.connect(sys.argv[1]), sys.argv[2])
publish = w._publish
def interrupt(key, text, *, new):
    when = sys.argv[4]
    if (new and when == "before_stage") or (not new and when == "before"):
        os._exit(71)
    publish(key, text, new=new)
    if not new or when == "after_stage":
        os._exit(71)
w._publish = interrupt
w.write_native(SECOND, approve(sys.argv[3], SECOND))
"""
        self.child(code, self.pin, when, status=71)

    def test_crash_after_write_before_receipt_reopen_exactly_once(self):
        original = self.base.read_bytes()
        self.crash("after")
        stopped = self.store.recover()
        self.assertEqual((stopped["events"], stopped["next_action"]), ((), "reconcile_isolated_copy"))
        path = self.store.copy_path(stopped["active_copy"])
        self.assertNotEqual(original, path.read_bytes())
        self.assertEqual(original, self.base.read_bytes())
        fresh = approve(stopped["pin"], SECOND, "retry")
        with self.assertRaises(ValueError):
            self.store.write_native(SECOND, fresh)
        with patch.object(self.store, "_publish", side_effect=AssertionError("禁止恢复写入")):
            self.assertEqual(self.store.reconcile("op")["state"], "COMMITTED")
            self.assertEqual(self.store.reconcile("op")["state"], "LATE_ARCHIVED")
        self.assertEqual(len(self.store.recover()["events"]), 1)

    def test_crash_before_write_comparison_releases_without_reissuing(self):
        self.crash("before")
        pending = self.store.recover()
        path = self.store.copy_path(pending["active_copy"])
        self.assertEqual(json.loads(path.read_bytes())["native"], json.loads(self.base.read_bytes())["native"])
        self.assertEqual(self.store.reconcile("op")["state"], "NOT_APPLIED")
        saved = self.store.recover()
        self.assertFalse(saved["events"])
        with self.assertRaises(ValueError):
            self.store.write_native(SECOND, approve(saved["pin"], SECOND))

    def test_missing_partial_other_copy_and_same_name_other_project_do_not_clear(self):
        key = self.store.write_native(SECOND, self.approval)["copy_id"]
        path = self.store.copy_path(key)
        exact = path.read_bytes()
        with closing(sqlite3.connect(self.db.with_name("other.db"))) as db:
            other = Workspace.create(db, TASK, native=FIRST, logical=LOGIC)
            with self.assertRaises(ValueError):
                Workspace(self.conn, other.origin).recover()
            foreign = other.copy_path("base").read_bytes()
        for data in (None, exact[:-1], self.base.read_bytes(), foreign,
                     exact.replace(b'"demo"', b'"other"'), exact.replace(b'"width_nm":4', b'"width_nm":8')):
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            self.assertEqual(self.store.reconcile("op")["state"], "READBACK_REQUIRED")
            pending = self.store.recover()
            self.assertEqual(pending["active_operation"], "op")
            self.assertEqual(pending["events"], ())
            with self.assertRaises(ValueError):
                self.store.commit_logical(B, approve(pending["pin"], B, "other"))
        path.write_bytes(exact)
        self.assertEqual(self.store.reconcile("op")["state"], "COMMITTED")

    def test_stale_generation_late_result_blockers_and_no_fallback(self):
        self.store.write_native(SECOND, self.approval)
        task = replace(TASK, generation=2, tool_version="tool:8", blockers=("缺复核",))
        self.store.replace_task(task, expected=self.store.recover()["pin"])
        self.assertEqual(self.store.reconcile("op")["state"], "STALE")
        self.assertEqual(self.store.reconcile("op")["state"], "LATE_ARCHIVED")
        current = self.store.recover()
        self.assertEqual(current["next_action"], "resolve_blockers")
        self.assertEqual(current["blockers"], ("缺复核",))
        self.assertEqual(current["inputs"]["native"].snapshot(), FIRST.snapshot())
        with self.assertRaises(ValueError):
            self.store.commit_logical(B, approve(current["pin"], op="new"))
        with self.assertRaises(ValueError):
            self.store.recover(expected=self.pin)

    def test_file_parent_drift_before_and_after(self):
        original = self.base.read_bytes()
        self.base.write_bytes(original + b" ")
        with self.assertRaises(ValueError):
            self.store.write_native(SECOND, self.approval)
        self.base.write_bytes(original)
        self.store.write_native(SECOND, self.approval)
        self.base.write_bytes(original.replace(b'"width_nm":4', b'"width_nm":5'))
        self.assertEqual(self.store.reconcile("op")["state"], "STALE")
        self.assertIn("parent_drift", self.store.recover()["blockers"])
        self.assertEqual(self.store.recover()["events"], ())

    def test_invalid_sources_missing_task_or_skipped_generation_and_scope(self):
        for change in (dict(mode="off"), dict(sources=TASK.sources[1:]), dict(sources=SOURCES[:-1] + ((SOURCES[-1][0], "错"),)),
                       dict(requirements=()), dict(generation=3), dict(project_id="other")):
            with self.assertRaises(ValueError):
                self.store.replace_task(replace(TASK, **(dict(generation=2) | change)), expected=self.pin)
        for change in (dict(whitelist=()), dict(requirement_id="other"), dict(evidence=source("absent")),
                       dict(evidence=source("logic")), dict(rationale="绕过"), dict(pin="old"), dict(target="ignored"), dict(whitelist=("title", "drawing"))):
            with self.assertRaises(ValueError):
                self.store.commit_logical(B, replace(approve(self.pin), **change))
        locked = replace(TASK, generation=2, locks=(("logical", "drawing", "保护整张图面"),))
        locked = replace(locked, sources=SOURCES + (review(locked, B, "op"),))
        self.store.replace_task(locked, expected=self.pin)
        with self.assertRaises(ValueError):
            self.store.commit_logical(B, approve(self.store.recover()["pin"], task=locked))
        with closing(sqlite3.connect(self.db.with_name("legacy.db"))) as db:
            Journal.create(db, FIRST.snapshot(), "old")
            with self.assertRaises(ValueError):
                Workspace(db, self.origin).recover()

    def test_bad_native_history_physical_anchor_and_parent(self):
        for target in (replace(SECOND, expected=FIRST.expected),
                       replace(SECOND, expected_physical_sha256="0"*64)):
            with self.assertRaisesRegex(ValueError, "账本|读回|相邻"):
                self.store.write_native(target, replace(self.approval, target=input_digest(target)))
        self.assertEqual(self.store.recover()["pin"], self.pin)
        task = replace(TASK, generation=2)
        task = replace(task, sources=SOURCES + (review(task, FIRST, "op"),))
        self.store.replace_task(task, expected=self.pin)
        with self.assertRaisesRegex(ValueError, "相邻"):
            self.store.write_native(FIRST, approve(self.store.recover()["pin"], FIRST, task=task))
        with closing(sqlite3.connect(self.db.with_name("no-root.db"))) as db:
            with self.assertRaisesRegex(ValueError, "历史"):
                Workspace.create(db, TASK, logical=LOGIC, native=SECOND)
            with self.assertRaisesRegex(ValueError, "历史"):
                Workspace.create(db, replace(TASK, generation=2), logical=LOGIC, native=FIRST)

    def test_trace_change_reopens_full_physical_capture_not_just_identity(self):
        data, first, _ = native_root()
        a, b = first.physical.traces
        child = native_child(first, data, traces=(replace(a, width_nm=9), b))
        name = ("copper/route-a",)
        task = replace(TASK, generation=2, rules=(("native", name[0]),))
        text = review_text(task, first, child, operation_id="edit", requirement_id="D1",
                           rationale="线宽变更", whitelist=name)
        proof = Source("review-trace", "2", sha256(text.encode()).hexdigest())
        self.store.replace_task(replace(task, sources=SOURCES + ((proof, text),)), expected=self.pin)
        approval = Approval(self.store.recover()["pin"], input_digest(child), "edit", "D1",
                            "线宽变更", proof, name)
        key = self.store.write_native(child, approval)["copy_id"]
        path = self.store.copy_path(key)
        actual = path.read_bytes()
        path.write_bytes(actual.replace(b'"width_nm":9', b'"width_nm":4'))
        self.assertEqual(self.store.reconcile("edit")["state"], "READBACK_REQUIRED")
        path.write_bytes(actual)
        result = self.store.reconcile("edit")
        self.assertIn("rule-input/route-a", result["impact"]["observe_ids"])
        self.assertEqual(self.store.recover()["inputs"]["native"].physical, child.physical)

    def test_writer_race_independent_connections(self):
        start = Barrier(2)

        def compete(kind):
            with closing(sqlite3.connect(self.db)) as db:
                w = Workspace(db, self.origin)
                start.wait(timeout=5)
                try:
                    if kind == "native":
                        w.write_native(SECOND, self.approval)
                    else:
                        w.commit_logical(B, approve(self.pin, B, "logic"))
                    return True
                except ValueError:
                    return False

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(compete, ["logical", "native"]), [True, False])
        restored = self.store.recover()
        self.assertIn(len(restored["evidence"]), (3, 4))
        self.assertNotEqual(bool(restored["active_operation"]), bool(restored["events"]))

    def test_failure_even_after_seal_rolls_back_every_projection(self):
        save = self.store._save

        def fail(*args):
            save(*args)
            raise OSError("模拟提交失败")

        with patch.object(self.store, "_save", side_effect=fail):
            with self.assertRaises(OSError):
                self.store.commit_logical(B, approve(self.pin))
            with self.assertRaises(OSError):
                self.store.write_native(SECOND, self.approval)
        self.assertEqual(self.store.recover()["pin"], self.pin)
        self.assertEqual(list(self.db.parent.glob("isolated-*.json")), [self.base])
        self.store.write_native(SECOND, self.approval)
        with patch.object(self.store, "_save", side_effect=fail):
            with self.assertRaises(OSError):
                self.store.reconcile("op")
        self.assertEqual(self.store.recover()["events"], ())
        self.assertEqual(self.store.reconcile("op")["event"]["sequence"], 1)

    def test_logic_ack_loss_replays_exact_result_even_when_native_pending(self):
        code = """
import os, sqlite3, sys
sys.path.insert(0, 'tests')
from test_transaction_workspace import B, approve
from forgepcb.transactions import Workspace
w = Workspace(sqlite3.connect(sys.argv[1]), sys.argv[2])
w.commit_logical(B, approve(sys.argv[3]))
os._exit(72)
"""
        self.child(code, self.pin, status=72)
        with closing(sqlite3.connect(self.db)) as conn:
            store = Workspace(conn, self.origin)
            committed = store.recover()
            store.write_native(SECOND, approve(committed["pin"], SECOND, "next"))
            waiting = store.recover()
            with patch.object(store, "_save", side_effect=AssertionError("重送不得写入")):
                receipt = store.commit_logical(B, approve(self.pin))
                self.assertEqual(canonical(receipt), canonical(committed["evidence"][-1]["result"]))
                for target, approval in (
                    (replace(B, title="another"), approve(self.pin)),
                    (B, replace(approve(self.pin), pin=waiting["pin"])),
                    (B, replace(approve(self.pin), rationale="不同依据")),
                ):
                    with self.assertRaisesRegex(ValueError, "载荷"):
                        store.commit_logical(target, approval)
            current = store.recover()
            for key in ("pin", "event_log", "evidence", "outcomes", "active_operation", "active_copy"):
                self.assertEqual(current[key], waiting[key])
            store.reconcile("next")
            self.assertEqual(store.commit_logical(B, approve(self.pin)), receipt)
            self.assertEqual(len(store.recover()["events"]), 2)
            with self.assertRaisesRegex(ValueError, "原生"):
                store.commit_logical(B, approve(self.pin, op="next"))

    def test_logic_concurrent_duplicate_returns_same_receipt(self):
        start = Barrier(2)

        def run(_):
            with closing(sqlite3.connect(self.db)) as conn:
                w = Workspace(conn, self.origin)
                start.wait(timeout=5)
                return w.commit_logical(B, approve(self.pin))

        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(run, range(2))
        self.assertEqual(first, second)
        self.assertEqual(len(self.store.recover()["evidence"]), 3)
        self.assertEqual(len(self.store.recover()["events"]), 1)

    def test_crash_during_stage_never_promotes_or_reissues_target(self):
        # 第一次在发布父版前中断，没有文件也没有持久 arm，确认 NOT_APPLIED。
        self.crash("before_stage")
        pending = self.store.recover()
        self.assertFalse(self.store.copy_path(pending["active_copy"]).exists())
        self.assertEqual(self.store.reconcile("op")["state"], "NOT_APPLIED")
        self.assertFalse(self.store.recover()["events"])
        self.assertEqual(self.store.reconcile("op")["state"], "LATE_ARCHIVED")

    def test_crash_after_stage_before_arm_confirms_exact_parent(self):
        self.crash("after_stage")
        pending = self.store.recover()
        key = pending["active_copy"]
        path = self.store.copy_path(key)
        self.assertEqual(json.loads(path.read_bytes())["native"], json.loads(self.base.read_bytes())["native"])
        with patch.object(self.store, "_publish", side_effect=AssertionError("恢复不允许写目标")):
            self.assertEqual(self.store.reconcile("op")["state"], "NOT_APPLIED")
        self.assertEqual(self.store.recover()["events"], ())

    def test_windows_path_skips_only_unsupported_directory_open(self):
        dbpath = self.db.with_name("win.db")
        original_open = os.open

        def no_directory_open(path, *args, **kwargs):
            if Path(path) == dbpath.parent:
                raise PermissionError(13, "Windows CRT")
            return original_open(path, *args, **kwargs)

        with closing(sqlite3.connect(dbpath)) as conn, patch.object(Workspace, "_windows", return_value=True):
            with patch("forgepcb.transactions.os.open", side_effect=no_directory_open):
                w = Workspace.create(conn, TASK, logical=LOGIC, native=FIRST)
                approval = approve(w.recover()["pin"], SECOND)
                with patch("forgepcb.transactions.os.replace", side_effect=PermissionError(13, "文件锁")):
                    with self.assertRaises(PermissionError):
                        w.write_native(SECOND, approval)
                self.assertEqual(w.reconcile("op")["state"], "NOT_APPLIED")
                self.assertFalse(w.recover()["events"])
                w.commit_logical(B, approve(w.recover()["pin"], B, "logic"))
                key = w.write_native(SECOND, approve(w.recover()["pin"], SECOND, "next"))["copy_id"]
                self.assertTrue(w.copy_path(key).is_file())
                self.assertEqual(w.reconcile("next")["state"], "COMMITTED")

    def test_real_directory_sync_error_propagates_and_retry_checks_existing_copy(self):
        dbpath = self.db.with_name("sync.db")
        with closing(sqlite3.connect(dbpath)) as conn:
            with patch.object(Workspace, "_sync_directory", side_effect=PermissionError(13, "目录同步")):
                with self.assertRaises(PermissionError):
                    Workspace.create(conn, TASK, logical=LOGIC, native=FIRST)
            root = json.loads(conn.execute("SELECT body FROM forge_transactions WHERE seq=1").fetchone()[0])
            w = Workspace(conn, root["origin"])
            pending = w.recover()
            self.assertEqual(pending["next_action"], "retry_exact_create")
            with self.assertRaises(ValueError):
                w.commit_logical(B, approve(pending["pin"]))
            path = w.copy_path("base")
            original = path.read_bytes()
            self.assertEqual(list(path.parent.glob("*.pending")), [])
            # 既有文件不能当作完成证明，也不能被 retry 覆盖。
            path.write_bytes(b"foreign")
            with self.assertRaises(ValueError):
                Workspace.create(conn, TASK, logical=LOGIC, native=FIRST)
            self.assertEqual(path.read_bytes(), b"foreign")
            path.write_bytes(original)
            with patch.object(Workspace, "_publish", side_effect=AssertionError("禁止重复发布")):
                w = Workspace.create(conn, TASK, logical=LOGIC, native=FIRST)
                self.assertEqual(Workspace.create(conn, TASK, logical=LOGIC, native=FIRST).origin, w.origin)
            self.assertEqual(w.recover()["next_action"], "fresh_approval_and_preflight")

    def test_create_process_interrupt_before_or_after_publish_or_ack(self):
        code = """
import os, sqlite3, sys
sys.path.insert(0, 'tests')
from test_transaction_workspace import FIRST, LOGIC, TASK
from forgepcb.transactions import Workspace
publish = Workspace._publish
def interrupt(self, key, text, *, new):
    if sys.argv[3] == "before":
        os._exit(73)
    publish(self, key, text, new=new)
    if sys.argv[3] == "after":
        os._exit(73)
Workspace._publish = interrupt
Workspace.create(sqlite3.connect(sys.argv[1]), TASK, logical=LOGIC, native=FIRST)
os._exit(73)
"""
        for when in ("before", "after", "ack"):
            with self.subTest(when=when):
                db = self.db.with_name(when + ".sqlite")
                process = subprocess.run([sys.executable, "-B", "-c", code, db, self.origin, when],
                                         capture_output=True, text=True, timeout=20)
                self.assertEqual(process.returncode, 73, process.stderr)
                with closing(sqlite3.connect(db)) as conn:
                    root = json.loads(conn.execute("SELECT body FROM forge_transactions WHERE seq=1").fetchone()[0])
                    w = Workspace(conn, root["origin"])
                    self.assertEqual(w.copy_path("base").exists(), when != "before")
                    with self.assertRaises(ValueError):
                        Workspace.create(conn, replace(TASK, tool_version="conflict"), logical=LOGIC, native=FIRST)
                    repaired = Workspace.create(conn, TASK, logical=LOGIC, native=FIRST)
                    self.assertEqual(repaired.origin, w.origin)
                    self.assertEqual(len(repaired.recover()["evidence"]), 2)
                    self.assertFalse(repaired.recover()["events"])

    @unittest.skipIf(os.name == "nt", "POSIX hard-link publication boundary")
    def test_create_posix_interrupt_between_link_and_unlink_removes_only_own_temp(self):
        code = """
import os, sqlite3, sys
sys.path.insert(0, 'tests')
from test_transaction_workspace import FIRST, LOGIC, TASK
from forgepcb.transactions import Workspace
link = os.link
def after_link(src, dst):
    link(src, dst)
    os._exit(74)
os.link = after_link
Workspace.create(sqlite3.connect(sys.argv[1]), TASK, logical=LOGIC, native=FIRST)
"""
        db = self.db.with_name("between.db")
        process = subprocess.run([sys.executable, "-B", "-c", code, db],
                                 capture_output=True, text=True, timeout=20)
        self.assertEqual(process.returncode, 74, process.stderr)
        unrelated = self.db.parent / "unrelated.pending"
        unrelated.write_bytes(b"other")
        with closing(sqlite3.connect(db)) as conn:
            root = json.loads(conn.execute("SELECT body FROM forge_transactions WHERE seq=1").fetchone()[0])
            interrupted = Workspace(conn, root["origin"])
            self.assertEqual(interrupted.copy_path("base").stat().st_nlink, 2)
            ready = Workspace.create(conn, TASK, logical=LOGIC, native=FIRST)
            self.assertEqual(ready.copy_path("base").stat().st_nlink, 1)
            self.assertEqual(list(db.parent.glob("*.pending")), [unrelated])
            self.assertEqual(unrelated.read_bytes(), b"other")

    def test_concurrent_identical_creates_share_single_registered_copy(self):
        db = self.db.with_name("concurrent.db")
        start = Barrier(2)

        def run(_):
            with closing(sqlite3.connect(db)) as conn:
                start.wait(timeout=5)
                return Workspace.create(conn, TASK, logical=LOGIC, native=FIRST).origin

        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(run, range(2))
        self.assertEqual(first, second)
        self.assertEqual(len(list(db.parent.glob("isolated-*.json"))), 2)  # 含 setUp 工程
        self.assertEqual(list(db.parent.glob("*.pending")), [])

    def test_valid_but_conflicting_event_checkpoint_and_lost_tail(self):
        old = self.store.recover()
        self.store.commit_logical(B, approve(self.pin))
        with self.conn:
            self.conn.execute("UPDATE forge_seal SET log=?, checkpoint=?", (old["event_log"], old["checkpoint"]))
        with self.assertRaises(ValueError):
            self.store.recover()
        with self.conn:
            self.conn.execute("DELETE FROM forge_transactions WHERE seq=2")
        with self.assertRaises(ValueError):
            self.store.recover()


if __name__ == "__main__":
    unittest.main()
