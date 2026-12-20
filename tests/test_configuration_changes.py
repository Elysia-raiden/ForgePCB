"""Z07: real CLI/SQLite across disconnect, commit, stale page, and missing ledger rows."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from shutil import copyfile
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical, digest
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from test_configuration_cli import ROOT, prepare_fixture


class ConfigurationChangePullTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.inputs = self.root / "independent"
        prepare_fixture(self.inputs)
        self.db = self.root / "workspace.sqlite"
        self.origin = self.root / "origin.txt"
        self.draft = json.loads((self.inputs / "ready.json").read_text(encoding="utf-8"))
        self.draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        self.pin = self.call("init", "--bundle", self.inputs / "bundle.json")["pin"]
        self.service = ConfigurationService.open(self.db, self.origin, expected_pin=self.pin)

    def file(self, name, value):
        path = self.inputs / (name + ".json")
        path.write_text(canonical(value), encoding="utf-8")
        return path

    def call(self, action, *args, code=0, db=None, origin=None):
        process = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(db or self.db), "--origin", str(origin or self.origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((process.returncode, process.stderr), (code, ""), (process.stdout, process.stderr))
        self.assertEqual(len(process.stdout.splitlines()), 1, process.stdout)
        return json.loads(process.stdout)

    def pull(self, *, scope="check/spice", since=None, page=None, limit=1, pin=None, **kwargs):
        args = ["--pin", pin or self.pin, "--scope", scope, "--limit", str(limit)]
        if since is not None:
            args.extend(("--since", self.file("since", since)))
        if page is not None:
            args.extend(("--page", self.file("page", page)))
        return self.call("changes", *args, **kwargs)

    def confirm(self, draft, operation_id):
        source = self.file("draft-" + operation_id, draft)
        proposal = self.call("preview", "--pin", self.pin, "--draft", source)
        self.assertTrue(proposal["can_confirm"])
        args = ("--pin", self.pin, "--draft", source, "--preview-digest", proposal["preview_digest"],
                "--operation-id", operation_id, "--actor", "合成操作者")
        event = self.call("confirm", *args)["event"]
        self.pin = self.call("show")["pin"]
        return event, args

    def disk(self, database=None):
        database = database or self.db
        paths = [database, self.origin, *sorted(database.parent.glob(database.name + "-*"))]
        return tuple((p.name, p.read_bytes(), p.stat().st_mtime_ns) for p in paths)

    def test_scoped_reversal_keeps_two_real_events_and_filters_lock_only_event(self):
        empty = self.pull()
        self.assertEqual((empty["state"], empty["head"]["sequence"]), ("BASELINE", 0))
        self.assertEqual(empty["baseline"]["check/spice"]["state"], "UNCONFIGURED")
        initial, _ = self.confirm(self.draft, "initial")
        self.assertEqual(initial["sequence"], 1)
        confirmed = self.pull()
        baseline = confirmed["cursor"]
        self.assertEqual(confirmed["baseline"]["check/spice"]["summary"]["execution"], "DISABLED")
        timing = self.pull(scope="check/timing")
        self.assertEqual(timing["baseline"]["check/timing"]["summary"]["obligation_reason"],
                         "manual_evidence_missing")
        port_before = self.pull(scope="port/sensor")["cursor"]
        before = self.disk()
        work = deepcopy(self.draft)
        work["checks"]["spice"] = "AUTO"
        source = self.file("preview-without-confirmation", work)
        self.assertTrue(self.call("preview", "--pin", self.pin, "--draft", source)["can_confirm"])
        abandoned = self.pull(since=baseline)
        self.assertEqual((abandoned["state"], abandoned["changes"], abandoned["cursor"]),
                         ("DELTA", [], baseline))
        self.assertEqual(self.disk(), before)

        enable, duplicate_args = self.confirm(work, "enable")
        work["locks"] = {"sensor": "I2C1"}
        lock, _ = self.confirm(work, "lock-only")
        work["checks"]["spice"] = "DISABLED"
        disable, _ = self.confirm(work, "disable")
        self.assertEqual((enable["sequence"], lock["sequence"], disable["sequence"]), (2, 3, 4))
        stable = self.disk()
        self.assertEqual(self.call("confirm", *duplicate_args)["event"], enable)
        first = self.pull(since=baseline)
        self.assertEqual((first["state"], first["total_changes"], first["remaining_changes"]),
                         ("DELTA", 2, 1))
        self.assertIsNone(first["cursor"])
        self.assertIsNotNone(first["next_page"])
        self.assertEqual(first, self.pull(since=baseline))
        self.assertEqual(first, self.service.changes(expected_pin=self.pin, scope=("check/spice",),
                                                    since=baseline, limit=1))
        second = self.pull(since=baseline, page=first["next_page"])
        self.assertEqual((second["state"], second["total_changes"], second["remaining_changes"]),
                         ("DELTA", 2, 0))
        self.assertEqual(second, self.pull(since=baseline, page=first["next_page"]))
        self.assertIsNone(second["next_page"])
        self.assertEqual(second["cursor"]["sequence"], 4)
        for reply, event, settings in ((first, enable, ("DISABLED", "AUTO")),
                                       (second, disable, ("AUTO", "DISABLED"))):
            record, = reply["changes"]
            self.assertEqual((record["event_id"], record["sequence"]), (event["event_id"], event["sequence"]))
            delta, = record["changes"]
            self.assertEqual(delta["scope"], "check/spice")
            self.assertEqual(tuple(delta[key]["summary"]["execution"] for key in ("before", "after")),
                             settings)
        sensor = self.pull(scope="port/sensor", since=port_before)
        self.assertEqual([row["event_id"] for row in sensor["changes"]], [lock["event_id"]])
        self.assertEqual(sensor["changes"][0]["changes"][0]["after"]["summary"]["locked_instance"], "I2C1")
        self.assertEqual(self.pull(since=second["cursor"])["changes"], [])
        self.assertEqual(self.disk(), stable)

        self.assertEqual(self.pull(since=baseline, page=first["next_page"], limit=2, code=1)["reason"],
                         "page_cursor_binding_changed")
        self.assertEqual(self.pull(scope="port/sensor", since=port_before, page=first["next_page"],
                                  code=1)["reason"], "page_cursor_binding_changed")
        self.assertEqual(self.pull(scope="port/sensor", since=baseline, code=1)["reason"],
                         "change_cursor_scope_or_project_changed")
        # Even an internally consistent token cannot be used at a filtered-out
        # sequence or treated as a change cursor. No server-side position moves.
        fake = dict(first["next_page"], after_sequence=lock["sequence"])
        fake["page_sha256"] = digest({k: v for k, v in fake.items() if k != "page_sha256"})
        self.assertEqual(self.pull(since=baseline, page=fake, code=1)["reason"],
                         "page_cursor_not_a_retained_boundary")
        work["checks"]["spice"] = "AUTO"
        self.confirm(work, "head-moved")
        self.assertEqual(self.pull(since=baseline, page=first["next_page"], code=1)["reason"],
                         "page_cursor_binding_changed")
        self.assertEqual(self.pull(since=second["cursor"])["changes"][0]["sequence"], 5)

    def test_wrong_verified_anchor_rebuild_differs_from_stale_current_tail(self):
        self.confirm(self.draft, "original")
        baseline = self.pull()["cursor"]
        work = deepcopy(self.draft)
        work["checks"]["spice"] = "AUTO"
        self.confirm(work, "enable")
        work["checks"]["spice"] = "DISABLED"
        self.confirm(work, "disable")
        first = self.pull(since=baseline)
        old_pin = self.pin
        old_head = first["head"]
        task_doc = json.loads((self.inputs / "bundle.json").read_text(encoding="utf-8"))["task"]
        task = replace(decode(TaskPackage, task_doc), generation=old_head["generation"] + 1,
                       requirements=(("configuration", "新的独立工程前提"),))
        self.assertEqual(self.call("replace-task", "--pin", self.pin, "--task",
                                   self.file("new-task", encode(task))), {"state": "REBOUND"})
        self.pin = self.call("show")["pin"]
        before = self.disk()
        refusal = self.pull(since=baseline, page=first["next_page"], code=1)
        self.assertEqual((refusal["state"], refusal["reason"]),
                         ("REBUILD", "change_cursor_task_premise_changed"))
        self.assertIsNone(refusal["cursor"])
        self.assertIsNone(refusal["baseline"])
        self.assertEqual(refusal["changes"], [])
        stale_read = self.pull(pin=old_pin, since=baseline, code=1)
        self.assertEqual((stale_read["state"], stale_read["reason"], stale_read["head"]),
                         ("HOLD", "workspace_pin_mismatch", None))
        rebuilt = self.pull()
        self.assertEqual(rebuilt["head"]["revision"], old_head["revision"])
        self.assertEqual(rebuilt["head"]["sequence"], old_head["sequence"])
        self.assertNotEqual(rebuilt["head"]["task_basis"], old_head["task_basis"])
        self.assertEqual(rebuilt["baseline"]["check/spice"]["state"], "HISTORICAL")
        corrupt_cursor = dict(rebuilt["cursor"], event_checkpoint="0" * 64)
        self.assertEqual(self.pull(since=corrupt_cursor, code=1)["reason"],
                         "change_cursor_not_on_verified_history")
        # The scope comparison alone is insufficient if a caller edits the
        # scope in a retained marker; the original cursor digest also binds it.
        edited_scope = dict(rebuilt["cursor"], scope=["check/timing"])
        self.assertEqual(self.pull(scope="check/timing", since=edited_scope, code=1)["reason"],
                         "change_cursor_not_on_verified_history")
        self.assertEqual(self.disk(), before)
        multiple = self.service.changes(expected_pin=self.pin, scope=("port/sensor", "check/spice"))
        self.assertEqual(multiple["cursor"]["scope"], ["check/spice", "port/sensor"])
        self.assertEqual(set(multiple["baseline"]), {"port/sensor", "check/spice"})
        self.assertEqual(self.service.changes(expected_pin=self.pin, scope=("check/spice", "check/spice"))["state"],
                         "HOLD")

        same_semantics = replace(task, generation=task.generation + 1)
        self.assertEqual(self.call("replace-task", "--pin", self.pin, "--task",
                                   self.file("explicit-new-task-same-semantics", encode(same_semantics))),
                         {"state": "REBOUND"})
        self.pin = self.call("show")["pin"]
        explicit = self.pull(since=rebuilt["cursor"], code=1)
        self.assertEqual(explicit["reason"], "change_cursor_task_premise_changed")
        self.assertEqual(explicit["head"]["task_basis"], rebuilt["head"]["task_basis"])

        other_db, other_origin = self.root / "other.sqlite", self.root / "other-origin.txt"
        other = self.call("init", "--bundle", self.inputs / "bundle.json", db=other_db, origin=other_origin)
        wrong = self.pull(db=other_db, origin=other_origin, pin=other["pin"], since=rebuilt["cursor"], code=1)
        self.assertEqual((wrong["state"], wrong["reason"]), ("REBUILD", "change_cursor_scope_or_project_changed"))
        self.assertIsNone(wrong["baseline"])

    def test_same_origin_semantically_converged_branch_cannot_resume_its_sibling(self):
        self.confirm(self.draft, "origin-common-confirmation")
        common_pin = self.pin
        branch_b = self.root / "branch-b.sqlite"
        copyfile(self.db, branch_b)
        declared = json.loads((self.inputs / "bundle.json").read_text(encoding="utf-8"))["task"]
        original_task = decode(TaskPackage, declared)

        def branch(database, label):
            opened = self.call("show", "--pin", common_pin, db=database)
            change = replace(original_task, generation=opened["generation"] + 1,
                             requirements=(("configuration", "分支 " + label),))
            updated = self.call("replace-task", "--pin", common_pin, "--task",
                                self.file("different-" + label, encode(change)), db=database)
            self.assertEqual(updated, {"state": "REBOUND"})
            divergent = self.call("show", db=database)
            restore = replace(original_task, generation=divergent["generation"] + 1)
            self.assertEqual(self.call("replace-task", "--pin", divergent["pin"], "--task",
                                       self.file("restore-" + label, encode(restore)), db=database),
                             {"state": "REBOUND"})
            restored = self.call("show", db=database)
            return restored["pin"], self.pull(db=database, pin=restored["pin"])["cursor"]

        pin_a, cursor_a = branch(self.db, "A")
        pin_b, cursor_b = branch(branch_b, "B")
        self.assertNotEqual(pin_a, pin_b)
        self.assertEqual({k: v for k, v in cursor_a.items() if k not in ("workspace_pin", "cursor_sha256")},
                         {k: v for k, v in cursor_b.items() if k not in ("workspace_pin", "cursor_sha256")})
        stable_b = self.disk(branch_b)
        refused = self.pull(db=branch_b, pin=pin_b, since=cursor_a, code=1)
        self.assertEqual((refused["state"], refused["reason"]),
                         ("REBUILD", "change_cursor_transaction_pin_mismatch"))
        self.assertEqual((cursor_a["workspace_pin"], cursor_b["workspace_pin"]), (pin_a, pin_b))
        self.assertEqual(refused["changes"], [])
        self.assertIsNone(refused["baseline"])
        self.assertIsNone(refused["cursor"])
        self.assertIsNone(refused["next_page"])
        self.assertEqual(self.disk(branch_b), stable_b)

        work = deepcopy(self.draft)
        work["checks"]["spice"] = "AUTO"
        source = self.file("branch-b-next-confirm", work)
        proposal = self.call("preview", "--pin", pin_b, "--draft", source, db=branch_b)
        self.assertTrue(proposal["can_confirm"])
        result = self.call("confirm", "--pin", pin_b, "--draft", source,
                           "--preview-digest", proposal["preview_digest"], "--operation-id", "branch-b-next",
                           "--actor", "合成操作者", db=branch_b)
        b_now = self.call("show", db=branch_b)["pin"]
        positive = self.pull(db=branch_b, pin=b_now, since=cursor_b)
        row, = positive["changes"]
        self.assertEqual(row["event_id"], result["event"]["event_id"])
        self.assertEqual(positive["cursor"]["workspace_pin"], b_now)
        self.assertEqual(self.pull(db=branch_b, pin=b_now, since=cursor_a, code=1)["reason"],
                         "change_cursor_transaction_pin_mismatch")

        # A correctly shaped pre-pin cursor is never promoted by the new reader.
        legacy = {k: v for k, v in cursor_b.items() if k not in ("workspace_pin", "cursor_sha256")}
        legacy["format"] = "forgepcb.configuration-change/1"
        legacy["cursor_sha256"] = digest(legacy)
        self.assertEqual(self.pull(db=branch_b, pin=b_now, since=legacy, code=1)["reason"],
                         "invalid_change_cursor")

    def test_a_missing_real_transaction_never_builds_a_cursor_or_baseline(self):
        self.confirm(self.draft, "original")
        baseline = self.pull()["cursor"]
        old_pin = self.pin
        damaged = self.root / "damaged-copy.sqlite"
        retired = self.root / "retired-copy.sqlite"
        copyfile(self.db, retired)
        work = deepcopy(self.draft)
        work["checks"]["spice"] = "AUTO"
        self.confirm(work, "enable")
        copyfile(self.db, damaged)
        with closing(sqlite3.connect(damaged)) as connection:
            self.assertEqual(connection.execute("DELETE FROM forge_transactions WHERE seq=3").rowcount, 1)
            connection.commit()

        for db, reason in ((damaged, "workspace_history_unverified"), (retired, "workspace_pin_mismatch")):
            before = self.disk(db)
            for since in (None, baseline):
                refused = self.pull(db=db, since=since, code=1)
                self.assertEqual((refused["state"], refused["reason"]), ("HOLD", reason))
                self.assertIsNone(refused["head"])
                self.assertIsNone(refused["next_page"])
                self.assertIsNone(refused["cursor"])
                self.assertIsNone(refused["baseline"])
                self.assertEqual(refused["changes"], [])
            self.assertEqual(self.disk(db), before)
        self.assertEqual(self.pull(pin=old_pin, db=damaged, code=1)["reason"],
                         "workspace_history_unverified")
        self.assertEqual(self.pull(since=baseline)["changes"][0]["sequence"], 2)
