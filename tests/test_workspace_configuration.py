"""SI1: configuration confirmations through the real on-disk Workspace."""
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from forgepcb.configuration_workflow import POLICY_REFERENCE, evaluate
from forgepcb.events import impact
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import decode, encode, review_text
from forgepcb.transactions import Approval, TaskPackage, Workspace, input_digest
from test_event_inputs import design, source


def _source(reference, content):
    return Source(reference, "1", sha256(content.encode("utf-8")).hexdigest()), content


def _fixture():
    control = Path(__file__).resolve().parents[1] / "examples" / "control"
    library = _source("public-pinmux", (control / "stm32g030f6p6.json").read_text(encoding="utf-8"))
    policy = _source(POLICY_REFERENCE, canonical(dict(
        library=asdict(library[0]), locks={"console": "USART2"},
        checks={"timing": {"required": True, "default": "MANUAL"},
                "spice": {"required": False, "default": "AUTO"}})))
    documents = tuple((source(key), key) for key in (
        "logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask"))
    task = TaskPackage("demo", 1, (("D1", "Inspect configuration"),), (),
                       documents + (library, policy), "si1-test", "run", (("logical", "configuration"),))
    draft = dict(requirements=json.loads((control / "board.json").read_text(encoding="utf-8")),
                 library=asdict(library[0]), checks={"spice": "DISABLED"})
    return task, design(), draft


class ConfigurationWorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "demo.sqlite"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.task, self.logical, self.draft = _fixture()

    def create(self, task=None):
        return Workspace.create(self.db, task or self.task, logical=self.logical)

    def preview(self, store, draft=None, op="confirm-1"):
        state = store.recover()
        result = evaluate(state["task"], state["inputs"]["logical"], draft or self.draft)
        request = dict(pin=state["pin"], operation_id=op, actor="operator-1",
                       preview_digest=result["preview_digest"])
        return state, result, request

    def test_confirm_one_standard_event_and_cold_read_from_the_same_database(self):
        store = self.create()
        before, preview, request = self.preview(store)
        self.assertEqual(preview["status"], "READY")
        self.assertEqual(preview["verification"]["gate"], "BLOCKED")
        self.assertEqual(store.recover(), before)  # Preview without confirmation has no effects.
        committed = store.confirm_configuration(self.draft, **request)
        after = store.recover()
        self.assertEqual(len(after["evidence"]), len(before["evidence"]) + 1)
        self.assertEqual(after["task"].generation, before["task"].generation + 1)
        event, = after["events"]
        self.assertEqual((event.operation_id, event.sequence, event.parent_event_id), ("confirm-1", 1, None))
        self.assertEqual(event.cause_id, digest(committed["confirmation"]))
        self.assertEqual(event.record()["kind"], "logic_committed")
        self.assertEqual(impact(event.before, event.after).changed_ids, ("configuration",))
        self.assertEqual(event.before, self.logical.snapshot())
        actual = after["inputs"]["logical"]
        self.assertEqual(actual.snapshot(), event.after)
        self.assertEqual(actual.revision, actual.stackup.scope.revision)
        self.assertEqual(actual.configuration, canonical(preview["configuration"]))
        self.assertEqual(after["configuration_confirmation"], committed)
        self.assertEqual(after["decisions"][request["operation_id"]], committed["confirmation"])
        self.assertEqual(committed["previous_configuration"], None)
        self.assertEqual(committed["impact"]["observe_ids"], ["configuration"])
        self.assertEqual(committed["confirmation"]["preview"], json.loads(canonical(preview)))
        tables = self.db.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").fetchall()
        self.assertEqual(tables, [("forge_seal",), ("forge_transactions",)])

        cold = """
import json, sqlite3, sys
from forgepcb.transactions import Workspace
s = Workspace(sqlite3.connect(sys.argv[1]), sys.argv[2]).recover(expected=sys.argv[3])
print(json.dumps([s['configuration'], s['configuration_confirmation'], s['events'][0].record()]))
"""
        self.db.close()
        child = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", cold, self.path,
                                store.origin, after["pin"]], check=True, capture_output=True,
                               text=True, encoding="utf-8", timeout=20)
        self.assertEqual(json.loads(child.stdout), [after["configuration"], committed, committed["event"]])

    def test_exact_retry_conflicting_id_stale_parent_noop_and_new_version(self):
        store = self.create()
        before, _, initial = self.preview(store)
        first = store.confirm_configuration(self.draft, **initial)
        after = store.recover()
        reordered = dict(reversed(list(self.draft.items())))
        with closing(sqlite3.connect(self.path)) as independent:
            reopened = Workspace(independent, store.origin)
            self.assertEqual(reopened.confirm_configuration(reordered, **initial), first)
            with self.assertRaisesRegex(ValueError, "同操作 ID"):
                reopened.confirm_configuration(self.draft, **(initial | dict(actor="other")))
            with self.assertRaisesRegex(ValueError, "父版过期"):
                reopened.confirm_configuration(self.draft, **(initial | dict(operation_id="stale")))
            self.assertEqual(after, reopened.recover())
        _, _, same = self.preview(store, op="unchanged")
        with self.assertRaisesRegex(ValueError, "没有实际变化"):
            store.confirm_configuration(self.draft, **same)

        changed = self.draft | {"checks": {"spice": "MANUAL"}}
        _, _, next_request = self.preview(store, changed, "confirm-2")
        with self.assertRaisesRegex(ValueError, "摘要"):
            store.confirm_configuration(changed, **(next_request | dict(preview_digest=initial["preview_digest"])))
        next_result = store.confirm_configuration(changed, **next_request)
        self.assertEqual(next_result["previous_configuration"], first["configuration"])
        final = store.recover()
        self.assertEqual(len(final["events"]), 2)
        self.assertEqual(len(final["evidence"]), len(before["evidence"]) + 2)
        first_event, second_event = final["events"]
        self.assertEqual(second_event.parent_event_id, first_event.event_id)
        self.assertEqual(second_event.before, first_event.after)
        self.assertEqual(store.confirm_configuration(self.draft, **initial), first)
        self.assertEqual(store.recover(), final)

    def test_conflicting_preview_and_old_workspace_without_rule_do_not_write(self):
        store = self.create(replace(self.task, rules=(("logical", "title"),)))
        before, ready, request = self.preview(store)
        self.assertEqual(ready["status"], "READY")
        with self.assertRaisesRegex(ValueError, "没有配置改版权限"):
            store.confirm_configuration(self.draft, **request)
        self.assertEqual(store.recover(), before)

        store.replace_task(replace(self.task, generation=2), expected=before["pin"])
        conflict = json.loads(canonical(self.draft))
        conflict["requirements"]["ports"]["console"]["instances"] = ["USART1"]
        after, preview, request = self.preview(store, conflict)
        self.assertEqual(preview["status"], "CONFLICT")
        with self.assertRaisesRegex(ValueError, "预览未就绪"):
            store.confirm_configuration(conflict, **request)
        self.assertEqual(store.recover(), after)

    def test_task_blocker_and_existing_configuration_fact_lock_are_preserved(self):
        store = self.create(replace(self.task, blockers=("upstream_hold",)))
        blocked, _, request = self.preview(store)
        with self.assertRaisesRegex(ValueError, "任务阻塞"):
            store.confirm_configuration(self.draft, **request)
        self.assertEqual(store.recover(), blocked)

        store.replace_task(replace(self.task, generation=2), expected=blocked["pin"])
        _, _, request = self.preview(store)
        store.confirm_configuration(self.draft, **request)
        after = store.recover()
        lock = ("logical", "configuration", "Freeze the configuration decision")
        store.replace_task(replace(self.task, generation=4, locks=(lock,)), expected=after["pin"])
        changed = self.draft | {"checks": {"spice": "MANUAL"}}
        locked, preview, request = self.preview(store, changed, "confirm-after-lock")
        self.assertEqual(preview["status"], "READY")
        with self.assertRaisesRegex(ValueError, "锁定对象"):
            store.confirm_configuration(changed, **request)
        self.assertEqual(store.recover(), locked)

    def test_ordinary_approved_commit_cannot_bypass_the_configuration_entry(self):
        config = evaluate(self.task, self.logical, self.draft)["configuration"]
        target = replace(design("new"), configuration=canonical(config))
        text = review_text(self.task, self.logical, target, operation_id="ordinary",
                           requirement_id="D1", rationale="exact review", whitelist=("configuration",))
        evidence, text = _source("approval-for-bypass", text)
        store = self.create(replace(self.task, sources=self.task.sources + ((evidence, text),)))
        before = store.recover()
        approval = Approval(before["pin"], input_digest(target), "ordinary", "D1", "exact review", evidence,
                            ("configuration",))
        with self.assertRaisesRegex(ValueError, "独立的配置确认"):
            store.commit_logical(target, approval)
        self.assertEqual(store.recover(), before)

    def test_old_logical_encoding_and_initialization_remain_unchanged(self):
        old_fields = asdict(self.logical)
        del old_fields["configuration"]
        old_json = canonical(old_fields)
        self.assertEqual(canonical(encode(self.logical)), old_json)
        self.assertEqual(input_digest(self.logical), digest(old_fields))
        self.assertEqual(decode(type(self.logical), json.loads(old_json)), self.logical)
        config = canonical(evaluate(self.task, self.logical, self.draft)["configuration"])
        with self.assertRaisesRegex(ValueError, "初始配置只能通过确认事务"):
            Workspace.create(self.db, self.task, logical=replace(self.logical, configuration=config))
        store = self.create()
        self.assertIsNone(store.recover()["configuration"])
        self.assertEqual(store.recover()["events"], ())
