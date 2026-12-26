"""Exercise the opt-in logical fragment path with a pinned, independent fixture grant."""
from base64 import b64decode
from io import StringIO
import json
import unittest

from forgepcb.logical_object_facts import FactCut, FragmentAccess, registered_original_binding
from forgepcb.original_index import OriginalGrant
from forgepcb.project import digest
from forgepcb.project_host import LogicalHost, serve
import test_a10_logical_object_facts as fixture


class FragmentHostTests(unittest.TestCase):
    def setUp(self):
        c = fixture.FactsWorkspaceTests()
        self.addCleanup(c.doCleanups)
        c.setUp()
        self.case = c
        self.target = "circuit/test"
        self.source_id = digest(["forgepcb.logical-fact-item/1", "source", self.target,
            (c.source_a.reference, c.source_a.revision, c.source_a.sha256, "lines:2",
             "exact_extraction_locator")])
        self.cut = FactCut("demo", c.pin, "1", 1, "run", c.initial["event_checkpoint"])
        self.original = registered_original_binding(self.cut, c.source_a)
        self.calls = []

    @staticmethod
    def exchange(host, message):
        sink = StringIO()
        serve(host, [json.dumps(message)], sink)
        return json.loads(sink.getvalue())

    def start(self, owner):
        c = self.case
        h = LogicalHost(c.db, c.origin, c.pin, fragment_authorize=owner)
        key = self.exchange(h, {"op": "observe"})["observation_id"]
        return h, key

    def select(self, h, key, **extras):
        return self.exchange(h, dict(op="fragment-sources", observation_id=key, target=self.target) | extras)

    def read(self, h, key, **extras):
        request = dict(op="read-fragment", observation_id=key, target=self.target,
                       source_id=self.source_id, first_line=2, last_line=2)
        return self.exchange(h, request | extras)

    def authority(self, host, key, workspace, cut, target, source_id):
        self.calls.append((host, key, workspace, cut, target, source_id))
        if (cut, target, source_id) != (self.cut, self.target, self.source_id):
            return None
        return FragmentAccess(workspace, cut, target, source_id, OriginalGrant(self.original, 2, 2, 1, 100, True))

    def test_selected_read_returns_only_exact_authorized_bytes(self):
        h, key = self.start(self.authority)
        before = self.case._files()
        self.assertEqual(self.read(h, key), {"status": "HOLD"})
        self.assertEqual(self.select(h, key), dict(status="SELECTED", observation_id=key, source_ids=[self.source_id]))
        self.assertEqual(self.calls, [])
        a = self.read(h, key)
        b = self.read(h, key)
        self.assertEqual(a, b)
        self.assertEqual(set(a), {"status", "observation_id", "content_base64"})
        self.assertEqual((a["status"], a["observation_id"]), ("AVAILABLE", key))
        self.assertEqual(b64decode(a["content_base64"], validate=True), b"AUTHORISED-LINE\r\n")
        self.assertEqual(len(self.calls), 4)
        self.assertIs(self.calls[0][2], self.calls[1][2])
        self.assertIsNot(self.calls[0][2], self.calls[2][2])
        self.assertEqual(self.case._files(), before)

    def test_no_default_permission_or_payload_grant(self):
        h, key = self.start(None)
        self.assertEqual(self.select(h, key), {"status": "HOLD"})
        self.assertEqual(self.read(h, key), {"status": "HOLD"})
        h, key = self.start(self.authority)
        self.select(h, key)
        for extras in ({"authorize": True}, {"first_line": True}, {"last_line": "2"},
                       {"source_id": "not-a-source-id"}, {"observation_id": {"token": key}}):
            with self.subTest(extras=extras):
                self.assertEqual(self.read(h, key, **extras)["status"], "ERROR")
        self.assertEqual(self.read(h, key, target="circuit/other"), {"status": "HOLD"})
        self.assertEqual(self.read(h, key, source_id="a" * 64), {"status": "HOLD"})
        self.assertEqual(self.read(h, key, observation_id="a" * 32), {"status": "STALE"})
        self.assertFalse(self.calls)
        self.assertEqual(self.read(h, key, first_line=1, last_line=2), {"status": "HOLD"})
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.read(h, key), {"status": "HOLD"})

    def test_selected_id_does_not_survive_reselect_or_new_host(self):
        h, key = self.start(self.authority)
        self.select(h, key)
        other, other_key = self.start(self.authority)
        self.assertEqual(self.read(other, other_key), {"status": "HOLD"})
        self.assertEqual(self.select(h, key, target="circuit/other")["status"], "SELECTED")
        self.assertEqual(self.read(h, key), {"status": "HOLD"})
        self.assertFalse(self.calls)

    def test_release_withdrawal_never_emits_content(self):
        for action in ("deny", "replace", "observe", "close", "task"):
            with self.subTest(action=action):
                self.calls.clear()

                def owner(*scope):
                    grant = self.authority(*scope)
                    if len(self.calls) != 2:
                        return grant
                    if action == "deny":
                        return None
                    if action == "replace":
                        h._fragment_authorize = self.authority
                    elif action in ("observe", "close"):
                        self.exchange(h, {"op": action})
                    else:
                        from dataclasses import replace
                        service, pin = self.case.service, self.case.pin
                        with service._workspace(write=True) as writer:
                            task = writer.recover(expected=pin)["task"]
                            writer.replace_task(replace(task, generation=task.generation + 1), expected=pin)
                    return grant

                h, key = self.start(owner)
                self.select(h, key)
                expected = "HOLD" if action in ("deny", "task") else "STALE"
                self.assertEqual(self.read(h, key), {"status": expected})
                self.assertEqual(len(self.calls), 2)
                retry = self.read(h, key)
                self.assertIn(retry["status"], ("HOLD", "STALE", "CLOSED"))
                self.assertEqual(set(retry), {"status"})
