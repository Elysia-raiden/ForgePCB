"""The embedded logical host has no wire-level permission channel."""
from dataclasses import replace
from io import StringIO
import json
import unittest

from forgepcb.feedback_facts import FeedbackAccess, read_feedback
from forgepcb.logical_object_facts import present
from forgepcb.project_host import LogicalHost, serve
import test_feedback_nominal as fixture


class FeedbackHostTests(unittest.TestCase):
    open_pair = fixture.FeedbackNominalTests.open_pair

    def prepare(self, upper=31250, *, missing=False):
        doc = fixture.source_doc(upper)
        if missing:
            del doc["bom"]
        doc["unrelated"] = "private unrelated annotation"
        self.service, self.pin, self.binding, self.review = self.open_pair(upper, doc)
        self.calls = []
        self.session = self.host(self.owner)
        self.key = self.observe(self.session)

    def host(self, owner=None):
        return LogicalHost(self.service.database_path, self.service.origin_path, self.pin,
                           feedback_authorize=owner)

    @staticmethod
    def observe(session):
        return session.request({"op": "observe"})["observation_id"]

    def access(self, workspace, cut, target):
        return FeedbackAccess(workspace, cut, target, "owner:current", self.binding, self.review)

    def owner(self, host, key, workspace, cut, target):
        self.calls.append((host, key, target))
        if host is self.session and key == self.key:
            return self.access(workspace, cut, target)
        return None

    def request(self, key=None, target="circuit/fb"):
        return dict(op="feedback", observation_id=key or self.key, target=target)

    def test_line_session_and_exact_selection(self):
        self.prepare()
        def files():
            return [(p.stat().st_mtime_ns, p.read_bytes()) for p in
                    (self.service.database_path, self.service.origin_path)]
        before = files()
        targets = ("part/fb/01", "circuit/fb", "part/fb/1")
        lines = [json.dumps(self.request(target=target)) for target in targets]
        sink = StringIO()
        serve(self.session, lines, sink)
        self.assertNotIn("private unrelated annotation", sink.getvalue())
        rows = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertEqual(len(rows), 3)
        for row, target in zip(rows, targets):
            expected = read_feedback(self.service, target, expected_pin=self.pin, authorize=self.access)
            self.assertEqual(row["result"], json.loads(json.dumps(present(expected))))
            self.assertEqual(row["observation_id"], self.key)
            self.assertIs(row["engineering_approval"], False)
        self.assertEqual(self.calls, [(self.session, self.key, t) for t in targets for _ in range(2)])
        self.assertEqual(files(), before)

    def test_no_wire_grant_no_fallback_and_no_cross_session(self):
        self.prepare()
        invoke = self.session.request
        request = self.request()
        for name in ("grant", "path", "binding", "review", "authorize", "pin"):
            with self.assertRaises(ValueError):
                invoke(request | {name: self.pin})
        self.assertEqual(invoke(request | {"op": "query"})["status"], "OK")
        self.assertEqual(self.calls, [])
        other = self.host(self.owner)
        key = self.observe(other)
        self.assertEqual(other.request(request), {"status": "STALE"})
        self.assertEqual(other.request(self.request(key)), {"status": "HOLD"})
        plain = self.host()
        key = self.observe(plain)
        self.assertEqual(plain.request(self.request(key)), {"status": "HOLD"})
        self.assertEqual(plain.request(self.request(key)), {"status": "STALE"})
        new = self.observe(self.session)
        self.assertEqual(invoke(request), {"status": "STALE"})
        self.assertEqual(invoke(self.request(new)), {"status": "HOLD"})

    def test_current_observation_does_not_adopt_a_new_workspace_head(self):
        self.prepare()
        with self.service._workspace(write=True) as writer:
            task = writer.recover(expected=self.pin)["task"]
            writer.replace_task(replace(task, generation=task.generation + 1), expected=self.pin)
        self.assertEqual(self.session.request(self.request()), {"status": "HOLD"})
        self.assertEqual(self.session.request(self.request()), {"status": "STALE"})
        self.assertEqual(self.calls, [])

    def test_reobserve_close_and_revoke_during_delivery(self):
        self.prepare()
        for action in ("observe", "close", "revoke"):
            seen = []
            def owner(host, key, workspace, cut, target):
                seen.append(key)
                if len(seen) == 2:
                    if action == "revoke":
                        return None
                    host.request(dict(op=action))
                return self.access(workspace, cut, target)
            session = self.host(owner)
            old = self.observe(session)
            result = session.request(self.request(old))
            self.assertEqual(result, {"status": "HOLD" if action == "revoke" else "STALE"})
            self.assertEqual(seen, [old, old])
            if action == "observe":
                self.assertTrue(session.key)
                self.assertNotEqual(old, session.key)
                self.assertEqual(session.request(self.request(session.key))["status"], "OK")
            if action == "close":
                self.assertEqual(session.request(self.request(old)), {"status": "CLOSED"})

    def test_fail_and_unknown_are_not_approvals(self):
        for upper, status in ((3120, "FAIL"), (31250, "UNKNOWN")):
            self.prepare(upper, missing=True)
            response = self.session.request(self.request())
            self.assertEqual((response["status"], response["result"]["status"]), (status, status))
            self.assertIs(response["engineering_approval"], False)
            self.assertTrue(response["result"]["gaps"])
