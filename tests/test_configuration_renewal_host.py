"""The read-only policy comparison stays tied to the observed Workspace."""
from dataclasses import replace
from io import StringIO
import json
import unittest
from unittest.mock import patch

from forgepcb.configuration_renewal import RenewalAccess
from forgepcb.project import canonical
from forgepcb.project_host import LogicalHost, serve
from forgepcb.transactions import Workspace
import test_configuration_renewal as fixture


class RenewalHostTests(unittest.TestCase):
    def setUp(self):
        lab = self.lab = fixture.RenewalTests()
        self.addCleanup(lab.doCleanups)
        lab.prepare()
        self.host = self.start(self.owner)
        self.key = self.observe()
        self.calls = []
        self.hook = lambda grant: grant

    def start(self, owner):
        return LogicalHost(self.lab.f.db, self.lab.f.origin, self.lab.pin, renewal_authorize=owner)

    def owner(self, host, key, workspace, cut, requested):
        if (host is not self.host or key != self.key or requested != (("opt", "DISABLED"),)):
            return None
        self.calls.append((workspace, cut, requested))
        return self.hook(RenewalAccess(workspace, cut, requested, "v1", self.lab.basis,
                                       canonical(self.lab.floor), canonical(self.lab.plan)))

    def wire(self, msg, host=None):
        reply = StringIO()
        serve(host or self.host, StringIO(canonical(msg) + "\n"), reply)
        return json.loads(reply.getvalue())

    def observe(self, host=None):
        return self.wire({"op": "observe"}, host)["observation_id"]

    def query(self, host=None, **extra):
        return self.wire(dict(op="renewal", observation_id=self.key,
                              changes={"opt": "DISABLED"}) | extra, host)

    def test_same_comparison_and_no_default_access(self):
        self.assertEqual(self.query(basis={})["status"], "ERROR")
        self.assertFalse(self.calls)
        other = self.start(None)
        token = self.observe(other)
        self.assertEqual(self.query(other), {"status": "STALE"})
        self.assertEqual(self.query(other, observation_id=token), {"status": "HOLD"})
        report = self.query()
        self.assertEqual(report["status"], "PREVIEWED")
        self.assertEqual(report["observation_id"], self.key)
        self.assertEqual(report["gate"], "BLOCKED")
        self.assertFalse(report["authorizes_dispatch"] or report["can_confirm"] or report["authorizes_write"])
        self.assertEqual(canonical(report["comparison"]), canonical(self.lab.compare()["comparison"]))
        self.assertEqual(len(self.calls), 2)
        self.assertIs(self.calls[0][0], self.calls[1][0])
        self.assertIs(self.calls[0][1], self.calls[1][1])
        self.assertEqual(self.query(changes={"width": "DISABLED"}), {"status": "HOLD"})
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertEqual(self.lab.before, self.lab.stamp())

    def test_last_owner_change_cannot_release_an_old_result(self):
        for delta in (None, {"decision_revision": "v2"}, {"changes": (("width", "AUTO"),)},
                      {"minimum_text": "{}"}, {"plan_text": "{}"},
                      {"basis": replace(self.lab.basis, confirmation_event="missing")}):
            with self.subTest(delta=delta):
                self.calls.clear()
                self.key = self.observe()
                def alter(grant):
                    if len(self.calls) == 1:
                        return grant
                    return None if delta is None else replace(grant, **delta)
                self.hook = alter
                self.assertEqual(self.query(), {"status": "HOLD"})
                self.assertEqual(len(self.calls), 2)
                self.assertEqual(self.query(), {"status": "STALE"})
        self.assertEqual(self.lab.before, self.lab.stamp())

    def test_close_or_replace_observation_before_return(self):
        def reobserve(grant):
            if len(self.calls) == 2:
                self.key = self.observe()
            return grant
        self.hook = reobserve
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertEqual(self.query()["status"], "PREVIEWED")
        def close(grant):
            self.wire({"op": "close"})
            return grant
        self.hook = close
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertEqual(self.query(), {"status": "CLOSED"})

    def test_withdraw_during_real_last_recovery(self):
        recover = Workspace.recover
        withdrawn = []
        def observe(workspace, **kwargs):
            result = recover(workspace, **kwargs)
            if self.calls and self.calls[0][0] is workspace:
                withdrawn.append(True)
                self.hook = lambda grant: None
            return result
        with patch.object(Workspace, "recover", observe):
            self.assertEqual(self.query(), {"status": "HOLD"})
        self.assertTrue(withdrawn)
        self.assertEqual(self.lab.before, self.lab.stamp())

    def test_real_advance_inside_final_callback(self):
        def advance(grant):
            if len(self.calls) == 2:
                task = self.lab.service._recover(self.lab.pin)["task"]
                with self.lab.service._workspace(write=True) as w:
                    w.replace_task(replace(task, generation=3), expected=self.lab.pin)
            return grant
        self.hook = advance
        self.assertEqual(self.query(), {"status": "HOLD"})
        self.assertEqual(self.lab.service.show()["generation"], 3)
        self.assertEqual(self.query(), {"status": "STALE"})
