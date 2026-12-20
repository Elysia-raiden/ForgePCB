"""Hosted P05 through the same read-only configuration service as P04."""
from unittest import TestCase
from unittest.mock import patch

from forgepcb import logical_continuation as p04, logical_direction_review as p05
from forgepcb.transactions import Workspace
import test_a08_p05_logical_direction_review as authored


class ConfigurationDirectionEntryTests(TestCase):
    def setUp(self):
        fixture = authored.A08P05DirectionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.ws, self.service, self.current, self.basis, self.causes = fixture.prepared(
            name="shared-host", port="sensor", option="I2C2")
        self.calls = []

    def grant(self, workspace):
        self.calls.append(workspace)
        scope = p04.Access(workspace, self.ws.inputs["project"], self.current["pin"], ("configuration",),
                           ("port/debug", "port/console", "port/sensor"), ("title",))
        return p05.Access(scope, self.causes, self.basis)

    def test_existing_service_exposes_only_current_host_authorized_advice(self):
        before = self.ws.snapshot()
        report = self.service.direction_review(authorize=self.grant)
        self.assertEqual((report.state, report.cut.pin), ("RECONSIDER", self.current["pin"]))
        self.assertIs(self.calls[0], self.calls[1])
        self.assertFalse(report.authorizes_adoption or report.authorizes_dispatch or report.authorizes_release)
        self.assertEqual(self.service.direction_review(authorize=self.grant), report)
        denied = self.service.direction_review(authorize=report)
        self.assertEqual((denied.state, denied.cut, denied.options, denied.round_id), ("HOLD", None, (), None))
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_late_origin_replacement_withholds_advice_on_the_formal_entry(self):
        before = self.ws.snapshot()
        final_recoveries = []
        recover = Workspace.recover

        def replace_after_last_authority(store, *args, **kwargs):
            result = recover(store, *args, **kwargs)
            if len(self.calls) == 2:
                final_recoveries.append(result["pin"])
                self.ws.origin.write_bytes(b"0" * 64 + b"\n")
            return result

        with patch.object(Workspace, "recover", replace_after_last_authority):
            denied = self.service.direction_review(authorize=self.grant)
        self.assertEqual(final_recoveries, [self.current["pin"]])
        self.assertEqual((denied.state, denied.reason, denied.cut, denied.options, denied.round_id),
                         ("HOLD", "workspace_binding_unavailable", None, (), None))
        after = self.ws.snapshot()
        anchor = self.ws.origin.name
        self.assertNotEqual(after.pop(anchor), before.pop(anchor))
        self.assertEqual(after, before)
        self.ws.assert_no_runtime()
