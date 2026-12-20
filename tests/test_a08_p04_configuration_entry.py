"""P04 through the existing read-only configuration service."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from a08_si5l_fixture import Si5lWorkspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access
from forgepcb.transactions import Workspace


class ConfigurationContinuationEntryTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ws = Si5lWorkspace(self, Path(directory.name))
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=self.ws.initial["pin"])
        self.host_calls = []

    def grant(self, workspace):
        self.host_calls.append(workspace)
        return Access(workspace, self.ws.inputs["project"], self.ws.initial["pin"],
                      ("configuration",), ("port/console",), ("title",))

    def test_same_existing_service_is_read_only_and_rechecks_a_fresh_grant(self):
        initial = self.ws.snapshot()
        report = self.service.continuation(authorize=self.grant)
        self.assertEqual(report.cut.pin, self.ws.initial["pin"])
        self.assertEqual([row.requirement_id for row in report.goals], ["configuration"])
        self.assertEqual([row.name for row in report.targets], ["port/console"])
        self.assertEqual(len(self.host_calls), 2)
        self.assertIs(self.host_calls[0], self.host_calls[1])
        repeated = self.service.continuation(authorize=self.grant, prior=report.cut)
        self.assertEqual(repeated.cut, report.cut)
        self.assertIsNot(self.host_calls[2], self.host_calls[0])
        self.assertEqual(self.ws.snapshot(), initial)
        self.ws.assert_no_runtime()

    def test_denied_or_changed_authority_returns_no_prior_output(self):
        old = self.service.continuation(authorize=self.grant)
        before = self.ws.snapshot()

        def revoked_after_read(workspace):
            if len(self.host_calls) >= 3:
                return None
            return self.grant(workspace)

        revoked = self.service.continuation(authorize=revoked_after_read, prior=old.cut)
        self.assertEqual((revoked.state, revoked.cut, revoked.goals, revoked.targets),
                         ("UNAVAILABLE", None, (), ()))
        direct_cut = self.service.continuation(authorize=old.cut, prior=old.cut)
        self.assertEqual((direct_cut.state, direct_cut.cut, direct_cut.targets),
                         ("UNAVAILABLE", None, ()))
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_changed_independent_anchor_cannot_publish_the_prior_projection(self):
        old = self.service.continuation(authorize=self.grant)
        before = self.ws.snapshot()
        anchor = self.ws.origin

        def superseded_during_final_grant(workspace):
            decision = self.grant(workspace)
            if len(self.host_calls) == 4:
                anchor.write_bytes(b"0" * 64 + b"\n")
            return decision

        denied = self.service.continuation(authorize=superseded_during_final_grant, prior=old.cut)
        self.assertEqual((denied.state, denied.cut, denied.targets), ("UNAVAILABLE", None, ()))
        after = self.ws.snapshot()
        self.assertNotEqual(after.pop(anchor.name), before.pop(anchor.name))
        self.assertEqual(after, before)
        self.ws.assert_no_runtime()


    def test_binding_loss_after_last_authorization_during_real_final_recovery(self):
        old = self.service.continuation(authorize=self.grant)
        recover = Workspace.recover
        final_recoveries = []

        def change_binding(store, *args, **kwargs):
            recovered = recover(store, *args, **kwargs)
            if len(self.host_calls) == 4:
                final_recoveries.append(recovered["pin"])
                self.ws.origin.write_bytes(b"0" * 64 + b"\n")
            return recovered

        initial = self.ws.snapshot()
        with patch.object(Workspace, "recover", change_binding):
            denied = self.service.continuation(authorize=self.grant, prior=old.cut)
        self.assertEqual(final_recoveries, [self.ws.initial["pin"]])
        self.assertEqual((denied.state, denied.cut, denied.targets), ("UNAVAILABLE", None, ()))
        after = self.ws.snapshot()
        self.assertNotEqual(after.pop(self.ws.origin.name), initial.pop(self.ws.origin.name))
        self.assertEqual(after, initial)
        denied_before_read = self.service.continuation(authorize=self.grant, prior=old.cut)
        self.assertEqual((denied_before_read.state, denied_before_read.cut), ("UNAVAILABLE", None))
        self.ws.assert_no_runtime()
