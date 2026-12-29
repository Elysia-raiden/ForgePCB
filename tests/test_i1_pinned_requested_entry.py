"""Real CLI assembly on a synthetic Workspace with independent owners."""

from contextlib import redirect_stdout
from io import StringIO
from unittest import TestCase
from unittest.mock import patch

from forgepcb.__main__ import main
from forgepcb.workbench_requested_entry import RequestedProviders
from forgepcb.workbench_requested_original import RequestedOriginalFence
import test_a17_logical_requested as fixture


class PinnedRequestedEntryFixture:
    def setUp(self):
        self.scene = fixture.RequestedScene(self)
        self.ws = self.scene.sample.ws
        key = "explicit-pinned-entry"
        original = self.scene.original(key)
        issue = self.scene.issue(key, original)
        self.scene.permit(key, original, issue)
        self.observe = self.scene.observe(key)
        self.pin = self.scene.reopened().show()["pin"]
        self.args = ["workbench", "--db", str(self.ws.db), "--origin", str(self.ws.origin)]

    def cli(self, launch, *, provider=None, pinned=True):
        args = self.args + (["--pin", self.pin] if pinned else [])
        out = StringIO()
        with patch("forgepcb.workbench_gui.launch", side_effect=launch), redirect_stdout(out):
            code = main(args, requested_source_factory=provider)
        return code, out.getvalue()


class PinnedRequestedEntryTests(PinnedRequestedEntryFixture, TestCase):
    def test_actual_pinned_command_uses_one_service_and_reads_on_demand(self):
        chosen = []
        saved = self.scene.snapshot()
        self.scene.observations.clear()

        def provider(service, pin):
            chosen.append((service, pin))
            return RequestedProviders(self.observe)

        def launch(*, initial, open_initial, **opts):
            service, snapshot = open_initial(*initial)
            self.assertIs(service, chosen[0][0])
            self.assertEqual(snapshot["pin"], chosen[0][1])
            self.assertEqual(self.scene.observations, [])
            result = opts["current_request_reader"](service)
            self.assertIsNotNone(result.subject)
            self.assertNotIn("current_request_original_reader", opts)
            self.assertNotIn("current_request_status_reader", opts)

        self.assertEqual(self.cli(launch, provider=provider), (0, ""))
        self.assertEqual(len(chosen), 1)
        self.assertEqual(self.scene.snapshot(), saved)

    def test_default_and_unpinned_never_become_grants(self):
        def uncalled(*_):
            self.fail("unpinned launch consulted the source owner")

        def launch(*, initial, open_initial, **opts):
            self.assertNotIn("current_request_reader", opts)
            self.assertNotIn("current_request_original_reader", opts)
            self.assertIsNotNone(open_initial(*initial))

        self.assertEqual(self.cli(launch), (0, ""))
        self.assertEqual(self.cli(launch, provider=uncalled, pinned=False), (0, ""))

    def test_malformed_owner_is_fail_closed(self):
        def unavailable(*_):
            raise RuntimeError("provider-internal-not-for-console")

        def partial(*_):
            return RequestedProviders(self.observe, original_lookup=lambda _: None)

        def launch(*, initial, open_initial, **opts):
            self.assertEqual(open_initial(*initial)[1]["pin"], self.pin)
            self.assertNotIn("current_request_reader", opts)

        self.assertEqual(self.cli(launch, provider=unavailable), (0, ""))
        self.assertEqual(self.cli(launch, provider=partial), (0, ""))

    def test_same_database_reopen_retires_all_three_readers_and_fence(self):
        fence, calls = RequestedOriginalFence(), []
        provided = []

        def lookup(kind):
            def get(*args):
                calls.append(kind)
                return None
            return get

        def provider(*_):
            provided.append(True)
            return RequestedProviders(self.observe, lookup("original"), lookup("byte"), fence,
                                      lookup("status"), lookup("status-owner"))

        def launch(*, initial, open_initial, open_service, **opts):
            service, _ = open_initial(*initial)
            direction = opts["current_request_reader"]
            original = opts["current_request_original_reader"]
            status = opts["current_request_status_reader"]
            self.assertIs(direction.original_fence, original.fence)
            self.assertIsNotNone(direction(service).subject)
            stamp = fence._sample()
            new_service = open_service(*initial)
            self.assertIsNot(new_service, service)
            self.scene.observations.clear()
            self.assertIsNone(direction(new_service).subject)
            self.assertIsNone(direction(service).subject)
            self.assertIsNone(original.lookup(object()))
            self.assertIsNone(original.authorize(object(), object(), object()))
            self.assertIsNone(status.lookup(object()))
            self.assertIsNone(status.observe(object()))
            self.assertEqual((calls, self.scene.observations, len(provided)), ([], [], 1))
            self.assertNotEqual(fence._sample(), stamp)

        self.assertEqual(self.cli(launch, provider=provider), (0, ""))

    def test_close_retires_callback_without_reopening(self):
        retained = []
        def launch(*, initial, open_initial, **opts):
            service, _ = open_initial(*initial)
            reader = opts["current_request_reader"]
            self.assertIsNotNone(reader(service).subject)
            retained.append((reader, service))

        self.assertEqual(self.cli(launch, provider=lambda *_: RequestedProviders(self.observe)), (0, ""))
        self.scene.observations.clear()
        reader, service = retained[0]
        self.assertIsNone(reader(service).subject)
        self.assertEqual(self.scene.observations, [])

class PinnedRequestedLiveWindowTests(PinnedRequestedEntryFixture, TestCase):
    def setUp(self):
        super().setUp()
        from test_workbench_gui import WorkbenchTkTests
        WorkbenchTkTests.setUp(self)

    def _real_open(self, initial, open_service, open_initial, **opts):
        from forgepcb.workbench_gui import Workbench

        app = Workbench(self.window, open_service, **opts)
        self.assertTrue(app.open_workspace(*initial, opener=open_initial))
        self.assertTrue(app.decision_view.read_current_request())
        self.scene.observations.clear()
        return app

    def test_refresh_to_new_pin_does_not_invoke_old_request_provider(self):
        calls = []

        def owner(workspace):
            calls.append(workspace)
            return self.observe(workspace)

        def launch(*, initial, open_service, open_initial, **opts):
            app = self._real_open(initial, open_service, open_initial, **opts)
            self.assertEqual(app.snapshot["pin"], self.pin)
            calls.clear()
            self.scene.sample.confirmation("s61-independent-cut", **{"power.timing": "DISABLED"})
            app.refresh()
            self.assertNotEqual(app.snapshot["pin"], self.pin)
            self.assertFalse(app.decision_view.read_current_request())
            self.assertEqual((calls, self.scene.observations), ([], []))
            self.assertFalse(opts["current_request_pin_guard"](self.pin))

        self.assertEqual(self.cli(launch, provider=lambda *_: RequestedProviders(owner)), (0, ""))

    def test_unavailable_snapshot_retires_even_if_the_same_pin_returns(self):
        def launch(*, initial, open_initial, open_service, **opts):
            app = self._real_open(initial, open_service, open_initial, **opts)
            app._invalidate_snapshot("测试：保存端暂不可核")
            self.assertIsNone(app.snapshot)
            app.refresh()
            self.assertEqual(app.snapshot["pin"], self.pin)
            self.assertFalse(app.decision_view.read_current_request())
            self.assertEqual(self.scene.observations, [])

        self.assertEqual(self.cli(launch, provider=lambda *_: RequestedProviders(self.observe)), (0, ""))
