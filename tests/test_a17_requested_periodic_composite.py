"""READ1, an existing independent periodic host, and P04 on one synthetic cut."""
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import logical_requested
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access
from forgepcb.logical_direction_consumption import Binding
from forgepcb.logical_periodic_consumption import PeriodicBinding
from forgepcb.project import digest
from forgepcb.workbench_continuation_controls import expected_cut
from forgepcb.workbench_continuation_entry import read_exact
from forgepcb.workbench_decisions import hosted_requested_direction_reader
from forgepcb.workbench_gui import Workbench
from test_a12_periodic_consumption import PeriodicFixture
from test_a12_periodic_workbench import _reader
from test_a17_logical_requested import RequestedScene
import test_workbench_gui as tk_fixture


class _SameWorkspace:
    def __init__(self, test):
        self.scene = scene = RequestedScene(test)
        self.sample = sample = scene.sample
        self.slot = "a17-composite-request"
        self.project = sample.ws.inputs["project"]
        self.origin = scene.reopened().workspace_origin
        self.targets = sample.targets
        test.assertEqual(self.targets, ("port/debug", "port/console", "port/sensor", "check/circuit.early_sim"))
        # Independently prepare the already-supported A12 host's ordinary
        # retained scope and declaration against this fixture Workspace.
        # No REQUESTED grant, review, or result supplies periodic permission.
        scope = digest(["forgepcb.logical-continuation.scope/1", self.origin, self.project,
                        ["configuration"], sorted(self.targets), ["title"]])
        binding = PeriodicBinding(Binding(self.origin, self.project, scope, "configuration", "synthetic-policy"),
                                  "synthetic-subject", "synthetic-continuous-lineage", "run")
        self.periodic_path = sample.ws.authored / "independent composite period.sqlite"
        self.periodic_inputs = SimpleNamespace(
            f=sample, ws=sample.ws, service=scene.reopened(), binding=binding, path=self.periodic_path,
            originals=(sample.ws.bundle.resolve(), sample.ws.ledger_file.resolve(), scene.db.resolve()))
        self.policy = PeriodicFixture.policy(self.periodic_inputs)
        self.ref = PeriodicFixture.enroll(self.periodic_inputs)
        test.assertFalse(self.periodic_path.samefile(scene.db))
        self.periodic_reader = _reader(self.periodic_inputs, self.ref, self.policy)

        def read_only_permission(intent):
            return intent.binding == binding and intent.action == "READ"

        self.periodic = PeriodicFixture.host(self.periodic_inputs, self.ref, policy=self.policy,
                                            permits=read_only_permission)
        self.intent = scene.original(self.slot)
        self.first = scene.issue(self.slot, self.intent)
        scene.permit(self.slot, self.intent, self.first)
        self.observe_request = scene.observe(self.slot)
        self.p04_calls = []

    def configure_one_period(self):
        self.sample.confirmation("a17-composite-one-real-period", **{"circuit.early_sim": "AUTO"})

    def renew(self):
        current = self.scene.issue(self.slot, self.intent, self.first)
        self.scene.permit(self.slot, self.intent, current)
        return current

    def continuation_host(self, store):
        self.p04_calls.append(store)
        if store.origin != self.origin:
            return None
        return Access(store, self.project, self.sample.current["pin"], ("configuration",), self.targets, ("title",))

    def snapshot(self):
        return self.scene.snapshot(), self.sample.ws._file_identity(self.periodic_path)

    def requested(self, service):
        return logical_requested.read_requested(service, observe=self.observe_request)


class A17RequestedPeriodicCompositeServiceTests(TestCase):
    def test_explicit_renewal_and_single_source_revoke_leave_other_real_reads_identical(self):
        f = _SameWorkspace(self)
        start = f.scene.reopened()
        initial = f.requested(start)
        self.assertEqual((initial.followup.state, initial.subject.state), ("CURRENT", "INITIAL"))
        waiting = f.periodic_reader(start)
        self.assertEqual((waiting.state, waiting.progress.state, waiting.progress.completed_windows),
                         ("CURRENT", "WAITING", 0))
        self.assertEqual(waiting.subject.cut, initial.subject.cut)

        f.configure_one_period()
        moved = f.scene.reopened()
        old = f.requested(moved)
        self.assertEqual((old.followup.state, old.subject), ("HOLD", None))
        successor = f.renew()
        fixed = f.snapshot()
        service = f.scene.reopened()
        current = f.requested(service)
        period = f.periodic.read(service)
        summary = read_exact(service, expected_cut(f.sample.current), authorize=f.continuation_host)

        cut = current.subject.cut
        self.assertEqual((current.followup.state, current.subject.state, current.subject.issued_generations),
                         ("CURRENT", "CONTINUED", 2))
        self.assertEqual(current.subject.item_sha, initial.subject.item_sha)
        self.assertNotEqual((cut, current.subject.round_id), (initial.subject.cut, initial.subject.round_id))
        self.assertEqual((service.workspace_origin, cut.project_id, cut.pin, cut.scope_sha256),
                         (f.origin, f.project, f.sample.current["pin"], f.periodic_inputs.binding.project.scope_sha256))
        self.assertEqual((period.state, period.item.state, period.item.ticket.version, summary.state),
                         ("CURRENT", "PENDING", 0, "CURRENT"))
        self.assertEqual((period.review.cut, period.item.ticket.cut, summary.anchor.cut), (cut, cut, cut))
        cause, = current.followup.review.causes
        self.assertEqual((cause.kinds, cause.evidence_sha256), (("REQUESTED",), successor.source.sha256))
        advice = current.followup.review
        self.assertFalse(advice.authorizes_adoption or advice.authorizes_dispatch or advice.authorizes_release)
        self.assertEqual(current.followup.consumption_state, "UNVERIFIED_NO_CONSUMER_LEDGER")
        self.assertEqual(f.snapshot(), fixed)

        f.scene.enabled = False  # Only the real request host's ordinary permit is withdrawn.
        reopened = f.scene.reopened()
        denied = f.requested(reopened)
        self.assertEqual((denied.followup.state, denied.subject, denied.followup.review.cut,
                          denied.followup.review.causes, denied.followup.review.options),
                         ("HOLD", None, None, (), ()))
        self.assertEqual(f.periodic.read(reopened), period)
        self.assertEqual(read_exact(reopened, expected_cut(f.sample.current), authorize=f.continuation_host), summary)
        self.assertEqual(f.snapshot(), fixed)
        f.sample.ws.assert_no_runtime()


class A17RequestedPeriodicCompositeTkTests(TestCase):
    setUp = tk_fixture.WorkbenchTkTests.setUp

    def test_explicit_periodic_request_and_p04_controls_do_not_lend_each_other_permission(self):
        f = _SameWorkspace(self)
        f.configure_one_period()
        f.renew()
        fixed = f.snapshot()
        observe = hosted_requested_direction_reader(observe=f.observe_request)
        cls = type(f.periodic)
        actual_read = cls.read
        period_calls = []

        def actual_period_read(controller, service):
            period_calls.append(service)
            return actual_read(controller, service)

        with patch.object(cls, "read", actual_period_read):
            app = Workbench(self.window, ConfigurationService.open, current_request_reader=observe,
                            periodic_processing=f.periodic, continuation_authorize=f.continuation_host)
            self.window.geometry("620x440")
            files = f.sample.ws.db, f.sample.ws.origin
            self.assertTrue(app.open_workspace(*files))
            app.tabs.select(app.decision_page)
            self.window.update()
            self.assertEqual((self.window.winfo_width(), self.window.winfo_height()), (620, 440))
            self.assertEqual((f.scene.observations, period_calls, f.p04_calls), ([], [], []))
            page, shelf = app.decision_view, app.decision_view.reason_shelf

            def read_reason(key):
                shelf.items.selection_set(key)
                self.window.update()
                self.assertFalse(shelf.read_button.instate(("disabled",)))
                shelf.read_button.invoke()
                self.window.update()
                return tuple(shelf.items.item(key, "values")), page.detail.get("1.0", "end-1c")

            shown, text = read_reason("requested")
            self.assertIn("宿主独立续签已核", text)
            self.assertIn("主动请求处理：未核", text)
            self.assertEqual(shown, ("已核只读建议；处理未核", ""))
            self.assertTrue(f.scene.observations)
            self.assertEqual((period_calls, f.p04_calls), ([], []))
            request_count = len(f.scene.observations)

            shown, _ = read_reason("periodic")
            self.assertIn("待提示", shown[0])
            self.assertEqual((len(period_calls), len(f.scene.observations), f.p04_calls), (1, request_count, []))
            page.buttons["continuation"].invoke()
            self.assertIsNotNone(page.continuation_controls.anchor)
            self.assertIn("任务接续：当前切点", page.detail.get("1.0", "end-1c"))
            p04_count = len(f.p04_calls)
            self.assertGreater(p04_count, 0)

            f.scene.enabled = False
            shown, text = read_reason("requested")
            self.assertEqual(shown, ("未核", ""))
            self.assertNotIn("续签已核", text)
            self.assertEqual((len(period_calls), len(f.p04_calls)), (1, p04_count))
            self.assertIn("待提示", shelf.items.item("periodic", "values")[0])

            counts = len(f.scene.observations), len(period_calls), len(f.p04_calls)
            self.assertTrue(app.open_workspace(*files))
            self.window.update()
            self.assertEqual((len(f.scene.observations), len(period_calls), len(f.p04_calls)), counts)
            app.tabs.select(app.decision_page)
            self.window.update()
            shown, _ = read_reason("periodic")
            self.assertIn("待提示", shown[0])
            self.assertEqual(len(f.scene.observations), counts[0])
            self.assertEqual(f.snapshot(), fixed)
        f.sample.ws.assert_no_runtime()
        self.window.update_idletasks()
