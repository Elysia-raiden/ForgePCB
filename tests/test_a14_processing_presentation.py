"""Processing presenter contracts against two real synthetic adjuncts."""
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Consumption, Delivery, provision
from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess
from forgepcb.logical_direction_review import Access, Cause
from forgepcb.project import digest
from forgepcb.workbench_consumption import MilestoneActions
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_periodic import PeriodicActions, periodic_direction_reader
from forgepcb.workbench_processing_display import ProcessingDisplayState
from test_a11_logical_direction_triggers import revise
from test_a12_periodic_consumption import PeriodicFixture
import test_workbench_gui as tk_fixture


class _Sink:
    """Headless presentation port only: no Workspace, authority, ledger, or Tk verdict."""

    def __init__(self, *args, value="", **options):
        self.value, self.options = value, options

    def set(self, value):
        self.value = value

    def get(self):
        return self.value

    def configure(self, **options):
        self.options.update(options)

    def __getitem__(self, key):
        return self.options[key]

    def grid(self, **_options):
        pass

    pack = grid

    def columnconfigure(self, *_args, **_options):
        pass

    def bind(self, *_args):
        pass


class _Page:
    def __init__(self, service):
        self.app = SimpleNamespace(
            service=service, snapshot=service.show(), tk=SimpleNamespace(StringVar=_Sink),
            ttk=SimpleNamespace(Frame=_Sink, Label=_Sink, Button=_Sink, Combobox=_Sink))
        self.messages = []

    def _write(self, value):
        self.messages.append(value)

    def _window_is(self, service, snapshot):
        return self.app.service is service and self.app.snapshot is snapshot

    def _check_window_pin(self, service, snapshot):
        return self._window_is(service, snapshot) and service.show(expected_pin=snapshot["pin"])["pin"] == snapshot["pin"]


class _Fixture:
    def __init__(self, test, *, waiting=False):
        sample = PeriodicFixture()
        sample.setUp()
        test.addCleanup(sample.doCleanups)
        self.sample = sample
        self.ws = sample.ws
        self.scope = sample.binding
        policy = sample.policy()
        waiting_policy = sample.policy(threshold=2)
        self.policy = policy
        self.other_policy = revise(policy, policy_id="a15-other-independent-current-policy")
        if not waiting:
            sample.advance("a14-actual-optional-check-confirmation", **{"circuit.early_sim": "AUTO"})
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=sample.f.current["pin"])
        self.fixed = self.ws.snapshot()
        self.allow = dict(periodic=True, milestone=True)
        self.read_grant = True
        self.calls = []
        self.pr = sample.enroll()
        native = MatterAuthority(self.pr.ledger_id, self.scope.subject_id, self.scope.lineage_id)
        self.milestone_binding = replace(self.scope.project, authority_id="a14-independent-milestone")
        self.mr = provision(sample.path.with_name("milestone.sqlite"), service=self.service,
                            binding=self.milestone_binding, originals=sample.originals)
        latest = sample.f.current["events"][-1]
        cause = Cause("MILESTONE", "commit/" + latest["event_id"], digest(latest), sample.f.current["pin"])

        def periodic_source(store, approved_policy=None):
            self.calls.append("periodic-source")
            if not self.read_grant:
                return None
            approved_policy = self.policy if approved_policy is None else approved_policy
            raw = sample.f.grant(store, periodic=approved_policy)
            return PeriodicAccess(native, raw.continuation, raw.basis, approved_policy, self.ws.db.resolve())

        def milestone_source(store):
            self.calls.append("milestone-source")
            raw = sample.f.grant(store)
            return Access(raw.continuation, (cause,), raw.basis)

        def permits_periodic(intent):
            return intent.binding == self.scope and self.allow["periodic"]

        def permits_milestone(intent):
            return intent.binding == self.milestone_binding and self.allow["milestone"]

        self.periodic = sample.host(self.pr, policy=policy, authorize=periodic_source, permits=permits_periodic)
        self.reader = periodic_direction_reader(authorize=periodic_source)
        self.waiting_reader = periodic_direction_reader(authorize=lambda store: periodic_source(store, waiting_policy))
        def milestone_host():
            return Consumption(
                self.mr, binding=self.milestone_binding, originals=sample.originals,
                direction_authorize=milestone_source, permits=permits_milestone,
                deliver=lambda store, ask: Delivery(ask, milestone_source(store), permits_milestone(ask.intent)))

        self.milestone = milestone_host()
        self.other_milestone = milestone_host()
        self.other_periodic = sample.host(self.pr, policy=policy, authorize=periodic_source, permits=permits_periodic)

    def adjuncts(self):
        return self.pr.path.read_bytes(), self.mr.path.read_bytes()

    def headless(self):
        page = _Page(self.service)
        return PeriodicActions(page, None, self.periodic, reader=self.reader), MilestoneActions(page, None, self.milestone)


class A14ProcessingPresentationTests(TestCase):
    def test_switch_label_change_and_rescan_are_local_and_never_mark(self):
        f = _Fixture(self)
        periodic, milestone = f.headless()
        seen = []
        periodic.observe_display(seen.append)
        self.assertEqual(seen, [ProcessingDisplayState()])
        self.assertEqual(f.calls, [])
        original = f.adjuncts()
        periodic.read()
        current = ProcessingDisplayState("CURRENT", "PENDING", "VERIFIED")
        self.assertEqual(periodic.display_state, current)
        self.assertEqual(milestone.display_state, ProcessingDisplayState())
        self.assertIsNotNone(periodic.bound)
        with self.assertRaises(FrozenInstanceError):
            periodic.display_state.freshness = "LAST_READ"

        calls = f.calls.copy()
        periodic.label.set("随意改稿：摘要不解析：也可以没有标点")
        self.assertEqual(periodic.display_state, current)
        self.assertEqual(seen[-1], current)
        periodic.deactivate()
        self.assertEqual(periodic.display_state, replace(current, freshness="LAST_READ"))
        self.assertIsNone(periodic.bound)
        self.assertIsNone(periodic.pending)
        self.assertEqual(periodic.record_button["state"], "disabled")
        periodic.act()
        self.assertEqual(f.calls, calls)

        milestone.read()
        self.assertEqual(milestone.display_state, current)
        f.allow["periodic"] = False
        periodic.read()
        self.assertEqual(periodic.display_state, ProcessingDisplayState(reason="AUTHORITY_UNAVAILABLE"))
        self.assertIsNone(periodic.bound)
        self.assertEqual(milestone.display_state, current)
        f.allow["periodic"] = True
        periodic.read()
        self.assertEqual(periodic.display_state, current)
        periodic.reset()
        self.assertEqual(periodic.display_state, ProcessingDisplayState())
        self.assertEqual(f.adjuncts(), original)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()

    def test_actual_refusal_differs_from_reply_lost_after_real_write_and_exact_retry(self):
        f = _Fixture(self)
        controls = dict(zip(("periodic", "milestone"), f.headless(), strict=True))
        for key, action in (("periodic", "记已处理"), ("milestone", "延期到重评")):
            with self.subTest(reason=key):
                pane = controls[key]
                original = f.adjuncts()
                pane.read()
                pane.command.set(action)
                pane._selected()
                f.allow[key] = False
                pane.act()
                self.assertEqual(pane.display_state, ProcessingDisplayState(
                    reason="AUTHORITY_UNAVAILABLE", outcome="RECORD_NOT_WRITTEN"))
                self.assertIsNone(pane.bound)
                self.assertIsNone(pane.pending)
                self.assertEqual(f.adjuncts(), original)

                f.allow[key] = True
                pane.read()
                pane.command.set(action)
                pane._selected()
                calls = []
                actual = type(pane.controller).act

                def delivery_port(backend, service, **command):
                    result = actual(backend, service, **command)
                    calls.append((command, result))
                    if len(calls) == 1:
                        if key == "milestone":
                            raise OSError("synthetic lost delivery after confirmed action")
                        return replace(result, receipt=None)  # Malformed success reply, still a real committed row.
                    return result

                with patch.object(type(pane.controller), "act", delivery_port):
                    pane.act()
                    self.assertEqual(calls[0][1].state, "RECORDED")
                    self.assertEqual(pane.display_state, ProcessingDisplayState(
                        "LAST_READ", "PENDING", "VERIFIED", pending_reply=True))
                    after = f.adjuncts()
                    self.assertNotEqual(after, original)
                    self.assertEqual(after[1 if key == "periodic" else 0],
                                     original[1 if key == "periodic" else 0])
                    pane.act()
                self.assertEqual(calls[1][0], calls[0][0])
                self.assertEqual(calls[1][1].reason, "exact_retry")
                self.assertEqual(calls[1][1].receipt, calls[0][1].receipt)
                self.assertEqual(pane.display_state, ProcessingDisplayState(
                    "CURRENT", {"periodic": "HANDLED", "milestone": "DEFERRED"}[key], "VERIFIED"))
                self.assertEqual(f.adjuncts(), after)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()

    def test_refused_retry_does_not_reclassify_the_unconfirmed_first_reply(self):
        f = _Fixture(self)
        controls = dict(zip(("periodic", "milestone"), f.headless(), strict=True))
        for key, action, final in (("periodic", "记已处理", "HANDLED"), ("milestone", "延期到重评", "DEFERRED")):
            with self.subTest(reason=key):
                pane = controls[key]
                pane.read()
                pane.command.set(action)
                pane._selected()
                actual = type(pane.controller).act
                attempts = []

                def delivery_port(backend, service, **command):
                    reply = actual(backend, service, **command)
                    attempts.append((command, reply))
                    return None if len(attempts) == 1 else reply

                before = f.adjuncts()
                with patch.object(type(pane.controller), "act", delivery_port):
                    pane.act()
                    self.assertTrue(pane.display_state.pending_reply)
                    after = f.adjuncts()
                    self.assertNotEqual(before, after)
                    f.allow[key] = False
                    pane.act()
                self.assertEqual(attempts[0][0], attempts[1][0])
                self.assertEqual((attempts[0][1].state, attempts[1][1].state), ("RECORDED", "HOLD"))
                concealed = ProcessingDisplayState(reason="AUTHORITY_UNAVAILABLE")
                self.assertEqual(pane.display_state, concealed)
                self.assertIsNone(pane.bound)
                self.assertIsNone(pane.pending)
                self.assertEqual(pane.record_button["state"], "disabled")
                pane.read()  # An unauthorized re-read still cannot show the old hint.
                self.assertEqual(pane.display_state, concealed)
                self.assertIsNone(pane.bound)
                f.allow[key] = True
                pane.read()  # The actual treatment is current; it is not the operation's receipt.
                self.assertEqual(pane.display_state,
                                 ProcessingDisplayState("CURRENT", final, "VERIFIED", pending_reply=True))
                self.assertIsNone(pane.pending)
                self.assertEqual(f.adjuncts(), after)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()

    def test_true_below_threshold_is_not_missing_authority_and_late_read_does_not_rebind(self):
        early = _Fixture(self, waiting=True)
        periodic, _ = early.headless()
        original = early.adjuncts()
        periodic.read()
        self.assertEqual(periodic.display_state, ProcessingDisplayState("CURRENT", reason="NO_CURRENT_ITEM"))
        self.assertIsNone(periodic.bound)
        self.assertIsNone(periodic.pending)
        self.assertEqual(periodic.record_button["state"], "disabled")
        periodic.deactivate()
        self.assertEqual(periodic.display_state, ProcessingDisplayState("LAST_READ", reason="NO_CURRENT_ITEM"))
        self.assertEqual(periodic.record_button["state"], "disabled")
        periodic.act()
        early.read_grant = False
        periodic.read()
        self.assertEqual(periodic.display_state, ProcessingDisplayState(reason="AUTHORITY_UNAVAILABLE"))
        early.read_grant = True

        def unavailable(_service):
            raise OSError("synthetic unavailable progress reader")

        periodic.reader = unavailable
        periodic.read()
        self.assertEqual(periodic.display_state, ProcessingDisplayState(reason="READ_UNVERIFIED"))
        self.assertIsNone(periodic.bound)
        self.assertEqual(early.adjuncts(), original)

        f = _Fixture(self)
        for pane in f.headless():
            with self.subTest(control=type(pane).__name__):
                original = f.adjuncts()
                act_read = type(pane.controller).read

                def finish_after_switch(controller, service):
                    observed = act_read(controller, service)
                    pane.deactivate()
                    return observed

                with patch.object(type(pane.controller), "read", finish_after_switch):
                    pane.read()
                self.assertEqual(pane.display_state, ProcessingDisplayState())
                self.assertIsNone(pane.bound)
                self.assertEqual(pane.record_button["state"], "disabled")
                self.assertEqual(f.adjuncts(), original)
        early.ws.assert_no_runtime()
        f.ws.assert_no_runtime()


    def test_verified_empty_read_does_not_reconcile_an_earlier_action(self):
        f = _Fixture(self)
        periodic, _ = f.headless()
        periodic.read()
        periodic.command.set("记已处理")
        periodic._selected()
        actual = type(periodic.controller).act

        def delivery_port(backend, service, **command):
            self.assertEqual(actual(backend, service, **command).state, "RECORDED")
            return None

        with patch.object(type(periodic.controller), "act", delivery_port):
            periodic.act()
        self.assertTrue(periodic.display_state.pending_reply)
        recorded = f.adjuncts()

        f.allow["periodic"] = False
        # Read-only host policy threshold 2 was independently authored before
        # the one actual effective confirmation. Its current zero-window view
        # does not re-read or acknowledge the earlier processing action.
        empty = f.waiting_reader(f.service)
        self.assertEqual((empty.state, empty.progress.state, empty.progress.completed_windows,
                          empty.subject.cut.pin), ("CURRENT", "WAITING", 0, f.service.show()["pin"]))
        periodic.reader = f.waiting_reader
        periodic.read()
        self.assertEqual(periodic.display_state, ProcessingDisplayState("CURRENT", reason="NO_CURRENT_ITEM"))
        self.assertIsNone(periodic.bound)
        self.assertIsNone(periodic.pending)
        self.assertEqual(periodic.record_button["state"], "disabled")
        f.allow["periodic"] = True
        periodic.reader = f.reader
        periodic.read()
        self.assertEqual(periodic.display_state,
                         ProcessingDisplayState("CURRENT", "HANDLED", "VERIFIED", pending_reply=True))
        self.assertIsNone(periodic.pending)
        self.assertEqual(f.adjuncts(), recorded)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()

    def test_a15_independent_current_policy_does_not_acknowledge_the_first_action(self):
        f = _Fixture(self)
        pane, milestone = f.headless()
        pane.read()
        alpha = pane.bound[-1].ticket
        pane.command.set("记已处理")
        pane._selected()
        actual = type(pane.controller).act
        attempted = []

        def lost(controller, service, **command):
            reply = actual(controller, service, **command)
            self.assertEqual(reply.state, "RECORDED")
            attempted.append(command)
            return None

        before = f.adjuncts()
        with patch.object(type(pane.controller), "act", lost):
            pane.act()
        stamped = f.adjuncts()
        self.assertNotEqual(stamped[0], before[0])
        self.assertEqual(stamped[1], before[1])

        initial_policy = f.policy
        f.policy = f.other_policy
        pane.deactivate()
        self.assertIsNone(pane.bound)
        self.assertIsNone(pane.pending)
        pane.read()
        beta = pane.bound[-1].ticket
        self.assertEqual((beta.ledger_id, beta.cut), (alpha.ledger_id, alpha.cut))
        self.assertNotEqual(beta.item_sha, alpha.item_sha)
        self.assertEqual((pane.display_state.freshness, pane.display_state.item_state), ("CURRENT", "PENDING"))
        self.assertTrue(pane.display_state.pending_reply)
        self.assertIsNone(pane.pending)
        self.assertEqual(pane.record_button["state"], "disabled")
        pane.act()
        milestone.read()
        self.assertEqual(milestone.display_state, ProcessingDisplayState("CURRENT", "PENDING", "VERIFIED"))
        self.assertEqual(f.adjuncts(), stamped)

        f.allow["periodic"] = False
        pane.read()
        self.assertEqual(pane.display_state, ProcessingDisplayState(reason="AUTHORITY_UNAVAILABLE"))

        other = _Fixture(self, waiting=True)
        page = pane.page
        page.app.service, page.app.snapshot = other.service, other.service.show()
        pane.reset()
        pane.read()
        self.assertEqual(pane.display_state.freshness, "NOT_VERIFIED")
        self.assertFalse(pane.display_state.pending_reply)
        self.assertIsNone(pane.bound)

        f.policy = initial_policy
        f.allow["periodic"] = True
        page.app.service = ConfigurationService.open(f.ws.db, f.ws.origin)
        page.app.snapshot = page.app.service.show()
        pane.reset()
        pane.read()
        self.assertEqual(pane.display_state, ProcessingDisplayState("CURRENT", "HANDLED", "VERIFIED", pending_reply=True))
        self.assertEqual(pane.bound[-1].ticket.item_sha, alpha.item_sha)
        self.assertIsNone(pane.pending)
        self.assertNotIn("记已处理", pane.picker["values"])
        self.assertEqual(len(attempted), 1)
        self.assertEqual(f.adjuncts(), stamped)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()

    def test_a15_other_operator_same_item_and_action_is_not_the_first_receipt(self):
        f = _Fixture(self)
        periodic, milestone = f.headless()
        for pane, other, label, action, final in (
            (periodic, f.other_periodic, "记已处理", "HANDLE", "HANDLED"),
            (milestone, f.other_milestone, "延期到重评", "DEFER", "DEFERRED"),
        ):
            with self.subTest(action=action):
                pane.read()
                old = pane.bound[-1].ticket if pane is periodic else pane.bound[-2]
                pane.command.set(label)
                pane._selected()
                missing = []

                def lost_before_write(_backend, _service, **command):
                    missing.append(command)
                    raise OSError("ordinary disconnected response before the test delivery was attempted")

                before = f.adjuncts()
                with patch.object(type(pane.controller), "act", lost_before_write):
                    pane.act()
                self.assertEqual(f.adjuncts(), before)
                second = other.act(f.service, expected=old, action=action, operation_id="a15-other-" + action)
                self.assertEqual((second.state, second.receipt.state, second.receipt.item_sha),
                                 ("RECORDED", final, old.item_sha))
                self.assertNotEqual(second.receipt.operation_id, missing[0]["operation_id"])
                recorded = f.adjuncts()
                self.assertNotEqual(recorded, before)
                pane.read()
                self.assertEqual((pane.display_state.freshness, pane.display_state.item_state), ("CURRENT", final))
                self.assertTrue(pane.display_state.pending_reply)
                self.assertIsNone(pane.pending)
                self.assertEqual(pane.record_button["state"], "disabled")
                self.assertEqual(f.adjuncts(), recorded)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()


class A14ProcessingPresentationTkTests(TestCase):
    setUp = tk_fixture.WorkbenchTkTests.setUp

    def test_actual_widgets_observe_without_parsing_and_drop_ticket_on_switch(self):
        f = _Fixture(self)
        app = Workbench(self.window, ConfigurationService.open, milestone_processing=f.milestone,
                        periodic_processing=f.periodic, periodic_reader=f.reader)
        self.assertTrue(app.open_workspace(f.ws.db, f.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        periodic = app.decision_view.periodic_actions
        milestone = app.decision_view.milestone_actions
        seen = []
        periodic.observe_display(seen.append)
        before = f.adjuncts()
        periodic.read_button.invoke()
        self.assertEqual(seen[-1], ProcessingDisplayState("CURRENT", "PENDING", "VERIFIED"))
        periodic.label.set("任意措辞：不作为结构化输入：无状态")
        self.assertEqual(seen[-1], ProcessingDisplayState("CURRENT", "PENDING", "VERIFIED"))
        periodic.deactivate()
        self.assertEqual(seen[-1], ProcessingDisplayState("LAST_READ", "PENDING", "VERIFIED"))
        self.assertIsNone(periodic.bound)
        self.assertEqual(str(periodic.record_button["state"]), "disabled")
        milestone.read_button.invoke()
        self.assertEqual(milestone.display_state, ProcessingDisplayState("CURRENT", "PENDING", "VERIFIED"))
        self.assertEqual(seen[-1], ProcessingDisplayState("LAST_READ", "PENDING", "VERIFIED"))
        self.assertEqual(f.adjuncts(), before)
        self.assertEqual(f.ws.snapshot(), f.fixed)
        f.ws.assert_no_runtime()
