"""A18 narrow Workbench replay: same physical project, separate read sources."""
from collections import Counter
from dataclasses import asdict, replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation_view import DetailRequest
from forgepcb.logical_direction_consumption import Consumption, Delivery, provision
from forgepcb.logical_direction_review import Cause
from forgepcb.project import digest
from forgepcb.workbench_continuation_controls import expected_cut
from forgepcb.workbench_continuation_entry import read_exact
from forgepcb.workbench_decisions import hosted_requested_direction_reader
from forgepcb.workbench_gui import Workbench
from test_a10_logical_direction_followup import retained_fixture_authorize
from test_a17_requested_periodic_composite import _SameWorkspace
import test_workbench_gui as tk_fixture


class _ReadOnlyScene(_SameWorkspace):
    def __init__(self, test):
        super().__init__(test)
        self.configure_one_period()
        self.issued = self.renew()
        self.binding = replace(self.periodic_inputs.binding.project, authority_id="a18-separate-milestone")
        self.ledger = provision(self.periodic_path.with_name("independent milestone.sqlite"),
                                service=self.scene.reopened(), binding=self.binding,
                                originals=self.periodic_inputs.originals)
        test.assertFalse(self.ledger.path.samefile(self.periodic_path))
        self.record_milestone()
        self.milestone = Consumption(
            self.ledger, binding=self.binding, originals=self.periodic_inputs.originals,
            direction_authorize=self.milestone_authority, permits=self.permits,
            deliver=lambda store, ask: Delivery(ask, self.milestone_authority(store), self.permits(ask.intent)))

    def permits(self, intent):
        return intent.binding == self.binding and intent.action == "READ"

    def record_milestone(self):
        # The fixture owner cites the committed engineering event and known
        # current basis, not a report from another cause or a displayed item.
        head = self.sample.current
        event = head["events"][-1]
        cause = Cause("MILESTONE", "commit/" + event["event_id"], digest(event), head["pin"])
        self.milestone_input = self.sample.ws.write("a18-milestone-" + str(head["generation"]), dict(
            project_id=self.project, pin=head["pin"], basis=asdict(self.sample.basis),
            causes=[asdict(cause)], targets=self.targets))
        return cause.fact_id

    def milestone_authority(self, store):
        if store.origin != self.origin:
            return None
        raw = retained_fixture_authorize(store, json.loads(self.milestone_input.read_bytes()))
        return replace(raw, continuation=replace(raw.continuation, targets=self.targets))

    def move_cut(self):
        # An actual independent configuration confirmation. This REQUIRED
        # timing setting remains outside the period policy and granted scope.
        self.sample.confirmation("a18-move-outside-period", **{"power.timing": "DISABLED"})

    def renew_at_moved_cut(self):
        successor = self.scene.issue(self.slot, self.intent, self.issued)
        self.scene.permit(self.slot, self.intent, successor)
        self.issued = successor

    def ledger_identity(self):
        return tuple(self.sample.ws._file_identity(path) for path in (self.periodic_path, self.ledger.path))

    def view(self, selection=None):
        return read_exact(self.scene.reopened(), expected_cut(self.sample.current),
                          authorize=self.continuation_host, selection=selection)


class A18NarrowCutMoveReadersTests(TestCase):
    def test_retained_p04_page_expires_while_other_read_sources_keep_their_own_evidence(self):
        f = _ReadOnlyScene(self)
        service = f.scene.reopened()
        original = f.snapshot(), f.ledger_identity()
        p04 = f.view()
        page = f.view(DetailRequest(p04.anchor, "targets"))
        self.assertIsNotNone(page.next_request)
        prior_request = f.requested(service)
        prior_period = f.periodic.read(service)
        prior_milestone = f.milestone.read(service)
        self.assertEqual((prior_request.subject.state, prior_period.item.state, prior_milestone.state),
                         ("CONTINUED", "PENDING", "PENDING"))
        period_ticket = prior_period.item.ticket
        self.assertEqual((prior_request.subject.cut, period_ticket.cut, prior_milestone.ticket.cut),
                         (p04.anchor.cut,) * 3)
        self.assertEqual((f.snapshot(), f.ledger_identity()), original)

        f.move_cut()
        service = f.scene.reopened()
        stable = f.snapshot(), f.ledger_identity()
        stale = f.view(page.next_request)
        self.assertEqual((stale.state, stale.reason, stale.anchor, stale.next_request, stale.metrics.population),
                         ("STALE", "continuation_detail_selection_changed", None, None, None))
        renewal = f.view()
        self.assertEqual(renewal.state, "CURRENT")
        self.assertNotEqual(renewal.anchor, p04.anchor)
        self.assertEqual(f.view(DetailRequest(renewal.anchor, "targets")).next_request.anchor, renewal.anchor)

        request = f.requested(service)
        milestone = f.milestone.read(service)
        period = f.periodic.read(service)
        self.assertEqual((request.followup.state, request.subject, request.followup.review.options),
                         ("HOLD", None, ()))
        self.assertEqual((milestone.state, milestone.reason, milestone.review, milestone.ticket),
                         ("HOLD", "current_direction_or_scope_unverified", None, None))
        self.assertEqual((period.state, period.item.state, period.item.ticket.version), ("CURRENT", "PENDING", 0))
        self.assertEqual(period.item.ticket.item_sha, period_ticket.item_sha)
        self.assertNotEqual(period.item.ticket.cut, period_ticket.cut)
        self.assertEqual(period.review.cut, renewal.anchor.cut)
        self.assertEqual((f.snapshot(), f.ledger_identity()), stable)

        f.renew_at_moved_cut()
        fact = f.record_milestone()
        independently_renewed = f.snapshot(), f.ledger_identity()
        request = f.requested(service)
        milestone = f.milestone.read(service)
        self.assertEqual((request.subject.state, request.subject.issued_generations, milestone.state),
                         ("CONTINUED", 3, "PENDING"))
        self.assertEqual((request.subject.cut, milestone.ticket.cut), (renewal.anchor.cut,) * 2)
        self.assertEqual(milestone.review.causes[0].fact_id, fact)
        self.assertNotEqual(fact, prior_milestone.review.causes[0].fact_id)
        self.assertEqual(milestone.ticket.version, 0)

        f.scene.enabled = False
        self.assertIsNone(f.requested(service).subject)
        self.assertEqual((f.periodic.read(service), f.milestone.read(service), f.view()),
                         (period, milestone, renewal))
        self.assertEqual((f.snapshot(), f.ledger_identity()), independently_renewed)
        self.assertEqual(f.ledger_identity(), original[1])
        f.sample.ws.assert_no_runtime()


class A18NarrowCutMoveTkTests(TestCase):
    setUp = tk_fixture.WorkbenchTkTests.setUp

    def test_existing_p04_page_clears_on_true_move_and_no_reason_is_read_implicitly(self):
        f = _ReadOnlyScene(self)
        calls = Counter()
        original_ledgers = f.ledger_identity()

        def measure(key, call):
            def invoke(*args):
                calls[key] += 1
                return call(*args)
            return invoke

        request = hosted_requested_direction_reader(observe=f.observe_request)
        periodic = type(f.periodic)
        milestone = type(f.milestone)
        with (patch.object(periodic, "read", measure("periodic", periodic.read)),
              patch.object(milestone, "read", measure("milestone", milestone.read))):
            app = Workbench(self.window, ConfigurationService.open,
                            current_request_reader=measure("requested", request),
                            periodic_processing=f.periodic, milestone_processing=f.milestone,
                            continuation_authorize=measure("p04", f.continuation_host))
            files = f.sample.ws.db, f.sample.ws.origin
            self.window.geometry("620x440")
            self.assertTrue(app.open_workspace(*files))
            app.tabs.select(app.decision_page)
            self.window.update()
            self.assertEqual((self.window.winfo_width(), self.window.winfo_height()), (620, 440))
            self.assertFalse(calls)
            decision, shelf = app.decision_view, app.decision_view.reason_shelf
            p04 = decision.continuation_controls

            def detail():
                return decision.detail.get("1.0", "end-1c")

            def read_reason(key):
                saved = calls.copy()
                shelf.items.selection_set(key)
                self.window.update()
                self.assertEqual(calls, saved)  # Selection alone observes nothing.
                self.assertFalse(shelf.read_button.instate(("disabled",)))
                shelf.read_button.invoke()
                self.window.update()
                self.assertEqual(calls - saved, Counter({key: 1}))
                return tuple(shelf.items.item(key, "values"))

            for key in ("periodic", "milestone"):
                self.assertEqual(read_reason(key), ("待提示", ""))
            self.assertEqual(read_reason("requested"), ("已核只读建议；处理未核", ""))

            def expand_p04():
                saved = calls.copy()
                decision.buttons["continuation"].invoke()
                label = next(title for title, key in p04.sections.items() if key == "targets")
                p04.picker.set(label)
                p04.picker.event_generate("<<ComboboxSelected>>")
                self.window.update()
                p04.expand.invoke()
                self.window.update()
                self.assertIn("第 1 页", detail())
                self.assertEqual(set(calls - saved), {"p04"})
                self.assertEqual(p04.follow.page, 1)
                self.assertFalse(p04.more.instate(("disabled",)))
                return p04.anchor

            earlier = expand_p04()
            saved = calls.copy()
            f.move_cut()
            stable = f.snapshot()
            # A still-open old page gets a real pin check, not a read from
            # another source and not a silent retry or automatic rebind.
            p04.more.invoke()
            self.window.update()
            self.assertEqual(calls, saved)
            self.assertIsNone(app.snapshot)
            self.assertEqual((p04.anchor, p04.follow), (None, None))
            self.assertTrue(p04.more.instate(("disabled",)))
            self.assertNotIn("第 2 页", detail())
            self.assertTrue(all(shelf.items.item(key, "values")[0] == "未核"
                                for key in ("requested", "periodic", "milestone")))
            app.refresh_button.invoke()
            self.window.update()
            self.assertEqual(calls, saved)
            self.assertEqual(app.snapshot["pin"], f.sample.current["pin"])
            self.assertEqual((p04.anchor, p04.follow), (None, None))

            self.assertEqual(read_reason("requested"), ("未核", ""))
            self.assertTrue(read_reason("milestone")[0].startswith("未核"))
            self.assertEqual(read_reason("periodic"), ("待提示", ""))
            current = expand_p04()
            self.assertNotEqual(current, earlier)
            self.assertEqual(current.cut.pin, app.snapshot["pin"])
            p04.more.invoke()
            self.window.update()
            self.assertIn("第 2 页", detail())
            self.assertEqual(f.snapshot(), stable)

            f.renew_at_moved_cut()
            f.record_milestone()
            stable = f.snapshot()
            self.assertEqual(read_reason("milestone"), ("待提示", ""))
            self.assertEqual(read_reason("requested"), ("已核只读建议；处理未核", ""))
            self.assertIn("宿主独立续签已核", detail())
            before = tuple(shelf.items.item(key, "values") for key in ("periodic", "milestone"))
            f.scene.enabled = False
            self.assertEqual(read_reason("requested"), ("未核", ""))
            self.assertNotIn("续签已核", detail())
            self.assertEqual(tuple(shelf.items.item(key, "values") for key in ("periodic", "milestone")), before)
            self.assertEqual(read_reason("periodic"), ("待提示", ""))
            self.assertEqual(read_reason("milestone"), ("待提示", ""))
            self.assertEqual(f.snapshot(), stable)
        self.assertEqual(f.ledger_identity(), original_ledgers)
        f.sample.ws.assert_no_runtime()
        self.window.update_idletasks()
