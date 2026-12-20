"""A10 explicit hosted direction lane: real independent service, optional real Tk."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_followup import read_milestone
from forgepcb.workbench_decisions import milestone_direction_reader
from forgepcb.workbench_gui import Workbench
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.transaction_inputs import encode

import test_a10_logical_direction_followup as synthetic
from test_workbench_decisions import _pane
import test_workbench_gui as tk_test
from test_workbench_results import _UnmappedResults


def _fixture(test):
    fixture = synthetic.A10LogicalDirectionFollowup()
    fixture.setUp()
    test.addCleanup(fixture.doCleanups)
    return fixture


def _advance(fixture):
    ws, old_pin = fixture.ws, fixture.current["pin"]
    with open_circuit_audit_workspace(ws.db, ws.origin) as store:
        old = store.recover(expected=old_pin)["task"]
    task = replace(old, generation=old.generation + 1)
    ws.cli("replace-task", "--task", ws.write("workbench-competition", encode(task)), "--pin", old_pin)


_ADVICE = "registered-alternative"
_UNVERIFIED = "处理状态：未核。没有可验证的处理台账"
_READ_ONLY = "不授权采用、派发或送审"


class HostedMilestoneTests(TestCase):
    def test_only_explicit_hosted_read_renders_real_advice_and_does_not_mark_processed(self):
        f = _fixture(self)
        before = f.ws.snapshot()
        order = []

        def authorize(store):
            order.append("grant")
            return f.grant(store)

        with self.assertRaises(TypeError):
            milestone_direction_reader(authorize=None)
        active = _UnmappedResults(f.service)
        page = _pane(active, direction_reader=milestone_direction_reader(authorize=authorize))
        pending = page.detail.get()
        self.assertEqual(order, [])
        self.assertIn("尚未读取", pending)
        self.assertNotIn(_ADVICE, pending)

        show = ConfigurationService.show

        def observed_show(service, *, expected_pin=None):
            record = show(service, expected_pin=expected_pin)
            self.assertEqual(record["pin"], f.current["pin"])
            order.append("show")
            return record

        with patch.object(ConfigurationService, "show", observed_show):
            page.read("direction")
        self.assertEqual(order, ["show", "grant", "grant", "grant"])
        rendered = page.detail.get()
        for item in (f.current["pin"], f.cause.fact_id, f.cause.evidence_sha256, _ADVICE,
                     "空闲目标焊盘：1、20", _UNVERIFIED, _READ_ONLY):
            self.assertIn(item, rendered)
        self.assertNotIn("处理状态：已", rendered)

        # Reopening still performs a fresh, explicitly requested authorized read.
        fresh = ConfigurationService.open(f.ws.db, f.ws.origin, expected_pin=f.current["pin"])
        later = _pane(_UnmappedResults(fresh), direction_reader=page.readers["direction"])
        self.assertEqual(order.count("grant"), 3)
        later.read("direction")
        self.assertEqual(later.detail.get(), rendered)
        self.assertEqual(order.count("grant"), 6)

        # An already installed P05 provider remains supported, but not as a ledger.
        page.readers["direction"] = lambda service: service.direction_review(authorize=authorize)
        page.read("direction")
        self.assertEqual(page.detail.get(), rendered)
        self.assertEqual(f.ws.snapshot(), before)
        f.ws.assert_no_runtime()

    def test_final_same_pin_revocation_clears_prior_output_without_working_state_change(self):
        f = _fixture(self)
        before = f.ws.snapshot()
        calls = []

        def authorize(store):
            calls.append(store)
            return f.grant(store) if len(calls) != 6 else None

        app = _UnmappedResults(f.service)
        page = _pane(app, direction_reader=milestone_direction_reader(authorize=authorize))
        page.read("direction")
        self.assertIn(_ADVICE, page.detail.get())
        page.read("direction")  # Independently revoke at the real terminal grant.
        self.assertEqual(len(calls), 6)
        self.assertIs(calls[3], calls[5])
        text = page.detail.get()
        for item in ("当前独立审查授权不可用", _UNVERIFIED, _READ_ONLY):
            self.assertIn(item, text)
        for item in (_ADVICE, f.cause.fact_id, f.current["pin"], "审查轮次："):
            self.assertNotIn(item, text)
        self.assertEqual(app.snapshot["pin"], f.current["pin"])
        self.assertEqual(f.ws.snapshot(), before)
        f.ws.assert_no_runtime()

    def test_typed_followup_cannot_bypass_cut_decision_boundary_or_claim_consumption(self):
        f = _fixture(self)
        before = f.ws.snapshot()
        original = read_milestone(f.service, authorize=f.grant)
        self.assertEqual(original.state, "CURRENT")
        app = _UnmappedResults(f.service)
        page = _pane(app, direction_reader=milestone_direction_reader(authorize=f.grant))
        for label, invalid, expected in (
            ("false consumption", replace(original, consumption_state="PROCESSED"), "有效的只读建议"),
            ("mislabel held advice", replace(original, state="HOLD"), "有效的只读建议"),
            ("wrong event cut", replace(original, review=replace(original.review,
             cut=replace(original.review.cut, event_checkpoint="f" * 64))), "切点不一致"),
            ("adoption", replace(original, review=replace(original.review,
             authorizes_adoption=True)), "有效的只读建议"),
        ):
            with self.subTest(label=label):
                valid_reader = page.readers["direction"]
                page.read("direction")
                self.assertIn(_ADVICE, page.detail.get())
                page.readers["direction"] = lambda _active: invalid
                page.read("direction")
                self.assertIn(expected, page.detail.get())
                self.assertIn(_UNVERIFIED, page.detail.get())
                self.assertNotIn(_ADVICE, page.detail.get())
                self.assertNotIn("审查轮次：", page.detail.get())
                page.readers["direction"] = valid_reader
        self.assertEqual(f.ws.snapshot(), before)
        f.ws.assert_no_runtime()

    def test_real_new_task_while_host_reads_rejects_a_previous_positive_panel(self):
        f = _fixture(self)
        app = _UnmappedResults(f.service)
        reader = milestone_direction_reader(authorize=f.grant)
        page = _pane(app, direction_reader=reader)
        page.read("direction")
        self.assertIn(_ADVICE, page.detail.get())
        after_move = []

        def moved(service):
            _advance(f)
            after_move.append(f.ws.snapshot())
            return reader(service)

        page.readers["direction"] = moved
        page.read("direction")
        self.assertIsNone(app.snapshot)
        self.assertEqual(page.buttons["direction"].state, "disabled")
        self.assertIn("尾针已失效", page.detail.get())
        self.assertNotIn(_ADVICE, page.detail.get())
        self.assertNotIn("审查轮次：", page.detail.get())
        self.assertEqual(f.ws.snapshot(), after_move[0])
        f.ws.assert_no_runtime()


class HostedMilestoneTkTests(TestCase):
    def setUp(self):
        tk_test.WorkbenchTkTests.setUp(self)

    def test_real_read_button_advises_then_loses_authority_and_stale_window(self):
        f = _fixture(self)
        self.window.geometry("720x520")
        grants = []
        enabled = True

        def authorize(store):
            grants.append(store)
            return f.grant(store) if enabled else None

        app = Workbench(self.window, self.open, direction_reader=milestone_direction_reader(authorize=authorize))
        self.assertTrue(app.open_workspace(f.ws.db, f.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        pane = app.decision_view
        button = pane.buttons["direction"]
        before = f.ws.snapshot()

        def visible():
            self.window.update()
            self.assertTrue(pane.detail.winfo_ismapped())
            return pane.detail.get("1.0", "end")

        self.assertIn("尚未读取", visible())
        self.assertEqual(grants, [])
        button.invoke()
        advice = visible()
        for item in (_ADVICE, _UNVERIFIED, _READ_ONLY):
            self.assertIn(item, advice)
        self.assertEqual(len(grants), 3)
        enabled = False
        button.invoke()
        denied = visible()
        self.assertIn("当前独立审查授权不可用", denied)
        self.assertNotIn(_ADVICE, denied)
        self.assertIn(_UNVERIFIED, denied)
        self.assertEqual(f.ws.snapshot(), before)

        enabled = True
        button.invoke()
        self.assertIn(_ADVICE, visible())
        _advance(f)
        after_move = f.ws.snapshot()
        button.invoke()
        stale = visible()
        self.assertIn("尾针已失效", stale)
        self.assertNotIn(_ADVICE, stale)
        self.assertEqual(str(button.cget("state")), "disabled")
        self.assertEqual(f.ws.snapshot(), after_move)
        f.ws.assert_no_runtime()
