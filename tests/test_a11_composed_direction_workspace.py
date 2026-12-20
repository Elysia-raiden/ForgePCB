"""One synthetic Workspace, separate A11 request/processing authorities, no SI3 host."""
from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import sys
from unittest import TestCase

from a08_si5l_fixture import ROOT, cli_env
from forgepcb import logical_direction_triggers as triggers
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Binding, Consumption, Delivery, LedgerRef
from forgepcb.workbench_decisions import hosted_trigger_direction_reader
from forgepcb.workbench_gui import Workbench
from test_a10_logical_direction_followup import retained_fixture_authorize
import test_a11_logical_direction_consumption as milestones
import test_a11_logical_direction_triggers as authored
import test_workbench_gui as tk_fixture


_REQUEST = "a11-composed-independent-request"
_FACT = "request/" + _REQUEST


def _controls(material, budget, bundle, *, request_is_current=lambda: True):
    binding = Binding(**material["binding"])
    ledger = material["ref"]
    ref = LedgerRef(Path(ledger["path"]), ledger["ledger_id"], ledger["device"], ledger["inode"],
                    tuple(map(tuple, ledger["workspace_files"])))

    def request(store):
        return authored.recovered_issuer(store, material) if request_is_current() else None

    def milestone(store):
        return retained_fixture_authorize(store, material)

    def permit(intent):
        return intent.binding == binding

    return hosted_trigger_direction_reader(authorize=request), Consumption(
        ref, binding=binding, originals=(budget, bundle), direction_authorize=milestone, permits=permit,
        deliver=lambda store, ask: Delivery(ask, milestone(store), permit(ask.intent)))


def _cold_read(db, origin, budget, bundle, retained):
    material = json.loads(retained.read_bytes())
    read_request, processor = _controls(material, budget, bundle)
    service = ConfigurationService.open(db, origin, expected_pin=material["pin"])
    requested, processed = read_request(service), processor.read(service)
    return dict(request_state=requested.state, request_processing=requested.consumption_state,
                requests=[item.fact_id for item in requested.review.causes],
                request_pin=requested.review.cut.pin, milestone_state=processed.state,
                milestones=[item.fact_id for item in processed.review.causes],
                milestone_pin=processed.ticket.cut.pin, ledger_id=processed.ticket.ledger_id,
                milestone_version=processed.ticket.version)


class _Fixture:
    def __init__(self, test):
        self.test = test
        sample = milestones.A11LogicalDirectionConsumption()
        sample.setUp()
        test.addCleanup(sample.doCleanups)
        self.ws, self.service = sample.ws, sample.service
        self.head = sample.f.current
        self.milestone_fact = sample.f.cause.fact_id
        self.ledger = sample.provision()
        # Register REQUESTED against its own genuine scope/cut, with no
        # milestone/periodic request. The independent processing controller's
        # milestone original is the genuine task commit, not a request view.
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            independent = sample.f.grant(store)
            scope = triggers.trigger_scope_sha256(independent.continuation, mode="run",
                                                  objective_source=independent.basis.objective_source)
            request = authored.original(triggers.REQUEST_REFERENCE, dict(
                format=triggers.REQUEST_FORMAT, request_id=_REQUEST,
                cut=dict(origin=store.origin, project_id=self.head["project_id"], pin=self.head["pin"],
                         mode="run", revision=self.head["revision"], generation=self.head["generation"],
                         event_checkpoint=self.head["event_checkpoint"], scope_sha256=scope)))
        self.reference = self.ws.write("a11-composed-independent-host-inputs", dict(
            project_id=self.head["project_id"], pin=self.head["pin"], basis=asdict(sample.f.basis),
            causes=[asdict(sample.f.cause)], targets=independent.continuation.targets,
            requested=[asdict(request)], periodic=None, milestone=False,
            binding=asdict(sample.binding), ref=asdict(self.ledger) | {"path": str(self.ledger.path)}))
        self.input_hash = request.source.sha256
        self.before = self.ws.snapshot()
        self.unmarked = self.ledger.path.read_bytes()

    def controls(self, active=lambda: True):
        return _controls(json.loads(self.reference.read_bytes()), self.ws.ledger_file, self.ws.bundle,
                         request_is_current=active)

    def si3_is_unverified(self):
        result = self.ws.cli("results", "--pin", self.head["pin"], code=1)
        self.test.assertEqual((result["state"], result["reason"], result["cut"], result["rows"], result["review"]),
                              ("UNVERIFIED", "si3_authority_unavailable", None, [], None))

    def unchanged(self, ledger_bytes):
        self.test.assertEqual(self.ledger.path.read_bytes(), ledger_bytes)
        self.test.assertEqual(self.ws.snapshot(), self.before)
        self.ws.assert_no_runtime()


class SameWorkspaceDirectionTests(TestCase):
    def test_request_never_marks_milestone_and_same_sqlite_cold_open_has_no_si3_host(self):
        f = _Fixture(self)
        authorized = [True]
        request, process = f.controls(lambda: authorized[0])
        before = request(f.service)
        only, = before.review.causes
        self.assertEqual((before.state, before.review.state, before.review.cut.pin, before.consumption_state),
                         ("CURRENT", "RECONSIDER", f.head["pin"], "UNVERIFIED_NO_CONSUMER_LEDGER"))
        self.assertEqual((only.kinds, only.fact_id, only.evidence_sha256), (("REQUESTED",), _FACT, f.input_hash))
        self.assertEqual(request(f.service), before)
        pending = process.read(f.service)
        self.assertEqual((pending.state, pending.ticket.version, pending.ticket.cut.pin),
                         ("PENDING", 0, f.head["pin"]))
        self.assertEqual([(item.kinds, item.fact_id) for item in pending.review.causes],
                         [(("MILESTONE",), f.milestone_fact)])
        f.si3_is_unverified()
        f.unchanged(f.unmarked)

        act = dict(expected=pending.ticket, action="HANDLE", operation_id="explicit-composed-handle")
        recorded = process.act(f.service, **act)
        self.assertEqual((recorded.state, recorded.receipt.state, recorded.receipt.reason, recorded.receipt.version),
                         ("RECORDED", "HANDLED", "explicit_handling_not_resolution", 1))
        marked = f.ledger.path.read_bytes()
        self.assertNotEqual(marked, f.unmarked)
        replay = process.act(f.service, **act)
        self.assertEqual((replay.reason, replay.receipt), ("exact_retry", recorded.receipt))
        self.assertEqual(request(f.service), before)
        f.unchanged(marked)

        # Reconstruct two different host controls from separately retained
        # raw inputs in a new process; no Review, result page or Ticket passed.
        script = """
from pathlib import Path
import json, sys
from test_a11_composed_direction_workspace import _cold_read
print(json.dumps(_cold_read(*map(Path, sys.argv[1:]))))
"""
        child = subprocess.run([sys.executable, "-B", "-c", script, *map(str, (
            f.ws.db, f.ws.origin, f.ws.ledger_file, f.ws.bundle, f.reference))],
            cwd=ROOT, env=cli_env() | {"PYTHONPATH": str(ROOT / "tests")},
            capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stderr), (0, ""), child.stdout)
        self.assertEqual(json.loads(child.stdout), dict(
            request_state="CURRENT", request_processing="UNVERIFIED_NO_CONSUMER_LEDGER", requests=[_FACT],
            request_pin=f.head["pin"], milestone_state="HANDLED", milestones=[f.milestone_fact],
            milestone_pin=f.head["pin"], ledger_id=f.ledger.ledger_id, milestone_version=1))
        authorized[0] = False  # Independently withdraw REQUESTED only.
        denied = request(f.service)
        self.assertEqual((denied.state, denied.reason, denied.review.cut, denied.review.causes),
                         ("HOLD", "current_review_authority_unavailable", None, ()))
        unchanged_milestone = process.read(f.service)
        self.assertEqual((unchanged_milestone.state, unchanged_milestone.ticket.version), ("HANDLED", 1))
        f.si3_is_unverified()
        f.unchanged(marked)


class SameWorkspaceDirectionTkTests(TestCase):
    def setUp(self):
        tk_fixture.WorkbenchTkTests.setUp(self)

    def test_controls_keep_requested_processing_and_si3_separate_after_reopen(self):
        f = _Fixture(self)
        current = [True]

        def open_view():
            request, process = f.controls(lambda: current[0])
            board = Workbench(self.window, ConfigurationService.open, direction_reader=request,
                              milestone_processing=process)
            self.assertTrue(board.open_workspace(f.ws.db, f.ws.origin))
            self.assertEqual(board.snapshot["pin"], f.head["pin"])
            self.addCleanup(lambda: board.tabs.destroy() if board.tabs.winfo_exists() else None)
            board.tabs.select(board.decision_page)
            self.window.geometry("700x530")
            self.window.update()
            return board, process

        def requested(board):
            view = board.decision_view
            view.buttons["direction"].invoke()
            text = view.detail.get("1.0", "end")
            self.assertIn(_FACT, text)
            self.assertNotIn(f.milestone_fact, text)
            self.assertIn("处理状态：未核", text)

        def si3_not_present(board):
            board.tabs.select(board.result_page)
            self.window.update_idletasks()
            self.assertIn("独立历史原件与正式送审资格：未核", board.result_detail.get("1.0", "end"))
            self.assertFalse(hasattr(board, "si3_read_button"))

        first, process = open_view()
        requested(first)
        actions = first.decision_view.milestone_actions
        self.assertIn("未核", actions.label.get())
        self.assertEqual(str(actions.record_button["state"]), "disabled")
        actions.read_button.invoke()
        self.assertIn("待提示", actions.label.get())
        f.unchanged(f.unmarked)
        actions.picker.current(list(actions.picker["values"]).index("记已处理"))
        actions.picker.event_generate("<<ComboboxSelected>>")
        self.window.update()
        self.assertEqual(str(actions.record_button["state"]), "normal")
        actions.record_button.invoke()
        self.assertIn("已处理（不等于已解决）", actions.label.get())
        self.assertEqual(process.read(first.service).ticket.version, 1)
        recorded = f.ledger.path.read_bytes()
        self.assertNotEqual(recorded, f.unmarked)
        requested(first)
        si3_not_present(first)
        f.unchanged(recorded)

        first.tabs.destroy()
        cold, process = open_view()
        requested(cold)
        controls = cold.decision_view.milestone_actions
        self.assertIn("未核", controls.label.get())
        controls.read_button.invoke()
        self.assertIn("已处理（不等于已解决）", controls.label.get())
        self.assertEqual(process.read(cold.service).ticket.version, 1)
        current[0] = False
        cold.decision_view.buttons["direction"].invoke()
        direction = cold.decision_view.detail.get("1.0", "end")
        self.assertNotIn(_FACT, direction)
        self.assertIn("方向建议：未核", direction)
        self.assertIn("已处理（不等于已解决）", controls.label.get())
        si3_not_present(cold)
        f.unchanged(recorded)
