"""Cold A15 replay over ordinary task/confirmation writes, without claiming a receipt."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from unittest import TestCase

from forgepcb import circuit_frontier_audit as audit, rule_inputs
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_verification import PLAN_REFERENCE, dispatch_inputs
from forgepcb.events import EventLog
from forgepcb.project import canonical

from test_workspace_case_frontier_audit import _Fixture


class ColdCurrentPlanRegistrationTests(TestCase):
    def _chain(self, *, intervening=False, reorder=False):
        f = _Fixture(self)
        f.setUp()
        f.confirm()
        f.register(f.catalog_document(f.ws.recover(), "old-floor"))
        old = f.ws.recover()
        # Current-confirmation format: scope/source prepared before the actual
        # confirmation. No future event ID and no historical rebind fields.
        target = f.catalog_document(old, "new-floor", generation=old["task"].generation + (3 if intervening else 2))
        for key in ("revision", "confirmation_event", "configuration_sha256", "library", "locks"):
            del target[key]
        def nonplan(rows):
            return tuple(row for row in rows if row[0].reference != PLAN_REFERENCE)

        f.register(target, modify_sources=lambda rows: nonplan(rows)[::-1] if reorder else nonplan(rows))
        registration = f.ws.recover()
        if reorder:
            before = nonplan(old["task"].sources)
            after = nonplan(registration["task"].sources)
            self.assertNotEqual(before, after)
            self.assertEqual(before[::-1], after)
        self.assertNotEqual(old["pin"], registration["pin"])
        self.assertEqual(old["inputs"], registration["inputs"])
        self.assertEqual(old["checkpoint"], registration["checkpoint"])
        if intervening:
            later = replace(registration["task"], generation=registration["task"].generation + 1,
                            requirements=(*registration["task"].requirements,
                                          ("a15-document-note", "independently authorized unrelated note")))
            self.assertEqual(f.ws.replace_task(later, expected=registration["pin"]), {"state": "REBOUND"})
        draft = deepcopy(f.draft)
        # A genuine change, preserving the explicit user locks from the first
        # confirmation. The current plan still has its full set of activations.
        draft["checks"] = {}
        saved = f.confirm(draft=draft, op="a15-current-config-confirm")
        end = f.ws.recover()
        self.assertEqual(saved["state"], "COMMITTED")
        self.assertEqual(end["configuration_confirmation"], saved)
        return f, old, registration, end

    def _read(self, fixture, old, current):
        paths = (fixture.db, fixture.anchor)
        before = tuple((path.read_bytes(), path.stat().st_mtime_ns) for path in paths)
        with open_circuit_audit_workspace(*paths) as ws:
            state = ws.recover(expected=current["pin"])
            log = EventLog.loads(state["event_log"], expected=state["checkpoint"])
            frames = audit._contexts(state, log)
            prior, catalog_before, _ = dispatch_inputs(old)
            plan, catalog, _ = dispatch_inputs(state)
            self.assertEqual((prior["status"], plan["status"]), ("PLANNED", "PLANNED"))
            self.assertNotIn("plan_registered_generation", plan["binding"])
            first = old["task"].generation - 1
            cuts = []
            for i, point in enumerate(frames[first:]):
                row = {key: point[key] for key in ("generation", "sequence", "workspace_pin")}
                # A fixture-owned archive input for the independent reader,
                # not a production issuer seal. No receipt, coverage, or proof
                # of execution is supplied for any cut.
                cuts.append(row | dict(tick=2 * i, through_tick=2 * i, catalog_sha256=None, incremental=None, receipts=[]))
            cuts[0]["catalog_sha256"] = prior["binding"]["catalog_sha256"]
            cuts[-1].update(catalog_sha256=plan["binding"]["catalog_sha256"], incremental=rule_inputs.committed(
                log, log.events[-1], old["inputs"]["logical"], state["inputs"]["logical"],
                catalog, previous_rules=catalog_before))
            raw = canonical(dict(format=audit.FORMAT, origin=ws.origin, workspace_pin=state["pin"],
                                 checkpoint=state["checkpoint"], start_generation=first + 1, cuts=cuts)).encode("utf-8")
            admitted = audit.Evidence(audit.Authority(ws.origin, state["pin"], sha256(raw).hexdigest()), raw)
            history = audit.audit_workspace(ws, expected_pin=state["pin"], evidence=admitted)
            self.assertEqual(audit.audit_workspace(ws, expected_pin=state["pin"])["reason"], "archive_missing")
        self.assertEqual(tuple((path.read_bytes(), path.stat().st_mtime_ns) for path in paths), before)
        self.assertEqual((history["status"], history["verdict"], history["authorizes_dispatch"],
                          history["authorizes_release"]), ("HOLD", "UNKNOWN", False, False))
        self.assertEqual(history["reason"], "positive_coverage_missing_or_failed")
        return history["review_inventory"]

    def test_real_adjacent_current_confirmation_compares_inventory_only(self):
        fixture, old, registration, current = self._chain()
        review = self._read(fixture, old, current)
        self.assertEqual((review["state"], review["reason"]), ("VERIFIED", None), review["first_difference"])
        self.assertEqual(review["cut"]["workspace_pin"], current["pin"])
        _, registered = review["not_compared"]
        self.assertEqual(registered, dict(
            reason="registration_for_next_commit", generation=registration["task"].generation,
            revision=registration["inputs"]["logical"].revision, sequence=len(registration["events"]),
            workspace_pin=registration["pin"], domain="logical", event_id=None, next_commit_pin=current["pin"],
            next_commit_event_id=current["events"][-1].event_id))
        full, = review["full"]
        incremental, = review["incremental"]
        self.assertEqual(full["items"], incremental["items"])
        self.assertTrue(full["items"])
        self.assertTrue(all(row["originals"] == [] and row["coverage_state"] == "UNVERIFIED" for row in full["items"]))
        self.assertIsNone(review["worst_margin_by_unit"])

    def test_legitimate_intervening_task_is_not_an_adjacent_registration(self):
        fixture, old, registration, current = self._chain(intervening=True)
        review = self._read(fixture, old, current)
        self.assertEqual((review["state"], review["reason"], review["first_difference"]["workspace_pin"]),
                         ("HOLD", "review_catalog_unavailable", registration["pin"]))
        self.assertEqual([row["reason"] for row in review["not_compared"]], ["baseline_without_predecessor"])
        self.assertEqual((review["full"], review["incremental"]), ([], []))

    def test_real_registration_with_reordered_nonplan_sources_is_not_this_narrow_case(self):
        fixture, old, registration, current = self._chain(reorder=True)
        review = self._read(fixture, old, current)
        self.assertEqual((review["state"], review["reason"]), ("HOLD", "review_catalog_unavailable"))
        self.assertEqual(review["first_difference"]["workspace_pin"], registration["pin"])
        self.assertEqual([row["reason"] for row in review["not_compared"]], ["baseline_without_predecessor"])
