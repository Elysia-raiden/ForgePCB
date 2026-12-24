"""Same checker, different cases. Planning cannot substitute for a real claim."""
from dataclasses import asdict, replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import circuit_evidence as ce, circuit_spice, configuration_quick_plan as quick
from forgepcb.configuration_service import ConfigurationService
from forgepcb.configuration_transition import FirstChecks
from forgepcb.project import canonical, digest
from forgepcb.rules import Interval, Rule, Selector
from forgepcb.transaction_inputs import LogicalDesign, decode, encode, input_digest

from test_circuit_execution import prepare_rc_bundle
from test_configuration_cli import POLICY
from test_logical_cli import _read, _registered


class QuickCircuitScopeTests(TestCase):
    def create(self, execution="AUTO"):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        data = root / "inputs"
        prepare_rc_bundle(data, execution=execution)
        bundle = _read(data / "bundle.json")
        design = decode(LogicalDesign, bundle["logical"])
        first, = design.cases
        second = replace(first, id="second", corner="second", high_mv=first.high_mv - 1)
        design = replace(design, cases=(first, second))
        bundle["logical"] = json.loads(canonical(encode(design)))
        task = bundle["task"]
        policy, = [s for s, _ in task["sources"] if s["reference"] == POLICY]
        timing = Rule("T", "1", "test:width", Selector(objects=("channel/link",)),
                      ("run",), "logical", "width", "nm", Interval(120, None), "timing", "1")
        pair = Rule("R", "1", "test:voltage",
                    Selector(objects=("case/test/dc", "case/test/second")),
                    ("run",), "logical", "sample_voltage", "mV", Interval(first.high_mv, None),
                    ce.CHECK_ID, ce.VERSION, hard=False)
        common = dict(project_id=task["project_id"], domain="logical", mode="run", policy=policy)
        floor = dict(common, format="forgepcb.configuration-minimum/1", generation=1,
                     revision=design.revision, logical_sha256=input_digest(design), rules=[asdict(timing)],
                     scopes=[dict(rule_id="T", object_id="channel/link", fragment_id="channel")])
        catalog = [asdict(pair), asdict(timing)]
        plan = dict(common, format="forgepcb.configuration-plan/1", generation=2, rules=catalog,
                    catalog_sha256=digest([catalog, []]), budget=dict(max_calls=3, max_cost_micros=30),
                    execution={key: dict(owner="fixture", priority=1, budget_micros=9, estimate_micros=4)
                               for key in (ce.CHECK_ID, "timing")})
        low, high = (_registered(row["format"].split("/")[0], 1, canonical(row)) for row in (floor, plan))
        task["sources"].extend([[asdict(s), text] for s, text in (low, high)])
        db, anchor = root / "ws.sqlite", root / "origin"
        pin = ConfigurationService.initialize(
            db, anchor, bundle, first_checks=FirstChecks(input_digest(design), low[0], high[0]))["pin"]
        service = ConfigurationService.open(db, anchor)
        draft = _read(data / "ready.json")
        draft["checks"]["timing"] = "AUTO"
        shown = service.preview(draft, expected_pin=pin)
        self.assertTrue(shown["can_confirm"], shown["confirmation_blockers"])
        service.confirm(draft, expected_pin=pin, actor="operator", operation_id="one",
                        preview_digest=shown["preview_digest"])
        return service, first

    def test_rule_boundary_is_case_specific_and_never_a_trigger(self):
        for mode, count in [("AUTO", 3), ("DISABLED", 1), ("MANUAL", 1)]:
            with self.subTest(mode=mode), patch.object(circuit_spice, "execute", side_effect=AssertionError):
                service, _ = self.create(mode)
                state = service.show()
                for calls in (0, 3):
                    trial = quick.preview(service, expected_pin=state["pin"], max_calls=calls, max_cost_micros=30)
                    self.assertEqual(trial["candidate_budget"]["candidate_calls"], min(count, calls))
                    self.assertEqual(trial["gate"], "BLOCKED")
                    self.assertFalse(trial["authorizes_dispatch"])
                    rows = trial["order"] + trial["deferred"]
                    self.assertEqual({row["object_id"]: row["rc_rule_scope"] for row in rows}, {
                        "channel/link": "NOT_RC", "case/test/dc": "RULE_MATCH_ONLY",
                        "case/test/second": "UNSUPPORTED_RULE"})
                    if mode != "AUTO":
                        reason = "disabled" if mode == "DISABLED" else "manual_trigger_required"
                        self.assertEqual([r["reason"] for r in trial["deferred"] if r["rule_id"] == "R"],
                                         [reason, reason])
                self.assertEqual(service.show(), state)

    def test_unsupported_limits_and_unbound_cases(self):
        _, first = self.create()
        row = dict(check_id=ce.CHECK_ID, mode=first.mode, object_id="case/" + first.scope,
                   fragment_id="case", validator_version=ce.VERSION, metric="sample_voltage",
                   unit="mV", interval=dict(lower=0, upper=None))
        self.assertEqual(ce.sample_rule_scope(row, first), "RULE_MATCH_ONLY")
        for delta in (dict(metric="sense"), dict(unit="V"), dict(fragment_id="channel"),
                      dict(validator_version="other"), dict(interval=dict(lower=0, upper=100)),
                      dict(interval=dict(lower=-1, upper=None)), dict(interval=dict(lower=True, upper=None))):
            self.assertEqual(ce.sample_rule_scope(row | delta, first), "UNSUPPORTED_RULE")
        for case in (None, replace(first, id="other"), replace(first, mode="other")):
            self.assertEqual(ce.sample_rule_scope(row, case), "CASE_UNVERIFIED")
