"""Read-only frontier reconciliation of the published logical case projection."""

from dataclasses import replace
import unittest

from forgepcb import coverage_replay as coverage, rule_inputs, rules, verification_frontier as frontier
from forgepcb.circuit_evidence import CHECK_ID, VERSION
from forgepcb.event_inputs import record_commit
from forgepcb.events import EventLog
from forgepcb.transaction_inputs import input_digest
from test_coverage_replay import accepted, authority, plan
from test_event_inputs import design


CASE = "case/test/dc"
BASE = rules.Rule("advisory-channel", "1", "synthetic baseline advice",
                  rules.Selector(roles=("channel",)), ("run",), "logical",
                  "impedance", "count", rules.Interval(10, 20), "advisory.channel", "1", hard=False)
RULE = rules.Rule("trusted-case", "1", "synthetic logical case requirement",
                  rules.Selector(objects=(CASE,), roles=("circuit_case",)), ("run",), "logical",
                  "voltage", "mV", rules.Interval(1, 20), CHECK_ID, VERSION)


class CircuitCaseFrontierTests(unittest.TestCase):
    def setUp(self):
        originals = (design(), design("2", value=55), design("3", value=60))
        catalogs = ((BASE,), (RULE,), (RULE,))
        self.log = EventLog(originals[0].snapshot())
        points, records, history = [], [], []
        for sequence, (original, catalog) in enumerate(zip(originals, catalogs, strict=True)):
            increment = None
            if sequence:
                previous = originals[sequence - 1]
                event, _ = record_commit(
                    self.log, previous, original, kind="logic_committed",
                    operation_id=f"edit-{sequence}", cause_id=f"observed-resistance-{sequence}",
                    sequence=sequence,
                    parent_event_id=self.log.events[-1].event_id if self.log.events else None)
                increment = rule_inputs.committed(self.log, event, previous, original, catalog,
                                                  previous_rules=catalogs[sequence - 1])
            tick = 10 * (sequence + 1)
            view = rule_inputs.project(original, rules=catalog)
            source = plan(view, catalog, generation=sequence + 1)
            points.append(coverage.Point(tick, sequence, source))
            records.append(frontier.Observed(sequence, original, increment))
            if sequence:
                history.append(accepted(source, (RULE.rule_id, CASE), tick + 1,
                                        f"fixture-receipt-{sequence}"))
        self.points, self.records, self.history = map(tuple, (points, records, history))

    def _audit(self, *, points=None, records=None, history=None):
        points = self.points if points is None else points
        records = self.records if records is None else records
        history = self.history if history is None else history
        checkpoint = self.log.checkpoint
        log = EventLog.loads(self.log.dumps(), expected=checkpoint)
        # The test fixture supplies fixed receipt/history cuts as an archival
        # holder; no actual circuit simulator runs in this proof.
        cuts = tuple(frontier.Cut(i, point.tick + 2, input_digest(row.original),
                                  None if row.incremental is None
                                  else frontier.incremental_fingerprint(row.incremental))
                     for i, (point, row) in enumerate(zip(points, records, strict=True)))
        result = frontier.audit(log, points, records, history,
                                authority=frontier.Authority(authority(log, points, history), cuts))
        self.assertEqual(log.checkpoint, checkpoint)
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["authorizes_release"])
        return result

    def test_each_cut_projects_its_own_catalog_and_real_case(self):
        self.assertEqual([s.object_id for s in self.points[0].source.view.subjects], ["channel/link"])
        self.assertEqual([s.object_id for s in self.points[1].source.view.subjects],
                         [CASE, "channel/link"])
        self.assertIn(CASE, self.records[2].incremental["observe_ids"])
        activation, = self.records[2].incremental["activations"]
        self.assertEqual((activation["object_id"], activation["check_id"]), (CASE, CHECK_ID))
        result = self._audit()
        self.assertEqual(result["status"], "VERIFIED", result)
        self.assertEqual(result["baseline"]["full_gate"], "NOT_REQUESTED")
        self.assertEqual(result["frontier"], {"sequence": 2, "revision": "3", "full_gate": "READY"})
        self.assertIsNone(result["first_stop"])

    def test_missing_incremental_case_activation_still_blocks_with_current_receipt(self):
        last = self.records[-1]
        missing = replace(last, incremental=last.incremental | {"activations": []})
        result = self._audit(records=(*self.records[:-1], missing))
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["frontier"], {"sequence": 1, "revision": "2", "full_gate": "READY"})
        stop = result["first_stop"]
        self.assertEqual((stop["sequence"], stop["state"], stop["reason"], stop["full_gate"]),
                         (2, "DIFFERENT", "full_incremental_disagree", "READY"))
        self.assertTrue(any(row["reason"] == "missing_activation" and row["object_id"] == CASE
                            and row["check_id"] == CHECK_ID for row in stop["diagnostics"]))

    def test_projection_without_catalog_case_cannot_be_used_as_same_cut(self):
        point = self.points[1]
        bad_view = rule_inputs.project(self.records[1].original)
        self.assertEqual(bad_view.facts, point.source.view.facts)
        self.assertNotEqual(bad_view, point.source.view)
        wrong = replace(point, source=replace(point.source, view=bad_view))
        result = self._audit(points=(self.points[0], wrong, self.points[2]))
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["frontier"])
        self.assertEqual((result["first_stop"]["sequence"], result["first_stop"]["state"],
                          result["first_stop"]["reason"]), (1, "UNKNOWN", "stage_evidence_unverified"))

    def test_case_receipt_missing_still_blocks_full_gate(self):
        result = self._audit(history=self.history[:-1])
        stop = result["first_stop"]
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["frontier"]["sequence"], 1)
        self.assertEqual((stop["sequence"], stop["state"], stop["reason"], stop["full_gate"]),
                         (2, "UNKNOWN", "full_gate_not_ready", "BLOCKED"))
        self.assertIn(dict(reason="missing_receipt", object_id=CASE, check_id=CHECK_ID,
                           scope=self.records[2].incremental["activations"][0]["scope"]),
                      stop["full_diagnostics"])


if __name__ == "__main__":
    unittest.main()
