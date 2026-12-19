"""Byte-isolated synthetic frontier proof; not a real SI3 read or release."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import coverage_replay as coverage, rule_inputs, rules, verification_frontier as frontier
from forgepcb.circuit_evidence import CHECK_ID, VERSION
from forgepcb.event_inputs import record_commit
from forgepcb.events import EventLog
from forgepcb.project import digest
from forgepcb.transaction_inputs import input_digest
from test_coverage_replay import accepted, authority, plan
from test_event_inputs import design


CASE = "case/test/dc"
ADVICE = rules.Rule("advice", "1", "independent test advisory",
                    rules.Selector(roles=("channel",)), ("run",), "logical",
                    "impedance", "count", rules.Interval(10, 20), "advisory.channel", "1", hard=False)


def _floor(rule_id, lower):
    return rules.Rule(rule_id, "1", "independent test floor",
                      rules.Selector(objects=(CASE,), roles=("circuit_case",)), ("run",), "logical",
                      "voltage", "mV", rules.Interval(lower, 20), CHECK_ID, VERSION)


RETIRED, KEPT, FRESH = (_floor("retired-floor", 1), _floor("kept-floor", 2), _floor("fresh-floor", 3))

# The expected list is an explicit fixture declaration. Never derive it from
# project/precheck/committed, a receipt, or the frontier's own output.
REQUIRED = (
    (),
    (("kept-floor", "case/test/dc", "case"), ("retired-floor", "case/test/dc", "case")),
    (("fresh-floor", "case/test/dc", "case"), ("kept-floor", "case/test/dc", "case")),
)


def _scope(rule_id):
    return "rules:" + digest([rule_id, "logical", "run", "case/test/dc", "case"])


def _identities(rows):
    return sorted((row["rule_id"], row["object_id"], row["fragment_id"], row["check_id"], row["scope"])
                  for row in rows if row["hard"] and row["applicability"] != "NOT_APPLICABLE")


def _expected(sequence):
    return [(rule, case, fragment, CHECK_ID, _scope(rule))
            for rule, case, fragment in REQUIRED[sequence]]


class IndependentCaseFrontierTests(TestCase):
    def setUp(self):
        originals = (design(), design("2", value=55), design("3", value=55, title="B"))
        catalogs = ((ADVICE,), (KEPT, RETIRED), (FRESH, KEPT))
        self.assertEqual(originals[1].cases, originals[2].cases)
        self.assertEqual(originals[1].circuits, originals[2].circuits)
        self.log = EventLog(originals[0].snapshot())
        points, observed = [], []
        for sequence, (original, catalog) in enumerate(zip(originals, catalogs, strict=True)):
            incremental = None
            if sequence:
                previous = originals[sequence - 1]
                event, _ = record_commit(
                    self.log, previous, original, kind="logic_committed",
                    operation_id=f"independent-op-{sequence}", cause_id=f"independent-edit-{sequence}",
                    sequence=sequence,
                    parent_event_id=self.log.events[-1].event_id if self.log.events else None)
                incremental = rule_inputs.committed(
                    self.log, event, previous, original, catalog, previous_rules=catalogs[sequence - 1])
            source = plan(rule_inputs.project(original, rules=catalog), catalog, generation=sequence + 1)
            points.append(coverage.Point(10 * (sequence + 1), sequence, source))
            observed.append(frontier.Observed(sequence, original, incremental))
        self.points, self.observed = tuple(points), tuple(observed)
        self.history = (
            accepted(points[1].source, ("kept-floor", CASE), 21, "kept-old"),
            accepted(points[1].source, ("retired-floor", CASE), 21, "retired-old"),
            accepted(points[2].source, ("fresh-floor", CASE), 31, "fresh-current"),
            accepted(points[2].source, ("kept-floor", CASE), 31, "kept-current"),
        )
        cuts = tuple(frontier.Cut(
            n, point.tick + 2, input_digest(row.original),
            None if row.incremental is None else frontier.incremental_fingerprint(row.incremental))
                     for n, (point, row) in enumerate(zip(self.points, self.observed, strict=True)))
        self.pins = frontier.Authority(authority(self.log, self.points, self.history), cuts)

    def _audit(self, *, points=None, observed=None, history=None, pins=None):
        frozen = self.log.dumps()
        log = EventLog.loads(frozen, expected=self.log.checkpoint)
        result = frontier.audit(
            log, self.points if points is None else points,
            self.observed if observed is None else observed,
            self.history if history is None else history,
            authority=self.pins if pins is None else pins)
        self.assertEqual(log.dumps(), frozen)
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["authorizes_release"])
        return result

    def _stop_at_last(self, result, state, reason, gate):
        self.assertEqual(result["status"], "HOLD", result)
        self.assertEqual(result["frontier"], {"sequence": 1, "revision": "2", "full_gate": "READY"})
        stop = result["first_stop"]
        self.assertEqual((stop["sequence"], stop["state"], stop["reason"], stop["full_gate"]),
                         (2, state, reason, gate))
        return stop

    def test_same_cut_full_and_incremental_match_independent_inventory(self):
        full_rows = {}
        original_full = rule_inputs.stage_full

        def collect(*args, **kwargs):
            report = original_full(*args, **kwargs)
            if kwargs.get("incremental") is None:
                full_rows[report["revision"]] = _identities(report["activations"])
            return report

        with patch.object(rule_inputs, "stage_full", side_effect=collect):
            result = self._audit()
        self.assertEqual(result["status"], "VERIFIED", result)
        self.assertEqual(result["frontier"], {"sequence": 2, "revision": "3", "full_gate": "READY"})
        self.assertEqual(full_rows, {str(n + 1): _expected(n) for n in range(3)})
        for sequence in (1, 2):
            self.assertEqual(_identities(self.observed[sequence].incremental["activations"]), _expected(sequence))

    def test_same_count_stale_activation_cannot_hide_missing_current_scope(self):
        old, current = self.observed[1:]
        stale, = (row for row in old.incremental["activations"] if row["scope"] == _scope("retired-floor"))
        rows = current.incremental["activations"]
        substituted = [stale if row["scope"] == _scope("fresh-floor") else row for row in rows]
        self.assertEqual(len(substituted), len(rows))
        self.assertEqual(_identities(substituted), _expected(1))
        changed = replace(current, incremental=current.incremental | {"activations": substituted})
        # Pin only the synthetic disputed report, so this reaches semantic comparison.
        cut = replace(self.pins.cuts[-1], incremental_sha256=frontier.incremental_fingerprint(changed.incremental))
        pins = replace(self.pins, cuts=(*self.pins.cuts[:-1], cut))
        stop = self._stop_at_last(
            self._audit(observed=(*self.observed[:-1], changed), pins=pins),
            "DIFFERENT", "full_incremental_disagree", "READY")
        for reason, rule in (("missing_activation", "fresh-floor"), ("extra_activation", "retired-floor")):
            self.assertIn(dict(reason=reason, object_id=CASE, check_id=CHECK_ID, scope=_scope(rule)),
                          stop["diagnostics"])

    def test_current_receipt_with_other_scope_cannot_fill_current_obligation(self):
        fresh, kept = self.history[-2:]
        self.assertEqual(fresh.result.revision, kept.result.revision)
        self.assertEqual(fresh.result.check_id, kept.result.check_id)
        self.assertEqual((fresh.result.scope, kept.result.scope), (_scope("fresh-floor"), _scope("kept-floor")))
        wrong = replace(fresh, result=replace(fresh.result, scope=kept.result.scope))
        disputed = (*self.history[:-2], wrong, kept)
        self.assertEqual(len(disputed), len(self.history))
        # Pin the synthetic archive containing the mismatch, without changing timeline or cuts.
        replay = replace(self.pins.replay, receipts_sha256=coverage.receipt_history_fingerprint(disputed))
        stop = self._stop_at_last(self._audit(history=disputed, pins=replace(self.pins, replay=replay)),
                                  "UNKNOWN", "full_gate_not_ready", "BLOCKED")
        self.assertEqual(stop["full_diagnostics"],
                         (dict(reason="missing_receipt", object_id=CASE, check_id=CHECK_ID,
                               scope=_scope("fresh-floor")),))

    def test_fixed_timeline_authority_rejects_catalog_replacement(self):
        point = self.points[-1]
        catalog = (KEPT, RETIRED)
        view = rule_inputs.project(self.observed[-1].original, rules=catalog)
        alternative = plan(view, catalog, generation=point.source.generation)
        self.assertEqual(view, point.source.view)
        self.assertNotEqual(alternative.expected_catalog_hash, point.source.expected_catalog_hash)
        outcome = self._audit(points=(*self.points[:-1], replace(point, source=alternative)))
        self.assertEqual((outcome["status"], outcome["reason"]), ("UNKNOWN", "history_unverified"))
        self.assertIsNone(outcome["frontier"])

    def test_missing_middle_event_quarantines_the_case_chain(self):
        broken = EventLog(self.points[0].source.view.facts)
        self.assertEqual(len(self.log.events), 2)
        with self.assertRaisesRegex(ValueError, "序号缺口"):
            broken.append(self.log.events[-1])
        result = frontier.audit(broken, self.points, self.observed, self.history, authority=self.pins)
        self.assertEqual((result["status"], result["reason"]), ("UNKNOWN", "history_unverified"))
        self.assertIsNone(result["baseline"])
        self.assertIsNone(result["frontier"])
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["authorizes_release"])
        self.assertEqual(broken.events, ())
        with self.assertRaises(ValueError):
            _ = broken.checkpoint

    def test_late_current_case_receipt_never_backfills_its_fixed_cut(self):
        fresh, kept = self.history[-2:]
        cutoff = self.pins.cuts[-1].through_tick
        self.assertLessEqual(fresh.accepted_at, cutoff)
        late = replace(fresh, accepted_at=cutoff + 1)
        history = (*self.history[:-2], kept, late)
        self.assertEqual(late.result, fresh.result)
        self.assertEqual(late.activation, fresh.activation)
        replay = replace(self.pins.replay, receipts_sha256=coverage.receipt_history_fingerprint(history))
        stop = self._stop_at_last(self._audit(history=history, pins=replace(self.pins, replay=replay)),
                                  "UNKNOWN", "full_gate_not_ready", "BLOCKED")
        self.assertEqual(stop["full_diagnostics"],
                         (dict(reason="missing_receipt", object_id=CASE, check_id=CHECK_ID,
                               scope=_scope("fresh-floor")),))
