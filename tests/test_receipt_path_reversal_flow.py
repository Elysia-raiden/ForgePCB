"""Both published read consumers over one public-synthetic accepted history."""

from dataclasses import replace
import unittest
from unittest.mock import patch

from forgepcb import check_plan, context_ledger, coverage_replay, plan_queue_audit
from forgepcb import receipt_reuse_path, rule_inputs, rules
from forgepcb.events import EventLog
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import VerificationQueue
import test_coverage_replay as replay_fixture
import test_receipt_reuse_path as worker_fixture
from test_rule_inputs import capture, line


MODE = worker_fixture.MODE
SCOPE = ("line", "copper/line")
ORIGINAL = (line,)
TIGHTER = (replace(line, interval=rules.Interval(5, 6)),)


def new_path():
    native = capture()
    chain = EventLog(native.snapshot())
    worker = VerificationQueue(native.snapshot(), worker_fixture.SCENE, namespace="public paired history")
    frames = [worker_fixture.frame(native, 0, worker, catalog=ORIGINAL)]
    return chain, worker, frames


def point(frame, tick):
    view = rule_inputs.project(frame.data, mode=frame.mode)
    source = replay_fixture.plan(view, frame.catalog, generation=frame.generation,
                                 settings={SCOPE: ("AUTO", 1, 2)})
    return coverage_replay.Point(tick, frame.sequence, source)


def accepted(frame, worker, tick, label):
    # Make a real local queue acceptance on this exact live worker. Observe
    # the independently supplied native width, never relabel an old result.
    observed, = [trace for trace in frame.data.physical.traces if trace.copper_id == "line"]
    width = observed.width_nm
    rule, = frame.catalog
    margin = min(width - rule.interval.lower, rule.interval.upper - width)
    verdict = "PASS" if margin >= 0 else "FAIL"
    job = worker_fixture.ticket(frame, worker, rule.rule_id)
    native_key = job.request.key
    findings = () if margin >= 0 else (
        Finding(rule.rule_id, (SCOPE[1],), MODE, "local width", "blocking", margin, "nm"),)
    result = CheckResult(frame.data.snapshot().revision, *native_key, "COMPLETED", verdict,
                         ("synthetic assessed width:" + str(width),), findings,
                         input_hash=job.request.input_hash)
    if worker.finish(job.job_id, result) != "ACCEPTED":
        raise AssertionError("the actual queue did not accept this exact synthetic result")
    compiled = rule_inputs.precheck(frame.data, frame.catalog, mode=frame.mode)
    activation, = compiled["activations"]
    stamp = check_plan.activation_key(compiled, activation, generation=frame.generation)
    return job, coverage_replay.SignedReceipt(label, tick, stamp, result)


def reversal():
    chain, worker, frames = new_path()
    original, old = accepted(frames[0], worker, 1, "fixture initial accepted receipt")
    worker_fixture.append(chain, worker, frames, catalog=ORIGINAL)
    worker_fixture.append(chain, worker, frames, catalog=TIGHTER)
    _, middle = accepted(frames[2], worker, 4, "fixture changed-constraint result")
    worker_fixture.append(chain, worker, frames, catalog=ORIGINAL)
    current, new = accepted(frames[3], worker, 6, "fixture independent restored-version result")
    points = tuple(point(frames[i], tick) for tick, i in enumerate((0, 0, 1, 2, 2, 3, 3)))
    return chain, worker, tuple(frames), original, current, points, (old, middle, new)


def read_path(chain, frames, authority, original, current=None):
    return receipt_reuse_path.explain(chain, tuple(frames), authority=authority, source_job=original.job_id,
                                    current_job=current.job_id if current else None)


def check_row(step):
    row, = step["hard_checks"]
    if (row["rule_id"], row["object_id"]) != SCOPE:
        raise AssertionError("unexpected verified obligation")
    return row


def retained_path(path_report, replay_report):
    """Test-side crosscheck of disclosed facts, not a consumer authority."""
    expected_transition_ids = tuple(dict.fromkeys(entry["event_sequence"] for entry in replay_report["steps"]
                                                 if entry["event_sequence"] > 0))
    observed = tuple(step["sequence"] for step in path_report["steps"])
    if observed != expected_transition_ids:
        raise AssertionError("crosscheck lost a committed middle transition")
    return observed


class ReceiptPathReversalFlowTests(unittest.TestCase):
    def test_restored_constraint_still_needs_an_independent_current_receipt(self):
        chain, worker, frames, original, current, points, history = reversal()
        permit = worker_fixture.grant(chain, worker, frames, "line", original, current)
        pins = replay_fixture.authority(chain, points, history)
        frozen = chain.dumps(), plan_queue_audit.queue_checkpoint(worker), worker.archive, worker.notifications
        with (patch.object(VerificationQueue, "request", side_effect=AssertionError("read only")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("read only")),
              patch.object(VerificationQueue, "finish", side_effect=AssertionError("read only")),
              patch.object(VerificationQueue, "reference", side_effect=AssertionError("not a new reference")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("no reservation"))):
            path = read_path(chain, frames, permit, original, current)
            replayed = coverage_replay.replay(chain, points, history, authority=pins)
        self.assertEqual((chain.dumps(), plan_queue_audit.queue_checkpoint(worker),
                          worker.archive, worker.notifications), frozen)

        first, middle, newest = history
        self.assertEqual(first.result.input_hash, newest.result.input_hash)
        self.assertNotEqual(first.result.input_hash, middle.result.input_hash)
        self.assertEqual(first.result.key, newest.result.key)
        self.assertNotEqual(first.activation, newest.activation)
        self.assertNotEqual(first.result.revision, newest.result.revision)
        self.assertEqual(tuple(frame.catalog[0].interval.lower for frame in frames), (3, 3, 5, 3))
        self.assertEqual(path["status"], "RECHECK")
        self.assertEqual(path["first_recheck"], {"sequence": 2, "reason": "rule_catalog_changed"})
        self.assertEqual(path["original"], {"verdict": "PASS", "coverage": "COMPLETE"})
        self.assertEqual(path["current"], {"verdict": "PASS", "coverage": "COMPLETE"})
        self.assertEqual(tuple(row["original_basis"] for row in path["steps"]),
                         ("BASIS_UNCHANGED", "RECHECK", "RECHECK"))
        self.assertFalse(path["authorizes_action"])

        steps = replayed["steps"]
        self.assertEqual(retained_path(path, replayed), (1, 2, 3))
        self.assertEqual(tuple(step["coverage_state"] for step in steps), (
            "PENDING", "COVERED_IN_SCOPE", "PENDING", "PENDING",
            "CURRENT_FAILURE", "PENDING", "COVERED_IN_SCOPE"))
        self.assertEqual(check_row(steps[4])["coverage_reason"], "receipt_fail")
        self.assertTrue(check_row(steps[4])["current_confirmed_failure"])
        self.assertEqual(check_row(steps[5])["coverage_reason"], "missing_receipt")
        self.assertEqual(steps[5]["history_observation"]["submitted_to_gates"], 0)
        self.assertEqual(steps[5]["history_observation"]["other_context"], 2)
        self.assertEqual(steps[5]["next_candidates"]["auto"][0]["check"], newest.result.key)
        self.assertTrue(check_row(steps[6])["covered"])
        self.assertEqual(steps[6]["history_observation"]["submitted_to_gates"], 1)
        self.assertFalse(replayed["authorizes_dispatch"] or replayed["authorizes_release"]
                         or replayed["settlement_performed"])

    def test_only_caption_preserves_basis_but_does_not_issue_a_current_result(self):
        chain, worker, frames = new_path()
        original, archive = accepted(frames[0], worker, 1, "fixture authorized initial result")
        worker_fixture.append(chain, worker, frames, catalog=ORIGINAL)
        worker_fixture.append(chain, worker, frames, catalog=ORIGINAL)
        permit = worker_fixture.grant(chain, worker, frames, "line", original)
        points = tuple(point(frames[i], t) for t, i in enumerate((0, 0, 1, 2)))
        records = (archive,)
        pins = replay_fixture.authority(chain, points, records)
        basis = read_path(chain, frames, permit, original)
        history = coverage_replay.replay(chain, points, records, authority=pins)

        self.assertEqual(retained_path(basis, history), (1, 2))
        self.assertEqual((basis["status"], basis["first_recheck"], basis["current"]),
                         ("REUSABLE_BASIS", None, None))
        self.assertFalse(basis["authorizes_action"])
        self.assertEqual(check_row(history["steps"][-1])["input_hash"], archive.result.input_hash)
        self.assertEqual(tuple(s["coverage_state"] for s in history["steps"]),
                         ("PENDING", "COVERED_IN_SCOPE", "PENDING", "PENDING"))
        self.assertEqual(check_row(history["steps"][-1])["coverage_reason"], "missing_receipt")

    def test_missing_middle_is_not_endpoints_only_even_with_a_genuine_current_result(self):
        chain, worker, frames, original, current, points, history = reversal()
        permit = worker_fixture.grant(chain, worker, frames, "line", original, current)
        pins = replay_fixture.authority(chain, points, history)

        missing = tuple(frame for frame in frames if frame.sequence != 2)
        path = read_path(chain, missing, permit, original, current)
        self.assertEqual((path["status"], path["reason"], path["first_gap"], path["first_recheck"]),
                         ("UNKNOWN", "frame_unverified", 2, None))
        self.assertEqual(tuple(x["sequence"] for x in path["steps"]), (1,))
        self.assertEqual(path["current"], {"verdict": "PASS", "coverage": "COMPLETE"})
        self.assertFalse(path["authorizes_action"])

        supplied = tuple(p for p in points if p.event_sequence != 2)
        # Genuine incomplete observation under the unchanged trusted pin,
        # not a new pin, fabricated receipt, or altered checking code.
        with patch.object(check_plan, "project", side_effect=AssertionError("no partial replay authorized")):
            with self.assertRaisesRegex(ValueError, "未匹配独立锚点"):
                coverage_replay.replay(chain, supplied, history, authority=pins)

    def test_mutation_skips_a_middle_fact_only_in_test_side_projection(self):
        chain, worker, frames, original, current, points, history = reversal()
        permit = worker_fixture.grant(chain, worker, frames, "line", original, current)
        path = read_path(chain, frames, permit, original, current)
        replayed = coverage_replay.replay(chain, points, history,
                                          authority=replay_fixture.authority(chain, points, history))
        self.assertEqual(retained_path(path, replayed), (1, 2, 3))
        # Mutate one already authorized output field, not the real event
        # log, replay input, verifier, proof, or authority. With identical
        # endpoint coverage this omission still must break the assertion.
        omitted = path | {"steps": tuple(s for s in path["steps"] if s["sequence"] != 2)}
        with self.assertRaisesRegex(AssertionError, "lost a committed middle transition"):
            retained_path(omitted, replayed)
