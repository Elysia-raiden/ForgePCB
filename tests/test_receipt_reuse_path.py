"""Real authorized commits and original queue receipts, all local and synthetic."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import evidence_delta, receipt_reuse_path as reuse, rule_inputs, rules
from forgepcb.events import EventLog
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import VerificationQueue, from_activation
from test_rule_inputs import capture, channel, deliver, line, policy


MODE, CHECKER, SCENE = "run", "software-only fixture checker", "observed fixture scene"


def frame(data, seq, worker, *, catalog=policy, epoch=1, scene=SCENE):
    observed = rule_inputs.precheck(data, catalog, mode=MODE)
    return reuse.Frame(seq, data, catalog, observed["catalog_hash"], worker.generation, scene, MODE,
                       runtime_epoch=epoch)


def scope_of(frame, rule_id):
    actual = rule_inputs.precheck(frame.data, frame.catalog, mode=frame.mode)
    row, = (row for row in actual["activations"] if row["rule_id"] == rule_id)
    return reuse.Scope(rule_id, row["scope"], row["object_id"], row["fragment_id"])


def ticket(frame, worker, rule_id):
    plan = rule_inputs.precheck(frame.data, frame.catalog, mode=MODE)
    row, = (r for r in plan["activations"] if r["rule_id"] == rule_id)
    req = from_activation(worker.snapshot, worker.generation, plan, row, owner=CHECKER, priority=0,
                          budget_micros=8, estimate_micros=2)
    posted = worker.request(replace(req, runtime_epoch=frame.runtime_epoch))
    claimed = worker.claim()
    if claimed is None or claimed.job_id != posted.job_id:
        raise AssertionError("fixture did not claim its actual explicit job")
    return claimed


def result(job, *, fail=False, partial=False):
    key = job.request.key
    evidence = ("private raw observation for " + job.job_id,)
    issues = ((Finding("independent private finding", job.request.binding.roots, MODE, "private detail", "blocking"),)
              if fail else ())
    return CheckResult(job.request.binding.snapshot.revision, *key, "COMPLETED", "FAIL" if fail else "PASS",
                       evidence, issues, gap="partial scope" if partial else "", input_hash=job.request.input_hash)


def closed(worker, job, *, fail=False, partial=False):
    original = result(job, fail=fail, partial=partial)
    if worker.finish(job.job_id, original) != "ACCEPTED":
        raise AssertionError("fixture did not truly sign the original receipt")
    return original


def started(*, rule_id="line", late=False, fail=False, namespace="primary fixture"):
    init = capture()
    chain = EventLog(init.snapshot())
    worker = VerificationQueue(init.snapshot(), SCENE, namespace=namespace)
    first = frame(init, 0, worker)
    job = ticket(first, worker, rule_id)
    if not late:
        closed(worker, job, fail=fail)
    return chain, worker, [first], job


def append(chain, worker, frames, *, fence=False, scene=SCENE, epoch=1, catalog=policy, **edit):
    old = frames[-1].data
    next_ = capture(old, **({"title": "changed caption " + str(len(chain.events) + 1)} | edit))
    event = deliver(chain, old, next_)
    worker.committed(event)
    if fence:
        worker.refresh_generation(worker.generation + 1, scene_ref=scene)
    frames.append(frame(next_, event.sequence, worker, catalog=catalog, epoch=epoch, scene=scene))
    return event


def grant(chain, worker, frames, rule_id, *jobs):
    return reuse.Authority("test", "native", MODE, scope_of(frames[0], rule_id), CHECKER, worker, chain.checkpoint,
                           tuple((f.sequence, f.fingerprint) for f in frames), tuple(job.job_id for job in jobs))


class ReceiptReusePathTests(TestCase):
    def read(self, chain, frames, scope, source, current=None):
        return reuse.explain(chain, tuple(frames), authority=scope, source_job=source.job_id,
                             current_job=None if current is None else current.job_id)

    def test_three_commits_can_preserve_basis_without_issuing_a_receipt(self):
        chain, worker, frames, original = started()
        for _ in range(3):
            append(chain, worker, frames)
        authority = grant(chain, worker, frames, "line", original)
        frozen = (chain.dumps(), worker._events.dumps(), tuple(worker._timeline), dict(worker._receipts),
                  dict(worker._jobs), worker.archive, worker.notifications, tuple(worker._events._accepted))
        with (patch.object(evidence_delta, "explain", wraps=evidence_delta.explain) as engine,
              patch.object(VerificationQueue, "reference", side_effect=AssertionError("must not issue"))):
            out = self.read(chain, frames, authority, original)
        self.assertEqual(out["status"], "REUSABLE_BASIS")
        self.assertEqual(out["original"], dict(verdict="PASS", coverage="COMPLETE"))
        self.assertIsNone(out["current"])
        self.assertIsNone(out["first_recheck"])
        self.assertEqual([(s["sequence"], s["state"]) for s in out["steps"]],
                         [(1, "BASIS_UNCHANGED"), (2, "BASIS_UNCHANGED"), (3, "BASIS_UNCHANGED")])
        self.assertEqual([c.args[1] for c in engine.call_args_list], list(chain.events))
        self.assertEqual([c.args[0].events for c in engine.call_args_list],
                         [chain.events[:i] for i in range(1, 4)])
        self.assertTrue(all(c.args[0].checkpoint == c.kwargs["expected_checkpoint"] for c in engine.call_args_list))
        self.assertEqual((chain.dumps(), worker._events.dumps(), tuple(worker._timeline), dict(worker._receipts),
                          dict(worker._jobs), worker.archive, worker.notifications, tuple(worker._events._accepted)), frozen)
        # Independent current checker reports no receipt: compatibility is
        # not a current PASS or a closed gate.
        latest = frames[-1]
        current = rule_inputs.stage_full(latest.data, latest.catalog, mode=MODE)
        self.assertEqual(current["gate"], "BLOCKED")
        self.assertFalse(out["authorizes_action"])
        for secret in (original.job_id, "private raw observation", authority.checkpoint,
                       authority.scope.scope, original.request.input_hash):
            self.assertNotIn(secret, repr(out))

    def test_aba_uses_first_changed_premise_even_though_final_rule_input_matches(self):
        chain, worker, frames, original = started(rule_id="path")
        append(chain, worker, frames)
        append(chain, worker, frames, fill=11)
        append(chain, worker, frames, fill=10)
        append(chain, worker, frames, fill=10)
        start, finish = (rule_inputs.precheck(rows.data, rows.catalog, mode=MODE) for rows in (frames[0], frames[-1]))
        before = next(row for row in start["activations"] if row["rule_id"] == "path")
        after = next(row for row in finish["activations"] if row["rule_id"] == "path")
        self.assertEqual((before["scope"], before["input_hash"]), (after["scope"], after["input_hash"]))
        # Independent execution oracle, no reference written by the service.
        target = rule_inputs.precheck(frames[-1].data, frames[-1].catalog, mode=MODE)
        spec = from_activation(worker.snapshot, worker.generation, target, after, owner=CHECKER, priority=0,
                               budget_micros=8, estimate_micros=2)
        real_end = worker._events.reference(worker._admitted[original.job_id], spec.binding,
                                            applicable=True, cancelled=False)
        self.assertEqual((real_end.state, real_end.reason), ("STALE", "dependency_changed"))
        out = self.read(chain, frames, grant(chain, worker, frames, "path", original), original)
        self.assertEqual((out["status"], out["first_recheck"]),
                         ("RECHECK", dict(sequence=2, reason="rule_input_changed")))
        self.assertEqual([step["state"] for step in out["steps"]],
                         ["BASIS_UNCHANGED", "RECHECK", "RECHECK", "BASIS_UNCHANGED"])
        self.assertEqual([step["original_basis"] for step in out["steps"]],
                         ["BASIS_UNCHANGED", "RECHECK", "RECHECK", "RECHECK"])
        self.assertIsNone(out["current"])
        self.assertFalse(out["authorizes_action"])

    def test_late_original_is_archived_and_new_partial_fail_survives_unrelated_unknown(self):
        chain, worker, frames, late = started(late=True)
        append(chain, worker, frames)
        archived = result(late)
        self.assertEqual(worker.finish(late.job_id, archived), "stale_binding")
        append(chain, worker, frames)
        append(chain, worker, frames)
        reported = ticket(frames[-1], worker, "line")
        failure = closed(worker, reported, fail=True, partial=True)
        permit = grant(chain, worker, frames, "line", late, reported)
        out = self.read(chain, frames, permit, late, reported)
        self.assertEqual((out["status"], out["reason"], out["original"], out["steps"]),
                         ("UNKNOWN", "late_or_unaccepted", None, ()))
        self.assertEqual(out["current"], dict(verdict="FAIL", coverage="INCOMPLETE"))
        full = rule_inputs.stage_full(frames[-1].data, policy, mode=MODE, receipts=(failure,))
        self.assertIn("receipt_fail", {row["reason"] for row in full["gaps"]})
        self.assertEqual(full["gate"], "BLOCKED")
        for hidden in (late.job_id, reported.job_id, "private raw", "independent private finding", "private detail"):
            self.assertNotIn(hidden, repr(out))

    def test_actual_generation_refresh_and_runtime_epoch_each_break_reference(self):
        for fence, epoch, expected_reason in ((True, 1, "generation_fenced"), (False, 2, "runtime_epoch_changed")):
            with self.subTest(expected=expected_reason):
                chain, worker, frames, original = started()
                append(chain, worker, frames)
                append(chain, worker, frames, fence=fence, epoch=epoch)
                append(chain, worker, frames, epoch=epoch)
                latest = ticket(frames[-1], worker, "line")
                closed(worker, latest)
                permit = grant(chain, worker, frames, "line", original, latest)
                out = self.read(chain, frames, permit, original, latest)
                self.assertEqual((out["status"], out["first_recheck"]),
                                 ("RECHECK", dict(sequence=2, reason=expected_reason)))
                self.assertEqual(out["current"], dict(verdict="PASS", coverage="COMPLETE"))
                self.assertFalse(out["authorizes_action"])
                # The worker itself keeps this old receipt out of new work.
                self.assertEqual((original.request.input_hash, original.request.key),
                                 (latest.request.input_hash, latest.request.key))
                self.assertNotEqual(original.request.binding.generation, latest.request.binding.generation)

    def test_rule_revision_isolated_from_same_caption_and_observation_scene_is_exact(self):
        chain, worker, frames, original = started()
        # Another rule's replacement alone cannot invalidate the selected
        # width receipt. A replacement of its own rule version must.
        peer = tuple(replace(r, version="2") if r.rule_id == "path" else r for r in policy)
        changed = tuple(replace(line, version="2") if r.rule_id == "line" else r for r in peer)
        append(chain, worker, frames, catalog=peer)
        append(chain, worker, frames, catalog=changed)
        scene = "replacement independently observed scene"
        append(chain, worker, frames, fence=True, catalog=changed, scene=scene)
        current = ticket(frames[-1], worker, "line")
        closed(worker, current, fail=True)
        permit = grant(chain, worker, frames, "line", original, current)
        outcome = self.read(chain, frames, permit, original, current)
        self.assertEqual((outcome["status"], outcome["first_recheck"], outcome["current"]), (
            "RECHECK", dict(sequence=2, reason="rule_catalog_changed"), dict(verdict="FAIL", coverage="COMPLETE")))
        self.assertEqual([step["reason"] for step in outcome["steps"]],
                         ["same_observed_rule_input", "rule_catalog_changed", "observation_scene_changed"])
        wrong_scene = [*frames[:-1], replace(frames[-1], scene_ref=SCENE)]
        independently_different = replace(permit, frames=tuple((f.sequence, f.fingerprint) for f in wrong_scene))
        response = self.read(chain, wrong_scene, independently_different, original, current)
        self.assertIsNone(response["current"])
        self.assertEqual(response["first_recheck"], outcome["first_recheck"])

    def test_missing_middle_commit_or_frame_never_infers_aba_but_keeps_current_fail(self):
        chain, worker, frames, original = started()
        e1 = append(chain, worker, frames)
        append(chain, worker, frames, width=5)
        e3 = append(chain, worker, frames, width=4)
        current = ticket(frames[-1], worker, "line")
        closed(worker, current, fail=True)
        permit = grant(chain, worker, frames, "line", original, current)

        real_gap = EventLog(frames[0].data.snapshot())
        real_gap.append(e1)
        with self.assertRaises(ValueError):
            real_gap.append(e3)
        with self.assertRaises(ValueError):
            real_gap.dumps()
        with patch.object(evidence_delta, "explain", side_effect=AssertionError("must not bridge missing event")):
            report = self.read(real_gap, frames, permit, original, current)
        self.assertEqual((report["status"], report["reason"], report["steps"], report["first_recheck"]),
                         ("UNKNOWN", "history_gap", (), None))
        self.assertEqual(report["current"], dict(verdict="FAIL", coverage="COMPLETE"))

        missing = self.read(chain, [frames[0], frames[1], frames[3]], permit, original, current)
        self.assertEqual((missing["status"], missing["reason"], missing["first_gap"], missing["first_recheck"]),
                         ("UNKNOWN", "frame_unverified", 2, None))
        self.assertEqual(missing["current"], report["current"])
        self.assertEqual([row["sequence"] for row in missing["steps"]], [1])
        stale_origin = self.read(chain, frames, replace(permit, visible_jobs=(current.job_id,)), original, current)
        self.assertEqual((stale_origin["status"], stale_origin["steps"], stale_origin["original"], stale_origin["current"]),
                         ("UNKNOWN", (), None, report["current"]))

    def test_foreign_queue_same_frame_wrong_checker_and_other_receipts_are_not_adopted(self):
        chain, worker, frames, original = started()
        for _ in range(3):
            append(chain, worker, frames)
        permit = grant(chain, worker, frames, "line", original)
        genuine = self.read(chain, frames, permit, original)
        self.assertEqual(genuine["status"], "REUSABLE_BASIS")
        hidden = ticket(frames[-1], worker, "path")
        closed(worker, hidden, fail=True)
        self.assertEqual(self.read(chain, frames, permit, original), genuine)
        self.assertEqual(self.read(chain, frames, permit, original, hidden), genuine)
        wrong_checker = self.read(chain, frames, replace(permit, checker="another task owner"), original)
        self.assertIsNone(wrong_checker["original"])
        self.assertEqual((wrong_checker["status"], wrong_checker["steps"]), ("UNKNOWN", ()))

        other = VerificationQueue(frames[0].data.snapshot(), SCENE, namespace="distinct same-display queue")
        history = tuple(chain.events)
        for event in history:
            other.committed(event)
        same_key = ticket(frames[-1], other, "line")
        closed(other, same_key, fail=True)
        selected = replace(permit, visible_jobs=(original.job_id, same_key.job_id))
        self.assertEqual(self.read(chain, frames, selected, original, same_key), genuine)
        revoked = replace(permit, visible_jobs=())
        with patch.object(VerificationQueue, "get", side_effect=AssertionError("no unauthorized job read")):
            deny = self.read(chain, frames, revoked, original, hidden)
        self.assertEqual((deny["status"], deny["steps"], deny["original"], deny["current"]),
                         ("UNKNOWN", (), None, None))
        for token in (same_key.job_id, hidden.job_id, hidden.request.input_hash, "private detail"):
            self.assertNotIn(token, repr(deny))

    def test_actual_scope_withdrawal_not_confused_with_unverified_frame_or_catalog(self):
        chain, worker, frames, original = started(fail=True)
        append(chain, worker, frames)
        append(chain, worker, frames, wired=False)
        append(chain, worker, frames)
        scope = grant(chain, worker, frames, "line", original)
        out = self.read(chain, frames, scope, original)
        self.assertEqual((out["original"], out["status"], out["first_recheck"]), (
            dict(verdict="FAIL", coverage="COMPLETE"), "RECHECK", dict(sequence=2, reason="scope_withdrawn")))
        compromised = list(frames)
        wrong = replace(compromised[2], catalog_sha256="a" * 64)
        compromised[2] = wrong
        suspect = self.read(chain, compromised, scope, original)
        self.assertEqual((suspect["status"], suspect["first_gap"], suspect["first_recheck"]),
                         ("UNKNOWN", 2, None))
        # Even a second signed phase cannot make a false catalog digest equal
        # to the actual full compiler's result.
        wrong_pins = replace(scope, frames=tuple((f.sequence, f.fingerprint) for f in compromised))
        self.assertEqual(self.read(chain, compromised, wrong_pins, original), suspect)

    def test_same_project_fork_does_not_discard_attested_current_fail(self):
        chain, worker, frames, original = started()
        append(chain, worker, frames)
        append(chain, worker, frames, width=5)
        append(chain, worker, frames, width=4)
        current = ticket(frames[-1], worker, "line")
        closed(worker, current, fail=True)
        permit = grant(chain, worker, frames, "line", original, current)

        # Real fork of the same native parent and revision labels, not a
        # short transcript that could be interpreted as an ordinary prefix.
        fork = EventLog(frames[0].data.snapshot())
        prev = frames[0].data
        for i in range(3):
            following = capture(prev, title=f"unrelated fork receipt not authorized {i}")
            deliver(fork, prev, following)
            prev = following
        self.assertEqual(fork.head("native").revision, chain.head("native").revision)
        self.assertNotEqual(fork.checkpoint, chain.checkpoint)
        out = self.read(fork, frames, permit, original, current)
        self.assertEqual((out["status"], out["reason"], out["steps"], out["original"]),
                         ("UNKNOWN", "history_unverified", (), None))
        self.assertEqual(out["current"], dict(verdict="FAIL", coverage="COMPLETE"))
        self.assertNotIn("unrelated fork", repr(out))

    def test_interleaved_logical_write_is_not_a_native_reuse_transition(self):
        native, logical = capture(), channel("l1")
        chain = EventLog(native.snapshot(), logical.snapshot())
        worker = VerificationQueue(native.snapshot(), SCENE, peers=(logical.snapshot(),))
        frames = [frame(native, 0, worker)]
        source = ticket(frames[0], worker, "line")
        closed(worker, source)
        append(chain, worker, frames)
        logical2 = replace(channel("l2"), title="private unrelated logical event")
        worker.committed(deliver(chain, logical, logical2))
        append(chain, worker, frames)
        out = self.read(chain, frames, grant(chain, worker, frames, "line", source), source)
        self.assertEqual((out["status"], out["reason"], out["first_gap"], out["first_recheck"]),
                         ("UNKNOWN", "history_outside_domain", None, None))
        self.assertEqual([row["sequence"] for row in out["steps"]], [1])
        self.assertNotIn(chain.events[1].event_id, repr(out))
