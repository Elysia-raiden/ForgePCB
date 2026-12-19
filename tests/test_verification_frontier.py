"""True software source, acceptance log, and full/incremental frontiers."""
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from forgepcb import coverage_replay as coverage, project, rule_inputs, verification_frontier as front
from forgepcb.event_inputs import record_commit
from forgepcb.events import EventLog
from forgepcb.transaction_inputs import input_digest
from forgepcb.verification_queue import VerificationQueue

if __package__:
    from . import test_coverage_replay as replay_fixture
    from . import test_event_inputs as raw
    from . import test_verification_service as service
else:
    import test_coverage_replay as replay_fixture
    import test_event_inputs as raw
    import test_verification_service as service


class Chain:
    def __init__(self, *, native=False, hard=True, mid=55, logical_versions=None,
                 native_changes=((0, 5), (0, 6), (0, 4))):
        mode = "run" if native else None
        if native:
            design, first, _ = raw.native_root()
            versions = [first]
            for trace_index, width in native_changes:
                latest = versions[-1]
                traces = list(latest.physical.traces)
                traces[trace_index] = replace(traces[trace_index], width_nm=width)
                versions.append(raw.native_child(latest, design, traces=tuple(traces)))
            kind, rule, obj = "native_readback", service.NATIVE, "copper/route-a"
        else:
            versions = logical_versions or [raw.design(str(i+1), value=v) for i, v in enumerate((50, mid, 65, 70))]
            kind, rule, obj = "logic_committed", service.LOGIC, "channel/link"
        rule = replace(rule, hard=hard)
        self.points, self.records, self.cuts, self.receipts = [], [], [], []
        self.log = EventLog(versions[0].snapshot())
        parent = None
        for i, version in enumerate(versions):
            increment = None
            if i:
                event, _ = record_commit(self.log, versions[i-1], version, kind=kind, operation_id="logical-op" + str(i),
                                         cause_id="independently witnessed edit", sequence=i, parent_event_id=parent)
                parent = event.event_id
                increment = rule_inputs.committed(self.log, event, versions[i-1], version, (rule,), mode=mode)
            tick = 10 * (i+1)
            source = replay_fixture.plan(rule_inputs.project(version, mode=mode), (rule,), generation=i+1)
            self.points.append(coverage.Point(tick, i, source))
            self.records.append(front.Observed(i, version, increment))
            # Fixture acts as the independently trusted archival holder before
            # handing records to the read consumer, never pins its own output.
            self.cuts.append(front.Cut(i, tick+3, input_digest(version),
                                       None if increment is None else front.incremental_fingerprint(increment)))
            if hard:
                self.receipts.append(replay_fixture.accepted(source, (rule.rule_id, obj), tick+1, "accepted-" + str(i)))
        self.target = rule.rule_id, obj
        self.mode = mode
        self.points, self.records, self.cuts, self.receipts = map(tuple, (
            self.points, self.records, self.cuts, self.receipts))

    def authority(self, *, receipts=None, cuts=None, points=None):
        # An independent fixture issuer fixes the actual committed archive,
        # chronological evidence cuts and canonical historical materials.
        return front.Authority(replay_fixture.authority(self.log, self.points if points is None else points,
                                                        self.receipts if receipts is None else receipts),
                               self.cuts if cuts is None else cuts)

    def audit(self, *, log=None, points=None, records=None, receipts=None, authority=None):
        return front.audit(log if log is not None else self.log, self.points if points is None else points,
                           self.records if records is None else records,
                           self.receipts if receipts is None else receipts,
                           authority=self.authority() if authority is None else authority)

    def damaged_record(self, index, field, new):
        return self.archived_record(index, self.records[index].incremental | {field: new})

    def archived_record(self, index, original):
        replacement = replace(self.records[index], incremental=original)
        records = self.records[:index] + (replacement,) + self.records[index+1:]
        cut = replace(self.cuts[index], incremental_sha256=front.incremental_fingerprint(original))
        cuts = self.cuts[:index] + (cut,) + self.cuts[index+1:]
        return records, self.authority(cuts=cuts)


class VerificationFrontierTests(unittest.TestCase):
    def assert_no_authority(self, result):
        self.assertFalse(result["authorizes_dispatch"])
        self.assertFalse(result["authorizes_release"])

    def test_logical_and_native_independent_chain_and_genuine_consumer(self):
        for native in (False, True):
            with self.subTest(native=native):
                chain = Chain(native=native)
                checkpoint = chain.log.checkpoint
                reopened = EventLog.loads(chain.log.dumps(), expected=checkpoint)
                with (patch.object(rule_inputs, "stage_full", wraps=rule_inputs.stage_full) as full,
                      patch.object(rule_inputs, "committed", wraps=rule_inputs.committed) as delta,
                      patch.object(VerificationQueue, "claim", side_effect=AssertionError("read only")),
                      patch.object(VerificationQueue, "finish", side_effect=AssertionError("no acceptance"))):
                    result = chain.audit(log=reopened)
                self.assertEqual((result["status"], result["frontier"]["sequence"],
                                  result["frontier"]["full_gate"]), ("VERIFIED", 3, "READY"))
                self.assertEqual(result["baseline"], {"sequence": 0, "revision": "1", "full_gate": "READY"})
                self.assertIsNone(result["first_stop"])
                self.assertEqual(delta.call_count, 3)
                self.assertEqual(sum(call.kwargs.get("incremental") is not None for call in full.call_args_list), 3)
                self.assertEqual(checkpoint, reopened.checkpoint)
                self.assert_no_authority(result)

    def test_missing_real_incremental_reconsider_is_not_hidden_by_last_ready(self):
        chain = Chain()
        known = chain.records[2].incremental
        row, = known["reconsider"]
        damaged, authority = chain.damaged_record(2, "reconsider", [])
        actual = rule_inputs.stage_full(damaged[2].original, chain.points[2].source.catalog,
                                        receipts=(chain.receipts[2].result,), incremental=damaged[2].incremental)
        self.assertEqual((actual["gate"], actual["drift"]), ("READY", []))  # the narrower legacy full-stage check
        result = chain.audit(records=damaged, authority=authority)
        stop = result["first_stop"]
        self.assertEqual((result["status"], result["frontier"]["sequence"], stop["sequence"], stop["state"]),
                         ("HOLD", 1, 2, "DIFFERENT"))
        self.assertIn(dict(reason="incremental_member_mismatch", object_id=row["object_id"],
                           check_id=row["check_id"], scope=row["scope"], field="reconsider"), stop["diagnostics"])
        self.assertEqual(stop["full_gate"], "READY")
        # Real full reconciliation also rejects an altered activation, even
        # with an independently recorded current PASS and unchanged tail.
        rows, permit = chain.damaged_record(2, "activations", [])
        actual = chain.audit(records=rows, authority=permit)
        self.assertTrue(any(r["reason"] == "missing_activation" and r["object_id"] == row["object_id"]
                            for r in actual["first_stop"]["diagnostics"]))
        self.assertEqual(actual["frontier"], result["frontier"])

    def test_native_omission_locates_only_proved_members_of_each_effect(self):
        chain = Chain(native=True)
        frozen_log = chain.log.dumps()
        cold = EventLog.loads(frozen_log, expected=chain.log.checkpoint)
        event = cold.events[1]
        target = "copper/route-a"
        unaffected = "copper/route-b"
        self.assertNotEqual(event.before.index()[target], event.after.index()[target])
        self.assertEqual(event.before.index()[unaffected], event.after.index()[unaffected])
        expected = chain.records[2].incremental
        for field in ("changed_ids", "observe_ids"):
            with self.subTest(field=field):
                self.assertIn(target, expected[field])
                self.assertNotIn(unaffected, expected[field])
                self.assertFalse(expected["full_recheck"])
                shortened = tuple(key for key in expected[field] if key != target)
                records, permit = chain.damaged_record(2, field, shortened)
                absence = chain.audit(log=cold, records=records, authority=permit)
                # Changes to arbitrary extra descriptors cannot add an
                # object location or hide the independently proved omission.
                for extra in (unaffected, "unconfirmed-label"):
                    records, permit = chain.damaged_record(2, field, shortened + (extra,))
                    self.assertEqual(chain.audit(log=cold, records=records, authority=permit), absence)
                stop = absence["first_stop"]
                self.assertEqual((absence["frontier"]["sequence"], stop["sequence"],
                                  stop["state"], stop["full_gate"]), (1, 2, "DIFFERENT", "READY"))
                self.assertEqual(stop["diagnostics"], (
                    dict(reason="incremental_effect_mismatch", field=field),
                    dict(reason="incremental_effect_object_missing", field=field, object_id=target)))
                self.assert_no_authority(absence)
        self.assertEqual(cold.dumps(), frozen_log)

    def test_added_reordered_and_unreadable_effects_do_not_invent_missing_objects(self):
        chain = Chain(native=True)
        field = "changed_ids"
        expected = chain.records[2].incremental[field]
        self.assertGreater(len(expected), 1)
        absent = expected[1:]
        for supplied in (expected + ("unconfirmed-label",), expected[::-1], None,
                         {"object_id": "unconfirmed-label"}, absent + (42,), absent + absent):
            with self.subTest(supplied=supplied):
                records, permit = chain.damaged_record(2, field, supplied)
                result = chain.audit(records=records, authority=permit)
                self.assertEqual(result["first_stop"]["state"], "DIFFERENT")
                self.assertEqual(result["first_stop"]["diagnostics"],
                                 (dict(reason="incremental_effect_mismatch", field=field),))

    def test_logical_retired_object_and_observe_only_dependency_are_distinct(self):
        chain = Chain(hard=False, logical_versions=(raw.design(), raw.design("2", value=55),
                      raw.design("3", thickness=6, remove=True), raw.design("4", thickness=6, remove=True,
                                                                            title="new")))
        event = chain.log.events[1]
        retired, observed = "package/test/load", "channel/link"
        self.assertIn(retired, event.before.index())
        self.assertNotIn(retired, event.after.index())
        self.assertEqual(event.after.index()[observed], event.before.index()[observed])
        self.assertEqual(event.after.index()[observed].depends_on, ("stackup",))
        expected = chain.records[2].incremental
        self.assertIn(retired, expected["changed_ids"])
        self.assertIn(observed, expected["observe_ids"])
        self.assertNotIn(observed, expected["changed_ids"])
        self.assertFalse(expected["full_recheck"])
        for field, target in (("changed_ids", retired), ("observe_ids", observed)):
            with self.subTest(field=field):
                records, permit = chain.damaged_record(2, field, tuple(key for key in expected[field] if key != target))
                result = chain.audit(records=records, authority=permit)
                self.assertEqual((result["frontier"]["sequence"], result["first_stop"]["state"]), (1, "DIFFERENT"))
                self.assertIn(dict(reason="incremental_effect_object_missing", field=field, object_id=target),
                              result["first_stop"]["diagnostics"])

    def test_object_location_requires_the_independent_history_and_original_pins(self):
        chain = Chain(native=True)
        field = "observe_ids"
        target = "copper/route-a"
        records, permit = chain.damaged_record(2, field, tuple(
            key for key in chain.records[2].incremental[field] if key != target))
        wrong = replace(permit, replay=replace(permit.replay, project_id="not-this-project"))
        wrong_observation = chain.audit(records=records, authority=chain.authority())
        self.assertEqual(wrong_observation["first_stop"]["reason"], "incremental_evidence_unverified")
        self.assertEqual(wrong_observation["first_stop"]["diagnostics"], ())
        with patch.object(rule_inputs, "project", side_effect=AssertionError("no project under denied history")):
            denied = front.audit(chain.log, chain.points, records, chain.receipts, authority=None)
            other = chain.audit(records=records, authority=wrong)
        for result in (denied, other):
            self.assertEqual((result["status"], result["frontier"], result["first_stop"]), ("UNKNOWN", None, None))
            self.assertNotIn(target, project.canonical(result))

    def test_actual_previous_commit_does_not_claim_current_object_omissions(self):
        chain = Chain(native=True, native_changes=((1, 5), (0, 6), (1, 4)))
        cold = EventLog.loads(chain.log.dumps(), expected=chain.log.checkpoint)
        old, current = (row.incremental for row in chain.records[1:3])
        target = "copper/route-a"
        self.assertIn(target, current["changed_ids"])
        self.assertNotIn(target, old["changed_ids"])
        self.assertNotEqual(old["event_id"], current["event_id"])
        self.assertNotEqual(old["snapshot_hash"], current["snapshot_hash"])
        receipts = chain.receipts + (replay_fixture.accepted(chain.points[2].source,
                    chain.target, 32, "independent-negative-on-actual-current", verdict="FAIL"),)
        records, permit = chain.archived_record(2, old)
        # The retained wrong file is real and its trusted digest matches. It
        # cannot go through current content reconciliation nevertheless.
        with patch.object(rule_inputs, "stage_full", wraps=rule_inputs.stage_full) as stage:
            out = chain.audit(log=cold, records=records, receipts=receipts, authority=chain.authority(
                receipts=receipts, cuts=permit.cuts))
        stop = out["first_stop"]
        self.assertEqual((out["frontier"]["sequence"], stop["sequence"], stop["state"], stop["reason"]),
                         (1, 2, "DIFFERENT", "incremental_binding_mismatch"))
        self.assertEqual(stop["diagnostics"], tuple(
            dict(reason="incremental_binding_mismatch", field=field)
            for field in ("revision", "snapshot_hash", "event_id")))
        self.assertEqual(sum(c.kwargs["incremental"] is not None for c in stage.call_args_list), 1)
        self.assertEqual({d["reason"] for d in stop["full_diagnostics"]}, {"receipt_fail", "ambiguous_receipt"})
        self.assertEqual({d["object_id"] for d in stop["full_diagnostics"]}, {target})
        self.assert_no_authority(out)

    def test_current_snapshot_and_rule_catalog_do_not_identify_a_different_event(self):
        chain = Chain()
        before, after = (row.original for row in chain.records[1:3])
        fork = EventLog(chain.records[0].original.snapshot())
        fork.append(chain.log.events[0])
        other, _ = record_commit(fork, before, after, kind="logic_committed",
                                 operation_id="alternative-operation-same-snapshot", cause_id="alternate cause",
                                 sequence=2, parent_event_id=fork.events[-1].event_id)
        actual = rule_inputs.committed(fork, other, before, after, chain.points[2].source.catalog)
        current = chain.records[2].incremental
        self.assertEqual({field for field in actual if actual[field] != current[field]}, {"event_id"})
        records, permit = chain.archived_record(2, actual)
        out = chain.audit(records=records, authority=permit)
        self.assertEqual(out["first_stop"]["diagnostics"], (
            dict(reason="incremental_binding_mismatch", field="event_id"),))
        self.assertEqual((out["frontier"]["sequence"], out["first_stop"]["full_gate"]), (1, "READY"))

    def test_real_other_domain_with_the_same_public_revision_is_not_comparable(self):
        logical, native = Chain(), Chain(native=True)
        other, current = (chain.records[2].incremental for chain in (logical, native))
        for field in ("project_id", "revision", "mode"):
            self.assertEqual(other[field], current[field])
        self.assertNotEqual(other["snapshot_hash"], current["snapshot_hash"])
        records, permit = native.archived_record(2, other)
        out = native.audit(records=records, authority=permit)
        self.assertEqual((out["frontier"]["sequence"], out["first_stop"]["full_gate"]), (1, "READY"))
        self.assertIn(dict(reason="incremental_binding_mismatch", field="snapshot_hash"),
                      out["first_stop"]["diagnostics"])
        self.assertTrue(all(d["reason"] == "incremental_binding_mismatch" and "object_id" not in d
                            for d in out["first_stop"]["diagnostics"]))
        self.assertNotIn("channel/link", project.canonical(out))

    def test_identity_fields_must_be_well_typed_and_match_before_locating(self):
        chain = Chain(native=True)
        current = chain.records[2].incremental
        examples = (("entry", "PRECHECK"), ("project_id", "outside_project"),
                    ("revision", "previous"), ("snapshot_hash", Chain().records[2].incremental["snapshot_hash"]),
                    ("event_id", "0"*64), ("catalog_hash", "f"*64), ("compiler_version", "other"),
                    ("mode", "another"), ("revision", 3), ("event_id", None), ("snapshot_hash", True),
                    ("entry", ""), ("project_id", ""))
        for field, value in examples:
            with self.subTest(field=field, value=value):
                currently_changed = current | {field: value, "changed_ids": [], "observe_ids": []}
                records, permit = chain.archived_record(2, currently_changed)
                out = chain.audit(records=records, authority=permit)
                is_conflict = isinstance(value, str) and bool(value)
                reason = "incremental_binding_mismatch" if is_conflict else "incremental_binding_unverified"
                stop = out["first_stop"]
                self.assertEqual((stop["reason"], stop["state"]), (reason, "DIFFERENT" if is_conflict else "UNKNOWN"))
                self.assertEqual(stop["diagnostics"], (dict(reason=reason, field=field),))
                self.assertEqual(stop["full_gate"], "READY")
                self.assertNotIn("outside_project", project.canonical(out))
        incomplete = {k: v for k, v in current.items() if k != "snapshot_hash"}
        records, permit = chain.archived_record(2, incomplete)
        stop = chain.audit(records=records, authority=permit)["first_stop"]
        self.assertEqual((stop["state"], stop["diagnostics"]), (
            "UNKNOWN", (dict(reason="incremental_binding_unverified", field="snapshot_hash"),)))

    def test_unreadable_missing_and_actual_failure_are_separate(self):
        chain = Chain()
        first_ok, second_ok = chain.records[:2]
        unseen = chain.audit(records=(first_ok, second_ok, chain.records[3]))
        self.assertEqual(unseen["first_stop"]["reason"], "observation_missing")
        self.assertEqual(unseen["frontier"]["sequence"], 1)
        missing = chain.audit(records=chain.records[:2] + (replace(chain.records[2], incremental=None),) +
                              chain.records[3:])
        self.assertEqual((missing["first_stop"]["reason"], missing["first_stop"]["full_gate"]),
                         ("incremental_evidence_missing", "READY"))
        wrong_bytes = chain.audit(records=chain.records[:2] + (replace(
            chain.records[2], original=raw.design("3", value=97)),) + chain.records[3:])
        self.assertEqual(wrong_bytes["first_stop"]["reason"], "stage_evidence_unverified")
        malformed, permit = chain.damaged_record(2, "activations", False)
        unreadable = chain.audit(records=malformed, authority=permit)
        self.assertEqual(unreadable["first_stop"]["reason"], "incremental_evidence_unverified")
        fail = replay_fixture.accepted(chain.points[2].source, chain.target, 31, "receipt-physical-fail",
                                       verdict="FAIL")
        history = chain.receipts[:2] + (fail,) + chain.receipts[3:]
        failed = chain.audit(receipts=history, authority=chain.authority(receipts=history))
        self.assertEqual(failed["first_stop"]["state"], "BLOCKED")
        self.assertIn("receipt_fail", {gap["reason"] for gap in failed["first_stop"]["full_diagnostics"]})
        self.assertIn("channel/link", {gap["object_id"] for gap in failed["first_stop"]["full_diagnostics"]})

    def test_ambiguous_current_evidence_does_not_erase_independently_confirmed_failure(self):
        chain = Chain()
        negative = replay_fixture.accepted(chain.points[2].source, chain.target, 32,
                                           "actual-second-valid-receipt", verdict="FAIL")
        history = chain.receipts[:3] + (negative,) + chain.receipts[3:]
        result = chain.audit(receipts=history, authority=chain.authority(receipts=history))
        self.assertEqual((result["frontier"]["sequence"], result["first_stop"]["state"]), (1, "BLOCKED"))
        self.assertEqual({gap["reason"] for gap in result["first_stop"]["full_diagnostics"]},
                         {"receipt_fail", "ambiguous_receipt"})
        # Combine the independent negative receipt and the actual archived
        # omission at the same cut: neither diagnostic supplants the other.
        target = "part/test/load"
        field = "changed_ids"
        ids = chain.records[2].incremental[field]
        self.assertIn(target, ids)
        records, permit = chain.damaged_record(2, field, tuple(key for key in ids if key != target))
        combined = chain.audit(records=records, receipts=history, authority=chain.authority(
            receipts=history, cuts=permit.cuts))
        stop = combined["first_stop"]
        self.assertEqual((combined["frontier"]["sequence"], stop["state"]), (1, "DIFFERENT"))
        self.assertIn(dict(reason="incremental_effect_object_missing", field=field, object_id=target),
                      stop["diagnostics"])
        self.assertEqual(stop["full_diagnostics"], result["first_stop"]["full_diagnostics"])

    def test_late_acceptance_or_expired_evidence_cannot_backfill_checked_cut(self):
        chain = Chain()
        old = chain.receipts[2]
        late = replace(old, accepted_at=34)  # after this cut, before next actual committed context
        expired = replace(old, expires_at=33)  # ends at this cut, not after it
        alien = replace(old, activation=replace(old.activation, generation=old.activation.generation+1))
        for receipt in (late, expired, alien):
            with self.subTest(receipt=receipt):
                history = chain.receipts[:2] + (receipt,) + chain.receipts[3:]
                out = chain.audit(receipts=history, authority=chain.authority(receipts=history))
                self.assertEqual(out["frontier"]["sequence"], 1)
                self.assertEqual((out["first_stop"]["sequence"], out["first_stop"]["state"]), (2, "UNKNOWN"))
                self.assertEqual(out["first_stop"]["full_diagnostics"][0]["reason"], "missing_receipt")
        tail = rule_inputs.stage_full(chain.records[-1].original, chain.points[-1].source.catalog,
                                      receipts=(chain.receipts[-1].result,), incremental=chain.records[-1].incremental)
        self.assertEqual(tail["gate"], "READY")

    def test_same_tip_different_middles_untrusted_scope_and_actual_event_gap(self):
        original, forked = Chain(), Chain(mid=60)
        self.assertEqual(original.log.head("logical"), forked.log.head("logical"))
        self.assertNotEqual(original.log.checkpoint, forked.log.checkpoint)
        foreign = original.audit(log=forked.log)
        self.assertEqual((foreign["status"], foreign["reason"], foreign["frontier"]),
                         ("UNKNOWN", "history_unverified", None))
        gap = EventLog(original.records[0].original.snapshot())
        gap.append(original.log.events[0])
        with self.assertRaises(ValueError):
            gap.append(original.log.events[-1])
        incomplete = original.audit(log=gap)
        self.assertEqual(incomplete, foreign)
        mixed = EventLog(original.records[0].original.snapshot(), raw.native_root()[1].snapshot())
        for e in original.log.events:
            mixed.append(e)
        mixed_auth = replace(original.authority(), replay=replace(original.authority().replay,
                                                                  checkpoint=mixed.checkpoint))
        with patch.object(rule_inputs, "project", side_effect=AssertionError("do not read a broader scope")):
            self.assertEqual(original.audit(log=mixed, authority=mixed_auth), foreign)
            denied = front.audit(original.log, original.points, original.records, original.receipts, authority=None)
        self.assertEqual((denied["reason"], denied["first_stop"]), ("scope_unverified", None))
        self.assertNotIn(original.log.head("logical").fingerprint, project.canonical(foreign))

    def test_no_hard_checks_is_explicit_and_does_not_award_release(self):
        chain = Chain(hard=False)
        out = chain.audit()
        self.assertEqual((out["status"], out["frontier"]["full_gate"]), ("VERIFIED", "NOT_REQUESTED"))
        self.assert_no_authority(out)

    def test_untrusted_scope_labels_never_become_verified_object_locations(self):
        chain = Chain()
        extra = chain.records[2].incremental["reconsider"] + [
            {"scope": "uncertified-scope", "object_id": "outside-control-private-name"}]
        records, origin = chain.damaged_record(2, "reconsider", extra)
        out = chain.audit(records=records, authority=origin)
        self.assertNotIn("outside-control-private-name", repr(out))
        self.assertNotIn("uncertified-scope", repr(out))
        self.assertEqual(out["first_stop"]["state"], "DIFFERENT")


if __name__ == "__main__":
    unittest.main()
