"""T04/Y07 projection through the real compiler and receipt gate, public synthetic facts."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import exception_delta as delta, rules
from forgepcb.events import Fact
from test_rules import grant, receipt, rule, view


def frame(v=None, *, catalog=None, originals=None, receipts=(), revoked=()):
    return delta.Frame(v or view(), (rule(),) if catalog is None else catalog,
                       (grant(),) if originals is None else originals, receipts, revoked)


def authority(before, after, *grants):
    facts = before.view.facts
    return delta.Authority(facts.project_id, facts.snapshot_kind, before.fingerprint, after.fingerprint,
                           grants or ("waiver",))


def review(before, after):
    result = delta.compare(before, after, authority=authority(before, after))
    assert result["status"] == "REVIEWED"
    return result["rows"][0]


def stage(data):
    return rules.stage_full(data.view, data.catalog, exceptions=data.exceptions, receipts=data.receipts)


def checks(row, field):
    return {r["fragment_id"]: r for r in row[field]}


def alter_pieces(v, *pieces):
    subject, = v.subjects
    return replace(v, subjects=(replace(subject, fragments=pieces),))


class ExceptionDeltaTests(TestCase):
    def test_attested_narrow_exception_is_not_a_pass_for_any_obligation(self):
        before = frame()
        ready = stage(before)
        by_fragment = {r["fragment_id"]: r for r in ready["activations"]}
        self.assertEqual(by_fragment["a"]["interval"]["lower"], 90)
        self.assertEqual(by_fragment["b"]["interval"]["lower"], 100)
        self.assertEqual(ready["gate"], "BLOCKED")
        after = replace(before, receipts=(receipt(by_fragment["a"]),))
        original = before.fingerprint, after.fingerprint
        auth = authority(before, after)
        with (patch.object(rules, "stage_full", wraps=rules.stage_full) as compile_full,
              patch.object(rules, "committed", side_effect=AssertionError("not a commit"))):
            result = delta.compare(before, after, authority=auth)
        self.assertEqual(compile_full.call_count, 2)
        self.assertEqual((before.fingerprint, after.fingerprint), original)
        row, = result["rows"]
        self.assertEqual(row["after"], {"state": "APPLIES", "reason": "exact_compiled_application",
                                        "observed_length_nm": 30})
        self.assertEqual(row["original_sha256"], delta.original_digest(grant()))
        self.assertEqual(row["original_source"], "approved:1")
        current = checks(row, "current_obligations")
        self.assertTrue(current["a"]["old_exception_applies"])
        self.assertIsNone(current["a"]["coverage_gap"])
        self.assertFalse(current["b"]["old_exception_applies"])
        self.assertEqual(current["b"]["coverage_gap"], "missing_receipt")
        self.assertEqual(current["b"]["location_relation"], "outside_original")
        self.assertEqual([d["after"]["fragment_id"] for d in row["affected_obligations"]], ["a"])
        self.assertEqual(stage(after)["gate"], "BLOCKED")
        self.assertNotIn("intersections", json.dumps(result))

    def test_strict_revision_expiry_keeps_default_rule_and_stale_receipt(self):
        before = frame()
        held = {r["fragment_id"]: r for r in stage(before)["activations"]}
        newer = replace(before.view, facts=replace(before.view.facts, revision="r2"))
        after = frame(newer, receipts=(receipt(held["a"]),))
        raw = stage(after)
        self.assertEqual(raw["exceptions"][0]["reason"], "stale_or_outside_mode")
        self.assertEqual([r["interval"]["lower"] for r in raw["activations"]], [100, 100])
        shown = review(before, after)
        self.assertEqual(shown["after"], {"state": "EXPIRED", "reason": "snapshot_revision_changed"})
        current = checks(shown, "current_obligations")
        self.assertFalse(current["a"]["old_exception_applies"])
        self.assertEqual(current["a"]["coverage_gap"], "stale_receipt")
        self.assertNotEqual(current["a"]["expected_input_sha256"], held["a"]["input_hash"])
        self.assertEqual(raw["gate"], "BLOCKED")

    def test_rule_version_replacement_does_not_hide_invalid_authoritative_catalog(self):
        before = frame()
        current = replace(rule(), version="2", interval=rules.Interval(105, None))
        invalid = frame(catalog=(current,))
        with self.assertRaises(ValueError):
            stage(invalid)
        report = review(before, invalid)
        self.assertEqual(report["after"], {"state": "OUT_OF_SCOPE", "reason": "rule_version_changed"})
        self.assertIsNone(report["current_obligations"])
        self.assertIsNone(report["affected_obligations"])
        old_pass = receipt(stage(before)["activations"][0])
        normal = frame(catalog=(current,), originals=(), receipts=(old_pass,))
        report = review(before, normal)
        self.assertEqual(report["after"]["reason"], "rule_version_changed")
        obligation = checks(report, "current_obligations")["a"]
        self.assertEqual((obligation["version"], obligation["coverage_gap"]), ("2", "stale_receipt"))
        self.assertFalse(obligation["old_exception_applies"])
        self.assertEqual(stage(normal)["gate"], "BLOCKED")

    def test_region_split_and_known_limit_are_taken_from_the_compiler(self):
        before = frame()
        narrowed = alter_pieces(before.view, rules.Fragment("inner-first", "inner", "top", 12),
                                rules.Fragment("inner-second", "inner", "top", 18),
                                rules.Fragment("outer", "boundary", "top", 70))
        after = frame(narrowed)
        self.assertEqual(stage(after)["exceptions"][0]["length_nm"], 30)
        row = review(before, after)
        self.assertEqual(row["after"]["state"], "APPLIES")
        active = checks(row, "current_obligations")
        self.assertEqual({x for x, r in active.items() if r["old_exception_applies"]},
                         {"inner-first", "inner-second"})
        self.assertEqual({((e["before"] or e["after"])["fragment_id"]) for e in row["affected_obligations"]},
                         {"a", "inner-first", "inner-second"})
        moved = alter_pieces(before.view, rules.Fragment("inner-first", "inner", "top", 12),
                              rules.Fragment("inner-second", "inner", "top", 19),
                              rules.Fragment("outer", "boundary", "top", 69))
        oversized = frame(moved)
        row = review(before, oversized)
        self.assertEqual(row["after"], {"state": "OUT_OF_SCOPE", "reason": "exception_length_exceeded",
                                        "observed_length_nm": 31})
        self.assertFalse(any(x["old_exception_applies"] for x in row["current_obligations"]))
        self.assertEqual(stage(oversized)["gate"], "BLOCKED")

    def test_region_unknown_or_unobserved_collection_is_not_known_absence(self):
        before = frame(catalog=(rule(selector=rules.Selector(objects=("trace",))),))
        v = before.view
        verified_disjoint = alter_pieces(v, rules.Fragment("a", "outside", "top", 30),
                                         rules.Fragment("b", "boundary", "top", 70))
        missing_region = alter_pieces(v, rules.Fragment("a", None, "top", 30),
                                      rules.Fragment("b", "boundary", "top", 70))
        lost_coverage = replace(v, subjects=(), missing_collections=("opaque-collection",))
        positive_loss = replace(v, subjects=())
        for changed, state, reason in (
                (verified_disjoint, "OUT_OF_SCOPE", "outside_rule_scope"),
                (missing_region, "UNKNOWN", "exception_coverage_unknown"),
                (lost_coverage, "UNKNOWN", "object_coverage_unknown"),
                (positive_loss, "OUT_OF_SCOPE", "outside_rule_scope")):
            with self.subTest(view=changed):
                after = replace(before, view=changed)
                actual = stage(after)
                result = review(before, after)
                self.assertEqual((result["after"]["state"], result["after"]["reason"]), (state, reason))
                self.assertNotEqual(actual["gate"], "READY")
                self.assertNotIn("opaque-collection", json.dumps(result))
        weak = alter_pieces(v, rules.Fragment("a", "inner", "top", 30),
                            rules.Fragment("b", "boundary", "top", None))
        report = review(before, replace(before, view=weak))
        self.assertEqual(report["after"]["reason"], "exception_coverage_unknown")
        self.assertEqual(checks(report, "current_obligations")["a"]["coverage_gap"], "waiting_for_inputs")

    def test_unlocated_collection_gap_does_not_present_empty_obligations_as_known(self):
        before = frame()
        missing = replace(before.view, subjects=(), missing_collections=("opaque-collection",))
        after = replace(before, view=missing)
        raw = stage(after)
        unresolved, = raw["activations"]
        self.assertIsNone(unresolved["object_id"])
        self.assertEqual(unresolved["applicability"], "UNDETERMINED")
        row = review(before, after)
        self.assertEqual(row["after"]["reason"], "object_coverage_unknown")
        self.assertIsNone(row["current_obligations"])
        self.assertIsNone(row["affected_obligations"])
        self.assertNotIn(unresolved["scope"], json.dumps(row))
        # With complete collections, the identical absence is instead evidenced.
        known = replace(after, view=replace(missing, missing_collections=()))
        known_row = review(before, known)
        self.assertEqual(known_row["after"]["state"], "OUT_OF_SCOPE")
        self.assertEqual(known_row["current_obligations"], ())

    def test_same_display_and_pin_evidence_cannot_move_old_exception_to_another_id(self):
        first = view()
        a, = first.subjects
        b = replace(a, object_id="different-stable-id")
        same_display = (Fact(a.object_id, "shared-display-name", ()),
                        Fact(b.object_id, "shared-display-name", ()))
        snapshot = replace(first.facts, facts=same_display)
        before = frame(replace(first, facts=snapshot))
        after = replace(before, view=replace(before.view, subjects=(b,)))
        raw = stage(after)
        self.assertEqual({r["object_id"] for r in raw["activations"]}, {b.object_id})
        self.assertTrue(all(not r["exceptions"] for r in raw["activations"]))
        self.assertEqual(raw["exceptions"][0]["reason"], "outside_rule_scope")
        report = review(before, after)
        self.assertEqual(report["after"]["state"], "OUT_OF_SCOPE")
        self.assertEqual(report["current_obligations"], ())
        self.assertNotIn("different-stable-id", json.dumps(report))
        self.assertNotIn("shared-display-name", json.dumps(report))

    def test_other_matching_objects_do_not_prove_coverage_of_the_authorized_object(self):
        saved = view()
        a, = saved.subjects
        a = replace(a, net="same-net")
        b = replace(a, object_id="unapproved-stable-object")
        snapshot = replace(saved.facts, facts=tuple(Fact(s.object_id, "common display", ()) for s in (a, b)))
        before = frame(replace(saved, facts=snapshot, subjects=(a, b)))
        known = replace(before, view=replace(before.view, subjects=(b,)))
        unknown = replace(known, view=replace(known.view, missing_collections=("unknown native routes",)))
        actual = stage(unknown)
        self.assertEqual({r["object_id"] for r in actual["activations"]}, {b.object_id})
        self.assertEqual(actual["exceptions"][0]["reason"], "outside_rule_scope")

        result = review(before, unknown)
        self.assertEqual(result["after"], {"state": "UNKNOWN", "reason": "object_coverage_unknown"})
        self.assertEqual(checks(result, "before_obligations")["a"]["coverage_gap"], "missing_receipt")
        self.assertIsNone(result["current_obligations"])
        self.assertIsNone(result["affected_obligations"])
        self.assertNotIn(b.object_id, json.dumps(result))
        self.assertNotIn("unknown native routes", json.dumps(result))
        # B's real receipts and even the compiler switching back to a generic
        # gap cannot change what is safe to tell the caller about A.
        b_passes = tuple(receipt(r) for r in actual["activations"])
        self.assertEqual(review(before, replace(unknown, receipts=b_passes)), result)
        self.assertEqual(review(before, replace(unknown, view=replace(unknown.view, subjects=()))), result)

        absent = review(before, known)
        self.assertEqual(absent["after"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
        self.assertEqual(absent["current_obligations"], ())
        removed, = absent["affected_obligations"]
        self.assertEqual(removed["before"]["object_id"], a.object_id)
        self.assertIsNone(removed["after"])
        reverse = review(unknown, before)
        self.assertIsNone(reverse["before_obligations"])
        self.assertIsNone(reverse["affected_obligations"])
        self.assertEqual(checks(reverse, "current_obligations")["a"]["coverage_gap"], "missing_receipt")

        # Revocation can be independently known while A's requirements stay
        # unknown, even though a correctly scoped receipt makes this actual
        # (incomplete) compiler stage READY for the observed match only.
        marker = delta.Revocation(delta.original_digest(grant()), "public fixture: exact withdrawal")
        revoked = replace(unknown, exceptions=(), receipts=b_passes, revocations=(marker,))
        self.assertEqual(stage(revoked)["gate"], "READY")
        withdrawn = review(before, revoked)
        self.assertEqual(withdrawn["after"]["state"], "WITHDRAWN")
        self.assertIsNone(withdrawn["current_obligations"])
        self.assertIsNone(withdrawn["affected_obligations"])

    def test_presence_is_not_authority_and_explicit_revocation_binds_original_bytes(self):
        before = frame()
        exact = delta.original_digest(grant())
        absent = replace(before, exceptions=())
        self.assertEqual(review(before, absent)["after"], {"state": "UNKNOWN", "reason": "original_not_observed"})
        substituted = replace(grant(), source="other-original", max_length_nm=35)
        replaced = replace(before, exceptions=(substituted,))
        self.assertEqual(stage(replaced)["exceptions"][0]["reason"], None)
        report = review(before, replaced)
        self.assertEqual(report["after"]["reason"], "different_original_with_same_id")
        self.assertFalse(checks(report, "current_obligations")["a"]["old_exception_applies"])
        wrong = delta.Revocation(delta.original_digest(substituted), "some-other-proof")
        exact_record = delta.Revocation(exact, "withdrawal-register:decision-8")
        self.assertEqual(review(before, replace(absent, revocations=(wrong,)))["after"]["state"], "UNKNOWN")
        withdrawn = replace(absent, revocations=(exact_record,))
        self.assertEqual(review(before, withdrawn)["after"],
                         {"state": "WITHDRAWN", "reason": "explicit_revocation",
                          "source": exact_record.source, "catalog_conflict": False})
        conflicting = replace(before, revocations=(exact_record,))
        report = review(before, conflicting)
        self.assertTrue(report["after"]["catalog_conflict"])
        self.assertTrue(checks(report, "current_obligations")["a"]["compiler_lists_grant_id"])
        self.assertFalse(checks(report, "current_obligations")["a"]["old_exception_applies"])
        self.assertEqual(stage(conflicting)["exceptions"][0]["reason"], None)  # no mutation of gate inputs

    def test_overlapping_exceptions_cannot_claim_effective_narrow_application(self):
        before = frame()
        after = replace(before, exceptions=(grant(), grant("other", source="unapproved-other-source")))
        actual = stage(after)
        self.assertEqual(actual["issues"][0]["reason"], "overlapping_exceptions")
        result = review(before, after)
        self.assertEqual(result["after"]["reason"], "overlapping_exceptions")
        self.assertFalse(checks(result, "current_obligations")["a"]["old_exception_applies"])
        self.assertEqual(checks(result, "current_obligations")["a"]["coverage_gap"], "waiting_for_inputs")
        self.assertNotIn("unapproved-other-source", json.dumps(result))
        self.assertEqual(actual["gate"], "BLOCKED")

    def test_mode_change_and_rule_identity_drift_without_version(self):
        original = rule(modes=("boot", "sleep"))
        before = frame(catalog=(original,))
        after = replace(before, view=replace(before.view, mode="sleep"))
        self.assertEqual(review(before, after)["after"]["reason"], "outside_mode_or_domain")
        self.assertEqual(stage(after)["exceptions"][0]["reason"], "stale_or_outside_mode")
        altered = replace(before, catalog=(replace(original, source="different-rule-same-version"),))
        self.assertEqual(stage(altered)["exceptions"][0]["reason"], None)
        shown = review(before, altered)
        self.assertEqual(shown["after"], {"state": "UNKNOWN", "reason": "rule_changed_without_new_version"})
        self.assertFalse(checks(shown, "current_obligations")["a"]["old_exception_applies"])

    def test_trusted_frame_binding_and_scope_narrowing_before_compilation(self):
        a = frame()
        policy = authority(a, a)
        substituted = replace(a, exceptions=(replace(grant(), source="do-not-echo-input"),))
        mixed_facts = replace(a.view.facts, facts=(Fact("trace", "different native facts", ()),))
        underneath = replace(a, view=replace(a.view, facts=mixed_facts))
        with patch.object(rules, "stage_full", side_effect=AssertionError("no mixed compilation")):
            got = delta.compare(a, substituted, authority=policy)
            self.assertEqual(got, {"status": "UNKNOWN", "reason": "frame_binding_mismatch", "rows": ()})
            got = delta.compare(a, underneath, authority=authority(a, underneath))
            self.assertEqual(got, {"status": "UNKNOWN", "reason": "snapshot_boundary_mismatch", "rows": ()})
        comparison = delta.compare(a, a, authority=replace(policy, grant_ids=("not-provided",)))
        self.assertEqual(comparison["rows"], ({"grant_id": "not-provided",
                                              "state": "UNKNOWN", "reason": "old_original_not_verified"},))
        self.assertNotIn(grant().source, json.dumps(comparison))
