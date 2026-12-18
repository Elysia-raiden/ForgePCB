"""T04/Y07 projection through the real compiler and receipt gate, public synthetic facts."""
from dataclasses import replace
from itertools import product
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
        self.assertIsNone(report["current_obligations"])
        self.assertIsNone(report["affected_obligations"])
        observed = checks(report, "observed_current_obligations")
        self.assertEqual(observed["a"]["coverage_gap"], "waiting_for_inputs")

    def test_retained_inner_match_is_not_evidence_of_complete_segmentation(self):
        initial = frame()
        trace, = initial.view.subjects
        inner, boundary = trace.fragments
        kept = replace(inner, length_nm=12)
        absent = replace(inner, fragment_id="second-inner-slice", length_nm=18)
        before = replace(initial, view=alter_pieces(initial.view, kept, absent, boundary))
        self.assertEqual(review(before, before)["after"]["observed_length_nm"], 30)

        # Complete evidence: only the outside length differs from the partial
        # observation below. It accounts for the whole, so one removal is real.
        accounted = replace(boundary, length_nm=trace.length_nm - kept.length_nm)
        complete = replace(before, view=alter_pieces(before.view, kept, accounted))
        row = review(before, complete)
        self.assertEqual(row["after"], {"state": "APPLIES", "reason": "exact_compiled_application",
                                        "observed_length_nm": kept.length_nm})
        self.assertEqual(set(checks(row, "current_obligations")), {kept.fragment_id, boundary.fragment_id})
        self.assertNotIn("observed_current_obligations", row)
        removed, = [d for d in row["affected_obligations"] if d["after"] is None]
        self.assertEqual(removed["before"]["fragment_id"], absent.fragment_id)

        for total, missing in ((trace.length_nm, "segment_length_mismatch"),
                               (None, "segment_coverage_unknown")):
            for markers in ((), ("unread other collection",)):
                with self.subTest(total=total, missing_collections=markers):
                    partial_trace = replace(trace, length_nm=total, fragments=(kept, boundary))
                    partial_view = replace(before.view, subjects=(partial_trace,), missing_collections=markers)
                    partial = replace(before, view=partial_view)
                    actual = stage(partial)
                    self.assertEqual(actual["gate"], "BLOCKED")
                    self.assertEqual(actual["exceptions"][0]["reason"], "exception_coverage_unknown")
                    raw = {r["fragment_id"]: r for r in actual["activations"]}
                    self.assertEqual(set(raw), {kept.fragment_id, boundary.fragment_id})
                    for compiled in raw.values():
                        self.assertEqual((compiled["applicability"], compiled["execution"], compiled["missing"]),
                                         ("APPLICABLE", "WAITING", [missing]))

                    proof = delta.Revocation(delta.original_digest(grant()), "independent withdrawal")
                    withdrawn = replace(partial, revocations=(proof,), exceptions=())
                    expired = replace(partial, view=replace(partial_view,
                                                          facts=replace(partial_view.facts, revision="later")))
                    for candidate, state in ((partial, "UNKNOWN"), (withdrawn, "WITHDRAWN"), (expired, "EXPIRED")):
                        row = review(before, candidate)
                        self.assertEqual(row["after"]["state"], state)
                        self.assertIsNone(row["current_obligations"])
                        self.assertIsNone(row["affected_obligations"])
                        observed = checks(row, "observed_current_obligations")
                        self.assertEqual(set(observed), set(raw))
                        self.assertEqual(observed[kept.fragment_id]["location_relation"], "original_region_layer")
                        for key, ob in observed.items():
                            self.assertEqual((ob["scope"], ob["object_id"]), (raw[key]["scope"], trace.object_id))
                            self.assertEqual(ob["coverage_gap"], "waiting_for_inputs")
                            self.assertFalse(ob["old_exception_applies"])
                        self.assertNotIn("unread other collection", json.dumps(row))

                    reverse = review(partial, complete)
                    self.assertIsNone(reverse["before_obligations"])
                    self.assertIsNone(reverse["affected_obligations"])
                    self.assertEqual(set(checks(reverse, "observed_before_obligations")), set(raw))
                    self.assertEqual(reverse["after"]["state"], "APPLIES")

    def test_partial_region_preserves_the_same_objects_unenumerated_obligation(self):
        before = frame(catalog=(rule(selector=rules.Selector(objects=("trace",), regions=("inner",))),))
        old = stage(before)
        self.assertIsNone(old["exceptions"][0]["reason"])
        self.assertEqual(review(before, before)["after"]["state"], "APPLIES")

        # The trace remains present, but the native input cannot enumerate its inner slice.
        subject, = before.view.subjects
        inner, boundary = subject.fragments
        incomplete = replace(alter_pieces(before.view, boundary),
                             missing_collections=("opaque regional observation",))
        after = replace(before, view=incomplete, receipts=(receipt(old["activations"][0]),))
        raw = stage(after)
        waiting, = raw["activations"]
        self.assertEqual((waiting["rule_id"], waiting["object_id"], waiting["fragment_id"],
                          waiting["applicability"], waiting["execution"]),
                         ("fab", "trace", None, "UNDETERMINED", "WAITING"))
        self.assertEqual(raw["exceptions"][0]["reason"], "outside_rule_scope")
        self.assertEqual(raw["gate"], "BLOCKED")
        result = review(before, after)
        self.assertEqual(result["after"], {"state": "UNKNOWN", "reason": "region_coverage_unknown"})
        self.assertIsNone(result["current_obligations"])
        self.assertIsNone(result["affected_obligations"])
        self.assertNotIn("opaque regional observation", json.dumps(result))

        # No observation gap and the full length can be accounted for outside the old scope.
        complete = replace(alter_pieces(before.view, replace(boundary, length_nm=subject.length_nm)),
                           missing_collections=())
        result = review(before, replace(after, view=complete, receipts=()))
        self.assertEqual(result["after"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
        self.assertEqual(result["current_obligations"], ())
        removed, = result["affected_obligations"]
        self.assertEqual(removed["before"]["fragment_id"], inner.fragment_id)
        self.assertIsNone(removed["after"])

        # Independent withdrawal/expiry establishes the grant status, not vanished obligations.
        marker = delta.Revocation(delta.original_digest(grant()), "exact withdrawal proof")
        revoked = replace(after, exceptions=(), revocations=(marker,))
        expired = replace(after, view=replace(incomplete, facts=replace(incomplete.facts, revision="r2")))
        for candidate, state in ((revoked, "WITHDRAWN"), (expired, "EXPIRED")):
            with self.subTest(state=state):
                result = review(before, candidate)
                self.assertEqual(result["after"]["state"], state)
                self.assertIsNone(result["current_obligations"])
                self.assertIsNone(result["affected_obligations"])
                self.assertEqual(stage(candidate)["gate"], "BLOCKED")

    def test_matching_siblings_do_not_fill_a_scoped_gap_or_create_one_elsewhere(self):
        v = view()
        trace, = v.subjects
        other = replace(trace, object_id="unapproved-peer")
        other_fact = Fact(other.object_id, "unapproved", ())
        v = replace(v, facts=replace(v.facts, facts=(*v.facts.facts, other_fact)), subjects=(trace, other))
        inner, boundary = trace.fragments
        before = frame(v)
        partial = replace(trace, fragments=(boundary,))

        def changed(subject):
            return replace(before, view=replace(v, subjects=(subject, other),
                                                missing_collections=("native collection not read",)))

        partial_frame = changed(partial)
        raw = stage(partial_frame)
        picked, = [r for r in raw["activations"] if r["object_id"] == trace.object_id]
        self.assertEqual((picked["fragment_id"], picked["applicability"], picked["execution"]),
                         (boundary.fragment_id, "APPLICABLE", "WAITING"))
        self.assertIn("segment_length_mismatch", picked["missing"])
        self.assertIn(other.object_id, {r["object_id"] for r in raw["activations"]})
        self.assertEqual(raw["gate"], "BLOCKED")
        result = review(before, partial_frame)
        self.assertEqual(result["after"], {"state": "UNKNOWN", "reason": "region_coverage_unknown"})
        self.assertIsNone(result["current_obligations"])
        self.assertIsNone(result["affected_obligations"])
        self.assertNotIn(other.object_id, json.dumps(result))

        # Same overall missing collection, but this object's accounted-for length is all
        # in the known-beyond-boundary fragment. Unknowns on another rule/object don't apply.
        fully_outside = replace(trace, fragments=(replace(boundary, length_nm=trace.length_nm),))
        known_frame = changed(fully_outside)
        other_rule = rule("other-rule", selector=rules.Selector(objects=(other.object_id,), regions=("unobserved",)))
        stable_before = replace(before, catalog=(*before.catalog, other_rule))
        known_frame = replace(known_frame, catalog=stable_before.catalog)
        full = stage(known_frame)
        self.assertTrue(any(r["rule_id"] == "other-rule" and r["applicability"] == "UNDETERMINED"
                            for r in full["activations"]))
        result = review(stable_before, known_frame)
        self.assertEqual(result["after"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
        current = checks(result, "current_obligations")
        self.assertEqual(set(current), {boundary.fragment_id})
        self.assertEqual(current[boundary.fragment_id]["location_relation"], "outside_original")
        self.assertNotIn(other.object_id, json.dumps(result))
        self.assertEqual(full["gate"], "BLOCKED")
        # A complete observation of the old scope still applies with the same unrelated gap.
        self.assertEqual(review(before, changed(trace))["after"]["state"], "APPLIES")

    def test_peer_match_cannot_hide_a_proven_measurement_gap_without_an_object_row(self):
        v = view()
        trace, = v.subjects
        peer = replace(trace, object_id="outside-authorized-object")
        v = replace(v, subjects=(trace, peer),
                    facts=replace(v.facts, facts=(*v.facts.facts, Fact(peer.object_id, "peer", ()))))
        targeted = rule(selector=rules.Selector(roles=("signal",), regions=("inner",)))
        before = frame(v, catalog=(targeted,))
        inner, boundary = trace.fragments
        partial = replace(trace, fragments=(boundary,))
        after = replace(before, view=replace(v, subjects=(partial, peer),
                                             missing_collections=("native collection not read",)))
        for total, markers in ((trace.length_nm, after.view.missing_collections),
                               (trace.length_nm, ()), (None, ())):
            with self.subTest(total=total, missing_collections=markers):
                truncated = replace(partial, length_nm=total)
                v = replace(after.view, subjects=(truncated, peer), missing_collections=markers)
                candidate = replace(after, view=v)
                raw = stage(candidate)
                self.assertEqual({r["object_id"] for r in raw["activations"]}, {peer.object_id})
                self.assertEqual(raw["exceptions"][0]["reason"], "outside_rule_scope")
                self.assertEqual(raw["gate"], "BLOCKED")
                row = review(before, candidate)
                self.assertEqual(row["after"], {"state": "UNKNOWN", "reason": "region_coverage_unknown"})
                self.assertIsNone(row["current_obligations"])
                self.assertIsNone(row["affected_obligations"])
                self.assertNotIn(peer.object_id, json.dumps(row))

                # Only one current qualifier changes: this known role no longer
                # matches, so recovering the missing region could not make it apply.
                disqualified = replace(candidate, view=replace(v, subjects=(replace(truncated, role="mechanical"), peer)))
                row = review(before, disqualified)
                self.assertEqual(row["after"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
                self.assertEqual(row["current_obligations"], ())
                old_scope, = row["affected_obligations"]
                self.assertEqual(old_scope["before"]["fragment_id"], inner.fragment_id)

    def test_peer_match_does_not_turn_unobserved_old_region_into_a_new_obligation(self):
        base_view = view()
        trace, = base_view.subjects
        inner, boundary = trace.fragments
        peer = replace(trace, object_id="private-peer")
        base_view = replace(base_view, subjects=(trace, peer),
                            facts=replace(base_view.facts, facts=(*base_view.facts.facts,
                                                                 Fact(peer.object_id, "separate peer", ()))))
        same_rule = rule(selector=rules.Selector(roles=("signal",), regions=("inner",)))
        observed = frame(base_view, catalog=(same_rule,))

        def project(subject, *, missing=()):
            return replace(observed, view=replace(base_view, subjects=(subject, peer),
                                                  missing_collections=missing))

        for total in (trace.length_nm, None):
            for missing in ((), ("unmapped native collection",)):
                with self.subTest(total=total, missing_collections=missing):
                    partial = project(replace(trace, fragments=(boundary,), length_nm=total), missing=missing)
                    raw = stage(partial)
                    self.assertEqual({row["object_id"] for row in raw["activations"]}, {peer.object_id})
                    self.assertEqual(raw["exceptions"][0]["reason"], "outside_rule_scope")
                    self.assertEqual(raw["gate"], "BLOCKED")
                    gained = review(partial, observed)
                    self.assertEqual(gained["before"], {"state": "UNKNOWN", "reason": "region_coverage_unknown"})
                    self.assertEqual(gained["after"]["state"], "APPLIES")
                    self.assertIsNone(gained["before_obligations"])
                    self.assertIsNone(gained["affected_obligations"])
                    self.assertNotIn("observed_before_obligations", gained)
                    self.assertTrue(checks(gained, "current_obligations")[inner.fragment_id]["old_exception_applies"])
                    self.assertNotIn(peer.object_id, json.dumps(gained))
                    self.assertNotIn("unmapped native collection", json.dumps(gained))
                    lost = review(observed, partial)
                    self.assertEqual(lost["after"]["state"], "UNKNOWN")
                    self.assertIsNone(lost["current_obligations"])
                    self.assertIsNone(lost["affected_obligations"])
                    still_missing = review(partial, partial)
                    self.assertEqual((still_missing["before"]["state"], still_missing["after"]["state"]),
                                     ("UNKNOWN", "UNKNOWN"))
                    self.assertIsNone(still_missing["affected_obligations"])

        # Complete measured length outside, or an independently known
        # nonmatching role, is evidence of absence, not a coverage gap.
        complete_outside = replace(trace, fragments=(replace(boundary, length_nm=trace.length_nm),))
        known_role_disjoint = replace(trace, role="mechanical", fragments=(boundary,))
        for subject in (complete_outside, known_role_disjoint):
            row = review(project(subject), observed)
            self.assertEqual(row["before"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
            self.assertEqual(row["before_obligations"], ())
            diff, = row["affected_obligations"]
            self.assertIsNone(diff["before"])
            self.assertEqual(diff["after"]["fragment_id"], inner.fragment_id)

        # The actual rule excludes the old grant layer, but that is not
        # evidence that every current bottom-layer fragment was observed.
        only_bottom = replace(same_rule, selector=replace(same_rule.selector, layers=("bottom",)))
        partial = project(replace(trace, fragments=(boundary,)))
        bottom_peer = replace(peer, fragments=(replace(inner, layer="bottom"), boundary))
        local_partial = next(s for s in partial.view.subjects if s.object_id == trace.object_id)
        unrelated = replace(partial, catalog=(only_bottom,),
                            view=replace(partial.view, subjects=(local_partial, bottom_peer)))
        raw = stage(unrelated)
        self.assertEqual({item["object_id"] for item in raw["activations"]}, {peer.object_id})
        result = review(unrelated, unrelated)
        self.assertEqual((result["before"]["state"], result["after"]["state"]), ("OUT_OF_SCOPE", "OUT_OF_SCOPE"))
        self.assertIsNone(result["before_obligations"])
        self.assertIsNone(result["current_obligations"])
        self.assertIsNone(result["affected_obligations"])
        accounted = replace(unrelated, view=replace(unrelated.view, subjects=(complete_outside, bottom_peer)))
        known = review(accounted, accounted)
        self.assertEqual((known["before_obligations"], known["current_obligations"]), ((), ()))
        self.assertEqual(known["affected_obligations"], ())

        # No original in a frame is not proof of absence. A current waiver
        # alone cannot authorize the old scope or make it a proven addition.
        original_not_observed = replace(project(complete_outside), exceptions=())
        self.assertEqual(review(original_not_observed, observed),
                         {"grant_id": "waiver", "state": "UNKNOWN", "reason": "old_original_not_verified"})

    def test_incomplete_old_observations_stay_observations_even_when_new_scope_is_complete(self):
        complete = frame()
        a, = complete.view.subjects
        inner, boundary = a.fragments
        incomplete = replace(complete, view=alter_pieces(complete.view, boundary))
        stage_before = stage(incomplete)
        old_row, = stage_before["activations"]
        self.assertEqual((old_row["fragment_id"], old_row["applicability"], old_row["execution"]),
                         (boundary.fragment_id, "APPLICABLE", "WAITING"))
        self.assertIn("segment_length_mismatch", old_row["missing"])
        self.assertEqual(stage_before["gate"], "BLOCKED")
        row = review(incomplete, complete)
        self.assertEqual((row["before"]["state"], row["after"]["state"]), ("UNKNOWN", "APPLIES"))
        self.assertIsNone(row["before_obligations"])
        self.assertIsNone(row["affected_obligations"])
        observed_before, = row["observed_before_obligations"]
        self.assertEqual((observed_before["fragment_id"], observed_before["applicability"],
                          observed_before["execution"], observed_before["coverage_gap"]),
                         (boundary.fragment_id, "APPLICABLE", "WAITING", "waiting_for_inputs"))
        self.assertFalse(observed_before["old_exception_applies"])
        self.assertTrue(checks(row, "current_obligations")[inner.fragment_id]["old_exception_applies"])

    def test_local_coverage_matrix_is_independent_of_old_grant_rule_version(self):
        initial = view()
        trace, = initial.subjects
        inner, boundary = trace.fragments
        peer = replace(trace, object_id="review-matrix-private-peer")
        facts = replace(initial.facts, facts=(*initial.facts.facts, Fact(peer.object_id, "peer capture", ())))
        governing = rule(selector=rules.Selector(roles=("signal",), regions=("inner",), layers=("top",)))
        next_version = replace(governing, version="2", source="revision-2 independent rule")
        partial_sides = ((True, False), (False, True), (True, True))

        def prepared(active_rule, *, partial, peer_present, marker, same_region_seen, total):
            pieces = ((replace(inner, length_nm=12), boundary) if same_region_seen else (boundary,))
            measured = replace(trace, fragments=pieces, length_nm=total) if partial else trace
            subjects = (measured, peer) if peer_present else (measured,)
            found = replace(initial, facts=facts, subjects=subjects,
                            missing_collections=("unlocated native collection",) if marker else ())
            grants = (grant(),) if active_rule.version == governing.version else ()
            return frame(found, catalog=(active_rule,), originals=grants)

        for (active_rule, (old_partial, new_partial), peer_present, marker, same_region, total) in product(
                (governing, next_version), partial_sides, (False, True), (False, True), (False, True),
                (None, trace.length_nm)):
            with self.subTest(rule_version=active_rule.version, sides=(old_partial, new_partial), peer=peer_present,
                              missing_collection=marker, observed_inner=same_region, total=total):
                a = prepared(governing, partial=old_partial, peer_present=peer_present, marker=marker,
                             same_region_seen=same_region, total=total)
                b = prepared(active_rule, partial=new_partial, peer_present=peer_present, marker=marker,
                             same_region_seen=same_region, total=total)
                raw_a, raw_b = stage(a), stage(b)
                for raw, uncertain in ((raw_a, old_partial), (raw_b, new_partial)):
                    self.assertEqual(raw["gate"], "BLOCKED")
                    self.assertEqual(any(r["object_id"] == peer.object_id for r in raw["activations"]), peer_present)
                    selected = [r for r in raw["activations"] if r["object_id"] == trace.object_id]
                    self.assertEqual(len(selected), int(not uncertain or same_region))
                    if uncertain and same_region:
                        waiting, = selected
                        self.assertEqual((waiting["applicability"], waiting["execution"]), ("APPLICABLE", "WAITING"))
                        self.assertIn("segment_coverage_unknown" if total is None else "segment_length_mismatch",
                                      waiting["missing"])

                out = review(a, b)
                self.assertEqual(out["before"]["state"], "UNKNOWN" if old_partial else "APPLIES")
                if active_rule == next_version:
                    self.assertEqual(out["after"], {"state": "OUT_OF_SCOPE", "reason": "rule_version_changed"})
                else:
                    self.assertEqual(out["after"]["state"], "UNKNOWN" if new_partial else "APPLIES")
                for field, observed_field, uncertain, actual_rule in (
                        ("before_obligations", "observed_before_obligations", old_partial, governing),
                        ("current_obligations", "observed_current_obligations", new_partial, active_rule)):
                    if uncertain:
                        self.assertIsNone(out[field])
                        found = out.get(observed_field, ())
                        self.assertEqual(len(found), int(same_region))
                        if found:
                            self.assertEqual((found[0]["fragment_id"], found[0]["version"],
                                              found[0]["execution"], found[0]["coverage_gap"]),
                                             (inner.fragment_id, actual_rule.version, "WAITING", "waiting_for_inputs"))
                            self.assertFalse(found[0]["old_exception_applies"])
                    else:
                        obligation, = out[field]
                        self.assertEqual((obligation["fragment_id"], obligation["version"],
                                          obligation["old_exception_applies"]),
                                         (inner.fragment_id, actual_rule.version, actual_rule == governing))
                self.assertIsNone(out["affected_obligations"])
                self.assertNotIn(peer.object_id, json.dumps(out))
                self.assertNotIn("unlocated native collection", json.dumps(out))

        # A declared data gap or a valid peer must not hide a genuinely
        # excluded object or a fully accounted outside fragment. Exclusion
        # of only the old grant layer does not account for a missing piece.
        for (active_rule, peer_present, marker, exclusion) in product(
                (governing, next_version), (False, True), (False, True), ("outside", "role", "layer")):
            with self.subTest(rule_version=active_rule.version, peer=peer_present,
                              missing_collection=marker, known_exclusion=exclusion):
                a = prepared(governing, partial=False, peer_present=peer_present, marker=marker,
                             same_region_seen=False, total=trace.length_nm)
                disjoint = replace(trace, fragments=(boundary,))
                other = peer
                if exclusion == "outside":
                    disjoint = replace(trace, fragments=(replace(boundary, length_nm=trace.length_nm),))
                elif exclusion == "role":
                    disjoint = replace(disjoint, role="power")
                else:
                    active_rule = replace(active_rule, selector=replace(active_rule.selector, layers=("bottom",)))
                    # Use the same honest catalog on both sides in the unversioned contrast.
                    if active_rule.version == governing.version:
                        a = replace(a, catalog=(active_rule,))
                    other = replace(peer, fragments=(replace(inner, layer="bottom"), boundary))
                actual_view = replace(a.view, subjects=(disjoint, other) if peer_present else (disjoint,))
                b = frame(actual_view, catalog=(active_rule,),
                          originals=(grant(),) if active_rule.version == governing.version else ())
                raw = stage(b)
                self.assertEqual(raw["gate"], "BLOCKED")
                self.assertEqual(any(r["object_id"] == peer.object_id for r in raw["activations"]), peer_present)
                self.assertFalse(any(r["object_id"] == trace.object_id for r in raw["activations"]))
                out = review(a, b)
                self.assertEqual(out["after"]["state"], "OUT_OF_SCOPE")
                self.assertNotIn(peer.object_id, json.dumps(out))
                if exclusion == "layer":
                    self.assertIsNone(out["current_obligations"])
                    self.assertIsNone(out["affected_obligations"])
                    covered_view = replace(actual_view, subjects=tuple(
                        replace(s, fragments=(replace(boundary, length_nm=trace.length_nm),))
                        if s.object_id == trace.object_id else s for s in actual_view.subjects))
                    complete = review(a, replace(b, view=covered_view))
                    self.assertEqual(complete["current_obligations"], ())
                else:
                    self.assertEqual(out["current_obligations"], ())
                    gone, = out["affected_obligations"]
                    self.assertEqual(gone["before"]["fragment_id"], inner.fragment_id)
                    self.assertIsNone(gone["after"])

    def test_new_version_can_establish_known_absence_or_current_obligation_without_waiver(self):
        base = view()
        trace, = base.subjects
        inner, boundary = trace.fragments
        old_rule = rule(selector=rules.Selector(roles=("signal",), regions=("inner",), layers=("top",)))
        new_rule = replace(old_rule, version="2", modes=("boot", "sleep"))
        old = frame(base, catalog=(old_rule,))
        full_outside = replace(trace, fragments=(replace(boundary, length_nm=trace.length_nm),))
        partial = replace(trace, fragments=(boundary,))

        def changed(subject, line=new_rule, *, mode="boot"):
            return frame(replace(base, mode=mode, subjects=(subject,)), catalog=(line,), originals=())

        for subject, actual_rule in ((full_outside, new_rule), (replace(partial, role="power"), new_rule),
                                     (full_outside, replace(new_rule, selector=replace(
                                         new_rule.selector, layers=("bottom",))))):
            with self.subTest(subject=subject, rule=actual_rule):
                newer = changed(subject, actual_rule)
                self.assertEqual(stage(newer)["gate"], "BLOCKED")
                result = review(old, newer)
                self.assertEqual(result["after"], {"state": "OUT_OF_SCOPE", "reason": "rule_version_changed"})
                self.assertEqual(result["current_obligations"], ())
                removed, = result["affected_obligations"]
                self.assertEqual(removed["before"]["fragment_id"], inner.fragment_id)
                self.assertIsNone(removed["after"])

        old_outside = replace(old, view=replace(old.view, subjects=(full_outside,)))
        entered = review(old_outside, changed(trace))
        self.assertEqual(entered["before_obligations"], ())
        added, = entered["affected_obligations"]
        self.assertIsNone(added["before"])
        self.assertEqual((added["after"]["fragment_id"], added["after"]["version"],
                          added["after"]["old_exception_applies"]), (inner.fragment_id, "2", False))
        self.assertEqual(stage(changed(trace))["gate"], "BLOCKED")

        # The actual mode may change as well: use the active new frame's
        # selector for coverage, never the historical exception's mode.
        sleeping = changed(partial, mode="sleep")
        result = review(old, sleeping)
        self.assertEqual(stage(sleeping)["gate"], "BLOCKED")
        self.assertEqual(result["after"]["reason"], "rule_version_changed")
        self.assertIsNone(result["current_obligations"])
        self.assertIsNone(result["affected_obligations"])

        marker = delta.Revocation(delta.original_digest(grant()), "independent new-catalog revocation")
        withdrawn = review(old, replace(sleeping, revocations=(marker,)))
        self.assertEqual(withdrawn["after"]["state"], "WITHDRAWN")
        self.assertIsNone(withdrawn["current_obligations"])
        self.assertIsNone(withdrawn["affected_obligations"])

    def test_partial_measurement_in_a_moved_rule_scope_is_not_proved_empty(self):
        base = view()
        trace, = base.subjects
        inner, boundary = trace.fragments
        peer = replace(trace, object_id="separately-observed-peer")
        facts = replace(base.facts, facts=(*base.facts.facts, Fact(peer.object_id, "other capture", ())))
        old_rule = rule(selector=rules.Selector(roles=("signal",), regions=("inner",), layers=("top",)))
        for moved_axis, bumped, (partial_before, partial_after), found, missing, total in product(
                ("layer", "region"), (False, True), ((True, False), (False, True), (True, True)),
                (False, True), (False, True), (None, trace.length_nm)):
            with self.subTest(axis=moved_axis, version_changed=bumped, sides=(partial_before, partial_after),
                              peer_found=found, missing_collection=missing, total=total):
                new_point = (replace(inner, fragment_id="current bottom", layer="bottom") if moved_axis == "layer"
                             else replace(inner, fragment_id="current region", region="outer extension"))
                current_rule = replace(
                    old_rule, version="2" if bumped else old_rule.version,
                    selector=replace(old_rule.selector, regions=(new_point.region,), layers=(new_point.layer,)))
                old_catalog = old_rule if bumped else current_rule

                def capture(active_rule, chosen, partial):
                    a = (replace(trace, fragments=(boundary,), length_nm=total) if partial
                         else replace(trace, fragments=(chosen, boundary)))
                    b = replace(peer, fragments=(chosen, boundary))
                    return frame(replace(base, facts=facts, subjects=(a, b) if found else (a,),
                                         missing_collections=("unknown parts of unrelated collection",) if missing else ()),
                                 catalog=(active_rule,), originals=(grant(),) if active_rule.version == "1" else ())

                original = capture(old_catalog, inner if bumped else new_point, partial_before)
                current = capture(current_rule, new_point, partial_after)
                for raw, partial in ((stage(original), partial_before), (stage(current), partial_after)):
                    self.assertEqual(raw["gate"], "BLOCKED")
                    self.assertEqual(any(r["object_id"] == peer.object_id for r in raw["activations"]), found)
                    self.assertEqual(any(r["object_id"] == trace.object_id for r in raw["activations"]), not partial)
                out = review(original, current)
                self.assertEqual(out["after"], {"state": "OUT_OF_SCOPE",
                                               "reason": "rule_version_changed" if bumped else "outside_rule_scope"})
                self.assertEqual(out["before"]["state"],
                                 ("UNKNOWN" if partial_before else "APPLIES") if bumped else "OUT_OF_SCOPE")
                if partial_before:
                    self.assertIsNone(out["before_obligations"])
                if partial_after:
                    self.assertIsNone(out["current_obligations"])
                    self.assertNotIn("observed_current_obligations", out)
                else:
                    reported, = out["current_obligations"]
                    self.assertEqual((reported["fragment_id"], reported["location_relation"],
                                      reported["old_exception_applies"]),
                                     (new_point.fragment_id, "outside_original", False))
                self.assertIsNone(out["affected_obligations"])
                self.assertNotIn(peer.object_id, json.dumps(out))
                self.assertNotIn("unknown parts of unrelated collection", json.dumps(out))

    def test_complete_totals_do_not_prove_a_current_selector_with_an_unknown_layer(self):
        old = frame()
        base = old.view
        trace, = base.subjects
        new_rule = replace(rule(), version="2", selector=rules.Selector(roles=("signal",), layers=("bottom",),
                                                                        regions=("separate",)))
        piece = rules.Fragment("complete measured fragment", "separate", None, trace.length_nm)
        for layer in (None, "top", "bottom"):
            with self.subTest(layer=layer):
                later = frame(alter_pieces(base, replace(piece, layer=layer)), catalog=(new_rule,), originals=())
                raw = stage(later)
                self.assertEqual(raw["gate"], "BLOCKED")
                result = review(old, later)
                self.assertEqual(result["after"], {"state": "OUT_OF_SCOPE", "reason": "rule_version_changed"})
                if layer is None:
                    raw_row, = raw["activations"]
                    self.assertEqual((raw_row["object_id"], raw_row["applicability"], raw_row["execution"]),
                                     (trace.object_id, "UNDETERMINED", "WAITING"))
                    self.assertIsNone(result["current_obligations"])
                    self.assertIsNone(result["affected_obligations"])
                elif layer == "top":
                    self.assertEqual(result["current_obligations"], ())
                else:
                    actual, = result["current_obligations"]
                    self.assertEqual((actual["fragment_id"], actual["location_relation"]),
                                     (piece.fragment_id, "outside_original"))
                    self.assertFalse(actual["old_exception_applies"])

    def test_complete_segments_disjoint_from_old_grant_despite_other_axis_uncertainty(self):
        initial = view()
        trace, = initial.subjects
        inner, boundary = trace.fragments
        peer = replace(trace, object_id="other independent target")
        facts = replace(initial.facts, facts=(*initial.facts.facts, Fact(peer.object_id, "peer", ())))
        for axis, reverse, total, missing, include_peer, reaches_old in product(
                ("region", "layer"), (False, True), (None, trace.length_nm, trace.length_nm + 1),
                (False, True), (False, True), (False, True)):
            with self.subTest(axis=axis, reverse=reverse, total=total, collections_unknown=missing,
                              peer=include_peer, might_reach_waiver=reaches_old):
                selector = (rules.Selector(roles=("signal",), layers=("top",)) if axis == "region"
                            else rules.Selector(roles=("signal",), regions=("inner", "boundary")))
                catalog = (rule(selector=selector),)
                start_view = replace(initial, facts=facts, subjects=(trace, peer) if include_peer else (trace,))
                start = frame(start_view, catalog=catalog)
                uncertain = (replace(inner, fragment_id="partially located", layer=None,
                                     region="inner" if reaches_old else "boundary") if axis == "region"
                             else replace(inner, fragment_id="partially located", region=None,
                                          layer="top" if reaches_old else "bottom"))
                target = replace(trace, fragments=(uncertain, boundary), length_nm=total)
                observed = replace(start, view=replace(
                    start_view, subjects=(target, peer) if include_peer else (target,),
                    missing_collections=("unavailable unrelated collection",) if missing else ()))
                compiled = stage(observed)
                partial, = [a for a in compiled["activations"] if a["object_id"] == trace.object_id
                            and a["fragment_id"] == uncertain.fragment_id]
                self.assertEqual((partial["applicability"], partial["execution"]), ("UNDETERMINED", "WAITING"))
                self.assertEqual(compiled["gate"], "BLOCKED")
                self.assertEqual(compiled["exceptions"][0]["reason"],
                                 "exception_coverage_unknown" if reaches_old else "outside_rule_scope")
                self.assertEqual(any(r["object_id"] == peer.object_id for r in compiled["activations"]), include_peer)
                a, b = (observed, start) if reverse else (start, observed)
                result = review(a, b)
                label, field = ("before", "before_obligations") if reverse else ("after", "current_obligations")
                if total == trace.length_nm and not reaches_old:
                    self.assertEqual(result[label], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
                else:
                    self.assertEqual(result[label]["state"], "UNKNOWN")
                self.assertIsNone(result[field])
                self.assertIsNone(result["affected_obligations"])
                self.assertNotIn(peer.object_id, json.dumps(result))
                self.assertNotIn("unavailable unrelated collection", json.dumps(result))
                seen_key = "observed_before_obligations" if reverse else "observed_current_obligations"
                self.assertEqual(set(checks(result, seen_key)), {boundary.fragment_id})
                self.assertFalse(checks(result, seen_key)[boundary.fragment_id]["old_exception_applies"])

    def test_actual_disjoint_layer_stays_out_of_scope_when_another_axis_is_unknown(self):
        base = frame()
        old, = base.view.subjects
        inner, _ = old.fragments
        catalog = (rule(selector=rules.Selector(roles=("signal",), regions=("inner",))),)
        before = replace(base, catalog=catalog)
        full = replace(inner, fragment_id="whole accounted portion", layer="bottom", region=None,
                       length_nm=old.length_nm)
        b = replace(before, view=alter_pieces(before.view, full))
        raw = stage(b)
        self.assertEqual((raw["exceptions"][0]["reason"], raw["gate"]), ("outside_rule_scope", "BLOCKED"))
        approved_off = delta.Revocation(delta.original_digest(grant()), "independent revocation")
        expired = replace(b, view=replace(b.view, facts=replace(b.view.facts, revision="r-2")))
        for data, state in ((b, "OUT_OF_SCOPE"),
                            (replace(b, exceptions=(), revocations=(approved_off,)), "WITHDRAWN"),
                            (expired, "EXPIRED")):
            with self.subTest(state=state):
                report = review(before, data)
                self.assertEqual(report["after"]["state"], state)
                self.assertIsNone(report["current_obligations"])
                self.assertIsNone(report["affected_obligations"])
                self.assertEqual(stage(data)["gate"], "BLOCKED")
        # One spatial-axis change independently closes the current measure;
        # the fully observed current bottom portion is still outside the old waiver.
        certain = replace(before, view=alter_pieces(before.view, replace(full, region="inner")))
        report = review(before, certain)
        self.assertEqual(report["after"]["state"], "OUT_OF_SCOPE")
        current, = report["current_obligations"]
        self.assertEqual((current["fragment_id"], current["location_relation"], current["old_exception_applies"]),
                         (full.fragment_id, "outside_original", False))

    def test_actual_object_exclusion_does_not_depend_on_global_placeholder(self):
        baseline = frame(catalog=(rule(selector=rules.Selector(objects=("trace",), roles=("signal",))),))
        trace, = baseline.view.subjects
        _, boundary = trace.fragments
        # The true compiler still has a global unresolved collection. This
        # known object is independently excluded by its current role.
        disqualified = replace(trace, role="mechanical", fragments=(boundary,))
        b = replace(baseline, view=replace(baseline.view, subjects=(disqualified,),
                                          missing_collections=("opaque inventory",)))
        raw = stage(b)
        activation, = raw["activations"]
        self.assertEqual((activation["object_id"], activation["fragment_id"], activation["applicability"],
                          raw["gate"]), (trace.object_id, None, "UNDETERMINED", "BLOCKED"))
        result = review(baseline, b)
        self.assertEqual(result["after"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
        self.assertEqual(result["current_obligations"], ())
        self.assertTrue(all(row["after"] is None for row in result["affected_obligations"]))
        self.assertEqual(stage(b)["gate"], "BLOCKED")

    def test_local_segment_coverage_does_not_require_a_collection_gap_marker(self):
        before = frame()
        trace, = before.view.subjects
        _, boundary = trace.fragments
        for total, missing in ((trace.length_nm, "segment_length_mismatch"),
                               (None, "segment_coverage_unknown")):
            with self.subTest(missing=missing):
                truncated = replace(trace, fragments=(boundary,), length_nm=total)
                v = replace(before.view, subjects=(truncated,))
                self.assertEqual(v.missing_collections, ())
                after = replace(before, view=v)
                raw = stage(after)
                waiting, = raw["activations"]
                self.assertEqual((waiting["rule_id"], waiting["object_id"],
                                  waiting["applicability"], waiting["execution"]),
                                 ("fab", "trace", "APPLICABLE", "WAITING"))
                self.assertIn(missing, waiting["missing"])
                self.assertEqual(raw["exceptions"][0]["reason"], "outside_rule_scope")
                self.assertEqual(raw["gate"], "BLOCKED")
                marker = delta.Revocation(delta.original_digest(grant()), "exact local withdrawal")
                revoked = replace(after, exceptions=(), revocations=(marker,))
                expired = replace(after, view=replace(v, facts=replace(v.facts, revision="r2")))
                for item, state in ((after, "UNKNOWN"), (revoked, "WITHDRAWN"), (expired, "EXPIRED")):
                    report = review(before, item)
                    self.assertEqual(report["after"]["state"], state)
                    self.assertIsNone(report["current_obligations"])
                    self.assertIsNone(report["affected_obligations"])
                    self.assertEqual(stage(item)["gate"], "BLOCKED")
                self.assertEqual(review(before, after)["after"]["reason"], "region_coverage_unknown")
                self.assertIsNone(review(after, before)["before_obligations"])

        # Only the measured total changes; it now confirms that the observed
        # outside fragment accounts for the whole trace.
        complete = replace(trace, fragments=(boundary,), length_nm=boundary.length_nm)
        after = replace(before, view=replace(before.view, subjects=(complete,)))
        row = review(before, after)
        self.assertEqual(row["after"], {"state": "OUT_OF_SCOPE", "reason": "outside_rule_scope"})
        self.assertEqual(set(checks(row, "current_obligations")), {boundary.fragment_id})
        removed, = row["affected_obligations"]
        self.assertEqual(removed["before"]["fragment_id"], "a")
        self.assertIsNone(removed["after"])

        # Local uncertainty in the same rule for a different stable object
        # is not a reason to change or expand this authorized trace's report.
        peer = replace(trace, object_id="sibling-not-authorized")
        v = replace(before.view, subjects=(trace, peer),
                    facts=replace(before.view.facts, facts=(*before.view.facts.facts,
                                                           Fact(peer.object_id, "peer", ()))))
        baseline = replace(before, view=v)
        known = replace(baseline, view=replace(v, subjects=(complete, peer)))
        unknown_peer = replace(peer, fragments=(replace(peer.fragments[0], region=None), boundary))
        disparate = replace(known, view=replace(known.view, subjects=(complete, unknown_peer)))
        self.assertTrue(any(r["object_id"] == peer.object_id and r["fragment"]["region"] is None
                            for r in stage(disparate)["activations"]))
        snapshot = review(baseline, known)
        self.assertEqual(snapshot["after"]["state"], "OUT_OF_SCOPE")
        self.assertEqual(review(baseline, disparate), snapshot)
        self.assertNotIn(peer.object_id, json.dumps(snapshot))

    def test_regionless_applicable_fragment_cannot_erase_an_old_regional_obligation(self):
        before = frame()
        trace, = before.view.subjects
        _, boundary = trace.fragments
        unresolved = replace(boundary, region=None)
        for missing in ((), ("opaque extra collection",)):
            with self.subTest(missing_collections=missing):
                v = replace(alter_pieces(before.view, unresolved), missing_collections=missing)
                after = replace(before, view=v)
                raw = stage(after)
                waiting, = raw["activations"]
                self.assertEqual((waiting["applicability"], waiting["execution"]), ("APPLICABLE", "WAITING"))
                self.assertIsNone(waiting["fragment"]["region"])
                self.assertEqual(raw["exceptions"][0]["reason"], "exception_coverage_unknown")
                self.assertEqual(raw["gate"], "BLOCKED")
                marker = delta.Revocation(delta.original_digest(grant()), "exact local withdrawal")
                revoked = replace(after, exceptions=(), revocations=(marker,))
                expired = replace(after, view=replace(v, facts=replace(v.facts, revision="r2")))
                for item, state in ((after, "UNKNOWN"), (revoked, "WITHDRAWN"), (expired, "EXPIRED")):
                    row = review(before, item)
                    self.assertEqual(row["after"]["state"], state)
                    self.assertIsNone(row["current_obligations"])
                    self.assertIsNone(row["affected_obligations"])

        # With fully accounted length, changing only the layer to a positively
        # disjoint value excludes this fragment despite its still unknown region.
        wide = replace(unresolved, length_nm=trace.length_nm)
        for layer, expected in (("top", "UNKNOWN"), ("bottom", "OUT_OF_SCOPE")):
            after = replace(before, view=alter_pieces(before.view, replace(wide, layer=layer)))
            row = review(before, after)
            self.assertEqual(row["after"]["state"], expected)
            if expected == "UNKNOWN":
                self.assertIsNone(row["current_obligations"])
                self.assertIsNone(row["affected_obligations"])
            else:
                actual, = row["current_obligations"]
                self.assertEqual(actual["location_relation"], "outside_original")
                removed, = row["affected_obligations"]
                self.assertIsNone(removed["after"])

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
