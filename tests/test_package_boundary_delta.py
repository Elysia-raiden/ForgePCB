"""Real R00 boundary, independently pinned synthetic origins; no EDA or vendor data."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary as b, package_boundary_delta as delta
from forgepcb.source_checks import Source


U1 = ("mechanical", "envelope:U1")
VIA, BLIND, BURIED, SLOT, FILL = (("manufacturing", "process:" + name) for name in
                                ("via_in_pad", "blind", "buried", "plated_slot", "filled_via"))
ALL = (U1, VIA, BLIND, BURIED, SLOT, FILL)
BLANK = ()
NORMAL = (b.ProcessDrill("ordinary", b.DrillSpan.THROUGH, True, False, False),)
DENSE = (b.ProcessDrill("edge-pad-via", b.DrillSpan.BLIND, True, True, False),
         b.ProcessDrill("internal", b.DrillSpan.BURIED, True, False, False),
         b.ProcessDrill("mechanical-slot", b.DrillSpan.THROUGH, True, False, True))
EARLY = delta.Point("fixture-project", "native-a", "assembly", "U1", "library-A/v1")
LATE = delta.Point("fixture-project", "native-b", "assembly", "U1", "library-B/v2")


def source(ref, edition="r1", *, starts=0, expires=100, withdrawn=False):
    return delta.Origin(Source(ref, edition, sha256((ref + ":" + edition).encode()).hexdigest()),
                        starts, expires, withdrawn)


def fact(point, key, value, *, origin=None, state="confirmed", modes=None):
    origin = source("local-document:" + key[1]) if origin is None else origin
    return (b.Fact(*key, value, state, origin.source.reference, "independent owner",
                   (point.mode,) if modes is None else modes, "select", "before release"),
            delta.Policy(point, key, origin))


def frame(point, drills=BLANK, extras=BLANK, *, facts=(), coverage=(True, True), origin=None, policies=(),
          more_facts=()):
    origin = source("local-manifest:" + point.candidate_id) if origin is None else origin
    inventory = delta.Inventory(point, origin, *coverage)
    pkg = b.ProcessCandidate("display-only-name", origin.source.reference, drills, extras)
    action = b.ComparePackage(b.ActionScope(point.project_id, point.revision, point.mode), point.position, pkg)
    limits = b.Boundary(point.project_id, point.revision, (tuple(r[0] for r in facts) + more_facts))
    return delta.Frame(point, limits, action, inventory, tuple(r[1] for r in facts) + policies)


def grant(data, instant, *, complete=ALL):
    # The trusted synthetic issuer sees the complete original set at its own
    # time, before any delivery is omitted/reordered/tampered. An explicitly
    # selected scope can have no records. Completeness isn't a Frame claim.
    inv = None if data.inventory is None else delta.inventory_fingerprint(data.action, data.inventory)
    originals = {delta.policy_fingerprint(f, proof): proof for proof in data.policies
                 for f in data.boundary.facts if proof.key == (f.group, f.key)
                 and f.source == proof.origin.source.reference and proof.point.mode in f.modes}
    return delta.Anchor(data.point, instant, inv, tuple(sorted(originals)), tuple(
        delta.PolicyScope(data.point, instant, k, tuple(
            delta.PolicyRegistration(proof, h) for h, proof in sorted(originals.items()) if proof.key == k))
        for k in complete))


class PackageBoundaryDeltaTests(TestCase):
    def read(self, a, z, *, allowed=ALL, auth=None):
        if auth is None:
            auth = delta.Authority(grant(a, 10, complete=allowed), grant(z, 20, complete=allowed), allowed)
        original = deepcopy((a, z, auth))
        actual = delta.compare(a, z, authority=auth)
        self.assertEqual((a, z, auth), original)
        self.assertFalse(actual["authorizes_execution"] or actual["authorizes_write"] or actual["authorizes_release"])
        self.assertEqual(actual["manufacturing"], "UNKNOWN")
        description = repr(actual)
        self.assertNotIn("local-document:", description)
        self.assertNotIn("local-manifest:", description)
        self.assertNotIn("edge-pad-via", description)
        return actual

    def test_supported_processes_require_the_same_keys_as_real_preflight_and_positive_authority(self):
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "verified envelope"),))
        z = frame(LATE, DENSE, ("filled_via",), facts=tuple(
            fact(LATE, k, "verified envelope" if k == U1 else "allowed") for k in ALL))
        actual = b.preflight(z.boundary, z.action)
        self.assertEqual(actual["status"], "COMPARABLE")
        self.assertEqual(set(actual["candidate"]["required_processes"]),
                         {"blind", "buried", "filled_via", "plated_slot", "via_in_pad"})
        out = self.read(a, z)
        self.assertEqual((out["status"], out["before"]["status"], out["after"]["status"]),
                         ("COMPARABLE", "COMPARABLE", "COMPARABLE"))
        self.assertEqual(out["after"]["dependencies"],
                         tuple(dict(key=k, status="COMPARABLE") for k in sorted(ALL)))
        self.assertEqual(out["changes"], tuple(dict(key=k, before="NOT_REQUIRED", after="COMPARABLE",
                         reason="dependency_changed") for k in sorted(set(ALL) - {U1})))

    def test_low_cost_cannot_override_independent_via_prohibition_or_unknown_other_process(self):
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "verified envelope"),))
        earlier = frame(LATE, DENSE, facts=(
            fact(LATE, U1, "verified envelope"), fact(LATE, VIA, "forbidden"), fact(LATE, SLOT, "allowed")))
        favoured = b.Fact("economic", "target", 1, "confirmed", "local:very-low-price", "owner",
                         (LATE.mode,), "proposal", "before payment")
        cheaper = replace(earlier, boundary=replace(earlier.boundary, facts=(*earlier.boundary.facts, favoured)))
        raw = b.preflight(cheaper.boundary, cheaper.action)
        self.assertEqual((raw["status"], raw["denied"], raw["pending"]), ("REJECT", [VIA], [BLIND, BURIED]))
        result = self.read(a, cheaper)
        self.assertEqual(result, self.read(a, earlier))
        states = {r["key"]: r["status"] for r in result["after"]["dependencies"]}
        self.assertEqual(states, {U1: "COMPARABLE", BLIND: "HOLD", BURIED: "HOLD", SLOT: "COMPARABLE", VIA: "REJECT"})
        self.assertEqual(result["status"], "REJECT")
        self.assertNotIn("very-low-price", repr(result))

    def test_real_source_renewal_expiry_and_withdrawal_use_each_independent_time(self):
        drill = (replace(NORMAL[0], in_pad=True),)
        before_policy = source("operations-approved-record", "old", expires=20)
        a = frame(EARLY, drill, facts=(fact(EARLY, U1, "known"), fact(EARLY, VIA, "allowed", origin=before_policy)))
        expired = frame(LATE, drill, facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "allowed", origin=before_policy)))
        old = self.read(a, expired)
        change, = old["changes"]
        self.assertEqual(change, dict(key=VIA, before="COMPARABLE", after="HOLD", reason="permission_state_changed"))
        fresh = source("operations-approved-record", "new", starts=20)
        accepted = frame(LATE, drill, facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "allowed", origin=fresh)))
        amended = self.read(a, accepted)
        self.assertEqual(amended["status"], "COMPARABLE")
        self.assertEqual(amended["changes"], (dict(key=VIA, before="COMPARABLE", after="COMPARABLE",
                                                  reason="policy_source_changed"),))
        withdrawn = frame(LATE, drill, facts=(fact(LATE, U1, "known"),
                          fact(LATE, VIA, "allowed", origin=replace(fresh, withdrawn=True))))
        self.assertEqual(self.read(a, withdrawn), old)
        offered_old_pins = delta.Authority(grant(a, 10), grant(expired, 20), ALL)
        self.assertEqual(self.read(a, accepted, auth=offered_old_pins), old)
        self.assertNotIn("operations-approved-record", repr(amended))

    def test_partial_or_missing_inventory_is_not_an_empty_complete_list_but_true_denial_survives(self):
        base = frame(EARLY, facts=(fact(EARLY, U1, "verified envelope"),))
        complete = frame(LATE, facts=(fact(LATE, U1, "verified envelope"),))
        incomplete = replace(complete, inventory=replace(complete.inventory, extras_complete=False))
        self.assertEqual(self.read(base, complete)["status"], "COMPARABLE")
        self.assertEqual(self.read(base, incomplete)["after"]["gaps"], ("inventory_incomplete",))
        self.assertEqual(self.read(base, incomplete)["after"]["status"], "HOLD")
        bare = replace(complete, inventory=None)
        self.assertEqual(self.read(base, bare)["after"]["gaps"], ("inventory_unverified",))
        pin = delta.Authority(grant(base, 10), grant(complete, 20), ALL)
        malformed = replace(complete, action=replace(complete.action, candidate=replace(
            complete.action.candidate, drills=None)))
        self.assertEqual(self.read(base, malformed, auth=pin)["after"]["status"], "HOLD")
        partial = frame(LATE, (replace(NORMAL[0], in_pad=True),), coverage=(True, False),
                        facts=(fact(LATE, U1, "verified envelope"), fact(LATE, VIA, "forbidden")))
        blocked = self.read(base, partial)
        self.assertEqual(blocked["after"]["gaps"], ("inventory_incomplete",))
        self.assertEqual(blocked["after"]["status"], "REJECT")

    def test_unplated_slot_has_no_native_preflight_gate_no_invented_permission(self):
        d = b.ProcessDrill("slot", b.DrillSpan.THROUGH, False, False, True)
        early = frame(EARLY, facts=(fact(EARLY, U1, "known"),))
        slot = frame(LATE, (d,), facts=(fact(LATE, U1, "known"),))
        legacy = b.preflight(slot.boundary, slot.action)
        self.assertEqual((legacy["status"], legacy["candidate"]["required_processes"]), ("COMPARABLE", []))
        wrapped = self.read(early, slot)["after"]
        self.assertEqual(wrapped, dict(status="HOLD", dependencies=(dict(key=U1, status="COMPARABLE"),),
                                       gaps=("not_represented_by_preflight",)))
        plated = frame(LATE, (replace(d, plated=True),), facts=(fact(LATE, U1, "known"),))
        self.assertEqual(b.preflight(plated.boundary, plated.action)["pending"], [SLOT])
        supported = self.read(early, plated)["after"]
        self.assertEqual(supported["dependencies"], (dict(key=SLOT, status="HOLD"), dict(key=U1, status="COMPARABLE")))
        mixed = frame(LATE, (d, replace(NORMAL[0], in_pad=True)),
                      facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "forbidden")))
        negative = self.read(early, mixed)["after"]
        self.assertEqual((negative["status"], negative["gaps"]), ("REJECT", ("not_represented_by_preflight",)))

    def test_candidate_manifest_cannot_self_authorize_a_process_even_when_geometry_is_pinned(self):
        candidate = (replace(NORMAL[0], in_pad=True),)
        geometry = source("local-independent-geometry")
        a = frame(EARLY, facts=(fact(EARLY, U1, "known"),))
        # Reusing the candidate source or changing only its label cannot
        # turn a geometry declaration into a manufacturing permission.
        forged_sources = (geometry, replace(geometry, source=replace(geometry.source, reference="different label")))
        for s in forged_sources:
            after = frame(LATE, candidate, origin=geometry,
                          facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "allowed", origin=s)))
            renamed = replace(after, action=replace(after.action, candidate=replace(after.action.candidate,
                                                                                    name="spec says allowed")))
            pinned = delta.Authority(grant(a, 10), grant(after, 20), ALL)
            got = self.read(a, renamed, auth=pinned)
            self.assertEqual(got["status"], "HOLD")
            self.assertIn(dict(key=VIA, status="HOLD"), got["after"]["dependencies"])
        negative = frame(LATE, candidate, facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "forbidden")))
        pinned = delta.Authority(grant(a, 10), grant(negative, 20), ALL)
        lie, invented = fact(LATE, VIA, "allowed", origin=source("unapproved-candidate-claims-allow"))
        with_extra = replace(negative, boundary=replace(negative.boundary, facts=(*negative.boundary.facts, lie)),
                             policies=(*negative.policies, invented))
        self.assertEqual(self.read(a, with_extra, auth=pinned), self.read(a, negative, auth=pinned))

    def test_scope_authority_protects_identity_and_unauthorized_process_names(self):
        a = frame(EARLY, (replace(NORMAL[0], in_pad=True),),
                  facts=(fact(EARLY, U1, "known"), fact(EARLY, VIA, "forbidden")))
        z = frame(LATE, facts=(fact(LATE, U1, "known"),))
        exact = delta.Authority(grant(a, 10), grant(z, 20), ALL)
        for field, value in (("project_id", "hidden-project"), ("mode", "hidden-mode"),
                             ("revision", "hidden-version"), ("position", "hidden-position"),
                             ("candidate_id", "hidden-id")):
            with self.subTest(field=field):
                unbound = replace(z, point=replace(z.point, **{field: value}))
                denied = self.read(a, unbound, auth=exact)
                self.assertEqual((denied["status"], denied["after"]["gaps"], denied["changes"]),
                                 ("REJECT", ("frame_unverified",), ()))
                self.assertNotIn(value, repr(denied))
        private_a = ("manufacturing", "process:private-tech-a")
        private_b = ("manufacturing", "process:private-tech-b")
        outcomes = []
        for opaque in (private_a, private_b):
            offered = frame(LATE, extras=(opaque[1].split(":")[1],),
                            facts=(fact(LATE, U1, "known"), fact(LATE, opaque, "forbidden")))
            outcomes.append(self.read(a, offered, allowed=(U1, VIA)))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertEqual(outcomes[0]["after"]["gaps"], ("dependency_scope_unverified",))
        self.assertEqual(outcomes[0]["after"]["status"], "HOLD")
        self.assertNotIn("private-tech", repr(outcomes[0]))

    def test_source_conflict_or_out_of_mode_cannot_erase_other_confirmed_denial(self):
        a = frame(EARLY, DENSE, facts=(fact(EARLY, U1, "known"), fact(EARLY, VIA, "forbidden"),
                   fact(EARLY, SLOT, "allowed"), fact(EARLY, BURIED, "allowed"), fact(EARLY, BLIND, "allowed")))
        contradictory = frame(LATE, DENSE, facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "forbidden"),
                              fact(LATE, BLIND, "allowed"), fact(LATE, BLIND, "forbidden",
                              origin=source("independent-conflicting-policy-record")), fact(LATE, SLOT, "allowed"),
                              fact(LATE, BURIED, "allowed", modes=("disallowed-mode",))))
        out = self.read(a, contradictory)
        self.assertEqual((out["status"], out["after"]["status"]), ("REJECT", "REJECT"))
        states = {row["key"]: row["status"] for row in out["after"]["dependencies"]}
        self.assertEqual((states[VIA], states[BLIND], states[BURIED]), ("REJECT", "HOLD", "HOLD"))
        self.assertNotIn("independent-conflicting-policy-record", repr(out))

        # An independently pinned but malformed process record behaves like
        # missing evidence at its own key, not a failure of the whole audit.
        invalid = frame(LATE, DENSE, facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "forbidden"),
                        fact(LATE, BLIND, "not an actual permission"), fact(LATE, SLOT, "allowed")))
        check = self.read(a, invalid)
        self.assertEqual(check["after"]["status"], "REJECT")
        self.assertEqual({r["key"]: r["status"] for r in check["after"]["dependencies"]}[BLIND], "HOLD")
        self.assertNotIn("not an actual permission", repr(check))

    def test_malformed_outside_records_are_not_hashed_or_allowed_to_hide_a_true_denial(self):
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        after = frame(LATE, (replace(NORMAL[0], in_pad=True),),
                      facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "forbidden")))
        pinned = delta.Authority(grant(a, 10), grant(after, 20), (U1, VIA))
        self.assertEqual(b.preflight(after.boundary, after.action)["denied"], [VIA])
        baseline = self.read(a, after, auth=pinned)
        hidden_policy = fact(LATE, FILL, "forbidden")
        outside = b.Fact("economic", "target", 1, "confirmed", "private price source", "private owner",
                         (LATE.mode,), "paid quote", "not granted")

        class Opaque:
            def __deepcopy__(self, memo):
                raise AssertionError("ungranted body was read")

        with patch.object(delta, "policy_fingerprint", wraps=delta.policy_fingerprint) as hashed:
            for opaque in (replace(outside, key=["ungranted-list"], value=Opaque()),
                           replace(outside, key={"ungranted": "map"}, value=Opaque()),
                           replace(outside, group={"ungranted": True}, value=Opaque()),
                           replace(hidden_policy[0], value=Opaque())):
                for offered in ((opaque, *after.boundary.facts), (*after.boundary.facts, opaque)):
                    changed = replace(after, boundary=replace(after.boundary, facts=offered),
                                      policies=(*after.policies, hidden_policy[1]))
                    self.assertEqual(delta.compare(a, changed, authority=pinned), baseline)
        self.assertTrue(hashed.call_args_list)
        self.assertEqual({(call.args[0].group, call.args[0].key) for call in hashed.call_args_list}, {U1, VIA})

    def test_unverifiable_body_at_an_allowed_source_is_local_and_not_self_authorizing(self):
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        after = frame(LATE, (replace(NORMAL[0], in_pad=True),), ("filled_via",),
                      facts=(fact(LATE, U1, "known"), fact(LATE, VIA, "forbidden"),
                             fact(LATE, FILL, "allowed")))
        pin = delta.Authority(grant(a, 10), grant(after, 20), (U1, VIA, FILL))
        fill, = [f for f in after.boundary.facts if (f.group, f.key) == FILL]
        altered = replace(fill, value={"not JSON-normalized": {5}})
        without = tuple(f for f in after.boundary.facts if (f.group, f.key) != FILL)
        missing = replace(after, boundary=replace(after.boundary, facts=without))
        supplied = replace(after, boundary=replace(after.boundary, facts=(*without, altered)))
        got = self.read(a, supplied, auth=pin)
        self.assertEqual(got, self.read(a, missing, auth=pin))
        statuses = {row["key"]: row["status"] for row in got["after"]["dependencies"]}
        self.assertEqual((got["after"]["status"], statuses[VIA], statuses[FILL]), ("REJECT", "REJECT", "HOLD"))
        extra = replace(after, boundary=replace(after.boundary, facts=(altered, *after.boundary.facts)))
        self.assertEqual(self.read(a, extra, auth=pin), self.read(a, after, auth=pin))

    def test_independent_complete_extra_sheet_proves_its_delta_without_promoting_missing_drills(self):
        finish = ("manufacturing", "process:controlled_surface_finish")
        grants = (*ALL, finish)

        def package(point, drills, extras, coverage):
            return frame(point, drills, extras, coverage=coverage, facts=tuple(
                fact(point, k, "known" if k == U1 else "allowed") for k in grants))

        extra_features = ("filled_via", "controlled_surface_finish")
        both = package(LATE, DENSE, extra_features, (True, True))
        actual = b.preflight(both.boundary, both.action)
        self.assertEqual(actual["status"], "COMPARABLE")
        self.assertEqual(set(actual["candidate"]["required_processes"]),
                         {"blind", "buried", "plated_slot", "via_in_pad", *extra_features})
        keys = (FILL, finish)
        added = tuple(dict(key=k, before="NOT_REQUIRED", after="COMPARABLE", reason="dependency_changed")
                      for k in sorted(keys))
        removed = tuple(dict(key=k, before="COMPARABLE", after="NOT_REQUIRED", reason="dependency_changed")
                        for k in sorted(keys))
        incomplete_before = package(EARLY, NORMAL, (), (False, True))
        before_review = self.read(incomplete_before, both, allowed=grants)
        self.assertEqual((before_review["before"]["status"], before_review["status"], before_review["changes"]),
                         ("HOLD", "HOLD", added))
        old_full = package(EARLY, DENSE, extra_features, (True, True))
        incomplete_after = package(LATE, NORMAL, (), (False, True))
        after_review = self.read(old_full, incomplete_after, allowed=grants)
        self.assertEqual((after_review["after"]["status"], after_review["status"], after_review["changes"]),
                         ("HOLD", "HOLD", removed))

        for coverage in ((True, False), (False, False)):
            with self.subTest(coverage=coverage):
                not_known = package(EARLY, NORMAL, (), coverage)
                self.assertEqual(self.read(not_known, both, allowed=grants)["changes"], ())
                after_incomplete = package(LATE, NORMAL, (), coverage)
                self.assertEqual(self.read(old_full, after_incomplete, allowed=grants)["changes"], ())

        # R00 permits a drill-derived key to appear in "extra_features" and
        # reports it as such. That does not prove its absence from unseen
        # drills on the other side.
        listed = package(LATE, NORMAL, ("via_in_pad", "plated_slot", "blind", "buried"), (True, True))
        deps = {row["key"]: row["reasons"] for row in b.preflight(listed.boundary, listed.action)["dependencies"]}
        for group, key in (VIA, SLOT, BLIND, BURIED):
            self.assertEqual(deps[key], ["candidate.extra_features"])
        self.assertEqual(self.read(incomplete_before, listed, allowed=grants)["changes"], ())

    def test_genuine_unplated_shape_leaves_independent_extra_inventory_usable(self):
        finish = ("manufacturing", "process:finish_S3")
        scope = (U1, SLOT, finish)
        slot = replace(NORMAL[0], plated=False, slot=True)
        a = frame(EARLY, (slot,), facts=(fact(EARLY, U1, "known"),))
        z = frame(LATE, NORMAL, ("finish_S3",), facts=(fact(LATE, U1, "known"), fact(LATE, finish, "allowed")))
        self.assertEqual(b.preflight(a.boundary, a.action)["candidate"]["required_processes"], [])
        self.assertEqual(b.preflight(z.boundary, z.action)["candidate"]["required_processes"], ["finish_S3"])
        added = self.read(a, z, allowed=scope)
        self.assertEqual((added["status"], added["before"]["gaps"], added["changes"]), (
            "HOLD", ("not_represented_by_preflight",),
            (dict(key=finish, before="NOT_REQUIRED", after="COMPARABLE", reason="dependency_changed"),)))
        prior = frame(EARLY, NORMAL, ("finish_S3",),
                      facts=(fact(EARLY, U1, "known"), fact(EARLY, finish, "allowed")))
        now = frame(LATE, (slot,), facts=(fact(LATE, U1, "known"),))
        removed = self.read(prior, now, allowed=scope)
        self.assertEqual((removed["status"], removed["changes"]), ("HOLD",
            (dict(key=finish, before="COMPARABLE", after="NOT_REQUIRED", reason="dependency_changed"),)))
        partial = replace(now, inventory=replace(now.inventory, extras_complete=False))
        self.assertEqual(self.read(prior, partial, allowed=scope)["changes"], ())
        plated = frame(EARLY, (replace(slot, plated=True),),
                       facts=(fact(EARLY, U1, "known"), fact(EARLY, SLOT, "allowed")))
        self.assertEqual(b.preflight(plated.boundary, plated.action)["candidate"]["required_processes"], ["plated_slot"])
        self.assertEqual(self.read(plated, now, allowed=scope)["changes"], ())

    def test_same_key_uses_only_real_r00_decisions_and_preserves_denials(self):
        pad = (replace(NORMAL[0], in_pad=True),)
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        bare = fact(LATE, U1, "known")
        denial = fact(LATE, VIA, "forbidden", origin=source("independent-operations"))
        scope = (U1, VIA)
        for ordinal, (value, state, expected_raw, expected_pair) in enumerate((
                ("forbidden", "confirmed", "REJECT", "REJECT"),
                ("allowed", "proposed", "HOLD", "REJECT"),
                ("beyond-R00", "confirmed", None, "REJECT"),
                ("allowed", "confirmed", "COMPARABLE", "HOLD"))):
            with self.subTest(value=value, state=state):
                other = fact(LATE, VIA, value, state=state, origin=source(f"separate-record-{ordinal}"))
                single = frame(LATE, pad, facts=(bare, other))
                if expected_raw is None:
                    with self.assertRaises(ValueError):
                        b.preflight(single.boundary, single.action)
                else:
                    self.assertEqual(b.preflight(single.boundary, single.action)["status"], expected_raw)
                both = frame(LATE, pad, facts=(bare, denial, other))
                with self.assertRaises(ValueError):
                    b.preflight(both.boundary, both.action)
                proof = delta.Authority(grant(a, 10, complete=scope), grant(both, 20, complete=scope), scope)
                determined = self.read(a, both, auth=proof)
                self.assertEqual(determined["after"]["status"], expected_pair)
                self.assertIn(dict(key=VIA, status=expected_pair), determined["after"]["dependencies"])
                reversed_order = replace(both, boundary=replace(both.boundary, facts=both.boundary.facts[::-1]),
                                         policies=both.policies[::-1])
                self.assertEqual(self.read(a, reversed_order, auth=proof), determined)

    def test_independent_exact_scope_closes_only_its_original_set(self):
        pad = (replace(NORMAL[0], in_pad=True),)
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        base = fact(LATE, U1, "known")
        permit = fact(LATE, VIA, "allowed", origin=source("process-approval"))
        denial = fact(LATE, VIA, "forbidden", origin=source("process-prohibition"))
        other = fact(LATE, FILL, "forbidden", origin=source("hidden-origin"))
        complete = frame(LATE, pad, facts=(base, permit, denial, other))
        visible_permit = replace(complete, boundary=replace(complete.boundary, facts=(base[0], permit[0])),
                                 policies=(base[1], permit[1]))
        visible_deny = replace(complete, boundary=replace(complete.boundary, facts=(base[0], denial[0])),
                               policies=(base[1], denial[1]))
        keys = (U1, VIA)
        before = grant(a, 10, complete=keys)
        same_key_set = grant(complete, 20, complete=keys)
        pin = delta.Authority(before, same_key_set, keys)
        self.assertEqual(b.preflight(visible_permit.boundary, visible_permit.action)["status"], "COMPARABLE")
        self.assertEqual(self.read(a, visible_permit, auth=pin)["after"]["dependencies"],
                         (dict(key=VIA, status="HOLD"), dict(key=U1, status="COMPARABLE")))
        self.assertEqual(self.read(a, visible_deny, auth=pin)["status"], "REJECT")

        # This separate issuer observed only the live permission at this
        # exact key before delivery, and certified that set as complete.
        permitted = grant(visible_permit, 20, complete=keys)
        granted = delta.Authority(before, permitted, keys)
        allowed = self.read(a, visible_permit, auth=granted)
        self.assertEqual(allowed["status"], "COMPARABLE")
        # A truly private extra registered raw fact has no role here,
        # even when it is missing, hashable, or reordered.
        hidden_moved = replace(permitted, policy_sha256=tuple(reversed(
            (*permitted.policy_sha256, delta.policy_fingerprint(*other)))))
        self.assertEqual(self.read(a, visible_permit, auth=replace(granted, after=hidden_moved)), allowed)
        opaque = replace(other[0], group={"masked": 1}, value={"opaque": {2}})
        offered = replace(visible_permit, boundary=replace(visible_permit.boundary,
                          facts=(opaque, *visible_permit.boundary.facts)))
        self.assertEqual(self.read(a, offered, auth=replace(granted, after=hidden_moved)), allowed)

        for wrong in (replace(permitted, policy_scopes=()),
                      replace(permitted, policy_scopes=tuple(
                          replace(s, checked_at=19) if s.key == VIA else s for s in permitted.policy_scopes)),
                      replace(permitted, policy_sha256=tuple(h for h in permitted.policy_sha256
                              if h != delta.policy_fingerprint(*permit)))):
            observed = self.read(a, visible_permit, auth=replace(granted, after=wrong))
            self.assertIn(dict(key=VIA, status="HOLD"), observed["after"]["dependencies"])
            if wrong.policy_scopes:
                self.assertIn(dict(key=U1, status="COMPARABLE"), observed["after"]["dependencies"])

        # With only old digest pins the visible positive is inconclusive,
        # whether the omitted raw pin belongs to this key or another key.
        old = delta.Authority(before, replace(permitted, policy_scopes=()), keys)
        for opaque_pins in (permitted.policy_sha256, same_key_set.policy_sha256, hidden_moved.policy_sha256):
            comparison = self.read(a, visible_permit, auth=replace(old, after=replace(
                                   old.after, policy_sha256=opaque_pins)))
            self.assertEqual(comparison, self.read(a, visible_permit, auth=old))
            self.assertEqual(comparison["after"]["status"], "HOLD")
        self.assertEqual(self.read(a, visible_deny, auth=replace(pin, after=replace(
                                  pin.after, policy_scopes=())))["status"], "REJECT")


    def test_unusable_exact_key_completeness_cannot_mask_independently_pinned_hard_denial(self):
        keys = (U1, VIA)
        pad = (replace(NORMAL[0], in_pad=True),)
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "verified envelope"),))
        origin = source("separate-current-denial")
        denial = fact(LATE, VIA, "forbidden", origin=origin)
        z = frame(LATE, pad, facts=(fact(LATE, U1, "verified envelope"), denial))
        approved = grant(z, 20, complete=(U1,))
        auth = delta.Authority(grant(a, 10, complete=keys), approved, keys)
        actual = b.preflight(z.boundary, z.action)
        self.assertEqual((actual["status"], actual["denied"]), ("REJECT", [VIA]))
        baseline = self.read(a, z, auth=auth)
        self.assertEqual(baseline["after"]["status"], "REJECT")

        def registration(row):
            return delta.PolicyRegistration(row[1], delta.policy_fingerprint(*row))

        want = registration(denial)
        dangling = registration(fact(LATE, VIA, "allowed", origin=source("not-in-independent-digest-list")))
        nonindependent = registration(fact(LATE, VIA, "allowed", origin=z.inventory.origin))
        expired = registration(fact(LATE, VIA, "allowed", origin=source("historical", expires=20)))
        inactive = registration(fact(LATE, VIA, "allowed", origin=source("withdrawn", withdrawn=True)))
        cases = {
            "wrong time": (delta.PolicyScope(LATE, 19, VIA, (want,)), ()),
            "future time": (delta.PolicyScope(LATE, 21, VIA, (want,)), ()),
            "other candidate": (delta.PolicyScope(replace(LATE, candidate_id="another candidate"), 20, VIA, ()), ()),
            "other revision": (delta.PolicyScope(replace(LATE, revision="foreign revision"), 20, VIA, ()), ()),
            "one original not independently pinned": (delta.PolicyScope(LATE, 20, VIA, (want, dangling)), ()),
            "only geometry": (delta.PolicyScope(LATE, 20, VIA, (nonindependent,)), (nonindependent.fact_sha256,)),
            "expired": (delta.PolicyScope(LATE, 20, VIA, (expired,)), (expired.fact_sha256,)),
            "withdrawn": (delta.PolicyScope(LATE, 20, VIA, (inactive,)), (inactive.fact_sha256,)),
            "empty": (delta.PolicyScope(LATE, 20, VIA, ()), ()),
        }
        for name, (scope, more_pins) in cases.items():
            with self.subTest(declaration=name):
                anchor = replace(approved, policy_sha256=approved.policy_sha256 + more_pins,
                                 policy_scopes=(*approved.policy_scopes, scope))
                with patch.object(b, "preflight", wraps=b.preflight) as actual_preflight:
                    self.assertEqual(self.read(a, z, auth=replace(auth, after=anchor)), baseline)
                self.assertEqual(actual_preflight.call_count, 2)
                self.assertIn(denial[0], actual_preflight.call_args.args[0].facts)

    def test_exact_complete_live_set_distinguishes_history_and_true_current_conflict(self):
        keys = (U1, VIA)
        pad = (replace(NORMAL[0], in_pad=True),)
        a = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        envelope = fact(LATE, U1, "known")
        allowed = fact(LATE, VIA, "allowed", origin=source("current-approval"))
        policy = source("independent-prior-prohibition")
        historical = fact(LATE, VIA, "forbidden", origin=replace(policy, withdrawn=True))
        current = fact(LATE, VIA, "forbidden", origin=policy)
        self.assertEqual(b.preflight(frame(LATE, pad, facts=(envelope, allowed)).boundary,
                                     frame(LATE, pad, facts=(envelope, allowed)).action)["status"], "COMPARABLE")
        history = frame(LATE, pad, facts=(envelope, allowed, historical))
        active_conflict = frame(LATE, pad, facts=(envelope, allowed, current))
        tape = grant(a, 10, complete=keys)
        old = grant(history, 20, complete=keys)
        self.assertEqual(self.read(a, history, auth=delta.Authority(tape, old, keys))["status"], "COMPARABLE")
        flat = replace(old, policy_scopes=())
        self.assertEqual(self.read(a, history, auth=delta.Authority(tape, flat, keys))["status"], "HOLD")
        auth = delta.Authority(tape, grant(active_conflict, 20, complete=keys), keys)
        self.assertEqual(self.read(a, active_conflict, auth=auth)["status"], "HOLD")
        omitted = frame(LATE, pad, facts=(envelope, allowed))
        self.assertEqual(self.read(a, omitted, auth=auth)["status"], "HOLD")
        singled = frame(LATE, pad, facts=(envelope, current))
        self.assertEqual(b.preflight(singled.boundary, singled.action)["status"], "REJECT")
        self.assertEqual(self.read(a, singled, auth=auth)["status"], "REJECT")

    def test_usable_same_key_scope_cannot_hide_a_separately_pinned_current_denial(self):
        keys = (U1, VIA)
        pad = (replace(NORMAL[0], in_pad=True),)
        before = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        envelope = fact(LATE, U1, "known")
        allow = fact(LATE, VIA, "allowed", origin=source("complete-issuer-approval", starts=20))
        prohibit = fact(LATE, VIA, "forbidden", origin=source("separate-hard-prohibition", starts=20))
        positive = frame(LATE, pad, facts=(envelope, allow))
        negative = frame(LATE, pad, facts=(envelope, prohibit))
        before_pin, allow_pin = grant(before, 10, complete=keys), grant(positive, 20, complete=keys)
        approved = delta.Authority(before_pin, allow_pin, keys)
        self.assertEqual((b.preflight(positive.boundary, positive.action)["status"],
                          b.preflight(negative.boundary, negative.action)["status"]), ("COMPARABLE", "REJECT"))
        self.assertEqual(self.read(before, positive, auth=approved)["status"], "COMPARABLE")
        both = frame(LATE, pad, facts=(envelope, allow, prohibit))
        with self.assertRaises(ValueError):
            b.preflight(both.boundary, both.action)  # R00 accepts one normalized row per key.
        same_key = replace(allow_pin, policy_sha256=(*allow_pin.policy_sha256, delta.policy_fingerprint(*prohibit)))
        conflict_pin = replace(approved, after=same_key)
        self.assertEqual(self.read(before, both, auth=approved), self.read(before, positive, auth=approved))
        for reverse in (False, True):
            order = (envelope, prohibit, allow) if reverse else (envelope, allow, prohibit)
            offered = frame(LATE, pad, facts=order)
            out = self.read(before, offered, auth=conflict_pin)
            self.assertEqual(out["after"]["status"], "HOLD")
            self.assertIn(dict(key=VIA, status="HOLD"), out["after"]["dependencies"])
            self.assertNotIn("separate-hard-prohibition", repr(out))
        missing_approval = self.read(before, negative, auth=conflict_pin)
        self.assertEqual((missing_approval["status"], missing_approval["after"]["status"]),
                         ("REJECT", "REJECT"))

        actual_origin = prohibit[1].origin
        for origin in (replace(actual_origin, withdrawn=True), replace(actual_origin, expires_at=20, effective_from=0),
                       replace(actual_origin, effective_from=21)):
            noncurrent = fact(LATE, VIA, "forbidden", origin=origin)
            held = replace(allow_pin, policy_sha256=(*allow_pin.policy_sha256, delta.policy_fingerprint(*noncurrent)))
            historical = frame(LATE, pad, facts=(envelope, allow, noncurrent))
            self.assertEqual(self.read(before, historical, auth=replace(approved, after=held)),
                             self.read(before, positive, auth=approved))
        other_point = fact(replace(LATE, candidate_id="other candidate"), VIA, "forbidden",
                           origin=actual_origin)
        invalid_pin = replace(allow_pin, policy_sha256=(*allow_pin.policy_sha256,
                                                      delta.policy_fingerprint(*other_point)))
        alien = frame(LATE, pad, facts=(envelope, allow, other_point))
        self.assertEqual(self.read(before, alien, auth=replace(approved, after=invalid_pin)),
                         self.read(before, positive, auth=approved))

    def test_unregistered_affirmative_evidence_cannot_replace_registered_approval(self):
        keys = (U1, VIA)
        pad = (replace(NORMAL[0], in_pad=True),)
        before = frame(EARLY, NORMAL, facts=(fact(EARLY, U1, "known"),))
        envelope = fact(LATE, U1, "known")
        allow = fact(LATE, VIA, "allowed", origin=source("outside-scoped-list-permit"))
        draft = fact(LATE, VIA, "allowed", state="proposed", origin=source("registered-draft"))
        deny = fact(LATE, VIA, "forbidden", origin=source("registered-hard-denial"))
        before_pin = grant(before, 10, complete=keys)
        for scoped_row, actual_result in ((draft, "HOLD"), (deny, "REJECT")):
            with self.subTest(scoped_status=actual_result):
                registered = frame(LATE, pad, facts=(envelope, scoped_row))
                after_pin = grant(registered, 20, complete=keys)
                self.assertEqual(b.preflight(registered.boundary, registered.action)["status"], actual_result)
                extra = frame(LATE, pad, facts=(envelope, scoped_row, allow))
                current = replace(after_pin, policy_sha256=(*after_pin.policy_sha256, delta.policy_fingerprint(*allow)))
                result = self.read(before, extra, auth=delta.Authority(before_pin, current, keys))
                # A real opposing decision can stop a REJECT, but a draft
                # plus an outside-registration approval cannot create a PASS.
                self.assertEqual((result["after"]["status"], result["after"]["dependencies"][0]),
                                 ("HOLD", dict(key=VIA, status="HOLD")))
