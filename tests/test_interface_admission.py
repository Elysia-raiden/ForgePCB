"""X02/Y01: actual historical lock and R00 boundary entries, synthetic only."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary, boundary_questions, interface_admission as admission, interface_locks, lock_explain
from forgepcb.identity import Pin
from forgepcb.identity_history import Revision
from forgepcb.interface_locks import Edit, Net
from forgepcb.source_checks import Source
import test_lock_explain as support


EXPOSURE = ("protection", "exposure:mapped-port")
RESPONSIBILITY = ("protection", "responsibility:mapped-port:external")
GROUND = ("electrical", "grounding:mapped-port:external")
SIGNAL = ("electrical", "signal:mapped-port:external")


def fact(key, value, *, state="confirmed", mode="cold"):
    return boundary.Fact(*key, value, state, "boundary:independent", "owner", (mode,),
                         "frame-change", "before-review")


class InterfaceAdmissionTests(TestCase):
    def setUp(self):
        sample = support.LockExplainTests()
        sample.setUp()
        self.sample = sample
        self.scope = admission.Scope("lock-project", "r1", "r2", "cold", support.PATH, sample.pid, "mapped-port")
        self.binding = admission.PortBinding(self.scope, ("01", "1"),
                                             Source("independent-port-register", "v2", "4" * 64), "port-A")
        self.parent = replace(sample.limits, facts=(*sample.limits.facts, fact(EXPOSURE, "internal")))
        self.current = boundary.Boundary("lock-project", "r2", (fact(EXPOSURE, "external"),
                                                               fact(SIGNAL, "checked")))
        self.base = self.observation()

    def observation(self, after=None, **changes):
        after = self.sample.new if after is None else after
        return admission.LockObservation(**(dict(
            before=self.sample.old, after=after, locks=self.sample.locks, history=self.sample.history,
            candidate=Revision(after.revision, 2, self.sample.head, after.logical), now=10) | changes))

    def authority(self, observation=None, **changes):
        obs = self.base if observation is None else observation
        return admission.Authority(**(dict(scope=self.scope, binding_sha256=self.binding.fingerprint,
                                          before_view_sha256=obs.before.fingerprint(),
                                          after_view_sha256=obs.after.fingerprint(),
                                          parent_boundary_sha256=admission.boundary_digest(self.parent),
                                          current_boundary_sha256=admission.boundary_digest(self.current)) | changes))

    def check(self, obs=None, **changes):
        obs = self.base if obs is None else obs
        args = dict(parent_boundary=self.parent, current_boundary=self.current,
                    authority=self.authority(obs)) | changes
        binding = args.pop("binding", self.binding)
        return admission.review(obs, binding, **args)

    def test_actual_entries_use_parent_lock_and_current_scoped_exposure_review(self):
        prior = self.sample.history.dumps()
        with (patch.object(lock_explain, "explain", wraps=lock_explain.explain) as lock,
              patch.object(boundary_questions, "project", wraps=boundary_questions.project) as questions,
              patch.object(boundary, "preflight", wraps=boundary.preflight) as preflight):
            result = self.check()
        lock.assert_called_once()
        self.assertIs(lock.call_args.args[3], self.parent)
        self.assertEqual(questions.call_count, 2)
        seen = [(c.args[0], c.args[1], c.args[2][0].action) for c in questions.call_args_list]
        self.assertEqual([(b.revision, s.revision, s.mode, a.interface) for b, s, a in seen],
                         [("r1", "r1", "cold", "mapped-port"), ("r2", "r2", "cold", "mapped-port")])
        self.assertEqual([type(c.args[1]) for c in preflight.call_args_list],
                         [boundary.CheckPermission, boundary.ReviewInterface, boundary.ReviewInterface])
        self.assertEqual(result["whole_lock_gate"]["status"], "PASS")
        self.assertEqual(result["local_lock"]["status"], "NO_LOCAL_BLOCKER_OBSERVED")
        self.assertEqual(result["parent_interface"]["actions"][0]["status"], "COMPARABLE")
        self.assertEqual(result["current_interface"]["actions"][0]["status"], "HOLD")
        self.assertEqual({q["dependency"] for q in result["current_interface"]["questions"]},
                         {RESPONSIBILITY, GROUND})
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["authorizes_execution"])
        self.assertEqual(result["physical_verification"], "UNKNOWN")
        self.assertEqual(self.sample.history.dumps(), prior)

    def test_confirmed_current_review_is_not_evidence_of_parent_interface_coverage(self):
        complete_current = replace(self.current, facts=(*self.current.facts, fact(RESPONSIBILITY, "checked"),
                                                        fact(GROUND, "checked")))
        current_sha = admission.boundary_digest(complete_current)
        normal = self.check(current_boundary=complete_current,
                            authority=self.authority(current_boundary_sha256=current_sha))
        self.assertEqual((normal["status"], normal["parent_interface"]["actions"][0]["status"],
                          normal["current_interface"]["actions"][0]["status"]),
                         ("REVIEWABLE", "COMPARABLE", "COMPARABLE"))

        # Same current evidence and lock request. Each parent is independently
        # pinned to the right version, so R00 itself must identify the old gap.
        old_external = replace(self.sample.limits, facts=(*self.sample.limits.facts,
                               fact(EXPOSURE, "external"), fact(RESPONSIBILITY, "checked"),
                               fact(SIGNAL, "checked"), fact(GROUND, "checked")))
        old_cases = (
            (self.parent, self.sample.limits, EXPOSURE),
            (self.parent, replace(self.sample.limits, facts=(*self.sample.limits.facts,
                                                            fact(EXPOSURE, "internal", mode="hot"))), EXPOSURE),
            (old_external, replace(old_external, facts=old_external.facts[:-1]), GROUND),
        )
        for old_complete, old, missing in old_cases:
            with self.subTest(missing=missing):
                control = self.check(parent_boundary=old_complete, current_boundary=complete_current,
                                     authority=self.authority(
                                         parent_boundary_sha256=admission.boundary_digest(old_complete),
                                         current_boundary_sha256=current_sha))
                self.assertEqual(control["status"], "REVIEWABLE")
                trusted = self.authority(parent_boundary_sha256=admission.boundary_digest(old),
                                         current_boundary_sha256=current_sha)
                actual = self.check(parent_boundary=old, current_boundary=complete_current, authority=trusted)
                self.assertEqual(actual["status"], "UNKNOWN")
                self.assertEqual(actual["issues"], ("parent_interface_evidence_incomplete",))
                self.assertEqual(actual["parent_interface"]["actions"][0]["status"], "HOLD")
                self.assertEqual(tuple(q["dependency"] for q in actual["parent_interface"]["questions"]), (missing,))
                self.assertEqual(actual["current_interface"], normal["current_interface"])
                self.assertEqual(actual["current_interface"]["can_continue"], ("selected-interface",))
                self.assertEqual(actual["local_lock"], normal["local_lock"])
                self.assertEqual(actual["whole_lock_gate"], control["whole_lock_gate"])
                self.assertFalse(actual["write_authorized"])
                self.assertFalse(actual["authorizes_execution"])

    def test_real_global_shared_net_blocker_does_not_borrow_parent_coverage_or_modify_selected_pins(self):
        after = self.sample.observed(self.sample.new, key=support.PEER, pins={"01": Pin("a"), "1": Pin("d")})
        obs = self.observation(after)
        current = replace(self.current, facts=(*self.current.facts, fact(RESPONSIBILITY, "checked"),
                                              fact(GROUND, "checked")))
        trusted = self.authority(obs, parent_boundary_sha256=admission.boundary_digest(self.sample.limits),
                                 current_boundary_sha256=admission.boundary_digest(current))
        actual = self.check(obs, parent_boundary=self.sample.limits, current_boundary=current, authority=trusted)
        self.assertEqual((actual["status"], actual["parent_interface"]["actions"][0]["status"],
                          actual["current_interface"]["actions"][0]["status"]),
                         ("BLOCKED", "HOLD", "COMPARABLE"))
        self.assertIn("parent_interface_evidence_incomplete", actual["issues"])
        self.assertIn("outside_whitelist", actual["whole_lock_gate"]["blockers"])
        self.assertEqual(actual["local_lock"]["blockers"], ("outside_whitelist",))
        self.assertEqual([(p["pin"], p["changed_fields"]) for p in actual["local_lock"]["pins"]],
                         [("01", []), ("1", [])])
        self.assertEqual([(c["kind"], c["object_id"]) for c in actual["local_lock"]["changes"]], [("net", "a")])

    def test_other_connector_failure_remains_global_not_selected_pin_error(self):
        other = (*support.PEER, "01")
        after = replace(self.base.after, external=self.base.after.external | {
            other: replace(self.sample.rx, role="private-other-port-role")})
        result = self.check(self.observation(after))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["whole_lock_gate"]["blockers"], ["pinout"])
        self.assertEqual(result["local_lock"]["status"], "NO_LOCAL_BLOCKER_OBSERVED")
        self.assertEqual(result["local_lock"]["blockers"], ())
        self.assertEqual([p["status"] for p in result["local_lock"]["pins"]], ["PASS", "PASS"])
        self.assertEqual(result["current_interface"]["actions"][0]["status"], "HOLD")
        self.assertNotIn("private-other-port-role", json.dumps(result))
        self.assertNotIn("sheet-b", json.dumps(result))

    def test_legitimate_display_edit_is_not_an_electrical_change_or_an_approval(self):
        after = self.sample.observed(self.sample.new, ref="customer-facing-J21")
        locks = self.sample.changed_locks(Edit("ref", self.scope.persistent_id, "J7", "customer-facing-J21",
                                               self.scope.instance))
        legal = self.observation(after, locks=locks, permit=self.sample.permit(locks, after))
        resolved = replace(self.current, facts=(fact(EXPOSURE, "internal"),
                                                fact(("permissions", "write"), "forbidden")))
        result = self.check(legal, current_boundary=resolved,
                            authority=self.authority(legal, current_boundary_sha256=admission.boundary_digest(resolved)))
        self.assertEqual((result["status"], result["whole_lock_gate"]["status"],
                          result["whole_lock_gate"]["permit_status"]), ("REVIEWABLE", "PASS", "CURRENT"))
        self.assertEqual(result["connector"]["after"]["ref"], "customer-facing-J21")
        local = result["local_lock"]
        self.assertEqual([k for k, enabled in local["categories"].items() if enabled], ["label"])
        self.assertEqual([row["changed_fields"] for row in local["pins"]], [[], []])
        self.assertEqual(local["status"], "NO_LOCAL_BLOCKER_OBSERVED")
        self.assertFalse(result["write_authorized"])
        # Removing only the separate write permit remains a global failure,
        # not a newly inferred per-pin fault.
        lack = self.check(replace(legal, permit=None))
        self.assertEqual((lack["status"], lack["whole_lock_gate"]["blockers"]), ("BLOCKED", ["missing_permit"]))
        self.assertEqual(lack["local_lock"]["status"], "NO_LOCAL_BLOCKER_OBSERVED")

    def test_same_count_exchange_with_approved_nets_still_fails_exact_pins(self):
        swapped = self.sample.observed(self.sample.new, pins={"01": Pin("b"), "1": Pin("a")})
        x, y = (*self.scope.connector, "01"), (*self.scope.connector, "1")
        edits = (Edit("net", "a", Net(self.sample.rx, (x,)), Net(self.sample.rx, (y,))),
                 Edit("net", "b", Net(self.sample.tx, (y,)), Net(self.sample.tx, (x,))))
        locks = self.sample.changed_locks(*edits)
        data = self.observation(swapped, locks=locks, permit=self.sample.permit(locks, swapped))
        result = self.check(data)
        self.assertEqual(result["whole_lock_gate"]["blockers"], ["pinout"])
        self.assertEqual((result["status"], result["local_lock"]["status"]), ("BLOCKED", "BLOCKED"))
        pins = result["local_lock"]["pins"]
        self.assertEqual([(p["pin"], p["before"]["net_id"], p["after"]["net_id"], p["status"]) for p in pins],
                         [("01", "a", "b", "FAIL"), ("1", "b", "a", "FAIL")])
        self.assertEqual(result["local_lock"]["blockers"], ("pinout",))
        self.assertNotIn("endpoints", json.dumps(result))

    def test_selected_unwhitelisted_change_is_local_but_permit_failure_is_not(self):
        changed = replace(self.base.after, poses=self.base.after.poses | {
            support.JACK: replace(self.sample.pose, face="back")})
        result = self.check(self.observation(changed))
        self.assertEqual(set(result["whole_lock_gate"]["blockers"]), {"outside_whitelist", "missing_permit"})
        self.assertEqual(result["local_lock"]["blockers"], ("outside_whitelist",))
        self.assertTrue(result["local_lock"]["categories"]["pose"])
        self.assertTrue(all(p["status"] == "PASS" for p in result["local_lock"]["pins"]))
        self.assertFalse(result["authorizes_execution"])

    def test_bad_mapping_of_label_object_port_or_literal_pin_cannot_consume_boundary(self):
        wrong_object = replace(self.binding, scope=replace(self.scope, instance=support.OTHER,
                                                           persistent_id="J7"))
        wrong_port = replace(self.binding, scope=replace(self.scope, interface="unrelated-port"))
        wrong_pin = replace(self.binding, pins=("001", "1"))
        for altered, why, pin in ((wrong_object, "port_mapping_mismatch", wrong_object.fingerprint),
                                  (wrong_port, "port_mapping_mismatch", wrong_port.fingerprint),
                                  (wrong_pin, "port_pin_scope_mismatch", wrong_pin.fingerprint),
                                  (replace(self.binding, locator="other"), "port_mapping_mismatch",
                                   self.binding.fingerprint)):
            with self.subTest(why=why), patch.object(boundary_questions, "project") as review:
                result = self.check(binding=altered, authority=self.authority(binding_sha256=pin))
                review.assert_not_called()
                self.assertEqual((result["status"], result["whole_lock_gate"]["status"]), ("UNKNOWN", "PASS"))
                self.assertIn(why, result["issues"])
                self.assertIsNone(result["interface"])
                self.assertIsNone(result["current_interface"])
                self.assertNotIn("unrelated-port", json.dumps(result))

    def test_missing_or_wrong_revision_source_stays_unknown_without_erasing_lock_observation(self):
        with patch.object(boundary_questions, "project", wraps=boundary_questions.project) as project:
            absent = self.check(current_boundary=None)
            project.assert_called_once()
        self.assertEqual((absent["status"], absent["whole_lock_gate"]["status"]), ("UNKNOWN", "PASS"))
        self.assertIn("current_boundary_source_missing", absent["issues"])
        self.assertEqual(absent["parent_interface"]["actions"][0]["status"], "COMPARABLE")
        self.assertIsNone(absent["current_interface"])

        wrong = self.check(current_boundary=self.parent,
                           authority=self.authority(current_boundary_sha256=admission.boundary_digest(self.parent)))
        self.assertIn("current_boundary_scope_mismatch", wrong["issues"])
        self.assertIsNone(wrong["current_interface"])
        unpinned = self.check(authority=self.authority(after_view_sha256=None))
        self.assertEqual((unpinned["whole_lock_gate"]["status"], unpinned["local_lock"]["status"]),
                         ("PASS", "UNKNOWN"))
        self.assertEqual(unpinned["local_lock"]["pins"], ())
        self.assertIsNone(unpinned["current_interface"])
        self.assertIn("port_identity_unverified", unpinned["issues"])
        with patch.object(boundary_questions, "project") as forbidden:
            no_lock = admission.review(None, self.binding, parent_boundary=self.parent,
                                       current_boundary=self.current, authority=self.authority())
            forbidden.assert_not_called()
        self.assertEqual((no_lock["status"], no_lock["whole_lock_gate"]), ("UNKNOWN", None))
        self.assertIn("lock_source_missing", no_lock["issues"])

    def test_only_facts_for_the_explicit_current_mode_count(self):
        no_current = replace(self.current, facts=tuple(replace(f, modes=("hot",)) for f in self.current.facts))
        result = self.check(current_boundary=no_current,
                            authority=self.authority(current_boundary_sha256=admission.boundary_digest(no_current)))
        self.assertEqual(result["status"], "HOLD")
        questions = result["current_interface"]["questions"]
        self.assertEqual([q["dependency"] for q in questions], [EXPOSURE])
        self.assertIsNone(questions[0]["origin"])  # no cross-mode observation
        drift = self.observation(replace(self.base.after, mode="hot"))
        with (patch.object(lock_explain, "explain") as lock,
              patch.object(boundary_questions, "project") as project):
            result = self.check(drift)
        lock.assert_not_called()
        project.assert_not_called()
        self.assertEqual((result["status"], result["issues"]), ("UNKNOWN", ("lock_scope_mismatch",
                                                                            "port_identity_unverified")))
