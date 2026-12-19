"""X02 through real interface/preflight and same-candidate assembly declaration."""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_plan, connector_population as population, interface_admission
from forgepcb.assembly_demand import NativeObservation, plan_digest
from forgepcb.interface_locks import Edit
from forgepcb.source_checks import Source
from test_interface_admission import EXPOSURE, fact
import test_interface_admission as interface_fixture
from test_lock_explain import JACK, PEER


ASSEMBLY_REVISION = "a" * 64
SELECTED, OTHER = "local-connector-pcb-uid", "private-other-assembly-uid"
MAP_SOURCE = Source("independent connector-to-assembly register", "r3", "6" * 64)
POLICY_SOURCE = Source("independent connector population policy", "r2", "7" * 64)


class ConnectorPopulationTests(TestCase):
    def setUp(self):
        self.interface = interface_fixture.InterfaceAdmissionTests()
        self.interface.setUp()
        self.interface.current = replace(self.interface.current, facts=(fact(EXPOSURE, "internal"),))

    def case(self, *, locks=None, state="FIT", installation="hand", side="T",
             other_state="DNP", other_label="PRIVATE-OTHER-J17", selected_uid=SELECTED,
             variant="cold-build", requirement=True, global_status=False):
        locks = self.interface.base if locks is None else locks
        authority = self.interface.authority(locks)
        target = population.Target(self.interface.scope, authority.after_view_sha256, ASSEMBLY_REVISION, variant)
        binding = population.ConnectorBinding(target, JACK[1], SELECTED, MAP_SOURCE, "independent row 18")
        # The test issuer registers the stable cross-map and PCB IDs
        # separately. The assembly display names intentionally do not match
        # the lock observation's two same-named hierarchy instances.
        design = dict(revision=ASSEMBLY_REVISION, variant=variant, parts=[
            dict(id="PCB-SELECTED-J55", object_id=selected_uid, footprint=dict(name="two-pin")),
            dict(id=other_label, object_id=OTHER, footprint=dict(name="private-twelve-pin"))],
            pcb=dict(place={"PCB-SELECTED-J55": (10, -5, 90), other_label: (20, 5, 270)}),
            assembly=dict(revision=ASSEMBLY_REVISION, variant=variant, coordinates=dict(
                frame="native_top", length_unit="mil", angle_unit="deg"), items=[
                dict(object_id=selected_uid, state=state, installation=installation, layer=side),
                dict(object_id=OTHER, state=other_state,
                     installation="machine" if other_state == "FIT" else None, layer="B")]))
        native = NativeObservation(target.interface.project_id, ASSEMBLY_REVISION, (
            (other_label, OTHER), ("PCB-SELECTED-J55", selected_uid)))
        actual = assembly_plan.resolve(design, native=dict(native.identities), fingerprint=ASSEMBLY_REVISION)
        holder = population.CaptureAuthority(target, binding.fingerprint, population.native_fingerprint(native),
                                             plan_digest(actual))
        # These expected values belong to the trusted fixture registry. They
        # are not derived from the candidate projection offered to review.
        expected = (population.Observation(target, binding.fingerprint, SELECTED, state, installation, side)
                    if selected_uid == SELECTED else None)
        policy = (population.FitRequirement(target, binding.fingerprint, requirement,
                                             POLICY_SOURCE, "independent rule row 12", 1, 20)
                  if requirement is not None else None)
        permit = population.Authority(target, authority, 10, binding.fingerprint,
                                      expected.fingerprint if expected else None,
                                      policy.fingerprint if policy else None, global_status)
        return locks, binding, design, native, holder, expected, policy, permit

    def capture(self, sample, **settings):
        _, binding, design, native, holder, _, _, _ = sample
        return population.capture(**(dict(design=design, native=native, binding=binding, authority=holder) | settings))

    def check(self, sample, actual, **settings):
        locks, binding, _, _, _, _, requirement, permit = sample
        result = population.review(**(dict(locks=locks, binding=binding, port=self.interface.binding,
                                          observation=actual, requirement=requirement,
                                          authority=permit, parent_boundary=self.interface.parent,
                                          current_boundary=self.interface.current) | settings))
        self.assertFalse(result["write_authorized"] or result["authorizes_execution"] or result["authorizes_release"])
        self.assertEqual(result["physical_verification"], "UNKNOWN")
        rendered = json.dumps(result)
        for text in (OTHER, SELECTED, "private-twelve-pin", "PRIVATE-OTHER-J17", "PCB-SELECTED-J55",
                     self.interface.scope.persistent_id, "independent rule row", "blocked-other-port",
                     "pinout", "read source"):
            self.assertNotIn(text, rendered)
        return result

    def test_required_hand_fit_and_machine_fit_use_actual_assembly_not_machine_table_or_pin_count(self):
        for method in ("hand", "machine"):
            sample = self.case(installation=method, global_status=True)
            original = deepcopy((sample[2], sample[3]))
            ledger = self.interface.sample.history.dumps()
            with patch.object(assembly_plan, "resolve", wraps=assembly_plan.resolve) as resolved:
                observation = self.capture(sample)
            resolved.assert_called_once()
            self.assertEqual(resolved.call_args.kwargs, dict(native=dict(sample[3].identities),
                                                             fingerprint=ASSEMBLY_REVISION))
            self.assertEqual(observation, sample[5])
            with patch.object(interface_admission, "review", wraps=interface_admission.review) as admission:
                report = self.check(sample, observation)
            admission.assert_called_once()
            self.assertEqual((sample[2], sample[3]), original)
            self.assertEqual(self.interface.sample.history.dumps(), ledger)
            self.assertEqual(report["whole_lock_gate"], "PASS")
            self.assertEqual(report["local_lock"], "NO_LOCAL_BLOCKER_OBSERVED")
            self.assertEqual(report["population"], dict(requirement="REQUIRED", declared_state="FIT",
                installation=method, side_check="MATCH", status="SATISFIED"))

    def test_dnp_and_pad_are_only_population_gaps_with_an_independent_must_fit_requirement(self):
        for state in ("DNP", "PAD"):
            for must, expected in ((True, "REQUIRED_NOT_FITTED"), (False, "NOT_REQUIRED"), (None, "UNKNOWN")):
                with self.subTest(state=state, required=must):
                    sample = self.case(state=state, installation=None, requirement=must)
                    observed = self.capture(sample)
                    self.assertEqual(observed, sample[5])
                    report = self.check(sample, observed)
                    self.assertEqual(report["local_lock"], "NO_LOCAL_BLOCKER_OBSERVED")
                    self.assertEqual(report["population"]["declared_state"], state)
                    self.assertEqual(report["population"]["status"], expected)
                    self.assertIsNone(report["population"]["installation"])
        genuinely_required = self.case(state="DNP", installation=None)
        captured = self.capture(genuinely_required)
        revoked = replace(genuinely_required[6], withdrawn=True)
        expired = replace(genuinely_required[6], expires_at=10)
        for inactive in (revoked, expired):
            permit = replace(genuinely_required[7], requirement_sha256=inactive.fingerprint)
            self.assertEqual(self.check(genuinely_required, captured, requirement=inactive, authority=permit)[
                "population"]["status"], "UNKNOWN")
        altered = replace(genuinely_required[6], required=False)
        unauthorized = self.check(genuinely_required, captured, requirement=altered)["population"]
        self.assertEqual(unauthorized, self.check(genuinely_required, captured, requirement=None)["population"])

    def test_current_candidate_replacement_with_same_designator_does_not_inherit_fitted_status(self):
        normal = self.case()
        replaced = self.case(selected_uid="different-native-assembly-uid")
        self.assertEqual(normal[2]["parts"][0]["id"], replaced[2]["parts"][0]["id"])
        replacement_plan = assembly_plan.resolve(replaced[2], native=dict(replaced[3].identities),
                                                 fingerprint=ASSEMBLY_REVISION)
        self.assertEqual([row["state"] for row in replacement_plan["items"]
                          if row["object_id"] == "different-native-assembly-uid"], ["FIT"])
        self.assertIsNone(self.capture(replaced))
        result = self.check(replaced, None)
        self.assertEqual((result["population"]["requirement"], result["population"]["declared_state"],
                          result["population"]["status"]), ("REQUIRED", "UNKNOWN", "UNKNOWN"))
        self.assertEqual(self.check(replaced, normal[5]), result)  # no approved observation on this read
        self.assertIsNone(self.capture(normal, design=replaced[2], native=replaced[3]))
        self.assertIsNone(self.capture(normal, native=replace(normal[3], project_id="other project")))

    def test_face_change_is_a_separate_checked_declaration_and_cannot_bypass_real_lock(self):
        normal = self.case(side="B")
        contradiction = self.check(normal, self.capture(normal))
        self.assertEqual((contradiction["population"]["status"], contradiction["population"]["side_check"],
                          contradiction["local_lock"]), ("SATISFIED", "MISMATCH", "NO_LOCAL_BLOCKER_OBSERVED"))

        previous = self.interface.sample.pose
        back = replace(previous, face="back")
        changed = replace(self.interface.base.after, poses=self.interface.base.after.poses | {JACK: back})
        denied = self.case(locks=self.interface.observation(changed), side="B", global_status=True)
        present = self.check(denied, self.capture(denied))
        self.assertEqual((present["population"]["side_check"], present["local_lock"], present["whole_lock_gate"]),
                         ("MATCH", "BLOCKED", "FAIL"))
        granted = self.interface.sample.changed_locks(
            Edit("pose", self.interface.scope.persistent_id, previous, back, self.interface.scope.instance))
        legal = self.interface.observation(changed, locks=granted,
                                           permit=self.interface.sample.permit(granted, changed))
        success = self.case(locks=legal, side="B", global_status=True)
        allowed = self.check(success, self.capture(success))
        self.assertEqual((allowed["local_lock"], allowed["whole_lock_gate"]),
                         ("NO_LOCAL_BLOCKER_OBSERVED", "PASS"))

    def test_unrelated_real_global_failure_cannot_erase_a_proven_required_population_gap(self):
        base = self.case(state="DNP", installation=None, global_status=True)
        looked = self.interface.base.after
        past = replace(looked, external=looked.external | {
            (*PEER, "01"): replace(self.interface.sample.rx, role="blocked-other-port")})
        hidden = self.case(locks=self.interface.observation(past), state="DNP", installation=None,
                           other_state="FIT", other_label="PRIVATE-DIFFERENT-REF", global_status=True)
        # Both snapshots have independently issued current anchors; the only
        # scoped assembly difference is absent. The real global gate differs.
        a = self.check(base, self.capture(base))
        b = self.check(hidden, self.capture(hidden))
        self.assertEqual((a["whole_lock_gate"], b["whole_lock_gate"]), ("PASS", "FAIL"))
        self.assertEqual(b, a | {"whole_lock_gate": "FAIL"})
        self.assertEqual(b["population"]["status"], "REQUIRED_NOT_FITTED")
        self.assertEqual(self.check(base, self.capture(base), authority=replace(base[7], read_global_status=False)),
                         self.check(hidden, self.capture(hidden), authority=replace(hidden[7], read_global_status=False)))
        self.assertNotIn("PRIVATE-DIFFERENT-REF", repr(b))

        # A valid hidden assembly-only change can update the complete holder
        # digest without changing the selected issued observation.
        only_peer = self.case(state="DNP", installation=None, other_state="FIT", other_label="OTHER-RENAMED")
        self.assertNotEqual(only_peer[4].plan_sha256, base[4].plan_sha256)
        self.assertEqual(self.capture(base), self.capture(only_peer))

    def test_read_anchors_and_scope_are_needed_at_both_ends_not_replaced_by_self_report(self):
        sample = self.case()
        current = self.capture(sample)
        permit = sample[7]
        other = self.case(variant="independently different variant")
        self.assertIsNone(self.capture(sample, design=other[2]))
        tampered = deepcopy(sample[2])
        tampered["assembly"]["items"][0].update(state="DNP", installation=None)
        self.assertIsNone(self.capture(sample, design=tampered))
        self.assertIsNone(self.capture(sample, authority=replace(sample[4], native_sha256="0" * 64)))
        for offered in (None, self.capture(other), replace(current, state="PAD", installation=None)):
            trial = self.check(sample, offered)
            self.assertEqual((trial["population"]["declared_state"], trial["population"]["status"]),
                             ("UNKNOWN", "UNKNOWN"))
        def denied_digest(value):
            raise AssertionError("an observation without a current grant was hashed")

        with patch.object(population.Observation, "fingerprint", property(denied_digest)):
            missing_grant = self.check(sample, current, authority=replace(permit, observation_sha256=None))
        self.assertEqual(missing_grant, self.check(sample, None))
        wrong_native = replace(sample[1], connector_native_id="same name not same native ID")
        forged_observation = replace(current, binding_sha256=wrong_native.fingerprint)
        lookup = self.check(sample, forged_observation, binding=wrong_native,
                            authority=replace(permit, binding_sha256=wrong_native.fingerprint,
                                              observation_sha256=forged_observation.fingerprint))
        self.assertEqual((lookup["population"]["requirement"], lookup["population"]["declared_state"]),
                         ("UNKNOWN", "UNKNOWN"))
        views_unpinned = replace(permit, interface=replace(permit.interface, after_view_sha256=None))
        self.assertEqual(self.check(sample, current, authority=views_unpinned)["population"]["status"], "UNKNOWN")
        other_pin = replace(self.interface.binding, pins=("001", "1"))
        unjoined = self.check(sample, current, port=other_pin,
                              authority=replace(permit, interface=replace(
                                  permit.interface, binding_sha256=other_pin.fingerprint)))
        self.assertEqual(unjoined["population"]["status"], "UNKNOWN")
