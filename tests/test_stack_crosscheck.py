"""Independent synthetic JLC originals vs actual native event facts."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import board_delta, native_fact_audit, stack_crosscheck as cross
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PhysicalReadback, PhysicalStack
from forgepcb.events import Snapshot
from forgepcb.identity import Component, Pin, Snapshot as Logical
from forgepcb.identity_history import History, Revision
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask

if __package__:
    from . import test_board_delta as native
else:
    import test_board_delta as native


MAP = (("1", "Cu-outer-A"), ("16", "Cu-foil-3"), ("17", "Cu-foil-4"), ("2", "Cu-outer-B"))
COPPER = (("Cu-outer-A", 35000), ("Cu-foil-3", 16000), ("Cu-foil-4", 28000), ("Cu-outer-B", 34000))
STATIC = (*native.STACK[:-1], (2, "BOTTOM", 3, 0.34))
SWAP = (STATIC[0], (16, "SIGNAL", 2, 0.16), (17, "PLANE", 1, 0.28), STATIC[-1])
RESHAPED = ["R", 0, 80, 101, 80, 0, 0]


def source(label, revision):
    return Source(label, revision, sha256(label.encode()).hexdigest())


def physical(history, copper, label, parent, laminate=200_000):
    # Explicit authoring for the separately supplied event example:
    # callers never use the adapter output or peer's facts to fill these.
    rev = history.head.version
    producer = source(label, rev)
    metal = source("public synthetic material record/metal", "material-lot")
    core = source("public synthetic material record/core", "material-lot")
    layers = []
    for i, (layer_id, value) in enumerate(copper):
        if i:
            layers.append(Layer(f"substrate-{i}", "dielectric", Interval(laminate, laminate),
                                core, Interval(4_000_000, 4_000_000)))
        thickness = Interval(value, value) if type(value) is int else Interval(*value)
        layers.append(Layer(layer_id, "copper", thickness, metal))
    return PhysicalReadback(history.head, producer, parent, PhysicalStack(tuple(layers), Mask(producer, False)),
                            (), ())


class StackCrosscheckTests(unittest.TestCase):
    def setUp(self):
        p = Component(("sheet",), "component-key", "page", "R1", "package", {"01": Pin("test-net")})
        data = Logical(native.native.PROJECT, {"page": "page"}, {"test-net": "N"}, (p,))
        h = History.bootstrap(Revision("pre", 1, None, data))
        other, report = h.advance(Revision("post", 2, h.head, data))
        self.assertTrue(report["recorded"])
        self.histories = {"pre": h, "post": other}

    def fixture(self, rev, *, stack=STATIC, copper=COPPER, peer_copper=None, mapping=MAP, ref_edit=None,
                actual_laminate=200_000, peer_laminate=200_000, **geometry):
        # The reviewer freezes the distinct synthetic documents and two
        # event sources before delivery; none is computed from the other's
        # supplied contract or projected values.
        obs, original, review = native.BoardDeltaSourceTests().fixture(version=rev, stack=stack, **geometry)
        h = self.histories[rev]
        joint_parent = None if rev == "pre" else "1" * 64
        observed = physical(h, copper, f"/local-physical/{rev}/separate-export", joint_parent, actual_laminate)
        peer = physical(h, copper if peer_copper is None else peer_copper,
                        f"/local-reviewed/{rev}/separate-capture", joint_parent, peer_laminate)
        observed_pin = observed.fingerprint()
        ref = NativeReadback(h, h.head, peer, peer.fingerprint()).snapshot()
        if ref_edit is not None:
            ref = ref_edit(ref)
        pin = cross.VersionPin(review.binding, geometry.get("pcb_id", "board-id"),
                               observed_pin, ref.fingerprint, mapping)
        return cross.Capture(obs, review, NativeReadback(h, h.head, observed, observed_pin), ref, peer), pin

    def check(self, before, after):
        result = cross.compare(before[0], after[0], before_pin=before[1], after_pin=after[1])
        self.assertFalse(result["write_authorized"])
        self.assertTrue({"outline_in_native_snapshot", "persistent_layer_identity", "impedance"} <= set(result["not_covered"]))
        output = json.dumps(result, ensure_ascii=False)
        for forbidden in ("/local-reviewed/", "/local-physical/", "local-private-path/", "Document without a file"):
            self.assertNotIn(forbidden, output)
        return result

    def test_actual_three_upstream_checks_and_legal_reorder_and_distinct_relabels(self):
        old = self.fixture("pre")
        renumbered = (STATIC[0], (31, "SIGNAL", 1, 0.16), (32, "PLANE", 2, 0.28), STATIC[-1])
        mapping = (MAP[0], ("32", "Cu-foil-4"), ("31", "Cu-foil-3"), MAP[-1])
        new = self.fixture("post", stack=renumbered, mapping=mapping, order=(3, 2, 1, 0),
                           path=native.REVERSED, composite=True)
        originals = [case[0].geometry.related[0].raw for case in (old, new)]
        with patch.object(board_delta, "compare_with_sources", wraps=board_delta.compare_with_sources) as g, patch.object(
                native_fact_audit, "audit", wraps=native_fact_audit.audit) as audit:
            result = self.check(old, new)
        self.assertEqual(g.call_count, 1)
        self.assertEqual([call.args[0] for call in audit.call_args_list], [old[0].observed, new[0].observed])
        self.assertEqual([call.kwargs["scope"] for call in audit.call_args_list], [("stack",)] * 2)
        self.assertEqual([case[0].geometry.related[0].raw for case in (old, new)], originals)
        self.assertEqual((result["status"], result["outline"]["status"], result["outline"]["snapshot_status"]),
                         ("UNKNOWN", "MATCH", "NOT_OBSERVED"))
        self.assertEqual(result["stack_source"]["physical_order_status"], "MATCH")
        self.assertEqual(result["shared_delta"]["distinguishable_copper_order"], "UNKNOWN")
        self.assertEqual(result["shared_delta"]["order_retention"], "UNKNOWN")

    def test_saved_order_swap_and_independent_snapshot_order_conflicts(self):
        old = self.fixture("pre")
        swapped = (COPPER[0], COPPER[2], COPPER[1], COPPER[-1])
        new = self.fixture("post", stack=SWAP, copper=swapped)
        valid = self.check(old, new)
        delta = valid["shared_delta"]
        self.assertEqual((valid["status"], delta["status"], delta["distinguishable_copper_order"],
                          delta["order_retention"]), ("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"))
        self.assertEqual(delta["thickness_changes"], [])
        self.assertEqual(valid["stack_source"]["physical_order_status"], "CHANGED")
        self.assertEqual(valid["versions"]["after"]["observed"]["order"], "MATCH")
        for presented, reference in ((COPPER, swapped), (swapped, COPPER), (COPPER, COPPER)):
            with self.subTest(presented=presented, reference=reference):
                new = self.fixture("post", stack=SWAP, copper=presented, peer_copper=reference)
                result = self.check(old, new)
                self.assertEqual(result["status"], "DIFFERENT")
                self.assertEqual(result["shared_delta"]["order_retention"], "UNKNOWN")
                self.assertEqual(result["shared_delta"]["thickness_changes"], [])
                self.assertEqual(result["versions"]["after"]["observed"]["order"],
                                 "MATCH" if presented == swapped else "DIFFERENT")
                self.assertEqual(result["versions"]["after"]["reference"]["order"],
                                 "MATCH" if reference == swapped else "DIFFERENT")
                self.assertEqual(result["versions"]["after"]["audit_status"],
                                 "MATCH" if presented == reference else "DIFFERENT")

    def test_homogeneous_renumber_and_role_only_change_do_not_establish_order(self):
        same = (STATIC[0], (16, "SIGNAL", 1, 0.16), (17, "SIGNAL", 2, 0.16), STATIC[-1])
        copper = (COPPER[0], COPPER[1], ("Cu-foil-4", 16000), COPPER[-1])
        old = self.fixture("pre", stack=same, copper=copper)
        relabel = (MAP[0], ("31", "Cu-foil-3"), ("32", "Cu-foil-4"), MAP[-1])
        newstack = (same[0], (31, "SIGNAL", 1, 0.16), (32, "SIGNAL", 2, 0.16), same[-1])
        result = self.check(old, self.fixture("post", stack=newstack, copper=copper, mapping=relabel))
        self.assertEqual(result["versions"]["after"]["status"], "UNKNOWN")
        self.assertEqual((result["status"], result["shared_delta"]["distinguishable_copper_order"]),
                         ("UNKNOWN", "UNKNOWN"))
        role_only = (same[0], (16, "PLANE", 1, 0.16), *same[2:])
        result = self.check(old, self.fixture("post", stack=role_only, copper=copper))
        self.assertEqual(result["stack_source_status"], "CHANGED")
        self.assertEqual(result["shared_delta"]["thickness_changes"], [])
        self.assertIn("pcb_layer_roles_beyond_copper", result["not_covered"])

    def test_absolute_local_copper_rank_contradiction_survives_partial_coverage(self):
        static = (STATIC[0], (16, "SIGNAL", 1, 0.16), (17, "SIGNAL", 2, 0.16), STATIC[-1])
        normal = (COPPER[0], COPPER[1], ("Cu-foil-4", 16000), COPPER[-1])
        swapped = (normal[0], normal[2], normal[1], normal[-1])
        partial = (MAP[0], MAP[1], MAP[-1])
        old = self.fixture("pre", stack=static, copper=normal)
        for actual, peer in ((swapped, normal), (normal, swapped), (swapped, swapped), (normal, normal)):
            with self.subTest(actual=actual, peer=peer):
                new = self.fixture("post", stack=static, copper=actual, peer_copper=peer,
                                   mapping=partial, path=RESHAPED)
                result = self.check(old, new)
                version = result["versions"]["after"]
                expected = "DIFFERENT" if swapped in (actual, peer) else "UNKNOWN"
                self.assertEqual((result["status"], version["status"]), (expected, expected))
                self.assertEqual(result["outline"]["status"], "CHANGED")
                self.assertEqual(result["stack_source"]["physical_order_status"], "UNKNOWN")
                for side, copper in (("observed", actual), ("reference", peer)):
                    lane = version[side]
                    self.assertEqual((lane["layers"][1]["rank"], lane["layers"][1]["thickness"]),
                                     ("DIFFERENT" if copper == swapped else "MATCH", "UNKNOWN"))
                    self.assertEqual((lane["inventory"], lane["order"]), ("UNKNOWN", "UNKNOWN"))
                    self.assertEqual(lane["absolute_rank_status"], "DIFFERENT" if copper == swapped else "UNKNOWN")
        unconfirmed = self.fixture("post", stack=static, copper=swapped, mapping=(MAP[0], MAP[-1]))
        outcome = self.check(old, unconfirmed)
        self.assertEqual(outcome["status"], "UNKNOWN")
        self.assertEqual(outcome["versions"]["after"]["observed"]["layers"][1]["rank"], "UNKNOWN")

    def test_known_rank_is_separate_from_missing_thickness_or_other_lane(self):
        static = (STATIC[0], (16, "SIGNAL", 1, 0.16), (17, "SIGNAL", 2, 0.16), STATIC[-1])
        normal = (COPPER[0], COPPER[1], ("Cu-foil-4", 16000), COPPER[-1])
        swapped = (normal[0], normal[2], normal[1], normal[-1])
        partial = (MAP[0], MAP[1], MAP[-1])
        old = self.fixture("pre", stack=static, copper=normal)
        missing_thickness = (static[0], (16, "SIGNAL", 1, None), *static[2:])
        new, pin = self.fixture("post", stack=missing_thickness, copper=swapped, mapping=partial, path=RESHAPED)
        no_peer = replace(new, reference_physical=None)
        no_stack = replace(new.observed.physical, stack=None)
        no_stack_pin = no_stack.fingerprint()
        no_observed = replace(new, observed=replace(new.observed, physical=no_stack,
                                                    expected_physical_sha256=no_stack_pin))
        cases = ((no_peer, pin, "observed", "reference"),
                 (no_observed, replace(pin, observed_physical_sha256=no_stack_pin), "reference", "observed"))
        for capture, review, known, unknown in cases:
            with self.subTest(lane=known):
                result = self.check(old, (capture, review))
                side = result["versions"]["after"]
                self.assertEqual((result["status"], result["outline"]["status"]), ("DIFFERENT", "CHANGED"))
                self.assertEqual(side[unknown]["absolute_rank_status"], "UNKNOWN")
                self.assertEqual(side[known]["absolute_rank_status"], "DIFFERENT")
                self.assertEqual((side[known]["layers"][1]["rank"], side[known]["layers"][1]["thickness"]),
                                 ("DIFFERENT", "UNKNOWN"))
        # Even a completely read reference inventory cannot assign a
        # copper rank to a mapped key it does not record.
        no_position = self.fixture("post", stack=static, copper=normal, mapping=partial,
                                   peer_copper=(normal[0], *normal[2:]))
        result = self.check(old, no_position)
        self.assertEqual(result["versions"]["after"]["reference"]["inventory"], "DIFFERENT")
        self.assertEqual(result["versions"]["after"]["reference"]["layers"][1]["rank"], "UNKNOWN")

    def test_omitted_fact_and_typed_omitted_copper_separately(self):
        old = self.fixture("pre")

        def without_middle(view):
            key = "layer/Cu-foil-3"
            updated = tuple(f for f in view.facts if f.object_id != key)
            return Snapshot(view.project_id, view.revision, view.snapshot_kind, updated)

        omitted = self.fixture("post", ref_edit=without_middle)
        typed = self.fixture("post", peer_copper=(COPPER[0], *COPPER[2:]))
        for after in (omitted, typed):
            with self.subTest(after=after[0].reference.fingerprint):
                result = self.check(old, after)
                review = result["versions"]["after"]
                self.assertEqual((result["status"], review["reference"]["inventory"]), ("DIFFERENT", "DIFFERENT"))
                self.assertEqual(review["observed"]["inventory"], "MATCH")
        self.assertEqual(self.check(old, omitted)["versions"]["after"]["omitted_snapshot_copper_indices"], [1])
        self.assertEqual(self.check(old, typed)["versions"]["after"]["omitted_snapshot_copper_indices"], [])

    def test_missing_or_unscaled_thickness_cannot_decide_a_range(self):
        old = self.fixture("pre")
        missing = (STATIC[0], (16, "SIGNAL", 1, None), *STATIC[2:])
        held = self.check(old, self.fixture("post", stack=missing, path=RESHAPED))
        self.assertEqual(held["status"], "UNKNOWN")
        self.assertEqual(held["outline"]["status"], "CHANGED")
        for side in ("before", "after"):
            proof = held["outline"]["evidence"][side]
            self.assertEqual((proof["status"], proof["subkeys"]), ("BOUND", ["/path"]))
        for interval in ((15999, 16000), (16000, 16001), (16001, 16002), (15999, 15999)):
            with self.subTest(interval=interval):
                ranged = (COPPER[0], ("Cu-foil-3", interval), *COPPER[2:])
                projected = self.check(old, self.fixture("post", copper=ranged))
                self.assertEqual(projected["status"], "UNKNOWN")
                self.assertEqual(projected["versions"]["after"]["reference"]["layers"][1]["thickness"], "UNKNOWN")

    def test_invalid_stack_does_not_discard_verified_outline_or_disclose_withdrawn_line(self):
        old = self.fixture("pre")
        broken = (STATIC[0], (16, "SIGNAL", 1, -0.20001), *STATIC[2:])
        new, pin = self.fixture("post", stack=broken, path=RESHAPED, composite=True)
        self.assertEqual(new.geometry.status, "UNKNOWN")
        result = self.check(old, (new, pin))
        self.assertEqual((result["outline"]["status"], result["status"]), ("CHANGED", "UNKNOWN"))
        self.assertEqual(result["outline"]["evidence"]["after"]["status"], "BOUND")
        held, = result["versions"]["after"]["issues"]
        self.assertEqual(held, "static_copper_projection_unavailable")
        revoked = replace(new, sources=replace(new.sources, grants={}))
        result = self.check(old, (revoked, pin))
        self.assertEqual(result["outline"]["status"], "CHANGED")
        self.assertEqual(result["outline"]["evidence"]["after"]["status"], "UNKNOWN")
        self.assertNotIn("artifact_sha256", result["outline"]["evidence"]["after"])

    def test_binding_wrong_board_or_version_and_incomplete_mapping(self):
        old = self.fixture("pre")
        new, pin = self.fixture("post", path=RESHAPED)
        wrong = (
            (new, replace(pin, board_id="not-the-original-pcb")),
            (new, replace(pin, geometry_binding=old[1].geometry_binding)),
            (replace(new, sources=replace(new.sources, whole_read=())), pin),
        )
        for candidate in wrong:
            with self.subTest(candidate=candidate[1].board_id):
                outcome = self.check(old, candidate)
                self.assertEqual((outcome["status"], outcome["outline"]["status"]), ("UNKNOWN", "UNKNOWN"))
                self.assertEqual(outcome["versions"], {})
        for mapping in (MAP[1:], (), (MAP[0], MAP[0]), (*MAP, ("11", "fake"))):
            with self.subTest(mapping=mapping):
                outcome = self.check(old, (new, replace(pin, layer_map=mapping)))
                self.assertEqual((outcome["status"], outcome["outline"]["status"]), ("UNKNOWN", "CHANGED"))
        stale = replace(new, reference=old[0].reference, reference_physical=old[0].reference_physical)
        outcome = self.check(old, (stale, pin))
        self.assertEqual(outcome["status"], "UNKNOWN")
        self.assertEqual(outcome["outline"]["status"], "CHANGED")
        self.assertIn("reference_snapshot_scope_or_pin_mismatch", outcome["versions"]["after"]["issues"])

    def test_same_version_pin_wrong_digest_and_source_never_count_as_agreement(self):
        old = self.fixture("pre")
        new, pin = self.fixture("post")
        for attempt in ((new, replace(pin, reference_snapshot_sha256="f" * 64)),
                        (new, replace(pin, observed_physical_sha256="f" * 64)),
                        (replace(new, reference_physical=new.observed.physical), pin),
                        (replace(new, reference_physical=None), pin)):
            with self.subTest(attempt=attempt[1]):
                self.assertEqual(self.check(old, attempt)["status"], "UNKNOWN")
        # A one-nm difference against a format assumption is not a physical contradiction.
        missing = (STATIC[0], (16, "SIGNAL", 1, None), *STATIC[2:])
        bad = (COPPER[0], COPPER[1], ("Cu-foil-4", 28001), COPPER[-1])
        new, pin = self.fixture("post", stack=missing, copper=bad, actual_laminate=300_000)
        result = self.check(old, (replace(new, reference_physical=None), pin))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["versions"]["after"]["observed"]["layers"][2]["thickness"], "UNKNOWN")

    def test_saved_literal_does_not_pick_a_scale_from_agreement_with_events(self):
        stack = (STATIC[0], (16, "SIGNAL", 1, 0.25), *STATIC[2:])
        for composite in (False, True):
            for nm in (25000, 6350):
                with self.subTest(composite=composite, nm=nm):
                    copper = (COPPER[0], ("Cu-foil-3", nm), *COPPER[2:])
                    result = self.check(*(self.fixture(r, stack=stack, composite=composite, copper=copper)
                                          for r in ("pre", "post")))
                    self.assertEqual(result["status"], "UNKNOWN")
                    self.assertEqual(result["stack_source"]["thickness_basis"], "saved_number_only")
                    for version in result["versions"].values():
                        self.assertEqual(version["audit_status"], "MATCH")
                        for lane in ("observed", "reference"):
                            layer = version[lane]["layers"][1]
                            self.assertEqual((layer["rank"], layer["thickness"]), ("MATCH", "UNKNOWN"))

    def test_single_literal_change_with_authorized_source_round_trip(self):
        old = self.fixture("pre")
        thicker = (STATIC[0], (16, "SIGNAL", 1, 0.16001), *STATIC[2:])
        current = (COPPER[0], ("Cu-foil-3", 16001), *COPPER[2:])
        new = self.fixture("post", stack=thicker, copper=current)
        result = self.check(old, new)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["shared_delta"]["thickness_changes"], [])
        source_change, = result["stack_source"]["changes"]
        self.assertEqual(source_change["fields"], ["native_thickness_value"])
        self.assertEqual([source_change[s]["native_thickness_value"] for s in ("before", "after")],
                         ["0.16", "0.16001"])
        proof, = source_change["evidence"]["after"]
        original = new[0].geometry.related[0].text().splitlines()[proof["line"] - 1]
        self.assertEqual(json.loads(original.partition("||")[2][:-1])["thickness"], 0.16001)
        self.assertEqual(proof["subkeys"], ["/zIndex", "/thickness"])
        stale = self.fixture("post", stack=thicker)  # both event lanes claim the old exact thickness
        result = self.check(old, stale)
        self.assertEqual(result["versions"]["after"]["audit_status"], "MATCH")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["shared_delta"]["thickness_changes"], [])
        self.assertEqual(result["stack_source"]["changes"], [source_change])

    def test_non_common_dielectric_difference_remains_out_of_coverage(self):
        old = self.fixture("pre")
        new = self.fixture("post", peer_laminate=310_000)
        result = self.check(old, new)
        self.assertEqual(result["versions"]["after"]["audit_status"], "DIFFERENT")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("dielectric_layers", result["not_covered"])


if __name__ == "__main__":
    unittest.main()
