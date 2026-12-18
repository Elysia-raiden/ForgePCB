"""Exercise T14 against real NativeReadback facts, with independent synthetic evidence."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.events import Fact, Snapshot
from forgepcb.identity import Component, Pin, Snapshot as Logical
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.native_fact_audit import audit
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask


PROJECT, REV = "合成工程", "r1"


def source(name, revision):
    return Source(name, revision, sha256(name.encode()).hexdigest())


def parent():
    first = Component(("sheet",), "native-A", "s", "R7", "pkg", {"01": Pin("N"), "1": Pin("N")})
    second = Component(("sheet",), "native-B", "s", "R8", "pkg", {"1": Pin("N")})
    data = Logical(PROJECT, {"s": "page"}, {"N": "name"}, (first, second))
    history = History.bootstrap(Revision(REV, 1, None, data))
    ids = {x["native_id"]: x["persistent_id"] for x in history.bindings(history.head)}
    return data, history, ids["native-A"], ids["native-B"]


def candidate(history, a, b, label, **changes):
    """Freeze independently named synthetic captures; the expected case never takes the observed case."""
    rev = history.head.version
    layer_material = source("checked laminate material", "lot1")
    metal = source("checked copper material", "lot3")
    base_mask = Mask(source(label + ":mask", rev), present=False)
    stack = PhysicalStack((
        Layer("top", "copper", Interval(2, 4), metal),
        Layer("core-A", "dielectric", Interval(5, 8), layer_material, Interval(30, 31)),
        Layer("inner", "copper", Interval(2, 4), metal),
        Layer("core-B", "dielectric", Interval(8, 9), layer_material, Interval(31, 32)),
        Layer("bottom", "copper", Interval(2, 4), metal),
    ), base_mask)
    board = PhysicalReadback(history.head, source(label, rev), None,
                             stack, (Placed(a, Pose(2, -1, 0, "front")),
                                     Placed(b, Pose(4, 5, 270000, "back"))),
                             (Trace("stable-segment-a", "N", "top", 4, ((0, 0), (4, 0), (4, 3)),
                                    (PadEnd(a, "01"), PadEnd(b, "1")), ("inner", "bottom")),
                              Trace("stable-segment-b", "N", "inner", 3, ((12, 10), (34, 10)),
                                    (PadEnd(a, "1"),), ("bottom",))))
    return board if not changes else replace(board, **changes)


class NativeFactAuditTests(unittest.TestCase):
    def setUp(self):
        self.logical, self.history, self.a, self.b = parent()
        # These are separate synthetic emitters; both receive the same already
        # checked stable-ID universe, not a copy of the other capture or its facts.
        self.ours = candidate(self.history, self.a, self.b, "readback-primary")
        self.peer = candidate(self.history, self.a, self.b, "independent-receipt")
        self.expected_a = self.ours.fingerprint()
        self.reference = self.wrap(self.peer).snapshot()
        self.expected_ref = self.reference.fingerprint

    def wrap(self, physical, expected=None, history=None):
        h = history or self.history
        return NativeReadback(h, h.head, physical, physical.fingerprint() if expected is None else expected)

    def review(self, physical=None, snapshot=None, *, witness=True, expected=None, **options):
        physical = physical or self.ours
        snapshot = snapshot or self.reference
        pinned = self.expected_ref if expected is None else expected
        if witness is True:
            witness = self.peer
        elif witness is False:
            witness = None
        result = audit(self.wrap(physical), snapshot, expected_reference_sha256=pinned,
                       reference_physical=witness, **options)
        self.assertFalse(result["write_authorized"])
        self.assertEqual(result["connectivity"], "UNKNOWN")
        json.dumps(result, allow_nan=False)
        return result

    def test_match_and_legal_reorder_retains_real_facts_and_no_extra_claims(self):
        first, second = self.ours.traces
        first = replace(first, vertices_nm=first.vertices_nm[::-1], terminals=first.terminals[::-1],
                        reference_layers=first.reference_layers[::-1])
        reordered = replace(self.ours, placements=self.ours.placements[::-1], traces=(second, first))
        before = self.history.dumps()
        derive = PhysicalReadback.facts
        with patch.object(PhysicalReadback, "facts", autospec=True, side_effect=derive) as real:
            result = self.review(reordered)
        self.assertEqual(len(real.call_args_list), 2)  # actual and separately committed witness
        self.assertIs(real.call_args_list[0].args[0], reordered)
        self.assertIs(real.call_args_list[1].args[0], self.peer)
        self.assertEqual(self.history.dumps(), before)
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual({k: f["status"] for k, f in result["facts"].items()},
                         {"components": "MATCH", "copper": "MATCH", "stack": "MATCH"})
        self.assertEqual(result["endpoint_status"]["status"], "MATCH")
        self.assertEqual(result["reference_snapshot_sha256"], self.expected_ref)
        self.assertTrue({"vias", "plane_or_pour_copper", "standalone_pad_inventory"} <= set(result["not_covered"]))
        self.assertNotEqual(result["observed_snapshot_sha256"], result["reference_snapshot_sha256"])

    def test_exact_same_count_pin_replacement_changes_fact_and_endpoint(self):
        first, second = self.ours.traces
        changed = replace(first, terminals=(PadEnd(self.a, "1"), PadEnd(self.b, "1")))
        physical = replace(self.ours, traces=(changed, second))
        result = self.review(physical)
        self.assertEqual(result["status"], "DIFFERENT")
        self.assertEqual(result["endpoint_status"]["missing"],
                         [{"copper_id": first.copper_id, "component_id": self.a, "pin": "01"}])
        self.assertEqual(result["endpoint_status"]["extra"],
                         [{"copper_id": first.copper_id, "component_id": self.a, "pin": "1"}])
        self.assertEqual(result["copper_details"], [])  # no geometry drift
        self.assertEqual([c["object_id"] for c in result["facts"]["copper"]["changed"]],
                         ["copper/" + first.copper_id])

        facts_only = self.review(physical, witness=False)
        self.assertEqual(facts_only["facts"]["copper"]["status"], "DIFFERENT")
        self.assertEqual(facts_only["endpoint_status"]["status"], "UNKNOWN")
        self.assertEqual(facts_only["endpoint_status"]["missing"], [])
        self.assertEqual(self.review(witness=False)["status"], "UNKNOWN")
        endpoint_only = self.review(physical, witness=False, scope=("endpoints",))
        self.assertEqual(endpoint_only["status"], "UNKNOWN")
        self.assertEqual(endpoint_only["endpoint_status"]["supporting_copper_facts"]["status"], "DIFFERENT")

    def test_single_trace_and_layer_drift_without_identity_or_count_guesses(self):
        first, second = self.ours.traces
        for change, fields in ((dict(width_nm=6), ["width_nm"]),
                               (dict(layer_id="bottom", reference_layers=("inner",)),
                                ["layer_id", "reference_layers"]),
                               (dict(vertices_nm=((0, 0), (4, 0), (4, 7))), ["vertices_nm"])):
            with self.subTest(change=change):
                result = self.review(replace(self.ours, traces=(replace(first, **change), second)))
                self.assertEqual(result["copper_details"], [{"copper_id": first.copper_id, "fields": fields}])
                self.assertEqual(result["endpoint_status"]["status"], "MATCH")
                self.assertEqual(result["facts"]["stack"]["status"], "MATCH")
        layer_id = self.ours.stack.layers[1].layer_id
        new_layer = replace(self.ours.stack.layers[1], thickness_nm=Interval(9, 10))
        new_stack = replace(self.ours.stack, layers=(self.ours.stack.layers[0], new_layer, *self.ours.stack.layers[2:]))
        result = self.review(replace(self.ours, stack=new_stack))
        self.assertEqual([c["object_id"] for c in result["facts"]["stack"]["changed"]], ["layer/" + layer_id])
        self.assertEqual(result["stack_details"]["layer_changes"], [{"layer_id": layer_id, "fields": ["thickness_nm"]}])
        self.assertEqual(result["facts"]["copper"]["status"], "MATCH")
        layers = self.ours.stack.layers
        swapped = replace(self.ours.stack, layers=(layers[0], layers[3], layers[2], layers[1], layers[4]))
        order = self.review(replace(self.ours, stack=swapped), scope=("stack",))
        self.assertEqual([c["object_id"] for c in order["facts"]["stack"]["changed"]], ["stackup"])
        self.assertNotEqual(order["stack_details"]["observed_order"], order["stack_details"]["reference_order"])

    def test_missing_placement_known_empty_trace_and_extra_stable_id(self):
        reported = replace(self.ours, placements=self.ours.placements[:1], traces=())
        result = self.review(reported)
        present = self.ours.placements[0].component_id
        missing = self.a if present == self.b else self.b
        self.assertEqual([c["object_id"] for c in result["facts"]["components"]["missing"]],
                         ["placement/" + missing])
        self.assertEqual([c["object_id"] for c in result["facts"]["copper"]["missing"]],
                         ["copper/stable-segment-a", "copper/stable-segment-b"])
        self.assertEqual(len(result["endpoint_status"]["missing"]), 3)
        first, second = self.ours.traces
        third = replace(first, copper_id="new-host-segment")
        result = self.review(replace(self.ours, traces=(first, second, third)))
        self.assertEqual([c["object_id"] for c in result["facts"]["copper"]["extra"]],
                         ["copper/new-host-segment"])
        self.assertEqual({r["copper_id"] for r in result["endpoint_status"]["extra"]}, {"new-host-segment"})

    def test_unknown_inventory_and_unknown_terminals_not_empty_or_copper_absence(self):
        no_inventory = self.review(replace(self.ours, traces=None))
        self.assertEqual(no_inventory["facts"]["copper"]["status"], "UNKNOWN")
        self.assertEqual(no_inventory["facts"]["copper"]["missing"], [])
        self.assertEqual(no_inventory["endpoint_status"]["reason"], "trace_inventory_unavailable")
        first, second = self.ours.traces
        partial = self.review(replace(self.ours, traces=(replace(first, terminals=None), second)))
        self.assertEqual(partial["endpoint_status"]["status"], "UNKNOWN")
        self.assertEqual(partial["endpoint_status"]["missing"], [])
        self.assertEqual(partial["endpoint_status"]["unknown"],
                         [{"copper_id": first.copper_id, "observed": True, "reference": False}])
        valid_empty = replace(self.peer, traces=())
        ref = self.wrap(valid_empty).snapshot()
        both_empty = self.review(replace(self.ours, traces=()), ref, witness=valid_empty, expected=ref.fingerprint)
        self.assertEqual(both_empty["status"], "MATCH")
        self.assertEqual(both_empty["endpoint_status"]["status"], "MATCH")

    def test_missing_scoped_reference_fact_and_inconsistent_witness_are_localized(self):
        key = "copper/stable-segment-a"
        updated = Snapshot(PROJECT, REV, "native", tuple(f for f in self.reference.facts if f.object_id != key))
        result = self.review(snapshot=updated, expected=updated.fingerprint)
        self.assertEqual([x["object_id"] for x in result["facts"]["copper"]["extra"]], [key])
        self.assertEqual(result["endpoint_status"]["status"], "UNKNOWN")
        self.assertIn("reference_copper_facts_mismatch", result["issues"])
        self.assertIsNone(result["copper_details"])
        self.assertEqual(result["facts"]["stack"]["status"], "MATCH")

        other = "component/" + self.a
        injected = tuple(f for f in self.reference.facts if f.object_id != other) + (
            Fact("component/unbacked-stable-identity", self.reference.index()[other].value_ref, ()),)
        altered = Snapshot(PROJECT, REV, "native", injected)
        result = self.review(snapshot=altered, expected=altered.fingerprint, scope=("components",))
        section = result["facts"]["components"]
        self.assertEqual([r["object_id"] for r in section["extra"]], [other])
        self.assertEqual([r["object_id"] for r in section["missing"]], ["component/unbacked-stable-identity"])
        self.assertIsNone(result["endpoint_status"])

    def test_same_source_and_stale_or_wrong_revision_are_unknown(self):
        ours_snapshot = self.wrap(self.ours).snapshot()
        forged_wrapper = replace(ours_snapshot, facts=ours_snapshot.facts + (Fact("opaque", "a", ()),))
        report = self.review(snapshot=forged_wrapper, expected=forged_wrapper.fingerprint)
        self.assertEqual(report["issues"], ["same_physical_capture"])
        for shared in (replace(self.peer.source, reference=self.ours.source.reference),
                       replace(self.peer.source, sha256=self.ours.source.sha256)):
            cloned = replace(self.peer, source=shared)
            clone_ref = self.wrap(cloned).snapshot()
            report = self.review(snapshot=clone_ref, witness=cloned, expected=clone_ref.fingerprint)
            self.assertEqual(report["issues"], ["reference_source_not_independent"])
            self.assertEqual(report["facts"], {})
        other_rev = replace(self.reference, revision="r0")
        bad_head = Snapshot(PROJECT, REV, "native", tuple(
            Fact("identity-head", "a" * 64, ()) if f.object_id == "identity-head" else f
            for f in self.reference.facts))
        for ref, digest, reason in (
            (other_rev, other_rev.fingerprint, "snapshot_version_mismatch"),
            (self.reference, other_rev.fingerprint, "reference_fingerprint_mismatch"),
            (bad_head, bad_head.fingerprint, "reference_identity_mismatch"),
        ):
            self.assertEqual(self.review(snapshot=ref, expected=digest)["issues"], [reason])
        wrong_witness = replace(self.peer, traces=())
        self.assertEqual(self.review(witness=wrong_witness)["issues"], ["reference_witness_digest_mismatch"])
        unpinned = audit(self.wrap(self.ours, expected="0" * 64), self.reference,
                         expected_reference_sha256=self.expected_ref, reference_physical=self.peer)
        self.assertEqual(unpinned["issues"], ["observed_readback_unverified"])

    def test_same_head_but_different_physical_parent_is_not_the_same_receipt(self):
        history, checked = self.history.advance(Revision("r2", 2, self.history.head, self.logical))
        self.assertTrue(checked["recorded"])
        actual = candidate(history, self.a, self.b, "next-actual", parent_sha256=self.expected_a)
        peer = candidate(history, self.a, self.b, "next-independent", parent_sha256="c" * 64)
        ref = self.wrap(peer, history=history).snapshot()
        result = audit(self.wrap(actual, history=history), ref, expected_reference_sha256=ref.fingerprint,
                       reference_physical=peer)
        self.assertEqual((result["status"], result["issues"]),
                         ("UNKNOWN", ["reference_parent_capture_mismatch"]))
        self.assertEqual(result["facts"], {})

    def test_scope_exclusions_show_unknown_and_do_not_disguise_holes(self):
        typed = self.review(scope=("vias",))
        self.assertEqual((typed["status"], typed["issues"]), ("UNKNOWN", ["unsupported_or_ambiguous_scope"]))
        self.assertEqual(typed["facts"], {})
        wrapped = replace(self.reference, facts=self.reference.facts + (Fact("via/native-via", "unchecked", ()),))
        scoped = self.review(snapshot=wrapped, expected=wrapped.fingerprint, scope=("components",))
        self.assertEqual((scoped["status"], scoped["scope"]), ("MATCH", ["components"]))
        self.assertIn("vias", scoped["not_covered"])
        self.assertIn("copper", scoped["not_covered"])
        self.assertNotIn("via/native-via", json.dumps(scoped))
        blank = self.review(replace(self.ours, stack=None), scope=("stack",))
        self.assertEqual([f["object_id"] for f in blank["facts"]["stack"]["missing"]], ["stackup"])
        self.assertIsNone(blank["stack_details"])
