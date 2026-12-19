"""Public synthetic checked readback and actual local R10c presentation, no model call."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import (adapters, context_budget as budget, copper_paths, events,
                      route_observation_slice as route, window_witness as window)
from forgepcb.source_checks import Source
from test_window_witness import A, native, readback, registry, traces


TARGET = budget.Target("design", "local_model", "local authorized test actor", "never called", "1")
VIA_ID, RIM, HIDDEN_RIM = "approved-hole", "approved-annulus", "hidden-contact-probe"
VIA_SOURCE = "private synthetic file:/must-not-return"
PROP_SOURCE = "approved-packet"
GOLD_POINTS = ((25_500, -50_600), (50_900, -25_200), (76_300, 25_600))


def local_meter(target, body):
    assert target == TARGET  # no engine/client is constructed
    return len(body.encode("utf-8")) + 1


class Fixture:
    def __init__(self, *, noise=0, layer_change=False):
        _, reading, self.ids = native(noise=noise)
        frame = adapters.Frame((100, 200), (1, 0), (0, -1), "back")
        captured_pairs = ((1, 2), (2, 1), (3, -1))
        projected = tuple(frame.point(tuple(adapters.Quantity(str(v), "mil") for v in xy)) for xy in captured_pairs)
        observed = traces(reading.physical)[A]
        changed = replace(observed, vertices_nm=projected)
        if layer_change:
            changed = replace(changed, layer_id="inner", reference_layers=("bottom",))
        physical = replace(reading.physical, traces=tuple(changed if "copper/" + t.copper_id == A else t
                                                          for t in reading.physical.traces))
        self.observed = readback(reading.history, physical)
        self.snap = self.observed.snapshot()
        self.trace = changed
        self.target = window.Target((A,), physical=(A,))
        self.trace_rows = traces(physical)
        scope_ids = (A, "net/N", "layer/top", "layer/inner", "layer/bottom", "layer/core-A",
                     "layer/core-B", "solder-mask", "stackup",
                     *("placement/" + self.ids[k] for k in ("native-A", "native-B")),
                     *("component/" + self.ids[k] for k in ("native-A", "native-B")))
        self.visible = tuple(sorted(scope_ids))
        self.grant, self.window = self.authority(self.visible)
        self.old_state = self.snap, self.observed.physical.fingerprint()

    def authority(self, allowed):
        policy = registry(self.snap, self.target, allowed, trace_records=(self.trace,))
        return policy, window.Window(policy.scope, tuple(allowed))

    def project(self, **options):
        args = dict(current_access=self.grant, traces=self.trace_rows)
        return route.project(self.snap, self.window, **(args | options))

    def hole_input(self, *, hidden=HIDDEN_RIM, classification="public", max_bytes=30000,
                   selected=None, grant=None):
        selected = self.window if selected is None else selected
        grant = self.grant if grant is None else grant
        captured = copper_paths.CopperModel(("top", "inner", "bottom"), (
            copper_paths.Node(RIM, "top", "annulus", True, VIA_SOURCE),
            copper_paths.Node(hidden, "bottom", "annulus", None, VIA_SOURCE),
        ), (), (copper_paths.Via(VIA_ID, "top", "bottom", True, (
            copper_paths.ViaContact(RIM, True, VIA_SOURCE),
            copper_paths.ViaContact(hidden, None, VIA_SOURCE),
        ), VIA_SOURCE),), False, VIA_SOURCE)
        via, = captured.vias
        hscope = route.hole_scope(selected, grant)
        facts = (VIA_ID,)
        objects = (VIA_ID, RIM, "layer/top", "layer/bottom")
        proof = Source(VIA_SOURCE, hscope.revision, route.hole_fingerprint(hscope, via, classification))
        return dict(vias={VIA_ID: via}, hole_pins={VIA_ID: route.HoleEvidence(proof, classification)},
                    hole_request=budget.Request(hscope, TARGET, objects, facts, facts, True, 0),
                    hole_grant=budget.Grant(hscope, TARGET, objects, facts, ("public",), max_bytes, 0, 30000),
                    token_count=local_meter, hole_stack=self.observed.physical.stack,
                    hole_nodes={n.node_id: n for n in captured.nodes},
                    hole_node_pins={n.node_id: Source(VIA_SOURCE, hscope.revision,
                        route.hole_contact_fingerprint(hscope, n)) for n in captured.nodes})

    def consumer(self, text, fact_id):
        binding = events.Binding(self.snap, PROP_SOURCE, "local-presentation", "1", (A,), 1)
        destination = budget.Scope.for_binding(binding)
        ids = (fact_id,)
        grant = budget.Grant(destination, TARGET, (A,), ids, ("public",), 40000, 0, 40000)
        request = budget.Request(destination, TARGET, (A,), ids, ids, True, 0)
        provenance = Source(PROP_SOURCE, destination.revision, sha256(text.encode()).hexdigest())
        fragment = budget.Fragment(fact_id, destination, (A,), "fact", "public", provenance, fact_id,
                                   text, True, "partial")
        return budget.assess(request, grant, (fragment,), token_count=local_meter)


class RouteObservationSliceTests(TestCase):
    def decode_both(self, encoded):
        return json.loads(encoded.coordinates), json.loads(encoded.topology)

    def test_true_window_trace_crosses_actual_local_budget_and_reconstructs_signed_chain(self):
        sample = Fixture()
        self.assertEqual(sample.trace.vertices_nm, GOLD_POINTS)
        check = window.check(sample.snap, sample.window, current_access=sample.grant, traces=sample.trace_rows)
        self.assertEqual(check, window.Report("COVERED_IN_SCOPE"))
        with patch.object(Path, "open", side_effect=AssertionError("no origin path may open")):
            observed = sample.project()
        self.assertEqual((observed.status, observed.trace_fidelity), ("LOSSY", "EXACT"))
        self.assertIn("hole_inventory_unverified", observed.losses)
        positions, graph = self.decode_both(observed)
        direct, = positions["paths"]
        relational, = graph["paths"]
        self.assertEqual(tuple(map(tuple, direct["points"])), GOLD_POINTS)
        self.assertEqual((direct["on_layer"], direct["width_nm"], direct["reference_layers"]),
                         (sample.trace.layer_id, sample.trace.width_nm, sorted(sample.trace.reference_layers)))
        self.assertEqual({tuple(end) for end in direct["terminal_observations"]},
                         {(sample.ids["native-A"], "01"), (sample.ids["native-B"], "1")})
        self.assertEqual((positions["coordinate_unit"], positions["axes"], positions["connectivity"]),
                         ("nm", ["readback-x", "readback-y"], "UNVERIFIED"))
        self.assertEqual(direct["origin"], {"kind": "normalized_trace", "object_id": A,
                                          "revision": sample.snap.revision})
        self.assertEqual(relational["anchor"], list(GOLD_POINTS[0]))
        # Test oracle independent from module's _restore.
        chain = [list(GOLD_POINTS[0])]
        for dx, dy in relational["steps"]:
            chain.append([chain[-1][0]+dx, chain[-1][1]+dy])
        self.assertEqual(chain, direct["points"])
        self.assertIsNone(positions["holes"])
        self.assertIsNone(graph["holes"])
        packets = []
        for name, text in (("coordinate-slice", observed.coordinates), ("topological-slice", observed.topology)):
            admission = sample.consumer(text, name)
            self.assertTrue(admission.admitted, admission.reason)
            payload = json.loads(admission.payload)
            packets.append(payload["fragments"][0]["text"])
        result = route.verify(observed, coordinates=packets[0], topology=packets[1])
        self.assertEqual(result, route.Reconstruction("LOSSY", True, "EXACT", observed.losses))
        self.assertEqual((sample.observed.snapshot(), sample.observed.physical.fingerprint()), sample.old_state)

    def test_reverse_both_presentations_or_drop_fields_cannot_match_true_observation(self):
        sample = Fixture()
        original = sample.project(**sample.hole_input())
        cases = ("axes", "reverse-y", "different-layer", "no-unit", "no-width",
                 "no-provenance", "no-references", "no-hole", "false-contact")
        for mutation in cases:
            with self.subTest(mutation=mutation):
                positions, graph = self.decode_both(original)
                p, = positions["paths"]
                g, = graph["paths"]
                if mutation == "axes":
                    positions["axes"].reverse()
                    graph["axes"].reverse()
                if mutation == "reverse-y":
                    for point in p["points"]:
                        point[1] = -point[1]
                    g["anchor"][1] = -g["anchor"][1]
                    for step in g["steps"]:
                        step[1] = -step[1]
                if mutation == "different-layer":
                    p["on_layer"] = g["on_layer"] = "inner"
                if mutation == "no-unit":
                    del positions["coordinate_unit"]
                if mutation == "no-width":
                    del g["width_nm"]
                if mutation == "no-provenance":
                    del g["origin"]
                if mutation == "no-references":
                    del p["reference_layers"]
                if mutation == "no-hole":
                    del positions["holes"]
                if mutation == "false-contact":
                    graph["holes"][0]["declared_contacts"][0][1] = False
                result = route.verify(original, coordinates=json.dumps(positions, ensure_ascii=False),
                                      topology=json.dumps(graph, ensure_ascii=False))
                self.assertEqual(result, route.Reconstruction("LOSSY", False, "LOSSY",
                                                               ("representation_unverified",)))

    def test_known_checked_hole_span_and_contact_are_not_center_drill_or_continuity(self):
        fixture = Fixture()
        inputs = fixture.hole_input()
        with patch.object(budget, "assess", wraps=budget.assess) as actual_preflight:
            result = fixture.project(**inputs)
        actual_preflight.assert_called_once()
        self.assertIs(actual_preflight.call_args.args[0], inputs["hole_request"])
        self.assertIs(actual_preflight.call_args.args[1], inputs["hole_grant"])
        a, b = self.decode_both(result)
        self.assertEqual(a["holes"], b["holes"])
        (row,) = a["holes"]
        self.assertEqual(row["origin"], {"kind": "typed_via", "object_id": VIA_ID, "revision": fixture.snap.revision})
        self.assertEqual((row["spans"], row["plated"], row["declared_contacts"]),
                         (["top", "bottom"], True, [[RIM, True]]))
        self.assertEqual((row["center_nm"], row["drill_nm"], row["contact_coverage"]), (None, None, "unverified"))
        self.assertEqual(a["connectivity"], "UNVERIFIED")
        self.assertEqual(result.status, "LOSSY")
        self.assertEqual(set(result.losses), {"hole_inventory_unverified", "hole_center_unverified", "hole_drill_unverified"})
        for hidden in (VIA_SOURCE, HIDDEN_RIM, inputs["hole_pins"][VIA_ID].source.sha256,
                       fixture.snap.fingerprint, fixture.observed.expected_physical_sha256):
            self.assertNotIn(hidden, result.coordinates)
            self.assertNotIn(hidden, result.topology)
        varied = fixture.project(**fixture.hole_input(hidden="withheld-different-node"))
        self.assertEqual(result, varied)

    def test_hole_uses_real_copper_model_on_only_authorized_nodes(self):
        sample = Fixture()
        inputs = sample.hole_input()
        with (patch.object(route, "hole_contact_fingerprint", wraps=route.hole_contact_fingerprint) as proof,
              patch.object(route, "CopperModel", wraps=copper_paths.CopperModel) as model):
            result = sample.project(**inputs)
        proof.assert_called_once()
        self.assertIs(proof.call_args.args[1], inputs["hole_nodes"][RIM])
        model.assert_called_once()
        layers, nodes, _, vias, complete, _ = model.call_args.args
        self.assertEqual(layers, ("top", "inner", "bottom"))
        self.assertEqual(tuple(n.node_id for n in nodes), (RIM,))
        self.assertEqual(tuple(c.node_id for c in vias[0].contacts), (RIM,))
        self.assertIs(complete, False)
        self.assertIsNotNone(json.loads(result.coordinates)["holes"])
        self.assertNotIn(HIDDEN_RIM, result.topology)

    def test_stack_or_node_witness_absent_stale_or_wrong_means_no_hole_with_trace_preserved(self):
        fixture = Fixture()
        normal = fixture.hole_input()
        expected = fixture.project()
        offered = normal["hole_stack"]
        # Same real names, same individual layer values, false physical
        # order. Per-layer digests alone cannot rehab the stale stack.
        reordered = replace(offered, layers=tuple(reversed(offered.layers)))
        # Same ordered names, wrong actual material/type for an endpoint
        # (a legal typed stack must still alternate). An altered copper
        # interval isolates the per-layer proof independently of order.
        first, *rest = offered.layers
        changed_layer = replace(offered, layers=(replace(first, thickness_nm=replace(
            first.thickness_nm, upper=first.thickness_nm.upper + 1)), *rest))
        node = normal["hole_nodes"][RIM]
        stale_node = replace(normal["hole_node_pins"][RIM], revision="old-saved")
        inexact = replace(node, layer="bottom")
        for options in ({"hole_stack": None}, {"hole_stack": reordered}, {"hole_stack": changed_layer},
                        {"hole_nodes": {}}, {"hole_node_pins": {}}, {"hole_node_pins": {RIM: stale_node}},
                        {"hole_nodes": {RIM: inexact}}):
            with self.subTest(options=options), patch.object(budget, "assess",
                    side_effect=AssertionError("unverified hole must not enter admission")):
                self.assertEqual(fixture.project(**(normal | options)), expected)

        # The same true stack may not be read from a narrower selected window.
        for missing in ("stackup", "layer/core-A"):
            allowed = tuple(k for k in fixture.visible if k != missing)
            grant, selected = fixture.authority(allowed)
            supplemental = fixture.hole_input(selected=selected, grant=grant)
            with self.subTest(missing=missing), patch.object(route, "CopperModel",
                    side_effect=AssertionError("no independent authorized stack ordering")):
                narrow = route.project(fixture.snap, selected, current_access=grant,
                                       traces=fixture.trace_rows, **supplemental)
            standalone = route.project(fixture.snap, selected, current_access=grant, traces=fixture.trace_rows)
            self.assertEqual(narrow, standalone)
            self.assertTrue(json.loads(narrow.coordinates)["paths"])
            self.assertIsNone(json.loads(narrow.coordinates)["holes"])

    def test_expand_scope_with_irrelevant_net_or_hidden_reference_does_not_disclose_it(self):
        baseline = Fixture()
        big = Fixture(noise=70)
        self.assertNotEqual(baseline.snap.fingerprint, big.snap.fingerprint)
        self.assertEqual(baseline.project(**baseline.hole_input()), big.project(**big.hole_input()))
        allowed = tuple(k for k in baseline.visible if k not in ("layer/inner", "net/N"))
        permit, selected = baseline.authority(allowed)
        narrow = route.project(baseline.snap, selected, current_access=permit, traces=baseline.trace_rows)
        positions, graph = self.decode_both(narrow)
        self.assertEqual(narrow.trace_fidelity, "LOSSY")
        self.assertIn("reference_coverage_unverified", narrow.losses)
        self.assertIn("net_unverified", narrow.losses)
        for packet in (positions, graph):
            for path in packet["paths"]:
                self.assertIsNone(path["net"])
                self.assertNotIn("inner", path["reference_layers"])

    def test_wrong_revision_layer_or_pin_and_no_current_hole_grant_do_not_return_details(self):
        sample = Fixture()
        inputs = sample.hole_input()
        ordinary = sample.project()
        for options in (inputs | {"hole_grant": None}, sample.hole_input(classification="private"),
                        inputs | {"hole_pins": {}}, inputs | {"hole_grant": replace(inputs["hole_grant"], max_bytes=1)},
                        inputs | {"hole_pins": {VIA_ID: replace(inputs["hole_pins"][VIA_ID], classification=[])}},
                        inputs | {"vias": {VIA_ID: replace(inputs["vias"][VIA_ID], plated=None)}}):
            with self.subTest(options=options):
                self.assertEqual(sample.project(**options), ordinary)
        with patch.object(route, "hole_fingerprint", side_effect=AssertionError("denied hole cannot be accessed")):
            self.assertEqual(sample.project(**(inputs | {"hole_grant": None})), ordinary)
            self.assertEqual(sample.project(**(inputs | {"hole_grant": replace(inputs["hole_grant"], facts=("other",))})),
                             ordinary)
        self.assertEqual(route.project(replace(sample.snap, revision="other"), sample.window,
                                       current_access=sample.grant, traces=sample.trace_rows), route.Slice("UNKNOWN"))
        altered = Fixture(layer_change=True)
        self.assertEqual(route.project(altered.snap, sample.window, current_access=sample.grant,
                                       traces=altered.trace_rows), route.Slice("UNKNOWN"))
        self.assertEqual(altered.project(**inputs), altered.project())
        real_change, _ = self.decode_both(altered.project())
        self.assertEqual(real_change["paths"][0]["on_layer"], "inner")
        self.assertEqual(sample.project(current_access=None), route.Slice("UNKNOWN"))
