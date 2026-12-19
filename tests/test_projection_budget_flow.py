"""Z06/Z09: real scoped route projections, local R10c, and exact UTF-8 audit."""
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import context_budget as budget, context_delta_budget as delta, context_overlap as archive
from forgepcb import events, route_observation_slice as route, window_witness
from test_route_observation_slice import Fixture
from test_window_witness import A


AUDIENCE = budget.Target("parser", "local_parser", "合成路线本地核对", "no-model", "1")
READER, PURPOSE = "scoped-byte-comparison", "same local authorized route projection"
PATH, LOSSES, FRAME = "route-view", "required-readback-gaps", "observed-coordinate-frame"
IDS = (PATH, LOSSES, FRAME)
NEEDED = (PATH, LOSSES)
HOLE = "hole_inventory_unverified"
GOLD_POINTS = ((25_500, -50_600), (50_900, -25_200), (76_300, 25_600))


def wire(value):
    # Independently encode the decoded actual wire row, not a producer's
    # size, count of code points, or a pretend model tokenizer.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def recorded_rows(preflight):
    return {item["id"]: item for item in json.loads(preflight.payload)["fragments"]}


class Captures:
    """Exact synthetic current authority and archive, not a delivery service."""

    def __init__(self, sample):
        self.scope = budget.Scope.for_binding(events.Binding(sample.snap, "Q80-independent-route",
                                                              "local-presentation", "1", (A,), 1))
        self.source = sample.observed.physical.source
        self.captures, self.permits, self.opened = {}, {}, []

    def pieces(self, text, known_losses):
        stable = (A,)
        fields = dict(scope=self.scope, objects=stable, kind="document", classification="public",
                      source=self.source, current=True)
        # The gap notice and normalized coordinate-frame statements can be
        # complete as statements, while underlying route coverage is partial.
        return (
            budget.Fragment(PATH, locator="获准走线:视图", text=text, coverage="partial", **fields),
            budget.Fragment(LOSSES, locator="获准走线:需补读", coverage="complete",
                            text=wire({"说明": "孔清单仍须取得独立读回", "losses": known_losses}).decode(), **fields),
            budget.Fragment(FRAME, locator="获准走线:坐标基准", coverage="complete",
                            text=wire({"坐标单位": "nm", "axes": ["readback-x", "readback-y"]}).decode(), **fields),
        )

    def evaluate(self, key, order, fragments):
        req = budget.Request(self.scope, AUDIENCE, (A,), IDS, NEEDED, True, 0)
        grant = budget.Grant(self.scope, AUDIENCE, (A,), IDS, ("public",), 30_000, 0)
        admitted = budget.assess(req, grant, fragments, limit=3)
        assert admitted.admitted and admitted.next_cursor is None and admitted.input_tokens is None, admitted
        capture = archive.Capture(key, req, grant, fragments, admitted, PURPOSE, 3)
        origins = tuple(archive.Origin(f.fact_id, "independently observable route fixture", f.source)
                        for f in fragments)
        self.captures[key] = capture
        self.permits[key] = archive.Permit(key, capture.fingerprint(), order, "present-" + key,
                                          self.scope, AUDIENCE, PURPOSE, (A,), IDS, ("public",),
                                          origins, archive.Selection(IDS, (A,), IDS, ("public",)))
        return admitted

    def authority(self):
        return archive.Authority(self.scope.project, READER, tuple(self.permits.values()))

    def load(self, permit):
        assert permit is self.permits[permit.key]
        self.opened.append(permit.key)
        return self.captures[permit.key]

    def compare(self, old, current):
        return delta.compare(archive.Query(self.scope.project, READER, (old, current)),
                             current=self.authority, load=self.load)


class ProjectionBudgetFlowTests(unittest.TestCase):
    def setUp(self):
        self.sample = Fixture()
        self.assertEqual(self.sample.trace.vertices_nm, GOLD_POINTS)
        self.assertEqual(window_witness.check(self.sample.snap, self.sample.window,
                            current_access=self.sample.grant, traces=self.sample.trace_rows),
                         window_witness.Report("COVERED_IN_SCOPE"))
        with patch.object(Path, "read_bytes", side_effect=AssertionError("projection must not open physical originals")):
            self.projected = self.sample.project()  # No hole readback or additional source grant.
        self.assertEqual((self.projected.status, self.projected.losses), ("LOSSY", (HOLE,)))
        self.store = Captures(self.sample)

    def pages(self):
        a = self.store.evaluate("coordinates", 1, self.store.pieces(self.projected.coordinates, (HOLE,)))
        b = self.store.evaluate("topology", 2, self.store.pieces(self.projected.topology, (HOLE,)))
        return a, b

    def membership_and_sizes(self, result, before, current):
        self.assertEqual((result.status, result.reason, result.measurement),
                         ("REVIEWED", "preflight_rows_only", "SAME_BASIS"))
        a, b = (len(item.payload.encode("utf-8")) for item in (before, current))
        decoded = recorded_rows(current)
        lengths = {key: len(wire(item)) for key, item in decoded.items()}
        full = result.sizes
        self.assertNotEqual(b, len(current.payload))  # The Chinese field is actually on the wire.
        self.assertEqual((full.prior_wire_bytes, full.current_wire_bytes), (a, b))
        self.assertEqual({r.fact: r.wire_row_bytes for r in result.rows}, lengths)
        self.assertEqual(full.necessary_row_bytes, sum(lengths[key] for key in NEEDED))
        self.assertEqual(full.omission_candidate_row_bytes, lengths[FRAME])
        self.assertEqual(full.frame_bytes, b - sum(lengths.values()))
        self.assertGreater(full.frame_bytes, 0)
        self.assertEqual(full.unknown_bytes, full.frame_bytes)
        self.assertEqual(b, full.necessary_row_bytes + full.omission_candidate_row_bytes + full.unknown_bytes)
        self.assertEqual({r.fact: r.disposition for r in result.rows},
                         {PATH: "NECESSARY", LOSSES: "NECESSARY", FRAME: "OMISSION_CANDIDATE"})

    def test_both_real_encodings_and_reread_byte_partition_share_the_same_lossy_window(self):
        before, current = self.pages()
        coordinate, topology = (recorded_rows(value)[PATH]["text"] for value in (before, current))
        direct, graph = map(json.loads, (coordinate, topology))
        self.assertEqual(direct["paths"][0]["points"], list(map(list, GOLD_POINTS)))
        pos = graph["paths"][0]
        chain = [pos["anchor"]]
        for dx, dy in pos["steps"]:
            chain.append([chain[-1][0] + dx, chain[-1][1] + dy])
        self.assertEqual(chain, list(map(list, GOLD_POINTS)))
        for view in (direct, graph):
            self.assertEqual((view["losses"], view["holes"], view["connectivity"]),
                             ([HOLE], None, "UNVERIFIED"))
        self.assertEqual(route.verify(self.projected, coordinates=coordinate, topology=topology),
                         route.Reconstruction("LOSSY", True, "EXACT", (HOLE,)))

        actual = self.store.compare("coordinates", "topology")
        self.assertEqual(self.store.opened, ["coordinates", "topology"])
        self.membership_and_sizes(actual, before, current)
        reasons = {r.fact: r.reasons for r in actual.rows}
        self.assertIn("row_changed", reasons[PATH])
        self.assertEqual(reasons[LOSSES], ("current_request_requires_row",))
        self.assertEqual(reasons[FRAME], ("same_authorized_row",))
        self.assertEqual((self.sample.observed.snapshot(), self.sample.observed.physical.fingerprint()),
                         self.sample.old_state)

    def test_shorter_wire_missing_only_the_real_loss_cannot_be_considered_equivalent(self):
        before, current = self.pages()
        shortened = json.loads(self.projected.topology)
        self.assertEqual(shortened["losses"], [HOLE])
        shortened["losses"].remove(HOLE)
        short = self.store.evaluate("short-topology", 3, self.store.pieces(wire(shortened).decode(), (HOLE,)))
        self.assertLess(len(short.payload.encode("utf-8")), len(current.payload.encode("utf-8")))
        self.assertEqual(json.loads(recorded_rows(short)[PATH]["text"]),
                         json.loads(self.projected.topology) | {"losses": []})
        real = route.verify(self.projected, coordinates=recorded_rows(before)[PATH]["text"],
                            topology=recorded_rows(short)[PATH]["text"])
        self.assertFalse(real.same_authorized_projection, "missing real hole loss cannot win by wire length")
        self.assertEqual((real.trace_fidelity, real.losses), ("LOSSY", ("representation_unverified",)))
        # R10c only measures and delta only partitions the actual pages.
        # Neither certifies replacement of an incomplete engineering view.
        audit = self.store.compare("coordinates", "short-topology")
        self.membership_and_sizes(audit, before, short)
        self.assertGreater(audit.sizes.necessary_row_bytes, 0)
        self.assertIn("row_changed", {r.fact: r.reasons for r in audit.rows}[PATH])

        # A provider dropping the whole field rather than one item is not
        # an equivalent compact encoding either.
        del shortened["losses"]
        absent = self.store.evaluate("absent-loss-field", 4,
                                     self.store.pieces(wire(shortened).decode(), (HOLE,)))
        self.assertLess(len(absent.payload.encode("utf-8")), len(short.payload.encode("utf-8")))
        self.assertFalse(route.verify(self.projected, coordinates=recorded_rows(before)[PATH]["text"],
                         topology=recorded_rows(absent)[PATH]["text"]).same_authorized_projection)

    def test_real_byte_budget_boundary_and_missing_required_gap_row(self):
        _, admitted = self.pages()
        saved = self.store.captures["topology"]
        size = len(admitted.payload.encode("utf-8"))
        fit = budget.assess(saved.request, replace(saved.grant, max_bytes=size), saved.fragments, limit=3)
        too_tight = budget.assess(saved.request, replace(saved.grant, max_bytes=size - 1), saved.fragments, limit=3)
        dropped = budget.assess(saved.request, saved.grant,
                                 tuple(row for row in saved.fragments if row.fact_id != LOSSES), limit=3)
        self.assertEqual((fit.admitted, fit.payload, fit.input_tokens), (True, admitted.payload, None))
        self.assertEqual((too_tight.admitted, too_tight.payload, dropped.admitted, dropped.payload),
                         (False, None, False, None))
