"""Q80-C03: one declared neighbor exit, two independent local consumers."""
from dataclasses import replace
from hashlib import sha256
from itertools import groupby, pairwise
import unittest

from forgepcb import corridor_witness as witness, route_review as route
from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference
from forgepcb.placement_review import Rect
from forgepcb.source_checks import Source


# The raw fixture is on a 1 µm cell grid; the production interfaces use nm.
CELL = 1000
HALF_TRACE = 2
HALO = 2
MINIMUM = 10
WINDOW = (0, 0, 100, 70)
EXIT = (48, 20, 52, 46)
LAYERS = ("L1", "L2")
NEIGHBOR, SIGNAL = "neighbor-N", "signal-S"
MOUTH = "neighbor-only-declared-exit"
MODE = "nominal"
PATHS = {
    "r-parent": ((8, 33), (21, 33), (21, 57), (82, 57), (82, 33), (92, 33)),
    "short": ((8, 33), (92, 33)),
    "upper": ((8, 33), (24, 33), (24, 54), (78, 54), (78, 33), (92, 33)),
    "lower": ((8, 33), (34, 33), (34, 12), (66, 12), (66, 33), (92, 33)),
}
# Separate contact declaration for the saved fixture. An envelope or common
# net name alone never adds a copper contact or proves reference coverage.
CONTACT_CHAINS = {
    "straight": ("S-A", "s1", "S-B"),
    "bent": ("S-A", "s1", "s2", "s3", "s4", "s5", "S-B"),
}
GUARDS = (
    route.Guard("neighbor_capacity", NEIGHBOR, MODE, MINIMUM * CELL),
    route.Guard("return_continuity", "reference-R", MODE, 1),
    route.Guard("power_margin_uv", "fixture-supply", MODE, 5),
    route.Guard("geometry_rules", "local-declared-checks", MODE, 1),
)


def nm(rect):
    return Rect(*(coord * CELL for coord in rect))


def shapes_for(points):
    """Intake's declared axis-aligned envelopes, not copper contact proof."""
    for i, ((ax, ay), (bx, by)) in enumerate(pairwise(points), 1):
        yield route.Shape(
            f"s{i}", SIGNAL, "trace", ("L1",),
            nm((min(ax, bx) - HALF_TRACE, min(ay, by) - HALF_TRACE,
                max(ax, bx) + HALF_TRACE, max(ay, by) + HALF_TRACE)),
            f"declared-segment-{i}:{ax},{ay}/{bx},{by}",
        )


def scan_grid(points, window):
    """Independent raster of raw centerlines; no Native, witnesses or overlap helpers."""
    left, bottom, right, top = EXIT
    # Incomplete halo is not empty ink. Never raster beyond the declared read window.
    if (left - HALO < window[0] or bottom - HALO < window[1]
            or right + HALO > window[2] or top + HALO > window[3]):
        return None
    keep = []
    for y in range(bottom, top):
        possible = True
        for x in range(left, right):
            # Doubled cell centers avoid floats and boundary rounding. Test
            # each center against the sweep vertices' square exclusion kernel.
            for (ax, ay), (bx, by) in pairwise(points):
                length = abs(bx - ax) + abs(by - ay)
                dx, dy = (bx > ax) - (bx < ax), (by > ay) - (by < ay)
                if dx and dy:
                    raise AssertionError("only axis-aligned supplied fixture tracks")
                if any(max(abs(2 * x + 1 - 2 * (ax + time * dx)),
                           abs(2 * y + 1 - 2 * (ay + time * dy))) < 2 * (HALF_TRACE + HALO)
                       for time in range(length + 1)):
                    possible = False
                    break
            if not possible:
                break
        keep.append(possible)

    runs = []
    cursor = bottom
    for free, cells in groupby(keep):
        end = cursor + sum(1 for _ in cells)
        if free:
            runs.append((cursor * CELL, end * CELL))
        cursor = end
    return tuple(runs), max((end - start for start, end in runs), default=0)


class Bench:
    def __init__(self, *, window=WINDOW, unrelated=False):
        self.window = window
        self.datum = route.Shape("fixed-datum", "reference", "protected", ("L1",),
                                 nm((89, 59, 94, 65)), "fixture datum")
        self.noise = (route.Shape("L2-other", "unrelated", "trace", ("L2",), nm(EXIT), "opposite-layer geometry"),)
        self.static = (self.datum,) + (self.noise if unrelated else ())
        self.parent = self.capture("r-parent", PATHS["r-parent"])
        self.scope = witness.Scope(self.parent.project_id, self.parent.revision, self.parent.fingerprint,
                                   "review-one-neighbor", self.parent.coordinate_ref, self.parent.stackup_ref,
                                   LAYERS, nm(window))
        rule = "fixture policy: one exit, travel x, width 10 grid cells, halo 2 cells"
        self.aperture = witness.Aperture(MOUTH, NEIGHBOR, "exit", "L1", nm(EXIT), "x", MINIMUM * CELL,
                                          HALO * CELL, Source("independent exit declaration", self.parent.revision,
                                                           sha256(rule.encode()).hexdigest()))
        self.policy = route.Policy(self.parent.fingerprint, "declared local cohort", nm(window),
                                   ("s1", "s2", "s3", "s4", "s5"), (self.datum.object_id,),
                                   (SIGNAL,), LAYERS, (), (route.Channel("signal-channel", MODE, "S-A", "S-B"),),
                                   GUARDS, True)
        self.locals = {}
        self.permits = {}
        self.loads = []
        self.before = self.book(self.parent, PATHS["r-parent"])

    def fixed(self, move_datum):
        if not move_datum:
            return self.static
        altered = replace(self.datum, envelope=nm((90, 59, 95, 65)))
        return (altered,) + self.static[1:]

    def capture(self, revision, points, *, move_datum=False):
        return route.Native("Q80-local-synthetic", revision, "integer nm top view", "declared L1-L2",
                            (*shapes_for(points), *self.fixed(move_datum)), True)

    def book(self, native, points):
        # The independently supplied cell mask checks only aperture capacity.
        # Other guard inputs and copper contacts are separate known fixture facts,
        # not inferred from that capacity, a nice-looking path, or a route verdict.
        grid = scan_grid(points, self.window)
        fill = f"fixture-fill/{native.revision}"
        chain = CONTACT_CHAINS["straight" if len(points) == 2 else "bent"]
        nodes = tuple(Node(uid, "L1", "pad" if uid in ("S-A", "S-B") else "trace", True,
                           f"explicit-copper/{native.revision}/{uid}") for uid in chain)
        planes = tuple(Node(uid, "L2", "plane", True, f"explicit-plane/{native.revision}/{uid}")
                       for uid in ("R-A", "R-B"))
        contacts = tuple(Contact(f"{a}:{b}", a, b, True, f"fixture-contact/{native.revision}/{a}/{b}")
                         for a, b in pairwise(chain))
        references = tuple(Reference(("contact", contact.contact_id), "R-A", "R-B", True,
                                     f"independent-reference/{native.revision}/{contact.contact_id}", fill)
                           for contact in contacts)
        copper = CopperModel(LAYERS, nodes + planes,
                             contacts + (Contact("R-continuous", "R-A", "R-B", True, "plane fixture touch"),),
                             (), True, fill)
        values = {"return_continuity": 1, "power_margin_uv": 20, "geometry_rules": 1}
        if grid is not None:
            values["neighbor_capacity"] = grid[1]
        measurements = tuple(route.Measurement(g.key, native.fingerprint, fill, values[g.kind],
                                               ("independent-cell-mask/" if g.kind == "neighbor_capacity" else
                                                "separate-fixed-fixture-fact/") + native.revision + "/" + g.kind)
                             for g in GUARDS if g.kind in values)
        return route.Readback(native.fingerprint, f"isolated-check/{native.revision}", fill, True, copper,
                              Assembly("public-fixture-mode", (), True, "explicit no links"), references,
                              measurements)

    def make(self, label, path, *, move_datum=False):
        points = PATHS[path]
        # Declare the proposal before deriving the candidate's exact capture
        # binding. Never regenerate the intended edits from a saved discrepancy.
        old = {s.object_id: s for s in self.parent.shapes}
        planned = {s.object_id: s for s in (*shapes_for(points), *self.fixed(move_datum))}
        edits = tuple(route.Edit(uid, old.get(uid), planned.get(uid)) for uid in sorted(old.keys() | planned.keys())
                      if old.get(uid) != planned.get(uid))
        length = sum(abs(ax - bx) + abs(ay - by) for (ax, ay), (bx, by) in pairwise(points)) * CELL
        proposal = route.Proposal(label, self.parent.fingerprint, f"planner/{label}", "supplied path",
                                  "recheck the same neighbor section", edits, length, 0)
        native = self.capture(label, points, move_datum=move_datum)
        source = Source(f"fixture-independent-capture/{label}", native.revision,
                        witness.capture_fingerprint(self.scope, label, native))
        self.locals[label] = native
        self.permits[label] = witness.Permit(label, source, tuple(planned), True, f"current/{label}")
        return route.Trial(proposal, "READ_BACK", f"saved-fixture/{label}", native, self.book(native, points))

    def load(self, permit):
        if self.permits.get(permit.candidate) != permit:
            raise AssertionError("not the current authorized excerpt")
        self.loads.append(permit.candidate)
        return self.locals[permit.candidate]

    def sections(self, *labels):
        return witness.compare(witness.Query(self.scope, labels, (MOUTH,)), current=lambda: witness.Authority(
            self.scope, (self.aperture,), tuple(self.permits.values())), load=self.load)

    def review(self, *trials):
        return route.compare(self.policy, self.parent, self.before, trials)


def section_map(result):
    return {row.candidate: row.sections[0] for row in result.candidates}


def check_map(result):
    return {row["candidate_id"]: row for row in result["trials"]}


def capacity(row):
    return next(g for g in row["guards"] if g["key"][0] == "neighbor_capacity")


class NeighborEscapeFlowTests(unittest.TestCase):
    def assert_no_release(self, report):
        self.assertEqual((report["selected"], report["write_authorized"], report["release_authorized"]),
                         (None, False, False))

    def test_shortest_uses_the_only_exit_but_two_different_local_shapes_preserve_it(self):
        f = Bench()
        short, top, low = (f.make(key, key) for key in ("short", "upper", "lower"))
        before = f.parent.fingerprint, tuple(trial.native.fingerprint for trial in (short, top, low))
        self.assertEqual(before[1], tuple(f.locals[k].fingerprint for k in ("short", "upper", "lower")))
        self.assertEqual({(p[0], p[-1]) for p in PATHS.values()}, {((8, 33), (92, 33))})
        a, b = f.sections("short", "upper"), f.sections("short", "lower")
        self.assertEqual(f.loads, ["short", "upper", "short", "lower"])
        self.assertEqual((a.status, a.outside_window, b.status, b.outside_window),
                         ("OBSERVED", "UNKNOWN", "OBSERVED", "UNKNOWN"))
        claims = section_map(a) | section_map(b)
        self.assertEqual(section_map(a)["short"], section_map(b)["short"])
        expected = {
            "short": (((20_000, 29_000), (37_000, 46_000)), 9_000, "BLOCKED_IN_ENVELOPE"),
            "upper": (((20_000, 46_000),), 26_000, "AVAILABLE_IN_ENVELOPE"),
            "lower": (((20_000, 46_000),), 26_000, "AVAILABLE_IN_ENVELOPE"),
        }
        for label, (runs, width, state) in expected.items():
            row = claims[label]
            self.assertEqual(scan_grid(PATHS[label], WINDOW), (runs, width))
            self.assertEqual((row.free_intervals_nm, row.retained_width_nm, row.state), (runs, width, state))
            self.assertEqual((row.aperture, row.neighbor, row.mouth, row.layer, row.axis, row.required_nm),
                             (MOUTH, NEIGHBOR, "exit", "L1", "y", 10_000))
        self.assertEqual(claims["short"].obstacles, (witness.Obstacle("s1", (29_000, 37_000)),))
        self.assertGreater(sum(high - low for low, high in claims["short"].free_intervals_nm), 10_000)
        self.assertEqual((claims["upper"].obstacles, claims["lower"].obstacles), ((), ()))
        self.assertNotEqual(top.native.shapes, low.native.shapes)

        reports = f.review(short, top, low)
        self.assert_no_release(reports)
        self.assertEqual(reports, f.review(low, short, top))
        rows = check_map(reports)
        self.assertEqual([rows[k]["soft_metrics"]["length_nm"] for k in ("short", "upper", "lower")],
                         [84_000, 126_000, 126_000])
        self.assertEqual(rows["short"]["state"], "REJECTED")
        self.assertEqual(rows["short"]["issues"], (dict(reason="guard_violation_or_regression",
                                                       subject=GUARDS[0].key, state="FAIL"),))
        for label in ("upper", "lower"):
            self.assertEqual((rows[label]["state"], rows[label]["issues"]), ("READY_FOR_REVIEW", ()))
        for label, row in rows.items():
            self.assertEqual((capacity(row)["before"], capacity(row)["after"]), (26_000, expected[label][1]))
            self.assertEqual((row["channels"][0]["after"]["topology"], row["channels"][0]["after"]["reference"]),
                             ("CONNECTED", "COVERED"))
        self.assertEqual((f.parent.fingerprint, tuple(trial.native.fingerprint for trial in (short, top, low))), before)

    def test_hard_locked_edit_is_separate_from_an_open_exit_and_unrelated_layer(self):
        base, extra = Bench(), Bench(unrelated=True)
        for f in (base, extra):
            f.make("short", "short")
            f.make("upper", "upper")
        self.assertEqual(base.sections("short", "upper"), extra.sections("short", "upper"))
        allowed = extra.make("low-good", "lower")
        locked = extra.make("low-locked", "lower", move_datum=True)
        observations = extra.sections("low-good", "low-locked")
        self.assertEqual(observations.status, "OBSERVED")
        by_id = section_map(observations)
        self.assertEqual(by_id["low-good"], by_id["low-locked"])
        self.assertEqual(by_id["low-locked"].state, "AVAILABLE_IN_ENVELOPE")
        review = extra.review(allowed, locked)
        self.assert_no_release(review)
        results = check_map(review)
        self.assertEqual((results["low-good"]["state"], results["low-locked"]["state"]),
                         ("READY_FOR_REVIEW", "REJECTED"))
        self.assertEqual(set((r["reason"], r["state"], r["subject"]) for r in results["low-locked"]["issues"]),
                         {("locked_object", "FAIL", "fixed-datum"),
                          ("object_outside_write_scope", "FAIL", "fixed-datum"),
                          ("net_or_layer_not_allowed", "FAIL", "fixed-datum")})
        self.assertEqual([capacity(row)["after"] for row in results.values()], [26_000, 26_000])

    def test_clearance_support_just_outside_window_is_unknown_not_zero_or_unroutable(self):
        # Everything needed to draw the upper route and the complete exit box
        # is inside this window; exactly one cell of the exit's halo is not.
        window = (0, 19, 100, 70)
        f = Bench(window=window)
        normal = f.make("upper", "upper")
        locked = f.make("upper-locked", "upper", move_datum=True)
        for key in ("r-parent", "upper"):
            self.assertIsNone(scan_grid(PATHS[key], window))
        observed = f.sections("upper", "upper-locked")
        self.assertEqual((observed.status, observed.outside_window), ("INCOMPLETE", "UNKNOWN"))
        for row in section_map(observed).values():
            self.assertEqual((row.state, row.reason, row.axis_span_nm, row.retained_width_nm, row.obstacles,
                              row.free_intervals_nm),
                             ("UNKNOWN", "section_support_outside_window", None, None, (), ()))
        report = f.review(normal, locked)
        self.assert_no_release(report)
        states = check_map(report)
        row = states["upper"]
        self.assertEqual((row["state"], capacity(row)["before"], capacity(row)["after"]),
                         ("UNKNOWN", None, None))
        self.assertEqual(row["issues"], (dict(reason="guard_evidence_missing", subject=GUARDS[0].key,
                                             state="UNKNOWN"),))
        self.assertEqual(states["upper-locked"]["state"], "REJECTED")
        self.assertIn(dict(reason="locked_object", state="FAIL", subject="fixed-datum"),
                      states["upper-locked"]["issues"])
        self.assertIn(row["issues"][0], states["upper-locked"]["issues"])
        self.assertEqual(row["channels"][0]["after"]["topology"], "CONNECTED")


if __name__ == "__main__":
    unittest.main()
