"""Q83-C04: identical local bytes cannot certify a changed outside dependency."""
from dataclasses import asdict, replace
from hashlib import sha256
import unittest

from forgepcb import corridor_witness, event_delta, events, identity, reread_reason, reread_set, route_review
from forgepcb import window_witness as window
from forgepcb.event_inputs import NativeReadback, record_commit
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.placement_review import Rect
from forgepcb.project import canonical
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask


PROJECT = "Q83 public retained window"
TASK = "same directed window"
READER = "synthetic bounded reader"
R1, R2 = "local-parent", "current-branch"
SIGNAL = "copper/window-local-trace"
FAR = "layer/withheld-remote-reference"
NECK = "copper/withheld-neighbor-exit-occupancy"
OTHER = "copper/withheld-unrelated-outer-trace"
TOUCH = "layer/in-window-reference"
PAIR = (SIGNAL, NECK)
TARGET = reread_set.Target(SIGNAL, (NECK,))
EVENT_PINS = ("identity-head", "physical-readback")


def stamp(ref, revision, data):
    return Source(ref, revision, sha256(data).hexdigest())


class Current:
    """Producer-held exact, separately restored event; not the outward window."""

    def __init__(self, fixture, kind, capture):
        self.kind = kind
        self.capture = capture
        old = fixture.before
        log = events.EventLog(old.snapshot())
        entry, delta = record_commit(log, old, capture, kind="native_readback",
                                     operation_id=f"control-only-{kind}", cause_id="confirmed independent saved result",
                                     sequence=1, parent_event_id=None)
        source = entry.dumps()
        self.pin = sha256(source.encode("utf-8")).hexdigest()
        self.event = events.EngineeringEvent.loads(source, expected=self.pin)
        self.log = events.EventLog.loads(log.dumps(), expected=log.checkpoint)
        self.snapshot = self.log.head("native")
        self.delta = delta
        assert self.log.events == (self.event,) and self.event.after == self.snapshot == capture.snapshot()

    def integrity(self):
        return self.log.dumps(), self.log.checkpoint, self.capture.physical.fingerprint()


class Fixture:
    def __init__(self):
        # These literals are fixture authority, not generated from the window
        # suggestion or from the later observed impact.
        schematic = identity.Snapshot(PROJECT, {"page-one": "coupon"},
            {"run-net": "signal", "private-neighbor-net": "shared exit customer",
             "private-unrelated-net": "independent outer net"},
            (identity.Component((), "public-local-part", "page-one", "C1", "TEST-A",
                                {"01": identity.Pin("run-net")}),))
        h1 = History.bootstrap(Revision(R1, 1, None, schematic))
        h2, report = h1.advance(Revision(R2, 2, h1.head, schematic))
        assert report["recorded"] and not report["write_authorized"]
        rows = h1.bindings(h1.head)
        uid = rows[0]["persistent_id"]
        assert h2.bindings(h2.head) == rows

        metals = stamp("steel fixture plating spec", "lot0", b"fixed approved copper spec")
        insulator = stamp("fixed substrate", "lot0", b"fixed synthetic substrate")
        mask = Mask(stamp("mask declaration", "lot0", b"there is no mask"), False)
        silver = lambda ident: Layer(ident, "copper", Interval(31_000, 34_000), metals)
        spacer = lambda ident: Layer(ident, "dielectric", Interval(88_000, 92_000), insulator, Interval(4010, 4100))
        layers = (silver("signal-top"), spacer("local-core"), silver(TOUCH.removeprefix("layer/")),
                  spacer("remote-core"), silver(FAR.removeprefix("layer/")))
        local = Trace(SIGNAL.removeprefix("copper/"), "run-net", "signal-top", 900,
                      ((2_000, 1_000), (14_000, 1_000)), (PadEnd(uid, "01"),),
                      (TOUCH.removeprefix("layer/"), FAR.removeprefix("layer/")))
        throat = Trace(NECK.removeprefix("copper/"), "private-neighbor-net", "signal-top", 1000,
                       ((20_000, 9_000), (25_000, 9_000)), (), ())
        outside = Trace(OTHER.removeprefix("copper/"), "private-unrelated-net", "signal-top", 1000,
                        ((32_000, 1_000), (33_000, 1_000)), (), ())
        self.box = Rect(0, 0, 16_000, 6_000)
        placed = (Placed(uid, Pose(2_000, 1_000, 0, "front")),)
        save = PhysicalReadback(h1.head, stamp("fixture parent", R1, b"parent capture"), None,
                                PhysicalStack(layers, mask), placed, (local, throat, outside))
        self.before = NativeReadback(h1, h1.head, save, save.fingerprint())
        self.first = self.before.snapshot()
        self.local_ids = (SIGNAL, "placement/" + uid, "component/" + uid, "net/run-net",
                          "layer/signal-top", "layer/local-core", TOUCH, "layer/remote-core", "solder-mask")
        self.required = tuple(sorted((*self.local_ids, FAR, NECK)))
        self.scope_target = window.Target((SIGNAL,), physical=(SIGNAL,), corridors=(PAIR,))
        changed_stack = replace(save.stack, layers=(*layers[:-1], replace(
            layers[-1], thickness_nm=Interval(39_000, 42_000),
            material=stamp("independent replacement material", "lot1", b"new remote reference material"))))
        inside_exit = replace(throat, vertices_nm=((20_000, 6_500), (25_000, 6_500)))
        outside_shift = replace(outside, vertices_nm=((32_000, 4_000), (33_000, 4_000)))
        self.currents = {}
        for kind, update in {
            "remote-layer": dict(stack=changed_stack),
            "shared-exit": dict(traces=(local, inside_exit, outside)),
            "outer-net": dict(traces=(local, throat, outside_shift)),
        }.items():
            phys = replace(save, identity=h2.head, parent_sha256=save.fingerprint(),
                           source=stamp("separate confirmed save " + kind, R2, kind.encode()), **update)
            self.currents[kind] = Current(self, kind, NativeReadback(h2, h2.head, phys, phys.fingerprint()))

    @staticmethod
    def trace(capture, key):
        picked, = [row for row in capture.physical.traces if "copper/" + row.copper_id == key]
        return picked

    def interior(self, capture):
        """Exact normalized local facts and typed geometry; exclude only the envelope version."""
        table = capture.snapshot().index()
        local = self.trace(capture, SIGNAL)
        return canonical(dict(facts={k: asdict(table[k]) for k in self.local_ids}, trace=asdict(local),
                              placements=[asdict(p) for p in capture.physical.placements]))

    def corridor(self, snapshot):
        scope = window.Scope(PROJECT, snapshot.revision, "native", TASK)
        fact = snapshot.index()
        # Direction and purpose are independently declared, not inferred
        # from the two traces' distance or matching net/labels.
        witness = canonical([TASK, snapshot.revision, PAIR, "same directed reserved portal"])
        return window.Corridor(scope, *PAIR, window.fact_fingerprint(fact[SIGNAL]),
                               window.fact_fingerprint(fact[NECK]),
                               stamp("independent directed shared-use record", snapshot.revision, witness.encode()))

    def authorized_window(self, capture, visible):
        snapshot = capture.snapshot()
        granted = set(visible)
        table = snapshot.index()
        proofs = []
        for key in sorted(granted):
            row = table[key]
            deps = tuple(dep for dep in row.depends_on or () if dep in granted)
            proofs.append(window.FactPermit(key, window.fact_fingerprint(row), deps,
                                            row.depends_on is not None and set(row.depends_on) <= granted))
        measured = self.trace(capture, SIGNAL)
        allowed_refs = tuple(r for r in measured.reference_layers if "layer/" + r in granted)
        trace_pin = window.TracePermit(SIGNAL, window.fact_fingerprint(table[SIGNAL]),
                                       window.trace_fingerprint(measured), measured.terminals, allowed_refs,
                                       True, allowed_refs == measured.reference_layers)
        scope = window.Scope(PROJECT, snapshot.revision, "native", TASK)
        corridor = self.corridor(snapshot) if NECK in granted else None
        return window.Access(scope, self.scope_target, tuple(proofs), (trace_pin,),
                             (corridor.fingerprint(),) if corridor is not None else ()), corridor

    def query(self, capture, selected, visible, *, earlier_candidate=None):
        access, corridor = self.authorized_window(capture, visible)
        if earlier_candidate is not None:
            # Demonstrate equality of local bytes does not validate independently
            # observed remote rows or the old scoped corridor descriptor.
            old_access, old_corridor = self.authorized_window(self.before, visible)
            old_fact = {row.object_id: row for row in old_access.facts}
            key = earlier_candidate
            access = replace(access, facts=tuple(old_fact[key] if row.object_id == key else row for row in access.facts))
            if key == NECK:
                corridor = old_corridor  # Current authority still expects the actual current proof.
        return window.check(capture.snapshot(), window.Window(access.scope, selected), current_access=access,
                            traces={SIGNAL: self.trace(capture, SIGNAL)},
                            corridors={PAIR: corridor} if corridor is not None else {})

    def recorded_read(self):
        # This roster and actual checkout existed before any outside move.
        # It is not derived by filling in an inventory from the after snapshot.
        assert self.query(self.before, self.required, self.required) == window.Report("COVERED_IN_SCOPE")
        old = reread_set.Read(TARGET, self.required, reread_set.read_fingerprint(self.first, TARGET, self.required))
        return reread_set.Inventory(READER, 1, event_delta.Anchor.of(self.first), (old,))

    def scope(self, frame, prior, visible):
        through = event_delta.Anchor.of(frame.snapshot)
        interval = event_delta.Window(prior.snapshot, through)
        return reread_set.Access(READER, 2, interval, frame.log.checkpoint, (TARGET,),
                                 tuple(k for k in visible if k != SIGNAL), (SIGNAL,), prior.fingerprint)

    def reread(self, frame, prior, visible, *, disclose):
        access = self.scope(frame, prior, visible)
        allowed = None
        if disclose:
            allowed = reread_reason.Disclosure(READER, 2, access.window, access.checkpoint,
                (reread_reason.EventPin(1, frame.pin, True),), tuple(visible))
        return reread_reason.read(frame.log, frame.snapshot, current_access=reread_reason.Access(access, allowed),
                                  prior_reads=prior)

    def visible_changes(self, frame, visible):
        interval = event_delta.Window(event_delta.Anchor.of(self.first), event_delta.Anchor.of(frame.snapshot))
        return event_delta.read(frame.log, interval, current_access=event_delta.Access(READER, 1, interval, visible),
                                trusted_checkpoint=frame.log.checkpoint)

    def inspect_outside_exit(self):
        """Authorized external occupancy control; not part of the window geometry."""
        def shape(capture):
            row = self.trace(capture, NECK)
            (ax, ay), (bx, by) = row.vertices_nm
            assert ay == by and ax < bx and ax > self.box.x1
            half = row.width_nm // 2
            return route_review.Shape(NECK, row.net_id, "trace", (row.layer_id,),
                                      Rect(ax, ay - half, bx, ay + half), "independent saved envelope")

        def native(capture):
            return route_review.Native(PROJECT, capture.expected.version, "declared nm", "actual fixture stack",
                                       (shape(capture),), True)
        parent = native(self.before)
        scope = corridor_witness.Scope(PROJECT, R1, parent.fingerprint, TASK, parent.coordinate_ref,
                                       parent.stackup_ref, ("signal-top",), Rect(19_000, 0, 28_000, 10_000))
        entry = corridor_witness.Aperture("outside shared exit", "private-neighbor-net", "exit", "signal-top",
                                          Rect(22_000, 5_000, 23_000, 8_000), "x", 1500, 0,
                                          stamp("approved outside access slab", R1, b"separate exit authorization"))
        chosen = ("remote-layer", "shared-exit")
        captured = {label: native(self.currents[label].capture) for label in chosen}
        permits = {label: corridor_witness.Permit(label, Source("authorized outside archive", R2,
                   corridor_witness.capture_fingerprint(scope, label, captured[label])), (NECK,), True, "current")
                   for label in chosen}

        def load(permit):
            assert permits[permit.candidate] == permit
            return captured[permit.candidate]

        compared = corridor_witness.compare(corridor_witness.Query(scope, chosen, (entry.id,)),
            current=lambda: corridor_witness.Authority(scope, (entry,), tuple(permits.values())), load=load)
        assert compared.status == "OBSERVED" and compared.outside_window == "UNKNOWN"
        return tuple((p.candidate, p.sections[0].state, p.sections[0].retained_width_nm)
                     for p in compared.candidates)


class WindowChangePropagationFlowTests(unittest.TestCase):
    def test_single_outside_changes_recheck_exact_dependencies_despite_equal_inside_bytes(self):
        world = Fixture()
        previous = world.recorded_read()
        inside = world.interior(world.before)
        first = world.query(world.before, world.local_ids, world.required)
        self.assertEqual(first, window.Report("OMISSIONS", (
            window.Omission(NECK, SIGNAL, "explicit_corridor"),
            window.Omission(FAR, SIGNAL, "reference_layer"),
            window.Omission(FAR, SIGNAL, "snapshot_dependency"),
        )))
        self.assertEqual(world.inspect_outside_exit(), (
            ("remote-layer", "AVAILABLE_IN_ENVELOPE", 3000), ("shared-exit", "BLOCKED_IN_ENVELOPE", 1000)))
        controls = (
            ("remote-layer", FAR, True, "REREAD"),
            ("shared-exit", NECK, False, "REREAD"),
            ("outer-net", OTHER, False, "REUSABLE"),
        )
        for key, changed, actual_trace_impact, decision in controls:
            with self.subTest(change=key):
                frame = world.currents[key]
                saved = frame.integrity()
                self.assertEqual(world.interior(frame.capture), inside)
                self.assertEqual(frame.event.before, world.first)
                self.assertEqual(set(frame.delta.changed_ids) - set(EVENT_PINS), {changed})
                self.assertEqual(frame.delta, events.impact(frame.event.before, frame.event.after))
                self.assertEqual(SIGNAL in frame.delta.observe_ids, actual_trace_impact)
                self.assertFalse(frame.delta.full_recheck)
                exposed = world.visible_changes(frame, world.required)
                self.assertEqual(tuple(c.object_id for c in exposed.changes),
                                 () if changed == OTHER else (changed,))
                result = world.reread(frame, previous, world.required, disclose=True)
                row, = result.rows
                self.assertEqual((result.status, row.object_id, row.current, row.outcome),
                                 ("REVIEWED", SIGNAL, "OBSERVED", decision))
                current_selection = world.query(frame.capture, world.local_ids, world.required)
                self.assertEqual(current_selection, first)
                if key == "remote-layer":
                    self.assertEqual(row.first_cause.root_id, SIGNAL)
                    self.assertEqual(row.first_cause.outcome, "dependency_recheck")
                    self.assertEqual([(edge.source_id, edge.consumer_id) for edge in row.first_cause.witness.edges],
                                     [(FAR, SIGNAL)])
                elif key == "shared-exit":
                    self.assertEqual((row.first_cause.root_id, row.first_cause.outcome, row.first_cause.witness),
                                     (NECK, "changed", None))  # Explicit read root, not a fabricated copper edge.
                else:
                    self.assertIsNone(row.first_cause)
                if decision == "REREAD":
                    stale = world.query(frame.capture, world.required, world.required, earlier_candidate=changed)
                    self.assertEqual(stale.status, "UNKNOWN")
                    self.assertTrue(stale.gaps)
                # This is a new selection and current grant, not reuse of the
                # old complete window conclusion or permission to write.
                fresh_selection = (*world.local_ids, *sorted({row.object_id for row in current_selection.omissions}))
                self.assertEqual(world.query(frame.capture, fresh_selection, world.required),
                                 window.Report("COVERED_IN_SCOPE"))
                self.assertEqual(frame.integrity(), saved)

    def test_current_scope_contraction_keeps_visible_gaps_without_disclosing_outside_changes(self):
        world = Fixture()
        prior = world.recorded_read()
        public = []
        for frame in world.currents.values():
            before = frame.integrity()
            narrow = world.local_ids
            visible = world.query(frame.capture, narrow, narrow)
            self.assertEqual(visible, window.Report("UNKNOWN", gaps=tuple(sorted(window.Gap(SIGNAL, s) for s in (
                "dependency_coverage_unknown", "reference_coverage_unknown", "corridor_unverified")))))
            read = world.reread(frame, prior, narrow, disclose=False)
            self.assertEqual(read, reread_reason.Report("REVIEWED", "selected_targets",
                                (reread_reason.Row(SIGNAL, "OBSERVED", "UNKNOWN"),)))
            narrowed_events = world.visible_changes(frame, narrow)
            self.assertEqual((narrowed_events.status, narrowed_events.changes), ("READ", ()))
            # In particular, an empty visible event set cannot certify that
            # an otherwise identical window is reusable or fully observed.
            public_body = canonical([asdict(visible), asdict(read)])
            for hidden in (FAR, NECK, OTHER, "private-neighbor-net", "private-unrelated-net",
                           frame.event.event_id, frame.event.operation_id, frame.pin, frame.log.checkpoint):
                self.assertNotIn(hidden, public_body)
            public.append(public_body)
            self.assertEqual(world.query(frame.capture, world.required, narrow), window.Report("BLOCKED"))
            self.assertEqual(frame.integrity(), before)
        self.assertEqual(public, [public[0]] * 3)

        # Withdrawing just the reference arm must not erase the remaining
        # independently viable selection evidence for the explicitly shared exit.
        frame = world.currents["remote-layer"]
        only_neighbor = (*world.local_ids, NECK)
        partial = world.query(frame.capture, world.local_ids, only_neighbor)
        self.assertEqual(partial, window.Report("OMISSIONS",
            (window.Omission(NECK, SIGNAL, "explicit_corridor"),),
            (window.Gap(SIGNAL, "dependency_coverage_unknown"), window.Gap(SIGNAL, "reference_coverage_unknown"))))
        self.assertNotIn(FAR, canonical(asdict(partial)))


if __name__ == "__main__":
    unittest.main()
