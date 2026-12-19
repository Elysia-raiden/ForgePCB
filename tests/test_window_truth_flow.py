"""Z04: real committed readback and impact versus a permission-scoped window check."""

from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import events, identity, impact_trace, window_witness as window
from forgepcb.event_inputs import NativeReadback, record_commit
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.project import canonical
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask


PROJECT = "public-window-test"
TASK = "approved directed routing review"
RUN = "copper/in-window-signal"
NEIGHBOR = "copper/parallel-one"
MID = "layer/near-reference"
NET = "net/same-net"
BASE, HERE = "r1-saved", "r2-saved"
UNSET = object()


def wire_id(key):
    return key.removeprefix("copper/")


def source(label, revision, evidence):
    return Source(label, revision, sha256(evidence).hexdigest())


class NativeWorld:
    def __init__(self, *, fanout=0, far="outer-private-reference", support="private-cross-window-throat",
                 missing_refs=False):
        # Independent schematic UID/pin list and native readback fixture.
        # Same stable net deliberately does not approve a geometric relation.
        logic = identity.Snapshot(PROJECT, {"p": "routing coupon"}, {"same-net": "shared display net"}, (
            identity.Component((), "local-1", "p", "REF1", "TEST-2",
                               {"01": identity.Pin("same-net"), "1": identity.Pin("same-net")}),
        ))
        h1 = History.bootstrap(Revision(BASE, 1, None, logic))
        h2, report = h1.advance(Revision(HERE, 2, h1.head, logic))
        assert report["recorded"] and not report["write_authorized"]
        local, = h1.bindings(h1.head)
        assert h2.bindings(h2.head) == [local]
        uid = local["persistent_id"]
        self.near_placement = "placement/" + uid
        self.component = "component/" + uid
        self.far, self.neck = "layer/" + far, "copper/" + support
        self.route_rule = "rule-input/" + wire_id(RUN)
        self.scope = window.Scope(PROJECT, HERE, "native", TASK)
        self.old_scope = replace(self.scope, revision=BASE)
        self.target = window.Target((RUN,), physical=(RUN,), corridors=((RUN, self.neck),))
        self.endpoint = PadEnd(uid, "01")
        self.noise = tuple(f"copper/scope-excluded-segment-{i:03}" for i in range(fanout))

        metal = source("fixed copper spec", "material-1", b"public synthetic copper thickness")
        core = source("fixed dielectric spec", "material-1", b"public synthetic dielectric properties")
        mask = Mask(source("fixed mask spec", "material-1", b"public synthetic absent mask"), False)
        copper = lambda name: Layer(name, "copper", Interval(31_000, 34_000), metal)
        dielectric = lambda name: Layer(name, "dielectric", Interval(88_000, 93_000), core, Interval(4010, 4150))
        ordered = (copper("signal-top"), dielectric("core-a"), copper("near-reference"),
                   dielectric("core-b"), copper(far))
        edited_remote = replace(ordered[-1], thickness_nm=Interval(42_000, 45_000))
        placement = (Placed(uid, Pose(2_000, 1_000, 0, "front")),)

        direct = ((2_000, 1_000), (14_000, 1_000))
        route = Trace(wire_id(RUN), "same-net", "signal-top", 900, direct, (self.endpoint,),
                      ("near-reference", far))
        # Positive geometry coincidence alone does not establish the approved
        # direction; an independent control record supplies it below.
        neck = Trace(support, "same-net", "signal-top", 900, direct, (PadEnd(uid, "1"),),
                     ("near-reference",))
        other = replace(neck, copper_id=wire_id(NEIGHBOR))
        off_window = tuple(replace(other, copper_id=wire_id(key),
                                   vertices_nm=((18_000+i, 200), (18_300+i, 500)))
                           for i, key in enumerate(self.noise))
        before = PhysicalReadback(h1.head, source("fixture capture 1", BASE, b"original coupon"),
                                  None, PhysicalStack(ordered, mask), placement, (route, neck, other, *off_window))
        next_route = replace(route, reference_layers=None) if missing_refs else route
        after = PhysicalReadback(h2.head, source("fixture capture 2", HERE, b"separate saved coupon"),
                                 before.fingerprint(), PhysicalStack((*ordered[:-1], edited_remote), mask),
                                 placement, (next_route, neck, other, *off_window))
        self.prior_readback = NativeReadback(h1, h1.head, before, before.fingerprint())
        self.current_readback = NativeReadback(h2, h2.head, after, after.fingerprint())

        # Authoritative producer pins its own publication before sending it
        # to another read-only process boundary.
        log = events.EventLog(self.prior_readback.snapshot())
        out, self.impact = record_commit(log, self.prior_readback, self.current_readback, kind="native_readback",
            operation_id="synthetic-save-remote-layer", cause_id="independent reference thickness observation",
            sequence=1, parent_event_id=None)
        self.event_sha256 = sha256(out.dumps().encode("utf-8")).hexdigest()
        self.event = events.EngineeringEvent.loads(out.dumps(), expected=self.event_sha256)
        self.saved, self.checkpoint = log.dumps(), log.checkpoint
        self.log = events.EventLog.loads(self.saved, expected=self.checkpoint)
        self.snapshot = self.log.head("native")
        assert self.log.events == (self.event,) and self.event.after == self.snapshot == self.current_readback.snapshot()
        self.index = self.snapshot.index()
        self.physical = {"copper/" + r.copper_id: r for r in after.traces}

        self.local_window = (RUN, self.near_placement, self.component, NET, "layer/signal-top",
                             "layer/core-a", "layer/core-b", "solder-mask")
        self.visible_for_task = (*self.local_window, MID, self.far, self.neck, NEIGHBOR, self.route_rule)
        self.narrow = (*self.local_window, MID)
        self.proof = self.corridor(self.snapshot, self.scope)

    def corridor(self, snapshot, scope, *, consumer=RUN):
        # Independent corridor observation, with its own source, exact task
        # and two current facts. Not a native connectivity claim or write grant.
        table = snapshot.index()
        decision = canonical(dict(task=TASK, revision=scope.revision, direction=[consumer, self.neck],
                                  condition="narrow shared passage required by this fixture"))
        return window.Corridor(scope, consumer, self.neck, window.fact_fingerprint(table[consumer]),
                               window.fact_fingerprint(table[self.neck]),
                               source("separate directed-passage register", scope.revision, decision.encode()))

    def approve(self, visible, *, target=None, proof=UNSET, current=UNSET):
        """Control-plane fixture restricted by an explicit roster, NOT the selected window."""
        supplied = self.snapshot if current is UNSET else current
        requested = self.target if target is None else target
        authority_scope = replace(self.scope, revision=supplied.revision)
        available = frozenset(visible)
        table = supplied.index()
        fact_grants = []
        for key in sorted(available):
            item = table[key]
            edges = tuple(k for k in item.depends_on or () if k in available)
            fact_grants.append(window.FactPermit(key, window.fact_fingerprint(item), edges,
                              item.depends_on is not None and set(item.depends_on) <= available))
        trace_grants = []
        for key in requested.physical:
            row = self.physical[key]
            endpoints = tuple(e for e in row.terminals or () if "placement/" + e.component_id in available)
            refs = tuple(r for r in row.reference_layers or () if "layer/" + r in available)
            trace_grants.append(window.TracePermit(key, window.fact_fingerprint(table[key]),
                window.trace_fingerprint(row), endpoints, refs,
                row.terminals is not None and row.terminals == endpoints,
                row.reference_layers is not None and row.reference_layers == refs))
        checked = self.proof if proof is UNSET else proof
        proof_pins = (checked.fingerprint(),) if checked is not None else ()
        return window.Access(authority_scope, requested, tuple(fact_grants), tuple(trace_grants), proof_pins)

    def check(self, access, selected=None, *, trace_rows=UNSET, corridor_rows=UNSET, snapshot=UNSET):
        traces = {RUN: self.physical[RUN]} if trace_rows is UNSET else trace_rows
        corridors = {(RUN, self.neck): self.proof} if corridor_rows is UNSET else corridor_rows
        return window.check(self.snapshot if snapshot is UNSET else snapshot,
            window.Window(access.scope, self.local_window if selected is None else selected),
            current_access=access, traces=traces, corridors=corridors)

    def explain(self, *, visible, targets, sources):
        return impact_trace.explain(self.event, self.event.before, self.event.after,
            trusted_event_sha256=self.event_sha256, targets=targets, visible_ids=visible,
            sources=sources, limit=len(targets), edge_limit=8)

    def state(self):
        return self.log.dumps(), self.log.checkpoint, self.current_readback.physical.fingerprint()


class WindowTruthFlowTests(TestCase):
    def assert_full_omission(self, actual, world):
        self.assertEqual((actual.status, actual.gaps), ("OMISSIONS", ()))
        self.assertEqual({o.object_id for o in actual.omissions}, {world.neck, world.far, MID})
        self.assertIn(window.Omission(world.neck, RUN, "explicit_corridor"), actual.omissions)
        self.assertIn(window.Omission(world.far, RUN, "reference_layer"), actual.omissions)
        self.assertIn(window.Omission(MID, RUN, "reference_layer"), actual.omissions)
        self.assertNotIn(NEIGHBOR, canonical(asdict(actual)))

    def test_full_event_and_true_window_count_same_needed_layer_without_adopting_net(self):
        world = NativeWorld(fanout=96)
        self.assertEqual(world.event.after, world.snapshot)
        self.assertEqual(world.impact, events.impact(world.event.before, world.event.after))
        self.assertEqual(set(world.impact.changed_ids), {"identity-head", "physical-readback", world.far})
        self.assertFalse(world.impact.full_recheck)
        self.assertIn(RUN, world.impact.observe_ids)
        self.assertIn(world.route_rule, world.impact.observe_ids)
        self.assertNotIn(world.neck, world.impact.observe_ids)  # the separate explicit corridor basis is not a graph edge
        self.assertTrue(set((NEIGHBOR, *world.noise)).isdisjoint(world.impact.observe_ids))
        self.assertEqual(sum(t.net_id == "same-net" for t in world.physical.values()), 99)
        whole = world.explain(visible=tuple(world.index), targets=(RUN, NEIGHBOR, world.noise[0]),
                              sources=(world.far,))
        by_id = {r.object_id: r for r in whole.rows}
        supported = by_id[RUN]
        self.assertEqual((supported.outcome, supported.witness.source_id, supported.witness.temporal_support),
                         ("dependency_recheck", world.far, "both"))
        edge, = supported.witness.edges
        self.assertEqual((edge.source_id, edge.consumer_id), (world.far, RUN))
        self.assertEqual((by_id[NEIGHBOR].outcome, by_id[world.noise[0]].outcome), ("not_affected", "not_affected"))

        full_access = world.approve(tuple(world.index))
        before = world.state()
        with (patch.object(events.EventLog, "append", side_effect=AssertionError("read-only window")),
              patch.object(Path, "open", side_effect=AssertionError("no physical file access"))):
            actual = world.check(full_access)
            self.assert_full_omission(actual, world)
            complete = (*world.local_window, world.neck, world.far, MID)
            self.assertEqual(world.check(full_access, complete), window.Report("COVERED_IN_SCOPE"))
        self.assertEqual(world.state(), before)

    def test_hidden_reference_corridor_and_large_net_changes_leave_same_narrow_result(self):
        viewed = []
        for change in ({}, {"fanout": 96}, {"far": "other-withheld-layer"},
                       {"support": "other-hidden-neck"}):
            world = NativeWorld(**change)
            with self.subTest(change=change):
                self.assert_full_omission(world.check(world.approve(tuple(world.index))), world)
                # Only the exact authorized row is supplied in the physical
                # mapping; no hidden Trace or Corridor is sent to the checker.
                access = world.approve(world.narrow, proof=None)
                read = world.state()
                with patch.object(window, "_at", wraps=window._at) as actual_point_reads:
                    narrowed = world.check(access, corridor_rows={})
                self.assertTrue(actual_point_reads.call_args_list)
                self.assertLessEqual({c.args[1] for c in actual_point_reads.call_args_list}, set(world.narrow))
                scoped = world.explain(visible=world.narrow, targets=(RUN,), sources=())
                self.assertEqual(world.state(), read)
                self.assertEqual(narrowed.status, "OMISSIONS")
                self.assertEqual({o.object_id for o in narrowed.omissions}, {MID})
                self.assertIn(window.Omission(MID, RUN, "reference_layer"), narrowed.omissions)
                self.assertEqual(set(narrowed.gaps), {window.Gap(RUN, r) for r in (
                    "dependency_coverage_unknown", "reference_coverage_unknown", "corridor_unverified")})
                row, = scoped.rows
                self.assertEqual((row.outcome, row.basis, row.witness),
                                 ("dependency_recheck", "no_disclosable_witness", None))
                self.assertEqual((scoped.requested, scoped.affected, scoped.omitted_targets), (1, 1, 0))
                public = canonical([asdict(narrowed), asdict(scoped)])
                for secret in (world.far, world.neck, *world.noise, NEIGHBOR,
                               world.event_sha256, world.checkpoint):
                    self.assertNotIn(secret, public)
                viewed.append(public)
                self.assertEqual(world.check(access, (*world.local_window, world.neck), corridor_rows={}),
                                 window.Report("BLOCKED"))
        self.assertEqual(viewed, [viewed[0]] * 4)

    def test_geometry_coincidence_missing_direction_and_reverse_are_not_corridor_proof(self):
        world = NativeWorld()
        self.assertEqual(world.physical[RUN].vertices_nm, world.physical[world.neck].vertices_nm)
        selection = (*world.local_window, world.far, MID)
        all_facts = world.visible_for_task
        without = world.approve(all_facts, target=replace(world.target, corridors=()), proof=None)
        self.assertEqual(world.check(without, selection, corridor_rows={}), window.Report("COVERED_IN_SCOPE"))
        desired = world.approve(all_facts)
        self.assertEqual(world.check(desired, selection, corridor_rows={}),
                         window.Report("UNKNOWN", gaps=(window.Gap(RUN, "corridor_unverified"),)))
        self.assertEqual(world.check(desired, selection),
                         window.Report("OMISSIONS", (window.Omission(world.neck, RUN, "explicit_corridor"),)))
        # A second route really shares the passage in a separate current
        # decision; one consumer's proof cannot establish the other's need.
        alternate_target = window.Target((NEIGHBOR,), corridors=((NEIGHBOR, world.neck),))
        alternate = world.corridor(world.snapshot, world.scope, consumer=NEIGHBOR)
        other_access = world.approve(all_facts, target=alternate_target, proof=alternate)
        other_window = (*tuple(key for key in selection if key != RUN), NEIGHBOR)
        self.assertEqual(world.check(other_access, other_window, corridor_rows={(NEIGHBOR, world.neck): alternate}),
                         window.Report("OMISSIONS", (window.Omission(world.neck, NEIGHBOR, "explicit_corridor"),)))
        self.assertEqual(world.check(other_access, other_window, corridor_rows={(NEIGHBOR, world.neck): world.proof}),
                         window.Report("UNKNOWN", gaps=(window.Gap(NEIGHBOR, "corridor_unverified"),)))
        reverse = window.Target((world.neck,), corridors=((world.neck, RUN),))
        reversed_access = world.approve(all_facts, target=reverse)
        reversed_window = tuple(k for k in (*selection, world.neck) if k != RUN)
        # A genuine proof handed over for the opposite direction cannot
        # retroactively prove a shared passage starting at the support.
        self.assertEqual(world.check(reversed_access, reversed_window,
                                    corridor_rows={(world.neck, RUN): world.proof}),
                         window.Report("UNKNOWN", gaps=(window.Gap(world.neck, "corridor_unverified"),)))

    def test_one_authorized_window_keeps_both_relations_for_one_corridor(self):
        world = NativeWorld(fanout=96)
        pair = ((RUN, world.neck), (NEIGHBOR, world.neck))
        alternate = world.corridor(world.snapshot, world.scope, consumer=NEIGHBOR)
        self.assertNotEqual(world.proof.source.sha256, alternate.source.sha256)
        target = window.Target((RUN, NEIGHBOR), physical=(RUN, NEIGHBOR), corridors=pair)
        first = world.approve(world.visible_for_task, target=target)
        both = replace(first, corridor_sha256s=(world.proof.fingerprint(), alternate.fingerprint()))
        selected = (*world.local_window, NEIGHBOR, MID, world.far)
        trace_rows = {key: world.physical[key] for key in target.physical}
        corridor_rows = dict(zip(pair, (world.proof, alternate)))
        baseline = world.state()

        # One query with two roots, not a union of two single-root reports.
        actual = world.check(both, selected, trace_rows=trace_rows, corridor_rows=corridor_rows)
        self.assertEqual((actual.status, actual.gaps), ("OMISSIONS", ()))
        self.assertCountEqual(
            [(row.object_id, row.needed_by, row.basis) for row in actual.omissions],
            [(world.neck, RUN, "explicit_corridor"), (world.neck, NEIGHBOR, "explicit_corridor")],
            "one authorized shared corridor must retain both directed consumer relations",
        )

        # The exact same proposed window does not supply missing evidence for
        # the second direction. It remains a gap, independent of the first.
        partial = world.check(first, selected, trace_rows=trace_rows, corridor_rows={pair[0]: world.proof})
        self.assertEqual(partial, window.Report(
            "OMISSIONS", (window.Omission(world.neck, RUN, "explicit_corridor"),),
            (window.Gap(NEIGHBOR, "corridor_unverified"),),
        ))
        self.assertEqual(world.check(both, (*selected, world.neck), trace_rows=trace_rows,
                                     corridor_rows=corridor_rows), window.Report("COVERED_IN_SCOPE"))
        self.assertEqual(world.state(), baseline)

    def test_genuine_missing_reference_keeps_known_corridor_and_a_visible_gap(self):
        world = NativeWorld(missing_refs=True)
        self.assertIsNone(world.physical[RUN].reference_layers)
        self.assertIsNone(world.index[RUN].depends_on)
        self.assertTrue(world.impact.full_recheck)
        access = world.approve(world.visible_for_task)
        current = world.check(access, (*world.local_window, MID))
        self.assertEqual(current.status, "OMISSIONS")
        self.assertIn(window.Omission(world.neck, RUN, "explicit_corridor"), current.omissions)
        self.assertFalse(any(o.basis == "reference_layer" for o in current.omissions))
        self.assertEqual(set(current.gaps), {window.Gap(RUN, k) for k in (
            "dependency_coverage_unknown", "reference_coverage_unknown")})
        scoped = world.explain(visible=world.narrow, targets=(RUN,), sources=())
        self.assertTrue(scoped.full_recheck)
        self.assertEqual((scoped.rows[0].outcome, scoped.visible_gap.kind, scoped.visible_gap.location.object_id),
                         ("changed", "unknown_dependencies", RUN))
        self.assertNotIn(world.far, canonical(asdict(scoped)))

    def test_wrong_parent_proof_stale_scope_and_unbound_physical_row_do_not_rebind(self):
        world = NativeWorld()
        grant = world.approve(world.visible_for_task)
        self.assertEqual(world.check(grant, snapshot=world.event.before), window.Report("BLOCKED"))
        self.assertEqual(world.check(replace(grant, scope=world.old_scope)), window.Report("BLOCKED"))
        foreign = replace(world.snapshot, project_id="other project with same displayed keys")
        self.assertEqual(world.check(grant, snapshot=foreign), window.Report("BLOCKED"))
        with self.assertRaisesRegex(ValueError, "前后快照"):
            impact_trace.explain(world.event, world.event.after, world.event.after,
              trusted_event_sha256=world.event_sha256, targets=(RUN,), visible_ids=(RUN,), sources=(),
              limit=1, edge_limit=2)
        with self.assertRaisesRegex(ValueError, "检查点"):
            impact_trace.explain(world.event, world.event.before, world.event.after,
              trusted_event_sha256="0"*64, targets=(RUN,), visible_ids=(RUN,), sources=(), limit=1, edge_limit=2)
        old_proof = world.corridor(world.event.before, world.old_scope)
        stale = world.check(grant, (*world.local_window, MID, world.far),
                            corridor_rows={(RUN, world.neck): old_proof})
        self.assertEqual(stale, window.Report("UNKNOWN", gaps=(window.Gap(RUN, "corridor_unverified"),)))
        actual = world.physical[RUN]
        changed_exact_trace = replace(actual, reference_layers=("near-reference",))
        guarded = world.check(grant, trace_rows={RUN: changed_exact_trace})
        self.assertIn(window.Gap(RUN, "physical_index_unverified"), guarded.gaps)
        self.assertFalse(any(row.basis == "reference_layer" for row in guarded.omissions))
        # Correct snapshot dependencies may still prove a required object.
        self.assertIn(window.Omission(world.far, RUN, "snapshot_dependency"), guarded.omissions)

    def test_one_wrong_narrow_window_fact_fails_complete_control(self):
        world = NativeWorld()
        grant = world.approve(world.visible_for_task)
        exact = (*world.local_window, world.neck, world.far, MID)
        self.assertEqual(world.check(grant, exact), window.Report("COVERED_IN_SCOPE"))
        injected = tuple(k for k in exact if k != world.far)
        actual = world.check(grant, injected)
        self.assertIn(window.Omission(world.far, RUN, "reference_layer"), actual.omissions)
        with self.assertRaises(AssertionError):
            self.assertEqual(actual, window.Report("COVERED_IN_SCOPE"))
