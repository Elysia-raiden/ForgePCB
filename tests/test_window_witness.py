"""Real R04a native/logical producers, independent scoped authority."""
from dataclasses import asdict, replace
from hashlib import sha256
import unittest

from forgepcb import events, window_witness as ww
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PadEnd, Placed, Trace
from forgepcb.identity import Component, Pin
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from test_event_inputs import design, native_child
from test_native_fact_audit import candidate, parent


A = "copper/stable-segment-a"
B = "copper/stable-segment-b"


def native(*, noise=0):
    data, history, a, b = parent()
    if noise:
        unrelated = tuple(Component(("sheet",), f"hidden-endpoint-{i}", "s", f"R{i+1000}", "pkg", {"1": Pin("N")})
                          for i in range(noise))
        data = replace(data, components=(*data.components, *unrelated))
        history = History.bootstrap(Revision(history.head.version, 1, None, data))
    known = {r["native_id"]: r["persistent_id"] for r in history.bindings(history.head)}
    board = candidate(history, known["native-A"], known["native-B"], "independently saved native facts")
    if noise:
        endpoints = tuple(Placed(known[row.native_id], Pose(i + 100, 0, 0, "front"))
                          for i, row in enumerate(unrelated))
        other_traces = tuple(Trace(f"hidden-same-net-trace-{i}", "N", "top", 1, ((i, 0), (i+1, 0)),
                                   (PadEnd(p.component_id, "1"),), ("inner",))
                             for i, p in enumerate(endpoints))
        board = replace(board, placements=(*board.placements, *endpoints), traces=(*board.traces, *other_traces))
    return data, readback(history, board), known


def readback(history, board):
    return NativeReadback(history, history.head, board, board.fingerprint())


def scope(snapshot, task="independently authorized route review"):
    return ww.Scope(snapshot.project_id, snapshot.revision, snapshot.snapshot_kind, task)


def registry(snapshot, target, permitted, *, trace_records=(), proof=(), partial=(), no_endpoint=(), no_refs=()):
    """Simulate the trusted issuer, separate from the request under test.

    This uses actual independently produced R04a rows; no witness output or
    selected-window membership participates in the authority decision.
    """
    table = snapshot.index()
    permitted = set(permitted)
    grants = tuple(ww.FactPermit(key, ww.fact_fingerprint(table[key]),
                               tuple(k for k in (table[key].depends_on or ()) if k in permitted),
                               key not in partial and table[key].depends_on is not None
                               and set(table[key].depends_on) <= permitted)
                   for key in sorted(permitted))
    physical = tuple(ww.TracePermit("copper/" + t.copper_id,
                                   ww.fact_fingerprint(table["copper/" + t.copper_id]),
                                   ww.trace_fingerprint(t),
                                   tuple(e for e in (t.terminals or ()) if "placement/" + e.component_id in permitted),
                                   tuple(r for r in (t.reference_layers or ()) if "layer/" + r in permitted),
                                   t.copper_id not in no_endpoint and t.terminals is not None
                                   and all("placement/" + x.component_id in permitted for x in t.terminals),
                                   t.copper_id not in no_refs and t.reference_layers is not None
                                   and all("layer/" + x in permitted for x in t.reference_layers))
                     for t in trace_records if "copper/" + t.copper_id in permitted)
    return ww.Access(scope(snapshot), target, grants, physical, tuple(row.fingerprint() for row in proof))


def traces(board):
    return {"copper/" + t.copper_id: t for t in board.traces}


def run(snapshot, grant, selected, **kwargs):
    return ww.check(snapshot, ww.Window(grant.scope, tuple(selected)), current_access=grant, **kwargs)


def rendered(out):
    return canonical(asdict(out))


class WindowWitnessTests(unittest.TestCase):
    def test_real_native_endpoint_and_reference_counterexample_can_be_repaired_without_reselection(self):
        _, current, ids = native()
        snapshot = current.snapshot()
        indexed = traces(current.physical)
        far = "placement/" + ids["native-B"]
        inner, bottom = "layer/inner", "layer/bottom"
        target = ww.Target((A,), physical=(A,))
        permit = registry(snapshot, target, snapshot.index(), trace_records=(indexed[A],))
        chosen = tuple(n for n in sorted(snapshot.index()) if n not in (far, inner, bottom))
        first = run(snapshot, permit, chosen, traces=indexed)
        self.assertEqual(first.status, "OMISSIONS")
        self.assertEqual(first.gaps, ())
        self.assertIn(ww.Omission(far, A, "physical_endpoint", "1"), first.omissions)
        self.assertIn(ww.Omission(inner, A, "reference_layer"), first.omissions)
        self.assertIn(ww.Omission(bottom, A, "reference_layer"), first.omissions)
        self.assertEqual({x.object_id for x in first.omissions}, {far, inner, bottom})
        self.assertNotIn("raw pose", rendered(first))
        self.assertEqual(run(snapshot, permit, (*chosen, far, inner, bottom), traces=indexed),
                         ww.Report("COVERED_IN_SCOPE"))
        # Independent full readback control: R04a really declares these
        # placements/layers as dependencies, not just overlapping geometry.
        self.assertTrue({far, inner, bottom} <= set(snapshot.index()[A].depends_on))
        self.assertIn(PadEnd(ids["native-A"], "01"), indexed[A].terminals)
        self.assertNotIn(PadEnd(ids["native-A"], "1"), indexed[A].terminals)
        self.assertEqual(current.snapshot(), snapshot)
        self.assertEqual(traces(current.physical), indexed)

    def test_true_logical_dependency_loses_an_unselected_model_and_does_not_include_unrelated_targets(self):
        item = design()
        snapshot = item.snapshot()
        root = "case/test/dc"
        model = "model/r"
        self.assertIn(root, snapshot.index())
        target = ww.Target((root,))
        grant = registry(snapshot, target, snapshot.index())
        chosen = tuple(n for n in snapshot.index() if n not in (model, "title"))
        got = run(snapshot, grant, chosen)
        self.assertEqual(got.gaps, ())
        self.assertEqual({r.object_id for r in got.omissions}, {model})
        self.assertTrue(all(r.basis == "snapshot_dependency" for r in got.omissions))
        self.assertNotIn("title", rendered(got))
        self.assertEqual(run(snapshot, grant, (*chosen, model)), ww.Report("COVERED_IN_SCOPE"))
        # A wrong domain/task isn't repaired with matching object strings.
        self.assertEqual(ww.check(snapshot, ww.Window(replace(grant.scope, task_id="other task"), (root,)),
                                  current_access=grant), ww.Report("BLOCKED"))
        wrong_domain = replace(snapshot, snapshot_kind="native")
        self.assertEqual(run(wrong_domain, grant, chosen), ww.Report("BLOCKED"))

    def test_many_endpoints_and_true_same_net_other_traces_cannot_expand_the_task(self):
        reports = []
        for n in (0, 280):
            _, current, ids = native(noise=n)
            actual = current.snapshot()
            index = traces(current.physical)
            a, b = "placement/" + ids["native-A"], "placement/" + ids["native-B"]
            root_ids = (A, B, a, b, "component/" + ids["native-A"], "component/" + ids["native-B"],
                        "layer/top", "layer/core-A", "layer/inner", "layer/core-B", "layer/bottom",
                        "solder-mask", "net/N")
            self.assertEqual(sum(t.net_id == "N" for t in index.values()), n + 2)
            grant = registry(actual, ww.Target((A,), (A,)), root_ids, trace_records=(index[A],))
            evidence = run(actual, grant, tuple(x for x in root_ids if x not in (b, "layer/inner")),
                           traces=index)
            self.assertEqual({o.object_id for o in evidence.omissions}, {b, "layer/inner"})
            self.assertFalse(evidence.gaps)
            self.assertNotIn("hidden", rendered(evidence))
            reports.append(rendered(evidence))
        self.assertEqual(*reports)

    def test_hidden_edges_vary_from_none_to_many_without_disclosing_membership_or_counts(self):
        root = events.Fact("visible", "actual scoped fact", ("dependency",))
        dep = events.Fact("dependency", "verified visible child", ())
        baseline = events.Snapshot("project", "same", "logical", (root, dep))
        grants = registry(baseline, ww.Target((root.object_id,)), (root.object_id, dep.object_id),
                          partial=(root.object_id,))
        public = []
        for hidden_ids in ((), ("private A",), ("private alternative", "private other")):
            hidden = tuple(events.Fact(k, "never read", None) for k in hidden_ids)
            new = replace(baseline, facts=(replace(root, depends_on=("dependency", *hidden_ids)), dep, *hidden))
            out = run(new, grants, ("visible",))
            self.assertEqual(out, ww.Report("OMISSIONS",
                                           (ww.Omission("dependency", "visible", "snapshot_dependency"),),
                                           (ww.Gap("visible", "dependency_coverage_unknown"),)))
            self.assertNotIn("private", rendered(out))
            self.assertNotIn("never read", rendered(out))
            public.append(rendered(out))
        self.assertEqual(public, [public[0]] * 3)

    def test_a_real_unknown_or_replaced_edge_cannot_reuse_the_independent_old_edge(self):
        owner = events.Fact("owner", "actual scoped value", ("a", "b"))
        one, two = events.Fact("a", "already selected", ()), events.Fact("b", "visible old member", ())
        scope_snapshot = events.Snapshot("project", "same", "logical", (owner, one, two))
        approved = registry(scope_snapshot, ww.Target(("owner",)), ("owner", "a", "b"))
        original = run(scope_snapshot, approved, ("owner",))
        self.assertEqual({o.object_id for o in original.omissions}, {"a", "b"})
        less = replace(scope_snapshot, facts=(replace(owner, depends_on=("a",)), one, two))
        filtered = run(less, approved, ("owner",))
        self.assertEqual({o.object_id for o in filtered.omissions}, {"a"})
        self.assertIn(ww.Gap("owner", "snapshot_dependency_unverified"), filtered.gaps)
        unknown = replace(scope_snapshot, facts=(replace(owner, depends_on=None), one, two))
        out = run(unknown, approved, ("owner",))
        self.assertEqual(out.status, "UNKNOWN")
        self.assertFalse(out.omissions)

    def test_shared_geometry_only_explicit_independent_direction_can_prove_a_corridor(self):
        _, current, _ = native()
        a, b = current.physical.traces
        published = replace(current.physical, traces=(a, replace(b, layer_id=a.layer_id,
                                                                  vertices_nm=a.vertices_nm)))
        native_observed = readback(current.history, published)
        snapshot, index = native_observed.snapshot(), traces(published)
        self.assertEqual((index[A].vertices_nm, index[A].layer_id), (index[B].vertices_nm, index[B].layer_id))
        chosen = tuple(k for k in snapshot.index() if k != B)
        base = registry(snapshot, ww.Target((A,), (A,)), snapshot.index(), trace_records=(index[A],))
        self.assertEqual(run(snapshot, base, chosen, traces=index), ww.Report("COVERED_IN_SCOPE"))
        inventory = snapshot.index()
        approved_text = canonical(dict(consumer=A, independent_required_corridor=B, decision="approved"))
        proof = ww.Corridor(base.scope, A, B, ww.fact_fingerprint(inventory[A]), ww.fact_fingerprint(inventory[B]),
                            Source("independent:approved-local-corridor", base.scope.revision,
                                   sha256(approved_text.encode()).hexdigest()))
        intended = replace(base.target, corridors=((A, B),))
        approved = replace(base, target=intended, corridor_sha256s=(proof.fingerprint(),))
        gaps = run(snapshot, approved, chosen, traces=index)
        self.assertEqual(gaps, ww.Report("UNKNOWN", gaps=(ww.Gap(A, "corridor_unverified"),)))
        found = run(snapshot, approved, chosen, traces=index, corridors={(A, B): proof})
        self.assertEqual(found, ww.Report("OMISSIONS", (ww.Omission(B, A, "explicit_corridor"),)))
        unauthorized_proof = replace(approved, corridor_sha256s=())
        self.assertEqual(run(snapshot, unauthorized_proof, chosen, traces=index, corridors={(A, B): proof}), gaps)
        # A second directed relation isn't inferred for the previously
        # located support; placing the two in the same view can't reverse it.
        reversed_use = replace(base, target=ww.Target((B,), corridors=((B, A),)),
                               corridor_sha256s=approved.corridor_sha256s)
        reverse = run(snapshot, reversed_use, tuple(k for k in snapshot.index() if k != A),
                      corridors={(B, A): proof})
        self.assertEqual(reverse, ww.Report("UNKNOWN", gaps=(ww.Gap(B, "corridor_unverified"),)))
        invalid_owner = replace(base, target=ww.Target((A,), corridors=(("private-other-owner", A),)))
        self.assertEqual(run(snapshot, invalid_owner, chosen), ww.Report("BLOCKED"))

    def test_actual_partial_physics_keeps_known_omissions_without_inventing_the_other_relation(self):
        _, current, ids = native()
        raw = current.physical
        a, b = raw.traces
        for change, basis, unknown in (({"terminals": None}, "reference_layer", "endpoint_coverage_unknown"),
                                       ({"reference_layers": None}, "physical_endpoint", "reference_coverage_unknown")):
            with self.subTest(unknown=unknown):
                partial = replace(raw, traces=(replace(a, **change), b))
                actual = readback(current.history, partial).snapshot()
                self.assertIsNone(actual.index()[A].depends_on)
                index = traces(partial)
                approved = registry(actual, ww.Target((A,), (A,)), actual.index(), trace_records=(index[A],))
                out = run(actual, approved, (A,), traces=index)
                self.assertEqual(out.status, "OMISSIONS")
                self.assertIn(ww.Gap(A, "dependency_coverage_unknown"), out.gaps)
                self.assertIn(ww.Gap(A, unknown), out.gaps)
                if basis == "reference_layer":
                    self.assertIn(ww.Omission("layer/inner", A, basis), out.omissions)
                    self.assertFalse(any(o.basis == "physical_endpoint" for o in out.omissions))
                else:
                    self.assertIn(ww.Omission("placement/" + ids["native-B"], A, basis, "1"), out.omissions)
                    self.assertFalse(any(o.basis == "reference_layer" for o in out.omissions))
                absent_index = run(actual, approved, (A,), traces={})
                self.assertEqual(absent_index.status, "UNKNOWN")
                self.assertIn(ww.Gap(A, "physical_index_unverified"), absent_index.gaps)

    def test_revoke_one_endpoint_preserves_visible_omission_and_never_enumerates_the_revoked_object(self):
        _, current, ids = native()
        graph, indexed = current.snapshot(), traces(current.physical)
        a, b = "placement/" + ids["native-A"], "placement/" + ids["native-B"]
        permitted = registry(graph, ww.Target((A,), (A,)), tuple(k for k in graph.index() if k != b),
                             trace_records=(indexed[A],))
        out = run(graph, permitted, (A,), traces=indexed)
        self.assertIn(ww.Omission(a, A, "physical_endpoint", "01"), out.omissions)
        self.assertIn(ww.Omission("layer/inner", A, "reference_layer"), out.omissions)
        self.assertIn(ww.Gap(A, "endpoint_coverage_unknown"), out.gaps)
        self.assertIn(ww.Gap(A, "dependency_coverage_unknown"), out.gaps)
        self.assertNotIn(ids["native-B"], rendered(out))
        self.assertEqual(run(graph, permitted, (A, b), traces=indexed), ww.Report("BLOCKED"))
        self.assertEqual(ww.check(graph, ww.Window(permitted.scope, (A,)), current_access=None, traces=indexed),
                         ww.Report("BLOCKED"))

    def test_regenuine_same_version_new_endpoint_host_rejects_old_physical_and_corridor_binding(self):
        data, root, ids = native()
        a, b = root.physical.traces
        first = root.snapshot()
        before = traces(root.physical)
        current_host = replace(a, terminals=(PadEnd(ids["native-B"], "1"),))
        # Same project, revision, copper ID and displayed net, but hostile
        # substitution of the host. A new valid later revision is also real.
        fork_raw = replace(root.physical, traces=(current_host, b))
        fork = readback(root.history, fork_raw).snapshot()
        self.assertEqual(first.revision, fork.revision)
        self.assertNotEqual(first.index()[A], fork.index()[A])
        before_grant = registry(first, ww.Target((A,), (A,)), first.index(), trace_records=(a,))
        self.assertEqual(run(fork, before_grant, (A,), traces=before).status, "UNKNOWN")
        self.assertFalse(run(fork, before_grant, (A,), traces=before).omissions)
        current_grant = registry(fork, before_grant.target, fork.index(), trace_records=(current_host,))
        mismatched = run(fork, current_grant, (A,), traces=before)
        self.assertIn(ww.Gap(A, "physical_index_unverified"), mismatched.gaps)
        self.assertFalse(any(r.basis == "physical_endpoint" for r in mismatched.omissions))
        valid = run(fork, current_grant, (A,), traces=traces(fork_raw))
        endpoint_rows = tuple(row for row in valid.omissions if row.basis == "physical_endpoint")
        self.assertEqual(endpoint_rows, (ww.Omission("placement/" + ids["native-B"], A,
                                                    "physical_endpoint", "1"),))
        later = native_child(root, data, traces=(current_host, b))
        self.assertEqual(run(later.snapshot(), before_grant, (A,), traces=traces(later.physical)),
                         ww.Report("BLOCKED"))
        previous_corridor = ww.Corridor(before_grant.scope, A, B, ww.fact_fingerprint(first.index()[A]),
                                       ww.fact_fingerprint(first.index()[B]),
                                       Source("approved current corridor", first.revision, "b" * 64))
        target = replace(current_grant.target, corridors=((A, B),))
        now = replace(current_grant, target=target, corridor_sha256s=(previous_corridor.fingerprint(),))
        out = run(fork, now, (A,), traces=traces(fork_raw), corridors={(A, B): previous_corridor})
        self.assertIn(ww.Gap(A, "corridor_unverified"), out.gaps)
        self.assertFalse(any(r.basis == "explicit_corridor" for r in out.omissions))
