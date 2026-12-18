"""Q43-C05：合成真实板内容、实际适配/原件桥及真实 EventLog 影响见证。"""
from dataclasses import asdict, replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import adapters, events, impact_sources as jump, impact_trace, original_index, source_locator
from forgepcb.project import canonical
from test_source_locator import PROJECT, logical_labels, pcb, record, setup


OLD, NEW = "前段", "后段"
ROOT = "stable-change"
X, Y, A = "first-old", "first-new-mixed", "first-new"
OLD_END, NEW_END, FAR = "remote-old", "remote-new", "remote-mixed"
OBJECTS = (ROOT, X, Y, A, OLD_END, NEW_END, FAR)
HIDDEN = "private-synthetic-diagnostic"
UNKNOWN = jump.Jump("UNKNOWN", "source_unavailable")


def snapshot(revision, topology, *, project=PROJECT, domain="native", value="base"):
    return events.Snapshot(project, revision, domain,
                           tuple(events.Fact(key, value if key == ROOT else "fixed-visible-value", deps)
                                 for key, deps in topology.items()))


def commit(before, after):
    log = events.EventLog(before)
    event = events.EngineeringEvent("实际合成提交", "操作-合成", 1, "变更证据", before, after)
    log.append(event)
    payload = log.events[0].dumps()
    sealed = sha256(payload.encode()).hexdigest()
    return events.EngineeringEvent.loads(payload, expected=sealed), sealed


def make_map(snapshot, side, object_id, observed, manifest, grants, source):
    anchor = impact_trace.Locator(side, snapshot.revision, object_id)
    binding = manifest.entries[1].binding
    mapped = jump.SourceMap(anchor, snapshot.fingerprint, binding, source, observed, manifest)
    grant = jump.OriginPermit(anchor, snapshot.fingerprint, observed.scope, observed.action, source, grants[binding.artifact_id])
    return mapped, grant


def fixture():
    before_graph = {ROOT: (), X: (ROOT,), Y: (), A: (), OLD_END: (X,), NEW_END: (A,), FAR: (Y,)}
    after_graph = before_graph | {X: (), Y: (X,), A: (ROOT,)}
    before, after = snapshot(OLD, before_graph), snapshot(NEW, after_graph, value="changed")
    real, pin = commit(before, after)
    sources, grants, boards = [], [], {}
    for side, state, encoding, shift in (("before", before, "be", 0), ("after", after, "le", 10)):
        # Native IDs intentionally differ from every graph ID. Authority binds raw
        # records independently of display text, shape or existence in the graph.
        records = "".join(record("COMPONENT", f"raw-{n}",
                                 dict(x=n+shift, y=-5, angle=0, layerId=1, attrs={"Unique ID": f"UID-C05-{n}"}))
                          for n in range(len(OBJECTS)))
        observed, manifest, allowed, files = setup(board_text=pcb(records), revision=state.revision, encoding=encoding)
        assert observed.status == "READ", observed.gaps
        boards[side] = files[1], "utf-16-be" if encoding == "be" else "utf-16-le"
        for index, key in enumerate(OBJECTS):
            raw = next(r for r in observed.records if r.native_id == f"raw-{index}")
            mapped, grant = make_map(state, side, key, observed, manifest, allowed, raw)
            sources.append(mapped)
            grants.append(grant)
    access = jump.Access(pin, OBJECTS, (OLD_END, NEW_END, FAR), tuple(grants))
    return real, before, after, access, tuple(sources), boards


def read(fixt, query, **options):
    ev, old, new, access, sources, _ = fixt
    return jump.jump(ev, old, new, query=query,
                     **(dict(current_access=access, sources=sources) | options))


def edge(target, side, src, dst):
    return jump.Query(target, side, src, dst, ROOT)


def by_source(fixt, side, obj):
    _, _, _, access, maps, _ = fixt
    return (next(m for m in maps if (m.locator.side, m.locator.object_id) == (side, obj)),
            next(p for p in access.origins if (p.locator.side, p.locator.object_id) == (side, obj)))


class ImpactSourcesTests(unittest.TestCase):
    def test_real_before_and_after_raw_edge_lines_and_default_split(self):
        fixt = fixture()
        cases = ((edge(OLD_END, "before", ROOT, X), "before_only"),
                 (edge(NEW_END, "after", ROOT, A), "after_only"))
        for selection, expected_support in cases:
            with self.subTest(query=selection):
                mapped, permit = by_source(fixt, selection.side, selection.edge_to)
                artifact, codec = fixt[-1][selection.side]
                linenum = int(mapped.record.locator.rsplit(":", 1)[1])
                expected = artifact.text().splitlines(keepends=True)[linenum-1].encode(codec)
                with patch.object(impact_trace, "explain", wraps=impact_trace.explain) as trace, \
                        patch.object(source_locator, "locate", wraps=source_locator.locate) as native:
                    result = read(fixt, selection)
                trace.assert_called_once()
                native.assert_called_once()
                self.assertEqual(trace.call_args.kwargs["targets"], (selection.target_id,))
                self.assertEqual(native.call_args.args, (mapped.observation, mapped.record))
                self.assertEqual(native.call_args.kwargs["grants"], {mapped.binding.artifact_id: permit.grant})
                self.assertFalse(native.call_args.kwargs["include_bytes"])
                self.assertEqual(result, jump.Jump("LOCATED", "edge_source", jump.Line(
                    selection.side, mapped.locator.revision, mapped.binding.artifact_id, linenum,
                    sha256(expected).hexdigest()), temporal_support=expected_support))
                self.assertEqual(read(fixt, selection, include_bytes=True).content, expected)
                for withheld in (mapped.record.locator, mapped.binding.sha256, fixt[3].event_sha256, HIDDEN):
                    self.assertNotIn(withheld, canonical(asdict(result)))

    def test_merged_only_returns_real_side_edges_never_a_same_revision_or_direct_relationship(self):
        fixt = fixture()
        for side, src, dst in (("before", ROOT, X), ("after", X, Y), ("before", Y, FAR), ("after", Y, FAR)):
            with self.subTest(edge=(side, src, dst)):
                result = read(fixt, edge(FAR, side, src, dst), include_bytes=True)
                self.assertEqual((result.status, result.temporal_support), ("LOCATED", "merged_only"))
                self.assertEqual(result.location.side, side)
                state = fixt[1] if side == "before" else fixt[2]
                self.assertIn(src, state.index()[dst].depends_on)
                self.assertIsNotNone(result.content)
        with patch.object(source_locator, "locate", side_effect=AssertionError("not a valid edge")):
            for selection in (edge(FAR, "after", ROOT, X), edge(FAR, "before", X, Y),
                              edge(FAR, "before", ROOT, FAR), edge(FAR, "after", ROOT, Y),
                              edge(FAR, "after", ROOT, A), edge(NEW_END, "before", ROOT, A)):
                self.assertEqual(read(fixt, selection), UNKNOWN)
        direct = read(fixt, jump.Query(FAR, "before"))
        self.assertEqual((direct.status, direct.reason, direct.temporal_support), ("LOCATED", "target_source", None))

    def test_hidden_intermediate_and_unauthorized_maps_do_not_change_result_or_trigger_reads(self):
        fixt = fixture()
        ev, old, new, access, maps, _ = fixt
        limited = replace(access, visible_ids=(ROOT, Y, FAR), target_ids=(FAR,),
                          origins=tuple(origin for origin in access.origins if origin.locator.object_id in (Y, FAR)))
        target = jump.Query(FAR, "after")
        correct = read(fixt, target, current_access=limited)
        self.assertEqual(correct.status, "LOCATED")
        local, _ = by_source(fixt, "after", FAR)
        mixed = replace(local, binding=replace(local.binding, sha256="f" * 64),
                        record=replace(local.record, locator="private raw row locator:3"))
        self.assertEqual(read(fixt, target, current_access=limited, sources=(mixed, *maps)), correct)
        with patch.object(source_locator, "locate", side_effect=AssertionError("not read for redacted graph")):
            for proposed in (edge(FAR, "after", ROOT, FAR), edge(FAR, "after", Y, FAR),
                             edge(FAR, "before", ROOT, X)):
                self.assertEqual(read(fixt, proposed, current_access=limited), UNKNOWN)
                self.assertEqual(read(fixt, proposed, current_access=limited, sources=(mixed, *maps)), UNKNOWN)
        self.assertEqual((ev.before, ev.after), (old, new))
        self.assertNotIn("private raw row locator", repr(correct))
        self.assertNotIn(X, repr(correct))

    def test_required_evidence_old_parent_and_current_authorization_are_not_interchangeable(self):
        fixt = fixture()
        ev, before, after, access, maps, _ = fixt
        selected = edge(OLD_END, "before", ROOT, X)
        chosen, permit = by_source(fixt, "before", X)
        alternate, _ = by_source(fixt, "before", A)
        current, _ = by_source(fixt, "after", X)
        with patch.object(source_locator, "locate", side_effect=AssertionError("bad trust cannot reach source")):
            self.assertEqual(read(fixt, selected, current_access=None), UNKNOWN)
            self.assertEqual(read(fixt, selected, current_access=replace(access, event_sha256="0" * 64)), UNKNOWN)
            self.assertEqual(read(fixt, selected, current_access=replace(access, edge_limit=0)), UNKNOWN)
            self.assertEqual(read(fixt, selected, sources=()), UNKNOWN)
            self.assertEqual(read(fixt, selected, sources=(chosen, chosen)), UNKNOWN)
            self.assertEqual(read(fixt, selected, sources=(replace(chosen, record=alternate.record),)), UNKNOWN)
            self.assertEqual(read(fixt, selected, sources=(replace(chosen, observation=current.observation),)), UNKNOWN)
            wrong_mode = replace(chosen.observation, action="readback")
            self.assertEqual(read(fixt, selected, sources=(replace(chosen, observation=wrong_mode),)), UNKNOWN)
            self.assertEqual(read(fixt, selected, sources=(replace(chosen, snapshot_hash=after.fingerprint),)), UNKNOWN)
            self.assertEqual(jump.jump(ev, replace(before, facts=after.facts), after, query=selected,
                                       current_access=access, sources=maps), UNKNOWN)
            shifted = replace(permit, snapshot_hash=after.fingerprint)
            self.assertEqual(read(fixt, selected, current_access=replace(access, origins=(shifted,))), UNKNOWN)
        # Revocation of bytes does not repeal the explicitly allowed metadata.
        digest_only = replace(permit, grant=replace(permit.grant, allow_bytes=False))
        new_access = replace(access, origins=(digest_only,))
        take = read(fixt, selected, current_access=new_access, sources=(chosen,))
        self.assertEqual(take.status, "LOCATED")
        self.assertIsNone(take.content)
        with patch.object(source_locator, "locate", side_effect=AssertionError("raw read denied first")):
            self.assertEqual(read(fixt, selected, current_access=new_access, sources=(chosen,), include_bytes=True), UNKNOWN)
            self.assertEqual(read(fixt, selected, current_access=replace(access, origins=()), sources=(chosen,)), UNKNOWN)

    def test_changed_or_ambiguous_original_range_and_unsafe_error_are_same_as_no_source(self):
        fixt = fixture()
        wanted = edge(OLD_END, "before", ROOT, X)
        entry, permit = by_source(fixt, "before", X)
        original = fixt[-1]["before"][0]
        edited = replace(original, raw=original.raw + "Ｘ".encode("utf-16-be"))
        revised = replace(entry.observation, related=tuple(edited if a == original else a for a in entry.observation.related))
        collision = replace(entry.observation, related=(*entry.observation.related, edited))
        for observed in (revised, collision, replace(entry.observation, status="STALE")):
            with self.subTest(status=observed.status):
                self.assertEqual(read(fixt, wanted, sources=(replace(entry, observation=observed),), include_bytes=True), UNKNOWN)
        narrowed = replace(permit, grant=replace(permit.grant, first_line=1, last_line=1))
        scope = replace(fixt[3], origins=(narrowed,))
        self.assertEqual(read(fixt, wanted, sources=(entry,), current_access=scope, include_bytes=True), UNKNOWN)
        with patch.object(source_locator, "locate", side_effect=ValueError(HIDDEN + entry.record.locator)):
            self.assertEqual(read(fixt, wanted), UNKNOWN)
        self.assertNotIn(HIDDEN, repr(UNKNOWN))

    def test_deleted_object_cannot_use_a_native_row_present_only_as_unbound_after_side(self):
        before_sources, after_sources = [], []
        snapshots = (snapshot(OLD, {ROOT: (), "deleted-graph-object": ()}),
                     snapshot(NEW, {ROOT: ()}, value="updated"))
        event, pin = commit(*snapshots)
        origins = []
        # The same raw row can still be present in later source artifacts. Its
        # presence cannot restore the removed graph object to the after snapshot.
        for state, side in zip(snapshots, ("before", "after"), strict=True):
            actual, manifest, grants, _ = setup(revision=state.revision)
            raw = next(r for r in actual.records if r.native_id == "板对象")
            mapped, permit = make_map(state, side, "deleted-graph-object", actual, manifest, grants, raw)
            (before_sources if side == "before" else after_sources).append(mapped)
            origins.append(permit)
        auth = jump.Access(pin, (ROOT, "deleted-graph-object"), ("deleted-graph-object",), tuple(origins))
        signed = dict(current_access=auth, sources=tuple(before_sources+after_sources))
        prior = jump.jump(event, *snapshots, query=jump.Query("deleted-graph-object", "before"), **signed)
        self.assertEqual(prior.status, "LOCATED")
        with patch.object(source_locator, "locate", side_effect=AssertionError("no after object anchor")):
            self.assertEqual(jump.jump(event, *snapshots, query=jump.Query("deleted-graph-object", "after"),
                                       **signed), UNKNOWN)

    def test_actual_c02_missing_pin_gap_cannot_use_a_coincident_host_even_if_mapped(self):
        observed, manifest, grants, originals = logical_labels("document#/中文:byte", "另一 原件", omit_pin=True)
        diagnosis = next(g for g in observed.gaps if g.reason == "missing_native_pin"
                         and g.locator.startswith(originals[1].location+":"))
        host = next(r for r in observed.records if r.kind == "COMPONENT" and r.locator == diagnosis.locator)
        old = snapshot("r0", {ROOT: ()}, project=observed.project_id, domain="logical")
        new = snapshot(observed.revision, {ROOT: ()}, project=observed.project_id, domain="logical", value="changed")
        event, pin = commit(old, new)
        mapped, origin = make_map(new, "after", ROOT, observed, manifest, grants, diagnosis)
        authority = jump.Access(pin, (ROOT,), (ROOT,), (origin,))
        args = dict(query=jump.Query(ROOT, "after"), include_bytes=True)
        with patch.object(source_locator, "locate", wraps=source_locator.locate) as native, \
                patch.object(original_index, "locate_original", side_effect=AssertionError("C02 must not infer a host")):
            self.assertEqual(jump.jump(event, old, new, current_access=authority, sources=(mapped,), **args), UNKNOWN)
        native.assert_called_once()
        self.assertEqual(native.call_args.args[1], diagnosis)
        # A different independently authorized typed RecordSource stays readable in its own right.
        proven_host = replace(origin, record=host)
        self.assertEqual(jump.jump(event, old, new, current_access=authority,
                                   sources=(replace(mapped, record=host),), **args), UNKNOWN)
        self.assertEqual(jump.jump(event, old, new, current_access=replace(authority, origins=(proven_host,)),
                                   sources=(replace(mapped, record=host),), **args).status, "LOCATED")


if __name__ == "__main__":
    unittest.main()
