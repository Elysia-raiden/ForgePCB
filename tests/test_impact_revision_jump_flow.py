"""Actual recorded impact -> selected edge consumer -> exact original line."""
from dataclasses import dataclass, replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, events, impact_sources as sources, impact_trace, source_locator
from test_source_locator import PROJECT, pcb, record, setup


SOURCE, CONSUMER, RELAY, TARGET = "changed-rule", "saved-consumer", "next-use", "recheck-target"
REPLACEMENT = "unrelated-new-instance"
NATIVE_KEYS = {SOURCE: "raw-rule-fixture", CONSUMER: "raw-consumer-fixture", RELAY: "raw-relay-fixture",
               TARGET: "raw-target-fixture", REPLACEMENT: "raw-replacement-fixture"}
X = {SOURCE: 12, CONSUMER: 22, RELAY: 37, TARGET: 61, REPLACEMENT: 22}
OLD, NEW = "fixture-r17", "fixture-r18"
UNKNOWN = sources.Jump("UNKNOWN", "source_unavailable")
PREFIX = pcb()


@dataclass(frozen=True)
class Capture:
    observation: adapters.Observation
    original: adapters.Artifact
    maps: tuple[sources.SourceMap, ...]
    permits: tuple[sources.OriginPermit, ...]
    lines: dict[str, tuple[int, bytes]]


class ImpactRevisionJumpFlowTests(unittest.TestCase):
    def new_snapshots(self, *, deleted=False):
        former = {SOURCE: (), CONSUMER: (SOURCE,), RELAY: (CONSUMER,), TARGET: (RELAY,)}
        current = ({SOURCE: (), REPLACEMENT: (), RELAY: (), TARGET: (RELAY,)} if deleted else former)

        def snapshot(version, table, revision_fact):
            return events.Snapshot(PROJECT, version, "native",
                                   tuple(events.Fact(obj, revision_fact if obj == SOURCE else "independent fixed input",
                                                     dependencies) for obj, dependencies in table.items()))

        left, right = snapshot(OLD, former, "before-rule"), snapshot(NEW, current, "after-rule")
        history = events.EventLog(left)
        history.append(events.EngineeringEvent("local-fixture-change", "local-fixture-operation", 1,
                                                "recorded engineering rule change", left, right))
        sealed = events.EventLog.loads(history.dumps(), expected=history.checkpoint)
        event, = sealed.events
        checksum = sha256(event.dumps().encode()).hexdigest()
        self.assertEqual(event, events.EngineeringEvent.loads(event.dumps(), expected=checksum))
        self.assertEqual((event.before, event.after), (left, right))
        return event, sealed, checksum

    def capture(self, state, side, order):
        # Stable graph ownership comes from the independent fixture rule
        # registry, not the names, displayed locations or ticket order.
        # Preserve exact expected line bytes and numbers before adapting.
        codec, token = ("utf-16-be", "be") if side == "before" else ("utf-16-le", "le")
        written = tuple((obj, record("COMPONENT", NATIVE_KEYS[obj], dict(x=X[obj], y=-3, angle=0, layerId=1,
                                                                       attrs={"Unique ID": "reviewed-" + obj})))
                        for obj in order)
        text = PREFIX + "".join(row for _, row in written)
        view, manifest, grants, original_set = setup(board_text=text, encoding=token, revision=state.revision)
        self.assertEqual((view.status, view.gaps), ("READ", ()))
        artifact, binding = original_set[1], manifest.entries[1].binding
        maps, permits, expected = [], [], {}
        for index, (obj, authored_line) in enumerate(written, len(PREFIX.splitlines()) + 1):
            raw, = (candidate for candidate in view.records if candidate.native_id == NATIVE_KEYS[obj])
            self.assertTrue(raw.locator.endswith(":" + str(index)))
            loc = impact_trace.Locator(side, state.revision, obj)
            maps.append(sources.SourceMap(loc, state.fingerprint, binding, raw, view, manifest))
            # Current permission is scoped to that one observed source line.
            granted = grants[binding.artifact_id]
            allowed = replace(granted, first_line=index, last_line=index, max_lines=1)
            permits.append(sources.OriginPermit(loc, state.fingerprint, view.scope, view.action, raw, allowed))
            expected[obj] = index, authored_line.encode(codec)
        return Capture(view, artifact, tuple(maps), tuple(permits), expected)

    def prepare(self, *, deleted=False):
        event, history, checksum = self.new_snapshots(deleted=deleted)
        old = self.capture(event.before, "before", (SOURCE, CONSUMER, RELAY, TARGET))
        new = self.capture(event.after, "after", (SOURCE, REPLACEMENT, RELAY, TARGET) if deleted else
                           (TARGET, SOURCE, RELAY, CONSUMER))
        access = sources.Access(checksum, (SOURCE, CONSUMER, RELAY, TARGET, REPLACEMENT) if deleted else
                                (SOURCE, CONSUMER, RELAY, TARGET), (TARGET, REPLACEMENT) if deleted else (TARGET,),
                                old.permits + new.permits)
        return event, history, access, old, new

    @staticmethod
    def edge(side, first=SOURCE, second=CONSUMER):
        return sources.Query(TARGET, side, first, second, SOURCE)

    def jump(self, fixture, query, *, selected_sides=("before", "after"), include_bytes=True):
        event, history, original_access, old, new = fixture
        permitted = tuple(frame for side, frame in (("before", old), ("after", new)) if side in selected_sides)
        # Supply only the currently permitted originals and grants. No peek
        # at the missing side, and no credentials borrowed across versions.
        authority = replace(original_access, origins=tuple(p for frame in permitted for p in frame.permits))
        artifacts, held = tuple(frame.original.raw for frame in permitted), history.dumps()
        answer = sources.jump(event, event.before, event.after, query=query, current_access=authority,
                              sources=tuple(m for frame in permitted for m in frame.maps), include_bytes=include_bytes)
        self.assertEqual(tuple(frame.original.raw for frame in permitted), artifacts)
        self.assertEqual(history.dumps(), held)
        return answer

    def witnessed(self, fixture):
        event, _, access, _, _ = fixture
        report = impact_trace.explain(event, event.before, event.after, trusted_event_sha256=access.event_sha256,
                                     targets=(TARGET,), visible_ids=access.visible_ids, sources=(SOURCE,),
                                     limit=1, edge_limit=access.edge_limit)
        row, = report.rows
        self.assertEqual((row.object_id, row.outcome), (TARGET, "dependency_recheck"))
        self.assertIsNotNone(row.witness)
        return row.witness

    def assert_line(self, output, capture, side, obj, *, temporal, reason="edge_source", include_bytes=True):
        site = capture.maps[0].binding
        number, exact = capture.lines[obj]
        expected = sources.Jump("LOCATED", reason, sources.Line(side, capture.observation.revision, site.artifact_id,
                                number, sha256(exact).hexdigest()), exact if include_bytes else None, temporal)
        self.assertEqual(output, expected)
        if include_bytes:
            original_codec = "utf-16-be" if side == "before" else "utf-16-le"
            header = json.loads(output.content.decode(original_codec).split("||", 1)[0])
            self.assertEqual(header["id"], NATIVE_KEYS[obj])

    def test_real_edge_picks_its_consumer_on_both_reordered_versions_not_the_request_target_or_producer(self):
        fixture = self.prepare()
        _, _, access, prior, later = fixture
        selected = self.witnessed(fixture)
        self.assertEqual(selected.temporal_support, "both")
        self.assertEqual([(e.source_id, e.consumer_id) for e in selected.edges],
                         [(SOURCE, CONSUMER), (CONSUMER, RELAY), (RELAY, TARGET)])
        first, *_ = selected.edges
        self.assertEqual(first.evidence, (impact_trace.Locator("before", OLD, CONSUMER),
                                          impact_trace.Locator("after", NEW, CONSUMER)))
        self.assertNotEqual(prior.lines[CONSUMER][0], later.lines[CONSUMER][0])
        for side, frame in (("before", prior), ("after", later)):
            with self.subTest(side=side):
                with patch.object(source_locator, "locate", wraps=source_locator.locate) as read:
                    found = self.jump(fixture, self.edge(side), include_bytes=False)
                read.assert_called_once()
                consumer, = (m for m in frame.maps if m.locator.object_id == CONSUMER)
                self.assertEqual(read.call_args.args, (consumer.observation, consumer.record))
                self.assertFalse(read.call_args.kwargs["include_bytes"])
                permit, = (p for p in access.origins if p.locator == consumer.locator)
                self.assertEqual(read.call_args.kwargs["grants"], {consumer.binding.artifact_id: permit.grant})
                self.assert_line(found, frame, side, CONSUMER, temporal="both", include_bytes=False)
                self.assert_line(self.jump(fixture, self.edge(side)), frame, side, CONSUMER, temporal="both")
                self.assert_line(self.jump(fixture, self.edge(side, CONSUMER, RELAY)),
                                 frame, side, RELAY, temporal="both")

    def test_deleted_consumer_does_not_take_the_new_objects_row_at_the_exact_old_line(self):
        fixture = self.prepare(deleted=True)
        _, _, _, prior, later = fixture
        self.assertEqual(prior.lines[CONSUMER][0], later.lines[REPLACEMENT][0])
        self.assertNotEqual(prior.lines[CONSUMER][1], later.lines[REPLACEMENT][1])
        seen = self.witnessed(fixture)
        self.assertEqual((seen.temporal_support, seen.edges[0].evidence),
                         ("before_only", (impact_trace.Locator("before", OLD, CONSUMER),)))
        self.assert_line(self.jump(fixture, self.edge("before")), prior, "before", CONSUMER, temporal="before_only")
        with patch.object(source_locator, "locate", wraps=source_locator.locate) as read:
            self.assertEqual(self.jump(fixture, self.edge("after")), UNKNOWN)
            self.assertEqual(self.jump(fixture, self.edge("after", SOURCE, REPLACEMENT)), UNKNOWN)
        read.assert_not_called()
        # Positive, independently allowed reading of the new occupant as
        # its own object, not a substitute for the removed witness consumer.
        self.assert_line(self.jump(fixture, sources.Query(REPLACEMENT, "after")), later,
                         "after", REPLACEMENT, temporal=None, reason="target_source")
        # This *different* last edge really exists after. Its line can be
        # read there without implying the whole old witness exists later.
        self.assert_line(self.jump(fixture, self.edge("after", RELAY, TARGET)),
                         later, "after", TARGET, temporal="before_only")

    def test_fresh_single_side_rights_and_later_withdrawal_do_not_borrow_content(self):
        fixture = self.prepare()
        _, _, _, old, new = fixture
        for kept, omitted, capture in (("before", "after", old), ("after", "before", new)):
            with self.subTest(kept=kept):
                # After is omitted from the initial old-only request. In the
                # second arm explicitly observe the formerly allowed old line
                # then supply a fresh decision carrying only after.
                if kept == "after":
                    self.assert_line(self.jump(fixture, self.edge("before")), old, "before", CONSUMER, temporal="both")
                with patch.object(source_locator, "locate", wraps=source_locator.locate) as read:
                    self.assertEqual(self.jump(fixture, self.edge(omitted), selected_sides=(kept,)), UNKNOWN)
                read.assert_not_called()
                self.assert_line(self.jump(fixture, self.edge(kept), selected_sides=(kept,)),
                                 capture, kept, CONSUMER, temporal="both")

    def test_swapping_certified_versions_breaks_the_both_authorized_output_assertion(self):
        fixture = self.prepare()
        _, _, _, prior, later = fixture

        def expected_on_both_sides():
            first = self.jump(fixture, self.edge("before"))
            last = self.jump(fixture, self.edge("after"))
            self.assertEqual((first.status, last.status), ("LOCATED", "LOCATED"),
                             "confirmed edge records must keep their original revisions")
            self.assert_line(first, prior, "before", CONSUMER, temporal="both")
            self.assert_line(last, later, "after", CONSUMER, temporal="both")

        expected_on_both_sides()
        original = impact_trace.explain

        def versions_reversed(*args, **kwargs):
            # Only this one real, fully authorized two-sided edge gets a
            # process-local version-label exchange. Current permissions and
            # both original source maps never change.
            trace = original(*args, **kwargs)
            target, = trace.rows
            edge, *tail = target.witness.edges
            before, after = edge.evidence
            self.assertEqual((edge.source_id, edge.consumer_id, before.revision, after.revision),
                             (SOURCE, CONSUMER, OLD, NEW))
            unsound = replace(edge, evidence=(replace(before, revision=after.revision),
                                               replace(after, revision=before.revision)))
            return replace(trace, rows=(replace(target, witness=replace(target.witness, edges=(unsound, *tail))),))

        with (patch.object(impact_trace, "explain", side_effect=versions_reversed) as mutated,
              patch.object(source_locator, "locate", wraps=source_locator.locate) as read):
            with self.assertRaisesRegex(AssertionError, "confirmed edge records must keep their original revisions"):
                expected_on_both_sides()
        self.assertEqual(mutated.call_count, 2)
        read.assert_not_called()
        expected_on_both_sides()
