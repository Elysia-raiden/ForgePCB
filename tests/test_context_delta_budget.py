"""Real R10c captures replayed through the existing currently authorized audit."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import context_budget as budget, context_delta_budget as delta, context_overlap as overlap, events
from forgepcb.project import canonical
from forgepcb.source_checks import Source

PROJECT = "public-synthetic"
READER = "authorized-local-auditor"
TARGET = budget.Target("design", "local_model", "fixture-audience", "offline-test-engine", "1")
API = budget.Target("api", "external_api", "fixture-query-receiver", "unused-local-port", "1")
METER = overlap.Meter("test-token-callback", "1", "whole preflight wrapper")
ORIGINAL = Source("fixture-only/historical handbook", "approved-lot-1", sha256(b"public test bytes").hexdigest())
ARTIFACT = "independent-history-register-article"
LOCATOR = "授权合成行:7"
TEXT = "供电约束 α：1.8 V"
UNKNOWN = delta.Result("UNKNOWN", "comparison_unverified")


def scope(revision="r1", value="observed-v1", selector="scope-selection"):
    # Hold the actual independent snapshot fingerprint (not a name or
    # token supplied by a candidate page).
    snap = events.Snapshot(PROJECT, revision, "logical", (events.Fact("A", value, ()),))
    return budget.Scope.for_binding(events.Binding(snap, "example-check", selector, "1", ("A",), 1))


SCOPE = scope()


def piece(fact="rail", *, objects=("A",), at=SCOPE, **options):
    fields = dict(fact_id=fact, scope=at, objects=objects, kind="fact", classification="public",
                  source=ORIGINAL, locator=LOCATOR, text=TEXT, current=True, coverage="complete")
    return budget.Fragment(**(fields | options))


class Archive:
    """Uses the existing permission/selection family, no grants issued by delta."""
    def __init__(self):
        self.captures = {}
        self.live = {}
        self.opened = []
        self.measured = []
        self.on_load = lambda _: None

    def evaluate(self, key, order, *, at=SCOPE, recipients=TARGET, pieces=None, include=(),
                 artifact=ARTIFACT, purpose="fixture design context", limit=5, cursor=None,
                 basis=METER, meter_extra=3):
        parts = (piece(at=at),) if pieces is None else pieces
        ids = tuple(p.fact_id for p in parts)
        objects = tuple(sorted({o for p in parts for o in p.objects}))
        classes = tuple(sorted({p.classification for p in parts}))
        request = budget.Request(at, recipients, objects, ids, include, True, 0)
        grant = budget.Grant(at, recipients, objects, ids, classes, 100_000, 0, 100_000)

        def actual_meter(target, payload):
            wire = payload.encode("utf-8")
            self.measured.append((target, wire))  # local deterministic synthetic meter, no model
            return len(wire) + meter_extra

        admission = budget.assess(request, grant, parts, limit=limit, cursor=cursor,
                                  token_count=actual_meter if recipients.channel in budget.MODEL else None)
        capture = overlap.Capture(key, request, grant, parts, admission, purpose, limit, cursor, basis)
        self.captures[key] = capture
        origins = tuple(overlap.Origin(p.fact_id, artifact, p.source) for p in parts)
        self.live[key] = overlap.Permit(key, capture.fingerprint(), order, "grant:" + key, at, recipients, purpose,
                                        objects, ids, classes, origins,
                                        overlap.Selection(ids, objects, ids, classes))
        return admission

    def authority(self):
        return overlap.Authority(PROJECT, READER, tuple(self.live.values()))

    def open(self, permit):
        if self.live.get(permit.key) != permit:
            raise AssertionError("permission must be current at archive open")
        self.opened.append(permit.key)
        capture = self.captures.get(permit.key)
        self.on_load(permit)
        return capture

    def compare(self, *keys, reader=READER, current=None):
        return delta.compare(overlap.Query(PROJECT, reader, keys),
                             current=self.authority if current is None else current, load=self.open)

    def wire(self, key):
        return self.captures[key].assessment.payload.encode("utf-8")

    def wire_rows(self, key):
        return tuple(canonical(row).encode("utf-8") for row in json.loads(self.wire(key))["fragments"])


class ContextDeltaBudgetTests(TestCase):
    def partition(self, report, fixture, *, old="a", new="b"):
        self.assertEqual((report.status, report.reason), ("REVIEWED", "preflight_rows_only"))
        observed = fixture.wire(new)
        sizes = report.sizes
        self.assertEqual((sizes.prior_wire_bytes, sizes.current_wire_bytes), (len(fixture.wire(old)), len(observed)))
        self.assertEqual(tuple(r.wire_row_bytes for r in report.rows), tuple(map(len, fixture.wire_rows(new))))
        self.assertEqual(sizes.frame_bytes, len(observed) - sum(map(len, fixture.wire_rows(new))))
        self.assertEqual(sizes.current_wire_bytes, sizes.necessary_row_bytes
                         + sizes.omission_candidate_row_bytes + sizes.unknown_bytes)
        self.assertGreater(sizes.frame_bytes, 0)
        self.assertGreaterEqual(sizes.unknown_bytes, sizes.frame_bytes)

    def test_actual_utf8_partial_partition_distinguishes_required_and_changed_from_repeat(self):
        fixture = Archive()
        frames = (piece("same"), piece("required"), piece("changed"), piece("unknown", coverage="partial"))
        self.assertTrue(fixture.evaluate("a", 1, pieces=frames).admitted)
        edited = (*frames[:2], replace(frames[2], text="电压已重读：3.3 V"), frames[3])
        self.assertTrue(fixture.evaluate("b", 2, pieces=edited, include=("required",)).admitted)
        archived = dict(fixture.captures), dict(fixture.live), fixture.measured.copy()
        actual_assess = budget.assess
        with patch.object(budget, "assess", wraps=actual_assess) as replay:
            report = fixture.compare("a", "b")
        self.assertEqual(replay.call_count, 2)
        self.assertEqual((fixture.captures, fixture.live, fixture.measured), archived)
        self.partition(report, fixture)
        self.assertNotEqual(len(fixture.wire("b").decode()), len(fixture.wire("b")))
        rows = {r.fact: r for r in report.rows}
        self.assertEqual((rows["same"].disposition, rows["same"].reasons),
                         ("OMISSION_CANDIDATE", ("same_authorized_row",)))
        self.assertEqual((rows["required"].disposition, rows["required"].reasons),
                         ("NECESSARY", ("current_request_requires_row",)))
        self.assertEqual((rows["changed"].disposition, rows["changed"].reasons),
                         ("NECESSARY", ("row_changed",)))
        self.assertEqual((rows["unknown"].disposition, rows["unknown"].reasons),
                         ("UNKNOWN", ("fact_coverage_incomplete",)))
        self.assertEqual(report.sizes.necessary_row_bytes, rows["required"].wire_row_bytes + rows["changed"].wire_row_bytes)
        self.assertEqual(report.sizes.omission_candidate_row_bytes, rows["same"].wire_row_bytes)
        self.assertEqual(report.sizes.unknown_bytes, rows["unknown"].wire_row_bytes + report.sizes.frame_bytes)
        self.assertEqual((report.page_window_changed, report.measurement), (False, "SAME_BASIS"))
        exported = canonical(asdict(report))
        for absent in (TEXT, LOCATOR, ORIGINAL.reference, ORIGINAL.sha256, ARTIFACT, "grant:a",
                       fixture.captures["a"].assessment.input_hash, "token", "money", "micros"):
            self.assertNotIn(absent, exported)

    def test_pagination_compares_rendered_rows_only_not_omitted_selection_or_framing(self):
        fixture = Archive()
        pieces = (piece("a-row"), piece("b-row"), piece("c-row"))
        first = fixture.evaluate("a", 1, pieces=pieces, limit=1)
        fixture.evaluate("b", 2, pieces=pieces, limit=1, cursor=first.next_cursor)
        second = fixture.compare("a", "b")
        self.partition(second, fixture)
        only, = second.rows
        self.assertEqual((only.fact, only.disposition, only.reasons),
                         ("b-row", "NECESSARY", ("not_rendered_on_prior_page",)))
        self.assertIs(second.page_window_changed, True)
        self.assertEqual(second.sizes.omission_candidate_row_bytes, 0)
        fixture.evaluate("wide", 3, pieces=pieces, limit=2)
        wide = fixture.compare("a", "wide")
        self.partition(wide, fixture, new="wide")
        self.assertEqual([(r.fact, r.disposition) for r in wide.rows],
                         [("a-row", "OMISSION_CANDIDATE"), ("b-row", "NECESSARY")])
        self.assertTrue(wide.page_window_changed)
        self.assertNotIn("c-row", canonical(asdict(wide)))

    def test_identical_wire_from_another_fact_object_or_artifact_does_not_reuse(self):
        for variant, why in (("fact", "no_prior_fact_identity"), ("object", "scope_changed"),
                             ("artifact", "source_changed")):
            with self.subTest(variant=variant):
                fixture = Archive()
                base = piece(kind="query")
                changed = replace(base, fact_id="other") if variant == "fact" else (
                          replace(base, objects=("B",)) if variant == "object" else base)
                a = fixture.evaluate("a", 1, recipients=API, pieces=(base,), basis=None)
                b = fixture.evaluate("b", 2, recipients=API, pieces=(changed,), basis=None,
                                     artifact="different-independent-original" if variant == "artifact" else ARTIFACT)
                self.assertEqual(a.payload, b.payload)
                report = fixture.compare("a", "b")
                self.partition(report, fixture)
                row, = report.rows
                self.assertEqual(row.disposition, "NECESSARY")
                self.assertIn(why, row.reasons)
                self.assertEqual(report.sizes.omission_candidate_row_bytes, 0)

    def test_same_wire_changed_receiver_scope_or_version_has_independent_reasons(self):
        cases = (
            ("target_changed", SCOPE, replace(TARGET, actor="different-actual-recipient"), "fixture design context"),
            ("purpose_changed", SCOPE, TARGET, "other application"),
            (("version_changed", "scope_changed"), scope(selector="different-selection"),
             TARGET, "fixture design context"),
            ("version_changed", scope("r2"), TARGET, "fixture design context"),
            ("version_changed", scope(value="different-head"), TARGET, "fixture design context"),
        )
        for reason, at, target, purpose in cases:
            with self.subTest(reason=reason, at=at, target=target):
                fixture = Archive()
                a = fixture.evaluate("a", 1)
                b = fixture.evaluate("b", 2, at=at, recipients=target, purpose=purpose)
                report = fixture.compare("a", "b")
                self.partition(report, fixture)
                only, = report.rows
                expected = (reason,) if isinstance(reason, str) else reason
                self.assertEqual((only.disposition, only.reasons), ("NECESSARY", expected))
                if reason in ("target_changed", "purpose_changed"):
                    self.assertEqual(a.payload, b.payload)

    def test_changed_or_missing_meter_does_not_turn_matching_bytes_into_omission(self):
        for basis, meter_reason, name in ((replace(METER, basis="other-wrapper"), "meter_changed", "DIFFERENT_BASIS"),
                                           (None, "meter_unknown", "UNKNOWN")):
            with self.subTest(basis=basis):
                fixture = Archive()
                a = fixture.evaluate("a", 1)
                b = fixture.evaluate("b", 2, basis=basis, meter_extra=101)
                self.assertTrue(a.admitted and b.admitted)
                self.assertEqual(a.payload, b.payload)
                self.assertNotEqual(a.input_tokens, b.input_tokens)
                report = fixture.compare("a", "b")
                self.partition(report, fixture)
                only, = report.rows
                self.assertEqual((report.measurement, only.disposition, only.reasons), (name, "UNKNOWN", (meter_reason,)))
                self.assertEqual(report.sizes.unknown_bytes, report.sizes.current_wire_bytes)
                self.assertIsNone(fixture.compare("a", "b", reader="other").sizes)
        fixture = Archive()
        fixture.evaluate("a", 1)
        fixture.evaluate("b", 2, basis=replace(METER, identity="other"),
                         recipients=replace(TARGET, actor="another receiver"))
        report = fixture.compare("a", "b")
        self.assertEqual(report.rows[0].reasons, ("target_changed", "meter_changed"))
        self.assertEqual(report.rows[0].disposition, "NECESSARY")

    def test_same_pinned_input_and_meter_with_conflicting_counts_is_unverified(self):
        fixture = Archive()
        a = fixture.evaluate("a", 1)
        b = fixture.evaluate("b", 2, meter_extra=8)
        self.assertEqual((a.payload, a.input_hash), (b.payload, b.input_hash))
        self.assertNotEqual(a.input_tokens, b.input_tokens)
        report = fixture.compare("a", "b")
        self.partition(report, fixture)
        only, = report.rows
        self.assertEqual((report.measurement, only.disposition, only.reasons),
                         ("CONFLICT", "UNKNOWN", ("meter_measurements_conflict",)))
        self.assertEqual(report.sizes.unknown_bytes, report.sizes.current_wire_bytes)

    def test_keep_real_negative_evidence_while_unchanged_neighbor_is_candidate(self):
        fixture = Archive()
        negative = piece("blocker", kind="check", verdict="FAIL", severity="blocking", margin=-1, unit="nm")
        ordinary = piece("ordinary")
        fixture.evaluate("a", 1, pieces=(negative, ordinary))
        fixture.evaluate("b", 2, pieces=(negative, ordinary))
        report = fixture.compare("a", "b")
        self.partition(report, fixture)
        self.assertEqual([(r.fact, r.disposition, r.reasons) for r in report.rows],
                         [("blocker", "NECESSARY", ("keep_negative_evidence",)),
                          ("ordinary", "OMISSION_CANDIDATE", ("same_authorized_row",))])

    def test_unrelated_rights_never_open_and_withdrawn_or_missing_equal_neutral(self):
        fixture = Archive()
        fixture.evaluate("a", 1)
        fixture.evaluate("b", 2)
        original = fixture.compare("a", "b")
        fixture.opened.clear()
        fixture.evaluate("private-other", 1, pieces=(piece("hidden", text="hidden changed length", classification="private"),))
        self.assertEqual(fixture.compare("a", "b"), original)
        self.assertEqual(fixture.opened, ["a", "b"])
        original_a = fixture.live.pop("a")
        fixture.opened.clear()
        self.assertEqual(fixture.compare("a", "b"), UNKNOWN)
        self.assertNotIn("a", fixture.opened)
        fixture.captures.pop("a")
        self.assertEqual(fixture.compare("a", "b"), UNKNOWN)

        fixture.evaluate("a", 1)
        fixture.on_load = lambda p: fixture.live.pop(p.key, None) if p.key == "b" else None
        self.assertEqual(fixture.compare("a", "b"), UNKNOWN)
        self.assertNotEqual(original_a, fixture.live.get("b"))

    def test_replay_requires_exact_archive_and_actual_admission(self):
        fixture = Archive()
        first = fixture.evaluate("a", 1)
        fixture.evaluate("b", 2)
        self.assertEqual(fixture.compare("b", "a"), UNKNOWN)
        self.assertEqual(fixture.compare("a", "a"), UNKNOWN)
        valid = fixture.captures["b"]
        wrong_revision = scope("r2")
        fixture.captures["b"] = replace(valid, request=replace(valid.request, scope=wrong_revision))
        self.assertEqual(fixture.compare("a", "b"), UNKNOWN)
        fixture.captures["b"] = replace(valid, assessment=replace(valid.assessment, payload=first.payload + " "))
        self.assertEqual(fixture.compare("a", "b"), UNKNOWN)

        parts = (piece(), piece("return"))
        moved = scope(selector="different")
        new_first = fixture.evaluate("c", 3, pieces=parts, limit=1)
        bad = fixture.evaluate("bad", 4, at=moved, pieces=tuple(replace(p, scope=moved) for p in parts),
                               limit=1, cursor=new_first.next_cursor)
        self.assertFalse(bad.admitted)
        self.assertEqual(fixture.compare("a", "bad"), UNKNOWN)

    def test_api_multiple_facts_without_row_identity_have_no_comparable_output(self):
        fixture = Archive()
        fixture.evaluate("a", 1)
        rows = (piece("ref", kind="query"), piece("shadow", kind="query"))
        admission = fixture.evaluate("b", 2, recipients=API, pieces=rows, basis=None)
        self.assertTrue(admission.admitted)
        self.assertNotIn("id", json.loads(admission.payload)["fragments"][0])
        self.assertEqual(fixture.compare("a", "b"), UNKNOWN)
