"""Actual queue failure lifecycle, native adapter and existing source locator."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import adapters, finding_digest, finding_sources as jump, original_index, source_locator
from forgepcb.event_delta import Anchor
from forgepcb.project import digest
from forgepcb.verification_queue import VerificationQueue
import test_finding_digest as findings
import test_source_locator as native


UNKNOWN = jump.Jump("UNKNOWN", "source_unavailable")


def queue_for(observation):
    snapshot = findings.snap(observation.revision, project=observation.project_id, kind="native")
    return VerificationQueue(snapshot, "public synthetic saved capture", namespace="Q48-C01 distinct queue")


def fail(q, item, key=("checker", "window-1"), roots=(findings.A,)):
    job = findings.enqueue(q, findings.request(q, key=key, roots=roots))
    findings.done(q, job, "FAIL", findings=(item,))
    return job


def scoped(q, item, job, run, origin=None):
    if origin is None:
        # Producer-side fixture, not the scoped consumer: it owns the whole
        # synthetic original queue and independently holds the admitted result.
        page = findings.read(q, limit=128)
        visible = next(row for row in page.items if row.finding_id == item.finding_id)
        origin = next(origin for origin in visible.scope_origins if origin.job_id == job.job_id)
    return jump.FindingScope(Anchor.of(q.snapshot), q.generation, item.finding_id, origin,
                             jump.request_fingerprint(q.get(job.job_id).request),
                             run.fingerprint, jump.receipt_fingerprint(q._receipts[job.job_id]))


def inputs(q, item, job, capture, source, *, artifact_id="board-key",
           run_id="independent synthetic run", origin=None):
    obs, manifest, grants, _ = capture
    run = jump.RunBinding(run_id, q)
    query = scoped(q, item, job, run, origin)
    binding = next(e.binding for e in manifest.entries if e.binding.artifact_id == artifact_id)
    source_map = jump.Mapping(query, obs.scope, source, binding, manifest)
    return dict(query=query, current_access=jump.Access(query, source_map.fingerprint, run),
                mapping=source_map, observation=obs, original_access=grants[artifact_id])


def line_number(source):
    # For expected values in these synthetic fixtures only. The bridge itself
    # must not infer path or line syntax instead of using the locator.
    return int(source.locator.rsplit(":", 1)[1])


def public(result):
    return json.dumps(asdict(result), ensure_ascii=False)


class FindingSourcesTests(TestCase):
    def setUp(self):
        self.capture = native.setup(board_label="原件#/板 甲:byte", encoding="be")
        self.obs, self.manifest, self.grants, self.artifacts = self.capture
        self.normal = native.one(self.obs, "板对象")
        self.outline = native.one(self.obs, "板框")
        self.q = queue_for(self.obs)
        self.finding = findings.issue()
        self.job = fail(self.q, self.finding)
        self.bound = inputs(self.q, self.finding, self.job, self.capture, self.normal)

    def go(self, **options):
        return jump.locate(self.q, self.q.snapshot, **(self.bound | options))

    def test_real_scoped_digest_and_locator_return_only_allowed_line_and_exact_optional_utf16(self):
        snap = self.q.snapshot
        raw_board = self.artifacts[1]
        line = line_number(self.normal)
        expected = raw_board.text().splitlines(keepends=True)[line-1].encode("utf-16-be")
        before = findings.read(self.q), self.q.get(self.job.job_id), self.q.archive, self.q.notifications
        allowed = replace(self.grants["board-key"], first_line=line, last_line=line, max_lines=1)
        original_hash = adapters.Artifact.sha256.fget

        def hash_granted(artifact):
            self.assertIs(artifact, raw_board, "only the independently authorized original may be scanned")
            return original_hash(artifact)

        with (patch.object(finding_digest, "_issues", wraps=finding_digest._issues) as actual_digest,
              patch.object(finding_digest, "page", side_effect=AssertionError("no global page read")),
              patch.object(source_locator, "locate", wraps=source_locator.locate) as actual_locator,
              patch.object(adapters.Artifact, "sha256", property(hash_granted))):
            result = self.go(original_access=replace(allowed, allow_bytes=False))
            exact = self.go(original_access=allowed, include_bytes=True)
        self.assertEqual(actual_digest.call_count, 2)
        self.assertEqual(actual_locator.call_count, 2)
        self.assertEqual({pair[0].job_id for pair in actual_digest.call_args.args[1].values()}, {self.job.job_id})
        self.assertIs(actual_digest.call_args.args[4], snap)
        self.assertEqual(actual_locator.call_args.kwargs["grants"], {"board-key": allowed})
        self.assertEqual(result, jump.Jump("LOCATED", "verified_original_line",
                                           jump.Line("board-key", line, sha256(expected).hexdigest())))
        self.assertEqual((exact.location, exact.content), (result.location, expected))
        for hidden in (raw_board.location, raw_board.sha256, "offset", "total", "notices", self.job.job_id):
            self.assertNotIn(hidden, public(result))
        self.assertEqual((findings.read(self.q), self.q.get(self.job.job_id),
                          self.q.archive, self.q.notifications), before)

    def test_same_merged_finding_keeps_separate_verified_scope_records(self):
        other = fail(self.q, replace(self.finding, severity="important"),
                     key=("checker", "window-2"), roots=(findings.A, findings.C))
        alternate = inputs(self.q, self.finding, other, self.capture, self.outline)
        primary = self.go()
        secondary = jump.locate(self.q, self.q.snapshot, **alternate)
        merged, = findings.rows(findings.read(self.q), "design_failure")
        self.assertEqual({o.job_id for o in merged.scope_origins}, {self.job.job_id, other.job_id})
        self.assertEqual((primary.location.line, secondary.location.line),
                         (line_number(self.normal), line_number(self.outline)))
        self.assertNotEqual(primary.location.fragment_sha256, secondary.location.fragment_sha256)
        with patch.object(source_locator, "locate", side_effect=AssertionError("no cross-scope index")):
            self.assertEqual(self.go(mapping=alternate["mapping"]), UNKNOWN)
            self.assertEqual(jump.locate(self.q, self.q.snapshot,
                             **(alternate | dict(current_access=self.bound["current_access"]))), UNKNOWN)

        # A different actual binding under exactly the same check/scope name
        # makes that old origin non-current, not eligible for the other row.
        new_scope = findings.request(self.q, key=self.job.request.key, roots=(findings.B,))
        findings.enqueue(self.q, new_scope)
        displayed, = findings.rows(findings.read(self.q), "design_failure")
        self.assertEqual((displayed.state, displayed.origin.job_id), ("pending_recheck", self.job.job_id))
        self.assertEqual(self.go(), UNKNOWN)
        still = jump.locate(self.q, self.q.snapshot, **alternate)
        self.assertEqual(still, secondary)

    def test_authorized_same_root_representative_is_independent_of_hidden_winner_and_severity(self):
        out = []
        for level in ("blocking", "suggestion"):
            with self.subTest(level=level):
                q = queue_for(self.obs)
                hidden = fail(q, replace(self.finding, severity=level), key=("check-A", "window"))
                visible = fail(q, replace(self.finding, severity="important"), key=("check-B", "window"))
                merged, = findings.rows(findings.read(q), "design_failure")
                expected = hidden.job_id if level == "blocking" else visible.job_id
                self.assertEqual(merged.origin.job_id, expected)
                a = inputs(q, self.finding, hidden, self.capture, self.normal, run_id="trusted scope AB")
                # Origin B is supplied by the authoritative receipt producer,
                # not found by first selecting the global winner.
                b_origin = finding_digest.Origin(visible.request.key, visible.job_id, q.snapshot.revision,
                                                 q.generation, "DONE", 2, visible.request.binding.roots)
                b = inputs(q, self.finding, visible, self.capture, self.outline,
                           run_id="trusted scope AB", origin=b_origin)
                self.assertEqual(jump.locate(q, q.snapshot, **a).location.line, line_number(self.normal))
                before = tuple(q._timeline), tuple(q._receipts.items()), q.archive, q.notifications
                with (patch.object(finding_digest, "page", side_effect=AssertionError("no hidden global window")),
                      patch.object(finding_digest, "_existing_feedback", wraps=finding_digest._existing_feedback)
                      as scoped):
                    out.append(jump.locate(q, q.snapshot, **b, include_bytes=True))
                    self.assertEqual(jump.locate(q, q.snapshot, **(a | {"current_access": None})), UNKNOWN)
                    self.assertEqual(jump.locate(q, q.snapshot, **(b | {"mapping": None})), UNKNOWN)
                scoped.assert_called_once()
                self.assertEqual([j.job_id for j, _ in scoped.call_args.args[3]], [visible.job_id])
                self.assertEqual((tuple(q._timeline), tuple(q._receipts.items()), q.archive, q.notifications), before)
        self.assertEqual(out[0], out[1])
        self.assertEqual(out[0].location.line, line_number(self.outline))
        self.assertIsInstance(out[0].content, bytes)

    def test_default_namespace_same_job_id_cannot_exchange_run_owner_or_exact_receipt(self):
        def accepted(scene, owner, proof):
            q = VerificationQueue(self.q.snapshot, scene)
            spec = replace(findings.request(q), owner=owner)
            job = findings.enqueue(q, spec)
            self.assertEqual(q.claim().job_id, job.job_id)
            result = replace(findings.receipt(job, "FAIL", findings=(self.finding,)), evidence=(proof,))
            self.assertEqual(q.finish(job.job_id, result), "ACCEPTED")
            return q, q.get(job.job_id), result

        source, job_a, accepted_a = accepted("alpha scene", "alpha owner", "actual A receipt")
        target, job_b, accepted_b = accepted("beta scene", "beta owner", "actual B receipt")
        a = inputs(source, self.finding, job_a, self.capture, self.normal, run_id="independent A")
        b = inputs(target, self.finding, job_b, self.capture, self.outline, run_id="independent B")
        self.assertEqual(job_a.job_id, job_b.job_id)
        self.assertEqual(a["query"].origin, b["query"].origin)
        self.assertNotEqual(jump.receipt_fingerprint(accepted_a), jump.receipt_fingerprint(accepted_b))
        for q, args, expected in ((source, a, self.normal), (target, b, self.outline)):
            self.assertEqual(jump.locate(q, q.snapshot, **args, include_bytes=True).location.line,
                             line_number(expected))

        old_access = a["current_access"]
        only_receipt, eq_job, _ = accepted("alpha scene", "alpha owner", "other authenticated receipt")
        only_owner, own_job, same_receipt = accepted("alpha scene", "different owner", "actual A receipt")
        only_scene, scene_job, scene_receipt = accepted("other scene", "alpha owner", "actual A receipt")
        self.assertEqual((eq_job.job_id, own_job.job_id, scene_job.job_id), (job_a.job_id,) * 3)
        self.assertEqual((same_receipt, scene_receipt), (accepted_a, accepted_a))
        self.assertEqual(jump.request_fingerprint(eq_job.request), a["query"].request_sha256)
        self.assertNotEqual(jump.request_fingerprint(own_job.request), a["query"].request_sha256)
        with (patch.object(source_locator, "locate", side_effect=AssertionError("no unrelated raw read")),
              patch.object(finding_digest, "_existing_feedback",
                           side_effect=AssertionError("reject receipt/run before scoped projection"))):
            for candidate, authority in (
                (target, old_access),
                (target, replace(old_access, run=b["current_access"].run)),
                (only_receipt, replace(old_access, run=jump.RunBinding("independent A", only_receipt))),
                (only_owner, replace(old_access, run=jump.RunBinding("independent A", only_owner))),
                (only_scene, replace(old_access, run=jump.RunBinding("independent A", only_scene))),
                (source, replace(old_access, run=None)),
            ):
                with self.subTest(authority=authority, scene=candidate._scene_ref):
                    rejected = jump.locate(candidate, candidate.snapshot,
                                           **(a | {"current_access": authority}), include_bytes=True)
                    self.assertEqual(rejected, UNKNOWN)
                    self.assertNotIn("actual A receipt", public(rejected))
        legacy = replace(a["query"], run_sha256=None, receipt_sha256=None)
        legacy_map = replace(a["mapping"], finding=legacy)
        legacy_access = jump.Access(legacy, legacy_map.fingerprint, old_access.run)
        self.assertEqual(jump.locate(source, source.snapshot,
                                     **(a | {"query": legacy, "mapping": legacy_map,
                                             "current_access": legacy_access})), UNKNOWN)

    def test_actual_referenced_receipt_has_its_own_pin_and_cannot_reuse_old_source_link(self):
        q = self.q
        later = native.setup(revision="fresh-source-revision")
        obs = later[0]
        next_snapshot = findings.snap(obs.revision, project=obs.project_id, kind="native",
                                      scene="only unrelated display facts changed")
        findings.edit(q, next_snapshot)
        referred = findings.enqueue(q, findings.request(q, key=self.job.request.key))
        self.assertTrue(q.reference(self.job.job_id, referred.job_id))
        outline = native.one(obs, "板框")
        jump_now = inputs(q, self.finding, referred, later, outline)
        self.assertEqual(jump_now["query"].origin.state, "REFERENCED")
        self.assertNotEqual(jump_now["query"].receipt_sha256, self.bound["query"].receipt_sha256)
        self.assertEqual(self.go(), UNKNOWN)
        self.assertEqual(jump.locate(q, q.snapshot, **jump_now).location.line, line_number(outline))

    def test_foreign_same_key_and_roots_cannot_close_exact_authorized_request(self):
        for field, foreign_value in (("rule_input_hash", "independent rule compiler digest"),
                                     ("runtime_epoch", 2), ("owner", "independent request owner")):
            visible = []
            for rechecked in ((), (self.finding.finding_id,)):
                with self.subTest(field=field, rechecked=bool(rechecked)):
                    q = queue_for(self.obs)
                    request = findings.request(q, runtime=1)
                    authorized = findings.enqueue(q, request)
                    findings.done(q, authorized, "FAIL", findings=(self.finding,))
                    bound = inputs(q, self.finding, authorized, self.capture, self.normal)
                    first = jump.locate(q, q.snapshot, **bound, include_bytes=True)
                    self.assertEqual(first.location.line, line_number(self.normal))
                    altered = replace(request, **{field: foreign_value})
                    self.assertEqual((altered.key, altered.binding.roots), (request.key, request.binding.roots))
                    foreign = findings.enqueue(q, altered)
                    findings.done(q, foreign, "PASS", rechecked=rechecked)
                    restored = findings.enqueue(q, request)
                    self.assertEqual((restored.state, q.latest(request.key).request), ("QUEUED", request))
                    self.assertTrue(jump._current_origin(q, q.snapshot, bound["query"]))
                    with (patch.object(finding_digest, "_existing_feedback", wraps=finding_digest._existing_feedback)
                          as feedback, patch.object(finding_digest, "page",
                                                     side_effect=AssertionError("no global lifecycle lookup"))):
                        shown = jump.locate(q, q.snapshot, **bound, include_bytes=True)
                    self.assertEqual(shown, first)
                    feedback.assert_called_once()
                    self.assertEqual([j.job_id for j, _ in feedback.call_args.args[3]], [authorized.job_id])
                    visible.append(shown)
            self.assertEqual(*visible)

    def test_foreign_stronger_failure_cannot_be_the_exact_requests_representative(self):
        q = queue_for(self.obs)
        important = replace(self.finding, severity="important")
        authorized = fail(q, important)
        bound = inputs(q, important, authorized, self.capture, self.normal)
        foreign = findings.enqueue(q, replace(authorized.request, runtime_epoch=51))
        findings.done(q, foreign, "FAIL", findings=(self.finding,))
        restored = findings.enqueue(q, authorized.request)
        self.assertEqual(restored.state, "QUEUED")
        self.assertEqual(findings.rows(findings.read(q), "design_failure")[0].origin.job_id, foreign.job_id)
        before = tuple(q._receipts.items()), tuple(q._timeline)
        self.assertEqual(jump.locate(q, q.snapshot, **bound).location.line, line_number(self.normal))
        self.assertEqual((tuple(q._receipts.items()), tuple(q._timeline)), before)

        # A true exact recheck closes; a later exact FAIL may open a new
        # link with its own original (global, not slice-local) receipt index.
        findings.done(q, restored, "PASS", rechecked=(important.finding_id,))
        self.assertEqual(jump.locate(q, q.snapshot, **bound), UNKNOWN)
        reopened = findings.enqueue(q, authorized.request, retry=True)
        findings.done(q, reopened, "FAIL", findings=(important,))
        current = inputs(q, important, reopened, self.capture, self.outline)
        self.assertEqual(current["query"].origin.sequence, 4)
        self.assertEqual(jump.locate(q, q.snapshot, **current).location.line, line_number(self.outline))
        self.assertEqual(jump.locate(q, q.snapshot, **bound), UNKNOWN)

    def test_closing_and_reopening_in_place_never_restore_the_old_link(self):
        old, q = self.bound, self.q
        self.assertEqual(self.go().status, "LOCATED")
        verified = findings.enqueue(q, self.job.request, retry=True)
        findings.done(q, verified, "PASS", rechecked=(self.finding.finding_id,))
        with patch.object(source_locator, "locate", side_effect=AssertionError("do not scan closed finding")):
            self.assertEqual(self.go(), UNKNOWN)

        reopened = findings.enqueue(q, self.job.request, retry=True)
        findings.done(q, reopened, "FAIL", findings=(self.finding,))
        item, = findings.rows(findings.read(q), "design_failure")
        self.assertIn("reopened", tuple(n.event for n in item.notices))
        now = inputs(q, self.finding, reopened, self.capture, self.outline)
        self.assertEqual(old["query"].generation, now["query"].generation)
        self.assertEqual(old["query"].request_sha256, now["query"].request_sha256)
        self.assertNotEqual(old["query"].origin, now["query"].origin)
        with patch.object(source_locator, "locate", side_effect=AssertionError("no old reopening link")):
            self.assertEqual(self.go(), UNKNOWN)
        self.assertEqual(jump.locate(q, q.snapshot, **now).location.line, line_number(self.outline))

    def test_no_finding_right_no_source_right_and_no_mapping_are_publicly_equivalent(self):
        for denied in (dict(current_access=None), dict(original_access=None), dict(mapping=None),
                       dict(current_access=self.bound["query"]), dict(original_access=self.grants["sheet-key"]),
                       dict(include_bytes=True, original_access=replace(self.grants["board-key"], allow_bytes=False))):
            with (self.subTest(denied=tuple(denied)),
                  patch.object(finding_digest, "_issues", side_effect=AssertionError("no unauthorized digest read")),
                  patch.object(source_locator, "locate", side_effect=AssertionError("no unauthorized source scan"))):
                result = self.go(**denied)
                self.assertEqual(public(result), public(UNKNOWN))
        line = line_number(self.normal)
        narrowed = replace(self.grants["board-key"], first_line=line+1)
        with patch.object(adapters.Artifact, "sha256", property(
                lambda _: self.fail("no raw digest after the exact line right is lost"))):
            self.assertEqual(self.go(original_access=narrowed), UNKNOWN)

    def test_wrong_generation_request_digest_snapshot_mapping_and_raw_are_all_unavailable(self):
        wrong_input = replace(self.bound["query"], request_sha256=digest("wrong independently pinned request"))
        changed_map = replace(self.bound["mapping"], finding=wrong_input)
        wrong_digest_case = dict(query=wrong_input, mapping=changed_map,
                                 current_access=jump.Access(wrong_input, changed_map.fingerprint,
                                                            self.bound["current_access"].run))
        wrong_map = replace(self.bound["mapping"], source=self.outline)
        fake_snapshot = findings.snap(self.obs.revision, project=self.obs.project_id, kind="native", a="changed")
        with patch.object(source_locator, "locate", side_effect=AssertionError("reject before index")):
            self.assertEqual(self.go(**wrong_digest_case), UNKNOWN)
            self.assertEqual(self.go(mapping=wrong_map), UNKNOWN)
            self.assertEqual(jump.locate(self.q, fake_snapshot, **self.bound), UNKNOWN)
            self.assertEqual(self.go(observation=replace(self.obs, revision="wrong source revision")), UNKNOWN)
        different = native.setup(board_label=self.artifacts[1].location, encoding="be",
                                 board_text=native.pcb().replace("0Ω", "7Ω"))
        fresh_obs, _, _, new_artifacts = different
        self.assertNotEqual(self.artifacts[1].sha256, new_artifacts[1].sha256)
        self.assertIn(self.normal, fresh_obs.records)
        with patch.object(source_locator, "locate", wraps=source_locator.locate) as actual:
            self.assertEqual(self.go(observation=fresh_obs), UNKNOWN)
        actual.assert_called_once()
        self.q.refresh_generation(2)
        with patch.object(source_locator, "locate", side_effect=AssertionError("old generation")):
            self.assertEqual(self.go(), UNKNOWN)

    def test_actual_missing_native_pin_has_no_host_and_cannot_borrow_a_neighboring_record(self):
        joined = native.logical_labels("板: 缺独立宿主", "页 合成", omit_pin=True)
        obs, _, _, originals = joined
        self.assertEqual(obs.status, "UNKNOWN")
        gap = next(g for g in obs.gaps if g.reason == "missing_native_pin"
                   and g.locator.startswith(originals[1].location + ":"))
        host_shaped = next(r for r in obs.records if r.locator == gap.locator)
        q = queue_for(obs)
        item = findings.issue(cause="缺脚待复核")
        job = fail(q, item)
        valid_pin_mapping = inputs(q, item, job, joined, gap)
        with (patch.object(source_locator, "locate", wraps=source_locator.locate) as actual,
              patch.object(original_index, "locate_original", side_effect=AssertionError("no host scan"))):
            self.assertEqual(jump.locate(q, q.snapshot, **valid_pin_mapping), UNKNOWN)
        actual.assert_called_once()
        self.assertIs(actual.call_args.args[1], gap)
        proposed = replace(valid_pin_mapping["mapping"], source=host_shaped)
        with patch.object(source_locator, "locate", side_effect=AssertionError("no unverified host")):
            self.assertEqual(jump.locate(q, q.snapshot,
                                         **(valid_pin_mapping | dict(mapping=proposed))), UNKNOWN)

    def test_finding_beyond_old_global_page_can_be_located_without_global_pagination(self):
        q = queue_for(self.obs)
        requested = tuple(findings.issue(cause=f"distinct observation {n}") for n in range(39))
        job = findings.enqueue(q)
        findings.done(q, job, "FAIL", findings=requested)
        page = findings.read(q, limit=128)
        last = next(item for item in requested if item.finding_id == page.items[-1].finding_id)
        args = inputs(q, last, job, self.capture, self.normal)
        with (patch.object(finding_digest, "page", side_effect=AssertionError("no global pagination")),
              patch.object(finding_digest, "_issues", wraps=finding_digest._issues) as actual):
            result = jump.locate(q, q.snapshot, **args)
        self.assertEqual(result, self.go())
        actual.assert_called_once()
        self.assertEqual(set(asdict(result)), {"status", "reason", "location", "content"})
        self.assertEqual(set(asdict(result.location)), {"artifact_id", "line", "fragment_sha256"})
        self.assertNotIn("omitted", public(result))
