"""Y03/Z05: independently granted original lines and real finding lifetimes.

The producer fixture can see its whole synthetic queue. A scoped source
consumer receives one independently held request, indexed original and
current grants, not that producer's global digest or authorization history.
"""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import citation_recheck, events, finding_digest, finding_sources, mechanical, original_index, source_locator
from forgepcb.event_delta import Anchor
from forgepcb.event_inputs import NativeReadback, record_commit
from forgepcb.event_native import PhysicalReadback, PhysicalStack, Placed
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult, Finding, assess_evidence
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask
from forgepcb.verification_queue import Request, VerificationQueue
import test_source_locator as native


PRIMARY, NEIGHBOR = "UID-1", "独立邻件 UID"
BASIS = "local-2d-clearance"
MAIN, PEER = (BASIS, "coupon-main"), (BASIS, "coupon-peer")
ARCHIVE_LABEL = r"C:\合成档案#/期次:byte\重名"
SOURCE_UNAVAILABLE = finding_sources.Jump("UNKNOWN", "source_unavailable")
CITATION_UNAVAILABLE = citation_recheck.Recheck("UNKNOWN", "citation_unavailable")
CITATION_VERIFIED = citation_recheck.Recheck("VERIFIED", "same_original_location")
LAYOUT = dict(board_mm=(6, 6), locked_mm={}, edge_mm=.1, gap_mm=.15, keepouts_mm=[])
# Controller's separately fixed physical line expectations for this writer,
# not locator-number extraction from a submitted finding.
MAIN_LINE, PEER_LINE = 10, 11


def material(name, revision, raw):
    return Source(name, revision, sha256(raw).hexdigest())


def trusted_identity(name="同一页"):
    return Snapshot(native.PROJECT, {"页-1": name}, {"N": "测量回路"}, (
        Component((), PRIMARY, "页-1", "A1", "public-envelope", {"1": Pin("N")}),
        Component((), NEIGHBOR, "页-1", "A2", "public-envelope", {"1": Pin("N")}),
    ))


def stable(history):
    return {r["native_id"]: r["persistent_id"] for r in history.bindings(history.head)}


def raw_original(revision, neighbor_x, *, sheet_label="仅合成的伴随页"):
    board = native.pcb().replace('"x": 4, "y": -5', '"x": 50, "y": 50')
    assert board != native.pcb()
    board += native.record("COMPONENT", "邻件源记录",
                           dict(x=neighbor_x, y=50, angle=0, layerId=1, attrs={"Unique ID": NEIGHBOR}))
    return native.setup(revision=revision, board_label=ARCHIVE_LABEL, board_text=board,
                        sheet_label=sheet_label, encoding="be")


class Capture:
    def __init__(self, revision, neighbor_x, *, previous=None, sheet_label="仅合成的伴随页"):
        self.revision = revision
        self.original = raw_original(revision, neighbor_x, sheet_label=sheet_label)
        self.observation, self.manifest, _, self.artifacts = self.original
        assert self.observation.status == "READ", self.observation.gaps
        self.primary = native.one(self.observation, "板对象")
        self.neighbor = native.one(self.observation, "邻件源记录")
        if previous is None:
            history = History.bootstrap(Revision(revision, 1, None, trusted_identity()))
        else:
            prior = previous.readback.expected
            history, report = previous.readback.history.advance(
                Revision(revision, prior.generation + 1, prior, trusted_identity()))
            assert report["recorded"], report
        self.ids = stable(history)
        if previous:
            assert self.ids == previous.ids
        placement = tuple(Placed(self.ids[p.source.native_id], p.pose) for p in self.observation.placements)
        metal = Layer("1", "copper", Interval(33_000, 35_000), material("独立铜厚", "lot", b"copper"))
        core = Layer("core", "dielectric", Interval(90_000, 110_000),
                     material("独立板材", "lot", b"laminate"), Interval(4000, 4200))
        stack = PhysicalStack((metal, core, replace(metal, layer_id="2")),
                              Mask(material("独立阻焊", "lot", b"mask"), False))
        physical = PhysicalReadback(history.head, material("原始合成捕获", revision, self.artifacts[1].raw),
                    None if previous is None else previous.readback.expected_physical_sha256, stack, placement, ())
        # The synthetic controller pins the exact produced capture before
        # crossing the software commit and receipt boundary.
        self.readback = NativeReadback(history, history.head, physical, physical.fingerprint())
        self.poses = {p.component_id: (p.pose.x_nm/1_000_000, p.pose.y_nm/1_000_000, p.pose.angle_mdeg//1000)
                      for p in placement}
        self.sizes = {uid: (.2, .2) for uid in self.poses}
        self.before = tuple((a.raw, a.sha256) for a in self.artifacts)

    @property
    def roots(self):
        return tuple(sorted("placement/" + uid for uid in self.ids.values()))

    def evaluate(self):
        return mechanical.check(LAYOUT, self.poses, self.sizes)

    def exact_original(self, row):
        # The fixture authority independently issues artifact/line access.
        # The locator, not the source-name string, returns original metadata.
        binding = next(e.binding for e in self.manifest.entries if e.binding.artifact_id == "board-key")
        approved = {self.primary: MAIN_LINE, self.neighbor: PEER_LINE}[row]
        surveyed = source_locator.locate(self.observation, row, manifest=self.manifest,
            grants={binding.artifact_id: original_index.OriginalGrant(binding, approved, approved, 1, 12_000)})
        loc = surveyed.location
        assert surveyed.gap is None and surveyed.content is None and loc.first_line == loc.last_line == approved
        return loc

    def fresh_line(self, expected):
        # A new trusted issuance for a known saved artifact, not authority
        # restored from a FindingScope or inferred from current file names.
        own = next(e.binding for e in self.manifest.entries if e.binding.artifact_id == "board-key")
        assert own == expected.binding and expected.first_line == expected.last_line
        assert expected.first_line in (MAIN_LINE, PEER_LINE)
        return original_index.OriginalGrant(own, expected.first_line, expected.last_line, 1, expected.length, False)

    def cite(self, saved, row, *, current_grant):
        return citation_recheck.recheck(saved, self.observation, row, manifest=self.manifest, current_grant=current_grant)


class Pipeline:
    def __init__(self, *, sheet_label="仅合成的伴随页"):
        self.scene = "独立合成检查现场"
        self.sheet_label = sheet_label
        self.captures = [Capture("native-r0", 55, sheet_label=sheet_label)]
        start = self.captures[0].readback.snapshot()
        self.log = events.EventLog(start)
        self.queue = VerificationQueue(start, self.scene, namespace="synthetic-Q61-C05")
        self.run = finding_sources.RunBinding("owner-pinned-history-run", self.queue)
        self.jobs = []

    @property
    def current(self):
        return self.captures[-1]

    def commit(self, revision, x):
        old = self.current
        new = Capture(revision, x, previous=old, sheet_label=self.sheet_label)
        seq = len(self.captures)
        event, delta = record_commit(self.log, old.readback, new.readback, kind="native_readback",
                    operation_id="synthetic-op:" + revision, cause_id="move measured neighbor",
                    sequence=seq, parent_event_id=self.log.events[-1].event_id if self.log.events else None)
        assert self.queue.committed(event) == delta
        assert self.queue.snapshot == new.readback.snapshot() == self.log.head("native")
        self.captures.append(new)
        return event, delta

    def claim(self, *, key=MAIN, extra=(), retry=False):
        q = self.queue
        binding = events.Binding(q.snapshot, *key, "real-local-clearance-v1",
                                 (*self.current.roots, *extra), q.generation)
        request = Request(binding, 1, 0, 0, "trusted test worker", "local synthesis", runtime_epoch=1)
        queued = q.request(request, retry=retry)
        job = q.claim()
        assert job is not None and job.job_id == queued.job_id and job.state == "RUNNING"
        self.jobs.append(job.job_id)
        return job

    def finish(self, job, *, rechecked=(), gap="", severity="blocking", code="edge-envelope-clearance"):
        output = self.current.evaluate()
        findings = tuple(Finding(code, tuple("placement/" + name for name in hit[1:3]),
                         "nominal", hit[0], severity, round((hit[3]-hit[4])*1_000_000), "nm")
                         for hit in output["issues"] if hit[0] == "clearance")
        assert bool(findings) == (output["status"] == "FAIL")
        # Trusted fixture retains this exact receipt independently of lookup;
        # the observed disposition is from the real mechanical checker.
        result = CheckResult(self.current.revision, *job.request.key, "COMPLETED", output["status"],
                             ("measured-envelope:" + self.current.revision,), findings, rechecked, gap,
                             input_hash=job.request.input_hash, output_hash=sha256(canonical(output).encode()).hexdigest())
        assert self.queue.finish(job.job_id, result) == "ACCEPTED"
        return result

    def page(self, **options):
        return finding_digest.page(self.queue,
            **(dict(snapshot=self.queue.snapshot, generation=self.queue.generation) | options))

    def issues(self):
        return tuple(i for i in self.page().items if i.category == "design_failure")

    def permit(self, job, receipt, row):
        # This caller is the controller of this public synthetic fixture. It
        # holds the actual emitted receipt and selects the exact producer-side
        # scope; outside this step, no global page is passed to locate().
        item, = [i for i in self.issues() if i.finding_id == receipt.findings[0].finding_id]
        origin, = [o for o in item.scope_origins if o.job_id == job.job_id]
        q, capture = self.queue, self.current
        query = finding_sources.FindingScope(Anchor.of(q.snapshot), q.generation, item.finding_id, origin,
                finding_sources.request_fingerprint(job.request), self.run.fingerprint,
                finding_sources.receipt_fingerprint(receipt))
        saved = capture.exact_original(row)
        mapping = finding_sources.Mapping(query, capture.observation.scope, row, saved.binding, capture.manifest)
        return dict(query=query, observation=capture.observation, mapping=mapping,
                    current_access=finding_sources.Access(query, mapping.fingerprint, self.run),
                    original_access=capture.fresh_line(saved)), saved

    def locate(self, permits, **options):
        return finding_sources.locate(self.queue, self.queue.snapshot, **(permits | options))

    def state(self):
        return (self.log.dumps(), self.queue.snapshot, self.queue.generation, self.queue.archive,
                self.queue.notifications, tuple(self.queue.get(jid) for jid in self.jobs))


class FindingHistoryFlowTests(TestCase):
    def assertLocatedOnly(self, shown, saved, *, forbidden=()):
        self.assertEqual(shown, finding_sources.Jump("LOCATED", "verified_original_line",
            finding_sources.Line(saved.binding.artifact_id, saved.first_line, saved.fragment_sha256)))
        self.assertIsNone(shown.content)
        result = canonical(asdict(shown))
        self.assertEqual(set(asdict(shown.location)), {"artifact_id", "line", "fragment_sha256"})
        for value in (ARCHIVE_LABEL, saved.binding.sha256, "offset", "ownership", "omitted", "severity_totals", *forbidden):
            self.assertNotIn(value, result)

    def assertUnavailable(self, value):
        self.assertEqual(value, SOURCE_UNAVAILABLE)
        self.assertEqual(json.loads(canonical(asdict(value))), dict(status="UNKNOWN", reason="source_unavailable",
                                                                    location=None, content=None))

    def assertUnchanged(self, flow, before):
        self.assertEqual(flow.state(), before)
        for capture in flow.captures:
            self.assertEqual(tuple((a.raw, a.sha256) for a in capture.artifacts), capture.before)

    def test_committed_fail_pass_fail_preserves_old_citation_but_not_old_finding_authority(self):
        flow = Pipeline()
        q, archived = flow.queue, flow.current
        initial = flow.claim()
        failed = flow.finish(initial)
        first, = flow.issues()
        self.assertEqual((failed.verdict, first.state, first.origin.revision), ("FAIL", "open", archived.revision))
        self.assertEqual(first.origin.job_id, initial.job_id)
        issue = first.finding_id
        old, saved_old = flow.permit(initial, failed, archived.primary)
        before = flow.state()
        self.assertLocatedOnly(flow.locate(old), saved_old, forbidden=(initial.job_id, failed.evidence[0]))
        self.assertUnchanged(flow, before)

        _, changed = flow.commit("native-r1", 100)
        neighbor_root = "placement/" + flow.current.ids[NEIGHBOR]
        main_root = "placement/" + flow.current.ids[PRIMARY]
        self.assertIn(neighbor_root, changed.changed_ids)
        self.assertNotIn(main_root, changed.changed_ids)
        self.assertEqual((q.generation, flow.issues()[0].state), (2, "pending_recheck"))
        self.assertUnavailable(flow.locate(old))
        partial = flow.claim()
        incompletely_rechecked = flow.finish(partial, rechecked=(issue,), gap="合成覆盖未证明齐全")
        assessment = assess_evidence(incompletely_rechecked, revision="native-r1",
                                     key=MAIN, input_hash=partial.request.input_hash)
        self.assertEqual((incompletely_rechecked.verdict, assessment.effective_verdict), ("PASS", "UNKNOWN"))
        self.assertEqual(flow.issues()[0].state, "pending_recheck")
        verified = flow.claim(retry=True)
        passed = flow.finish(verified, rechecked=(issue,))
        self.assertEqual((passed.verdict, q.get(verified.job_id).state), ("PASS", "DONE"))
        self.assertEqual(assess_evidence(passed, revision="native-r1", key=MAIN,
                                       input_hash=verified.request.input_hash).effective_verdict, "PASS")
        self.assertEqual(flow.issues(), ())
        self.assertEqual(flow.page().state, "CURRENT")
        self.assertUnavailable(flow.locate(old))

        flow.commit("native-r2", 56)
        final = flow.claim()
        failed_again = flow.finish(final)
        reopened, = flow.issues()
        self.assertEqual((failed_again.verdict, reopened.finding_id, reopened.origin.job_id, q.generation),
                         ("FAIL", issue, final.job_id, 3))
        self.assertEqual([notice.event for notice in reopened.notices], ["open", "reopened"])
        self.assertEqual([notice.origin.job_id for notice in reopened.notices], [initial.job_id, final.job_id])
        self.assertEqual([notice.origin.sequence for notice in reopened.notices], [1, 4])
        self.assertNotEqual(failed.input_hash, failed_again.input_hash)
        fresh, saved_now = flow.permit(final, failed_again, flow.current.primary)
        self.assertEqual((saved_now.first_line, saved_now.offset, saved_now.length, saved_now.fragment_sha256),
                         (saved_old.first_line, saved_old.offset, saved_old.length, saved_old.fragment_sha256))
        self.assertNotEqual(saved_now.binding, saved_old.binding)
        self.assertNotEqual(saved_now.binding.sha256, saved_old.binding.sha256)

        before = flow.state()
        # Authorization for a fresh read of the immutable historical source
        # remains useful, but is not a current problem-source permission.
        independently_held_archive = Capture(archived.revision, 55, sheet_label=flow.sheet_label)
        history_grant = independently_held_archive.fresh_line(saved_old)
        self.assertIsNot(independently_held_archive.observation, archived.observation)
        self.assertIsNot(history_grant, old["original_access"])
        self.assertEqual(independently_held_archive.cite(saved_old, independently_held_archive.primary,
                         current_grant=history_grant), CITATION_VERIFIED)
        self.assertEqual(flow.current.cite(saved_old, flow.current.primary, current_grant=fresh["original_access"]),
                         CITATION_UNAVAILABLE)
        self.assertEqual(flow.current.cite(saved_now, flow.current.primary, current_grant=fresh["original_access"]),
                         CITATION_VERIFIED)
        self.assertEqual(flow.page(snapshot=archived.readback.snapshot(), generation=1).state, "UNKNOWN")
        self.assertEqual(q.get(initial.job_id).state, "DONE")  # retained past receipt, not current entitlement
        self.assertUnavailable(flow.locate(old))
        self.assertUnavailable(flow.locate(fresh, current_access=old["current_access"]))
        self.assertUnavailable(flow.locate(fresh, mapping=old["mapping"]))
        self.assertUnavailable(flow.locate(fresh, original_access=history_grant))
        self.assertLocatedOnly(flow.locate(fresh), saved_now, forbidden=(initial.job_id, final.job_id))
        self.assertUnchanged(flow, before)

    def test_same_version_generation_turnover_cannot_reuse_the_previous_problem_ticket(self):
        flow = Pipeline()
        q, capture = flow.queue, flow.current
        first = flow.claim()
        failure = flow.finish(first)
        old, saved = flow.permit(first, failure, capture.primary)
        self.assertLocatedOnly(flow.locate(old), saved)
        q.refresh_generation(2, scene_ref="independently switched scene")
        self.assertEqual(flow.issues()[0].state, "pending_recheck")
        self.assertUnavailable(flow.locate(old))
        again = flow.claim()
        next_failure = flow.finish(again)
        newest, now = flow.permit(again, next_failure, capture.primary)
        self.assertEqual(saved, now)
        self.assertEqual(old["query"].finding_id, newest["query"].finding_id)
        self.assertEqual(old["query"].snapshot, newest["query"].snapshot)
        self.assertNotEqual(old["query"].generation, newest["query"].generation)
        self.assertNotEqual(old["query"].origin.job_id, newest["query"].origin.job_id)
        self.assertEqual(old["query"].request_sha256, newest["query"].request_sha256)
        before = flow.state()
        self.assertEqual(capture.cite(saved, capture.primary, current_grant=capture.fresh_line(saved)), CITATION_VERIFIED)
        self.assertUnavailable(flow.locate(old, original_access=capture.fresh_line(saved)))
        self.assertUnavailable(flow.locate(newest, current_access=old["current_access"]))
        self.assertEqual(flow.page(generation=1).items, ())
        self.assertLocatedOnly(flow.locate(newest), now)
        self.assertUnchanged(flow, before)

    def test_same_revision_generation_and_receipt_content_still_need_the_current_origin(self):
        flow = Pipeline()
        capture = flow.current
        first = flow.claim()
        first_fail = flow.finish(first)
        old, saved = flow.permit(first, first_fail, capture.primary)
        self.assertLocatedOnly(flow.locate(old), saved)

        # A real re-observation (not a fabricated close/reopen) can admit
        # byte-equivalent receipt data. Neither dedup display identity nor
        # input/receipt hash is the current origin's job/receipt position.
        retry = flow.claim(retry=True)
        second_fail = flow.finish(retry)
        newest, same_line = flow.permit(retry, second_fail, capture.primary)
        self.assertEqual(first_fail, second_fail)
        self.assertEqual(saved, same_line)
        self.assertEqual(old["query"].finding_id, newest["query"].finding_id)
        self.assertEqual(old["query"].snapshot, newest["query"].snapshot)
        self.assertEqual(old["query"].generation, newest["query"].generation)
        self.assertEqual(old["query"].request_sha256, newest["query"].request_sha256)
        self.assertEqual(old["query"].receipt_sha256, newest["query"].receipt_sha256)
        self.assertNotEqual(old["query"].origin.job_id, newest["query"].origin.job_id)
        self.assertNotEqual(old["query"].origin.sequence, newest["query"].origin.sequence)

        before = flow.state()
        self.assertEqual(capture.cite(saved, capture.primary, current_grant=capture.fresh_line(saved)), CITATION_VERIFIED)
        self.assertUnavailable(flow.locate(old, original_access=capture.fresh_line(saved)))
        token_with_repacked_query = replace(old["current_access"], finding=newest["query"])
        self.assertUnavailable(flow.locate(newest, current_access=token_with_repacked_query))
        self.assertLocatedOnly(flow.locate(newest), same_line)
        self.assertUnchanged(flow, before)

    def test_same_finding_id_in_two_actual_scopes_needs_the_exact_scope_and_line_grant(self):
        flow = Pipeline()
        main = flow.claim()
        main_fail = flow.finish(main)
        peer = flow.claim(key=PEER, extra=("stackup",))
        peer_fail = flow.finish(peer, severity="important")
        current, = flow.issues()
        self.assertEqual(current.finding_id, main_fail.findings[0].finding_id)
        self.assertEqual(current.finding_id, peer_fail.findings[0].finding_id)
        self.assertEqual({o.job_id for o in current.scope_origins}, {main.job_id, peer.job_id})
        self.assertNotEqual(main.request.binding.roots, peer.request.binding.roots)
        p, p_line = flow.permit(main, main_fail, flow.current.primary)
        s, s_line = flow.permit(peer, peer_fail, flow.current.neighbor)
        self.assertNotEqual(p_line.first_line, s_line.first_line)
        self.assertNotEqual(p_line.fragment_sha256, s_line.fragment_sha256)
        before = flow.state()
        self.assertLocatedOnly(flow.locate(p), p_line)
        self.assertLocatedOnly(flow.locate(s), s_line)
        for not_allowed in (dict(current_access=s["current_access"]), dict(mapping=s["mapping"]),
                            dict(original_access=s["original_access"]), dict(original_access=None),
                            dict(current_access=None), dict(mapping=None), dict(include_bytes=True)):
            with self.subTest(denied=tuple(not_allowed)):
                self.assertUnavailable(flow.locate(p, **not_allowed))
        self.assertEqual(flow.current.cite(p_line, flow.current.primary, current_grant=None), CITATION_UNAVAILABLE)
        self.assertEqual(flow.current.cite(p_line, flow.current.primary, current_grant=p["original_access"]),
                         CITATION_VERIFIED)
        self.assertUnchanged(flow, before)

    def test_unrelated_changes_leave_scoped_location_and_denial_shape_invariant(self):
        projections = []
        for level, label in (("blocking", "未授权侧甲:不存在于输出"), ("suggestion", "另一未授权侧:整件")):
            flow = Pipeline(sheet_label=label)
            visible = flow.claim()
            accepted = flow.finish(visible)
            permissions, saved = flow.permit(visible, accepted, flow.current.primary)
            first = flow.locate(permissions)
            hidden_job = flow.claim(key=(BASIS, "hidden:" + level), extra=("stackup",))
            hidden = flow.finish(hidden_job, severity=level, code="hidden rule:" + level)
            self.assertNotEqual(hidden.findings[0].finding_id, accepted.findings[0].finding_id)
            self.assertEqual(len(flow.issues()), 2)  # only the trusted producer sees both
            before = flow.state()
            shown = flow.locate(permissions)
            self.assertEqual(shown, first)
            self.assertLocatedOnly(shown, saved, forbidden=(label, hidden_job.job_id, hidden.findings[0].finding_id))
            denied = flow.locate(permissions, original_access=None)
            self.assertUnavailable(denied)
            self.assertUnchanged(flow, before)
            projections.append((canonical(asdict(shown)), canonical(asdict(denied))))
        self.assertEqual(*projections)
