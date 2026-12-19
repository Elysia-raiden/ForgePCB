"""Z04/Z07: one live controller contracts the rights between real read pages.

event_delta's exact cursor, checkpoint and completion anchor are internal
control-plane evidence. The recipient sees resume_digest's scoped projection,
not the persisted old authorization or the controller's raw pagination.
"""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import unittest

from forgepcb import event_delta as delta, events, finding_digest, resume_digest as resume
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult, Finding, Usage
from forgepcb.verification_queue import Request, VerificationQueue


PROJECT = "公开合成授权工程"
READER = "会话甲"
A, B, NEED = "端点-01", "接触点-1", "必需证据"
NARROW, WIDE = (A, NEED), (A, B, NEED)
H = "禁止展示的域内对象"
SECRET = "/synthetic/restricted/位姿与来源.epcb2"
CHECK_B = "内部邻项检查"
GAP = resume.Row("coverage_gap", tuple(sorted(NARROW)), "needs_review")
A_UP = resume.Row("change", (A,), "updated")
EVIDENCE_LOSS = resume.Row("change", (NEED,), "deleted")
NARROW_CHANGES = (A_UP, EVIDENCE_LOSS, A_UP)
NO_AUTH_DELTA = delta.Page("BLOCKED", "access_revoked_or_missing")
WRONG_CURSOR = delta.Page("STALE", "cursor_binding_mismatch")
NO_AUTH_PUBLIC = resume.Page("UNAVAILABLE", "not_authorized")
REOPEN = resume.Page("REOPEN", "query_not_current")
NO_SCOPE = resume.Page("UNAVAILABLE", "scoped_finding_evidence_required")


def snapshot(project, revision, domain, values):
    return events.Snapshot(project, revision, domain,
                           tuple(events.Fact(key, ref, ()) for key, ref in values.items()))


def append(log, after, label, *, skip=False):
    history = log.events
    event = events.EngineeringEvent(label, "controller-only-op:" + label, len(history) + (2 if skip else 1),
                                    "controller-only-cause:" + label, log.head(after.snapshot_kind), after,
                                    history[-1].event_id if history else None)
    log.append(event)
    return event


@dataclass(frozen=True, repr=False)
class Issued:
    access: resume.Access
    scope: resume.FindingScope
    job_ids: tuple[str, ...]

    @property
    def window(self):
        return self.access.events.window

    def state(self):
        q = self.scope.queue
        return (q.snapshot, q.generation, q.archive, q.notifications, q.candidate(),
                tuple(q.get(job_id) for job_id in self.job_ids))


class World:
    def __init__(self, *, noise=False, project=PROJECT):
        self.project, self.noise = project, noise
        self.start = snapshot(project, "r0", "logical", {A: "before", B: "accepted", NEED: "present",
                                                         H: SECRET + ":before"})
        self.native_start = snapshot(project, "r0", "native", {A: "native-read-before", H: SECRET + ":native"})
        commissioned = events.EventLog(self.start, self.native_start)
        if noise:
            append(commissioned, snapshot(project, "hidden-only-revision", "logical",
                              {A: "before", B: "accepted", NEED: "present", H: SECRET + ":hidden-only"}),
                   "private-hidden-only-event")
        append(commissioned, snapshot(project, "r1", "logical",
                                      {A: "touched", B: "accepted", NEED: "present", H: SECRET + ":r1"}),
               "visible-checkpoint-1")
        self.native_end = snapshot(project, "r1", "native", {A: "different-native-value",
                                   H: SECRET + (":changed" if noise else ":native")})
        append(commissioned, self.native_end, "native-actual-observation")
        append(commissioned, snapshot(project, "r2", "logical",
                                      {A: "touched", B: "observed-violation", H: SECRET + ":r2"}),
               "visible-checkpoint-2")
        tail = {A: "accepted-new-anchor", B: "observed-violation",
                H: SECRET + (":alternate-final" if noise else ":final")}
        if noise:
            tail["another-hidden-object"] = SECRET + ":different-count"
        self.end = snapshot(project, "r3", "logical", tail)
        append(commissioned, self.end, "visible-checkpoint-3")
        # Controller independently retains the commissioned chain pin before
        # the separate query input is read or reconstructed.
        self.archive = commissioned.dumps()
        self.pin = sha256(self.archive.encode("utf-8")).hexdigest()
        assert commissioned.checkpoint == self.pin
        self.log = events.EventLog.loads(self.archive, expected=self.pin)
        self.window = delta.Window(delta.Anchor.of(self.start), delta.Anchor.of(self.end))
        self.native_window = delta.Window(delta.Anchor.of(self.native_start), delta.Anchor.of(self.native_end))
        self.start_state = self.state()

    def issue(self, ids, *, epoch, reader=READER, task=7, native=False, scope_state="normal"):
        """Synthetic trusted authority, independently held before the query.

        Build the object partition from the owner's known current facts, not
        by calling finding_digest or filtering its global page. Queue objects
        are authentic, and later compared by the production projection.
        """
        win = self.native_window if native else self.window
        access = resume.Access(delta.Access(reader, epoch, win, ids), self.pin, task)
        if native:
            known = {A: "different-native-value"}
        else:
            known = {A: "accepted-new-anchor", B: "observed-violation",
                     H: SECRET + (":alternate-final" if self.noise else ":final")}
            if self.noise:
                known["another-hidden-object"] = SECRET + ":different-count"
        capture = snapshot(self.project, win.through.revision, win.through.domain,
                           {key: known[key] for key in ids if key in known})
        q = VerificationQueue(capture, "separately authorized scoped queue", generation=task)
        jobs = []

        def request(check, roots):
            binding = events.Binding(capture, check, "internal-check-scope:" + check, "1", roots, task)
            result = q.request(Request(binding, 1, 0, 0, "current synthetic operator", "review"))
            jobs.append(result.job_id)
            return result

        if not native and NEED in ids and A in ids:
            # A real committed deletion removed a still-required input. The
            # waiting job follows from missing fact closure, not self-report
            # fields or an assumed empty inventory.
            waiting = request("required-witness", (A, NEED))
            assert (waiting.state, waiting.reason) == ("WAITING", "waiting_for_inputs")
            assert waiting.request.binding.dependency_digest is None
        if not native and B in ids:
            job = request(CHECK_B, (B,))
            assert q.claim().job_id == job.job_id
            assert capture.index()[B].value_ref == "observed-violation"
            issue = Finding("outside-new-range", (B,), "run", "known-observation",
                            "suggestion" if self.noise else "blocking",
                            expected_ref=SECRET, observed=SECRET + ":do-not-read")
            actual = CheckResult(capture.revision, *job.request.key, "COMPLETED", "FAIL",
                                 (SECRET + ":withheld-evidence",), (issue,),
                                 input_hash=job.request.input_hash, usage=Usage(cost_micros=0, calls=1))
            assert q.finish(job.job_id, actual) == "ACCEPTED"
        if scope_state == "extra-unrelated-job":
            hidden = request("hidden-job" + SECRET, (H,))
            assert q.claim().job_id == hidden.job_id
            if self.noise:
                row = CheckResult(capture.revision, *hidden.request.key, "ERROR", "UNKNOWN",
                                  gap=SECRET, input_hash=hidden.request.input_hash)
            else:
                finding = Finding("hidden-failed-check", (H,), "run", "restricted", "blocking")
                row = CheckResult(capture.revision, *hidden.request.key, "COMPLETED", "FAIL", (SECRET,), (finding,),
                                  input_hash=hidden.request.input_hash)
            assert q.finish(hidden.job_id, row) == "ACCEPTED"
        return Issued(access, resume.FindingScope(access, q, delta.Anchor.of(capture)), tuple(jobs))

    def internal(self, grant, *, cursor=None, limit=1, **overrides):
        return delta.read(self.log, grant.window,
                          **(dict(current_access=grant.access.events, trusted_checkpoint=self.pin,
                                  limit=limit, cursor=cursor) | overrides))

    def recipient(self, grant, *, query=None, original=None, limit=1, **overrides):
        return resume.read(self.log, grant.window,
                           **(dict(current=grant.access, finding_scope=grant.scope,
                                   limit=limit, query=query, prior_access=original) | overrides))

    def state(self):
        return self.log.dumps(), self.log.checkpoint, self.log.events, self.log.head("logical"), self.log.head("native")


def pages(reader, first, *, next_of, bound=8):
    shown = [first]
    for _ in range(bound):
        after = next_of(shown[-1])
        if after is None:
            return tuple(shown)
        shown.append(reader(after))
    raise AssertionError("pagination did not terminate")


class PermissionContractionFlowTests(unittest.TestCase):
    def assertOpaqueDenial(self, shown, expected):
        self.assertEqual(shown, expected)
        fields = asdict(shown)
        if isinstance(shown, delta.Page):
            self.assertEqual((fields["changes"], fields["next_cursor"], fields["complete_through"]),
                             ((), None, None))
        else:
            self.assertEqual((fields["rows"], fields["omitted"], fields["next_query"], fields["complete_view"]),
                             ((), None, None, None))
        for value in (SECRET, A, B, H, CHECK_B):
            self.assertNotIn(value, canonical(fields))

    def test_contract_midpage_then_issue_new_narrow_scope_without_splicing_old_view(self):
        world = World()
        wide = world.issue(WIDE, epoch=1)
        before_wide = wide.state()
        old_raw = world.internal(wide)
        old_public = world.recipient(wide)
        self.assertEqual((old_raw.status, old_raw.changes[0].object_id), ("READ", A))
        self.assertIsNotNone(old_raw.next_cursor)
        self.assertEqual(old_public.status, "READ")
        self.assertEqual(old_public.rows[0].category, "design_failure")
        self.assertEqual(old_public.rows[0].objects, (B,))
        self.assertIsNotNone(old_public.next_query)
        self.assertIsNone(old_public.complete_view)
        old_completed_view = world.recipient(wide, limit=64).complete_view
        self.assertIsNotNone(old_completed_view)
        self.assertEqual(world.pin, wide.access.checkpoint)  # only controller variables, never recipient data

        # Scope epoch advances while task generation remains the same.
        # The old page is no authority for the next request.
        narrow = world.issue(NARROW, epoch=2)
        before_narrow = narrow.state()
        self.assertEqual(wide.access.generation, narrow.access.generation)
        self.assertOpaqueDenial(world.internal(narrow, cursor=old_raw.next_cursor), WRONG_CURSOR)
        self.assertOpaqueDenial(world.recipient(narrow, query=old_public.next_query, original=wide.access), REOPEN)
        self.assertOpaqueDenial(world.internal(wide, cursor=old_raw.next_cursor, current_access=None), NO_AUTH_DELTA)
        self.assertOpaqueDenial(world.recipient(wide, query=old_public.next_query, original=wide.access,
                                               current=None), NO_AUTH_PUBLIC)
        self.assertOpaqueDenial(world.recipient(narrow, query=old_public.next_query), REOPEN)
        self.assertOpaqueDenial(world.recipient(narrow, known_view=old_completed_view, original=wide.access), REOPEN)
        self.assertOpaqueDenial(world.recipient(narrow, finding_scope=None), NO_SCOPE)
        self.assertOpaqueDenial(world.recipient(narrow, finding_scope=wide.scope), NO_SCOPE)
        self.assertOpaqueDenial(world.recipient(narrow,
            finding_scope=replace(wide.scope, access=narrow.access)), NO_SCOPE)

        raw = pages(lambda cursor: world.internal(narrow, cursor=cursor), world.internal(narrow),
                    next_of=lambda p: p.next_cursor)
        public = pages(lambda query: world.recipient(narrow, query=query, original=narrow.access),
                       world.recipient(narrow), next_of=lambda p: p.next_query)
        self.assertTrue(all(page.status == "READ" for page in (*raw, *public)))
        raw_rows = tuple((c.object_id, c.kind) for page in raw for c in page.changes)
        self.assertEqual(raw_rows, ((A, "updated"), (NEED, "deleted"), (A, "updated")))
        self.assertEqual(raw[-1].complete_through, narrow.window.through)
        self.assertNotEqual(old_raw.next_cursor, raw[0].next_cursor)
        self.assertEqual(tuple(row for page in public for row in page.rows), (GAP, *NARROW_CHANGES))
        self.assertEqual([page.omitted for page in public], [3, 2, 1, 0])
        self.assertEqual(public[-1].complete_view, public[0].next_query.view)
        self.assertNotEqual(old_public.next_query, public[0].next_query)
        self.assertNotIn(old_public.rows[0], tuple(row for page in public for row in page.rows))
        known = world.recipient(narrow, known_view=public[-1].complete_view, original=narrow.access)
        self.assertEqual(known, resume.Page("NO_CHANGE", "no_visible_change", omitted=0,
                                            complete_view=public[-1].complete_view))
        for show in public:
            text = canonical(asdict(show))
            for hidden in (B, H, SECRET, CHECK_B, world.pin, narrow.window.through.fingerprint,
                           raw[0].next_cursor.binding, raw[0].next_cursor.position,
                           "controller-only", "visible-checkpoint", "job_id"):
                self.assertNotIn(hidden, text)

        # Reauthorizing the original full objects does not revive the old
        # cursor or the controller's saved original access, even if the
        # recipient's newly opened visible page is identical to its old one.
        again = world.issue(WIDE, epoch=3)
        self.assertOpaqueDenial(world.internal(again, cursor=old_raw.next_cursor), WRONG_CURSOR)
        self.assertOpaqueDenial(world.recipient(again, query=old_public.next_query, original=wide.access), REOPEN)
        renewed = world.recipient(again)
        self.assertEqual(renewed, old_public)
        self.assertEqual(world.recipient(again, query=renewed.next_query, original=again.access).status, "READ")
        self.assertEqual(world.state(), world.start_state)
        self.assertEqual(wide.state(), before_wide)
        self.assertEqual(narrow.state(), before_narrow)

    def test_reader_object_domain_and_project_switch_require_new_pagination_authority(self):
        world = World()
        original = world.issue(NARROW, epoch=10, reader=READER)
        raw = world.internal(original)
        digest = world.recipient(original)
        foreign = World(project="另一个独立项目")
        for candidate, grant in (
                (world, world.issue(NARROW, epoch=10, reader="会话乙")),
                (world, world.issue((B,), epoch=10)),
                (world, world.issue((A,), epoch=10, native=True)),
                (foreign, foreign.issue(NARROW, epoch=10)),
                (world, world.issue(NARROW, epoch=11, task=8))):
            with self.subTest(domain=grant.window.through.domain, project=grant.window.through.project_id,
                              reader=grant.access.events.reader_id, target=grant.access.events.object_ids,
                              task=grant.access.generation):
                self.assertOpaqueDenial(candidate.internal(grant, cursor=raw.next_cursor), WRONG_CURSOR)
                self.assertOpaqueDenial(candidate.recipient(grant, query=digest.next_query, original=original.access),
                                        REOPEN)
                now_raw = candidate.internal(grant)
                now = candidate.recipient(grant)
                self.assertEqual((now_raw.status, now.status), ("READ", "READ"))
                self.assertTrue(all(c.object_id in grant.access.events.object_ids for c in now_raw.changes))
                self.assertTrue(all(set(row.objects) <= set(grant.access.events.object_ids) for row in now.rows))
                if grant.access.events.reader_id != READER:
                    # Recipient projections intentionally contain no identity
                    # or permission hash, even when they prove the same facts.
                    self.assertEqual(now, digest)
                if grant.window.through.domain == "native":
                    self.assertEqual((now.rows, now_raw.changes[0].event_id),
                                     ((A_UP,), "native-actual-observation"))
                    self.assertOpaqueDenial(candidate.internal(grant, current_access=original.access.events),
                                           delta.Page("BLOCKED", "access_window_mismatch"))
                if now.next_query is not None:
                    self.assertEqual(candidate.recipient(grant, query=now.next_query, original=grant.access).status,
                                     "READ")
        # An outer task generation is not a field in the raw event API.
        # If the issuer deliberately keeps the same independent event grant
        # active, only the public resume is invalidated by this change.
        task_only = world.issue(NARROW, epoch=10, task=8)
        self.assertEqual(task_only.access.events, original.access.events)
        self.assertEqual(world.internal(task_only, cursor=raw.next_cursor),
                         world.internal(original, cursor=raw.next_cursor))
        self.assertOpaqueDenial(world.recipient(task_only, query=digest.next_query, original=original.access), REOPEN)
        self.assertEqual((world.state(), foreign.state()), (world.start_state, foreign.start_state))

    def test_public_pages_are_byte_equal_when_hidden_events_receipts_and_full_pins_change(self):
        views = []
        internal = []
        history_stamps = []
        for noise in (False, True):
            world = World(noise=noise)
            wide = world.issue((*WIDE, H, *(("another-hidden-object",) if noise else ())), epoch=21,
                               scope_state="extra-unrelated-job")
            narrow = world.issue(NARROW, epoch=22)
            wide_before, narrow_before = wide.state(), narrow.state()
            wide_digest = finding_digest.page(wide.scope.queue, snapshot=wide.scope.queue.snapshot,
                                              generation=wide.access.generation)
            self.assertEqual(wide_digest.state, "CURRENT")
            self.assertTrue(any(i.origin.check[0].startswith("hidden-job") for i in wide_digest.items))
            first = world.recipient(wide)
            raw_first = world.internal(wide)
            old_raw = world.internal(narrow, cursor=raw_first.next_cursor)
            old_public = world.recipient(narrow, query=first.next_query, original=wide.access)
            self.assertOpaqueDenial(old_raw, WRONG_CURSOR)
            self.assertOpaqueDenial(old_public, REOPEN)
            real_pages = pages(lambda q: world.recipient(narrow, query=q, original=narrow.access),
                               world.recipient(narrow), next_of=lambda p: p.next_query)
            raw = world.internal(narrow)
            self.assertIsNotNone(raw.next_cursor)
            history_stamps.append((world.pin, narrow.window.through.fingerprint, len(world.log.events),
                                   wide_digest.severity_totals))
            internal.append((tuple((change.object_id, change.kind) for change in raw.changes),
                             raw.next_cursor.binding, raw.changes[0].parent_revision))
            view = canonical([asdict(p) for p in (*real_pages, old_public, old_raw)])
            for private in (H, B, SECRET, "hidden-job", "hidden-only", "another-hidden-object",
                            world.pin, narrow.window.through.fingerprint,
                            raw.next_cursor.binding, raw.next_cursor.position):
                self.assertNotIn(private, view)
            views.append(view)
            self.assertEqual((world.state(), wide.state(), narrow.state()),
                             (world.start_state, wide_before, narrow_before))
        self.assertNotEqual(history_stamps[0][0], history_stamps[1][0])
        self.assertNotEqual(history_stamps[0][1], history_stamps[1][1])
        self.assertNotEqual(history_stamps[0][2], history_stamps[1][2])
        self.assertNotEqual(history_stamps[0][3], history_stamps[1][3])
        self.assertEqual(internal[0][0], internal[1][0])
        # Even the raw parent revisions can change. Neither those nor the
        # checkpoint-bound cursor are ever appended to a recipient page.
        self.assertNotEqual(internal[0][1:], internal[1][1:])
        self.assertNotEqual(internal[0][2], internal[1][2])
        self.assertEqual(*views)

    def test_a_real_new_committed_head_also_needs_a_new_window_even_if_only_hidden_facts_change(self):
        world = World()
        old = world.issue(NARROW, epoch=1)
        old_raw, old_public = world.internal(old), world.recipient(old)
        tail = replace(world.end, revision="r4", facts=tuple(
            replace(f, value_ref=SECRET + ":changed-after-page") if f.object_id == H else f for f in world.end.facts))
        committed = append(world.log, tail, "new-hidden-commit")
        # The test controller, not a browser read, deliberately commits once.
        self.assertEqual(len(world.log.events), len(world.start_state[2])+1)
        self.assertEqual(world.log.events[-1], committed)
        self.assertOpaqueDenial(world.internal(old, cursor=old_raw.next_cursor),
                               delta.Page("STALE", "history_checkpoint_mismatch"))
        self.assertOpaqueDenial(world.recipient(old, query=old_public.next_query, original=old.access),
                               resume.Page("UNAVAILABLE", "history_unverified"))
        world.window = delta.Window(delta.Anchor.of(world.end), delta.Anchor.of(tail))
        world.pin = sha256(world.log.dumps().encode()).hexdigest()  # trusted committed archive's new pin
        new = world.issue(NARROW, epoch=2)
        before = world.state(), new.state()
        self.assertOpaqueDenial(world.internal(new, cursor=old_raw.next_cursor), WRONG_CURSOR)
        self.assertOpaqueDenial(world.recipient(new, query=old_public.next_query, original=old.access), REOPEN)
        self.assertEqual(world.internal(new), delta.Page("READ", "complete", complete_through=new.window.through))
        actual = world.recipient(new)
        self.assertEqual((actual.status, actual.rows, actual.omitted), ("READ", (GAP,), 0))
        self.assertEqual((world.state(), new.state()), before)

    def test_known_authorized_missing_input_and_broken_history_are_not_empty_pages(self):
        world = World()
        narrow = world.issue(NARROW, epoch=3)
        before = narrow.state()
        known = world.recipient(narrow)
        self.assertEqual((known.rows, known.omitted), ((GAP,), 3))
        first = world.internal(narrow)
        last = snapshot(world.project, "after-unreceived-sequence", "logical", {A: "future", B: "same"})
        with self.assertRaises(ValueError):
            append(world.log, last, "gapped-internal-event", skip=True)
        self.assertEqual(world.log.events, world.start_state[2])
        self.assertOpaqueDenial(world.internal(narrow, cursor=first.next_cursor),
                               delta.Page("BLOCKED", "history_not_replayable"))
        self.assertOpaqueDenial(world.recipient(narrow, query=known.next_query, original=narrow.access),
                               resume.Page("UNAVAILABLE", "history_unverified"))
        self.assertOpaqueDenial(world.recipient(narrow, finding_scope=None), NO_SCOPE)
        empty = resume.Access(delta.Access(READER, 4, narrow.window, ()), world.pin, narrow.access.generation)
        authorized_empty = resume.read(world.log, narrow.window, current=empty)
        self.assertEqual((authorized_empty.status, authorized_empty.omitted, authorized_empty.rows),
                         ("NO_CHANGE", 0, ()))  # actual absence of scope is not missing evidence for nonempty scope
        self.assertIsNotNone(authorized_empty.complete_view)
        recovered = events.EventLog.loads(world.archive, expected=world.pin)
        world.log = recovered
        self.assertEqual(world.state(), world.start_state)
        self.assertEqual(world.recipient(narrow), known)
        self.assertEqual(world.internal(narrow), first)
        self.assertEqual(narrow.state(), before)
