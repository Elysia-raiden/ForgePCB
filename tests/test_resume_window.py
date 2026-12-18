"""Q55-C02：公开合成的实际 SQLite 恢复、事件重放和对象级待办。"""
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import event_delta as delta, events, finding_digest, recovery_brief as brief, resume_digest as digest, rules
from forgepcb import resume_window as bridge
from forgepcb.project import canonical, digest as data_hash
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, input_digest, review_text
from forgepcb.transactions import Journal, Workspace
from forgepcb.verification_queue import VerificationQueue, from_activation
from test_recovery_brief import journal_access, journal_current, journal_live, workspace_access, workspace_current
from test_resume_digest import finish, isolated, issue, request
from test_transaction_workspace import B, FIRST, LOGIC, SECOND, TASK, approve
from test_transactions import BASE, PLAN, TASK as LEGACY_TASK


class ResumeWindowTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def connect(self, key):
        conn = sqlite3.connect(self.home / key)
        self.addCleanup(conn.close)
        return conn

    def make_workspace(self, key, *, base=LOGIC, target=B, commit=True):
        # Independently prepared exact inputs and existing real approval
        # fixture; nothing from the bridge is used to issue a commit.
        task = TASK
        if base is not LOGIC or target is not B:
            text = review_text(TASK, base, target, operation_id="fork", requirement_id="D1",
                               rationale="synthetic independent review", whitelist=("title",))
            provenance = Source("synthetic-fork-review", "1", sha256(text.encode()).hexdigest())
            task = replace(TASK, sources=TASK.sources + ((provenance, text),))
        store = Workspace.create(self.connect(key), task, logical=base, native=FIRST)
        if commit:
            pin = store.recover()["pin"]
            proof = (approve(pin) if task is TASK else Approval(pin, input_digest(target), "fork", "D1",
                       "synthetic independent review", provenance, ("title",)))
            self.assertEqual(store.commit_logical(target, proof)["state"], "COMMITTED")
        return store

    def bind(self, cold, saved, *, start=None, ids=("title",), domain="logical",
             sections=("parents", "generation", "actions", "pending")):
        # Test control plane independently retains the approved exact Workspace
        # tail, real history checkpoint and the known snapshot before disconnect.
        log = events.EventLog.loads(saved["event_log"], expected=saved["checkpoint"])
        head = log.head(domain)
        if start is None:
            start = LOGIC.snapshot() if domain == "logical" else FIRST.snapshot()
        win = delta.Window(delta.Anchor.of(start), delta.Anchor.of(head))
        generation = saved["task"].generation
        scoped = digest.Access(delta.Access("synthetic-authorized-reader", 4, win, ids),
                               saved["checkpoint"], generation)
        auth = bridge.Access(workspace_access(cold, saved["pin"], sections=sections,
                                              domains=(domain,), operation_ids=()),
                             workspace_current(saved["pin"], generation=generation), scoped, win.since)
        queue, scope = isolated(scoped, head) if ids else (None, None)
        findings = (bridge.Findings(cold.origin, scope, data_hash("approved-public-manual-checks"))
                    if scope is not None else None)
        return win, replace(auth, findings=findings), queue

    @staticmethod
    def read(store, world, **kwargs):
        win, access, _ = world
        return bridge.read(store, win, **(dict(current_authorization=lambda: access) | kwargs))

    def files(self):
        return {p.relative_to(self.home): p.read_bytes() for p in self.home.rglob("*") if p.is_file()}

    def test_cold_reads_real_history_and_findings_once_per_request_without_mutation(self):
        hot = self.make_workspace("read.db")
        cold = Workspace(self.connect("read.db"), hot.origin)
        saved = hot.recover()
        world = self.bind(cold, saved)
        _, access, queue = world
        finish(queue, request(queue, "synthetic-title-check", ("title",)), "FAIL",
               items=(issue("title"),), trace="never-publish-source")
        original = self.files(), queue.notifications, queue.archive, tuple(queue._receipts.items())
        priors = []
        with (patch.object(brief, "read", wraps=brief.read) as observed,
              patch.object(digest, "read", wraps=digest.read) as resumed,
              patch.object(cold, "_append", side_effect=AssertionError("no events written")),
              patch.object(cold, "_publish", side_effect=AssertionError("no file write")),
              patch.object(cold, "reconcile", side_effect=AssertionError("no write settled")),
              patch.object(VerificationQueue, "request", side_effect=AssertionError("no dispatch")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("no reservation"))):
            first = self.read(cold, world, limit=1, retain_prior=priors.append)
            self.assertEqual(first, self.read(cold, world, limit=1))
            self.assertEqual(len(priors), 1)
            last = self.read(cold, world, limit=1, query=first.page.next_query,
                             prior=priors[0], retain_prior=priors.append)
            quiet = self.read(cold, world, known_view=last.page.complete_view, prior=priors[1])
        self.assertEqual((observed.call_count, resumed.call_count), (4, 4))
        self.assertIs(observed.call_args.args[0], cold)
        self.assertEqual(resumed.call_args.args[0].dumps(), saved["event_log"])
        self.assertEqual((first.state, first.pending_effect), ("READ", "NONE"))
        self.assertEqual(first.page.rows[0].category, "design_failure")
        self.assertEqual(first.page.omitted, 1)
        self.assertEqual((last.state, last.page.rows, last.page.omitted),
                         ("READ", (digest.Row("change", ("title",), "updated"),), 0))
        self.assertEqual((quiet.state, quiet.page.rows, quiet.page.omitted), ("NO_CHANGE", (), 0))
        self.assertEqual(original, (self.files(), queue.notifications, queue.archive, tuple(queue._receipts.items())))
        published = canonical(asdict(first))
        for hidden in (str(self.home), saved["pin"], saved["checkpoint"], cold.origin, "never-publish-source",
                       world[0].through.fingerprint, "operation_id", "fresh_approval_and_preflight", "drawing"):
            self.assertNotIn(hidden, published)

    def test_true_empty_history_is_not_a_missing_history_or_unverified_parent(self):
        hot = self.make_workspace("genesis.db", commit=False)
        cold = Workspace(self.connect("genesis.db"), hot.origin)
        saved = hot.recover()
        self.assertEqual(saved["events"], ())
        for ids in ((), ("title",)):
            with self.subTest(object_scope=ids):
                world = self.bind(cold, saved, ids=ids)
                result = self.read(cold, world)
                self.assertEqual((result.state, result.page.omitted, result.page.rows), ("NO_CHANGE", 0, ()))
        off_window = self.bind(cold, saved, ids=(), start=replace(LOGIC, title="forked same-revision root").snapshot())
        self.assertEqual(self.read(cold, off_window).state, "REBUILD")
        lost = Workspace(self.connect("missing.db"), hot.origin)
        no_history = self.read(lost, self.bind(lost, saved))
        self.assertEqual(no_history, bridge.Result("REBUILD", "rebuild_read_window"))
        no_session = self.read(None, self.bind(cold, saved))
        self.assertEqual(no_session, bridge.Result("UNAVAILABLE", "current_scope_unavailable"))

    def test_same_event_number_and_revision_cannot_substitute_another_parent_or_history(self):
        a = self.make_workspace("ours.db")
        other = self.make_workspace("same-revision.db", target=replace(B, title="different same-revision parent"))
        fork = self.make_workspace("same-head.db", base=replace(LOGIC, title="different before"), target=B)
        aa, oo, ff = (s.recover() for s in (a, other, fork))
        self.assertEqual({s["events"][-1].sequence for s in (aa, oo, ff)}, {1})
        self.assertEqual({s["events"][-1].after.revision for s in (aa, oo, ff)}, {B.snapshot().revision})
        self.assertNotEqual(aa["events"][-1].after.fingerprint, oo["events"][-1].after.fingerprint)
        self.assertEqual(aa["events"][-1].after.fingerprint, ff["events"][-1].after.fingerprint)
        self.assertNotEqual(aa["checkpoint"], ff["checkpoint"])
        w = self.bind(a, aa)
        known = self.read(a, w)
        self.assertEqual(known.state, "READ")
        for record in (oo, ff):
            other_world = self.bind(a, dict(record, pin=aa["pin"]))
            with patch.object(digest, "read", side_effect=AssertionError("no continuation of wrong ancestor/archive")):
                result = self.read(a, other_world)
            self.assertEqual((result.state, result.page), ("REBUILD", None))
        self.assertEqual(a.recover()["events"], aa["events"])

    def test_same_project_and_generation_across_tasks_do_not_transfer_prior_query(self):
        a = self.make_workspace("one-task.db", commit=False)
        other = self.make_workspace("other-task.db", commit=False)
        saved = a.recover()
        world = self.bind(a, saved)
        rival = self.bind(other, other.recover())
        self.assertEqual(world[1].changes, rival[1].changes)
        self.assertNotEqual(a.origin, other.origin)
        def add_two_findings(x):
            queue = x[2]
            for label in ("check-one", "check-two"):
                finish(queue, request(queue, label, ("title",)), "FAIL", items=(issue("title", rule=label),))

        for x in (world, rival):
            add_two_findings(x)
        priors = []
        first = self.read(a, world, limit=1, retain_prior=priors.append)
        twin = self.read(other, rival, limit=1)
        self.assertEqual(first.page.next_query, twin.page.next_query)
        prior, = priors
        reopened = Workspace(self.connect("one-task.db"), a.origin)
        cold = self.bind(reopened, saved)
        add_two_findings(cold)
        self.assertEqual(self.read(reopened, cold, limit=1, query=first.page.next_query, prior=prior).state, "READ")
        with patch.object(digest, "read", side_effect=AssertionError("no cross-task read")):
            refused = self.read(other, rival, limit=1, query=first.page.next_query, prior=prior)
        self.assertEqual(refused, bridge.Result("REBUILD", "query_not_current"))
        a.replace_task(replace(saved["task"], generation=saved["task"].generation+1), expected=saved["pin"])
        advanced = self.bind(a, a.recover())
        self.assertEqual(self.read(a, advanced, limit=1, query=first.page.next_query, prior=prior).reason,
                         "query_not_current")
        self.assertEqual(self.read(a, advanced).state, "NO_CHANGE")
        with patch.object(digest, "read", side_effect=AssertionError("no foreign task findings")):
            mixed = replace(rival[1], findings=world[1].findings)
            self.assertEqual(self.read(other, rival, current_authorization=lambda: mixed),
                             bridge.Result("UNAVAILABLE", "visible_projection_unverified", "NONE"))

    @staticmethod
    def queue_in(world, scene):
        win, access, initial = world
        queue = VerificationQueue(initial.snapshot, scene, generation=initial.generation)
        proof = replace(access.findings, scope=replace(access.findings.scope, queue=queue))
        return win, replace(access, findings=proof), queue

    def checked_rules(self, world, stamp="policy/v1", idle="unclaimed/v1"):
        win, access, q = world
        subject = rules.Subject("title", "document", (), (rules.Fragment("line", "main", "top", 1),), 1)
        view = rules.View(q.snapshot, "normal", (subject,))
        book = (
            rules.Rule("approved-checked", stamp, "approved source", rules.Selector(objects=("title",)),
                       ("normal",), q.snapshot.snapshot_kind, "width", "nm", rules.Interval(25, 65),
                       "basic-validator", "runtime/static"),
            rules.Rule("approved-unclaimed", idle, "approved source", rules.Selector(objects=("title",)),
                       ("other scenario",), q.snapshot.snapshot_kind, "width", "nm", rules.Interval(25, 65),
                       "never-claimed-validator", "runtime/static"),
        )
        plan = rules.precheck(view, book)
        active = [item for item in plan["activations"] if item["applicability"] == "APPLICABLE"]
        self.assertEqual(len(active), 1)
        request = from_activation(q.snapshot, q.generation, plan, active[0],
                                  owner="real queue owner", priority=1, budget_micros=3, estimate_micros=0)
        accepted = finish(q, q.request(request), "FAIL", items=(issue("title"),))
        self.assertEqual(accepted.input_hash, active[0]["input_hash"])
        self.assertIn("receipt_fail", {row["reason"] for row in rules.stage_full(
            view, book, receipts=(accepted,))["gaps"]})
        proof = replace(access.findings, catalog_sha256=plan["catalog_hash"])
        return (win, replace(access, findings=proof), q), active[0]["input_hash"]

    def get_two(self, workspace, world):
        record = []
        first = self.read(workspace, world, limit=1, retain_prior=record.append)
        self.assertEqual((first.state, first.page.omitted), ("READ", 1))
        self.assertEqual(len(record), 1)
        last = self.read(workspace, world, limit=1, query=first.page.next_query, prior=record[0],
                         retain_prior=record.append)
        self.assertEqual((last.state, last.page.omitted), ("READ", 0))
        self.assertEqual(len(record), 2)
        return first, last, record

    def assert_refuses(self, workspace, world, first, last, private):
        with patch.object(digest, "read", side_effect=AssertionError("invalid prior must not project")):
            for call in (dict(query=first.page.next_query), dict(known_view=last.page.complete_view)):
                ptr = private[0] if "query" in call else private[1]
                retained = []
                result = self.read(workspace, world, limit=1, prior=ptr, retain_prior=retained.append, **call)
                self.assertEqual(result, bridge.Result("REBUILD", "query_not_current"))
                self.assertEqual(retained, [])
                self.assertEqual(set(asdict(result)), {"state", "reason", "pending_effect", "page"})

    def test_real_same_origin_forks_differ_only_in_task_rules_and_do_not_share_private_cursor(self):
        (self.home / "main").mkdir()
        (self.home / "sibling").mkdir()
        main = self.make_workspace("main/work.db")
        main_before = main.recover()
        db = self.connect("sibling/work.db")
        main._db.backup(db)
        shutil.copyfile(main.copy_path("base"), self.home / "sibling" / main.copy_path("base").name)
        alternate = Workspace(db, main.origin)
        alt_before = alternate.recover(expected=main_before["pin"])
        a_task = replace(main_before["task"], generation=main_before["task"].generation + 1)
        b_task = replace(a_task, rules=a_task.rules[:-1])
        self.assertEqual(main.replace_task(a_task, expected=main_before["pin"])["state"], "REBOUND")
        self.assertEqual(alternate.replace_task(b_task, expected=alt_before["pin"])["state"], "REBOUND")
        left, right = main.recover(), alternate.recover()
        self.assertEqual((left["task"], right["task"]), (a_task, b_task))
        self.assertEqual(left["checkpoint"], right["checkpoint"])
        self.assertNotEqual(left["pin"], right["pin"])
        lhs, lhs_input = self.checked_rules(self.bind(main, left))
        rhs, rhs_input = self.checked_rules(self.bind(alternate, right))
        self.assertEqual(lhs_input, rhs_input)
        self.assertEqual(lhs[1].changes, rhs[1].changes)
        self.assertEqual(lhs[1].findings.catalog_sha256, rhs[1].findings.catalog_sha256)
        baseline, last, private = self.get_two(main, lhs)
        twin, tail, other = self.get_two(alternate, rhs)
        self.assertEqual((baseline, last), (twin, tail))
        self.assertNotEqual(private[0].task_sha256, other[0].task_sha256)
        self.assertNotEqual(private[0].workspace_pin, other[0].workspace_pin)
        self.assertEqual(private[0].rule_stream_sha256, other[0].rule_stream_sha256)
        untouched = self.files(), lhs[2].notifications, rhs[2].notifications
        self.assert_refuses(alternate, rhs, baseline, last, private)
        self.assertEqual(untouched, (self.files(), lhs[2].notifications, rhs[2].notifications))

    def test_equal_current_rule_input_and_public_page_do_not_transfer_between_actual_queue_scenes(self):
        hot = self.make_workspace("scene.db")
        saved = hot.recover()
        a_ref, b_ref = "verified-runtime-A", "verified-runtime-B"
        a, aa = self.checked_rules(self.queue_in(self.bind(hot, saved), a_ref))
        b, bb = self.checked_rules(self.queue_in(self.bind(hot, saved), b_ref))
        self.assertEqual(aa, bb)
        self.assertEqual(a[1].changes, b[1].changes)
        self.assertEqual(a[1].findings.catalog_sha256, b[1].findings.catalog_sha256)
        baseline, tail, prior = self.get_two(hot, a)
        same_public, same_tail, other = self.get_two(hot, b)
        self.assertEqual((baseline, tail), (same_public, same_tail))
        self.assertEqual(prior[0].workspace_pin, other[0].workspace_pin)
        self.assertEqual(prior[0].task_sha256, other[0].task_sha256)
        self.assertNotEqual(prior[0].rule_stream_sha256, other[0].rule_stream_sha256)
        self.assert_refuses(hot, b, baseline, tail, prior)
        self.assert_refuses(hot, a, same_public, same_tail, other)
        cold = Workspace(self.connect("scene.db"), hot.origin)
        original, _ = self.checked_rules(self.queue_in(self.bind(cold, saved), a_ref))
        self.assertEqual(self.read(cold, original, query=baseline.page.next_query, limit=1, prior=prior[0]), tail)
        self.assertEqual(self.read(cold, original, known_view=tail.page.complete_view, prior=prior[1]).state,
                         "NO_CHANGE")
        for hidden in (a_ref, b_ref, prior[0].rule_stream_sha256, other[0].rule_stream_sha256):
            self.assertNotIn(hidden, canonical(asdict(baseline)))

    def test_live_queue_scene_aba_in_new_generations_cannot_revive_earlier_private_read(self):
        hot = self.make_workspace("scene-aba.db")
        restored = hot.recover()
        original, _ = self.checked_rules(self.queue_in(self.bind(hot, restored), "verified-scene-A"))
        first, tail, retained = self.get_two(hot, original)
        live_queue = original[2]
        for expected_scene in ("verified-scene-B", "verified-scene-A"):
            next_generation = restored["task"].generation + 1
            self.assertEqual(hot.replace_task(replace(restored["task"], generation=next_generation),
                                              expected=restored["pin"])["state"], "REBOUND")
            live_queue.refresh_generation(next_generation, scene_ref=expected_scene)
            self.assertEqual(live_queue.generation, next_generation)
            restored = hot.recover()
            win, access, _ = self.bind(hot, restored)
            findings = replace(access.findings, scope=replace(access.findings.scope, queue=live_queue))
            now, _ = self.checked_rules((win, replace(access, findings=findings), live_queue))
            self.assertEqual(self.read(hot, now, limit=1), first)
            self.assert_refuses(hot, now, first, tail, retained)
        current, complete, fresh = self.get_two(hot, now)
        self.assertEqual((current, complete), (first, tail))
        self.assertNotEqual(retained[0].changes.generation, fresh[0].changes.generation)
        self.assertNotEqual(retained[0].rule_stream_sha256, fresh[0].rule_stream_sha256)

    def test_loss_of_scene_evidence_does_not_mint_or_reuse_private_continuation(self):
        hot = self.make_workspace("no-scene.db")
        saved = hot.recover()
        world, _ = self.checked_rules(self.queue_in(self.bind(hot, saved), "bound-scene"))
        first, tail, prior = self.get_two(hot, world)
        # Actual underlying queue, with its scene evidence made unavailable
        # at the read boundary; catalog, scope and rule receipts remain real.
        del world[2]._scene_ref
        withheld = []
        # R4 also requires current facts on an ordinary first read.
        self.assertEqual(self.read(hot, world, limit=1, retain_prior=withheld.append),
                         bridge.Result("REBUILD", "rebuild_read_window"))
        self.assertEqual(withheld, [])
        self.assert_refuses(hot, world, first, tail, prior)
        empty = self.bind(hot, saved, ids=())
        self.assertEqual(self.read(hot, empty, retain_prior=withheld.append).state, "NO_CHANGE")
        self.assertEqual(withheld, [])

    def test_final_authorization_read_cannot_hide_real_scene_switch_on_same_queue_instance(self):
        hot = self.make_workspace("final-scene.db")
        saved = hot.recover()
        world, _ = self.checked_rules(self.queue_in(self.bind(hot, saved), "before-scene"))
        first, _, prior = self.get_two(hot, world)
        access = world[1]
        calls, issued = [], []
        before = self.files()

        def current():
            calls.append(access)
            if len(calls) == 2:
                world[2].refresh_generation(access.changes.generation + 1, scene_ref="after-scene")
            return access

        result = self.read(hot, world, query=first.page.next_query, limit=1, prior=prior[0],
                           current_authorization=current, retain_prior=issued.append)
        self.assertEqual(len(calls), 2)
        self.assertEqual(world[2].generation, access.changes.generation + 1)
        self.assertEqual(result, bridge.Result("REBUILD", "query_not_current"))
        self.assertEqual(issued, [])
        self.assertEqual(self.files(), before)
        self.assertEqual(hot.recover()["pin"], saved["pin"])

    def test_final_authority_cannot_hide_same_scene_queue_receipt_replacement(self):
        for continuing in (False, True):
            with self.subTest(continuing=continuing):
                hot = self.make_workspace(f"late-receipt-{continuing}.db")
                saved = hot.recover()
                cold = Workspace(self.connect(f"late-receipt-{continuing}.db"), hot.origin)
                world, _ = self.checked_rules(self.bind(cold, saved))
                first, tail, private = self.get_two(cold, world)
                _, access, queue = world
                admitted, = finding_digest._capture(queue)[1]
                old_job, original = admitted
                calls, new = [], []

                def current():
                    calls.append(access)
                    if len(calls) == 2:
                        request = replace(old_job.request, runtime_epoch=19)
                        job = queue.request(request)
                        result = finish(queue, job, "FAIL", items=original.findings, trace="actual new receipt")
                        self.assertEqual((result.input_hash, queue.get(job.job_id).state),
                                         (original.input_hash, "DONE"))
                    return access

                opts = (dict(known_view=tail.page.complete_view, prior=private[1], retain_prior=new.append)
                        if continuing else {})
                out = self.read(cold, world, limit=1, current_authorization=current, **opts)
                self.assertEqual(out, bridge.Result("REBUILD", "query_not_current"))
                self.assertEqual((calls, new), ([access, access], []))
                self.assertEqual(hot.recover()["pin"], saved["pin"])
                self.assertEqual(self.read(cold, world, limit=1), first)

    def test_empty_authorized_window_still_checks_real_final_sqlite_tail(self):
        hot = self.make_workspace("empty-final.db", commit=False)
        cold = Workspace(self.connect("empty-final.db"), hot.origin)
        saved = hot.recover()
        world = self.bind(cold, saved, ids=())
        self.assertEqual(self.read(cold, world).state, "NO_CHANGE")
        calls, kept = [], []

        def current():
            calls.append(world[1])
            if len(calls) == 2:
                new = replace(saved["task"], generation=saved["task"].generation + 1)
                self.assertEqual(hot.replace_task(new, expected=saved["pin"])["state"], "REBOUND")
            return world[1]

        # No authorized findings: do not touch an isolated or global queue
        # to discover whether there might have been something to report.
        with patch.object(finding_digest, "_capture", side_effect=AssertionError("no authorized queue")):
            out = self.read(cold, world, current_authorization=current, retain_prior=kept.append)
        self.assertEqual(out, bridge.Result("REBUILD", "rebuild_read_window"))
        self.assertEqual((len(calls), kept), (2, []))
        refreshed = hot.recover()
        self.assertNotEqual(refreshed["pin"], saved["pin"])
        self.assertEqual(refreshed["checkpoint"], saved["checkpoint"])
        self.assertEqual(self.read(cold, self.bind(cold, refreshed, ids=())).state, "NO_CHANGE")

    def test_actual_queue_resign_during_final_workspace_recovery_is_rechecked(self):
        hot = self.make_workspace("read-fence.db")
        cold = Workspace(self.connect("read-fence.db"), hot.origin)
        saved = hot.recover()
        world, _ = self.checked_rules(self.bind(cold, saved))
        first, _, prior = self.get_two(cold, world)
        queue = world[2]
        (job, receipt), = finding_digest._capture(queue)[1]
        recovered = cold.recover
        auth_calls, observations, issued = [], [], []

        def authority():
            auth_calls.append(world[1])
            return world[1]

        def measured(*args, **kwargs):
            real = recovered(*args, **kwargs)
            observations.append(len(auth_calls))
            if len(auth_calls) == 2:
                retried = queue.request(job.request, retry=True)
                new = finish(queue, retried, "FAIL", items=receipt.findings, trace="late independent receipt")
                self.assertEqual(new.input_hash, receipt.input_hash)
                self.assertNotEqual(new.evidence, receipt.evidence)
            return real

        with patch.object(cold, "recover", measured):
            result = self.read(cold, world, query=first.page.next_query, limit=1, prior=prior[0],
                               current_authorization=authority, retain_prior=issued.append)
        self.assertEqual(observations, [1, 1, 2])
        self.assertEqual(result, bridge.Result("REBUILD", "query_not_current"))
        self.assertEqual(issued, [])
        self.assertEqual(hot.recover()["pin"], saved["pin"])
        self.assertEqual(self.read(cold, world, limit=1), first)

    def test_initial_unverified_projection_cannot_publish_pending_from_superseded_tail(self):
        hot = self.make_workspace("failed-projection.db")
        cold = Workspace(self.connect("failed-projection.db"), hot.origin)
        saved = hot.recover()
        world = self.bind(cold, saved)
        access = replace(world[1], findings=None)
        no_projection = (world[0], access, world[2])
        self.assertEqual(self.read(cold, no_projection),
                         bridge.Result("UNAVAILABLE", "visible_projection_unverified", "NONE"))
        calls = []

        def current():
            calls.append(access)
            if len(calls) == 2:
                next_task = replace(saved["task"], generation=saved["task"].generation+1)
                self.assertEqual(hot.replace_task(next_task, expected=saved["pin"])["state"], "REBOUND")
            return access

        self.assertEqual(self.read(cold, no_projection, current_authorization=current),
                         bridge.Result("REBUILD", "rebuild_read_window"))

    def test_parent_readback_drift_during_last_authority_is_not_masked_by_same_tail(self):
        hot = self.make_workspace("last-parent.db")
        saved = hot.recover()
        world, _ = self.checked_rules(self.bind(hot, saved))
        self.assertEqual(self.read(hot, world, limit=1).state, "READ")
        source = hot.copy_path("base")
        before = source.read_bytes()
        calls = []

        def current():
            calls.append(world[1])
            if len(calls) == 2:
                source.write_bytes(before + b" ")
            return world[1]

        out = self.read(hot, world, limit=1, current_authorization=current)
        self.assertEqual(len(calls), 2)
        self.assertEqual(out, bridge.Result("REBUILD", "rebuild_read_window"))
        verified = hot.recover(expected=saved["pin"])
        self.assertEqual(verified["pin"], saved["pin"])
        self.assertIn("parent_drift", verified["blockers"])
        self.assertEqual(source.read_bytes(), before + b" ")

    def test_same_durable_tail_real_compiled_rule_version_or_independent_catalog_rotation(self):
        work = self.make_workspace("policy.db")
        saved = work.recover()
        original, old_hash = self.checked_rules(self.bind(work, saved))
        changed, new_hash = self.checked_rules(self.bind(work, saved), stamp="policy/v2")
        new_catalog_only, same_hash = self.checked_rules(self.bind(work, saved), idle="unclaimed/v2")
        cold = Workspace(self.connect("policy.db"), work.origin)
        reopened, restored_hash = self.checked_rules(self.bind(cold, saved))
        self.assertEqual((same_hash, restored_hash), (old_hash, old_hash))
        self.assertNotEqual(old_hash, new_hash)
        first, last, private = self.get_two(work, original)
        self.assertEqual(work.recover()["pin"], saved["pin"])
        self.assertEqual(self.read(cold, reopened, limit=1, query=first.page.next_query, prior=private[0]).state, "READ")
        self.assertEqual(self.read(cold, reopened, known_view=last.page.complete_view, prior=private[1]).state,
                         "NO_CHANGE")
        for world in (changed, new_catalog_only):
            self.assertEqual(self.read(work, world, limit=1), first)
            self.assert_refuses(work, world, first, last, private)
        # Even a stale claimed catalog stamp cannot prove a genuinely
        # different accepted rule input stream from the same restored task.
        stale = replace(changed[1].findings, catalog_sha256=original[1].findings.catalog_sha256)
        self.assert_refuses(work, (changed[0], replace(changed[1], findings=stale), changed[2]),
                            first, last, private)

    def test_private_receipt_binds_only_the_actual_original_page_and_is_not_reissued_on_missing_or_revoked_read(self):
        work = self.make_workspace("prior.db")
        world, _ = self.checked_rules(self.bind(work, work.recover()))
        first, last, private = self.get_two(work, world)
        empty = []
        weak = bridge.PriorRead(work.origin, world[1].changes)
        self.assert_refuses(work, world, first, last, (weak, weak))
        self.assert_refuses(work, world, first, last, tuple(reversed(private)))
        self.assert_refuses(work, world, first, last, tuple(replace(p, task_sha256="a" * 64) for p in private))
        no_catalog = replace(world[1], findings=replace(world[1].findings, catalog_sha256=None))
        self.assertEqual(self.read(work, (world[0], no_catalog, world[2]), limit=1, retain_prior=empty.append), first)
        self.assert_refuses(work, (world[0], no_catalog, world[2]), first, last, private)
        withdraw = iter((world[1], None))
        result = self.read(work, world, limit=1, current_authorization=lambda: next(withdraw),
                           retain_prior=empty.append)
        self.assertEqual(result, bridge.Result("UNAVAILABLE", "current_scope_unavailable"))
        self.assertEqual(empty, [])
        for seal in (work.origin, private[0].task_sha256, private[0].workspace_pin, private[0].rule_stream_sha256,
                     world[1].findings.catalog_sha256):
            self.assertNotIn(seal, canonical(asdict(first)))
        self.assertEqual(first.page.next_query, private[0].query)
        self.assertEqual(last.page.complete_view, private[1].known_view)

    def test_real_separate_writer_cannot_update_task_while_page_is_prepared(self):
        work = self.make_workspace("race.db")
        cold = Workspace(self.connect("race.db"), work.origin)
        saved = work.recover()
        world, _ = self.checked_rules(self.bind(cold, saved))
        actual = digest.read
        retained = []

        def advances_after_page(*args, **kwargs):
            page = actual(*args, **kwargs)
            self.assertEqual(page.status, "READ")
            advance = replace(saved["task"], generation=saved["task"].generation + 1)
            self.assertEqual(work.replace_task(advance, expected=saved["pin"])["state"], "REBOUND")
            return page

        with patch.object(digest, "read", advances_after_page):
            result = self.read(cold, world, limit=1, retain_prior=retained.append)
        self.assertEqual(result, bridge.Result("REBUILD", "rebuild_read_window"))
        self.assertEqual(retained, [])
        self.assertEqual(work.recover()["checkpoint"], saved["checkpoint"])

    def test_in_progress_native_write_and_committed_read_are_distinct_and_drift_does_not_retry(self):
        hot = self.make_workspace("pending.db")
        before_pending = hot.recover()
        pin = before_pending["pin"]
        restricted = ("parents", "generation", "actions")
        blind = self.read(hot, self.bind(hot, before_pending, sections=restricted))
        path_key = hot.write_native(SECOND, approve(pin, SECOND, "next"))["copy_id"]
        saved = hot.recover()
        self.assertEqual(len(saved["events"]), 1)
        cold = Workspace(self.connect("pending.db"), hot.origin)
        world = self.bind(cold, saved)
        before = self.files()
        with (patch.object(cold, "write_native", side_effect=AssertionError("no retry")),
              patch.object(cold, "reconcile", side_effect=AssertionError("no reconcile")),
              patch.object(cold, "_read", wraps=cold._read) as opened):
            result = self.read(cold, world)
        self.assertEqual((result.state, result.pending_effect), ("READ", "UNKNOWN"))
        self.assertEqual(result.page.rows, (digest.Row("change", ("title",), "updated"),))
        self.assertEqual({c.args for c in opened.call_args_list}, {("base",)})
        self.assertNotIn(path_key, repr(result))
        self.assertEqual(before, self.files())
        no_pending_permission = self.bind(cold, saved, sections=restricted)
        self.assertEqual(self.read(cold, no_pending_permission), blind)
        self.assertIsNone(blind.pending_effect)

        path = hot.copy_path("base")
        path.write_bytes(path.read_bytes() + b" ")
        drifted_files = self.files()
        with patch.object(digest, "read", side_effect=AssertionError("parent drift cannot read as current")):
            drift = self.read(cold, world)
        self.assertEqual(drift, bridge.Result("REBUILD", "rebuild_read_window", "UNKNOWN"))
        self.assertEqual(drifted_files, self.files())

    def test_withdrawal_wrong_scope_and_hidden_projection_never_return_effect_or_counts(self):
        store = self.make_workspace("protected.db")
        saved = store.recover()
        world = self.bind(store, saved)
        _, access, _ = world
        revoked = bridge.Result("UNAVAILABLE", "current_scope_unavailable")
        with patch.object(Workspace, "recover", side_effect=AssertionError("can't probe revoked store")):
            self.assertEqual(self.read(store, world, current_authorization=lambda: None), revoked)
            for wrong in (replace(access, known_parent=world[0].through),
                          replace(access, recovery=replace(access.recovery, domains=("native",))),
                          replace(access, recovery=replace(access.recovery, sections=("pending",))),
                          replace(access, recovery=replace(access.recovery, project_id="another-project"))):
                self.assertEqual(self.read(store, world, current_authorization=lambda: wrong), revoked)
        with patch.object(digest, "read", wraps=digest.read) as called:
            for current in (None, replace(access, changes=replace(access.changes, events=replace(
                    access.changes.events, object_ids=()))),
                            replace(access, recovery=replace(access.recovery, sections=("parents", "generation", "actions")))):
                lookup = iter((access, current))
                self.assertEqual(self.read(store, world, current_authorization=lambda: next(lookup)), revoked)
            self.assertEqual(called.call_count, 3)

        # A genuine unrestricted queue is not evidence of a complete scoped
        # findings projection. Numbers, rows, source or hidden errors are withheld.
        mixed = VerificationQueue(B.snapshot(), "whole-project", generation=access.changes.generation)
        check = request(mixed, "hidden-check", ("drawing",))
        finish(mixed, check, "UNKNOWN", error=True)
        bad_scope = bridge.Findings(store.origin, digest.FindingScope(
            access.changes, mixed, delta.Anchor.of(mixed.snapshot)))
        report = self.read(store, world, current_authorization=lambda: replace(access, findings=bad_scope))
        self.assertEqual(report, bridge.Result("UNAVAILABLE", "visible_projection_unverified", "NONE"))
        self.assertIsNone(report.page)

    def test_legacy_journal_does_not_supply_missing_change_chain_even_with_real_pending(self):
        hot = Journal.create(self.connect("legacy.db"), BASE, "scene:fixture", LEGACY_TASK)
        hot.acquire(PLAN, journal_live())
        cold = Journal(self.connect("legacy.db"))
        head = delta.Anchor.of(BASE)
        win = delta.Window(head, head)
        access = bridge.Access(journal_access(cold, operation_ids=()), journal_current(),
                               digest.Access(delta.Access("synthetic reader", 1, win, ()),
                                             events.EventLog(BASE).checkpoint, LEGACY_TASK.generation), head)
        frozen = self.files()
        with (patch.object(brief, "read", wraps=brief.read) as actual,
              patch.object(digest, "read", side_effect=AssertionError("unsupported EventLog bridge")),
              patch.object(cold, "acquire", side_effect=AssertionError("no reissue"))):
            result = bridge.read(cold, win, current_authorization=lambda: access)
        actual.assert_called_once()
        self.assertEqual(result, bridge.Result("REBUILD", "rebuild_read_window", "UNKNOWN"))
        self.assertNotIn(PLAN.operation_id, repr(result))
        self.assertEqual(frozen, self.files())


if __name__ == "__main__":
    unittest.main()
