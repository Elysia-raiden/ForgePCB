"""Reopen a real synthetic placement Workspace. A paid execution is not an admission."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import placement_check, placement_history as history
from forgepcb.context_ledger import Ledger
from forgepcb.project import canonical
from forgepcb.rules import Interval, Selector
from forgepcb.transactions import Approval, Workspace, input_digest
import test_placement_watch as watched
from test_verification_service import BUDGET, POLICY, start


class HistoryTests(TestCase):
    def setUp(self):
        self.t = t = watched.PlacementWatchTests()
        self.addCleanup(t.doCleanups)
        t.setUp()
        self.rules = (t.spec,)
        self.service = t.service()
        self.records = []
        db = sqlite3.connect(t.root / "workspace.db")
        self.addCleanup(db.close)
        self.cold = Workspace(db, t.store.origin)
        self.ledger = Ledger(t.root / "ledger.db", BUDGET)

    def run_axis(self, job=None, recheck=None):
        service = self.service
        job = job or self.t.queued(service)
        status, result = service.run_placement(job, recheck=recheck)
        pin, generation = service.claim_boundary(job)
        self.records.append(dict(job_id=job, workspace_pin=pin, task_generation=generation,
                                 queue_generation=service.get(job).request.binding.generation,
                                 disposition=status, observed_pin=self.cold.recover()["pin"],
                                 recheck=recheck, result=asdict(result)))
        return job, result

    def change(self, fix=False):
        t = self.t
        if fix:
            approval = Approval(t.pin, input_digest(t.fixed), "fix", "D1", "restore pose",
                                t.fix_proof, (t.a,))
            t.store.write_native(t.fixed, approval)
            t.store.reconcile("fix")
        else:
            t.store.write_native(t.target, t.approval)
            t.store.reconcile("move")
        t.pin = t.store.recover()["pin"]
        t.board.data = t.fixed if fix else t.target
        t.board.load(x=0 if fix else 0.01)
        t.publish()
        self.service.sync()

    def pack(self, records=None):
        data = canonical(dict(format=history.FORMAT, records=self.records if records is None else records)).encode()
        return data, history.Authority(self.cold.origin, self.t.pin, self.ledger.audit()["checkpoint"],
                                       sha256(data).hexdigest())

    def read(self, data=None, authority=None, rules=None):
        if data is None:
            data, authority = self.pack()
        return history.read_history(self.cold, self.ledger, data, authority=authority,
                                    rules=rules or self.rules, policy=POLICY)

    def held(self, result):
        self.assertEqual(result["state"], "HOLD")
        for key in ("open_findings", "closed_findings", "archive"):
            self.assertIsNone(result[key])

    def test_warm_and_reopened_agree_after_plain_pass_and_explicit_recheck(self):
        self.run_axis()
        self.change()
        _, error = self.run_axis()
        fid = error.findings[0].finding_id
        self.change(fix=True)
        fixed, _ = self.run_axis()
        old = self.pack()
        before = self.ledger.audit()
        pending = self.read(*old)
        self.assertEqual(pending["state"], "VERIFIED_HISTORY")
        self.assertEqual([i["finding_id"] for i in pending["open_findings"]], [fid])
        self.assertEqual(pending["closed_findings"], ())
        self.assertFalse(pending["authorizes_dispatch"])
        self.assertFalse(pending["authorizes_engineering_release"])
        self.assertEqual(self.ledger.audit(), before)
        self.assertEqual(self.cold.recover()["pin"], self.t.pin)
        self.run_axis(self.service.retry(fixed).job_id, fid)
        self.held(self.read(*old))
        closed = self.read()
        self.assertEqual(closed["open_findings"], ())
        self.assertEqual([i["finding_id"] for i in closed["closed_findings"]], [fid])

    def test_late_fail_is_not_open_and_late_pass_cannot_close(self):
        self.change()
        measure = placement_check._measure

        def withdraw(*args):
            raw = measure(*args)
            self.t.watch.withdraw()
            return raw

        with patch.object(placement_check, "_measure", withdraw):
            self.run_axis()
        self.assertEqual(self.ledger.audit()["rows"][0]["state"], "RETURNED")
        result = self.read()
        self.assertEqual((result["open_findings"], len(result["archive"])), ((), 1))
        self.t.publish()
        self.service.sync()
        _, error = self.run_axis()
        fid = error.findings[0].finding_id
        self.change(fix=True)
        with patch.object(placement_check, "_measure", withdraw):
            self.run_axis(recheck=fid)
        late = self.read()
        self.assertEqual(len(late["archive"]), 2)
        self.assertEqual(late["open_findings"][0]["finding_id"], fid)
        self.assertEqual(late["closed_findings"], ())

    def test_independent_authority_and_actual_order_cannot_be_replaced_by_a_list(self):
        self.run_axis()
        self.change()
        self.run_axis()
        data, anchor = self.pack()
        self.held(self.read(data, None))
        self.held(self.read(data + b" ", anchor))
        self.held(self.read(data, replace(anchor, origin="0" * 64)))
        self.held(self.read(data, replace(anchor, workspace_pin=self.records[0]["workspace_pin"])))
        self.held(self.read(data, anchor, (replace(self.t.spec, interval=Interval(0, 500)),)))
        other = Selector(roles=("placement",), objects=(self.t.b,))
        self.held(self.read(data, anchor, (replace(self.t.spec, selector=other),)))
        for records in ([], self.records[1:], self.records[::-1], self.records * 2):
            self.held(self.read(*self.pack(records)))
        # parent_pin of a native commit is the in-flight tail, not the previous dispatch cut.
        armed = self.cold.recover()["versions"][-1]["parent_pin"]
        for field, value in (("workspace_pin", armed), ("observed_pin", armed),
                             ("task_generation", True), ("queue_generation", True), ("job_id", "0" * 64)):
            with self.subTest(field=field):
                records = deepcopy(self.records)
                records[0][field] = value
                self.held(self.read(*self.pack(records)))
        changed = json.loads(data)["records"]
        changed[1]["result"]["findings"][0]["margin"] = -1
        self.held(self.read(*self.pack(changed)))
        changed = deepcopy(self.records)
        changed[1]["disposition"] = "stale_binding"
        self.held(self.read(self.pack(changed)[0], anchor))

    def test_distinct_limits_keep_distinct_issues(self):
        self.rules += (replace(self.t.spec, rule_id="another", interval=Interval(0, 100)),)
        self.service = start(self.t.store, self.t.ledger, self.rules, saved_placement=self.t.watch)
        self.change()
        jobs = sorted(self.service.jobs, key=lambda item: item.request.key)
        ids = [self.run_axis(job.job_id)[1].findings[0].finding_id for job in jobs if job.state == "QUEUED"]
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual({r["finding_id"] for r in self.read()["open_findings"]}, set(ids))

    def test_last_read_drift_withholds_projection(self):
        self.run_axis()
        data, auth = self.pack()
        audit = self.ledger.audit
        moved = []

        def drift():
            result = audit()
            if not moved:
                self.t.store.write_native(self.t.target, self.t.approval)
                moved.append(True)
            return result

        with patch.object(self.ledger, "audit", drift):
            self.held(self.read(data, auth))
        self.assertTrue(moved)
        self.assertIn("readback_required", self.cold.recover()["blockers"])

    def test_no_write_intent_or_ledger_repair_on_read(self):
        self.run_axis()
        data, auth = self.pack()
        db = sqlite3.connect((self.t.root / "workspace.db").as_uri() + "?mode=ro", uri=True)
        self.addCleanup(db.close)
        self.cold = Workspace(db, self.t.store.origin)
        self.assertEqual(self.read(data, auth)["state"], "VERIFIED_HISTORY")

    def test_ambiguous_settlement_not_treated_as_a_missing_pass(self):
        job = self.t.queued(self.service)
        with patch.object(self.t.ledger, "_finish", side_effect=sqlite3.OperationalError("lost")):
            self.run_axis(job)
        self.assertEqual(self.ledger.audit()["rows"][0]["state"], "RESERVED")
        self.held(self.read())

    def test_prior_receipt_for_another_component_cannot_cover_this_one(self):
        self.run_axis()
        foreign = replace(self.t.spec, rule_id="foreign",
                          selector=Selector(roles=("placement",), objects=(self.t.b,)),
                          interval=Interval(1, 100))
        self.service = start(self.t.store, self.t.ledger, (foreign,))
        self.run_axis()
        self.held(self.read())
        self.held(self.read(*self.pack(self.records[:1])))

    def test_arrival_inside_a_writer_is_real_but_never_a_dispatch_or_acceptance(self):
        first, _ = self.run_axis()
        retry = self.service.retry(first)
        measure = placement_check._measure

        def move(*args):
            receipt = measure(*args)
            self.t.store.write_native(self.t.target, self.t.approval)
            return receipt

        with patch.object(placement_check, "_measure", move):
            self.run_axis(retry.job_id)
        late = self.records[-1]
        self.assertEqual(late["disposition"], "reconciliation_required")
        self.assertEqual(late["observed_pin"], self.cold.recover()["pin"])
        self.t.pin = late["observed_pin"]
        self.held(self.read())
        self.t.store.reconcile("move")
        self.t.pin = self.cold.recover()["pin"]
        self.t.board.data = self.t.target
        self.t.board.load(x=0.01)
        self.t.publish()
        self.service.sync()
        job, _ = self.run_axis()
        report = self.read()
        self.assertEqual(report["state"], "VERIFIED_HISTORY")
        self.assertEqual([r["job_id"] for r in report["archive"]], [retry.job_id])
        self.assertEqual([r["job_id"] for r in report["open_findings"]], [job])
        self.assertEqual(report["closed_findings"], ())
        for key, value in (("disposition", "ACCEPTED"), ("disposition", "stale_binding"),
                           ("workspace_pin", late["observed_pin"]), ("observed_pin", "0" * 64)):
            with self.subTest(key=key, value=value):
                altered = deepcopy(self.records)
                altered[1][key] = value
                self.held(self.read(*self.pack(altered)))
        # A later disposition cannot be followed by an earlier claim.
        altered = deepcopy(self.records)
        altered[0].update(observed_pin=late["observed_pin"], disposition=late["disposition"])
        self.held(self.read(*self.pack(altered)))
