"""Actual LogicalHost and owner-scoped observations through stdio, without a dispatcher."""
from copy import deepcopy
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary, check_plan, configuration_admission as admission
from forgepcb import configuration_compare as compare, logical_candidate_review as review, rules
from forgepcb.configuration_confirmation_readback import _position
from forgepcb.operation_receipt import ReceiptPermission, ReceiptSession
from forgepcb.confirmation_receipt_role_handoff import ApprovedAttempt
from forgepcb.project_host import LogicalHost, serve
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue
from test_a51_configuration_confirmation_readback import Fixture
from test_configuration_admission import independently_register, measured, source
from test_configuration_compare import authority, inputs, limits


KEYS = ("draft-a", "draft-b")
OP = "candidate-review-pair"


def wire(host, *messages, sink=None):
    sink = StringIO() if sink is None else sink
    serve(host, [json.dumps(m) for m in messages], sink)
    return [json.loads(x) for x in sink.getvalue().splitlines()]


def message(key, chosen=KEYS):
    return dict(op=OP, observation_id=key, candidate_ids=list(chosen))


def evidence(cut):
    req, library = inputs()
    req["ports"]["sensor"]["instances"] = ["I2C2"]
    auth = replace(authority(req, library, actions=()), project_id=cut.project_id, revision=cut.revision)
    lim = replace(limits(), project_id=cut.project_id, revision=cut.revision)
    cases = tuple(compare.Candidate(k, author, deepcopy(req)) for k,author in zip(KEYS,("USER","MODEL"),strict=True))
    run = source("run", domain="logical", generation=cut.generation)
    def scoped(data):
        v = replace(data.view, facts=replace(data.view.facts, project_id=cut.project_id, revision=cut.revision))
        compiled = rules.precheck(v, data.catalog)
        p = tuple(check_plan.ExecutionPreference(check_plan.activation_key(compiled, row, generation=cut.generation),
                    "AUTO" if row["hard"] else "DISABLED", owner="local-verifier", priority=5,
                    budget_micros=11, estimate_micros=7) for row in compiled["activations"])
        return replace(data,view=v,expected_catalog_hash=compiled["catalog_hash"],preferences=p)
    run, reset = scoped(run), scoped(source("reset", domain="logical", generation=cut.generation))
    # This synthetic prior result is accepted before any candidate query.
    planned = check_plan.project(run.view,run.catalog,expected_catalog_hash=run.expected_catalog_hash,
                                 generation=cut.generation,preferences=run.preferences,budget=run.budget,receipts=())
    job, = planned["auto_candidates"]
    checker=VerificationQueue(run.view.facts,"run",generation=cut.generation)
    checker.request(job)
    ticket=checker.claim()
    fail=measured(run,verdict="FAIL",origin="kept-b-only-result")
    assert checker.finish(ticket.job_id,fail)=="ACCEPTED"
    material = ((replace(run,receipts=None),replace(reset,receipts=())),
                (replace(run,receipts=(fail,)),replace(reset,receipts=())))
    reg, kinds = [], []
    for candidate, sources in zip(cases,material,strict=True):
        receipts=[]
        for data in sources:
            binding,observation=independently_register(candidate,data)
            reg.append(binding);receipts.append(observation)
        kinds.append(review.Side(candidate,tuple(receipts)))
    return review.Basis(lim,library,auth,cases,tuple(reg)),tuple(kinds)


def child(db, anchor, pin):
    host=LogicalHost(Path(db),Path(anchor),pin)
    with host.service._workspace() as workspace:
        cut=_position(workspace.recover(expected=pin))
    state=wire(host,{"op":"observe"})[0]
    basis,sides=evidence(cut)
    permit=review.Permission(host.service.workspace_origin,cut,state["observation_id"],KEYS,review.basis_fingerprint(basis))
    host.bind_candidate_review(review.CandidateReviewSession(permit,basis,sides))
    print(json.dumps(state),flush=True)
    serve(host,sys.stdin.buffer,sys.stdout)


class CandidateReviewHostTests(TestCase):
    def setup_pair(self, *, receipt=False):
        root=Path(self.enterContext(TemporaryDirectory())).resolve()
        f=Fixture(self,root)
        old=None
        if receipt:
            pending,_=f.confirm(f.draft,"initial-int01")
            old=ReceiptSession(ReceiptPermission(pending.workspace_origin,pending.actor,
                               "configuration","desk","initial-int01",f.observe()),ApprovedAttempt("desk",pending))
        host=LogicalHost(f.db,f.anchor,f.head["pin"],receipt_session=old)
        key=wire(host,{"op":"observe"})[0]["observation_id"]
        basis,sides=evidence(f.observe())
        permit=review.Permission(host.service.workspace_origin,f.observe(),key,KEYS,review.basis_fingerprint(basis))
        session=review.CandidateReviewSession(permit,basis,sides)
        return f,host,key,basis,sides,session

    def rows(self, host, key, chosen=KEYS):
        answer=wire(host,message(key,chosen))[0]
        self.assertEqual(answer["status"],"REVIEWED",answer)
        for name in ("authorizes_dispatch","authorizes_write","authorizes_execution","authorizes_confirmation"):
            self.assertFalse(answer[name],name)
        return answer["comparison"]["candidates"]

    def assert_fail(self, row):
        self.assertEqual(row["candidate_id"],"draft-b")
        self.assertEqual(row["review_state"],"BLOCKED")
        self.assertIn("receipt_fail",{gap["reason"] for gap in row["original_gaps"]})

    def test_projection_precheck_stage_full_and_fail_in_both_orders(self):
        f,h,k,b,s,access=self.setup_pair();h.bind_candidate_review(access)
        before=f.disk()
        with (patch.object(VerificationQueue,"request",side_effect=AssertionError("queue")),
              patch.object(VerificationQueue,"claim",side_effect=AssertionError("queue")),
              patch.object(VerificationQueue,"finish",side_effect=AssertionError("queue")),
              patch.object(Workspace,"_append",side_effect=AssertionError("persistent event"))):
            a,neg=self.rows(h,k)
            self.assertEqual(self.rows(h,k,KEYS[::-1]),[neg,a])
        self.assertEqual(f.disk(),before)
        self.assertEqual([v["evidence"]["upstream_entry"] for v in a["verification"]],["STAGE_FULL","PRECHECK"])
        self.assertEqual({gap["reason"] for gap in a["original_gaps"]},{"missing_receipt","not_verified"})
        self.assert_fail(neg)
        self.assertNotIn("kept-b-only-result",json.dumps(a))
        self.assertIn("PLAN_ONLY",json.dumps(a))
        self.assertNotIn('"snapshot":',json.dumps(a))

    def test_independent_source_or_candidate_removed_does_not_hide_other_fail(self):
        _,h,k,b,s,access=self.setup_pair();h.bind_candidate_review(access)
        original=self.rows(h,k)
        changed=replace(s[0].candidate,requirements=s[0].candidate.requirements|{"unretained":True})
        for supplied in ((s[1],),(replace(s[0],candidate=changed),s[1]),(replace(s[0],observations=()),s[1])):
            access.publish(b,supplied)
            a,neg=self.rows(h,k)
            self.assertEqual(neg,original[1])
            self.assertEqual(a["review_state"],"UNKNOWN")
            self.assertTrue(any(x["state"]=="UNKNOWN" for x in a["verification"]) or a["admission_status"]=="UNKNOWN")
        access.publish(b,s)
        self.assertEqual(self.rows(h,k),original)

    def test_borrowed_receipt_and_cross_candidate_observation_not_admitted(self):
        _,h,k,b,s,access=self.setup_pair();h.bind_candidate_review(access)
        original=self.rows(h,k)
        other_run=next(o for o in s[1].observations if o.slot.mode=="run")
        own_run=next(o for o in s[0].observations if o.slot.mode=="run")
        reset=next(o for o in s[0].observations if o.slot.mode=="reset")
        tampered=replace(own_run,source=replace(own_run.source,receipts=other_run.source.receipts))
        for supplied in ((other_run,), (reset,tampered)):
            access.publish(b,(replace(s[0],observations=supplied),s[1]))
            a,neg=self.rows(h,k)
            self.assertEqual(neg,original[1])
            self.assertNotIn("receipt_fail",json.dumps(a))

    def test_stale_single_side_observation_cannot_erase_peer_receipt(self):
        _,h,k,b,s,access=self.setup_pair();h.bind_candidate_review(access)
        a_run=next(o for o in s[0].observations if o.slot.mode=="run")
        a_rest=next(o for o in s[0].observations if o.slot.mode=="reset")
        bad=replace(a_run,source=replace(a_run.source,generation=a_run.source.generation+1))
        access.publish(b,(replace(s[0],observations=(bad,a_rest)),s[1]))
        a,neg=self.rows(h,k)
        self.assertEqual(a["review_state"],"UNKNOWN")
        finding,=(row for row in a["verification"] if row["mode"]=="run")
        self.assertEqual(finding["reason"],"plan_generation_mismatch")
        self.assert_fail(neg)

    def test_wrong_scope_and_common_drift_deny_without_details(self):
        f,h,k,b,s,access=self.setup_pair();h.bind_candidate_review(access)
        self.assert_fail(self.rows(h,k)[1])
        for changed in (replace(b,library=b.library|{"other":"different"}),
                        replace(b,rule_bindings=tuple(replace(x,generation=x.generation+1) for x in b.rule_bindings))):
            access.publish(changed,s)
            self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])
        access.publish(b,s)
        f.rebound()
        self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])

    def test_observation_mismatch_duplicate_choices_and_injection(self):
        _,h,k,_,_,access=self.setup_pair()
        self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])
        h.bind_candidate_review(access)
        self.assertEqual(wire(h,message("prior")),[{"status":"STALE"}])
        for fields in ({"candidate_ids":["draft-a","draft-a"]},{"candidate_ids":[*KEYS,"third"]},
                       {"authority":{}},{"path":"x"},{"observations":[]}):
            self.assertEqual(wire(h,message(k)|fields)[0]["status"],"ERROR")
        self.assertEqual(wire(h,message(k,("draft-a","foreign"))),[{"status":"HOLD"}])

    def test_revoke_or_reobserve_after_projection_is_bare(self):
        for mark in ("revoke","reobserve","publish"):
            with self.subTest(mark=mark):
                _,h,k,b,s,access=self.setup_pair();h.bind_candidate_review(access)
                call=review._project
                def intervene(*a):
                    out=call(*a)
                    if mark=="revoke":access.retire()
                    elif mark=="reobserve":wire(h,{"op":"observe"})
                    else:
                        access.publish(b,(s[1],))
                        access.publish(b,s)
                    return out
                with patch.object(review,"_project",side_effect=intervene):
                    self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])
                if mark=="revoke":
                    self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])

    def test_replacing_anchor_before_handoff_does_not_leak(self):
        f,h,k,_,_,access=self.setup_pair();h.bind_candidate_review(access)
        call=review._project
        def intervene(*a):
            result=call(*a)
            replacement=f.anchor.with_suffix(".next")
            replacement.write_bytes(f.anchor.read_bytes())
            replacement.replace(f.anchor)
            return result
        with patch.object(review,"_project",side_effect=intervene):
            self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])

    def test_position_permission_and_writer_excluded_during_write_and_flush(self):
        f,h,k,_,_,access=self.setup_pair();h.bind_candidate_review(access)
        case=self
        write_started,write_continue,flush_started,flush_continue=(Event() for _ in range(4))
        withdrawing,revoked,observed=Event(),Event(),Event()
        errors=[]
        class Sink(StringIO):
            def write(self,line):
                write_started.set()
                if not write_continue.wait(4):raise AssertionError("write gate")
                return super().write(line)
            def flush(self):
                flush_started.set()
                if not flush_continue.wait(4):raise AssertionError("flush gate")
        def deliver():
            try:wire(h,message(k),sink=sink)
            except BaseException as e:errors.append(e)
        def revoke():
            withdrawing.set()
            access.retire()
            revoked.set()
        def reobserve():
            h.request({"op":"observe"})
            observed.set()
        def writer_excluded():
            with sqlite3.connect(f.db,timeout=0) as db:
                with case.assertRaisesRegex(sqlite3.OperationalError,"locked"):
                    db.execute("BEGIN IMMEDIATE")
        sink=Sink()
        readers=[Thread(target=a,daemon=True) for a in (deliver,revoke,reobserve)]
        readers[0].start()
        try:
            self.assertTrue(write_started.wait(3))
            readers[1].start();readers[2].start()
            self.assertTrue(withdrawing.wait(2))
            writer_excluded()
            self.assertFalse(revoked.is_set() or observed.is_set())
            write_continue.set()
            self.assertTrue(flush_started.wait(3))
            writer_excluded()
            self.assertFalse(revoked.is_set() or observed.is_set())
        finally:
            write_continue.set();flush_continue.set()
            for t in readers:
                if t.ident is not None:t.join(4)
        self.assertFalse(errors)
        self.assertTrue(revoked.is_set() and observed.is_set())
        self.assertEqual(json.loads(sink.getvalue())["status"],"REVIEWED")
        self.assertEqual(wire(h,message(k)),[{"status":"STALE"}])

    def test_write_and_flush_failures_release_all_guards(self):
        for phase in ("write","flush"):
            with self.subTest(phase=phase):
                f,h,k,_,_,access=self.setup_pair();h.bind_candidate_review(access)
                case=self
                class Sink(StringIO):
                    def write(self,line):
                        with case.assertRaisesRegex(ValueError,"输出回调"):
                            access.retire()
                        if phase=="write":raise OSError("sink write blocked")
                        return super().write(line)
                    def flush(self):
                        with case.assertRaisesRegex(ValueError,"输出回调"):
                            h.request({"op":"observe"})
                        raise OSError("sink flush blocked")
                with self.assertRaisesRegex(OSError,phase):
                    wire(h,message(k),sink=Sink())
                access.retire()
                with sqlite3.connect(f.db,timeout=0) as db:
                    db.execute("BEGIN IMMEDIATE")
                self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])

    def test_int01_coexists_but_its_permission_does_not_cover_pair(self):
        f,h,k,_,_,access=self.setup_pair(receipt=True)
        before=f.disk()
        req=dict(op="operation-receipt",observation_id=k)
        self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])
        self.assertEqual(wire(h,req)[0]["status"],"CONFIRMED")
        h.bind_candidate_review(access)
        self.assert_fail(self.rows(h,k)[1])
        self.assertEqual(wire(h,req)[0]["status"],"CONFIRMED")
        access.retire()
        self.assertEqual(wire(h,message(k)),[{"status":"HOLD"}])
        self.assertEqual(wire(h,req)[0]["status"],"CONFIRMED")
        self.assertEqual(f.disk(),before)

    def test_real_subprocess_and_bare_cli_have_different_authority(self):
        f,_,_,_,_,_=self.setup_pair()
        before=f.disk()
        parent=Path(__file__).resolve().parents[1]
        for explicit in (True,False):
            if explicit:
                args=["-c","import sys;sys.path.insert(0,'tests');"
                      "from test_logical_candidate_review import child;child(*sys.argv[1:])",
                      str(f.db),str(f.anchor),f.head["pin"]]
            else:
                args=["-m","forgepcb","host","--db",str(f.db),"--origin",str(f.anchor),"--pin",f.head["pin"],"--stdio"]
            with subprocess.Popen([sys.executable,"-X","utf8","-B",*args],cwd=parent,
                 stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding="utf-8") as proc:
                if not explicit:
                    proc.stdin.write('{"op":"observe"}\n');proc.stdin.flush()
                observed=json.loads(proc.stdout.readline())
                output,err=proc.communicate(json.dumps(message(observed["observation_id"]))+"\n",timeout=20)
                self.assertEqual((proc.returncode,err),(0,""))
                answer=json.loads(output)
                if explicit:
                    self.assertEqual(answer["status"],"REVIEWED")
                    self.assert_fail(answer["comparison"]["candidates"][1])
                else:
                    self.assertEqual(answer,{"status":"HOLD"})
        self.assertEqual(f.disk(),before)
