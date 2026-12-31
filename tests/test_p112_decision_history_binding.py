"""P112 new synthetic scoped decisions and historical notes, no GUI or real authority."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase, mock

from forgepcb import decision_revisit as revisit, knowledge as k
from forgepcb.logical_continuation import Cut
from forgepcb.logical_direction_review import Reason, Option, Review, read as direction_read
from forgepcb.source_checks import Source
from forgepcb.transactions import WorkspacePinMismatch
from forgepcb.workbench_decisions import DecisionPage, _decision_projection

NOW = 42
NOTE = "P112 historical note: retain placeholder only; independently reconsider"
SAME_CANDIDATE = "p112-literal-option"
PRINCIPAL = "p112-independent-synthetic-reader"
A = "p112-project-A"
B = "p112-project-B"
SCOPE = "p112-fixed-scope"
SUBJECT = "p112-stable-choice"
PROCESS = "p112-stable-process"


def digest(raw):
    return sha256(raw.encode("utf8")).hexdigest()




def snapshot(project, *, pin="1"*64):
    return {"project_id": project, "pin": pin, "revision": "logical-r7", "generation": 9,
            "event_checkpoint": "2"*64}


def typed(frame, source):
    cut = Cut(frame["project_id"], frame["pin"], frame["generation"], frame["revision"],
              frame["event_checkpoint"], "3"*64)
    fact = Reason(source, digest(source), ("REQUESTED",))
    return Review("RECONSIDER", "alternative_meets_registered_pad_objective", cut=cut,
                  round_id=digest(source+"-round"), causes=(fact,), goal_id="p112-goal",
                  objective_pads=("7",), options=(Option(SAME_CANDIDATE,"FEASIBLE_IN_SCOPE","assignment_found",("7",)),))


class Value:
    def __init__(self):
        self.value = ""
        self.state = "disabled"

    def configure(self, **kw):
        self.state = kw["state"]


class FixtureReadService:
    """Synthetic current observation only. No host owner or operation API."""
    def __init__(self, frame):
        self.frame = dict(frame)
        self.shows = []
        self.operation_calls = []

    def show(self, *, expected_pin):
        self.shows.append(expected_pin)
        if self.frame["pin"] != expected_pin:
            raise WorkspacePinMismatch("synthetic moved pin")
        return dict(self.frame)


class FixtureHost:
    """Explicit typed fixture return; not actual authorized configuration service."""
    def __init__(self, report):
        self.report = report
        self.available = True
        self.calls = []

    def read(self, service):
        self.calls.append(dict(service.frame))
        return self.report if self.available else Review("HOLD", "current_review_authority_unavailable")


class FixtureApp:
    """Headless sink; use actual production DecisionPage.reset/read, not Tk."""
    def __init__(self, service, reader):
        self.service = service
        self.snapshot = dict(service.frame)
        self.snapshot_unavailable = None
        self.invalidations = []
        self.operation_calls = []
        page = DecisionPage.__new__(DecisionPage)
        page.app = self
        page.detail = Value()
        page.readers = {"continuation": None, "direction": reader}
        page.buttons = {k: Value() for k in page.readers}
        self.page = page
        page.reset()

    def _write(self, widget, text):
        widget.value = text

    def _invalidate_snapshot(self, message, *, rejected_pin=None):
        self.invalidations.append({"message": message,"rejected_pin":rejected_pin})
        self.snapshot = None
        self.snapshot_unavailable = message
        self.page.reset()

    def switch(self, service):
        self.service = service
        self.snapshot = dict(service.frame)
        self.snapshot_unavailable = None
        self.page.reset()

    def read(self):
        self.page.read("direction")
        return self.page.detail.value


# Private synthetic note and process fixtures, independently pinned from their
# own literal source strings; no Workspace data or engineering history access.
RAW_NOTE = "P112 independent note fixture: " + NOTE
RAW_PROCESS = "P112 independent observation: placeholder process v1"
NS = Source("p112-fake-notebook", "note-r1", digest(RAW_NOTE))
PS = Source("p112-fake-process", "process-r1", digest(RAW_PROCESS))


def context(project, revision="r7"):
    return k.Context(project, revision, SCOPE, "scenario", "process", "model", "assembly")


def records(ctx):
    note = k.Record("same-note-id", SUBJECT, ctx, NS, "note:1", k.Decision("retained",NOTE,"same condition","revisit when evidence changes"), True)
    old = k.Record("prior-process",PROCESS,ctx,PS,"process:2",k.Fact("fact","p112-process-ref"),True)
    now = replace(old,id="current-process")
    return note,old,now


def proof(*rows):
    return {r.fingerprint:k.Evidence(r.source,r.locator,30,60,False) for r in rows}


def permit(ctx,*rows):
    return k.Access(PRINCIPAL,ctx,tuple(r.fingerprint for r in rows),35,55)


def actual_history(ctx,note,old,current,*,evidence,access):
    q = revisit.Current(ctx,PRINCIPAL,NOW,(SUBJECT,),PROCESS,current.fingerprint if current else None)
    rows = tuple(revisit.RecordAt(r.fingerprint,r) for r in (note,old,*((current,) if current and current.fingerprint != old.fingerprint else ())))
    return revisit.revisit(q,records=rows,evidence=evidence,historical_basis=(revisit.Basis(note.fingerprint,old.fingerprint),),current_access=access)


class P112DecisionBinding(TestCase):
    def setUp(self):
        self.sql = mock.patch("sqlite3.connect",side_effect=AssertionError("no SQLite in P112 software fixture")).start()
        self.process = mock.patch("subprocess.Popen",side_effect=AssertionError("no child process in P112 software fixture")).start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.verify_no_ops)

    def verify_no_ops(self):
        self.sql.assert_not_called()
        self.process.assert_not_called()

    def verify_rights(self, report):
        self.assertEqual((report.authorizes_adoption,report.authorizes_dispatch,report.authorizes_release),(False,False,False))

    def test_current_and_same_literal_other_project_switch(self):
        sa,sb=FixtureReadService(snapshot(A)),FixtureReadService(snapshot(B))
        a,b=typed(sa.frame,"P112_A_CURRENT_BASIS"),typed(sb.frame,"P112_B_CURRENT_BASIS")
        old,new=FixtureHost(a),FixtureHost(b)
        app=FixtureApp(sa,old.read)
        self.assertEqual(old.calls,[])
        current=app.read()
        self.assertIn(SAME_CANDIDATE,current)
        self.assertIn("P112_A_CURRENT_BASIS",current)
        self.assertNotIn("P112_B_CURRENT_BASIS",current)
        self.verify_rights(a); self.verify_rights(b)
        self.assertEqual(_decision_projection("direction",a,sa.frame)[1],True)
        self.assertEqual({k:v for k,v in sa.frame.items() if k!="project_id"}, {k:v for k,v in sb.frame.items() if k!="project_id"})
        self.assertEqual(a.options,b.options)
        app.switch(sb)
        switched=app.page.detail.value
        self.assertNotIn(SAME_CANDIDATE,switched)
        self.assertEqual(len(old.calls),1)
        rejected=app.read()
        self.assertNotIn(SAME_CANDIDATE,rejected)
        self.assertNotIn("P112_A_CURRENT_BASIS",rejected)
        self.assertIn("\u5207\u70b9\u4e0d\u4e00\u81f4",rejected)
        self.assertFalse(_decision_projection("direction",a,sb.frame)[1])
        app.page.readers["direction"]=new.read
        separate=app.read()
        self.assertIn(SAME_CANDIDATE,separate)
        self.assertIn("P112_B_CURRENT_BASIS",separate)
        self.assertNotIn("P112_A_CURRENT_BASIS",separate)
        self.assertEqual((len(old.calls),len(new.calls)),(2,1))
        self.assertEqual(app.operation_calls+sa.operation_calls+sb.operation_calls,[])

    def test_actual_fixture_pin_move_and_current_host_withdrawal(self):
        s=FixtureReadService(snapshot(A)); a=typed(s.frame,"P112_A_CURRENT_BASIS"); host=FixtureHost(a); app=FixtureApp(s,host.read)
        old_ui=app.read();self.assertIn(SAME_CANDIDATE,old_ui)
        host.available=False
        withdrawn=app.read()
        self.assertIn("current_review_authority_unavailable",withdrawn)
        self.assertNotIn(SAME_CANDIDATE,withdrawn);self.assertNotIn("P112_A_CURRENT_BASIS",withdrawn)
        self.verify_rights(host.read(s))
        # Actual product refusal with no store is separately not an actual
        # authorized-store revocation; callback must not be seeded from history.
        callback=mock.Mock(side_effect=AssertionError("no store; must not call authority"))
        denied=direction_read(None,current_authorization=callback)
        callback.assert_not_called();self.verify_rights(denied)
        self.assertEqual((denied.state,denied.reason,denied.cut,denied.options),("HOLD","current_review_authority_unavailable",None,()))
        host.available=True
        self.assertIn(SAME_CANDIDATE,app.read())
        before_calls=len(host.calls)
        s.frame=snapshot(A,pin="4"*64)  # new actual value in independent fixture
        stale=app.read()
        self.assertIsNone(app.snapshot);self.assertNotIn(SAME_CANDIDATE,stale)
        self.assertEqual(len(host.calls),before_calls)  # read gate stopped before host
        self.assertEqual(app.invalidations[-1]["rejected_pin"],"1"*64)
        app.switch(s)
        delayed=app.read();self.assertNotIn(SAME_CANDIDATE,delayed)
        self.assertIn("\u5207\u70b9\u4e0d\u4e00\u81f4",delayed)
        fresh=FixtureHost(typed(s.frame,"P112_A_NEW_PIN_BASIS")); app.page.readers["direction"]=fresh.read
        fresh_ui=app.read(); self.assertIn("P112_A_NEW_PIN_BASIS",fresh_ui); self.assertNotIn("P112_A_CURRENT_BASIS",fresh_ui)
        self.assertEqual(app.operation_calls+s.operation_calls,[])

    def test_real_historical_note_and_withdrawn_current_fact(self):
        a=context(A); note,old,now=records(a); e=proof(note,old,now); allowed=permit(a,note,old,now)
        direct=k.lookup(a,(SUBJECT,),now=NOW,channel="local",records=(note,),evidence=e,access=allowed)
        self.assertEqual(direct["items"],())
        self.assertEqual(direct["reminders"][0]["reason"],NOTE)
        self.assertEqual((direct["reminders"][0]["authority"],direct["reminders"][0]["action"]),("advisory","RETAIN_REASON"))
        ref=actual_history(a,note,old,now,evidence=e,access=allowed)
        self.assertEqual((ref.status,ref.reason,ref.reminders[0].outcome),("REVIEWED","advisory_history_only","REFERENCE_ONLY"))
        self.assertNotIn(NOTE,json.dumps(asdict(ref)))
        withdrawn=e|{now.fingerprint:replace(e[now.fingerprint],withdrawn=True)}
        actual=actual_history(a,note,old,now,evidence=withdrawn,access=allowed)
        self.assertEqual((actual.status,actual.reason,actual.reminders[0].outcome),("REVIEWED","advisory_history_only","UNKNOWN"))
        self.assertEqual(actual.reminders[0].gaps,("current_process_unverified",))
        self.assertNotIn(NOTE,json.dumps(asdict(actual)))
        raw_current=k.lookup(a,(PROCESS,),now=NOW,channel="local",records=(now,),evidence=withdrawn,access=allowed)
        self.assertEqual(raw_current["items"],());self.assertEqual(raw_current["filtered"][0]["reason"],"withdrawn")
        withheld=actual_history(a,note,old,now,evidence=e|{note.fingerprint:replace(e[note.fingerprint],withdrawn=True)},access=allowed)
        self.assertEqual(withheld,revisit.Report("UNKNOWN","no_visible_history"))

    def test_real_history_cross_project_and_revision_not_same_name(self):
        a,b=context(A),context(B); na,oa,ca=records(a); nb,ob,cb=records(b)
        ea,eb=proof(na,oa,ca),proof(nb,ob,cb); old_access=permit(a,na,oa,ca)
        self.assertEqual((na.id,na.subject,na.value,na.source),(nb.id,nb.subject,nb.value,nb.source))
        self.assertNotEqual(na.fingerprint,nb.fingerprint)
        old_token=actual_history(b,na,oa,ca,evidence=ea,access=old_access)
        forged_scope=actual_history(b,na,oa,ca,evidence=ea,access=permit(b,na,oa,ca))
        self.assertEqual(old_token,forged_scope);self.assertEqual(old_token,revisit.Report("UNKNOWN","no_visible_history"))
        raw_foreign=k.lookup(b,(SUBJECT,),now=NOW,channel="local",records=(na,),evidence=ea,access=permit(b,na))
        self.assertEqual((raw_foreign["items"],raw_foreign["reminders"],raw_foreign["filtered"]),((),(),()))
        independent_b=actual_history(b,nb,ob,cb,evidence=eb,access=permit(b,nb,ob,cb))
        self.assertEqual(independent_b.reminders[0].outcome,"REFERENCE_ONLY")
        self.assertEqual(independent_b.reminders[0].decision_sha256,nb.fingerprint)
        self.assertNotEqual(independent_b.reminders[0].decision_sha256,na.fingerprint)
        later=context(A,"r8"); newest=replace(ca,context=later); all_e=proof(na,oa,newest)
        revise=actual_history(later,na,oa,newest,evidence=all_e,access=permit(later,na,oa,newest))
        self.assertEqual((revise.reminders[0].outcome,revise.reminders[0].changed,revise.reminders[0].prior_revision),("REEVALUATE",("revision",),"r7"))
        expired_binding=actual_history(later,na,oa,newest,evidence=all_e,access=old_access)
        self.assertEqual(expired_binding,revisit.Report("UNKNOWN","no_visible_history"))

    def test_matching_cut_explicit_authority_denial_clears_old_direction(self):
        frame=snapshot(A); s=FixtureReadService(frame)
        prior=typed(frame,"P112_R2_STALE_BASIS"); host=FixtureHost(prior); app=FixtureApp(s,host.read)
        visible=app.read();self.assertIn(SAME_CANDIDATE,visible);self.assertIn(prior.causes[0].fact_id,visible)
        denied=replace(prior,state="HOLD",reason="current_review_authority_unavailable")
        # Same exact Cut and stale typed fields, all three permissions false.
        self.assertEqual(denied.cut,prior.cut);self.verify_rights(denied)
        expected,expected_scoped=_decision_projection("direction",replace(denied,cut=None),frame)
        text,scoped=_decision_projection("direction",denied,frame)
        self.assertEqual((text,scoped),(expected,False));self.assertFalse(expected_scoped)
        self.assertIn("current_review_authority_unavailable",text)
        host.report=denied
        shown=app.read();self.assertIn("current_review_authority_unavailable",shown)
        self.assertIsNotNone(app.snapshot);self.assertEqual(len(host.calls),2)
        for forbidden in (A,frame["pin"],prior.goal_id,prior.round_id,prior.causes[0].fact_id,
                          prior.causes[0].evidence_sha256,SAME_CANDIDATE,"目标焊盘：","已登记目标：","审查轮次：","空闲目标焊盘："):
            self.assertNotIn(forbidden,text);self.assertNotIn(forbidden,shown)
        self.assertEqual(app.operation_calls+s.operation_calls,[])

    def test_explicit_denial_not_current_even_if_state_contradicts_and_others_keep_gates(self):
        frame=snapshot(A); prior=typed(frame,"P112_R2_STALE_BASIS")
        denied=replace(prior,state="HOLD",reason="current_review_authority_unavailable")
        diagnostic=_decision_projection("direction",replace(denied,cut=None),frame)
        for state in ("HOLD","RECONSIDER","RETAIN","REASSESS"):
            with self.subTest(state=state):
                self.assertEqual(_decision_projection("direction",replace(denied,state=state),frame),diagnostic)
        for field,value in (("project_id",B),("pin","5"*64)):
            with self.subTest(field=field):
                wrong=replace(denied,cut=replace(denied.cut,**{field:value}))
                text,scoped=_decision_projection("direction",wrong,frame)
                self.assertFalse(scoped);self.assertIn("切点不一致",text);self.assertNotIn(SAME_CANDIDATE,text)
                self.assertNotIn("current_review_authority_unavailable",text)
        for flag in ("authorizes_adoption","authorizes_dispatch","authorizes_release"):
            with self.subTest(flag=flag):
                text,scoped=_decision_projection("direction",replace(denied,**{flag:True}),frame)
                self.assertFalse(scoped);self.assertIn("未返回有效的只读建议",text)
                self.assertNotIn(SAME_CANDIDATE,text)

    def test_other_scoped_readonly_hold_continuation_and_no_store_unchanged(self):
        from forgepcb.logical_continuation import Continuation, Goal
        frame=snapshot(A); prior=typed(frame,"P112_R2_VALID_PARTIAL_BASIS")
        partial=replace(prior,state="HOLD",reason="partial_pad_objective_improvement_only",objective_pads=("7","8"))
        text,scoped=_decision_projection("direction",partial,frame)
        self.assertTrue(scoped); self.verify_rights(partial)
        self.assertIn("partial_pad_objective_improvement_only",text);self.assertIn(SAME_CANDIDATE,text)
        self.assertIn(prior.causes[0].fact_id,text)
        positive,ok=_decision_projection("direction",prior,frame)
        self.assertTrue(ok);self.assertIn(SAME_CANDIDATE,positive)
        continuation=Continuation("CONTEXT",("related_input_changed",),prior.cut,
                                  goals=(Goal("P112_R2_CONTINUATION","independent context only"),))
        current,ok=_decision_projection("continuation",continuation,frame)
        self.assertTrue(ok);self.assertIn("P112_R2_CONTINUATION",current)
        callback=mock.Mock(side_effect=AssertionError("no store, no authority lookup"))
        actual=direction_read(None,current_authorization=callback)
        callback.assert_not_called();self.verify_rights(actual)
        self.assertEqual((actual.state,actual.reason,actual.cut,actual.options),
                         ("HOLD","current_review_authority_unavailable",None,()))
        text,scoped=_decision_projection("direction",actual,frame)
        self.assertFalse(scoped);self.assertIn("current_review_authority_unavailable",text)
