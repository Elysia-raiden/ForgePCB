"""Actual headless DecisionPage periodic presenter; detached DTOs never a grant."""
from dataclasses import asdict,replace,make_dataclass
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from forgepcb.project import digest
from forgepcb.workbench_decisions import DecisionPage
from forgepcb.logical_continuation import Cut
from forgepcb.logical_direction_review import Review,Reason
from forgepcb.logical_direction_consumption import Binding
from forgepcb.logical_periodic_consumption import PeriodicBinding,PeriodicConsumption,PeriodicView,PeriodicItemView,PeriodicTicket
from forgepcb.logical_direction_matters import MatterAuthority,PeriodicRead,PeriodicSubject,PeriodicCoverage,PeriodicBasisEvidence,PeriodicWindow,EffectiveEvent
from forgepcb.logical_direction_triggers import PeriodicProgress

CASES=("normal-history","actual-no-store","outer-denied-cache","wrong-project","old-generation","independent-denied-progress","independent-missing-role","independent-valid-waiting","independent-typed-denied","independent-untyped-cut","independent-due-inner-denied","independent-due-valid","independent-due-noncomparable","no-service","no-host")
class Sink:
    """Only in-memory widget-compatible values; no actual Tk or files."""
    def __init__(self,*args,value="",**kwargs): self.value=value;self.opts=kwargs
    def set(self,value):self.value=value
    def get(self):return self.value
    def configure(self,**kwargs):self.opts.update(kwargs)
    def __getitem__(self,k):return self.opts[k]
    def grid(self,*a,**k):pass
    pack=grid
    def bind(self,*a,**k):pass
    def columnconfigure(self,*a,**k):pass
    rowconfigure=columnconfigure
    def invoke(self):return self.opts["command"]()
class FakeReadService:
    def __init__(self,cut):
        self.cut=cut;self.read_calls=0;self.workspace_origin=digest(["private-presentation",cut.project_id]);self.database_path="not-a-file";self.origin_path="not-a-file"
    def show(self,*,expected_pin=None):
        self.read_calls+=1
        assert expected_pin==self.cut.pin
        return snapshot(self.cut)
def snapshot(c):return dict(project_id=c.project_id,pin=c.pin,generation=c.generation,revision=c.revision,event_checkpoint=c.event_checkpoint)
def make_cut(seed,project,gen):
    return Cut(project,digest([seed,project,gen,"pin"]),gen,"edition-"+str(gen),digest([seed,project,gen,"event"]),digest([seed,project,"scope"]))
def create_page(current,controller,reader,*,no_service=False):
    service=FakeReadService(current)
    writes=[];invalidations=[]
    app=SimpleNamespace(service=None if no_service else service,snapshot=snapshot(current),snapshot_unavailable=None,
        tk=SimpleNamespace(StringVar=Sink),ttk=SimpleNamespace(Frame=Sink,Label=Sink,Button=Sink,Combobox=Sink))
    app._text=lambda *a,**k:Sink()
    app._write=lambda _widget,text:writes.append(text)
    app._invalidate_snapshot=lambda text,**k:invalidations.append(text)
    page=DecisionPage(app,Sink(),continuation_reader=None,direction_reader=None,periodic_processing=controller,periodic_reader=reader)
    return page,service,writes,invalidations
def detached_view(c,seed):
    ticket=PeriodicTicket("fixture-only-s5",digest([seed,"item"]),digest([seed,"basis"]),1,c,"ROUND-"+str(seed),digest([seed,"facts"]),digest([seed,"round-facts"]),digest([seed,"src"]))
    review=Review("RETAIN","no_verified_improvement",c,ticket.round_id,(Reason("synthetic-reason",digest([seed,"reason"]),("PERIODIC",)),),
                  "OLD-GOAL-"+str(seed),("PAD-SYNTHETIC",))
    item=PeriodicItemView("PENDING","fixture-only",ticket)
    coverage=PeriodicCoverage("COMPLETE",1,1,0)
    return PeriodicView("CURRENT","periodic_processing_state_verified",item,review,coverage,PeriodicProgress("DUE",1,1,1))
def detached_progress(c,reason,*,typed=False,wrong_cut_type=False):
    coverage=PeriodicCoverage("COMPLETE",0,None,0)
    # Intentionally absent independent role, not a fabricated MatterAuthority.
    role=MatterAuthority("fixture-ledger","fixture-subject","fixture-lineage") if typed else None
    # This typed identity is only in a detached presentation DTO. No grant, ledger or issuer is created.
    if wrong_cut_type:
        c=make_dataclass("WrongCutDTO",list(asdict(c)))(*asdict(c).values())
    subject=PeriodicSubject(role,c,"fixture-mode",digest("not-a-real-held-source"),None,None,None,coverage)
    return PeriodicRead("CURRENT",reason,Review("HOLD",reason),PeriodicProgress("WAITING",0,2,0),(),coverage,subject)
def detached_due(c,seed,kind):
    # Same-current typed detached shape, never a granted actor or real receipt.
    coverage=PeriodicCoverage("COMPLETE",1,1,0)
    role=MatterAuthority("fixture-ledger","fixture-subject","fixture-lineage")
    old=detached_view(c,seed)
    reason="periodic_current_comparison_not_comparable" if kind=="independent-due-noncomparable" else "periodic_current_review_verified"
    inner=old.review
    if kind=="independent-due-inner-denied":
        inner=replace(inner,state="HOLD",reason="current_review_authority_unavailable")
    elif kind=="independent-due-noncomparable":
        inner=Review("HOLD","review_inputs_unverified",cut=c)
    window=PeriodicWindow(1,(EffectiveEvent("fixture-event-one",digest([seed,"one"])),EffectiveEvent("fixture-event-two",digest([seed,"two"]))),digest([seed,"item"]),digest([seed,"basis"]),True)
    subject=PeriodicSubject(role,c,"fixture-mode",digest([seed,"source"]),inner.round_id,window.item_seal,window.basis_seal,coverage)
    evidence=PeriodicBasisEvidence("UNVERIFIED","current_comparison_unverified") if kind=="independent-due-noncomparable" else None
    return PeriodicRead("CURRENT",reason,inner,PeriodicProgress("DUE",3,2,1),(window,),coverage,subject,evidence)
def observe(seed,kind):
    a=make_cut(seed,"PROJ-A-"+str(seed),11);b=make_cut(seed,"PROJ-B-"+str(seed),17);later=make_cut(seed,a.project_id,12)
    old=detached_view(a,seed)
    current= b if kind=="wrong-project" else later if kind=="old-generation" else a
    counts=dict(controller_fixture=0,reader_fixture=0,unapproved_callbacks=0,acts=0)
    def blocked(*args,**kwargs):
        counts["unapproved_callbacks"]+=1
        raise AssertionError("no independent grant, not permitted")
    binding=PeriodicBinding(Binding(digest("inert-presentation"),current.project_id,current.scope_sha256,"fixture-only","no-real-authority"),"fixture-subject","fixture-lineage","fixture-mode")
    # Genuine known empty controller ref, never opens a record or grant.
    controller=PeriodicConsumption(None,binding=binding,originals=(),authorize=blocked,permits=blocked)
    reader=None;view=None;progress=None
    if kind in ("independent-denied-progress","independent-missing-role","independent-valid-waiting","independent-typed-denied","independent-untyped-cut"):
        reason="current_matter_authority_unavailable" if kind in ("independent-denied-progress","independent-typed-denied") else "periodic_threshold_not_reached"
        progress=detached_progress(current,reason,typed=kind in ("independent-valid-waiting","independent-typed-denied","independent-untyped-cut"),wrong_cut_type=kind=="independent-untyped-cut")
        def reader(_service):
            counts["reader_fixture"]+=1
            return progress
    if kind.startswith("independent-due-"):
        progress=detached_due(current,seed,kind)
        def reader(_service):
            counts["reader_fixture"]+=1
            return progress
    if kind=="normal-history":view=old
    if kind=="outer-denied-cache":view=replace(old,reason="no_independent_periodic_store")
    if kind in ("wrong-project","old-generation","no-service"):view=old
    if kind=="no-host":controller=None
    page,service,writes,invalidations=create_page(current,controller,reader,no_service=kind=="no-service")
    pane=page.periodic_actions
    def fixture_read(_service):
        counts["controller_fixture"]+=1
        return view
    def present():
        return None if pane is None else dict(state=asdict(pane.display_state),bound=pane.bound is not None,
                                               picker=pane.picker.opts.get("state"),record=pane.record_button.opts.get("state"),label=pane.label.get(),text=writes[-1])
    before=present()
    with patch.object(PeriodicConsumption,"act",side_effect=blocked) as act:
        if pane is not None:
            if view is not None:
                with patch.object(controller,"read",side_effect=fixture_read):
                    pane.read_button.invoke()
            else:pane.read_button.invoke()
            shown=present()
            if kind=="normal-history":
                pane.deactivate();history=present()
            else:history=None
        else:shown=history=None
        counts["acts"]=act.call_count
    return dict(case=kind,seed=seed,old=asdict(old),current=asdict(current),supplied=None if view is None else asdict(view),
                independent=None if progress is None else asdict(progress),before=before,shown=shown,history=history,
                counts=counts,show_calls=service.read_calls,invalidations=invalidations,writes=writes)
def assessments(r):
    case=r["case"];s=r["shown"]; goal=r["old"]["review"]["goal_id"]
    checks=[("no authorization/operation callbacks",r["counts"]["acts"]==r["counts"]["unapproved_callbacks"]==0)]
    if case=="no-host":return checks+[("no periodic host and no call",s is None and r["show_calls"]==0 and r["counts"]["controller_fixture"]==r["counts"]["reader_fixture"]==0)]
    if case=="normal-history":
        checks += [("fixture read-only current material",s["state"]["freshness"]=="CURRENT" and goal in s["text"]),
                   ("retained history but no active action",r["history"]["state"]["freshness"]=="LAST_READ" and not r["history"]["bound"] and r["history"]["record"]=="disabled")]
    elif case=="independent-valid-waiting":
        checks += [("independent typed read-only waiting",s["state"]["freshness"]=="CURRENT" and s["state"]["reason"]=="NO_CURRENT_ITEM" and "周期进度" in s["text"] and not s["bound"] and s["record"]=="disabled")]
    elif case in ("independent-due-valid","independent-due-noncomparable"):
        checks += [("legitimate independent due progress only",s["state"]["freshness"]=="NOT_VERIFIED" and "周期进度" in s["text"] and goal not in s["text"] and not s["bound"] and s["record"]=="disabled")]
    elif case=="no-service":
        checks += [("no service zero delegation",r["counts"]["controller_fixture"]==r["counts"]["reader_fixture"]==r["show_calls"]==0 and not s["bound"])]
    else:
        checks += [("no old target in current",goal not in s["text"] and r["old"]["review"]["round_id"] not in s["text"]),
                   ("no current display or active operation without current grant",s["state"]["freshness"]!="CURRENT" and not s["bound"] and s["record"]=="disabled")]
        if case in ("actual-no-store","outer-denied-cache","independent-denied-progress","independent-typed-denied"):
            checks.append(("explicit authority missing",s["state"]["reason"]=="AUTHORITY_UNAVAILABLE"))
        if case in ("independent-denied-progress","independent-missing-role","independent-typed-denied","independent-untyped-cut","independent-due-inner-denied"):
            checks.append(("no unowned progress", "周期进度" not in s["text"]))
    return checks
class P142PeriodicUpstreamReadTests(TestCase):
    def test_actual_headless_periodic_read_path(self):
        for i,kind in enumerate(CASES):
            result=observe(100+i,kind)
            for label,ok in assessments(result):
                with self.subTest(case=kind,check=label):self.assertTrue(ok,(kind,label,result["shown"],result["counts"]))