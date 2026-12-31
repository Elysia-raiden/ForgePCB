"""P113: independent synthetic rule scopes; no checker, solver, authority or I/O."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb.events import EngineeringEvent, Fact, Snapshot
from forgepcb.freeze_review import Artifact, Observation, Run, STANDARD_ARTIFACTS, compare, receipt_pages, scope_for
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Finding, RoleCoverage, Usage, assess_evidence
from forgepcb.rules import Fragment, Interval, Rule, Selector, Subject, View, committed, stage_full

PAGE = 2
GEN = 7
SCENE = digest("p113-independent-synthetic-scene")
# Independently stated fixture catalog; arbitrary software scalar samples, not
# physical measurements. Expected scope identities do not come from receipts.
CATALOG = {
    "p113-c1": ("counter", "p113-count", 5, 6, "count", 0, 10),
    "p113-c2": ("counter", "p113-count", 7, 7, "count", 0, 10),
    "p113-v1": ("voltage", "p113-voltage", 160, 160, "mV", 100, 300),
    "p113-v2": ("voltage", "p113-voltage", 220, 220, "mV", 100, 300),
}
RULES = (
    Rule("p113-count", "fixture-r1", "fixture:count independent spec", Selector(roles=("counter",)),
         ("test-mode",), "logical", "p113-count-metric", "count", Interval(0,10), "p113-count-check", "fixture-v1"),
    Rule("p113-voltage", "fixture-r1", "fixture:voltage independent spec", Selector(roles=("voltage",)),
         ("test-mode",), "logical", "p113-voltage-metric", "mV", Interval(100,300), "p113-voltage-check", "fixture-v1"),
)


def view(*, current, failing=False):
    facts = []
    subjects = []
    for obj, (role, rule, before, after, unit, lower, upper) in CATALOG.items():
        value = (-2 if failing and obj == "p113-c1" else after) if current else before
        facts.append(Fact(obj,str(value),()))
        subjects.append(Subject(obj,role,(obj+":end1",obj+":end2"),(Fragment("piece","fixture-region","fixture-layer"),)))
    return View(Snapshot("p113-fixture-project","v2" if current else "v1","logical",tuple(facts)),"test-mode",tuple(subjects))


def active(plan):
    return [r for r in plan["activations"] if r["hard"] and r["applicability"] != "NOT_APPLICABLE"]


def keys(rows):
    return tuple(sorted((r["check_id"],r["scope"]) for r in rows))


def role_pairs(obj, role):
    return ((obj, role+":sense"),(obj, role+":return"))


def bound_receipt(row, obj, role, value, margin, source, revision):
    required = role_pairs(obj,role)
    pin = digest({"fixture-required-roles":required})
    role_coverage = RoleCoverage(pin,pin,required,required)
    findings = () if margin >= 0 else (Finding(row["rule_id"],(obj,),row["mode"],"p113-fixture-range","blocking",margin,row["unit"]),)
    receipt = CheckResult(revision,row["check_id"],row["scope"],"COMPLETED","FAIL" if findings else "PASS",
                          (source,),findings,input_hash=row["input_hash"],
                          output_hash=digest({"object":obj,"scalar":value,"margin":margin}),usage=Usage("TOOL",cost_micros=2),
                          role_coverage=role_coverage)
    return Observation(receipt,(obj,),margin,source)


def incremental_read(plan, target, stamp):
    # Index-based read: role/interval independently pinned by CATALOG, not a
    # full run receipt. All observations are synthetic fresh current checks.
    facts = target.facts.index()
    rows = []
    for row in active(plan):
        obj = row["object_id"]
        role, rule, _, _, unit, low, high = CATALOG[obj]
        value = int(facts[obj].value_ref)
        margin = min(value-low,high-value)
        rows.append(bound_receipt(row,obj,role,value,margin,"incremental:"+stamp+":"+obj,target.facts.revision))
    return tuple(rows)


def full_read(plan, target, stamp):
    # Independently scan the full subject/Fact list, derive bounds from fixed
    # rule declaration and use a distinct output provenance (never incremental).
    rows = []
    for row in reversed(active(plan)):
        obj = row["object_id"]
        subject, = [x for x in target.subjects if x.object_id==obj]
        original, = [x for x in target.facts.facts if x.object_id==obj]
        rule, = [r for r in RULES if r.rule_id==row["rule_id"]]
        value = int(original.value_ref)
        limits = sorted((value-rule.interval.lower, rule.interval.upper-value))
        rows.append(bound_receipt(row,obj,subject.role,value,limits[0],"full:"+stamp+":"+obj,target.facts.revision))
    return tuple(rows)


def run(scope,path,observations,required,stamp):
    first, log = receipt_pages(scope.revision,required,(r.receipt for r in observations),limit=PAGE)
    pages = (first,)
    if first["next_cursor"]:
        pages += (log.page(limit=PAGE,cursor=first["next_cursor"]),)
    return Run(scope,path,path+":run:"+stamp,path+":reviewer:"+stamp,"p113-fixture-driver",
               (path+":own-lineage:"+stamp,),tuple(observations),pages,(Usage("TOOL",cost_micros=8),),
               evidence_class="synthetic",unresolved=())


def artifacts(scope,stamp):
    data = {kind: ("p113-fixture/"+stamp+"/"+kind).encode("ascii") for kind in STANDARD_ARTIFACTS}
    result = tuple(Artifact(kind,scope,"synthetic:"+kind,"p113-fixture-v1",sha256(raw).hexdigest(),sha256(raw).hexdigest())
                   for kind,raw in sorted(data.items()))
    return result,{kind:raw.decode("ascii") for kind,raw in data.items()}


def baseline(*, failing=False):
    old, new = view(current=False),view(current=True,failing=failing)
    stamp = "hard-fail" if failing else "complete"
    event = EngineeringEvent("p113-event-"+stamp,"p113-operation-"+stamp,1,"p113-local-fact-change",old.facts,new.facts)
    inc_plan = committed(event,old,new,RULES)
    full_plan = stage_full(new,RULES)
    a,b = incremental_read(inc_plan,new,stamp),full_read(full_plan,new,stamp)
    required = keys(active(full_plan)); scope = scope_for(new,RULES,scene_hash=SCENE,generation=GEN)
    inc,full=run(scope,"incremental",a,required,stamp),run(scope,"full",b,required,stamp)
    docs,doc_sources=artifacts(scope,stamp)
    return {"before":old,"current":new,"event":event,"inc_plan":inc_plan,"full_plan":full_plan,
            "inc":inc,"full":full,"required":required,"scope":scope,"docs":docs,"doc_sources":doc_sources,
            "stamp":stamp}


def reconcile(c,inc=None,full=None):
    inc=c["inc"] if inc is None else inc;full=c["full"] if full is None else full
    return compare(c["current"],RULES,inc,full,scene_hash=SCENE,generation=GEN,artifacts=c["docs"],page_limit=PAGE)


def gate(c,runner):
    return stage_full(c["current"],RULES,receipts=tuple(r.receipt for r in runner.observations),incremental=c["inc_plan"])


def collect():
    c=baseline();inc,full=c["inc"],c["full"];scope=c["scope"]; stamp=c["stamp"]; required=c["required"]
    variants={}
    def arm(name, *, i=None, f=None):
        i=inc if i is None else i; f=full if f is None else f
        variants[name]={"incremental":i,"full":f,"actual_compare":reconcile(c,i,f),"incremental_gate":gate(c,i),"full_gate":gate(c,f)}
    arm("complete")
    target=full.observations[0]
    roles=target.receipt.role_coverage
    # Equal count wrong structured role: keep original raw PASS, same scope and
    # margin, replace only one observed role with a distinct unrequired one.
    wrong_roles=replace(roles,observed=(roles.observed[0],(roles.observed[1][0],"p113-alien-role")))
    altered=replace(target,receipt=replace(target.receipt,role_coverage=wrong_roles))
    arm("same_count_wrong_role_receipt",f=run(scope,"full",(altered,*full.observations[1:]),required,stamp))
    # An actual separate wrong View swaps two role declarations while leaving
    # all object IDs/count, snapshot/version, scene and generation identical.
    new=c["current"]
    wrong=replace(new,subjects=tuple(replace(s,role="voltage" if s.object_id=="p113-c1" else "counter" if s.object_id=="p113-v1" else s.role) for s in new.subjects))
    wrong_plan=stage_full(wrong,RULES); wrong_rows=active(wrong_plan);wrong_scope=scope_for(wrong,RULES,scene_hash=SCENE,generation=GEN)
    wrong_run=run(wrong_scope,"full",full_read(wrong_plan,wrong,"wrong-role-view"),keys(wrong_rows),"wrong-role-view")
    arm("same_count_wrong_role_view",f=wrong_run)
    arm("wrong_role_relabelled_scope",f=replace(wrong_run,scope=scope))
    local = next(o for o in inc.observations if o.objects==("p113-c1",))
    remaining_i = tuple(o for o in inc.observations if o.receipt.key != local.receipt.key)
    remaining_f = tuple(o for o in full.observations if o.receipt.key != local.receipt.key)
    arm("incremental_local_missing",i=run(scope,"incremental",remaining_i,required,stamp))
    arm("full_local_missing",f=run(scope,"full",remaining_f,required,stamp))
    # Same nominal receipt count hides one exact missing check by duplication.
    arm("duplicate_instead_of_required",i=run(scope,"incremental",(remaining_i[0],*remaining_i),required,stamp))
    arm("same_rule_wrong_generation",f=replace(full,scope=replace(scope,generation=GEN-1)))
    old_plan=stage_full(c["before"],RULES); old_target=next(o for o in incremental_read(old_plan,c["before"],"prior") if o.receipt.key==local.receipt.key)
    arm("stale_prior_receipt",i=run(scope,"incremental",(old_target,*remaining_i),required,stamp))
    reused=replace(target,receipt=replace(target.receipt,evidence=("reference:p113-old",)))
    arm("full_reused_evidence",f=run(scope,"full",(reused,*full.observations[1:]),required,stamp))
    fail=baseline(failing=True)
    return {"case":c,"variants":variants,"wrong_view":wrong,"wrong_plan":wrong_plan,
            "wrong_role_assessment":assess_evidence(altered.receipt),"wrong_role_original":target,"wrong_role_altered":altered,
            "hard_fail_case":fail,"hard_fail_compare":reconcile(fail),"hard_fail_gates":[gate(fail,fail["inc"]),gate(fail,fail["full"])]}


def serialize(value):
    """Pure structured representation; no environment or output path needed."""
    if hasattr(value,"__dataclass_fields__"):
        return {k:serialize(v) for k,v in asdict(value).items()}
    if isinstance(value,dict): return {k:serialize(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)): return [serialize(v) for v in value]
    return value


class P113FreezeReviewTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.x=collect()

    def check_hold(self,name,problem):
        arm=self.x["variants"][name]; result=arm["actual_compare"]
        self.assertEqual((result["state"],result["equivalent"],result["freeze_authorized"]),("HOLD",False,False),name)
        self.assertTrue(any(p[1]==problem for p in result["problems"]),(name,result))
        return arm

    def test_actual_independent_plans_and_same_current_generation_compare(self):
        c=self.x["case"];inc=c["inc"];full=c["full"];a=active(c["inc_plan"]);b=active(c["full_plan"])
        expected={(obj,row[1],row[4],row[0]) for obj,row in CATALOG.items()}
        self.assertEqual({(r["object_id"],r["rule_id"],r["unit"],r["selector"]["roles"][0]) for r in a},expected)
        self.assertEqual(a,b);self.assertEqual([r["object_id"] for r in c["inc_plan"]["reconsider"]],["p113-c1"])
        self.assertEqual(len(c["required"]),4);self.assertEqual((inc.scope.revision,inc.scope.generation),("v2",GEN));self.assertEqual(inc.scope,full.scope)
        self.assertTrue(set(o.source for o in inc.observations).isdisjoint(o.source for o in full.observations))
        self.assertEqual({o.objects[0]:o.margin for o in inc.observations},{"p113-c1":4,"p113-c2":3,"p113-v1":60,"p113-v2":80})
        result=self.x["variants"]["complete"]
        for k in ("incremental_gate","full_gate"):
            self.assertEqual(result[k]["gate"],"READY");self.assertEqual(result[k]["gaps"],[]);self.assertEqual(result[k]["drift"],[])
        review=result["actual_compare"];self.assertEqual((review["state"],review["equivalent"],review["freeze_authorized"],review["evidence_class"],review["comparable_cost"]),("CONDITIONAL_SOFTWARE_READY",True,False,"synthetic",False))
        self.assertIn("real_tool_coverage",review["not_verified"]);self.assertIn("cross_domain_freeze",review["not_verified"])
        self.assertEqual(review["problems"],());self.assertEqual(review["worst_margins"]["incremental"],review["worst_margins"]["full"])

    def test_same_count_wrong_roles_and_relabelled_scope_fail(self):
        assess=self.x["wrong_role_assessment"];old=self.x["wrong_role_original"].receipt;bad=self.x["wrong_role_altered"].receipt
        self.assertEqual((old.verdict,bad.verdict),("PASS","PASS"));self.assertEqual(len(bad.role_coverage.observed),len(bad.role_coverage.required))
        self.assertEqual((assess.coverage,assess.effective_verdict,assess.reason),("INCOMPLETE","UNKNOWN","coverage_incomplete"))
        self.assertEqual((len(assess.missing_roles),len(assess.extra_roles)),(1,1))
        r=self.check_hold("same_count_wrong_role_receipt","check_or_finding_mismatch")
        self.assertEqual(r["full_gate"]["gate"],"BLOCKED");self.assertEqual(r["full_gate"]["gaps"][0]["reason"],"receipt_coverage_incomplete")
        self.assertEqual(len(active(self.x["wrong_plan"])),len(active(self.x["case"]["full_plan"])))
        self.assertNotEqual(keys(active(self.x["wrong_plan"])),self.x["case"]["required"])
        wrong=self.check_hold("same_count_wrong_role_view","scope_mismatch")
        self.assertTrue(any(p[1]=="missed_check" for p in wrong["actual_compare"]["problems"]))
        relabel=self.check_hold("wrong_role_relabelled_scope","unexpected_check")
        self.assertTrue(any(p[1]=="missed_check" for p in relabel["actual_compare"]["problems"]))

    def test_partial_count_duplicate_wrong_generation_and_stale_binding(self):
        c=self.x["case"]
        i=self.check_hold("incremental_local_missing","missed_check");f=self.check_hold("full_local_missing","missed_check")
        self.assertIn(("incremental","missed_check",*next(o.receipt.key for o in c["inc"].observations if o.objects==("p113-c1",))),i["actual_compare"]["problems"])
        self.assertIn(("full","missed_check",*next(o.receipt.key for o in c["full"].observations if o.objects==("p113-c1",))),f["actual_compare"]["problems"])
        self.assertEqual((i["incremental_gate"]["gate"],f["full_gate"]["gate"]),("BLOCKED","BLOCKED"))
        d=self.check_hold("duplicate_instead_of_required","duplicate_check")
        self.assertEqual(len(d["incremental"].observations),len(c["inc"].observations))
        self.assertTrue(any(p[1]=="missed_check" for p in d["actual_compare"]["problems"]))
        gen=self.check_hold("same_rule_wrong_generation","scope_mismatch")
        self.assertEqual(gen["full"].observations,c["full"].observations); self.assertEqual(gen["full"].scope.plan_hash,c["full"].scope.plan_hash)
        self.assertNotEqual(gen["full"].scope.generation,c["full"].scope.generation)
        stale=self.check_hold("stale_prior_receipt","stale_or_missing_binding")
        current=next(o.receipt for o in c["inc"].observations if o.objects==("p113-c1",))
        prior=stale["incremental"].observations[0].receipt
        self.assertEqual((prior.revision,current.revision),("v1","v2"))
        self.assertNotEqual(prior.input_hash,current.input_hash)
        self.check_hold("full_reused_evidence","full_reused_receipt")

    def test_equivalent_hard_fail_not_freeze(self):
        review=self.x["hard_fail_compare"];self.assertEqual((review["state"],review["equivalent"],review["freeze_authorized"]),("HOLD",True,False))
        self.assertTrue(any(p[0]=="quality" and p[1]=="not_pass" for p in review["problems"]))
        self.assertEqual(review["worst_margins"]["incremental"],review["worst_margins"]["full"])
        self.assertTrue(any(x[2]==-2 for x in review["worst_margins"]["full"]))
        self.assertEqual([x["gate"] for x in self.x["hard_fail_gates"]],["BLOCKED","BLOCKED"])
        self.assertEqual(review["evidence_class"],"synthetic");self.assertFalse(review["comparable_cost"])
