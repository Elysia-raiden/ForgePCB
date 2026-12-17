"""全为合成事实；含规则、已提交事件、队列、回执分页与独立重建的跨模块对照。"""
from dataclasses import replace
import unittest

from forgepcb.events import EngineeringEvent, Fact, Snapshot
from forgepcb.freeze_review import (
    Artifact, Observation, Run, STANDARD_ARTIFACTS, compare, receipt_pages, scope_for,
)
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Finding, Usage
from forgepcb.rules import Fragment, Interval, Rule, Selector, Subject, View, committed, stage_full
from forgepcb.verification_queue import VerificationQueue, from_activation


SCENE = digest("fixture:scene")
RULES = (Rule("delay", "v1", "fixture:criterion", Selector(roles=("feedback",)), ("cold",),
              "native", "delay", "us", Interval(100,500), "sim", "fixture:1",
              required_inputs=("stackup","pinlib")),)


def fixture(rev="R1", *, field="model", all_pass=False):
    """R2 只更改第六项的模型、库或叠层事实；共享依赖另有显式绑定。"""
    ids = tuple(f"obj{i}" for i in range(6))
    model = "88" if rev == "R2" and field == "model" else "103"
    sixth = (Fact("model",model,()), Fact("stackup", "99" if rev=="R2" and field=="stackup" else "103", ()),
             Fact("pinlib","98" if rev=="R2" and field=="pinlib" else "103", ()))
    facts = Snapshot("board", rev, "native", sixth + tuple(
        Fact(k, str(130 if all_pass else 99-i) if i<5 else "measure", ("model",) if i==5 else ())
        for i,k in enumerate(ids)))
    return View(facts, "cold", tuple(Subject(k, "feedback", ("A:1","B:2"),
                                           (Fragment("main","logic","L1"),)) for k in ids))


def observe(snapshot, row, suite, *, style="incremental"):
    """两条执行路径使用不同的数据读取方式和原始记录；共享可重现规范输入。"""
    obj = row["object_id"]
    if style == "full":
        raw = {f.object_id: int(f.value_ref) for f in snapshot.facts if f.value_ref != "measure"}
        data = min(raw[k] for k in ("model","stackup","pinlib")) if obj=="obj5" else raw[obj]
    else:
        values = snapshot.index()
        data = int(values[obj].value_ref) if obj!="obj5" else min(
            int(values[n].value_ref) for n in (*values[obj].depends_on, "stackup", "pinlib"))
    step = min(data-row["interval"]["lower"], row["interval"]["upper"]-data)
    evidence = f"{style}:{suite}:{obj}"
    findings = () if step >= 0 else (Finding("timing", (obj,), row["mode"], "delay",
                                             "blocking" if obj=="obj5" else "important", step,"us"),)
    result = CheckResult(snapshot.revision, row["check_id"],row["scope"],"COMPLETED",
                         "FAIL" if findings else "PASS",(evidence,),findings,
                         input_hash=row["input_hash"],output_hash=digest([obj,step]),
                         usage=Usage(cost_micros=3))
    return Observation(result,(obj,),step,evidence)


def run(scope, path, observations, required, *, usage=None, include_next=True):
    first, log = receipt_pages(scope.revision, required, (o.receipt for o in observations))
    pages = (first,)
    if include_next and first["next_cursor"]:
        pages += (log.page(cursor=first["next_cursor"]),)
    return Run(scope, path, path+":run", path+":operator", "fixture:1", (path+":derived",),
               tuple(observations), pages, usage or (Usage(cost_micros=19),), unresolved=())


def artifact_bundle(scope):
    return tuple(Artifact(kind, scope, "synthetic:"+kind, "fixture:1", digest(kind), digest(kind))
                 for kind in STANDARD_ARTIFACTS)


class FreezeReviewTests(unittest.TestCase):
    def test_end_to_end_invalidation_rebuild_and_sixth_critical_issue(self):
        before, after = fixture(), fixture("R2")
        plan_before = stage_full(before, RULES)
        queue = VerificationQueue(before.facts, SCENE)
        def spec(q, row, plan):
            return from_activation(q.snapshot, q.generation, plan, row, owner="owner",
                                    priority=1,budget_micros=20,estimate_micros=3)
        old = {}
        for row in plan_before["activations"]:
            job = queue.request(spec(queue,row,plan_before))
            old[row["object_id"]] = (queue.claim(), observe(before.facts,row,"before"))
            if row["object_id"] != "obj5":
                self.assertEqual(queue.finish(job.job_id,old[row["object_id"]][1].receipt),"ACCEPTED")
        event = EngineeringEvent("E1","OP1",1,"independent-model-update",before.facts,after.facts)
        self.assertEqual(set(queue.committed(event).observe_ids), {"model","obj5"})
        inc_plan = committed(event,before,after,RULES)
        self.assertEqual([r["object_id"] for r in inc_plan["reconsider"]],["obj5"])
        old_job, stale = old["obj5"]
        self.assertEqual(queue.get(old_job.job_id).state, "CANCELLED")
        self.assertEqual(queue.finish(old_job.job_id,stale.receipt), "stale_binding")
        current = []
        for row in inc_plan["activations"]:
            job = queue.request(spec(queue,row,inc_plan))
            obj = row["object_id"]
            old_job,prior = old[obj]
            if obj == "obj5":
                self.assertFalse(queue.reference(old_job.job_id,job.job_id))
                self.assertEqual(queue.claim().job_id,job.job_id)
                observed = observe(after.facts,row,"after")
                self.assertEqual(queue.finish(job.job_id,observed.receipt),"ACCEPTED")
            else:
                self.assertTrue(queue.reference(old_job.job_id,job.job_id))
                self.assertEqual(queue.get(job.job_id).state,"REFERENCED")
                # 队列已核实 R04a 依赖并签收显式引用；测试记录同样的独立证据定位。
                observed = replace(prior, receipt=replace(prior.receipt, revision="R2", evidence=(
                    *prior.receipt.evidence, "reference:"+old_job.job_id),
                    usage=Usage(cost_micros=0,elapsed_ms=0)))
            current.append(observed)
        self.assertEqual(queue.barrier(after,RULES,observed_scene_ref=SCENE)["state"],"BLOCKED")

        independent_plan = stage_full(after,RULES)
        full = [observe(after.facts,row,"fresh",style="full") for row in independent_plan["activations"]]
        required = [o.receipt.key for o in full]
        scope = scope_for(after,RULES,scene_hash=SCENE,generation=queue.generation)
        a,b = run(scope,"incremental",current,required), run(scope,"full",full,required)
        self.assertEqual(a.pages[0]["totals"],dict(blocking=1,important=5,suggestion=0))
        self.assertEqual(a.pages[0]["omitted_range"],(6,6))
        self.assertTrue(a.pages[0]["items"][0]["evidence"])
        def reconcile(inc):
            return compare(after,RULES,inc,b,scene_hash=SCENE,generation=queue.generation,
                           artifacts=artifact_bundle(scope))
        review = reconcile(a)
        self.assertTrue(review["equivalent"])  # 两条流水同样失败，不等于可过门
        self.assertEqual(review["state"],"HOLD")
        self.assertEqual(review["worst_margins"]["full"],(("delay","us",-12),))

        index = next(i for i,r in enumerate(current) if r.objects==("obj5",))
        omitted = current[:index] + current[index+1:]
        missed = reconcile(run(scope,"incremental",omitted,required))
        self.assertFalse(missed["equivalent"])
        self.assertTrue(any(p[1]=="missed_check" for p in missed["problems"]))
        stale_accepted = current[:index] + [stale] + current[index+1:]
        mixed = reconcile(run(scope,"incremental",stale_accepted,required))
        self.assertTrue(any(p[1]=="stale_or_missing_binding" for p in mixed["problems"]))
        tampered = replace(a,pages=(dict(a.pages[0],totals=dict(blocking=0,important=5,suggestion=0)),
                                    a.pages[1]))
        self.assertFalse(reconcile(tampered)["equivalent"])
        self.assertFalse(reconcile(replace(a,pages=(a.pages[0],dict(a.pages[1],items=[]))))["equivalent"])

    def test_shared_stackup_or_library_changes_invalidate_every_activation(self):
        before = fixture()
        for field in ("stackup","pinlib"):
            after = fixture("R2",field=field)
            e = EngineeringEvent("e","op",1,"fact-update",before.facts,after.facts)
            a,b = committed(e,before,after,RULES),stage_full(after,RULES)
            self.assertEqual(len(a["reconsider"]),6)
            self.assertEqual(a["activations"],b["activations"])
            self.assertTrue(all(r["input_hash"] != s["input_hash"] for r,s in zip(
                stage_full(before,RULES)["activations"],b["activations"])))

    def test_exact_snapshot_generation_provenance_and_margins(self):
        view = fixture(all_pass=True)
        s = scope_for(view,RULES,scene_hash=SCENE,generation=1)
        plan = stage_full(view,RULES)
        a,b = ([observe(view.facts,row,"both",style=style) for row in plan["activations"]]
               for style in ("incremental","full"))
        keys = [o.receipt.key for o in a]
        inc,fresh = run(s,"incremental",a,keys),run(s,"full",b,keys)
        def reconcile(full):
            return compare(view,RULES,inc,full,scene_hash=SCENE,generation=1,
                           artifacts=artifact_bundle(s))
        self.assertTrue(reconcile(fresh)["equivalent"])
        for craft in (
            replace(fresh,scope=replace(s,scene_hash=digest("scene-drift"))),
            replace(fresh,scope=replace(s,generation=2)),
            replace(fresh,scope=replace(s,plan_hash=digest("new-rules"))),
            replace(fresh,lineage=inc.lineage), replace(fresh,reviewer=inc.reviewer),
            replace(fresh,open_work=(keys[0],)),
            replace(fresh,pages=()),
        ):
            with self.subTest(craft=craft.path):
                self.assertFalse(reconcile(craft)["equivalent"])
        counterexamples = (replace(b[0],margin=b[0].margin+1),replace(b[0],margin=None),
                           replace(b[0],source=a[0].source),replace(b[0],objects=("alien",)),
                           replace(b[0],receipt=replace(b[0].receipt,output_hash="UNKNOWN")),
                           replace(b[0],receipt=replace(b[0].receipt,evidence=("reference:old",))))
        for altered in counterexamples:
            self.assertFalse(reconcile(run(s,"full",[altered,*b[1:]],keys))["equivalent"])

    def test_fixture_readiness_not_freeze_artifacts_and_cost_quality(self):
        view = fixture(all_pass=True)
        s = scope_for(view,RULES,scene_hash=SCENE,generation=1)
        rows = stage_full(view,RULES)["activations"]
        a,b = ([observe(view.facts,row,"known",style=style) for row in rows]
               for style in ("incremental","full"))
        keys = [o.receipt.key for o in a]
        usage = (Usage("DESIGN",cost_micros=10),Usage("FALLBACK",cost_micros=3),
                 Usage("TOOL",cost_micros=7),Usage("RESCUE",cost_micros=8))
        inc,fresh = run(s,"incremental",a,keys,usage=usage),run(s,"full",b,keys)
        artifacts = artifact_bundle(s)
        def reconcile(inc=inc, artifacts=artifacts):
            return compare(view,RULES,inc,fresh,scene_hash=SCENE,generation=1,artifacts=artifacts)
        normal = reconcile()
        self.assertEqual(normal["state"],"CONDITIONAL_SOFTWARE_READY")
        self.assertFalse(normal["freeze_authorized"])
        self.assertEqual(normal["evidence_class"],"synthetic")
        self.assertIn("real_tool_coverage", normal["not_verified"])
        partial = replace(a[0], receipt=replace(a[0].receipt, gap="缺少必检覆盖"))
        inadequate = reconcile(run(s, "incremental", [partial, *a[1:]], keys, usage=usage))
        self.assertEqual(inadequate["state"], "HOLD")
        self.assertFalse(inadequate["equivalent"])
        self.assertIn(("quality", "not_pass", *partial.receipt.key), inadequate["problems"])
        for historical in (None, ("pending:unresolved-design-issue",)):
            self.assertEqual(reconcile(replace(inc,unresolved=historical))["state"],"HOLD")
        self.assertFalse(normal["comparable_cost"])
        self.assertEqual(normal["accounting"]["incremental"]["cost_micros"],28)
        self.assertEqual(normal["accounting"]["incremental"]["calls_by_category"]["RESCUE"],1)
        for wrong in (artifacts[1:], (*artifacts,artifacts[0]), (
            replace(artifacts[0],observed_sha256=digest("tampered")),*artifacts[1:])):
            gap = reconcile(artifacts=wrong)
            self.assertTrue(gap["equivalent"])
            self.assertEqual(gap["state"],"HOLD")
            self.assertFalse(gap["comparable_cost"])
        with_core = reconcile(replace(inc,usage=(*usage,Usage("CORE_CHANGE"))))
        self.assertEqual(with_core["state"],"HOLD")
        self.assertEqual(with_core["accounting"]["incremental"]["review_class"],"REGRESSION_ONLY")
        self.assertEqual(with_core["accounting"]["incremental"]["cost_micros"],"UNKNOWN")
