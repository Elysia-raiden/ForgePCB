"""真实 VerificationQueue 的结果、通知、代次、归档经新只读入口投影。"""
from dataclasses import replace
import unittest

from forgepcb import events, finding_digest as digest
from forgepcb.receipts import CheckResult, Finding, RoleCoverage
from forgepcb.verification_queue import Request, VerificationQueue


A = "物理部件-01"
B = "物理部件-1"
C = "相邻器件"


def snap(revision="r0", *, a="a0", scene="unchanged", kind="logical", project="样例工程"):
    return events.Snapshot(project, revision, kind, (
        events.Fact(A,a,()), events.Fact(B,"b0",()), events.Fact(C,"c0",(A,)),
        events.Fact("标题仅显示",scene,()),
    ))


def issue(*, obj=(A,), severity="blocking", mode="运行", cause="越界"):
    return Finding("已验规则",obj,mode,cause,severity)


def request(q, key=("checker","scope"), roots=(A,), *, runtime=None, missing=()):
    binding = events.Binding(q.snapshot,*key,"tool:v1",tuple(roots),q.generation)
    return Request(binding, 1, 10, 2, "owner", "review", missing=missing, runtime_epoch=runtime)


def enqueue(q, spec=None, *, retry=False):
    return q.request(spec if spec is not None else request(q),retry=retry)


def receipt(job, verdict, *, findings=(), rechecked=(), gap="", roles=None):
    return CheckResult(job.request.binding.snapshot.revision,*job.request.key,
                       "ERROR" if verdict=="ERROR" else "COMPLETED",
                       "UNKNOWN" if verdict=="ERROR" else verdict,
                       ("真实签收证据:"+job.job_id,) if verdict in ("PASS","FAIL") else (),
                       findings,rechecked,gap,input_hash=job.request.input_hash,role_coverage=roles)


def done(q, job, verdict, **kw):
    running = q.claim()
    if running.job_id != job.job_id:
        raise AssertionError("要核对真实领取顺序")
    result = receipt(running, verdict, **kw)
    if q.finish(running.job_id,result) != "ACCEPTED":
        raise AssertionError("正常测试必须真正签收上游回执")
    return result


def read(q, **kw):
    return digest.page(q,**(dict(snapshot=q.snapshot,generation=q.generation)|kw))


def edit(q, after, number=1):
    q.committed(events.EngineeringEvent(f"e{number}",f"op{number}",number,"改变输入",
                                       q.snapshot,after,None if number==1 else f"e{number-1}"))


def rows(report, category):
    return tuple(i for i in report.items if i.category==category)


class FindingDigestTests(unittest.TestCase):
    def setUp(self):
        self.q = VerificationQueue(snap(),"现场证据",namespace="测试-实际队列")

    def test_open_duplicates_escalation_tool_exception_actual_notices_and_no_write(self):
        q = self.q
        original = enqueue(q)
        first = issue(severity="important")
        strong = issue()
        r1 = done(q,original,"FAIL",findings=(first,first))
        retry = enqueue(q,original.request,retry=True)
        done(q,retry,"FAIL",findings=(first,))
        severe = enqueue(q,original.request,retry=True)
        done(q,severe,"FAIL",findings=(strong,))
        tool = enqueue(q,original.request,retry=True)
        error = done(q,tool,"ERROR")
        qfinish = q.get(tool.job_id)
        before = (q.snapshot,q.generation,q.notifications,q.archive,qfinish)
        show = read(q)
        current, = rows(show,"design_failure")
        self.assertEqual((current.finding_id,current.objects,current.severity),
                         (first.finding_id,(A,),"blocking"))
        self.assertEqual(current.origin.job_id,severe.job_id)
        self.assertEqual(current.state,"open")
        fault, = rows(show,"execution_error")
        self.assertEqual((fault.reason,fault.origin.job_id),("tool_error",tool.job_id))
        self.assertEqual([(n.event,n.severity) for n in current.notices],[("open","important"),
                                                                         ("escalated","blocking")])
        self.assertEqual([n.event for n in fault.notices],["tool_error"])
        self.assertEqual([n["event"] for n in q.notifications],["open","escalated","tool_error"])
        self.assertEqual(dict(show.severity_totals),{"blocking":1,"important":0,"suggestion":0})
        self.assertEqual(dict(show.category_totals)["execution_error"],1)
        self.assertEqual(read(q),show)
        self.assertEqual((q.snapshot,q.generation,q.notifications,q.archive,q.get(tool.job_id)),before)
        self.assertEqual(r1.findings,(first,first))
        self.assertEqual(error.execution,"ERROR")

    def test_out_of_scope_close_does_not_hide_signed_escalation_or_fake_reopening(self):
        q = self.q
        low, high = issue(severity="important"), issue()
        first = enqueue(q, request(q, roots=(A, C)))
        done(q, first, "FAIL", findings=(low,))
        unrelated = enqueue(q, request(q, roots=(B, C)))
        done(q, unrelated, "PASS", rechecked=(low.finding_id,))
        pending, = rows(read(q), "design_failure")
        self.assertEqual((pending.state, pending.origin.job_id), ("pending_recheck", first.job_id))

        stronger = enqueue(q, first.request)
        measured = done(q, stronger, "FAIL", findings=(high,))
        # 旧队列只按显示范围，误认为上一条 PASS 已关闭这个不同根的违规。
        self.assertEqual([n["event"] for n in q.notifications], ["open", "reopened"])
        before = (q.notifications, q.archive, tuple(q._receipts.items()), tuple(q._timeline))
        show = read(q)
        current, = rows(show, "design_failure")
        self.assertEqual((current.state, current.severity, current.evidence),
                         ("open", "blocking", measured.evidence))
        self.assertEqual((current.origin.job_id, current.origin.sequence, current.origin.roots),
                         (stronger.job_id, 3, first.request.binding.roots))
        self.assertEqual([(n.event, n.severity, n.origin.job_id, n.origin.sequence) for n in current.notices],
                         [("open", "important", first.job_id, 1), ("escalated", "blocking", stronger.job_id, 3)])
        self.assertEqual(read(q), show)
        self.assertEqual((q.notifications, q.archive, tuple(q._receipts.items()), tuple(q._timeline)), before)

        repeated = enqueue(q, first.request, retry=True)
        done(q, repeated, "FAIL", findings=(high, high))
        repeat, = rows(read(q), "design_failure")
        self.assertEqual(repeat.notices, current.notices)
        self.assertEqual(repeat.origin.job_id, repeated.job_id)

        fixed = enqueue(q, first.request, retry=True)
        done(q, fixed, "PASS", rechecked=(low.finding_id,))
        self.assertEqual(rows(read(q), "design_failure"), ())
        q.refresh_generation(2)
        new = enqueue(q, request(q, roots=(A, C)))
        done(q, new, "FAIL", findings=(high,))
        reopened, = rows(read(q), "design_failure")
        self.assertEqual(reopened.notices[:-1], current.notices)
        recent = reopened.notices[-1]
        self.assertEqual((recent.event, recent.origin.job_id, recent.origin.sequence, recent.origin.generation),
                         ("reopened", new.job_id, 6, 2))

    def test_same_finding_with_another_open_scope_keeps_a_single_lifecycle(self):
        q = self.q
        low, high = issue(severity="important"), issue()
        one = enqueue(q, request(q, key=("checker", "first"), roots=(A,)))
        done(q, one, "FAIL", findings=(low,))
        two = enqueue(q, request(q, key=("checker", "second"), roots=(A, C)))
        done(q, two, "FAIL", findings=(low,))
        fixed = enqueue(q, one.request, retry=True)
        done(q, fixed, "PASS", rechecked=(low.finding_id,))
        old, = rows(read(q), "design_failure")
        self.assertEqual(old.origin.job_id, two.job_id)
        self.assertEqual([n.event for n in old.notices], ["open"])
        stronger = enqueue(q, one.request, retry=True)
        done(q, stronger, "FAIL", findings=(high,))
        now, = rows(read(q), "design_failure")
        self.assertEqual({o.job_id for o in now.scope_origins}, {stronger.job_id, two.job_id})
        self.assertEqual([(n.event, n.origin.job_id) for n in now.notices],
                         [("open", one.job_id), ("escalated", stronger.job_id)])

    def test_job_late_pass_after_edit_is_archived_and_only_real_current_recheck_resolves(self):
        q = self.q
        failure = issue()
        old = enqueue(q)
        done(q,old,"FAIL",findings=(failure,))
        pending = enqueue(q,old.request,retry=True)
        self.assertEqual(q.claim().job_id,pending.job_id)
        edit(q,snap("r1",a="changed"))
        self.assertEqual(q.finish(pending.job_id,receipt(pending,"PASS",rechecked=(failure.finding_id,))),
                         "stale_binding")
        stale, = rows(read(q),"stale")
        self.assertEqual(stale.reason,"version_or_generation_changed")
        open_old, = rows(read(q),"design_failure")
        self.assertEqual(open_old.state,"pending_recheck")
        self.assertEqual(open_old.origin.revision,"r0")
        new = enqueue(q)
        done(q,new,"PASS")
        self.assertEqual(rows(read(q),"design_failure")[0].state,"pending_recheck")
        incomplete = enqueue(q,new.request,retry=True)
        done(q,incomplete,"PASS",rechecked=(failure.finding_id,),gap="只覆盖一半")
        evidence = read(q)
        self.assertEqual(rows(evidence,"coverage_gap")[0].reason,"coverage_incomplete")
        self.assertEqual(len(rows(evidence,"design_failure")),1)
        rebuilt = enqueue(q,new.request,retry=True)
        done(q,rebuilt,"PASS",rechecked=(failure.finding_id,))
        self.assertEqual(read(q).items,())
        self.assertEqual(read(q).state,"CURRENT")  # 这不是工程 PASS。
        self.assertEqual(len(q.archive),1)

    def test_covered_scope_two_origins_wrong_root_and_real_recheck_never_cross_close(self):
        q = self.q
        one = issue(obj=(A,C))
        p = enqueue(q,request(q,key=("checker","范一"),roots=(C,)))
        done(q,p,"FAIL",findings=(one,))
        other = enqueue(q,request(q,key=("checker","范二"),roots=(A,C)))
        done(q,other,"FAIL",findings=(one,))
        view = read(q)
        active, = rows(view,"design_failure")
        self.assertEqual(active.objects,(A,C))
        self.assertEqual(active.checks,(("checker","范一"),("checker","范二")))
        self.assertEqual(len(active.scope_origins),2)
        self.assertEqual(dict(view.severity_totals)["blocking"],1)

        # 相同 check_id/scope 文字、同一原代次，但更换实际对象根，不能宣布原范围关闭。
        wrong = enqueue(q,request(q,key=p.request.key,roots=(B,)))
        w = done(q,wrong,"PASS",rechecked=(one.finding_id,))
        self.assertEqual(w.rechecked,(one.finding_id,))  # 显示层没有改原回执。
        still, = rows(read(q),"design_failure")
        self.assertEqual(still.checks,active.checks)
        self.assertEqual({x.job_id for x in still.scope_origins},{p.job_id,other.job_id})
        yes = enqueue(q,request(q,key=p.request.key,roots=(C,)))
        done(q,yes,"PASS",rechecked=(one.finding_id,))
        remainder, = rows(read(q),"design_failure")
        self.assertEqual(remainder.checks,(other.request.key,))
        second = enqueue(q,other.request,retry=True)
        done(q,second,"PASS",rechecked=(one.finding_id,))
        self.assertEqual(read(q).items,())

    def test_same_named_check_scope_with_two_distinct_roots_does_not_overwrite(self):
        q = self.q
        first = issue(severity="blocking")
        weaker = issue(severity="important")
        a = enqueue(q,request(q,roots=(A,)))
        done(q,a,"FAIL",findings=(first,))
        b = enqueue(q,request(q,roots=(B,)))
        done(q,b,"FAIL",findings=(weaker,))
        has_both, = rows(read(q),"design_failure")
        self.assertEqual(has_both.severity,"blocking")
        self.assertEqual(has_both.state,"pending_recheck")
        self.assertEqual({o.roots for o in has_both.scope_origins},{(A,),(B,)})
        b_fixed = enqueue(q,b.request,retry=True)
        done(q,b_fixed,"PASS",rechecked=(first.finding_id,))
        old_only, = rows(read(q),"design_failure")
        self.assertEqual(old_only.origin.job_id,a.job_id)
        self.assertEqual(old_only.scope_origins[0].roots,(A,))
        self.assertEqual(old_only.severity,"blocking")
        a_fixed = enqueue(q,request(q,roots=(A,)))
        done(q,a_fixed,"PASS",rechecked=(first.finding_id,))
        self.assertEqual(read(q).items,())
        check_again = enqueue(q,a_fixed.request,retry=True)
        done(q,check_again,"FAIL",findings=(first,))
        reopened, = rows(read(q),"design_failure")
        self.assertIn("reopened",[n.event for n in reopened.notices])

    def test_refresh_same_revision_and_wrong_inputs_are_not_current_confirmation(self):
        q = self.q
        oid = issue()
        old = enqueue(q,request(q,runtime=1))
        done(q,old,"FAIL",findings=(oid,))
        retry = enqueue(q,old.request,retry=True)
        q.claim()
        q.refresh_generation(2,scene_ref="另现场")
        self.assertEqual(q.finish(retry.job_id,receipt(retry,"PASS",rechecked=(oid.finding_id,))),
                         "stale_binding")
        before = read(q)
        self.assertEqual(rows(before,"design_failure")[0].state,"pending_recheck")
        for wrong in (dict(generation=1),dict(snapshot=snap(project="别项目")),dict(snapshot=snap(a="同名错版")),
                      dict(snapshot=snap(kind="native"))):
            got = read(q,**wrong)
            self.assertEqual((got.state,got.items,got.severity_totals),("UNKNOWN",(),()))
        fresh = enqueue(q,request(q,runtime=2))
        q.claim()
        wrong = replace(receipt(fresh,"PASS",rechecked=(oid.finding_id,)),input_hash="重包旧输入")
        self.assertEqual(q.finish(fresh.job_id,wrong),"input_mismatch")
        blocked = read(q)
        self.assertEqual(rows(blocked,"stale")[0].reason,"input_mismatch")
        self.assertEqual(len(rows(blocked,"design_failure")),1)
        self.assertEqual(q.finish(fresh.job_id,receipt(fresh,"PASS",rechecked=(oid.finding_id,))),"ACCEPTED")
        self.assertEqual(read(q).items,())

    def test_runtime_rebinding_at_same_revision_and_generation_does_not_clear_old_claims(self):
        q = self.q
        f = issue()
        previous = enqueue(q,request(q,runtime=1))
        done(q,previous,"FAIL",findings=(f,))
        late = enqueue(q,previous.request,retry=True)
        q.claim()
        new = enqueue(q,request(q,runtime=2))
        self.assertEqual(q.get(late.job_id).reason,"runtime_inputs_changed")
        self.assertEqual(q.finish(late.job_id,receipt(late,"PASS",rechecked=(f.finding_id,))),
                         "not_current_running")
        viewed = read(q)
        self.assertEqual(rows(viewed,"design_failure")[0].state,"pending_recheck")
        self.assertEqual(rows(viewed,"coverage_gap")[0].origin.job_id,new.job_id)
        done(q,new,"PASS",rechecked=(f.finding_id,))
        self.assertEqual(read(q).items,())

    def test_out_of_order_completion_and_same_receipt_object_retry_keep_receipt_origins(self):
        q = self.q
        f,g = issue(obj=(A,)),issue(obj=(B,))
        first = enqueue(q,request(q,key=("c1","scope1"),roots=(A,)))
        second = enqueue(q,request(q,key=("c2","scope2"),roots=(B,)))
        self.assertEqual(q.claim().job_id,first.job_id)
        self.assertEqual(q.claim().job_id,second.job_id)
        r2 = receipt(second,"FAIL",findings=(g,))
        self.assertEqual(q.finish(second.job_id,r2),"ACCEPTED")
        r1 = receipt(first,"FAIL",findings=(f,))
        self.assertEqual(q.finish(first.job_id,r1),"ACCEPTED")
        again = enqueue(q,second.request,retry=True)
        self.assertEqual(q.claim().job_id,again.job_id)
        self.assertEqual(q.finish(again.job_id,r2),"ACCEPTED")
        visible = {it.objects:it for it in read(q).items}
        self.assertEqual(visible[(B,)].origin.job_id,again.job_id)
        self.assertEqual(visible[(B,)].origin.sequence,3)
        self.assertEqual(visible[(B,)].notices[0].origin.job_id,second.job_id)
        self.assertEqual(visible[(B,)].notices[0].origin.sequence,1)
        self.assertEqual(visible[(A,)].origin.sequence,2)

    def test_true_fail_and_coverage_gap_coexist_and_role_mismatch_never_resolves(self):
        q = self.q
        f = issue()
        initial = enqueue(q)
        done(q,initial,"FAIL",findings=(f,),gap="缺另一工况")
        got = read(q)
        self.assertEqual(rows(got,"design_failure")[0].state,"open")
        self.assertEqual(rows(got,"coverage_gap")[0].reason,"coverage_incomplete")
        attempt = enqueue(q,initial.request,retry=True)
        q.claim()
        wrong_role = RoleCoverage("旧需求","现需求",(("端口","电源"),),(("端口","电源"),))
        self.assertEqual(q.finish(attempt.job_id,receipt(attempt,"PASS",rechecked=(f.finding_id,),roles=wrong_role)),
                         "stale_result")
        got = read(q)
        self.assertEqual(rows(got,"stale")[0].reason,"stale_result")
        self.assertEqual(len(rows(got,"design_failure")),1)
        partial = RoleCoverage("现需求","现需求",(("端口","电源"),),())
        self.assertEqual(q.finish(attempt.job_id,receipt(attempt,"PASS",rechecked=(f.finding_id,),roles=partial)),
                         "ACCEPTED")
        got = read(q)
        self.assertEqual(len(rows(got,"coverage_gap")),1)
        self.assertEqual(len(rows(got,"design_failure")),1)

    def test_pages_preserve_full_severity_and_omit_count_before_cut_and_stale_cursor(self):
        q = self.q
        job = enqueue(q)
        # 字符串脚号式 ID 01/1 分开；同对象规则的不同模式和原因不折叠。
        rows_in = (issue(obj=(A,)),issue(obj=(B,)),issue(obj=(A,),mode="启动"),
                   issue(obj=(A,),cause="连接",severity="important"),
                   issue(obj=(C,),severity="suggestion"))
        done(q,job,"FAIL",findings=rows_in[::-1]+(rows_in[0],))
        wait = enqueue(q,request(q,key=("另检查","其范围"),missing=("模型",)))
        self.assertEqual(wait.state,"WAITING")
        front = read(q,limit=2)
        self.assertEqual(dict(front.severity_totals),{"blocking":3,"important":1,"suggestion":1})
        self.assertEqual(dict(front.category_totals)["coverage_gap"],1)
        self.assertEqual(dict(front.omitted_severity),{"blocking":1,"important":1,"suggestion":1})
        self.assertEqual(front.omitted,4)
        back = read(q,limit=2,cursor=front.next_cursor)
        self.assertEqual(back.severity_totals,front.severity_totals)
        self.assertEqual(dict(back.omitted_severity)["blocking"],2)
        rest = read(q,limit=2,cursor=back.next_cursor)
        self.assertIsNone(rest.next_cursor)
        ids = [x.finding_id for x in (*front.items,*back.items,*rest.items) if x.finding_id]
        self.assertEqual(len(ids),len(set(ids)))
        self.assertEqual(set(ids),{f.finding_id for f in rows_in})
        self.assertEqual(read(q,limit=3,cursor=front.next_cursor).reason,"stale_cursor")
        q.refresh_generation(2)
        self.assertEqual(read(q,limit=2,cursor=front.next_cursor).reason,"stale_cursor")

    def test_legitimate_reference_is_observed_but_cannot_close_and_gap_blocks_view(self):
        q = self.q
        f = issue()
        old = enqueue(q)
        done(q,old,"FAIL",findings=(f,))
        edit(q,snap("r1",scene="仅显示名变化"))
        new = enqueue(q)
        self.assertTrue(q.reference(old.job_id,new.job_id))
        item, = rows(read(q),"design_failure")
        self.assertEqual((item.origin.state,item.origin.revision),("REFERENCED","r1"))
        self.assertEqual(len(item.notices),1)
        bad = events.EngineeringEvent("缺下一号","op-gap",3,"测试",q.snapshot,
                                      snap("r3",a="a3"),"e2")
        with self.assertRaises(ValueError):
            q.committed(bad)
        gap = read(q)
        self.assertEqual((gap.state,gap.reason,gap.items),("UNKNOWN","sequence_gap",()))
