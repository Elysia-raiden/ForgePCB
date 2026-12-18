"""Q43-C01：真实 EventLog、真实快照、独立检查点；无外部工程或客户端。"""
from dataclasses import asdict, replace
import json
import unittest
from unittest.mock import PropertyMock, patch

from forgepcb import event_delta as delta, events


PROJECT = "工程 43"
PUBLIC = ("a", "b", "c")
HIDDEN = "禁止对象"
NATIVE = "原生对象"
SECRET = "原始事实不可交付"


def snapshot(revision, objects, *, domain="logical", project=PROJECT):
    # 事实中包含显示/敏感正文替身；读游标只交付获准稳定 ID 与所见变化类别。
    return events.Snapshot(project, revision, domain,
                           tuple(events.Fact(key, ref, ()) for key, ref in objects.items()))


def push(log, target, label):
    previous = log.events
    event = events.EngineeringEvent(label, "operation-"+label, len(previous)+1, "cause-"+label,
                                    log.head(target.snapshot_kind), target,
                                    previous[-1].event_id if previous else None)
    log.append(event)
    return event


def scope(window, allowed=PUBLIC, reader="获准读取者", generation=1):
    return delta.Access(reader, generation, window, tuple(allowed))


def open_test():
    l0 = snapshot("L0", {"a":"0", "b":"0", HIDDEN: SECRET+"0"})
    n0 = snapshot("N0", {NATIVE:"0", "a":"other-domain"}, domain="native")
    l1 = snapshot("L1", {"a":"1", "b":"0", "c":"0", HIDDEN:SECRET+"1"})
    n1 = snapshot("N1", {NATIVE:"1", "a":"changed-native"}, domain="native")
    l2 = snapshot("L2", {"a":"0", "c":"0", HIDDEN:SECRET+"2"})
    l3 = snapshot("L3", {"a":"0", "c":"0", HIDDEN:SECRET+"3"})
    log = events.EventLog(l0, n0)
    e1 = push(log,l1,"逻辑-1")
    e2 = push(log,n1,"只读域外事件")
    e3 = push(log,l2,"逻辑-2")
    push(log,l3,"只含隐藏修改")
    return log, l0, l1, l2, l3, n0, n1, (e1,e2,e3)


def window(start, end):
    return delta.Window(delta.Anchor.of(start), delta.Anchor.of(end))


class EventDeltaTests(unittest.TestCase):
    def assert_closed(self, result, state, reason):
        self.assertEqual((result.status,result.reason),(state,reason))
        self.assertEqual(result.changes,())
        self.assertIsNone(result.next_cursor)
        self.assertIsNone(result.complete_through)

    def test_real_domain_pagination_preserves_order_deletion_and_aba_without_changes_to_log(self):
        log,l0,_,_,l3,n0,n1,by_event = open_test()
        start,end = window(l0,l3),window(n0,n1)
        seal = log.checkpoint
        original, original_events = log.dumps(), log.events
        query = dict(current_access=scope(start),trusted_checkpoint=seal,limit=1)
        trace = []
        cursor = None
        for _ in range(4):
            page = delta.read(log,start,cursor=cursor,**query)
            self.assertEqual(page,delta.read(log,start,cursor=cursor,**query))
            self.assertEqual(page.status,"READ")
            self.assertEqual(len(page.changes),1)
            trace.extend(page.changes)
            cursor = page.next_cursor
        self.assertIsNone(cursor)
        self.assertEqual(page.complete_through,delta.Anchor.of(l3))
        self.assertEqual([(c.object_id,c.kind,c.event_id,c.revision) for c in trace],
                         [("a","updated","逻辑-1","L1"),("c","added","逻辑-1","L1"),
                          ("a","updated","逻辑-2","L2"),("b","deleted","逻辑-2","L2")])
        actual = []
        for event in (by_event[0],by_event[2]):
            actual.extend((event.event_id,k) for k in event.record()["changed_ids"] if k in PUBLIC)
        self.assertEqual([(c.event_id,c.object_id) for c in trace],actual)
        text = json.dumps([asdict(c) for c in trace],ensure_ascii=False)
        for hidden in (HIDDEN,SECRET,"只含隐藏修改","只读域外事件","cause","operation"):
            self.assertNotIn(hidden,text)
        # 同样字符串 ID 在另一个快照域也存在，绝不可把相邻逻辑域的授权搬过去。
        native = delta.read(log,end,current_access=scope(end, (NATIVE,)),trusted_checkpoint=seal)
        self.assertEqual([(c.object_id,c.event_id) for c in native.changes],[(NATIVE,"只读域外事件")])
        self.assertEqual(log.events,original_events)
        self.assertEqual(log.dumps(),original)
        self.assertEqual(log.checkpoint,seal)
        self.assertEqual(log.head("logical"),l3)
        self.assertEqual(log.head("native"),n1)

    def test_current_access_narrow_revoke_and_regrant_do_not_reuse_cursor(self):
        log,l0,_,_,l3,*_ = open_test()
        w, seal = window(l0,l3),log.checkpoint
        query = dict(trusted_checkpoint=seal,limit=1)
        access = scope(w)
        first = delta.read(log,w,current_access=access,**query)
        cursor = first.next_cursor
        self.assertIsNotNone(cursor)
        # 先看当下许可，再接触可能敏感的日志。
        with patch.object(events.EventLog,"checkpoint",new_callable=PropertyMock,
                          side_effect=AssertionError("撤权不得访问原件")):
            self.assert_closed(delta.read(log,w,current_access=None,cursor=cursor,**query),
                               "BLOCKED","access_revoked_or_missing")
        for new in (scope(w,("b",)),scope(w,generation=2),scope(w,reader="其他读取者")):
            self.assert_closed(delta.read(log,w,current_access=new,cursor=cursor,**query),
                               "STALE","cursor_binding_mismatch")
        narrow = delta.read(log,w,current_access=scope(w,("b",)),**query)
        self.assertEqual([(r.object_id,r.kind) for r in narrow.changes],[("b","deleted")])
        self.assertIsNone(narrow.next_cursor)
        self.assertEqual(narrow.complete_through,w.through)
        self.assertEqual(delta.read(log,w,current_access=scope(w,reversed(PUBLIC)),**query),first)
        wrong = scope(window(l3,l3))
        self.assert_closed(delta.read(log,w,current_access=wrong,**query),
                           "BLOCKED","access_window_mismatch")

    def test_missing_sequence_never_treated_as_empty_and_rebuilt_verified_history_is_usable(self):
        log,l0,_,_,l3,*_ = open_test()
        w = window(l0,l3)
        payload, seal = log.dumps(),log.checkpoint
        access = scope(w)
        valid = delta.read(log,w,current_access=access,trusted_checkpoint=seal,limit=1)
        attempted = events.EngineeringEvent("取不到的中间号之后","错序-操作",len(log.events)+2,
                                            "异步-来源",l3,snapshot("L4",{"c":"5"}),
                                            log.events[-1].event_id)
        with self.assertRaises(ValueError):
            log.append(attempted)
        self.assert_closed(delta.read(log,w,current_access=access,trusted_checkpoint=seal),
                           "BLOCKED","history_not_replayable")
        self.assert_closed(delta.read(log,w,current_access=access,trusted_checkpoint=seal,limit=1,
                                      cursor=valid.next_cursor),"BLOCKED","history_not_replayable")
        rebuilt = events.EventLog.loads(payload,expected=seal)
        actual = delta.read(rebuilt,w,current_access=access,trusted_checkpoint=seal,limit=1)
        self.assertEqual(actual,valid)
        next_page = delta.read(rebuilt,w,current_access=access,trusted_checkpoint=seal,limit=1,
                               cursor=actual.next_cursor)
        self.assertEqual(next_page.changes[0].object_id,"c")
        self.assertEqual(rebuilt.dumps(),payload)
        self.assertEqual(log.head("logical"),l3)

    def test_rebuild_after_gap_replays_missing_domain_interleave_before_new_window(self):
        broken,l0,_,_,l3,n0,n1,_ = open_test()
        prefix, prefix_hash = broken.dumps(),broken.checkpoint
        old_w = window(l0,l3)
        saved_cursor = delta.read(broken,old_w,current_access=scope(old_w),
                                  trusted_checkpoint=prefix_hash,limit=1).next_cursor
        native_next = snapshot("N2", {NATIVE:"2"}, domain="native")
        logic_next = snapshot("L4", {"a":"4","c":"1"})
        missing = events.EngineeringEvent("迟到的-原生","op-missing",5,"cause-missing",n1,native_next,
                                          broken.events[-1].event_id)
        future = events.EngineeringEvent("后续的-逻辑","op-future",6,"cause-future",l3,logic_next,
                                         missing.event_id)
        with self.assertRaises(ValueError):
            broken.append(future)
        with self.assertRaises(ValueError):
            broken.append(missing)
        repaired = events.EventLog.loads(prefix,expected=prefix_hash)
        repaired.append(missing)
        repaired.append(future)
        checked = events.EventLog.loads(repaired.dumps(),expected=repaired.checkpoint)
        new_w = window(l3,logic_next)
        self.assert_closed(delta.read(checked,new_w,current_access=scope(new_w),
                                      trusted_checkpoint=repaired.checkpoint,limit=1,cursor=saved_cursor),
                           "STALE","cursor_binding_mismatch")
        continued = delta.read(checked,new_w,current_access=scope(new_w),
                               trusted_checkpoint=repaired.checkpoint)
        self.assertEqual([(r.object_id,r.event_id) for r in continued.changes],
                         [("a","后续的-逻辑"),("c","后续的-逻辑")])
        self.assertEqual(continued.complete_through,delta.Anchor.of(logic_next))
        self.assertEqual(checked.head("native"),native_next)

    def test_new_version_requires_reopening_and_prior_current_anchor_is_reusable(self):
        log,l0,_,_,l3,*_ = open_test()
        old,seal = window(l0,l3),log.checkpoint
        first = delta.read(log,old,current_access=scope(old),trusted_checkpoint=seal,limit=1)
        l4 = snapshot("L4", {"a":"4","c":"0",HIDDEN:SECRET+"4"})
        push(log,l4,"追加入账")
        fresh = log.checkpoint
        self.assert_closed(delta.read(log,old,current_access=scope(old),trusted_checkpoint=seal,limit=1,
                                      cursor=first.next_cursor),"STALE","history_checkpoint_mismatch")
        self.assert_closed(delta.read(log,old,current_access=scope(old),trusted_checkpoint=fresh),
                           "STALE","snapshot_window_mismatch")
        w = window(l3,l4)
        self.assert_closed(delta.read(log,w,current_access=scope(w),trusted_checkpoint=fresh,limit=1,
                                      cursor=first.next_cursor),"STALE","cursor_binding_mismatch")
        advance = delta.read(log,w,current_access=scope(w),trusted_checkpoint=fresh,limit=1)
        self.assertEqual(advance.changes,(delta.Change("a","追加入账","L3","L4","updated"),))
        self.assertEqual(advance.complete_through,w.through)

    def test_same_revision_text_different_snapshot_or_event_chain_is_not_same_cursor(self):
        log,l0,l1,l2,l3,n0,n1,_ = open_test()
        w,seal = window(l0,l3),log.checkpoint
        first = delta.read(log,w,current_access=scope(w),trusted_checkpoint=seal,limit=1)
        fork = events.EventLog(l0,n0)
        for item,name in ((l1,"不同事件"),(n1,"只读域外事件"),(l2,"逻辑-2"),(l3,"只含隐藏修改")):
            push(fork,item,name)
        self.assertEqual(fork.head("logical"),log.head("logical"))
        self.assertNotEqual(fork.checkpoint,seal)
        self.assert_closed(delta.read(fork,w,current_access=scope(w),trusted_checkpoint=seal),
                           "STALE","history_checkpoint_mismatch")
        self.assert_closed(delta.read(fork,w,current_access=scope(w),trusted_checkpoint=fork.checkpoint,
                                      limit=1,cursor=first.next_cursor),"STALE","cursor_binding_mismatch")
        for different in (window(snapshot("L0",{"a":"新锚"}),l3),
                          window(l0,snapshot("L3",{"a":"不是同一事实"})),
                          window(l3,l0),window(snapshot("无此版",{"a":"?"}),l3)):
            self.assert_closed(delta.read(log,different,current_access=scope(different),
                                          trusted_checkpoint=seal),"STALE","snapshot_window_mismatch")
        with self.assertRaises(ValueError):
            window(l0,n1)
        with self.assertRaises(ValueError):
            window(l0,snapshot("L3",{"a":"同名别工程"},project="别工程"))

    def test_empty_legitimate_and_hidden_only_not_disclosing_sequence(self):
        log,l0,_,l2,l3,*_ = open_test()
        for start in (l2,l3):
            w = window(start,l3)
            observation = delta.read(log,w,current_access=scope(w),trusted_checkpoint=log.checkpoint)
            self.assertEqual(observation,delta.Page("READ","complete",complete_through=w.through))
        w0 = window(l0,l0)
        clean = events.EventLog(l0)
        empty = delta.read(clean,w0,current_access=scope(w0),trusted_checkpoint=clean.checkpoint)
        self.assertEqual(empty,delta.Page("READ","complete",complete_through=w0.through))
        wt = window(l0,l3)
        hidden = delta.read(log,wt,current_access=scope(wt,()),trusted_checkpoint=log.checkpoint)
        self.assertEqual(hidden.changes,())
        self.assertIsNone(hidden.next_cursor)
        self.assertEqual(hidden.complete_through,wt.through)

    def test_bad_cursor_position_is_rejected_and_read_race_does_not_publish_partial_page(self):
        log,l0,_,_,l3,*_ = open_test()
        w,seal = window(l0,l3),log.checkpoint
        access = scope(w)
        q = dict(current_access=access,trusted_checkpoint=seal,limit=1)
        cursor = delta.read(log,w,**q).next_cursor
        for forged in (replace(cursor,offset=2),replace(cursor,position="0"*64)):
            self.assert_closed(delta.read(log,w,cursor=forged,**q),"STALE","cursor_position_mismatch")
        for forged in (replace(cursor,offset=0),replace(cursor,binding="0"*64),
                       replace(cursor,offset=True),replace(cursor,position="bad")):
            self.assert_closed(delta.read(log,w,cursor=forged,**q),"STALE","cursor_binding_mismatch")
        self.assert_closed(delta.read(log,w,cursor=cursor,**(q | {"limit":2})),
                           "STALE","cursor_binding_mismatch")
        self.assert_closed(delta.read(log,w,**(q | {"trusted_checkpoint":"invalid"})),
                           "STALE","untrusted_checkpoint")
        original = events.EventLog.checkpoint
        count = 0
        def drift(current):
            nonlocal count
            count += 1
            if count == 2:
                push(log,snapshot("L4",{"a":"changed"}),"同读期间进账")
            return original.fget(current)
        with patch.object(events.EventLog,"checkpoint",property(drift)):
            result = delta.read(log,w,**q)
        self.assert_closed(result,"STALE","history_checkpoint_changed")
        self.assertEqual(log.head("logical").revision,"L4")
