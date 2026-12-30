"""Synthetic, ordinary-package tests for watched follow-up reads."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from threading import Event
import unittest
from unittest.mock import patch

from forgepcb import live_page_revoke as watch_mod, live_page_sample as r3, session_core as core

C=core.Cut("fixture-owner","fixture-session","fixture-project","fixture-page",
           "fixture-target","fixture-epoch","fixture-revision")
S=r3.ReadScope(C.session,C.project,"fixture-schematic",C.page,"fixture-tab",C.target)
OP="fixture-operator"
PAYLOAD=b"fixture retained value"
O=watch_mod.Outcome

def wire(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":")).encode("utf-8")

def reply(nonce,text="A",*,stamp="t0",tab=S.tab):
    source=(wire({"type":"DOCHEAD"})+b"||"+
            wire(dict(docType="SCH_PAGE",uuid=C.page,version=stamp,updateTime=stamp))+
            b"|\n"+wire(dict(type="TEXT",id=C.target))+b"||"+wire(dict(value=text)))
    before=dict(fields=dict(documentType=1,uuid=C.page,parentProjectUuid=C.project,tabId=S.tab))
    after=dict(fields=dict(before["fields"],tabId=tab))
    return wire(dict(ok=True,value=dict(captureId=nonce,project=dict(fields=dict(uuid=C.project)),
          page=dict(fields=dict(uuid=C.page,parentSchematicUuid=S.schematic)),
          activeBefore=before,activeAfter=after,object=dict(id=C.target,type="Text",content=text),
          documentSource=dict(api="SYS_FileManager.getDocumentSource",status="complete",
                              source=source.decode("utf-8"),utf8Bytes=len(source)))))

class Harness:
    def __init__(self,ttl=80,allow=None,clock=None):
        self.cut=C
        self.auth=core.Authority()
        self.link=object()
        self.other=object()
        self.calls=[]
        def read(_,req):
            self.calls.append(req)
            return core.Reply(req,req.cut,PAYLOAD)
        p=core.OwnerPort(lambda l:self.cut if l in (self.link,self.other) else None,
                         allow or (lambda *_:True),read,lambda *_:False,lambda *_:False,self.auth)
        self.service=core.SessionCore.start(core.OwnerLedger(),p,clock=clock or core.monotonic)
        assert self.service is not None
        self.auth.advance(self.cut)
        n=self.auth.begin_baseline(self.link,self.cut,OP,S,ttl=ttl)
        self.grant,self.watch=self.auth.finish_baseline(self.link,n,C.session,reply(n))
        self.ticket=self.service.attach(self.link,self.grant,OP,ttl=ttl)
        assert type(self.ticket) is core.Ticket
    def offer(self):
        return self.service.offer(self.ticket)
    def take(self,n):
        return self.service.take(self.ticket,n)
    def receive(self,n,*,session=C.session,link=None,text="A",stamp="t0",tab=S.tab):
        return self.watch.receive(self.link if link is None else link,session,reply(n,text,stamp=stamp,tab=tab))
    def close(self):
        assert self.service.close()

class WatchFollowups(unittest.TestCase):
    def withdrawn(self,f,pending):
        self.assertIsNone(f.take(pending))
        self.assertIsNone(f.offer())
        self.assertIsNone(f.watch.request())
        self.assertFalse(f.auth.revoke(f.grant))
        f.close()

    def test_request_single_inflight_and_genuine_equal_then_change_then_restore(self):
        f=Harness()
        q=f.watch.request()
        self.assertIs(type(q),str)
        self.assertIsNone(f.watch.request())
        self.assertIs(f.receive(q,stamp="diff-header-only"),O.NO_OBSERVED_CHANGE)
        self.assertEqual(f.take(f.offer()),PAYLOAD)
        pending=f.offer()
        q2=f.watch.request()
        self.assertNotEqual(q2,q)
        self.assertIs(f.receive(q2,text="B",stamp="later"),O.BODY_CHANGED)
        self.assertIs(f.receive(q,text="A"),O.BODY_CHANGED)
        self.withdrawn(f,pending)

    def test_second_use_of_consumed_request_without_new_request(self):
        f=Harness();pending=f.offer();q=f.watch.request()
        self.assertIs(f.receive(q),O.NO_OBSERVED_CHANGE)
        self.assertIs(f.receive(q),O.MISSING_SAMPLE)
        self.withdrawn(f,pending)

    def test_old_reply_arriving_under_different_pending_request(self):
        f=Harness(); pending=f.offer();old=f.watch.request()
        self.assertIs(f.receive(old),O.NO_OBSERVED_CHANGE)
        fresh=f.watch.request()
        self.assertNotEqual(old,fresh)
        self.assertIs(f.receive(old),O.MISSING_SAMPLE)
        self.assertIs(f.receive(fresh),O.MISSING_SAMPLE)
        self.withdrawn(f,pending)

    def test_unsolicited_reply_never_counts_as_new_sample(self):
        f=Harness();pending=f.offer()
        self.assertIs(f.receive("unregistered-nonce"),O.MISSING_SAMPLE)
        self.withdrawn(f,pending)

    def test_mismatched_link_session_tab_or_json_each_withdraws(self):
        for which in ("link","session","tab","malformed"):
            with self.subTest(which=which):
                f=Harness();pending=f.offer();q=f.watch.request()
                if which=="link":actual=f.receive(q,link=f.other)
                elif which=="session":actual=f.receive(q,session="different-session")
                elif which=="tab":actual=f.receive(q,tab="different-tab")
                else:actual=f.watch.receive(f.link,C.session,b"truncated response")
                self.assertIs(actual,O.MISSING_SAMPLE)
                self.assertIs(f.receive(q),O.MISSING_SAMPLE)
                self.withdrawn(f,pending)

    def test_caller_samples_cannot_replace_pending_raw_pipe_read(self):
        f=Harness();pending=f.offer();q=f.watch.request()
        pin=watch_mod.ReaderPin(f.link,C.session,C.project,C.page,S.tab,C.target)
        parsed=r3.from_capture(reply(q),expected=S,session=C.session,capture_id=q)
        read=watch_mod.CheckedRead(pin,2,parsed)
        self.assertIs(f.watch.observe(read),O.MISSING_SAMPLE)
        self.withdrawn(f,pending)

    def test_reported_timeout_then_late_equal_cannot_reopen(self):
        f=Harness();pending=f.offer();q=f.watch.request()
        self.assertIs(f.watch.observe(None),O.MISSING_SAMPLE)
        self.assertIs(f.receive(q),O.MISSING_SAMPLE)
        self.withdrawn(f,pending)

    def test_matched_response_at_grant_expiry_cannot_extend_old_authority(self):
        now=[51.0]
        clock=lambda:now[0]
        with patch.object(core,"monotonic",clock):
            f=Harness(ttl=4,clock=clock)
            now[0]=54.8
            pending=f.offer();q=f.watch.request()
            self.assertIs(type(pending),core.Notice)
            self.assertIs(type(q),str)
            now[0]=55.0
            outcome=f.receive(q)
            self.assertIn(outcome,(O.NO_OBSERVED_CHANGE,O.MISSING_SAMPLE)) # Equality is not renewed authority.
            self.assertIsNone(f.watch.request())
            self.assertIsNone(f.take(pending))
            self.assertIsNone(f.offer())
            self.assertIsNone(f.service.attach(f.link,f.grant,OP))
            f.close()

    def test_cut_advance_while_followup_pending_never_reactivates_old_grant(self):
        f=Harness();pending=f.offer();q=f.watch.request()
        f.cut=replace(C,revision="new-revision")
        f.auth.advance(f.cut)
        outcome=f.receive(q)
        self.assertIn(outcome,(O.NO_OBSERVED_CHANGE,O.MISSING_SAMPLE))
        self.assertIsNone(f.watch.request())
        self.assertIsNone(f.take(pending))
        self.assertIsNone(f.offer())
        f.close()

    def test_revocation_committed_before_inflight_take_prevents_delivery(self):
        started,resume=Event(),Event()
        blocked=[False]
        def allow(*_):
            if blocked[0]:
                started.set()
                return resume.wait(5)
            return True
        f=Harness(allow=allow);pending=f.offer();q=f.watch.request()
        blocked[0]=True
        with ThreadPoolExecutor(max_workers=1) as workers:
            current=workers.submit(f.take,pending)
            try:
                self.assertTrue(started.wait(5))
                self.assertIs(f.watch.observe(None),O.MISSING_SAMPLE)
            finally:
                resume.set()
            self.assertIsNone(current.result(6))
        self.assertIs(f.receive(q),O.MISSING_SAMPLE)
        self.assertIsNone(f.watch.request())
        f.close()

    def test_reported_timeout_cuts_off_take_while_r3_parse_is_held(self):
        parse_started,release_parse,timeout_called,timeout_returned=(Event() for _ in range(4))
        now=[100.0]
        clock=lambda:now[0]
        normal_r3=r3.from_capture
        ordering=[]
        def parse(*a,**kw):
            ordering.append("r3-entered")
            parse_started.set()
            if not release_parse.wait(6):raise TimeoutError("test parser not released")
            ordering.append("r3-resumed")
            return normal_r3(*a,**kw)
        def timeout(watch):
            ordering.append("owner-timeout-reported")
            timeout_called.set()
            result=watch.observe(None)
            ordering.append("timeout-veto-returned")
            timeout_returned.set()
            return result
        with patch.object(core,"monotonic",clock):
            f=Harness(ttl=80,clock=clock);pending=f.offer();q=f.watch.request()
            with patch.object(r3,"from_capture",parse):
                with ThreadPoolExecutor(max_workers=2) as workers:
                    processing=workers.submit(f.receive,q)
                    try:
                        self.assertTrue(parse_started.wait(5))
                        now[0]=105.0   # Owner's request deadline; underlying grant has 75s remaining.
                        expiring=workers.submit(timeout,f.watch)
                        self.assertTrue(timeout_called.wait(5))
                        timeout_completed_while_parsing=timeout_returned.wait(1.0)
                        delivered=f.take(pending)
                        ordering.append("local-take-completed")
                    finally:
                        release_parse.set()
                    observed=processing.result(6)
                    retired=expiring.result(6)
            self.assertIs(retired,O.MISSING_SAMPLE)
            self.assertIsNone(f.offer())
            f.close()
        self.assertIsNone(delivered,("reported timeout waited behind parser; old value delivered",ordering,observed))
        self.assertTrue(timeout_completed_while_parsing,("timeout could not commit while parsing",ordering))


class ParsingReservation(unittest.TestCase):
    def delayed_parse(self):
        entered,resume=Event(),Event()
        real=r3.from_capture
        calls=[]
        def delayed(*a,**k):
            calls.append(k["capture_id"])
            entered.set()
            if not resume.wait(6):raise TimeoutError("test parser stuck")
            return real(*a,**k)
        return entered,resume,calls,delayed

    def test_request_during_parse_returns_none_without_disrupting_first_parse(self):
        h=Harness();nonce=h.watch.request()
        entered,resume,calls,fn=self.delayed_parse()
        with patch.object(r3,"from_capture",fn):
            with ThreadPoolExecutor(max_workers=2) as pool:
                current=pool.submit(h.receive,nonce)
                try:
                    self.assertTrue(entered.wait(5))
                    self.assertIsNone(pool.submit(h.watch.request).result(3))
                finally:resume.set()
                self.assertIs(current.result(5),O.NO_OBSERVED_CHANGE)
        self.assertEqual(calls,[nonce])
        self.assertEqual(h.take(h.offer()),PAYLOAD)
        self.assertNotEqual(h.watch.request(),nonce)
        h.close()

    def test_second_receive_cancels_reserved_parse_and_only_one_reaches_r3(self):
        h=Harness();nonce=h.watch.request();pending=h.offer()
        entered,resume,calls,fn=self.delayed_parse()
        with patch.object(r3,"from_capture",fn):
            with ThreadPoolExecutor(max_workers=2) as pool:
                current=pool.submit(h.receive,nonce)
                try:
                    self.assertTrue(entered.wait(5))
                    secondary=pool.submit(h.receive,nonce)
                    self.assertIs(secondary.result(3),O.MISSING_SAMPLE)
                    self.assertIsNone(h.take(pending))
                    self.assertIsNone(h.watch.request())
                finally:resume.set()
                self.assertIs(current.result(5),O.MISSING_SAMPLE)
        self.assertEqual(calls,[nonce])
        self.assertIsNone(h.watch.request())
        self.assertIsNone(h.offer())
        h.close()

    def test_inline_reentrant_receive_retires_reservation_without_deadlock(self):
        h=Harness();nonce=h.watch.request();pending=h.offer()
        true_parse=r3.from_capture
        seen=[]
        def reenter(*a,**k):
            seen.append(h.receive(nonce))
            return true_parse(*a,**k)
        with patch.object(r3,"from_capture",reenter):
            self.assertIs(h.receive(nonce),O.MISSING_SAMPLE)
        self.assertEqual(seen,[O.MISSING_SAMPLE])
        self.assertIsNone(h.take(pending))
        self.assertIsNone(h.watch.request())
        h.close()

    def test_request_stays_rejected_after_timeout_before_and_after_parse_returns(self):
        h=Harness();nonce=h.watch.request();pending=h.offer()
        entered,resume,calls,fn=self.delayed_parse()
        with patch.object(r3,"from_capture",fn):
            with ThreadPoolExecutor(max_workers=2) as pool:
                current=pool.submit(h.receive,nonce)
                try:
                    self.assertTrue(entered.wait(5))
                    self.assertIs(pool.submit(h.watch.observe,None).result(3),O.MISSING_SAMPLE)
                    self.assertIsNone(h.watch.request())
                    self.assertIsNone(h.take(pending))
                finally:resume.set()
                self.assertIs(current.result(5),O.MISSING_SAMPLE)
        self.assertEqual(calls,[nonce])
        self.assertIsNone(h.watch.request())
        self.assertIs(h.receive(nonce),O.MISSING_SAMPLE)
        self.assertIsNone(h.offer())
        h.close()
