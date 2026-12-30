"""Portable owner-local write observation tests; no transport or external effects."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from threading import Event
import unittest

from forgepcb import session_core as core, live_page_sample as sample

OLD=core.Cut("c","session","project","page","target","old-epoch","old-rev")
EARLY=replace(OLD,epoch="during-write-epoch",revision="during-write-rev")
POST=replace(OLD,epoch="after-write-epoch",revision="after-write-rev")
SCOPE=sample.ReadScope(OLD.session,OLD.project,"schematic",OLD.page,"tab",OLD.target)
INTENT=core.Intent(OLD.target,"synthetic-write-test")
OP="synthetic-owner"

def jsonbytes(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":")).encode("utf-8")

def raw(nonce,text="synthetic fixture"):
    focus=dict(fields=dict(documentType=1,uuid=SCOPE.page,parentProjectUuid=SCOPE.project,tabId=SCOPE.tab))
    source='{"type":"DOCHEAD"}||{"uuid":"page","docType":"SCH_PAGE"}|\n'
    source+='{"type":"TEXT","id":"target"}||'+json.dumps({"value":text},ensure_ascii=False)+"|\n"
    return jsonbytes(dict(ok=True,value=dict(captureId=nonce,project=dict(fields=dict(uuid=SCOPE.project)),
             page=dict(fields=dict(uuid=SCOPE.page,parentSchematicUuid=SCOPE.schematic)),
             activeBefore=focus,activeAfter=focus,object=dict(type="Text",id=SCOPE.target,content=text),
             documentSource=dict(api="SYS_FileManager.getDocumentSource",status="complete",
                                 source=source,utf8Bytes=len(source.encode("utf-8"))))))

class Fixture:
    def __init__(self,write=None,allow=None,on_read=None):
        self.auth=core.Authority()
        self.ledger=core.OwnerLedger()
        self.links=(object(),object())
        self.cut=OLD
        self.value=b"before"
        self.dispatched=[]
        def read(_,req):
            if on_read:on_read()
            return core.Reply(req,req.cut,self.value)
        def writer(intent):
            self.dispatched.append(intent)
            return write() if write else True
        self.port=core.OwnerPort(lambda link:self.cut if link in self.links else None,lambda *_:True,read,
                                 allow or (lambda *_:True),writer,self.auth)
        self.service=core.SessionCore.start(self.ledger,self.port)
        assert self.service
        self.auth.advance(OLD)
    def install(self,cut):
        self.cut=cut
        self.auth.advance(cut)
    def begin(self,i=0):
        return self.auth.begin_baseline(self.links[i],self.cut,OP,SCOPE)
    def finish(self,n,i=0,text="synthetic fixture"):
        return self.auth.finish_baseline(self.links[i],n,SCOPE.session,raw(n,text))
    def read_grant(self,i=0):
        return self.auth.issue_read(self.links[i],self.cut,OP)
    def write_grant(self):
        return self.auth.issue_write(INTENT)
    def attach(self,grant,i=0):
        return self.service.attach(self.links[i],grant,OP)
    def take(self,ticket):
        notice=self.service.offer(ticket)
        if notice is None:
            return None
        return self.service.take(ticket,notice)

class WriteObservationBarrier(unittest.TestCase):
    def check_dispatched(self,behavior,outcome,rotate=False):
        entered,release=Event(),Event()
        def writer():
            entered.set()
            if not release.wait(5):raise TimeoutError("fixture writer not released")
            f.value=b"after"
            if behavior=="exception":raise RuntimeError("ambiguous fixture side effect")
            return behavior=="success"
        f=Fixture(write=writer)
        old=f.begin()
        legacy=f.read_grant(1)
        grant=f.write_grant()
        self.assertIsNotNone(old)
        self.assertIsNotNone(legacy)
        with ThreadPoolExecutor(max_workers=1) as workers:
            running=workers.submit(f.service.controlled_write,INTENT,grant)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(f.value,b"before")
                self.assertIsNone(f.finish(old))
                self.assertIsNone(f.begin())
                f.install(EARLY)
                # Attempt every public authority path before the callback can effect the write.
                during=f.begin(1)
                raw_grant=f.read_grant(1)
                write_grant=f.write_grant()
                mid_grant=None if during is None else f.finish(during,1)
                if rotate:
                    self.assertFalse(f.service.close())
                    self.assertIsNone(core.SessionCore.start(f.ledger,f.port))
            finally:
                release.set()
            self.assertIs(running.result(6),outcome)
        self.assertEqual(f.value,b"after")
        self.assertIsNone(during,"R8 first red: during-write advance accepted a new baseline")
        self.assertIsNone(mid_grant,"a capture predating the effect minted a new grant")
        self.assertIsNone(raw_grant,"during-write advance allowed a legacy read grant")
        self.assertIsNone(write_grant,"during-write advance allowed another write grant")
        self.assertIsNone(f.begin(),"mid-write Cut was deferred rather than ignored")
        self.assertIsNone(f.read_grant(1),"write return did not require a fresh Cut")
        self.assertIsNone(f.finish(old),"expired prewrite observation returned")
        if rotate:
            f.service=core.SessionCore.start(f.ledger,f.port)
            self.assertIsNotNone(f.service)
            self.assertIsNone(f.begin(),"controller rotation carried the early Cut")
        self.assertIsNone(f.attach(legacy,1))
        f.install(POST)
        fresh=f.begin()
        self.assertIsNotNone(fresh)
        permitted,_=f.finish(fresh,text="fixture after independent recapture")
        ticket=f.attach(permitted)
        self.assertIs(type(ticket),core.Ticket)
        self.assertEqual(f.take(ticket),b"after")
        self.assertTrue(f.service.close())

    def test_success_requires_reobservation(self):
        self.check_dispatched("success",core.WriteResult.COMPLETED)
    def test_false_return_requires_reobservation(self):
        self.check_dispatched("false",core.WriteResult.FAILED)
    def test_exception_requires_reobservation(self):
        self.check_dispatched("exception",core.WriteResult.FAILED)
    def test_close_and_rotate_does_not_restore_early_cut(self):
        self.check_dispatched("success",core.WriteResult.COMPLETED,rotate=True)

    def test_preflight_and_final_denial_do_not_clear_authority(self):
        for steps in ([False],[True,False]):
            with self.subTest(steps=steps):
                allowed=iter(steps)
                f=Fixture(allow=lambda *_:next(allowed))
                pending=f.begin(1)
                self.assertIs(f.service.controlled_write(INTENT,f.write_grant()),core.WriteResult.UNAPPROVED)
                self.assertEqual(f.dispatched,[])
                grant,_=f.finish(pending,1)
                ticket=f.attach(grant,1)
                self.assertEqual(f.take(ticket),b"before")
                self.assertTrue(f.service.close())

    def test_busy_read_drains_without_dispatch_or_clearing_other_baseline(self):
        at_read,release=Event(),Event()
        def delay():
            at_read.set()
            if not release.wait(5):raise TimeoutError("fixture read not released")
        f=Fixture(on_read=delay)
        pending=f.begin(1)
        active=f.attach(f.read_grant())
        with ThreadPoolExecutor(max_workers=1) as workers:
            old_read=workers.submit(f.service.offer,active)
            try:
                self.assertTrue(at_read.wait(5))
                self.assertIs(f.service.controlled_write(INTENT,f.write_grant()),core.WriteResult.DRAINING)
                self.assertEqual(f.dispatched,[])
                survivor,_=f.finish(pending,1)
            finally:
                release.set()
            self.assertIsNone(old_read.result(6))
        self.assertTrue(f.service.close())
        f.service=core.SessionCore.start(f.ledger,f.port)
        self.assertIsNotNone(f.service)
        self.assertEqual(f.take(f.attach(survivor,1)),b"before")
        self.assertTrue(f.service.close())

    def test_concurrent_independent_authority_is_not_blocked(self):
        entered,release=Event(),Event()
        def write():
            entered.set()
            return release.wait(5)
        f,g=Fixture(write=write),Fixture()
        with ThreadPoolExecutor(max_workers=1) as workers:
            rr=workers.submit(f.service.controlled_write,INTENT,f.write_grant())
            try:
                self.assertTrue(entered.wait(5))
                g.install(POST)
                good,_=g.finish(g.begin())
                self.assertEqual(g.take(g.attach(good)),b"before")
            finally:
                release.set()
            self.assertIs(rr.result(6),core.WriteResult.COMPLETED)
        self.assertTrue(f.service.close())
        self.assertTrue(g.service.close())
