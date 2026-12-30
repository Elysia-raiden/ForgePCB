"""Portable, synthetic checks of the actual line-oriented BoardHost integration."""
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import unittest
from unittest.mock import patch


HERE=Path(__file__).resolve().parent
from forgepcb import board_host as host, project_host as ph, session_core as core
from forgepcb.board_observation import BoardObservation
from forgepcb.configuration_service import ConfigurationService
from forgepcb.transaction_inputs import TaskPackage, encode
from test_board_observation import FivePageBoard, expected, stage_fixture, reopen_fixture
from test_event_inputs import design, source
from test_jlc_adapter import files as legacy_native_members

OP='board-host-fixture-only'
ACK='1'*32
OLD_ACK='2'*32
NEW_ACK='3'*32
SAVE_OP='board-observation'


def line(op, **fields):
    return json.dumps({'op':op,**fields},ensure_ascii=True,separators=(',',':')).encode('ascii')+b'\n'


def replies(out):
    return [json.loads(item) for item in out.getvalue().splitlines()]


def drive(service, requests, sink=None):
    out=StringIO() if sink is None else sink
    ph.serve(service,requests,out)
    return replies(out)


class LocalOwner:
    def __init__(self, pack=None):
        self.pair,self.originals,self.hashes=FivePageBoard().archive() if pack is None else pack
        if self.pair.session!='frozen-synthetic-session':
            raise ValueError('test will not issue for any real session')
        r=self.pair.inventory.request
        self.cut=core.Cut('board-host-test-client',self.pair.session,self.pair.project_id,r.page,r.pcb,
                          'host-test-epoch','host-test-rev')
        self.link=object()
        self.authority=core.Authority()
        self.authority.advance(self.cut)
        self.ledger=core.OwnerLedger()
        self.captures=[]
        self.port=core.OwnerPort(self.observe,self.allow_read,self.unexpected,self.unexpected,self.unexpected,self.authority)
        self.observation=BoardObservation(self.cut,self.pair,self.hashes)

    def observe(self,link):
        return self.cut if link is self.link else None

    def allow_read(self,grant,link,cut,operator):
        return link is self.link and cut==self.cut and operator==OP

    @staticmethod
    def unexpected(*args):
        raise AssertionError('legacy owner reader/write callback must not run')

    def capture(self,link,request):
        assert link is self.link and request.cut==self.cut
        self.captures.append(request)
        return self.originals

    def grant(self):
        return self.authority.issue_read(self.link,self.cut,OP,ttl=30)

    def install(self,grant,*,observation=...,ack=ACK):
        o=self.observation if observation is ... else observation
        with patch.object(host,'token_hex',return_value=ack):
            return host.BoardHost(self.ledger,self.port,self.link,o,self.capture,grant,OP)


def file_pin(path):
    return path.read_bytes(),path.stat().st_mtime_ns


def init_logic(folder):
    names=('logic','v','r','lib','expect','stack','core','copper','mask')
    task=TaskPackage('demo',1,(('configuration','fixture-only'),),
                     (('logical','title','outside-scope'),), tuple((source(k),k) for k in names),
                     'fixture:1','run',(('logical','configuration'),))
    db,origin=folder/'logical.sqlite',folder/'origin.txt'
    wire=json.loads(json.dumps({'task':encode(task),'logical':encode(design())}))
    init=ConfigurationService.initialize(db,origin,wire)
    return ph.LogicalHost(db,origin,init['pin']),db,origin


def cold_child():
    request=json.load(sys.stdin)
    root=Path(request['fixture']).resolve()
    assert root.is_relative_to(HERE) and root.name.startswith('fixture-')
    owner=LocalOwner(reopen_fixture(root))
    missing=False
    try:
        owner.install(object(),ack=NEW_ACK)
    except ValueError:
        missing=True
    assert missing and not owner.captures
    service=owner.install(owner.grant(),ack=NEW_ACK)
    answer=drive(service,[line(SAVE_OP,observation_id=request['old']),line('observe'),
                          line(SAVE_OP,observation_id=NEW_ACK),line('close')])
    print(json.dumps({'pid':os.getpid(),'missing_local_read_grant_rejected':missing,'rows':answer,
                      'capture_calls':len(owner.captures),'closed':service.closed}))


class StdioBoardTests(unittest.TestCase):
    def temp(self):
        tmp=TemporaryDirectory(prefix='fixture-',dir=HERE)
        directory=Path(tmp.name).resolve()
        self.assertTrue(directory.is_relative_to(HERE))
        self.addCleanup(tmp.cleanup)
        return directory

    def setup_board(self,ack=ACK):
        owner=LocalOwner()
        grant=owner.grant()
        b=owner.install(grant,ack=ack)
        self.addCleanup(b.close)
        return owner,grant,b

    def assert_old_lease_and_observation_do_not_restart(self, owner, old_grant, old_host):
        """A new owner link and permit cannot adopt the already torn-down key."""
        self.assertTrue(old_host.closed)
        self.assertFalse(owner.authority.revoke(old_grant), 'disconnect must already have revoked the prior permit')
        owner.link=object()
        with self.assertRaises(ValueError):
            owner.install(old_grant,ack=OLD_ACK)
        count=len(owner.captures)
        new_grant=owner.grant()
        self.assertIsNot(new_grant,old_grant)
        fresh=owner.install(new_grant,ack=NEW_ACK)
        self.addCleanup(fresh.close)
        # Late cleanup of the old host only knows about the revoked old permit.
        old_host.close()
        rows=drive(fresh,[line(SAVE_OP,observation_id=ACK),line('observe'),
                          line(SAVE_OP,observation_id=ACK),line(SAVE_OP,observation_id=NEW_ACK)])
        self.assertEqual(rows,[{'status':'STALE'},{'status':'REGISTERED','observation_id':NEW_ACK},
                               {'status':'STALE'},expected(owner.pair)])
        self.assertEqual(len(owner.captures),count+1)
        self.assertTrue(fresh.closed)
        self.assertFalse(owner.authority.revoke(new_grant), 'stop at the new EOF must revoke the new permit too')

    def test_exact_five_page_summary_no_payload_or_new_authority(self):
        x,_,b=self.setup_board()
        rows=drive(b,[line('observe'),line(SAVE_OP,observation_id=ACK),line('close')])
        self.assertEqual(rows,[{'status':'REGISTERED','observation_id':ACK},expected(x.pair),{'status':'CLOSED'}])
        self.assertEqual(len(x.captures),1)
        self.assertTrue(b.closed)
        self.assertFalse(rows[1]['engineering_approval'] or rows[1]['authorizes_write'] or rows[1]['authorizes_release'])

    def test_wrong_observation_returns_stale_without_capture(self):
        x,_,b=self.setup_board()
        rows=drive(b,[line('observe'),line(SAVE_OP,observation_id=OLD_ACK),
                      line(SAVE_OP,observation_id=[]),line(SAVE_OP,observation_id=ACK)])
        self.assertEqual(rows,[{'status':'REGISTERED','observation_id':ACK},{'status':'STALE'},{'status':'STALE'},expected(x.pair)])
        self.assertEqual(len(x.captures),1)

    def test_stdio_cannot_install_root_scope_observation_or_permission(self):
        x,_,b=self.setup_board()
        denied=[line('install-board',root='synthetic-other-root',permit='fake'),
                line('observe',root='synthetic-other-root'),line('observe',grant='fake'),
                line(SAVE_OP,observation_id=ACK,root='synthetic-other-root'),
                line(SAVE_OP,observation_id=ACK,grant='fake'),
                line(SAVE_OP,observation_id=ACK,owner_link='fake'),
                line(SAVE_OP,observation_id=ACK,observation={}),
                b'{"op":"board-observation","observation_id":"old","observation_id":"new"}\n']
        rows=drive(b,denied+[line(SAVE_OP,observation_id=ACK)])
        self.assertEqual([v['status'] for v in rows[:-1]],['ERROR']*len(denied))
        self.assertEqual(rows[-1],expected(x.pair))
        self.assertEqual(len(x.captures),1)

    def test_reject_missing_observation_grant_or_retained_page_then_positive(self):
        x=LocalOwner()
        with self.assertRaises(ValueError):x.install(x.grant(),observation=None)
        with self.assertRaises(ValueError):x.install(object())
        self.assertEqual(x.captures,[])
        pages=dict(x.originals.pages)
        pages.pop(x.cut.page)
        x.originals=replace(x.originals,pages=pages)
        b=x.install(x.grant())
        self.addCleanup(b.close)
        self.assertEqual(drive(b,[line('observe'),line(SAVE_OP,observation_id=ACK)]),
                         [{'status':'REGISTERED','observation_id':ACK},{'status':'STALE'}])
        self.assertEqual(len(x.captures),1)

    def test_uninstalled_legacy_single_board_route_cannot_adopt_board_observation(self):
        root=self.temp()
        originals=legacy_native_members(move=True)
        for item in originals:(root/item.location).write_bytes(item.raw)
        before={item.location:file_pin(root/item.location) for item in originals}
        nx=ph.ProjectHost(root)
        out=StringIO()
        def src():
            yield line('observe')
            scope=replies(out)[0]
            yield line('references',observation_id=scope['observation_id'],designator='β-417')
            yield line(SAVE_OP,observation_id=ACK)
            yield line(SAVE_OP,observation_id=scope['observation_id'])
            yield line('observe',root='cannot-rebind')
            yield line('close')
        rows=drive(nx,src(),out)
        self.assertEqual((rows[0]['status'],rows[0]['scope']),('OBSERVED','reference_only'))
        self.assertIn('observation_id',rows[0])
        self.assertFalse(rows[0]['engineering_approval'])
        self.assertEqual(rows[1]['status'],'REFERENCE_ONLY')
        self.assertFalse(rows[1]['engineering_approval'])
        self.assertEqual([v['status'] for v in rows[2:]],['STALE','ERROR','STALE','CLOSED'])
        self.assertEqual(before,{p:file_pin(root/p) for p in before})

    def test_logical_origin_and_pin_continue_without_board_authority(self):
        root=self.temp()
        lg,db,origin=init_logic(root)
        stamp=[file_pin(db),file_pin(origin)]
        out=StringIO()
        def src():
            yield line('observe')
            key=replies(out)[0]['observation_id']
            yield line(SAVE_OP,observation_id=ACK)
            yield line(SAVE_OP,observation_id=key)
            yield line('observe',grant='cannot-rebind')
            yield line('close')
        rows=drive(lg,src(),out)
        self.assertEqual((rows[0]['status'],rows[0]['scope'],rows[0]['engineering_approval']),('OBSERVED','logical_only',False))
        self.assertEqual([m['status'] for m in rows[1:]],['STALE','ERROR','STALE','CLOSED'])
        self.assertEqual(stamp,[file_pin(db),file_pin(origin)])

    def test_close_and_eof_retire_host_and_break_following_input(self):
        for mark in ('close','eof'):
            with self.subTest(mark=mark):
                owner,grant,b=self.setup_board()
                messages=([line('observe'),line('close'),line(SAVE_OP,observation_id=ACK)] if mark=='close'
                          else [line('observe')])
                rows=drive(b,messages)
                self.assertEqual(len(rows),2 if mark=='close' else 1)
                self.assertEqual(rows[0],{'status':'REGISTERED','observation_id':ACK})
                if mark=='close':self.assertEqual(rows[1],{'status':'CLOSED'})
                self.assertTrue(b.closed)
                self.assertEqual(owner.captures,[])
                self.assertEqual(drive(b,[line(SAVE_OP,observation_id=ACK)]),[{'status':'STALE'}])
                self.assert_old_lease_and_observation_do_not_restart(owner,grant,b)

    def test_cold_process_requires_local_grant_and_a_new_observation(self):
        _,_,first=self.setup_board(ack=OLD_ACK)
        self.assertEqual(drive(first,[line('observe')]),[{'status':'REGISTERED','observation_id':OLD_ACK}])
        root=self.temp()
        stage_fixture(root,*FivePageBoard().archive())
        old_bytes={p:file_pin(root/p) for p in ('witness.json','capture.json')}
        launch=("import runpy,sys;from pathlib import Path;"
                "test=Path(sys.argv.pop(1)).resolve();"
                "sys.path[:0]=[str(test.parent.parent),str(test.parent)];"
                "runpy.run_path(str(test),run_name='__main__')")
        proc=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',launch,str(Path(__file__).resolve()),'--cold'],
                            input=json.dumps({'fixture':str(root),'old':OLD_ACK}),capture_output=True,text=True,encoding='utf-8',timeout=12)
        self.assertEqual((proc.returncode,proc.stderr),(0,''),proc.stderr)
        data=json.loads(proc.stdout)
        self.assertNotEqual(data['pid'],os.getpid())
        self.assertTrue(data['missing_local_read_grant_rejected'] and data['closed'])
        self.assertEqual(data['capture_calls'],1)
        self.assertEqual(data['rows'],[{'status':'STALE'},{'status':'REGISTERED','observation_id':NEW_ACK},
                                       expected(FivePageBoard().archive()[0]),{'status':'CLOSED'}])
        self.assertEqual(old_bytes,{p:file_pin(root/p) for p in old_bytes})

    def test_same_thread_revoke_from_sink_is_rejected_through_flush(self):
        owner,grant,b=self.setup_board()
        seen=[]
        class Sink(StringIO):
            summary=False
            def write(self,text):
                self.summary=json.loads(text).get('status')=='REFERENCE_ONLY'
                if self.summary:
                    with self_test.assertRaises(ValueError):owner.authority.revoke(grant)
                    seen.append('write_hold')
                return super().write(text)
            def flush(self):
                if self.summary:
                    with self_test.assertRaises(ValueError):owner.authority.revoke(grant)
                    seen.append('flush_hold')
                return super().flush()
        self_test=self
        self.assertEqual(drive(b,[line(SAVE_OP,observation_id=ACK)],Sink()),[expected(owner.pair)])
        self.assertEqual(seen,['write_hold','flush_hold'])

    def test_other_thread_revoke_waits_for_in_progress_flush_and_fences_next_response(self):
        owner,grant,b=self.setup_board()
        enter,release,started,done=Event(),Event(),Event(),Event()
        mutations, errors=[],[]
        row_order=[]
        class Sink(StringIO):
            def flush(self):
                if len(replies(self)) != 1:
                    return super().flush()
                row_order.append('flush_begin')
                enter.set()
                if not release.wait(3):raise TimeoutError('test did not unblock synchronous sink')
                row_order.append('flush_end')
                return super().flush()
        sink=Sink()
        def requests():
            yield line(SAVE_OP,observation_id=ACK)
            # Do not let EOF revoke the grant before the waiting revoker wins.
            if not done.wait(3):raise TimeoutError('test revoker did not finish before the next request')
            yield line(SAVE_OP,observation_id=ACK)
        def serving():
            try:ph.serve(b,requests(),sink)
            except BaseException as exc:errors.append(exc)
        def retiring():
            started.set()
            mutations.append(owner.authority.revoke(grant))
            row_order.append('revoked')
            done.set()
        a=Thread(target=serving,daemon=True);other=Thread(target=retiring,daemon=True)
        a.start()
        try:
            self.assertTrue(enter.wait(1))
            other.start()
            self.assertTrue(started.wait(1))
            self.assertFalse(done.wait(.08))
        finally:
            release.set()
            a.join(3)
            if other.ident is not None:other.join(3)
        self.assertEqual(errors,[])
        self.assertEqual(mutations,[True])
        self.assertEqual(row_order,['flush_begin','flush_end','revoked'])
        self.assertEqual(replies(sink),[expected(owner.pair),{'status':'STALE'}])
        self.assertEqual(len(owner.captures),1)

    def test_sink_error_releases_delivery_gate_and_closes_host(self):
        for operation in ('write','flush'):
            with self.subTest(operation=operation):
                owner,grant,b=self.setup_board()
                class BrokenSink(StringIO):
                    def write(self,text):
                        if operation=='write':raise OSError('synthetic broken stdout')
                        return super().write(text)
                    def flush(self):
                        if operation=='flush':raise OSError('synthetic broken stdout')
                        return super().flush()
                with self.assertRaisesRegex(OSError,'synthetic broken stdout'):
                    ph.serve(b,[line(SAVE_OP,observation_id=ACK)],BrokenSink())
                self.assert_old_lease_and_observation_do_not_restart(owner,grant,b)


if __name__=='__main__':
    if sys.argv[1:2]==['--cold']:
        cold_child()
    else:
        unittest.main(verbosity=2)
