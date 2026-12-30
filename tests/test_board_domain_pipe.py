"""Windows directory-launch integration, lease-owned BoardReadRoot and private sockets."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Queue
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock, Thread, settrace
from time import monotonic, perf_counter_ns
import unittest

HERE=Path(__file__).resolve().parent
DEFAULT_PARENT=HERE.parent if (HERE.parent/'forgepcb/board_domain.py').is_file() else HERE/'parent'
PARENT=Path(os.environ.get('FORGEPCB_DOMAIN_TEST_PARENT',str(DEFAULT_PARENT))).resolve(strict=True)
WAIT=8
OPERATOR='synthetic-directory-launch'
# Freeze the selected checkout once in the parent. A separately pinned
# candidate still takes precedence in isolated acceptance runs.
EXPECTED_CANDIDATE=os.environ.get('FORGEPCB_DOMAIN_MODULE_SHA256')
if EXPECTED_CANDIDATE is None:
    EXPECTED_CANDIDATE=sha256((PARENT/'forgepcb/board_domain.py').read_bytes()).hexdigest()


def load_fixture_modules():
    sys.path[:0]=[str(PARENT),str(PARENT/'tests')]


def child(root, mode):
    load_fixture_modules()
    from forgepcb import board_control, board_domain, native_board_selection as native, session_core as core
    from forgepcb.board_netlists import BoardPair
    from forgepcb.board_observation import BoardObservation
    from test_board_control_flush import REPORT, RealBufferedSink, exact, pipe_capacity
    from test_board_observation import reopen_fixture

    assert sha256(Path(board_domain.__file__).read_bytes()).hexdigest()==EXPECTED_CANDIDATE
    assert pipe_capacity(sys.stdout)>0
    info=json.loads(sys.stdin.buffer.readline())
    control,gate=(socket.fromshare(bytes.fromhex(s)) for s in info)
    gate.settimeout(WAIT)
    state=dict(installs=0,reads=0)
    wiring=Lock()
    def protected():
        return {p.name:(sha256(p.read_bytes()).hexdigest(),p.stat().st_mtime_ns) for p in root.iterdir()}
    class InstalledFailure(RuntimeError):pass
    def note(mark,t=0):
        with wiring:gate.sendall(REPORT.pack(mark,t))
    def next_byte():return exact(gate.recv,1)
    def active():
        if 'authority' not in state:return False
        a=state['authority']
        with a._lock:return a._active(state['grant']) is not None
    def install(path,lease):
        from forgepcb.board_control import BoardReadRoot
        assert lease.current() and path==root
        state['lease']=lease;state['installs']+=1;note(b'I')
        state['before']=protected()
        witness=json.loads((path/'witness.json').read_bytes())
        val=dict(witness['pair']);val['inventory']=native.load_pin(val['inventory'])
        pair=BoardPair(**val);req=pair.inventory.request
        cut=core.Cut('synthetic-directory-client',pair.session,pair.project_id,req.page,req.pcb,
                     'synthetic-directory-epoch','synthetic-directory-revision')
        session=core.Authority(); session.advance(cut)
        link=object(); registry=BoardReadRoot(link,BoardObservation(cut,pair,tuple(map(tuple,witness['page_hashes']))))
        ticket=lease.issue(registry,session,OPERATOR,ttl=60);assert ticket is not None
        state.update(authority=session,grant=registry._issued[2],registry=registry)
        if mode=='fail-after-ticket':raise InstalledFailure('after synthetic ticket issuance')
        def capture(owner,request):
            assert owner is link and request.cut==cut and lease.current()
            state['reads']+=1;note(b'B')
            if mode in ('flush','control-eof'):
                deadline=monotonic()+WAIT; notified=False
                gate.settimeout(.02)
                try:
                    while monotonic()<deadline:
                        if mode=='control-eof' and not notified and not active():
                            note(b'V');notified=True
                        try:q=gate.recv(1)
                        except TimeoutError:continue
                        assert q==b'C'
                        break
                    else: raise AssertionError('capture barrier timed out')
                finally:gate.settimeout(WAIT)
            p,original,hashes=reopen_fixture(path)
            assert p==pair and hashes==tuple(map(tuple,witness['page_hashes'])) and lease.current()
            note(b'D')
            return original
        port=core.OwnerPort(lambda x:cut if x is link and lease.current() else None,
             lambda _g,x,c,actor:x is link and c==cut and actor==OPERATOR and lease.current(),
             lambda *_:None,lambda *_:False,lambda *_:False,session)
        host=lease.install(core.OwnerLedger(),port,ticket,capture)
        state['host']=host; note(b'S')
        if mode=='fail-after-host':raise InstalledFailure('after host construction, before returning it')
        return host
    class FailingFlush:
        def __init__(self):self.armed=False
        def write(self, wire):
            self.armed=json.loads(wire).get('status')=='REFERENCE_ONLY'
            if not self.armed:return sys.stdout.write(wire)
        def flush(self):
            if self.armed:raise OSError('injected synthetic sink flush error')
            return sys.stdout.flush()
    sink=FailingFlush() if mode=='sink-error' else RealBufferedSink(sys.stdout,note,next_byte,block=mode=='flush')
    def trace_return(_frame,event,arg):
        if event=='return':note(b'V',perf_counter_ns() if arg is True else 0)
        return trace_return
    def trace_revoke(frame,event,_arg):
        if event=='call' and frame.f_code is core.Authority.revoke.__code__:
            note(b'R',perf_counter_ns())
            return trace_return
        return None
    rollback_started=False
    def trace_rollback(frame,event,_arg):
        nonlocal rollback_started
        if event=='call' and frame.f_code is core.Authority.revoke.__code__ and not rollback_started:
            rollback_started=True
            note(b'Q',perf_counter_ns())
            assert next_byte()==b'T'
        return None
    with gate:
        if mode=='flush':settrace(trace_revoke)
        if mode.startswith('fail-after-'):sys.settrace(trace_rollback)
        try:
            board_domain.serve_directory(root,install,sys.stdin.buffer,sink,control)
            reason='returned'
        except InstalledFailure as exc:reason=str(exc)
        except OSError as exc:
            reason=str(exc)
            if reason not in ('board root already held','injected synthetic sink flush error'):raise
        finally:
            settrace(None)
            sys.settrace(None)
        unchanged='before' not in state or protected()==state['before']
        host=state.get('host'); lease=state.get('lease')
        leaks=sum(t.name=='board-owner-revoke' for t in __import__('threading').enumerate())
        assert not leaks and control.fileno()==-1 and unchanged
        frame=dict(reason=reason,installs=state['installs'],reads=state['reads'],grant_active=active(),
                   host_closed=None if host is None else host.closed,lease_current=None if lease is None else lease.current(),
                   project_unchanged=unchanged,watchers=leaks,child_still_running=True)
        print(json.dumps(frame),file=sys.stderr,flush=True)
        note(b'Z')
        # The parent proves lock release while this process remains alive.
        assert next_byte()==b'X'


def timed(read):
    finished=Queue(1)
    def run():
        try:finished.put((True,read()))
        except BaseException as ex:finished.put((False,ex))
    Thread(target=run,daemon=True).start()
    ok,value=finished.get(timeout=WAIT)
    if not ok:raise value
    return value


class Running:
    def __init__(self,proc,control,gate):
        self.proc,self.control,self.gate=proc,control,gate

    def event(self, key):
        from test_board_control_flush import exact, REPORT
        actual,t=REPORT.unpack(exact(self.gate.recv,REPORT.size))
        assert actual==key,(key,actual,t)
        return t

    def send(self, **m):
        self.proc.stdin.write(json.dumps(m).encode()+bytes([10]));self.proc.stdin.flush()

    def reply(self):
        return json.loads(timed(self.proc.stdout.readline))

    def observe(self):
        self.send(op='observe');out=self.reply()
        assert out['status']=='REGISTERED'
        return out['observation_id']

    def done(self):
        self.event(b'Z')
        report=json.loads(timed(self.proc.stderr.readline))
        assert self.proc.poll() is None and report['child_still_running']
        return report

    def finish(self):
        self.gate.sendall(b'X')
        assert self.proc.wait(timeout=WAIT)==0,self.proc.stderr.read()


@contextmanager
def host(root, mode):
    sockets=[]
    for _ in range(2):
        sockets.extend(socket.socketpair())
    c,o,g,w=sockets
    for sock in sockets:sock.settimeout(None)
    c.settimeout(WAIT);g.settimeout(WAIT)
    args=[sys.executable,'-B','-X','utf8',str(Path(__file__).resolve()),'--child',str(root),mode]
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=HERE,
                          env=dict(os.environ, FORGEPCB_DOMAIN_MODULE_SHA256=EXPECTED_CANDIDATE))
    try:
        proc.stdin.write(json.dumps([o.share(proc.pid).hex(),w.share(proc.pid).hex()]).encode()+bytes([10]))
        proc.stdin.flush();o.close();w.close()
        yield Running(proc,c,g)
    finally:
        if proc.poll() is None:
            proc.terminate();proc.wait(timeout=WAIT)
        for st in (proc.stdin,proc.stdout,proc.stderr):
            if not st.closed:st.close()
        for sock in sockets:sock.close()


@unittest.skipUnless(os.name=='nt','the actual candidate is Windows-only')
class DirectoryLaunchTests(unittest.TestCase):
    def setUp(self):
        from test_board_observation import FivePageBoard, stage_fixture
        self.temp=TemporaryDirectory(prefix='domain-')
        self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name).resolve()
        self.a=base/'FirstRoot'
        self.b=base/'OtherRoot'
        for f in (self.a,self.b):
            f.mkdir()
            stage_fixture(f,*FivePageBoard().archive())

    def deny(self,where):
        with host(where,'fast') as h:
            report=h.done()
            self.assertEqual(report['reason'],'board root already held')
            self.assertEqual((report['installs'],report['reads'],report['grant_active']),(0,0,False))
            h.finish()

    def read_now(self,h):
        h.event(b'I');h.event(b'S')
        key=h.observe()
        h.send(op='board-observation',observation_id=key)
        h.event(b'B');h.event(b'D')
        actual=h.reply()
        self.assertEqual((actual['status'],actual['pages'],actual['covered']),('REFERENCE_ONLY',5,2))
        self.assertFalse(actual['authorizes_write'] or actual['engineering_approval'] or actual['authorizes_release'])
        return key

    def check_cleanup(self,x,reason):
        self.assertEqual(x['reason'],reason)
        self.assertEqual(x['installs'],1)
        self.assertFalse(x['grant_active'] or x['lease_current'])
        self.assertTrue(x['host_closed'] and x['project_unchanged'])

    def test_same_root_denied_during_capture_and_real_pipe_flush_through_revoke(self):
        from test_board_control_flush import pipe_waiting,exact
        with host(self.a,'flush') as first:
            first.event(b'I');first.event(b'S');key=first.observe()
            first.send(op='board-observation',observation_id=key)
            first.event(b'B')
            self.deny(self.a)
            self.deny(self.a.with_name('firstroot'))  # same NTFS directory via alternate case
            with host(self.b,'fast') as other:
                self.read_now(other)
                other.proc.stdin.close()
                self.check_cleanup(other.done(),'returned')
                other.finish()
            first.gate.sendall(b'C');first.event(b'D')
            size=first.event(b'P')
            self.assertEqual(pipe_waiting(first.proc.stdout),size)
            first.gate.sendall(b'A');entered=first.event(b'F')
            self.deny(self.a)
            first.control.sendall(b'R')
            attempted=first.event(b'R')
            self.assertGreater(attempted,entered)
            self.assertEqual(select.select([first.control,first.gate],[],[],.15)[0],[])
            self.assertGreaterEqual(pipe_waiting(first.proc.stdout),size)
            drain=perf_counter_ns()
            self.assertEqual(timed(lambda:exact(first.proc.stdout.read,size)),b'~'*size)
            completed=first.event(b'E');revoked=first.event(b'V')
            self.assertLess(drain,completed)
            self.assertLess(completed,revoked)
            print(json.dumps(dict(arm='native-flush',full_pipe_padding=size,revoke_entered_ns=attempted,
                pipe_drained_ns=drain,os_write_completed_ns=completed,revoke_committed_ns=revoked,
                same_root_installs_while_flushing=0)),flush=True)
            out=first.reply();self.assertEqual((out['status'],out['pages']),('REFERENCE_ONLY',5))
            self.assertEqual(first.control.recv(1),b'K')
            self.deny(self.a)  # owner's grant has ended, application's root lease is still live
            first.send(op='board-observation',observation_id=key)
            self.assertEqual(first.reply(),{'status':'STALE'})
            first.proc.stdin.close();self.check_cleanup(first.done(),'returned')
            with host(self.a,'fast') as next_:
                self.read_now(next_)
                self.assertIsNone(first.proc.poll())
                next_.proc.stdin.close();self.check_cleanup(next_.done(),'returned');next_.finish()
            first.finish()

    def test_owner_eof_revokes_in_capture_but_root_released_only_at_stdio_eof(self):
        with host(self.a,'control-eof') as first:
            first.event(b'I');first.event(b'S');key=first.observe()
            first.send(op='board-observation',observation_id=key);first.event(b'B')
            first.control.close();first.event(b'V')
            self.deny(self.a)
            first.gate.sendall(b'C');first.event(b'D')
            self.assertEqual(first.reply(),{'status':'STALE'})
            first.proc.stdin.close();self.check_cleanup(first.done(),'returned')
            with host(self.a,'fast') as other:
                self.read_now(other)
                other.proc.stdin.close();self.check_cleanup(other.done(),'returned');other.finish()
            first.finish()

    def test_injected_flush_error_closes_host_and_lease_before_process_exits(self):
        with host(self.a,'sink-error') as first:
            first.event(b'I');first.event(b'S');key=first.observe()
            first.send(op='board-observation',observation_id=key);first.event(b'B');first.event(b'D')
            self.check_cleanup(first.done(),'injected synthetic sink flush error')
            with host(self.a,'fast') as other:
                self.read_now(other)
                other.proc.stdin.close();self.check_cleanup(other.done(),'returned');other.finish()
            first.finish()

    def test_installer_exception_revokes_lease_owned_grant_before_unlocking(self):
        for mode,expected in (('fail-after-ticket',None),('fail-after-host',False)):
            with self.subTest(mode=mode),host(self.a,mode) as first:
                first.event(b'I')
                if expected is False:first.event(b'S')
                # The actual Authority.revoke was reached in the installer's
                # rollback while the process is alive and the root is held.
                first.event(b'Q')
                self.deny(self.a)
                first.gate.sendall(b'T')
                ended=first.done()
                self.assertFalse(ended['lease_current'])
                self.assertFalse(ended['grant_active'],'returned from failing install with a live grant')
                if expected is False:self.assertTrue(ended['host_closed'])
                else:self.assertIsNone(ended['host_closed'])
                with host(self.a,'fast') as other:
                    self.read_now(other)
                    other.proc.stdin.close();self.check_cleanup(other.done(),'returned');other.finish()
                first.finish()
                print(json.dumps(dict(arm=mode,same_root_installs_during_rollback=0,reacquired_before_old_exit=True,**ended)),flush=True)


if __name__=='__main__':
    if sys.argv[1:2]==['--child']:child(Path(sys.argv[2]),sys.argv[3])
    else:
        load_fixture_modules()
        unittest.main()
