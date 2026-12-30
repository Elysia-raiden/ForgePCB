"""Synthetic sealed fixture, native Windows pipe and separate member writer."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
from time import perf_counter_ns
import unittest
from unittest.mock import patch

WAIT=10


def disposable(name):
    path=Path(name)
    root=path
    while root.name and not root.name.startswith('sealed-member-it-'):
        root=root.parent
    assert root.name.startswith('sealed-member-it-') and path.is_relative_to(root/'reader-root')
    assert path.is_absolute() and str(path.resolve(strict=True))==str(path) and path.is_file() and not path.is_symlink()
    return path


def writer(mode, name):
    import ctypes as ct
    import msvcrt
    from ctypes import wintypes as w
    path=disposable(name)
    if mode=='replace':
        source=path
        while not source.name.startswith('sealed-member-it-'):source=source.parent
        alternate=source/'equivalent-member.epcb2'
        assert alternate.is_relative_to(source) and str(alternate.resolve(strict=True))==str(alternate)
        assert alternate.is_file() and not alternate.is_symlink()
        try:os.replace(alternate,path)
        except PermissionError as ex:print(json.dumps(dict(replaced=False,winerror=ex.winerror)))
        else:print(json.dumps(dict(replaced=True,winerror=None)))
        return
    api=ct.WinDLL('kernel32',use_last_error=True)
    api.CreateFileW.argtypes=(w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE)
    api.CreateFileW.restype=w.HANDLE
    api.CloseHandle.argtypes=(w.HANDLE,)
    api.CloseHandle.restype=w.BOOL
    handle=api.CreateFileW(str(path),0x40000000,7,None,3,0x00200000,None)
    if not handle or handle==ct.c_void_p(-1).value:
        assert mode=='append'
        print(json.dumps(dict(opened=False,winerror=ct.get_last_error(),written=0)))
        return
    try:fd=msvcrt.open_osfhandle(handle,os.O_WRONLY|os.O_BINARY)
    except BaseException:
        api.CloseHandle(handle)
        raise
    try:
        if mode=='hold':
            print('READY',flush=True)
            assert sys.stdin.readline().strip()=='RELEASE'
        else:
            assert mode=='append'
            os.lseek(fd,0,os.SEEK_END)
            n=os.write(fd,bytes([10]))
            print(json.dumps(dict(opened=True,winerror=None,written=n)))
    finally:os.close(fd)


def args(mode,path):
    return [sys.executable,'-I','-B','-X','utf8',str(Path(__file__).resolve()),'--writer',mode,str(path)]


def append(path):
    p=subprocess.run(args('append',path),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=WAIT)
    assert p.returncode==0,p.stderr.decode('utf8','replace')
    return json.loads(p.stdout)


def replace_identical(path):
    p=subprocess.run(args('replace',path),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=WAIT)
    assert p.returncode==0,p.stderr.decode('utf8','replace')
    return json.loads(p.stdout)


@contextmanager
def open_writer(path):
    with subprocess.Popen(args('hold',path),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
        try:
            assert timed(p.stdout.readline).strip()==b'READY'
            yield
            p.stdin.write(b'RELEASE'+bytes([10]));p.stdin.flush()
            assert p.wait(timeout=WAIT)==0,p.stderr.read()
        finally:
            if p.poll() is None:p.terminate();p.wait(timeout=WAIT)


def timed(callback):
    outcome=Queue(1)
    def go():
        try:outcome.put((True,callback()))
        except BaseException as e:outcome.put((False,e))
    Thread(target=go,daemon=True).start()
    ok,value=outcome.get(timeout=WAIT)
    if not ok:raise value
    return value


def test_imports():
    fallback=Path(__file__).resolve().parent.parent
    setting=os.environ.get('FORGEPCB_SINGLE_MEMBER_TEST_PARENT')
    root=Path(setting).resolve(strict=True) if setting else fallback
    sys.path[:0]=[str(root),str(root/'tests')]


def raw_request(op,**kwargs):
    return json.dumps(dict(op=op,**kwargs),separators=(',',':')).encode()+bytes([10])


@unittest.skipUnless(os.name=='nt','sealed Win32 read-sharing integration')
class SealedMemberSharing(unittest.TestCase):
    def setUp(self):
        from test_sealed_board_reader import Fixture, OP
        f=Fixture()
        tmp=tempfile.TemporaryDirectory(prefix='sealed-member-it-')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()/'reader-root'
        f.materialize(self.root)
        p=next(d.path for d in f.first.inventory.documents if d.role=='pcb' and d.uid==f.first.inventory.request.pcb)
        self.board=self.root/p;self.original=f.saved[p]
        self.reader=f.open()
        a,l,p=f.port()
        self.authority=a
        self.install=self.reader.directory_installer(self.root,ledger=l,port=p,authority=a,operator=OP)

    def grants(self):
        with self.authority._lock:return len(self.authority._grants)

    def test_registered_member_write_excluded_during_native_flush_and_to_eof(self):
        import msvcrt
        from forgepcb.board_domain import serve_directory
        from test_board_control_flush import RealBufferedSink, exact, pipe_waiting
        x,y=os.pipe()
        for fd in (x,y):msvcrt.setmode(fd,os.O_BINARY)
        with os.fdopen(x,'rb',buffering=0) as pipe_in,os.fdopen(y,'wb',buffering=0) as pipe_out:
            peer,control=socket.socketpair()
            with peer,control:
                inbox=Queue();events=Queue();allow=Event();ended=Event()
                faults=[]
                sink=RealBufferedSink(pipe_out,lambda *v:events.put(v),
                    lambda:b'A' if allow.wait(WAIT) else b'!',block=True)
                def items():
                    while True:
                        frame=inbox.get(timeout=WAIT)
                        if frame is None:return
                        yield frame
                def server():
                    try:serve_directory(self.root,self.install,items(),sink,control)
                    except BaseException as exc:faults.append(exc)
                    finally:ended.set()
                def recv():return json.loads(timed(pipe_in.readline))
                def mark(want):
                    tag,n=events.get(timeout=WAIT)
                    self.assertEqual(tag,want)
                    return n
                worker=Thread(target=server,daemon=True)
                worker.start()
                try:
                    inbox.put(raw_request('observe'))
                    obs=recv();self.assertEqual(obs['status'],'REGISTERED')
                    req=raw_request('board-observation',observation_id=obs['observation_id'])
                    inbox.put(req)
                    pad=mark(b'P')
                    self.assertEqual(pipe_waiting(pipe_in),pad)
                    allow.set()
                    entered=mark(b'F')
                    at_flush=append(self.board)
                    self.assertTrue(events.empty(),'native pipe flush returned before the read end was drained')
                    self.assertEqual(self.grants(),1)
                    drained=perf_counter_ns()
                    self.assertEqual(timed(lambda:exact(pipe_in.read,pad)),b'~'*pad)
                    out=recv()
                    finished=mark(b'E')
                    self.assertLess(entered,drained)
                    self.assertLess(drained,finished)
                    inbox.put(req);after=recv()
                    before_eof=append(self.board)
                    inbox.put(None)
                    self.assertTrue(ended.wait(WAIT))
                    self.assertFalse(faults)
                    self.assertEqual(self.grants(),0)
                    self.assertEqual(control.fileno(),-1)
                    after_eof=append(self.board)
                    print(json.dumps(dict(case='flush-eof',pad=pad,write_at_flush=at_flush,first=out['status'],
                        second=after['status'],write_before_eof=before_eof,write_after_eof=after_eof)),flush=True)
                    self.assertEqual(at_flush,dict(opened=False,winerror=32,written=0))
                    self.assertEqual(before_eof,dict(opened=False,winerror=32,written=0))
                    self.assertEqual((out['status'],out['pages'],out['covered']),('REFERENCE_ONLY',5,2))
                    self.assertEqual(after,out)
                    self.assertFalse(out['authorizes_write'] or out['engineering_approval'] or out['authorizes_release'])
                    self.assertEqual(after_eof,dict(opened=True,winerror=None,written=1))
                    self.assertEqual(self.board.read_bytes(),self.original+bytes([10]))
                finally:
                    allow.set()
                    inbox.put(None)
                    worker.join(timeout=WAIT)

    def test_preexisting_writer_refused_before_issue_with_lease_released(self):
        from io import StringIO
        from forgepcb.board_domain import exclusive_root, serve_directory
        authority=self.authority
        sink=StringIO()
        with open_writer(self.board):
            # The pre-existing writer intentionally shares reads; ordinary
            # reading works, so this arm requires the stricter share contract.
            self.assertEqual(sha256(self.board.read_bytes()).digest(),sha256(self.original).digest())
            peer,control=socket.socketpair()
            reason=None
            with peer,control,patch.object(authority,'issue_read',wraps=authority.issue_read) as calls:
                try:serve_directory(self.root,self.install,[raw_request('observe')],sink,control)
                except (OSError,ValueError) as ex:reason=str(ex)
                count=calls.call_count
            print(json.dumps(dict(case='existing-writer',refusal=reason,issue_count=count,
                                  emitted_rows=len(sink.getvalue().splitlines()))),flush=True)
            self.assertIsNotNone(reason,'an already-open writer must block installation')
            self.assertEqual(count,0)
            self.assertEqual(sink.getvalue(),'')
            self.assertEqual(self.grants(),0)
            with exclusive_root(self.root) as lease:self.assertTrue(lease.current())

    def test_native_equal_byte_equal_mtime_replace_denied_until_eof(self):
        from io import StringIO
        from forgepcb.board_domain import serve_directory
        before=self.board.stat()
        alt=self.root.parent/'equivalent-member.epcb2'
        alt.write_bytes(self.original)
        os.utime(alt,ns=(before.st_atime_ns,before.st_mtime_ns))
        similar=alt.stat()
        self.assertNotEqual(similar.st_ino,before.st_ino)
        self.assertEqual((similar.st_size,similar.st_mtime_ns,alt.read_bytes()),
                         (before.st_size,before.st_mtime_ns,self.original))
        peer,control=socket.socketpair()
        waiting=Event();eof=Event();finished=Event()
        errors=[];sink=StringIO()
        def source():
            yield raw_request('observe')
            waiting.set()
            if not eof.wait(WAIT):raise AssertionError('EOF barrier expired')
        def lane():
            try:serve_directory(self.root,self.install,source(),sink,control)
            except BaseException as ex:errors.append(ex)
            finally:finished.set()
        with peer,control:
            t=Thread(target=lane,daemon=True);t.start()
            try:
                self.assertTrue(waiting.wait(WAIT),errors)
                self.assertEqual(json.loads(sink.getvalue())['status'],'REGISTERED')
                during=replace_identical(self.board)
                mid=self.board.stat()
            finally:
                eof.set();self.assertTrue(finished.wait(WAIT),errors);t.join(timeout=WAIT)
            self.assertFalse(errors)
            self.assertEqual(self.grants(),0)
            self.assertEqual(control.fileno(),-1)
        if during['replaced']:
            # Preserve both observations even on the unprotected baseline.
            alt.write_bytes(self.original)
            os.utime(alt,ns=(before.st_atime_ns,before.st_mtime_ns))
            similar=alt.stat()
        after=replace_identical(self.board)
        new=self.board.stat()
        print(json.dumps(dict(case='exact-replace-eof',during=during,after=after,
                    before_inode=before.st_ino,during_inode=mid.st_ino,after_inode=new.st_ino,
                    same_byte_length_mtime=(new.st_size,new.st_mtime_ns,self.board.read_bytes())==
                        (before.st_size,before.st_mtime_ns,self.original))),flush=True)
        self.assertFalse(during['replaced'])
        self.assertIn(during['winerror'],(5,32))
        self.assertEqual(mid.st_ino,before.st_ino)
        self.assertEqual(after,dict(replaced=True,winerror=None))
        self.assertEqual(new.st_ino,similar.st_ino)
        self.assertEqual((new.st_size,new.st_mtime_ns,self.board.read_bytes()),
                         (before.st_size,before.st_mtime_ns,self.original))


if __name__=='__main__':
    if sys.argv[1:2]==['--writer']:writer(sys.argv[2],sys.argv[3])
    else:
        test_imports()
        unittest.main()
