"""Data-only client checks, including a genuine privately launched BoardHost."""
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless

if __name__ == "__main__":
    # The subprocess runs this file directly, without an installed package.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forgepcb.board_read_client import BoardReadClient,BoardClientProtocolError,BoardClientStateError

KEY="a"*32
ERROR=dict(status="ERROR",reason="invalid_request_or_unavailable_input")
REF=dict(status="REFERENCE_ONLY",scope="retained_board_census",board="b1",pcb="p1",
         pages=5,covered=187,rows=549,transferred=189,excluded=4,repeated_uids=2,
         attribution="UNVERIFIED",connectivity="UNVERIFIED",engineering_approval=False,
         authorizes_write=False,authorizes_release=False)

def line(o):
    return json.dumps(o,separators=(",",":")).encode()+b"\n"

class RecordPipe(io.BytesIO):
    def close(self):
        if not self.closed:
            self.wire=self.getvalue()
        super().close()

def memory(*rows):
    request=RecordPipe()
    response=io.BytesIO(b"".join(x if type(x) is bytes else line(x) for x in rows))
    return BoardReadClient(request,response),request,response

class BoardReadClientTests(TestCase):
    def test_two_reads_and_close_have_only_service_issued_key(self):
        c,request,reply=memory(dict(status="REGISTERED",observation_id=KEY),REF,REF,dict(status="CLOSED"))
        with self.assertRaises(BoardClientStateError):
            c.read()
        self.assertEqual(c.observe().status,"REGISTERED")
        self.assertEqual(c.read().census.pages,5)
        self.assertEqual(c.read().census.covered,187)
        self.assertEqual(c.close().status,"CLOSED")
        self.assertTrue(request.closed and reply.closed)
        with self.assertRaises(BoardClientStateError):
            c.close()
        self.assertEqual([json.loads(l) for l in request.wire.splitlines()],
          [dict(op="observe"),dict(op="board-observation",observation_id=KEY),
           dict(op="board-observation",observation_id=KEY),dict(op="close")])

    def test_remote_error_clears_key_and_requires_new_observe(self):
        c,request,reply=memory(dict(status="REGISTERED",observation_id=KEY),ERROR,dict(status="STALE"),
                              dict(status="CLOSED"))
        self.assertEqual(c.observe().status,"REGISTERED")
        self.assertEqual(c.read().reason,ERROR["reason"])
        with self.assertRaises(BoardClientStateError):
            c.read()
        self.assertEqual(c.observe().status,"STALE")
        with self.assertRaises(BoardClientStateError):
            c.read()
        self.assertEqual(c.close().status,"CLOSED")
        self.assertEqual([json.loads(l)["op"] for l in request.wire.splitlines()],
                         ["observe","board-observation","observe","close"])

    def test_closed_error_does_not_turn_into_close_ack(self):
        c,request,reply=memory(ERROR)
        self.assertEqual(c.close().status,"ERROR")
        self.assertTrue(request.closed and reply.closed)

    def test_bad_framing_and_incomplete_transport_fail_closed(self):
        bad=[b"",b'{"status":"STALE"}',b'{"status":"STALE","status":"STALE"}\n',
             b'{"status":"STALE","value":NaN}\n',b'\xff\n',b' '*8192+b'\n',
             dict(status="REGISTERED",observation_id="C:/private/owner"),
             dict(status="REGISTERED",observation_id=KEY,receipt="private"),
             dict(status="OBSERVED",scope="reference_only"),REF]
        for frame in bad:
            with self.subTest(frame_kind=type(frame).__name__,length=len(frame)):
                c,request,reply=memory(frame)
                with self.assertRaisesRegex(BoardClientProtocolError,"invalid board host response or broken pipe"):
                    c.observe()
                self.assertTrue(request.closed and reply.closed)
                with self.assertRaises(BoardClientStateError):
                    c.close()
                self.assertEqual(request.wire,line(dict(op="observe")))

    def test_census_can_never_assert_write_or_republish_unknown_fields(self):
        altered=[REF|dict(authorizes_write=True),REF|dict(authorizes_release=True),
                 REF|dict(engineering_approval=True),REF|dict(covered=True),
                 REF|dict(archive_path="private"),REF|dict(board="C:/private"),
                 dict(status="CLOSED")]
        for row in altered:
            with self.subTest(row_kind=row.get("status")):
                c,request,reply=memory(dict(status="REGISTERED",observation_id=KEY),row)
                c.observe()
                with self.assertRaises(BoardClientProtocolError):
                    c.read()
                self.assertTrue(request.closed and reply.closed)

    def test_text_or_paths_not_accepted_as_prebuilt_binary_pipes(self):
        for value in ("/tmp/project",Path("some-project"),io.StringIO()):
            with self.assertRaises(TypeError):
                BoardReadClient(value,io.BytesIO())


def private_host(handle):
    from msvcrt import open_osfhandle
    from forgepcb.board_archive_receipt import OwnerAnchor
    from forgepcb.board_domain import serve_directory
    from forgepcb.sealed_board_reader import open_sealed_board
    from test_sealed_board_reader import Fixture,FIXTURE_ANCHOR,OP
    with os.fdopen(open_osfhandle(int(handle),os.O_RDONLY|os.O_BINARY),"rb") as boot:
        cfg=json.loads(boot.readline(8192))
        assert not boot.read(1)
    f=Fixture()
    auth,ledger,port=f.port()
    with socket.fromshare(bytes.fromhex(cfg["socket"])) as ctl:
        reader=open_sealed_board(io.BytesIO(f.raw),receipt_raw=f.receipt,
          owner_anchor=OwnerAnchor(FIXTURE_ANCHOR,f.launch_sha,"2"*64),launch=f.launch,runtime=f.runtime,
          side="FIRST",pair=f.first,saved_members=f.saved,link=f.link,local_cut=f.cut)
        root=Path(cfg["root"])
        install=reader.directory_installer(root,ledger=ledger,port=port,authority=auth,operator=OP)
        serve_directory(root,install,sys.stdin.buffer,sys.stdout,ctl)
    assert not auth._grants
    print(json.dumps(dict(pid=os.getpid(),cleared=True)),file=sys.stderr,flush=True)


@skipUnless(os.name=="nt","sealed directory host uses Windows owner leases")
class BoardReadClientProcessTests(TestCase):
    def test_actual_prebuilt_pipes_read_and_owner_revocation(self):
        from msvcrt import get_osfhandle
        from forgepcb import board_control
        from test_sealed_board_reader import Fixture
        with TemporaryDirectory(prefix="board-client-") as temp:
            root=Path(temp)/"source"
            Fixture().materialize(root)
            reader,writer=os.pipe()
            owner,receiver=socket.socketpair()
            with owner,receiver,os.fdopen(reader,"rb") as inherit,os.fdopen(writer,"wb") as boot:
                handle=get_osfhandle(inherit.fileno())
                os.set_handle_inheritable(handle,True)
                try:
                    p=subprocess.Popen([sys.executable,"-B","-X","utf8",str(Path(__file__).resolve()),"--host",str(handle)],
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       close_fds=True,startupinfo=subprocess.STARTUPINFO(lpAttributeList={"handle_list":[handle]}))
                finally:
                    os.set_handle_inheritable(handle,False)
                with p:
                    try:
                        inherit.close()
                        boot.write(line(dict(root=str(root),socket=receiver.share(p.pid).hex())))
                        boot.close()
                        receiver.close()
                        # Only the data handles are available to the client.
                        c=BoardReadClient(p.stdin,p.stdout)
                        self.assertEqual(c.observe().status,"REGISTERED")
                        report=c.read()
                        self.assertEqual(report.status,"REFERENCE_ONLY")
                        self.assertEqual(report.census.pages,5)
                        self.assertEqual(c.read(),report)
                        self.assertIs(board_control.withdraw_before_change(owner),True)
                        self.assertEqual(c.read().status,"STALE")
                        with self.assertRaises(BoardClientStateError):
                            c.read()
                        self.assertEqual(c.observe().status,"STALE")
                        self.assertEqual(c.close().status,"CLOSED")
                        self.assertEqual(p.wait(timeout=12),0)
                        self.assertEqual(json.loads(p.stderr.read()),dict(pid=p.pid,cleared=True))
                    finally:
                        if p.poll() is None:p.kill();p.wait(timeout=12)

    def test_actual_ordinary_cli_host_is_not_a_provisioned_boardhost(self):
        from test_jlc_adapter import files
        with TemporaryDirectory(prefix="ordinary-cli-") as t:
            root=Path(t)
            for item in files(move=True):
                (root/item.location).write_bytes(item.raw)
            # Real previous CLI, not a mock returning OBSERVED.
            route=[sys.executable,"-B","-X","utf8","-m","forgepcb","host","--root",str(root),"--stdio"]
            p=subprocess.Popen(route,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            with p:
                try:
                    c=BoardReadClient(p.stdin,p.stdout)
                    with self.assertRaises(BoardClientProtocolError):
                        c.observe()
                    self.assertTrue(p.stdin.closed and p.stdout.closed)
                    self.assertEqual(p.wait(timeout=12),0)
                finally:
                    if p.poll() is None:p.kill();p.wait(timeout=12)
            # Record the actual shape without asking the data client to accept its
            # legacy registration namespace.
            pp=subprocess.run(route,input=line(dict(op="observe"))+line(dict(op="close")),
                              capture_output=True,timeout=12)
            self.assertEqual(pp.returncode,0,pp.stderr)
            rows=[json.loads(x) for x in pp.stdout.splitlines()]
            self.assertEqual([x["status"] for x in rows],["OBSERVED","CLOSED"])

if __name__=="__main__":
    if sys.argv[1:2]==["--host"]:private_host(sys.argv[2])
    else:
        from unittest import main
        main()
