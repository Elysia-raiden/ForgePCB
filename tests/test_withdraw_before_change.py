"""Real parent sockets/subprocesses for the conservative withdrawal helper."""
import json
import os
from pathlib import Path
from queue import Queue
import socket
import subprocess
import sys
import tempfile
from threading import Thread
from time import monotonic
import unittest
from unittest.mock import patch

WAIT=8

def qlines(stream):
    q=Queue()
    def collect():
        for line in stream:q.put(line)
        q.put(None)
    Thread(target=collect,daemon=True).start()
    return q

def shutdown_process(p):
    if p.poll() is None:
        p.kill()
        p.wait(WAIT)

def json_line(data):
    return json.dumps(data).encode("ascii")+b"\n"

def peer_child(mode):
    if os.name=="nt":
        shares=json.loads(sys.stdin.buffer.readline())
        endpoint=socket.fromshare(bytes.fromhex(shares[0]))
    else:
        endpoint=socket.socket(fileno=int(sys.argv[3]))
    with endpoint:
        endpoint.settimeout(WAIT)
        if mode in ("preloaded","eof-before-r"):
            if mode=="preloaded":endpoint.sendall(b"K")
            else:endpoint.shutdown(socket.SHUT_WR)
            # Announce only after the unsolicited K/EOF was sent. The parent
            # separately checks readability before calling the actual helper.
            print(json.dumps(dict(ready=True,mode=mode)),flush=True)
            try:
                inbound=endpoint.recv(1)
            except ConnectionResetError:
                # Windows may reset on close with the unsolicited K unread.
                inbound=b""
            assert inbound==b"","preflight must not send R"
            observed_R=False
        else:
            first=endpoint.recv(1)
            assert first==b"R",first
            observed_R=True
            if mode=="bad":endpoint.sendall(b"!")
            elif mode=="ack":endpoint.sendall(b"K")
            else:assert mode in ("timeout","disconnect")
            if mode!="disconnect":
                # Silent arm keeps the open socket until local consumption.
                assert endpoint.recv(1)==b""
        print(json.dumps(dict(mode=mode,observed_R=observed_R,pid=os.getpid())),flush=True)

def board_child(root):
    from test_board_control_pipe import child
    shares=json.loads(sys.stdin.buffer.readline()) if os.name=="nt" else None
    child(Path(root),shares,sys.argv[3:])

class WithdrawBeforeChangeTests(unittest.TestCase):
    def launch(self,mode,arg,*sockets):
        import forgepcb
        package=Path(forgepcb.__file__).resolve().parent.parent
        env=os.environ|{"PYTHONPATH":os.pathsep.join(map(str,(package,package/"tests")))}
        args=[sys.executable,"-B","-X","utf8",str(Path(__file__).resolve()),mode,arg]
        extra={}
        if os.name!="nt":
            fds=tuple(x.fileno() for x in sockets)
            extra["pass_fds"]=fds
            args.extend(map(str,fds))
        p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           cwd=package,env=env,**extra)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stdin.close)
        self.addCleanup(shutdown_process,p)
        if os.name=="nt":
            p.stdin.write(json_line([s.share(p.pid).hex() for s in sockets]))
            p.stdin.flush()
        for child_side in sockets:child_side.close()
        return p

    def peer_case(self,mode,timeout=2.0):
        from select import select
        from forgepcb.board_control import withdraw_before_change
        left,right=socket.socketpair()
        with left,right:
            p=self.launch("--peer",mode,right)
            self.assertNotEqual(p.pid,os.getpid())
            out=qlines(p.stdout)
            preflight=mode in ("preloaded","eof-before-r")
            if preflight:
                self.assertEqual(json.loads(out.get(timeout=WAIT)),dict(ready=True,mode=mode))
                self.assertEqual(select([left],[],[],WAIT)[0],[left])
            start=monotonic()
            if preflight:
                sends=[]
                sendall=socket.socket.sendall
                def observe_send(endpoint,data,*args,**kw):
                    if endpoint is left:sends.append(bytes(data))
                    return sendall(endpoint,data,*args,**kw)
                # Delegate every call to real Winsock, but separately wiretap
                # the local attempt, since peer reset might discard bytes.
                with patch.object(socket.socket,"sendall",new=observe_send):
                    ok=withdraw_before_change(left,timeout=timeout)
                self.assertEqual(sends,[])
            else:
                ok=withdraw_before_change(left,timeout=timeout)
            seconds=monotonic()-start
            self.assertIs(ok,mode=="ack")
            self.assertEqual(left.fileno(),-1,"must close the consumed endpoint")
            self.assertIs(withdraw_before_change(left,timeout=.1),False)
            if mode=="timeout":
                self.assertGreaterEqual(seconds,timeout*.75)
                self.assertLess(seconds,2.0)
            self.assertEqual(p.wait(timeout=WAIT),0,p.stderr.read().decode(errors="replace"))
            self.assertEqual(json.loads(out.get(timeout=WAIT)),
                             dict(mode=mode,observed_R=not preflight,pid=p.pid))
            self.assertIsNone(out.get(timeout=WAIT))

    def test_confirmed_k_consumes_socket_and_cannot_be_replayed(self):
        self.peer_case("ack")

    def test_other_ack_fails_closed(self):
        self.peer_case("bad")

    def test_peer_disconnecting_after_r_is_not_ack(self):
        self.peer_case("disconnect")

    def test_live_but_silent_peer_times_out_and_cannot_be_retried(self):
        self.peer_case("timeout",timeout=.4)

    def test_prequeued_k_fails_without_sending_r(self):
        self.peer_case("preloaded")

    def test_preexisting_eof_fails_without_sending_r(self):
        self.peer_case("eof-before-r")

    def test_out_of_contract_timeout_is_false_and_consumes_the_socket(self):
        from forgepcb.board_control import withdraw_before_change
        for bad in (0,-1,60.1,float("inf"),float("nan"),True,"2"):
            with self.subTest(bad=bad):
                left,right=socket.socketpair()
                with left,right:
                    right.settimeout(WAIT)
                    self.assertIs(withdraw_before_change(left,timeout=bad),False)
                    self.assertEqual(left.fileno(),-1)
                    self.assertEqual(right.recv(1),b"","invalid options must not send R")

    def test_send_failure_consumes_even_open_endpoint(self):
        from forgepcb.board_control import withdraw_before_change
        left,right=socket.socketpair()
        with left,right:
            left.shutdown(socket.SHUT_WR)
            self.assertIs(withdraw_before_change(left,timeout=.5),False)
            self.assertEqual(left.fileno(),-1)
            self.assertIs(withdraw_before_change(left,timeout=.1),False)

    def test_real_serve_owned_ack_before_blocked_original_returns(self):
        from forgepcb.board_control import withdraw_before_change
        control,child_control=socket.socketpair()
        gate,child_gate=socket.socketpair()
        with control,child_control,gate,child_gate,tempfile.TemporaryDirectory(prefix="withdraw-original-") as root:
            p=self.launch("--board",root,child_control,child_gate)
            gate.settimeout(WAIT)
            q=qlines(p.stdout)
            def send(obj):
                p.stdin.write(json_line(obj))
                p.stdin.flush()
            def recv():
                line=q.get(timeout=WAIT)
                self.assertIsNotNone(line)
                return json.loads(line)
            send(dict(op="observe"))
            reg=recv()
            self.assertEqual(reg["status"],"REGISTERED")
            req=dict(op="board-observation",observation_id=reg["observation_id"])
            send(req)
            self.assertEqual(gate.recv(1),b"B")
            self.assertTrue(q.empty())
            self.assertIs(withdraw_before_change(control,timeout=2.0),True)
            self.assertEqual(control.fileno(),-1)
            self.assertIs(withdraw_before_change(control,timeout=.1),False)
            self.assertEqual(gate.recv(1),b"V")
            self.assertTrue(q.empty())
            gate.sendall(b"C")
            self.assertEqual(gate.recv(1),b"D")
            self.assertEqual(recv(),dict(status="STALE"))
            send(req)
            self.assertEqual(recv(),dict(status="STALE"))
            send(dict(op="observe"))
            self.assertEqual(recv(),dict(status="STALE"))
            send(dict(op="close"))
            self.assertEqual(recv(),dict(status="CLOSED"))
            p.stdin.close()
            self.assertEqual(p.wait(timeout=WAIT),0)
            self.assertIsNone(q.get(timeout=WAIT))
            self.assertEqual(json.loads(p.stderr.read()),dict(reads=1,cleaned_up=True,pid=p.pid))

if __name__=="__main__":
    if sys.argv[1:2]==["--peer"]:peer_child(sys.argv[2])
    elif sys.argv[1:2]==["--board"]:board_child(sys.argv[2])
    else:unittest.main()
