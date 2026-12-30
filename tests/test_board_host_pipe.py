"""Portable Windows BoardHost pipe and live-registration regression."""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import faulthandler
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
from threading import Event, Lock, Thread, current_thread
from time import perf_counter_ns

BOOT=("import runpy,sys;from pathlib import Path;"
      "p=Path(sys.argv.pop(1)).resolve();sys.path[:0]=[str(p),str(p/'tests')];"
      "runpy.run_path(sys.argv.pop(1),run_name='__main__')")
ACTIONS=("revoke","advance","close","retire")


def sha(raw):
    return sha256(raw).hexdigest()


def dump(row):
    return json.dumps(row,ensure_ascii=True,separators=(",",":"))


def pipe_type():
    import ctypes
    from ctypes import wintypes
    import msvcrt
    f=ctypes.WinDLL("kernel32",use_last_error=True).GetFileType
    f.argtypes,f.restype=[wintypes.HANDLE],wintypes.DWORD
    return f(msvcrt.get_osfhandle(sys.stdout.fileno()))


def setup(watched=False):
    from dataclasses import replace
    from forgepcb import live_page_sample as r3, session_core as c
    from forgepcb.board_host import BoardHost
    from forgepcb.board_observation import BoardObservation
    from test_board_observation import FivePageBoard,SyntheticOwner

    fixture=SyntheticOwner(*FivePageBoard().archive())
    a,cut,link=fixture.authority,fixture.cut,object()
    assert "synthetic" in cut.session
    state={"cut":cut,"capture_hook":None,"captures":0,"notices":[]}
    operator="synthetic-board-operator"
    watcher=None
    if watched:
        pin=r3.ReadScope(cut.session,cut.project,fixture.pair.inventory.request.sch,cut.page,
                         "synthetic-watch-tab",cut.target)
        nonce=a.begin_baseline(link,cut,operator,pin,ttl=30)
        assert nonce
        focus={"fields":{"documentType":1,"uuid":pin.page,"parentProjectUuid":pin.project,"tabId":pin.tab}}
        def row(header,body):
            return dump(header)+"||"+dump(body)+"|\n"
        src=row({"type":"DOCHEAD"},{"uuid":pin.page,"docType":"SCH_PAGE"})
        src+=row({"type":"TEXT","id":pin.target},{"value":"synthetic watcher"})
        raw=dump({"ok":True,"value":{"captureId":nonce,"activeBefore":focus,"activeAfter":focus,
             "project":{"fields":{"uuid":pin.project}},
             "page":{"fields":{"uuid":pin.page,"parentSchematicUuid":pin.schematic}},
             "object":{"id":pin.target,"type":"Text","content":"synthetic watcher"},
             "documentSource":{"api":"SYS_FileManager.getDocumentSource","status":"complete",
                               "source":src,"utf8Bytes":len(src.encode())}}}).encode()
        grant,watcher=a.finish_baseline(link,nonce,cut.session,raw)
    else:
        grant=a.issue_read(link,cut,operator,ttl=30)
    def capture(remote,request):
        assert remote is link and request.cut==cut
        state["captures"]+=1
        if state["capture_hook"] is not None:
            state["capture_hook"]()
        return fixture.originals
    port=c.OwnerPort(lambda remote:state["cut"] if remote is link else None,
                     lambda *_:True,lambda *_:None,lambda *_:False,lambda *_:False,a)
    observation=BoardObservation(cut,fixture.pair,fixture.hashes)
    host=BoardHost(fixture.ledger,port,link,observation,capture,grant,operator)
    alternate=replace(cut,revision="synthetic-new-revision")
    mutations={"revoke":lambda:a.revoke(grant),
               "advance":lambda:a.advance(alternate),
               "close":host.close,
               "retire":lambda:host._core.retire(host._ticket)}
    return c,fixture,port,host,state,grant,mutations,watcher


def trial(case,action):
    from forgepcb import project_host
    c,fixture,port,host,state,grant,mutations,watcher=setup(case=="watch-cycle")
    old_page_frame=None
    if case in ("page-cycle","page-replay","page-replay-after-key"):
        from forgepcb.live_page_sample import ReadScope
        scope=ReadScope(fixture.pair.session,fixture.pair.project_id,fixture.pair.inventory.request.sch,
                        fixture.cut.page,f"{fixture.cut.page}@{fixture.pair.project_id}","synthetic-text")
        from dataclasses import replace
        assert host.watch_page(replace(scope,tab=scope.tab+"-wrong")) is None
        watcher=host.watch_page(scope)
        assert watcher is not None
        if case in ("page-replay","page-replay-after-key"):
            tag=watcher.request()
            assert tag["seq"]==1
            f={"fields":{"uuid":scope.page,"documentType":1,"tabId":scope.tab,"parentProjectUuid":scope.project}}
            src=(dump({"type":"DOCHEAD"})+"||"+dump({"docType":"SCH_PAGE","uuid":scope.page})+"|\n"+
                 dump({"type":"TEXT","id":scope.target})+"||"+dump({"value":"synthetic unchanged"})+"|\n")
            raw=dump({"ok":True,"value":{"seq":1,"captureId":tag["nonce"],"activeBefore":f,"activeAfter":f,
                 "project":{"fields":{"uuid":scope.project}},
                 "page":{"fields":{"uuid":scope.page,"parentSchematicUuid":scope.schematic}},
                 "object":{"type":"Text","id":scope.target,"content":"synthetic unchanged"},
                 "documentSource":{"api":"SYS_FileManager.getDocumentSource","status":"complete","source":src,
                                   "utf8Bytes":len(src.encode())}}}).encode()
            header={"stage":"same_read","rc":0,"seq":1,"captureId":tag["nonce"],"sessionId":scope.session,
                    "bytes":len(raw),"sha256":sha(raw)}
            assert watcher.receive(host._link,header,raw).value=="no_observed_change"
            assert watcher.request()["seq"]==2
            old_page_frame=(header,raw)
    expected={"op":"board-observation","observation_id":host._key}
    assert pipe_type()==3
    t0=perf_counter_ns()
    timeline, errors=[],[]
    mu=Lock()
    wanted,attempted,finished,at_gate=Event(),Event(),Event(),Event()

    def event(label,**detail):
        with mu:
            row={"event":label,"ns":perf_counter_ns()-t0,"thread":current_thread().name,**detail}
            timeline.append(row)
            print("TRACE "+dump(row),file=sys.stderr,flush=True)

    def replay_old_page():
        assert old_page_frame is not None
        assert watcher.receive(host._link,*old_page_frame).value=="missing_or_unchecked_sample"
        with fixture.authority._lock:
            assert fixture.authority._active(grant) is None
        event("old_page_frame_revoked_current_grant_before_board_capture")

    if case=="page-replay":
        replay_old_page()

    a=fixture.authority
    lock_state = watcher._lock if case=="page-cycle" else watcher._mutex if case=="watch-cycle" else None
    if lock_state is not None:
        native_hold=a._delivery.hold

        @contextmanager
        def instrumented(*,disclose=False):
            if current_thread().name=="owner-action" and not disclose:
                event("watcher_revoke_arrived_at_delivery_gate",watcher_mutex_locked=lock_state.locked())
                at_gate.set()
            with native_hold(disclose=disclose):
                yield

        a._delivery.hold=instrumented

    def change():
        try:
            assert wanted.wait(4)
            event("mutation_started",operation=action)
            attempted.set()
            if case=="watch-cycle":
                watcher.observe(None)
            elif case=="page-cycle":
                watcher.close()
            else:
                result=mutations[action]()
                if action in ("revoke","retire"):
                    assert result is True
            event("mutation_returned",operation=action)
        except BaseException as exc:
            errors.append(str(exc))
        finally:
            finished.set()

    use_actor=case in ("pre","post","write-error","flush-error","watch-cycle","page-cycle","observe-flush")
    actor=Thread(target=change,name="owner-action",daemon=True)
    if use_actor:
        actor.start()

    def before_commit():
        wanted.set()
        assert finished.wait(4)
    if case=="pre":
        state["capture_hook"]=before_commit

    original_take=host._core.take
    def tapped_take(ticket,notice,**kw):
        state["notices"].append(notice)
        return original_take(ticket,notice,**kw)
    host._core.take=tapped_take

    class Sink:
        is_reference=False
        is_registration=False
        sections=0

        def write(self,line):
            status=json.loads(line).get("status")
            self.is_reference=status=="REFERENCE_ONLY"
            self.is_registration=status=="REGISTERED"
            if self.is_registration and case=="observe-flush":
                event("registration_write_started")
                wanted.set()
                assert attempted.wait(4) and not finished.wait(0.075)
                event("mutation_not_complete_before_registration_write")
            if self.is_reference:
                self.sections+=1
                if self.sections==1:
                    event("first_reference_sink_entered")
                    if case in ("post","write-error","flush-error","watch-cycle","page-cycle"):
                        wanted.set()
                        assert attempted.wait(4)
                    if case in ("watch-cycle","page-cycle"):
                        assert at_gate.wait(4) and not lock_state.locked()
                        event("sink_about_to_reenter_same_watcher",mutex_locked=lock_state.locked())
                        faulthandler.dump_traceback_later(0.35,repeat=False,file=sys.stderr)
                        try:
                            watcher.request()
                        except ValueError:
                            event("watcher_reentry_denied_before_mutex")
                        else:
                            raise AssertionError("watcher reentry unexpectedly completed")
                        finally:
                            faulthandler.cancel_dump_traceback_later()
                    if case in ("post","write-error","flush-error"):
                        assert not finished.wait(0.075)
                        event("mutation_not_complete_before_os_write")
                    if case=="direct":
                        for operation,call in mutations.items():
                            try:
                                call()
                            except ValueError:
                                event("same_thread_direct_mutation_rejected",operation=operation)
                            else:
                                raise AssertionError("same-thread mutation was admitted: "+operation)
                        assert original_take(host._ticket,state["notices"][0]) is None
                        event("same_notice_replay_denied")
                    if case=="nested":
                        # Same host and thread, own another delivery stack.
                        before_nested=state["captures"]
                        with ExitStack() as nested:
                            try:
                                outcome=host.deliver(expected,nested)
                            except ValueError:
                                assert state["captures"]==before_nested
                                event("nested_denied_before_capture",captures=state["captures"])
                            else:
                                raise AssertionError("nested board request reached the reader: "+outcome["status"])
                    if case=="write-error":
                        raise OSError("synthetic sink write failure before bytes")
                event("os_stdout_write",reference=True)
            return sys.stdout.write(line)

        def flush(self):
            if self.is_registration and case=="observe-flush":
                assert not finished.wait(0.075)
                event("mutation_not_complete_before_registration_flush")
            if self.is_reference and self.sections==1 and case in ("post","flush-error"):
                assert not finished.wait(0.075)
                event("mutation_not_complete_before_os_flush")
                if case=="flush-error":
                    raise OSError("synthetic sink flush failure after write")
            sys.stdout.flush()
            if self.is_registration:
                event("registration_stdout_flush_returned")
            if self.is_reference:
                event("os_stdout_flush_returned")

    def source():
        total=0
        for line in sys.stdin.buffer:
            m=json.loads(line)
            if m.get("op")=="board-observation":
                total+=1
                if case=="page-replay-after-key" and total==1:
                    assert any(row["event"]=="registration_stdout_flush_returned" for row in timeline)
                    event("received_existing_key_before_replay",key_matches=m.get("observation_id")==host._key)
                    assert m.get("observation_id")==host._key
                    replay_old_page()
                if case=="observe-flush":
                    assert finished.wait(4)
                if total==2 and use_actor:
                    assert finished.wait(4)
            yield line
        event("actual_stdin_eof")

    try:
        project_host.serve(host,source(),Sink())
    except OSError as exc:
        assert case in ("write-error","flush-error")
        event("controlled_sink_exception",message=str(exc))
    assert host.closed
    event("board_host_closed")
    if use_actor:
        assert finished.wait(4) and not errors,errors
        actor.join(3)
        assert not actor.is_alive()
    new_core=c.SessionCore.start(fixture.ledger,port)
    assert new_core is not None and new_core.close()
    event("ledger_reusable_after_finally")
    with a._lock:
        grant_absent=a._active(grant) is None
    assert grant_absent
    print("RESULT "+dump({"case":case,"action":action,"captures":state["captures"],
                          "distinct_notices":len(set(state["notices"])),
                          "host_closed":host.closed,"grant_absent_after_owner_eof":grant_absent,
                          "pid":os.getpid(),"pipe_file_type":pipe_type()}),
          file=sys.stderr,flush=True)


def child_args(case,action,tree):
    return [sys.executable,"-I","-B","-u","-X","utf8","-c",BOOT,str(tree),str(Path(__file__).resolve()),
            "--trial",case,action]


def process(case,action,*,tree,out):
    p=subprocess.Popen(child_args(case,action,tree),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE,cwd=out)
    received=Queue()
    raw_out,raw_err=[],[]
    def drain(src,parts,signal):
        for line in iter(src.readline,b""):
            parts.append(line)
            if signal is not None:
                signal.put(line)
    tout=Thread(target=drain,args=(p.stdout,raw_out,received),daemon=True)
    terr=Thread(target=drain,args=(p.stderr,raw_err,None),daemon=True)
    tout.start(); terr.start()
    failure=None
    def send(row):
        p.stdin.write((dump(row)+"\n").encode()); p.stdin.flush()
    try:
        send({"op":"observe"})
        registered=json.loads(received.get(timeout=6))
        if case=="page-replay":
            assert registered=={"status":"STALE"}
        else:
            assert registered["status"]=="REGISTERED"
            key=registered["observation_id"]
            if case=="explicit":
                send({"op":"board-observation","observation_id":"unrelated"})
                send({"op":"board-observation","observation_id":key,"grant":"wire-must-not-bind"})
            send({"op":"board-observation","observation_id":key})
            if case in ("normal","direct","nested","pre","post","watch-cycle","page-cycle"):
                send({"op":"board-observation","observation_id":key})
            if case in ("page-replay-after-key","observe-flush"):
                send({"op":"observe"})
            if case=="explicit":
                send({"op":"close"})
        p.stdin.close()
        rc=p.wait(timeout=10)
    except Exception as exc:
        failure=exc
    finally:
        if p.poll() is None:
            p.kill(); p.wait(timeout=5)
        tout.join(4); terr.join(4)
        p.stdin.close(); p.stdout.close(); p.stderr.close()
    blob,log=b"".join(raw_out),b"".join(raw_err)
    prefix=f"{case}-{action}"
    (out/(prefix+"-STDOUT.bin")).write_bytes(blob)
    (out/(prefix+"-TRACE.log")).write_bytes(log)
    if failure is not None:
        raise RuntimeError("pipe case failed; retained "+prefix+"-TRACE.log") from failure
    ordered=[json.loads(r[6:])["event"] for r in raw_err if r.startswith(b"TRACE ")]
    status=[json.loads(r)["status"] for r in raw_out]
    assert rc==0,log
    summary,=[json.loads(line[7:]) for line in raw_err if line.startswith(b"RESULT ")]
    assert summary["pipe_file_type"]==3 and summary["pid"]!=os.getpid() and summary["host_closed"]
    assert "ledger_reusable_after_finally" in ordered
    assert summary["grant_absent_after_owner_eof"]
    if case=="post":
        assert status[:2]==["REGISTERED","REFERENCE_ONLY"]
        assert "REFERENCE_ONLY" not in status[2:]
        assert ordered.index("os_stdout_flush_returned")<ordered.index("mutation_returned")
    elif case=="pre":
        assert status[0]=="REGISTERED" and status[1:] and set(status[1:])=={"STALE"}
        assert "os_stdout_write" not in ordered
    elif case=="normal":
        assert status==["REGISTERED","REFERENCE_ONLY","REFERENCE_ONLY"]
        assert summary["captures"]==2 and summary["distinct_notices"]==2 and "actual_stdin_eof" in ordered
    elif case=="direct":
        assert status==["REGISTERED","REFERENCE_ONLY","REFERENCE_ONLY"] and summary["captures"]==2
        assert ordered.count("same_thread_direct_mutation_rejected")==4 and "same_notice_replay_denied" in ordered
    elif case=="nested":
        assert status==["REGISTERED","REFERENCE_ONLY","REFERENCE_ONLY"] and summary["captures"]==2
        assert any(b'"event":"nested_denied_before_capture"' in r and b'"captures":1' in r for r in raw_err)
    elif case in ("watch-cycle","page-cycle"):
        assert status==["REGISTERED","REFERENCE_ONLY","STALE"] and summary["captures"]==1
        assert ordered.index("watcher_reentry_denied_before_mutex")<ordered.index("os_stdout_flush_returned")<ordered.index("mutation_returned")
    elif case=="page-replay":
        assert [json.loads(line) for line in raw_out]==[{"status":"STALE"}] and summary["captures"]==0
        assert "registration_stdout_flush_returned" not in ordered
        assert "old_page_frame_revoked_current_grant_before_board_capture" in ordered
    elif case in ("page-replay-after-key","observe-flush"):
        assert status==["REGISTERED","STALE","STALE"] and summary["captures"]==0
        assert all(json.loads(line)=={"status":"STALE"} for line in raw_out[1:])
        if case=="page-replay-after-key":
            assert (ordered.index("registration_stdout_flush_returned")<
                    ordered.index("received_existing_key_before_replay")<
                    ordered.index("old_page_frame_revoked_current_grant_before_board_capture"))
        else:
            assert (ordered.index("mutation_not_complete_before_registration_write")<
                    ordered.index("mutation_not_complete_before_registration_flush")<
                    ordered.index("registration_stdout_flush_returned")<ordered.index("mutation_returned"))
    elif case=="explicit":
        assert status==["REGISTERED","STALE","ERROR","REFERENCE_ONLY","CLOSED"]
        assert summary["captures"]==1
    elif case in ("write-error","flush-error"):
        assert status==(["REGISTERED"] if case=="write-error" else ["REGISTERED","REFERENCE_ONLY"])
        assert "controlled_sink_exception" in ordered and "mutation_returned" in ordered
    return {"case":case,"action":action,"wire":status,"events":ordered,"facts":summary,"child_exit":rc}


def matrix(tree,out):
    selection=[("watch-cycle","watch_observe"),("page-cycle","page_close"),("page-replay","none"),
               ("page-replay-after-key","none"),("observe-flush","revoke"),
               *[(p,a) for p in ("pre","post") for a in ACTIONS],
               *((x,"none") for x in ("normal","direct","nested","explicit")),
               ("write-error","revoke"),("flush-error","revoke")]
    return {case+"-"+action:process(case,action,tree=tree,out=out) for case,action in selection}


if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--trial":
        trial(sys.argv[2],sys.argv[3])
    else:
        assert os.name=="nt" and __debug__
        if len(sys.argv)!=3:
            raise SystemExit("usage: python test_board_host_pipe.py PACKAGE_ROOT OUTPUT_DIRECTORY")
        tree,out=map(lambda p:Path(p).resolve(),sys.argv[1:])
        out.mkdir(parents=True,exist_ok=True)
        result=matrix(tree,out)
        (out/"EVIDENCE.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
        print(dump({"standalone_windows_cases":len(result),"output":str(out)}))
