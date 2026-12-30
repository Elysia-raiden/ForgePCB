"""Synthetic outside-held fixtures; no workspace-specific paths or local helpers."""
from base64 import b64encode
from dataclasses import asdict, replace
from hashlib import sha256
from io import BytesIO,StringIO
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project_host,session_core as core
from forgepcb.board_archive_receipt import Exit,Launch,OwnerAnchor
from forgepcb.sealed_board_reader import open_sealed_board
from test_board_observation import FivePageBoard

# Independently constructed expected role order (not read back from receiver).
NAMES=("POWER","CORE","DAC","OUTPUT","MISC")
LOCAL=("PRE_SCH_TRANSPORT","PRE_SCH","PRE_PCB_TRANSPORT","PRE_PCB",
       *(prefix+"_"+name for name in NAMES for prefix in ("PAGE_TRANSPORT","PAGE_REPLY","SCH")),
       "PCB_TRANSPORT","PCB","ROSTER_TRANSPORT","BOM_TRANSPORT","BOM","PNP_TRANSPORT","PNP",
       "POST_SCH_TRANSPORT","POST_SCH","POST_PCB_TRANSPORT","POST_PCB")
SID0,SID1="synthetic-historical-first","synthetic-historical-second"
FIXTURE_ANCHOR="0d1a1270ff899f913eb36b7db1cbc2c080e01db514dc3a23f4149eee7cb41319"
OP="synthetic-owner-op"

def canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf8")
def h(raw):return sha256(raw).hexdigest()

class Fixture:
    def __init__(self):
        pair,originals,_=FivePageBoard().archive()
        self.first=replace(pair,session=SID0)
        self.second=replace(pair,session=SID1)
        self.saved=dict(originals.members)
        self.files=self.saved|{"auxiliary-owner-note.txt":b"sealed side fixture"}
        self.link=object()
        q=pair.inventory.request
        self.cut=core.Cut("synthetic-cold-reader","synthetic-owner-reference",pair.project_id,q.page,q.pcb,
                          "only-offline","closed-window")
        marks={p:dict(bytes=len(b),sha256=h(b)) for p,b in self.files.items()}
        rows=[]; observation_rows=[]; boundary=[]; deliveries=[]
        bound={"FIRST_SESSION","FIRST_CLOSED","FIRST_SESSIONS_AFTER","BETWEEN_WINDOWS","SECOND_SESSION",
               "SECOND_CLOSED","SECOND_SESSIONS_AFTER","BOTH_CLOSED"}
        tags=tuple(side+"_"+x for side in ("FIRST","SECOND") for x in LOCAL)
        path="/synthetic/isolated/project.eprj3"
        def observation(tag,obj):
            msg=tag.encode()+b" "+canonical(obj)+b"\n"
            rows.append(msg)
            observation_rows.append(msg)
            if tag in bound:
                boundary.append((tag,len(rows)))
        def focus(side,key,sid,doc):
            f=dict(doc=doc,project=pair.project_id,board=q.board,schematic=q.sch,pcb=q.pcb,
                   tab=doc+"@"+pair.project_id)
            observation(side+"_"+key,dict(session=sid,before=f,after=f))
        for side,sid in (("FIRST",SID0),("SECOND",SID1)):
            observation(side+"_BEFORE",marks)
            observation(side+"_SESSION",dict(session=sid,path=path,mode="OFFLINE"))
            focus(side,"BRACKET_PRE_SCH",sid,q.page)
            focus(side,"BRACKET_PRE_PCB",sid,q.pcb)
            pages=dict(zip(NAMES,sorted(originals.pages),strict=True))
            for name,uid in pages.items():focus(side,"PAGE_OBS_"+name,sid,uid)
            artifacts={tag:("explicit synthetic "+tag).encode() for tag in LOCAL}
            artifacts["PRE_SCH"],artifacts["PRE_PCB"]=originals.exports
            artifacts.update({"PAGE_REPLY_"+tag:originals.pages[uid] for tag,uid in pages.items()})
            for role in LOCAL:
                payload=artifacts[role]
                meta=dict(bytes=len(payload),sha256=h(payload))
                observation(side+"_EXPORT_"+role,meta)
                rows.append(("RAW_"+side+"_"+role).encode()+b" "+b64encode(payload)+b"\n")
                deliveries.append(dict(role=side+"_"+role,session=sid,metadata_line=len(rows)-1,
                                       payload_line=len(rows),**meta))
            observation(side+"_BEFORE_CLOSE",marks)
            observation(side+"_CLOSED",dict(status="closed",sessionId=sid,headless=False))
            observation(side+"_SESSIONS_AFTER",[dict(status="closed",sessionId=sid,path=path,mode="OFFLINE",headless=False)])
            observation(side+"_AFTER",marks)
            if side=="FIRST":
                observation("BETWEEN_WINDOWS",dict(first_closed=SID0,path=path,member_stamps=marks,expected_same_copy=True))
        observation("BOTH_CLOSED",dict(first=SID0,second=SID1,path=path,distinct=True))
        self.raw=b"".join(rows)
        self.launch=Launch("fixture-owned", "1"*64, path,h(canonical(tags)))
        self.runtime=Exit("fixture-owned", "2"*64,0,True,True)
        self.launch_sha=h(canonical(asdict(self.launch)))
        self.receipt_obj=dict(format="forgepcb.owner-held-two-window-wire-receipt/1",
             launch=asdict(self.launch),launch_sha256=self.launch_sha,runtime=asdict(self.runtime),
             wire=dict(stream_sha256=h(self.raw),stream_bytes=len(self.raw),
                       observations_sha256=h(b"".join(observation_rows)),observation_lines=boundary,
                       sessions=[SID0,SID1],path=path,deliveries=deliveries))
        self.receipt=canonical(self.receipt_obj)
    def open(self,side="FIRST",**change):
        # Fixture anchor deliberately pinned separately from receipt bytes.
        kw=dict(receipt_raw=self.receipt,owner_anchor=OwnerAnchor(FIXTURE_ANCHOR,self.launch_sha,"2"*64),
                launch=self.launch,runtime=self.runtime,side=side,pair=self.first if side=="FIRST" else self.second,
                saved_members=self.saved,link=self.link,local_cut=self.cut)
        stream=change.pop("stream",self.raw)
        return open_sealed_board(BytesIO(stream),**(kw|change))
    def port(self):
        a=core.Authority()
        a.advance(self.cut)
        p=core.OwnerPort(lambda x:self.cut if x is self.link else None,
                          lambda _,link,cut,op:link is self.link and cut==self.cut and op==OP,
                          lambda *_:None,lambda *_:False,lambda *_:False,a)
        return a,core.OwnerLedger(),p
    def materialize(self,root):
        root.mkdir()
        for n,v in self.files.items():
            q=root/n
            q.parent.mkdir(parents=True,exist_ok=True)
            q.write_bytes(v)

class SealedBoardReaderTests(TestCase):
    def setUp(self):
        self.f=Fixture()
    def test_two_archives_possess_independent_windows_and_cross_ticket_denied(self):
        f=self.f; a,l,p=f.port()
        first,second=f.open(),f.open("SECOND")
        self.assertEqual([first.proof["source_sid"],second.proof["source_sid"]],[SID0,SID1])
        t=first.issue(a,OP)
        with self.assertRaisesRegex(ValueError,"unknown or spent"):
            second.install(l,p,t)
        host=first.install(l,p,t)
        self.addCleanup(host.close)
        sink=StringIO()
        project_host.serve(host,[canonical(dict(op="board-observation",observation_id=host._key))]*2,sink)
        got=[json.loads(row) for row in sink.getvalue().splitlines()]
        self.assertEqual(got[0],got[1])
        self.assertEqual((got[0]["status"],got[0]["pages"]),("REFERENCE_ONLY",5))
        self.assertFalse(got[0]["authorizes_write"])

    def test_relabel_original_roles_and_invent_new_receipt_cannot_replace_owner_anchor(self):
        f=self.f
        bad=f.raw.replace(SID0.encode(),b"forged-source-first")
        with self.assertRaisesRegex(ValueError,"ordered roles"):
            f.open(stream=bad)
        proposed=replace_fixture_wire(f,stream_sha256=h(bad),stream_bytes=len(bad))
        with self.assertRaisesRegex(ValueError,"independent owner anchor"):
            f.open(stream=bad,receipt_raw=canonical(proposed))

    def test_line_shift_identical_payload_cannot_reuse_owner_receipt(self):
        with self.assertRaisesRegex(ValueError,"ordered roles"):
            self.f.open(stream=b"\n"+self.f.raw)

    def test_rehashing_replaced_role_bytes_cannot_reuse_owner_receipt(self):
        f=self.f
        prefix=b"FIRST_EXPORT_PRE_PCB "
        frame=b"RAW_FIRST_PRE_PCB "
        wrong=b"validly framed but replaced payload"
        changed=b"".join(
            prefix+canonical(dict(bytes=len(wrong),sha256=h(wrong)))+b"\n" if row.startswith(prefix)
            else frame+b64encode(wrong)+b"\n" if row.startswith(frame)
            else row for row in f.raw.splitlines(keepends=True))
        self.assertNotEqual(changed,f.raw)
        with self.assertRaisesRegex(ValueError,"ordered roles"):
            f.open(stream=changed)
        with self.assertRaisesRegex(ValueError,"outside owner anchor"):
            f.open(owner_anchor=None)

    def test_physical_directory_and_member_bytes_checked_before_lease_issue(self):
        if os.name!="nt":
            self.skipTest("production directory lease is Windows-only")
        from forgepcb.board_domain import serve_directory
        f=self.f
        with TemporaryDirectory() as t:
            root=Path(t)
            chosen=root/"chosen"
            other=root/"byte-identical"
            f.materialize(chosen); f.materialize(other)
            r=f.open()
            a,l,p=f.port()
            installer=r.directory_installer(chosen,ledger=l,port=p,authority=a,operator=OP)
            control,peer=socket.socketpair()
            with control,peer,self.assertRaisesRegex(ValueError,"different directory"):
                serve_directory(other,installer,BytesIO(),StringIO(),control)
            self.assertEqual(a._grants,{})
            (chosen/"auxiliary-owner-note.txt").write_bytes(b"x"+f.files["auxiliary-owner-note.txt"][1:])
            control,peer=socket.socketpair()
            with control,peer,self.assertRaisesRegex(ValueError,"directory member changed"):
                serve_directory(chosen,installer,BytesIO(),StringIO(),control)
            self.assertEqual(a._grants,{})

    def test_preserved_directory_can_install_via_actual_lease(self):
        if os.name!="nt":
            self.skipTest("production directory lease is Windows-only")
        from forgepcb.board_domain import serve_directory
        class Trigger(StringIO):
            def __init__(self):
                super().__init__()
                self.rows=[]
            def write(self,line):
                self.rows.append(json.loads(line))
                return super().write(line)
        f=self.f
        with TemporaryDirectory() as t:
            chosen=Path(t)/"chosen"
            f.materialize(chosen)
            a,l,p=f.port()
            reader=f.open()
            sink=Trigger()
            def instructions():
                yield b'{"op":"observe"}\n'
                req=canonical(dict(op="board-observation",observation_id=sink.rows[0]["observation_id"]))
                yield req
                yield req
                yield b'{"op":"close"}\n'
            control,peer=socket.socketpair()
            with control,peer:
                serve_directory(chosen,reader.directory_installer(chosen,ledger=l,port=p,authority=a,operator=OP),
                                instructions(),sink,control)
            self.assertEqual([r["status"] for r in sink.rows],["REGISTERED","REFERENCE_ONLY","REFERENCE_ONLY","CLOSED"])
            self.assertEqual(sink.rows[1],sink.rows[2])
            self.assertEqual(a._grants,{})

    def test_reject_hardlinked_members_before_issue(self):
        if os.name!="nt":
            self.skipTest("production directory lease is Windows-only")
        from forgepcb.board_domain import serve_directory
        f=self.f
        with TemporaryDirectory() as t:
            work=Path(t)
            chosen=work/"chosen"
            f.materialize(chosen)
            file=chosen/"auxiliary-owner-note.txt"
            os.link(file,work/"other-name")
            self.assertEqual(file.stat().st_nlink,2)
            a,l,p=f.port()
            installer=f.open().directory_installer(chosen,ledger=l,port=p,authority=a,operator=OP)
            control,peer=socket.socketpair()
            with control,peer,self.assertRaisesRegex(ValueError,"multiple links"):
                serve_directory(chosen,installer,BytesIO(),StringIO(),control)
            self.assertEqual(a._grants,{})

    def test_reject_reparse_parent_even_with_unchanged_members(self):
        if os.name!="nt":
            self.skipTest("production directory lease is Windows-only")
        from forgepcb.board_domain import serve_directory
        f=self.f
        with TemporaryDirectory() as t:
            work=Path(t)
            chosen=work/"chosen"
            f.materialize(chosen)
            part=next(Path(n).parts[0] for n in f.saved if len(Path(n).parts)>1)
            parent=chosen/part
            moved=work/"same-contents"
            parent.rename(moved)
            literal=lambda path:"'"+str(path).replace("'","''")+"'"
            cmd=("$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path "+
                 literal(parent)+" -Target "+literal(moved)+" | Out-Null")
            subprocess.run([r"C:\Program Files\PowerShell\7\pwsh.exe","-NoLogo","-NoProfile",
                            "-EncodedCommand",b64encode(cmd.encode("utf-16le")).decode()],
                           check=True,capture_output=True,timeout=15)
            try:
                self.assertEqual(parent.resolve(),moved)
                a,l,p=f.port()
                installer=f.open().directory_installer(chosen,ledger=l,port=p,authority=a,operator=OP)
                control,peer=socket.socketpair()
                with control,peer,self.assertRaisesRegex(ValueError,"reparse point"):
                    serve_directory(chosen,installer,BytesIO(),StringIO(),control)
                self.assertEqual(a._grants,{})
            finally:
                os.rmdir(parent)

    def assert_observed_drift_revokes(self,during_read):
        if os.name!="nt":
            self.skipTest("production directory lease is Windows-only")
        from forgepcb.board_domain import serve_directory
        f=self.f
        with TemporaryDirectory() as t:
            work=Path(t)
            chosen=work/"chosen"
            f.materialize(chosen)
            file=chosen/"auxiliary-owner-note.txt"
            other=work/"other-name"
            source=file.read_bytes()
            stamp=file.stat()
            a,l,p=f.port()
            installer=f.open().directory_installer(chosen,ledger=l,port=p,authority=a,operator=OP)
            replies=[]
            hits=[]
            class Sink(StringIO):
                def write(self,line):
                    replies.append(json.loads(line))
                    return super().write(line)
            real_open=Path.open
            class HeldFD:
                def __init__(self,context):self.context=context
                def __enter__(self):self.fd=self.context.__enter__();return self
                def __exit__(self,*exc):return self.context.__exit__(*exc)
                def fileno(self):return self.fd.fileno()
                def read(self,count):
                    hits.append(True)
                    os.link(file,other)
                    return self.fd.read(count)
            def instrumented(path,*args,**kw):
                context=real_open(path,*args,**kw)
                return HeldFD(context) if path==file else context
            def instructions():
                yield b'{"op":"observe"}\n'
                with a._lock:
                    self.assertEqual(len(a._grants),1)
                req=canonical(dict(op="board-observation",observation_id=replies[0]["observation_id"]))
                if during_read:
                    with patch.object(Path,"open",instrumented):
                        yield req
                    self.assertEqual(hits,[True])
                    self.assertEqual(file.stat().st_nlink,2)
                    other.unlink()
                else:
                    replacement=work/"replacement"
                    replacement.write_bytes(source)
                    os.utime(replacement,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
                    self.assertNotEqual(replacement.stat().st_ino,stamp.st_ino)
                    os.replace(replacement,file)
                    self.assertEqual(file.stat().st_mtime_ns,stamp.st_mtime_ns)
                    yield req
                self.assertEqual(replies[-1],dict(status="STALE"))
                with a._lock:
                    self.assertEqual(a._grants,{})  # assert BEFORE the cleanup/close
                yield req
                self.assertEqual(replies[-1],dict(status="STALE"))
                yield b'{"op":"close"}\n'
            control,peer=socket.socketpair()
            with control,peer:
                serve_directory(chosen,installer,instructions(),Sink(),control)
            self.assertEqual([x["status"] for x in replies],["REGISTERED","STALE","STALE","CLOSED"])

    def test_replacement_with_same_bytes_and_mtime_retires_grant(self):
        # Fault-inject a lost OS guard to exercise the independent identity
        # check: real Windows sharing normally prevents this replacement.
        from forgepcb.board_domain import _Lease
        with patch.object(_Lease, "hold_member", lambda _, path: path.stat()):
            self.assert_observed_drift_revokes(False)

    def test_hardlink_added_during_real_fd_read_retires_grant(self):
        self.assert_observed_drift_revokes(True)

def replace_fixture_wire(f,**values):
    return dict(f.receipt_obj,wire=f.receipt_obj["wire"]|values)
