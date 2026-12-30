"""Offline holder adapter: verified ordered archive -> a closed-capture local reader.

Trusted startup supplies the anchor, planned run, and the independent saved
inventory. This adapter accepts no host-supplied capture callback and derives
no live/editor authorization from archival evidence.
"""
from dataclasses import replace
from os import fstat, name as os_name
from pathlib import Path, PurePosixPath
from stat import FILE_ATTRIBUTE_REPARSE_POINT, S_ISDIR, S_ISREG
from types import MappingProxyType

from .board_archive_receipt import verify_held_receipt
from .board_archive_wire import HEX, PAGES, jread, need, receive, sha
from .board_control import BoardReadRoot
from .board_netlists import BoardPair
from .board_observation import BoardObservation, BoardOriginals
from .page_roles import review_board
from .session_core import Cut, ReadRequest


class HeldReader:
    __slots__=("_root","_capture","_inventory","_carriers","proof")

    def __init__(self, root, capture, proof, inventory, carriers):
        self._root=root
        self._capture=capture
        self._inventory=MappingProxyType(dict(inventory))
        self._carriers=frozenset(carriers)
        self.proof=MappingProxyType(proof)

    def issue(self, authority, operator, ttl=30):
        return self._root.issue(authority,operator,ttl=ttl)

    def install(self, ledger, port, ticket):
        return self._root.install(ledger,port,ticket,self._capture)

    def revoke(self):
        return self._root.revoke()

    def directory_installer(self, selected_path, *, ledger, port, authority, operator, ttl=30):
        """Bind a trusted local lease to the preselected directory and held bytes."""
        selected=Path(selected_path)
        need(selected.is_absolute() and selected.resolve(strict=True)==selected,
             "preselected absolute directory required")

        def directory_id(path):
            info=path.stat()
            need(path.is_dir() and info.st_ino!=0,"selected directory identity unavailable")
            return info.st_dev,info.st_ino

        expected=directory_id(selected)

        def install(path,lease):
            path=Path(path)
            attributes=_win_attributes() if os_name=="nt" else None

            def current():
                need(lease.current() and directory_id(path)==expected,
                     "different directory from the preselected held root")

            def sample(name,size):
                base=path.resolve(strict=True)
                part=Path(name)
                parents=[]
                for component in part.parts[:-1]:
                    base=base/component
                    p=_direct(base,attributes)
                    need(S_ISDIR(p.st_mode),"held member parent is not a directory")
                    parents.append((p.st_dev,p.st_ino))
                file=base/part.name
                stat=_direct(file,attributes)
                return file,(tuple(parents),_leaf_stamp(stat,size))

            def snapshot():
                current()
                observations={name:sample(name,size)[1]
                              for name,(size,_) in self._inventory.items()}
                ids={leaf[:2] for _,leaf in observations.values()}
                need(len(ids)==len(observations),"held directory aliases member identities")
                current()
                return observations

            # Pin all physical members and descendant directories before any
            # grant. A byte-identical replacement is not the same installation.
            pinned=snapshot()
            def verify_snapshot():
                need(snapshot()==pinned,"held directory member changed")

            def read_members():
                current()
                members={}
                for name,(size,digest) in self._inventory.items():
                    file,before=sample(name,size)
                    need(before==pinned[name],"held directory member changed before read")
                    with file.open("rb") as fd:
                        need(_leaf_stamp(fstat(fd.fileno()),size)==before[1]
                             and sample(name,size)[1]==before,"held member replaced before read")
                        raw=fd.read(size+1)
                        need(_leaf_stamp(fstat(fd.fileno()),size)==before[1]
                             and sample(name,size)[1]==before,"held member changed during read")
                    need(len(raw)==size and sha(raw)==digest,"held directory member changed")
                    if name in self._carriers:
                        members[name]=raw
                verify_snapshot()
                return members

            # Acquire every guard before consuming any bytes or issuing a grant.
            for name,(size,_) in self._inventory.items():
                file,before = sample(name,size)
                opened = lease.hold_member(file)
                need(before == pinned[name] and _leaf_stamp(opened,size) == before[1],
                     "held directory member changed at reservation")
            verify_snapshot()
            read_members()
            def valid():
                try:
                    verify_snapshot()
                    return True
                except (OSError,ValueError,RuntimeError):
                    self._root.revoke()
                    return False

            def observe(link):
                if not valid():
                    return None
                cut=port.observe(link)
                return cut if valid() else None

            def capture(link,request):
                held=self._capture(link,request)
                try:
                    members=read_members()
                except (OSError,ValueError,RuntimeError):
                    self._root.revoke()
                    raise
                return replace(held,members=members)

            ticket=lease.issue(self._root,authority,operator,ttl=ttl)
            return lease.install(ledger,replace(port,observe=observe),ticket,capture)
        return install


def _win_attributes():
    # Query the path record itself: lstat can resolve some non-name-surrogate
    # Windows reparse types. Do not classify those from target metadata alone.
    from ctypes import WinDLL, WinError, get_last_error
    from ctypes.wintypes import DWORD, LPCWSTR
    query=WinDLL("kernel32",use_last_error=True).GetFileAttributesW
    query.argtypes=(LPCWSTR,)
    query.restype=DWORD

    def attributes(path):
        flags=query(str(path))
        if flags==0xFFFFFFFF:
            raise WinError(get_last_error())
        return flags
    return attributes


def _direct(path,attributes):
    if attributes is not None:
        need(not attributes(path)&FILE_ATTRIBUTE_REPARSE_POINT,"held member uses a reparse point")
    info=path.lstat()
    need(info.st_ino!=0 and not getattr(info,"st_file_attributes",0)&FILE_ATTRIBUTE_REPARSE_POINT,
         "held member has no direct physical identity")
    return info


def _leaf_stamp(info,size):
    need(S_ISREG(info.st_mode) and info.st_ino!=0 and info.st_size==size
         and not getattr(info,"st_file_attributes",0)&FILE_ATTRIBUTE_REPARSE_POINT,
         "held directory member is not a direct file of the held size")
    need(info.st_nlink==1,"held directory member has multiple links")
    # Windows path and fd stat can report different ctime semantics for
    # the SAME file. Compare birthtime when present, not that mixed field.
    age=getattr(info,"st_birthtime_ns",0) if os_name=="nt" else info.st_ctime_ns
    return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,age


def open_sealed_board(stream, *, receipt_raw, owner_anchor, launch, runtime, side,
                      pair, saved_members, link, local_cut):
    """Open a sealed archive under an independently obtained owner anchor.

    Only trusted startup supplies the expected anchor, launch/runtime, saved
    registration and local synthetic cut. Do not derive an anchor from the
    supplied receipt. The resulting reader cannot switch archive/capture.
    """
    need(side in ("FIRST","SECOND") and type(pair) is BoardPair and type(local_cut) is Cut
         and type(link) is object and type(saved_members) is dict,
         "fixed owner-selected archived window and inventory required")
    roles={}
    log=[]
    def stash(entry, raw):
        roles[entry.role]=(entry,raw)
    received=receive(stream,quarantine=stash,journal=log.append)
    verified=verify_held_receipt(received,launch,runtime,receipt_raw,owner_anchor=owner_anchor)
    archive_sid=received.sessions[0 if side=="FIRST" else 1]
    chain=pair.inventory.request
    need(pair.session==archive_sid and local_cut.valid() and local_cut.session.startswith("synthetic-")
         and local_cut.session not in received.sessions
         and (local_cut.project,local_cut.page,local_cut.target)==(pair.project_id,chain.page,chain.pcb),
         "outside selected SID or synthetic read Cut does not match")
    journal={}
    for row in log:
        tag,sep,data=row[:-1].partition(b" ")
        if sep and tag.startswith(side.encode()+b"_"):
            journal[tag.decode().removeprefix(side+"_")]=jread(data)
    def bookend(key):
        item=journal.get(key)
        need(type(item) is dict and 0<len(item)<=128,"archive has no bounded saved inventory")
        checked={}
        for name,v in item.items():
            path=PurePosixPath(name)
            need(0<len(name)<=600 and name.isprintable() and "\\" not in name and ":" not in name
                 and not path.is_absolute() and path.parts and path.as_posix()==name
                 and ".." not in path.parts and name!="."
                 and all(not part.endswith((".", " ")) for part in path.parts)
                 and type(v) is dict and type(v.get("bytes")) is int and 0<v["bytes"]<=12_000_000
                 and type(v.get("sha256")) is str and HEX.fullmatch(v["sha256"]),
                 "invalid held archive member declaration")
            checked[name]=(v["bytes"],v["sha256"])
        need(len({name.casefold() for name in checked})==len(checked),"ambiguous saved member casing")
        return checked
    declarations=bookend("BEFORE")
    need(declarations==bookend("BEFORE_CLOSE")==bookend("AFTER"),
         "independent saved inventory differs within selected window")
    members=saved_members.copy()
    names={pair.inventory.entry,*(q.path for q in pair.inventory.documents)}
    need(set(members)==names and all(type(raw) is bytes and declarations.get(n)==(len(raw),sha(raw))
                                   for n,raw in members.items()),
         "saved carriers differ from owner-held window")
    def focus(key, doc):
        record=journal[key]
        frame=dict(doc=doc,project=pair.project_id,board=chain.board,schematic=chain.sch,
                   pcb=chain.pcb,tab=doc+"@"+pair.project_id)
        need(record.get("session")==archive_sid and record.get("before")==record.get("after")==frame,
             "owner-held archive role does not witness selected board")
    focus("BRACKET_PRE_SCH",chain.page)
    focus("BRACKET_PRE_PCB",chain.pcb)
    def artifact(tag):
        entry,raw=roles[side+"_"+tag]
        need(entry.session==archive_sid,"role is not bound to selected owner window")
        return raw
    exports=tuple(artifact("PRE_"+tag) for tag in ("SCH","PCB"))
    need(tuple(map(sha,exports))==(pair.schematic_sha256,pair.pcb_sha256),
         "independent board pair differs from owner-held ENET roles")
    pages={}
    for p in PAGES:
        row=journal["PAGE_OBS_"+p]
        uid=row["before"]["doc"]
        focus("PAGE_OBS_"+p,uid)
        need(uid not in pages,"owner selected role maps duplicate page")
        pages[uid]=artifact("PAGE_REPLY_"+p)
    expected={d.uid for d in pair.inventory.documents if d.role=="page" and d.parent==chain.sch}
    need(set(pages)==expected,"owner-held archive does not cover selected board pages")
    hashes=tuple((uid,sha(raw)) for uid,raw in sorted(pages.items()))
    result=review_board(pair,chain,members,archive_sid,exports,pages,dict(hashes))
    need(result["status"]=="REFERENCE_ONLY","archive reader can bind references only")
    obs=BoardObservation(local_cut,replace(pair,session=local_cut.session),hashes)
    root=BoardReadRoot(link,obs)
    def capture(actual,request):
        need(actual is link and type(request) is ReadRequest and request.cut==local_cut,
             "request outside owner-held root")
        return BoardOriginals(local_cut.session,dict(members),exports,dict(pages))
    proof=dict(source_sid=archive_sid,side=side,receipt_sha256=verified["receipt_sha256"],
               original_stream_sha256=received.stream_sha256,
               pages=len(pages),scope="owner_held_archive_only",live_grant=False)
    return HeldReader(root,capture,proof,declarations,members)
