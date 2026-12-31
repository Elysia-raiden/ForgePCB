"""Compare two independently pinned, sequential offline assembly archives."""
from dataclasses import dataclass
from io import BytesIO
import re
from zipfile import ZipFile

from . import assembly_cut as cut, assembly_window_contract as single, assembly_workbook as books
from . import board_netlists

TRACE_LIMIT = 4_000_000
_RECORD = re.compile(r"[A-Z][A-Z0-9_]{0,127}\Z", re.ASCII)


class ArchiveMismatch(cut.CutMismatch):
    """No comparison is eligible from the supplied archive lineage."""


@dataclass(frozen=True, slots=True)
class HeldArchiveSequence:
    """Expected original ordered observation stream, obtained outside review."""
    trace_sha256: str
    first_session: str
    second_session: str


@dataclass(frozen=True, slots=True)
class ArchiveWindow:
    held: single.HeldAssemblyWindow
    registration: board_netlists.BoardPair
    files: dict[str, bytes]
    artifacts: dict[str, bytes]
    journal: bytes


def _require(ok, message):
    if not ok:
        raise ArchiveMismatch(message)


def _trace(raw, pin):
    _require(type(raw) is bytes and 0 < len(raw) <= TRACE_LIMIT and
             cut._hex64(pin.trace_sha256) and cut._sha(raw) == pin.trace_sha256,
             "missing or changed independently pinned reopen observation stream")
    records = {}
    for n, line in enumerate(raw.decode("utf-8", "strict").split("\n"), 1):
        name, sep, value = line.removesuffix("\r").partition(" ")
        # Non-observation diagnostics are outside the protocol; relevant tags must parse.
        if not sep or not _RECORD.fullmatch(name):
            continue
        _require(name not in records, "duplicate reopen observation: "+name)
        records[name] = (n, single._object(value.encode("utf-8")))
    return records


def _stamps(observed, held):
    expected = {s.name: (s.size, s.sha256) for s in held.saved_members}
    _require(type(observed) is dict and set(observed) == set(expected), "reopen saved member census mismatch")
    for name, value in observed.items():
        _require(type(value) is dict and set(value) == {"bytes", "sha256", "mtime_ns"} and
                 type(value["bytes"]) is int and type(value["mtime_ns"]) is int and value["mtime_ns"] >= 0 and
                 (value["bytes"], value["sha256"]) == expected[name], "reopen saved member mismatch: "+name)
    return observed


def _source_window(records, prefix, archive, *, future_session=None):
    h = archive.held
    sid, path = h.session, h.copy_entry_path
    seen = {}

    def fetch(name):
        line, value = records[prefix+name]
        seen[name] = line
        return value

    start = _stamps(fetch("BEFORE"), h)
    _require(fetch("SESSION") == dict(mode="OFFLINE", path=path, session=sid), "reopen window role/session mismatch")
    primed = fetch("WINDOW_PRIMED")
    _require(primed.get("session") == sid and primed.get("barrier") is True and
             primed.get("ready") == [dict(doc=p,tab=f"{p}@{h.project_id}") for p in h.page_order],
             "reopen ordered page barrier mismatch")

    page_labels = []
    for name,(line,value) in records.items():
        if name.startswith(prefix+"PAGE_BEGIN_"):
            label = name[len(prefix+"PAGE_BEGIN_"):]
            _require(value.get("session")==sid and value.get("name","").upper()==label,
                     "reopen page source role mismatch")
            page_labels.append((line,label,value["page"]))
    _require(tuple(x[2] for x in page_labels)==h.page_order, "reopen observed page order differs")

    stamps = {s.name: single._blob_witness(s) for s in h.artifact_roles}

    def artifact(name, role):
        _require(fetch("EXPORT_"+name)==stamps[role], "reopen source artifact role mismatch: "+role)

    def focus(e, doc):
        want = single._focus(h, doc)
        _require(e.get("session")==sid and e.get("before")==want and e.get("after")==want,
                 "reopen retained focus or session mismatch")

    def enet(which, side):
        name = which+"_"+side
        artifact(name,name)
        doc = h.requested.page if side=="SCH" else h.requested.pcb
        e = fetch("BRACKET_"+name)
        focus(e,doc)
        _require({k:e.get(k) for k in ("bytes","sha256")}==stamps[name] and
                 e.get("role")==side and e.get("doc")==doc, "reopen bracket role mismatch")

    _stamps(fetch("BRACKET_PRE_MEMBERS_BEFORE"),h)
    enet("PRE","SCH")
    enet("PRE","PCB")
    _stamps(fetch("BRACKET_PRE_MEMBERS_AFTER"),h)
    for _,label,page in page_labels:
        fetch("PAGE_BEGIN_"+label)
        artifact("PAGE_REPLY_"+label,"PAGE:"+page)
        artifact("SCH_"+label,"PAGE_SCH:"+page)
        event = fetch("PAGE_OBS_"+label)
        focus(event,page)
        _require(event.get("barrier") is True and event.get("project")==h.project_id and
                 event.get("tab")==f"{page}@{h.project_id}", "reopen page capture has incorrect scope")
    _stamps(fetch("AFTER_PAGES"),h)
    artifact("PCB","PCB_MIDDLE")
    focus(fetch("PCB_OBS"),h.requested.pcb)
    roster=fetch("V1_ASSEMBLY_TARGET")
    focus(roster,h.requested.pcb)
    _require(sorted((r["uid"],r["ref"],r["id"]) for r in roster["roster"]) ==
             sorted((r.uid,r.ref,r.primitive) for r in h.workbook_roster), "reopen roster source mismatch")
    _stamps(fetch("BEFORE_ASSEMBLY"),h)
    for role,method in (("BOM","getBomFile"),("PNP","getPickAndPlaceFile")):
        call=fetch("ATTEMPT_"+role)
        _require(type(call) is dict and set(call)=={"args","attempt","method","pcb","session"} and
                 call["session"]==sid and call["pcb"]==h.requested.pcb and call["method"]==method and
                 type(call["attempt"]) is int and call["attempt"]==1 and
                 type(call["args"]) is list and len(call["args"])==1 and
                 type(call["args"][0]) is str and 0<len(call["args"][0])<=255 and call["args"][0].isprintable(),
                 "reopen formal workbook call mismatch: "+role)
        artifact(role,role)
        event = fetch("RESULT_"+role)
        focus(event,h.requested.pcb)
        _require(type(event.get("bytes")) is int and event["bytes"]==stamps[role]["bytes"],
                 "reopen workbook witness length mismatch: "+role)
        _stamps(fetch("AFTER_"+role),h)
    assembly=fetch("ASSEMBLY_EXPORT_STATUS")
    _require(type(assembly) is dict and set(assembly)=={"BOM","PNP"} and
             all(assembly[k] is True for k in ("BOM","PNP")),
             "reopen assembly export status contradicts successful workbook receipts")
    _stamps(fetch("BRACKET_POST_MEMBERS_BEFORE"),h)
    enet("POST","SCH")
    enet("POST","PCB")
    _stamps(fetch("BRACKET_POST_MEMBERS_AFTER"),h)
    seal=fetch("SEAL")
    _require(seal==dict(assembly=assembly, board=h.requested.board,
                        pages={t.lower():True for _,t,_ in page_labels}, pcb=h.requested.pcb,
                        project=h.project_id, protected=len(h.saved_members), schematic=h.requested.sch,
                        session=sid) and type(seal.get("assembly")) is dict and
             all(seal["assembly"][k] is True for k in ("BOM","PNP")), "reopen window seal mismatch")
    _stamps(fetch("BEFORE_CLOSE"),h)
    closed=fetch("CLOSED")
    _require(closed.get("headless") is False and closed==dict(headless=False,sessionId=sid,status="closed"),
             "reopen normal close witness mismatch")
    end=_stamps(fetch("AFTER"),h)
    states=fetch("SESSIONS_AFTER")
    _require(type(states) is list and all(x.get("status")=="closed" for x in states) and
             len({x.get("sessionId") for x in states})==len(states) and
             sum(x.get("sessionId")==sid and x.get("path")==path and x.get("mode")=="OFFLINE"
                 and x.get("headless") is False for x in states)==1,
             "session list did not confirm closure")
    _require(future_session is None or all(x.get("sessionId")!=future_session for x in states),
             "future reopened session already observed in first close list")

    # A role cannot be borrowed from before open, after close, or the other window.
    _require(tuple(seen.values())==tuple(sorted(seen.values())), "reopen raw observations are out of order")
    _require(all(seen["BEFORE"] <= pos <= seen["SESSIONS_AFTER"] for key,(pos,_) in records.items()
                 if key.startswith(prefix)), "window records lie beyond the held window")
    return start, end, seen


def _order(first, second, expected, records):
    a,b = first.held,second.held
    _require(a.session!=b.session and a.journal_sha256!=b.journal_sha256 and
             (a.session,b.session)==(expected.first_session,expected.second_session),
             "two distinct held windows in recorded roles required")
    _require(a.copy_entry_path==b.copy_entry_path and a.requested==b.requested and a.project_id==b.project_id
             and a.saved_snapshot_sha256==b.saved_snapshot_sha256 and a.page_order==b.page_order and
             first.registration.inventory==second.registration.inventory,
             "reopen windows do not refer to one isolated saved copy")
    start, close_a, before = _source_window(records,"FIRST_",first,future_session=b.session)
    open_b, close_b, after = _source_window(records,"SECOND_",second)
    initial_n, initial = records["DUPLICATE_READY"]
    bridge_n, bridge = records["BETWEEN_WINDOWS"]
    complete_n, complete = records["BOTH_CLOSED"]
    path = a.copy_entry_path
    _require(initial_n < before["BEFORE"] < before["CLOSED"] < before["SESSIONS_AFTER"] < bridge_n <
             after["BEFORE"] < after["SESSION"] < after["CLOSED"] < after["SESSIONS_AFTER"] < complete_n,
             "first close/list confirmation must precede second open")
    _require(initial==start and bridge==dict(expected_same_copy=True,first_closed=a.session,
             member_stamps=close_a,path=path) and close_a==open_b and
             complete==dict(distinct=True,first=a.session,member_stamps=close_b,path=path,second=b.session),
             "reopen copy or bridge witness changed")
    return dict(first_open_line=before["SESSION"], first_closed_line=before["CLOSED"],
                first_closed_list_line=before["SESSIONS_AFTER"], between_windows_line=bridge_n,
                second_open_line=after["SESSION"], second_closed_line=after["CLOSED"],
                second_closed_list_line=after["SESSIONS_AFTER"], both_closed_line=complete_n)


def _blobs(a,b):
    return dict(first_sha256=cut._sha(a),second_sha256=cut._sha(b),
                first_bytes=len(a),second_bytes=len(b),same_bytes=a==b)


def _rows(book):
    if isinstance(book,books.Bom):
        return {ref:(row.row,row.cells) for row in book.groups for ref in row.refs}
    return {row.ref:(row.row,row.cells) for row in book.placements}


def _worksheet(a,b):
    x,y = _rows(a),_rows(b)
    differences = {}
    for ref in sorted(x.keys() & y.keys()):
        xr,xc=x[ref]
        yr,yc=y[ref]
        cells=[dict(first=(p.address,p.kind,p.text),second=(q.address,q.kind,q.text))
               for p,q in zip(xc,yc,strict=True) if p!=q]
        if xr!=yr or cells:
            differences[ref]=dict(first_row=xr,second_row=yr,cells=cells)
    return dict(first_refs=len(x),second_refs=len(y),first_only=sorted(x.keys()-y.keys()),
                second_only=sorted(y.keys()-x.keys()),changed_refs=differences,
                first_sheet=a.sheet,second_sheet=b.sheet,first_empty_tail=a.empty_tail,second_empty_tail=b.empty_tail)


def _workbook(a,b,parse):
    # The strict parser validates and bounds both containers before inspection.
    worksheet = _worksheet(parse(a),parse(b))
    with ZipFile(BytesIO(a)) as x, ZipFile(BytesIO(b)) as y:
        left, right=({p.filename:p for p in z.infolist() if not p.is_dir()} for z in (x,y))
        changed={}
        for role in sorted(left.keys() & right.keys()):
            one,two=x.read(left[role]),y.read(right[role])
            if one!=two:
                changed[role]=_blobs(one,two)
        return dict(raw=_blobs(a,b), zip_members_first_only=sorted(left.keys()-right.keys()),
                    zip_members_second_only=sorted(right.keys()-left.keys()),
                    zip_member_content_changes=changed, literal_worksheet=worksheet)


def compare_closed_archive_windows(expected, first, second, *, trace):
    """Verify original sequence and both windows; compare without rewriting any bytes."""
    try:
        _require(type(expected) is HeldArchiveSequence and type(first) is ArchiveWindow and
                 type(second) is ArchiveWindow, "independent sequence and two original window arguments required")
        for a in (first,second):
            _require(type(a.held) is single.HeldAssemblyWindow and type(a.registration) is board_netlists.BoardPair
                     and type(a.artifacts) is dict and type(a.files) is dict, "invalid window archive argument")
        order=_order(first,second,expected,_trace(trace,expected))
        reviewed=[]
        for role,a in (("FIRST",first),("SECOND",second)):
            try:
                reviewed.append(single.review_single_window(a.held,a.registration,files=a.files,
                                                           artifacts=a.artifacts,journal=a.journal))
            except books.WorkbookError as exc:
                # Only the exact already-bound single-window header rejection
                # identifies its table role. _order has independently fixed the
                # window roles before this iteration; do not infer either from bytes.
                if type(exc) is books.WorkbookError and exc.args in (
                        ("BOM/PNP header unsupported, reordered, duplicated or missing [role=BOM]",),
                        ("BOM/PNP header unsupported, reordered, duplicated or missing [role=PNP]",)):
                    raise ArchiveMismatch("archive lineage or single-window evidence rejected: "
                                          +str(exc)+" [window="+role+"]") from exc
                raise
        left,right=reviewed
        x,y=first.artifacts,second.artifacts
        return dict(status="REFERENCE_ONLY", scope="two_distinct_ordered_closed_archive_windows",
                    ordered_source_sha256=expected.trace_sha256, reopen_source_lines=order,
                    archive_roles=[dict(role=k,session=a.held.session,journal_sha256=a.held.journal_sha256)
                                   for k,a in (("FIRST",first),("SECOND",second))],
                    same_source=False, before_after_windows=[left,right],
                    raw_artifact_deltas={k:_blobs(x[k],y[k]) for k in sorted(x)},
                    same_part_number_findings=left["part_numbers"]==right["part_numbers"],
                    same_placement_findings=left["placement"]==right["placement"],
                    workbook_deltas={k:_workbook(x[k],y[k],parse)
                                     for k,parse in (("BOM",books.parse_bom),("PNP",books.parse_pick_place))},
                    physical_identity="UNVERIFIED",procurement_identity="UNVERIFIED",live_grant=False,
                    engineering_approval=False,authorizes_write=False,authorizes_release=False)
    except ArchiveMismatch:
        raise
    except (ValueError, TypeError, LookupError, AttributeError, OverflowError) as exc:
        raise ArchiveMismatch("archive lineage or single-window evidence rejected: "+str(exc)) from exc
