"""Dual archive tests use actual workbook and single-window consumers, no editor."""
from dataclasses import replace
from io import BytesIO
from unittest import TestCase
from zipfile import ZipFile

from forgepcb import assembly_dual_archive as dual
from test_assembly_window_contract import bind, f, inputs
from test_assembly_cut import digest, wire
from test_assembly_workbook import bom, bom_row


def _archive(number, change_book=None):
    h,r,files,art=inputs()
    sid=f"isolated-session-{number}"
    h,r=replace(h,session=sid),replace(r,session=sid)
    if change_book is not None:
        art["BOM"]=change_book(art["BOM"])
    h,j=bind(h,art)
    return dual.ArchiveWindow(h,r,files,art,j)


def _saved(a):
    return {s.name:dict(bytes=s.size,sha256=s.sha256,mtime_ns=99) for s in a.held.saved_members}


def _capture(a,prefix):
    h=a.held
    sid,path,q=h.session,h.copy_entry_path,h.requested
    result=[]
    def add(name,value):
        result.append((prefix+"_"+name,value))
    def art(name,role):
        b=a.artifacts[role]
        data=dict(bytes=len(b),sha256=digest(b))
        add("EXPORT_"+name,data)
        return data
    def focus(doc):
        return dict(session=sid,before=f(h,doc),after=f(h,doc))
    def enet(stage,side):
        role=stage+"_"+side
        desc=art(role,role)
        doc=q.page if side=="SCH" else q.pcb
        add("BRACKET_"+role,dict(**desc,**focus(doc),role=side,doc=doc))
    add("BEFORE",_saved(a))
    add("SESSION",dict(mode="OFFLINE",session=sid,path=path))
    add("WINDOW_PRIMED",dict(session=sid,barrier=True,ready=[dict(doc=p,tab=f(h,p)["tab"]) for p in h.page_order]))
    add("BRACKET_PRE_MEMBERS_BEFORE",_saved(a))
    enet("PRE","SCH")
    enet("PRE","PCB")
    add("BRACKET_PRE_MEMBERS_AFTER",_saved(a))
    labels=[]
    for n,p in enumerate(h.page_order):
        label=f"PAGE{n}"
        labels.append(label.lower())
        add("PAGE_BEGIN_"+label,dict(session=sid,page=p,name=label.lower()))
        art("PAGE_REPLY_"+label,"PAGE:"+p)
        art("SCH_"+label,"PAGE_SCH:"+p)
        add("PAGE_OBS_"+label,dict(**focus(p),barrier=True,project=h.project_id,tab=f(h,p)["tab"]))
    add("AFTER_PAGES",_saved(a))
    art("PCB","PCB_MIDDLE")
    add("PCB_OBS",focus(q.pcb))
    add("V1_ASSEMBLY_TARGET",dict(**focus(q.pcb),roster=[
        dict(uid=r.uid,ref=r.ref,id=r.primitive) for r in h.workbook_roster]))
    add("BEFORE_ASSEMBLY",_saved(a))
    for role,method in (("BOM","getBomFile"),("PNP","getPickAndPlaceFile")):
        add("ATTEMPT_"+role,dict(session=sid,pcb=q.pcb,method=method,attempt=1,args=[role.lower()]))
        data=art(role,role)
        add("RESULT_"+role,dict(**focus(q.pcb),bytes=data["bytes"]))
        add("AFTER_"+role,_saved(a))
    add("ASSEMBLY_EXPORT_STATUS",dict(BOM=True,PNP=True))
    add("BRACKET_POST_MEMBERS_BEFORE",_saved(a))
    enet("POST","SCH")
    enet("POST","PCB")
    add("BRACKET_POST_MEMBERS_AFTER",_saved(a))
    add("SEAL",dict(assembly={"BOM":True,"PNP":True},board=q.board,
                    pages={x:True for x in labels},pcb=q.pcb,project=h.project_id,
                    protected=len(h.saved_members),schematic=q.sch,session=sid))
    add("BEFORE_CLOSE",_saved(a))
    add("CLOSED",dict(headless=False,sessionId=sid,status="closed"))
    add("AFTER",_saved(a))
    add("SESSIONS_AFTER",[dict(headless=False,mode="OFFLINE",sessionId=sid,status="closed",path=path)])
    return result


def _log(a,b):
    path=a.held.copy_entry_path
    return [("DUPLICATE_READY",_saved(a)),*_capture(a,"FIRST"),
            ("BETWEEN_WINDOWS",dict(expected_same_copy=True,first_closed=a.held.session,member_stamps=_saved(a),path=path)),
            *_capture(b,"SECOND"),
            ("BOTH_CLOSED",dict(distinct=True,first=a.held.session,second=b.held.session,member_stamps=_saved(b),path=path))]


def _wire(rows):
    return b"".join(k.encode()+b" "+wire(v)+b"\n" for k,v in rows)


class ClosedArchiveTests(TestCase):
    def setUp(self):
        self.a=_archive(1)
        self.b=_archive(2,lambda _: self.a.artifacts["BOM"])
        self.rows=_log(self.a,self.b)

    def call(self,a=None,b=None,rows=None,pin=None):
        a,b=a or self.a,b or self.b
        trace=_wire(self.rows if rows is None else rows)
        pin=pin or dual.HeldArchiveSequence(digest(trace),a.held.session,b.held.session)
        return dual.compare_closed_archive_windows(pin,a,b,trace=trace)

    def test_exact_workbook_and_enet_bytes_do_not_share_a_source(self):
        result=self.call()
        self.assertEqual(result["status"],"REFERENCE_ONLY")
        self.assertEqual([r["session"] for r in result["archive_roles"]],["isolated-session-1","isolated-session-2"])
        self.assertTrue(result["workbook_deltas"]["BOM"]["raw"]["same_bytes"])
        self.assertTrue(result["raw_artifact_deltas"]["PRE_SCH"]["same_bytes"])
        self.assertTrue(result["same_part_number_findings"])
        self.assertFalse(result["same_source"])
        for tag in ("authorizes_write","authorizes_release","live_grant","engineering_approval"):
            self.assertFalse(result[tag])

    def test_single_archive_reuse_rejected(self):
        with self.assertRaisesRegex(dual.ArchiveMismatch,"two distinct"):
            self.call(b=self.a)

    def test_swap_roles_even_if_expected_order_is_relabeled(self):
        with self.assertRaisesRegex(dual.ArchiveMismatch,"role/session mismatch"):
            self.call(a=self.b,b=self.a)

    def test_handoff_before_first_close_rejected_even_with_its_own_digest(self):
        pos={k:i for i,(k,v) in enumerate(self.rows)}
        self.rows[pos["FIRST_CLOSED"]],self.rows[pos["SECOND_SESSION"]]=(
            self.rows[pos["SECOND_SESSION"]],self.rows[pos["FIRST_CLOSED"]])
        with self.assertRaisesRegex(dual.ArchiveMismatch,"out of order|beyond"):
            self.call()

    def test_missing_actual_session_list_and_duplicate_close_rejected(self):
        no_close=[r for r in self.rows if r[0]!="FIRST_SESSIONS_AFTER"]
        with self.assertRaisesRegex(dual.ArchiveMismatch,"FIRST_SESSIONS_AFTER"):
            self.call(rows=no_close)
        with self.assertRaisesRegex(dual.ArchiveMismatch,"duplicate.*CLOSED"):
            self.call(rows=self.rows+[next(r for r in self.rows if r[0]=="FIRST_CLOSED")])

    def test_trace_must_match_external_digest(self):
        pin=dual.HeldArchiveSequence(digest(_wire(self.rows)),self.a.held.session,self.b.held.session)
        with self.assertRaisesRegex(dual.ArchiveMismatch,"pinned"):
            self.call(rows=self.rows+[("TRAILING_NOTE",{})],pin=pin)

    def test_reopen_identity_preserves_saved_mtime_continuity(self):
        dict(self.rows)["SECOND_BEFORE"][next(iter(_saved(self.a)))]["mtime_ns"]+=1
        with self.assertRaisesRegex(dual.ArchiveMismatch,"bridge witness changed"):
            self.call()

    def test_valid_alternate_workbook_not_borrowable_from_other_window(self):
        b=_archive(2,lambda _:bom(bom_row(supplier="EXTERNAL")))
        with self.assertRaisesRegex(dual.ArchiveMismatch,"artifact role mismatch: BOM"):
            self.call(b=b)

    def test_calls_through_actual_independent_window_journal(self):
        with self.assertRaisesRegex(dual.ArchiveMismatch,"journal digest mismatch"):
            self.call(b=replace(self.b,journal=self.a.journal))

    def test_report_raw_zip_difference_without_using_it_as_cell_diff(self):
        def comment(b):
            buf=BytesIO(b)
            with ZipFile(buf,"a") as z:
                z.comment=b"this is separate ZIP container metadata"
            return buf.getvalue()
        b=_archive(2,comment)
        result=self.call(b=b,rows=_log(self.a,b))["workbook_deltas"]["BOM"]
        self.assertFalse(result["raw"]["same_bytes"])
        self.assertEqual(result["zip_member_content_changes"],{})
        self.assertEqual(result["literal_worksheet"]["changed_refs"],{})

    def test_report_changed_cell_address_kind_and_literal(self):
        b=_archive(2,lambda _:bom(bom_row(supplier="NEXT")))
        result=self.call(b=b,rows=_log(self.a,b))
        self.assertFalse(result["same_part_number_findings"])
        x=result["workbook_deltas"]["BOM"]
        self.assertEqual(set(x["zip_member_content_changes"]),{"xl/worksheets/sheet1.xml"})
        cell,=x["literal_worksheet"]["changed_refs"]["R42"]["cells"]
        self.assertEqual(cell,dict(first=("I2","empty_text",""),second=("I2","text","NEXT")))

    def test_future_sid_in_first_closed_list_rejected_but_unrelated_history_survives(self):
        d=dict(self.rows)
        d["FIRST_SESSIONS_AFTER"].append(dict(d["SECOND_SESSIONS_AFTER"][0],sessionId="historical-unrelated"))
        self.assertEqual(self.call()["status"],"REFERENCE_ONLY")
        d["FIRST_SESSIONS_AFTER"].append(d["SECOND_SESSIONS_AFTER"][0])
        with self.assertRaisesRegex(dual.ArchiveMismatch,"future reopened session"):
            self.call()

    def test_formal_bom_attempt_required_and_precedes_original_and_result(self):
        self.assertIsNotNone(dict(self.rows)["FIRST_ATTEMPT_BOM"])
        skip=[r for r in self.rows if r[0]!="FIRST_ATTEMPT_BOM"]
        with self.assertRaisesRegex(dual.ArchiveMismatch,"FIRST_ATTEMPT_BOM"):
            self.call(rows=skip)
        call=next(r for r in self.rows if r[0]=="FIRST_ATTEMPT_BOM")
        for after in ("FIRST_EXPORT_BOM","FIRST_RESULT_BOM"):
            with self.subTest(after=after):
                pos=next(i for i,r in enumerate(skip) if r[0]==after)+1
                with self.assertRaisesRegex(dual.ArchiveMismatch,"out of order"):
                    self.call(rows=skip[:pos]+[call]+skip[pos:])

    def test_formal_second_pnp_expected_method_board_session_and_count(self):
        for key,value in (("method","getBomFile"),("pcb","another-board"),("session","first-window"),
                          ("attempt",True),("attempt",2),("args",[])):
            with self.subTest(field=key,value=value):
                rows=[(k,v if k!="SECOND_ATTEMPT_PNP" else dict(v,**{key:value})) for k,v in self.rows]
                with self.assertRaisesRegex(dual.ArchiveMismatch,"formal workbook call mismatch: PNP"):
                    self.call(rows=rows)

    def test_rejects_missing_failed_or_nonboolean_status_and_contradictory_seal(self):
        for key,change,why in (
            ("FIRST_ASSEMBLY_EXPORT_STATUS",{"BOM":False},"export status contradicts"),
            ("FIRST_ASSEMBLY_EXPORT_STATUS",{"PNP":1},"export status contradicts"),
            ("SECOND_SEAL",{"assembly":{"BOM":True,"PNP":False}},"seal mismatch"),
            ("SECOND_SEAL",{"assembly":{"BOM":True,"PNP":1}},"seal mismatch"),
        ):
            with self.subTest(key=key,change=change):
                rows=[(k,v if k!=key else dict(v,**change)) for k,v in self.rows]
                with self.assertRaisesRegex(dual.ArchiveMismatch,why):
                    self.call(rows=rows)
        with self.assertRaisesRegex(dual.ArchiveMismatch,"FIRST_ASSEMBLY_EXPORT_STATUS"):
            self.call(rows=[r for r in self.rows if r[0]!="FIRST_ASSEMBLY_EXPORT_STATUS"])

    def test_assembly_export_summary_is_an_ordered_preseal_event(self):
        tag="SECOND_ASSEMBLY_EXPORT_STATUS"
        arm=next(r for r in self.rows if r[0]==tag)
        rows=[r for r in self.rows if r[0]!=tag]
        pos=next(i for i,r in enumerate(rows) if r[0]=="SECOND_SEAL")+1
        with self.assertRaisesRegex(dual.ArchiveMismatch,"out of order"):
            self.call(rows=rows[:pos]+[arm]+rows[pos:])
