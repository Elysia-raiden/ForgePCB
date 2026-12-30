"""Portable package regression for the two-frame unprivileged owner observation."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from threading import Event
import unittest
from unittest.mock import patch

from forgepcb import page_observation as api
from forgepcb.live_page_sample import ReadScope
from forgepcb.live_page_revoke import Outcome

SCOPE = ReadScope("sample-session", "sample-project", "sample-schematic",
                  "sample-page", "sample-tab", "sample-item")
OMIT=object()

def wire(o):
    return json.dumps(o,ensure_ascii=False,separators=(",",":")).encode("utf-8")

def data(challenge, text="A", *, source_text=None, timestamp="one", inner_seq=None,
         inner_nonce=None, before_tab=SCOPE.tab, after_tab=SCOPE.tab, project=SCOPE.project,
         schematic=SCOPE.schematic, page=SCOPE.page, target=SCOPE.target, corrupt_bytes=False):
    root = wire(dict(type="DOCHEAD")) + b"||" + wire(dict(
        docType="SCH_PAGE",uuid=page,version=timestamp,updateTime=timestamp,client=timestamp))
    root+=b"|\n"+wire(dict(type="TEXT",id=target))+b"||"+wire(dict(value=source_text if source_text is not None else text))
    def f(tab):return dict(fields=dict(documentType=1,uuid=page,parentProjectUuid=project,tabId=tab))
    d=dict(captureId=challenge["nonce"] if inner_nonce is None else inner_nonce,
           project=dict(fields=dict(uuid=project)),
           page=dict(fields=dict(uuid=page,parentSchematicUuid=schematic)),
           activeBefore=f(before_tab),activeAfter=f(after_tab),
           object=dict(id=target,type="Text",content=text),
           documentSource=dict(api="SYS_FileManager.getDocumentSource",status="complete",
                               source=root.decode("utf-8"),utf8Bytes=len(root)+int(corrupt_bytes)))
    if inner_seq is not OMIT:d["seq"]=challenge["seq"] if inner_seq is None else inner_seq
    return wire(dict(ok=True,value=d))

def envelope(challenge, raw, **bad):
    return dict(stage="same_read",sessionId=challenge["session"],rc=0,seq=challenge["seq"],
                captureId=challenge["nonce"],bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) | bad

class ObservationTests(unittest.TestCase):
    def new(self):
        link=object()
        return api.PageObservation(link,SCOPE),link

    def send(self,c,link,q,raw=None,**hdr):
        if raw is None:raw=data(q)
        return c.receive(link,envelope(q,raw,**hdr),raw)

    def no_recovery(self,c,link,previous):
        self.assertIsNone(c.request())
        self.assertIs(self.send(c,link,previous),Outcome.MISSING_SAMPLE)
        self.assertIsNone(c.request())

    def accept_baseline(self,c,link):
        q=c.request()
        self.assertEqual((q["seq"],q["session"]),(1,SCOPE.session))
        self.assertRegex(q["nonce"],r"^[0-9a-f]{32}$")
        self.assertIs(self.send(c,link,q),Outcome.NO_OBSERVED_CHANGE)
        return q

    def test_only_two_equal_observations_and_no_grant_surface(self):
        c,link=self.new()
        self.assertEqual([name for name in dir(c) if not name.startswith("_")],["close","receive","request"])
        first=c.request()
        self.assertEqual(first["seq"],1)
        self.assertIsNone(c.request())       # single slot, no second challenge before parser acceptance
        self.assertIs(self.send(c,link,first),Outcome.NO_OBSERVED_CHANGE)
        second=c.request()
        self.assertEqual(second["seq"],2)
        self.assertNotEqual(first["nonce"],second["nonce"])
        self.assertIsNone(c.request())
        self.assertIs(self.send(c,link,second,data(second,timestamp="different head")),Outcome.NO_OBSERVED_CHANGE)
        self.no_recovery(c,link,second)

    def test_changed_selected_text_or_other_real_body_is_terminal(self):
        for transform in ("target","other"):
            with self.subTest(transform=transform):
                c,link=self.new();self.accept_baseline(c,link);q=c.request()
                if transform=="target":raw=data(q,text="B")
                else:
                    value=json.loads(data(q))
                    doc=value["value"]["documentSource"]
                    doc["source"]+='|\n{"type":"TEXT","id":"another-item"}||{"value":"body changed"}'
                    doc["utf8Bytes"]=len(doc["source"].encode("utf-8"))
                    raw=wire(value)
                self.assertIs(self.send(c,link,q,raw),Outcome.BODY_CHANGED)
                self.no_recovery(c,link,q)

    def test_outer_correlation_must_match_exactly_and_failure_is_terminal(self):
        for bad in ({"seq":2},{"seq":True},{"rc":False},{"rc":1},{"sessionId":"foreign"},
                    {"stage":"not-a-read"},{"bytes":0},{"sha256":"0"*64},{"captureId":"other"}):
            with self.subTest(bad=bad):
                c,link=self.new();q=c.request()
                self.assertIs(self.send(c,link,q,**bad),Outcome.MISSING_SAMPLE)
                self.no_recovery(c,link,q)

    def test_wrong_link_unsolicited_and_consumed_frame_cannot_restart(self):
        c,link=self.new();q=c.request()
        self.assertIs(self.send(c,object(),q),Outcome.MISSING_SAMPLE)
        self.no_recovery(c,link,q)
        c,link=self.new()
        orphan=dict(seq=1,nonce="0"*32,session=SCOPE.session)
        self.assertIs(self.send(c,link,orphan),Outcome.MISSING_SAMPLE)
        self.no_recovery(c,link,orphan)
        for before_new in (True,False):
            with self.subTest(before_new=before_new):
                c,link=self.new();first=self.accept_baseline(c,link)
                other=first if before_new else c.request()
                self.assertIs(self.send(c,link,first),Outcome.MISSING_SAMPLE)
                self.no_recovery(c,link,other)

    def test_false_inner_sequence_even_with_resealed_header_must_close(self):
        for fake in (True,1,2.0,"2",OMIT):
            with self.subTest(fake=repr(fake)):
                c,link=self.new();self.accept_baseline(c,link);q=c.request()
                wrong=data(q,inner_seq=fake)
                self.assertIs(self.send(c,link,q,wrong),Outcome.MISSING_SAMPLE)
                self.no_recovery(c,link,q)

    def test_duplicate_inner_seq_nonce_and_native_scope_tampering(self):
        for bad in (dict(inner_nonce="wrong-nonce"),dict(before_tab="different-tab"),dict(after_tab="different-tab"),
                    dict(project="wrong-project"),dict(schematic="wrong-schematic"),dict(page="wrong-page"),
                    dict(target="wrong-target"),dict(source_text="different"),dict(corrupt_bytes=True)):
            with self.subTest(bad=bad):
                c,link=self.new();q=c.request()
                self.assertIs(self.send(c,link,q,data(q,**bad)),Outcome.MISSING_SAMPLE)
                self.no_recovery(c,link,q)
        c,link=self.new();q=c.request()
        raw=data(q).replace(b'"seq":1',b'"seq":2,"seq":1')
        self.assertNotEqual(raw,data(q))
        self.assertIs(self.send(c,link,q,raw),Outcome.MISSING_SAMPLE)
        self.no_recovery(c,link,q)

    def test_eof_before_sample_between_samples_and_before_completion(self):
        for stage in ("before","between","during-second"):
            with self.subTest(stage=stage):
                c,link=self.new()
                q=c.request() if stage=="before" else self.accept_baseline(c,link)
                if stage=="during-second":q=c.request()
                c.close()
                c.close()
                self.no_recovery(c,link,q)

    def test_ordinary_truncated_bytes_cannot_be_resubmitted_resealed_or_recovered(self):
        c,link=self.new();q=c.request()
        full=data(q)
        self.assertIs(c.receive(link,envelope(q,full),full[:-13]),Outcome.MISSING_SAMPLE)
        self.no_recovery(c,link,q)

    def test_one_concurrent_request_winner(self):
        c,link=self.new()
        with ThreadPoolExecutor(max_workers=8) as pool:
            req=list(pool.map(lambda _:c.request(),range(16)))
        seen=[x for x in req if x is not None]
        self.assertEqual(len(seen),1)
        self.assertIs(self.send(c,link,seen[0]),Outcome.NO_OBSERVED_CHANGE)
        self.assertEqual(c.request()["seq"],2)
        c.close()

    def blocked_parse(self,c,link,q,intervene):
        parser=api.from_capture
        entered,resume=Event(),Event()
        calls=[]
        def held(*a,**kw):
            calls.append(kw["capture_id"])
            entered.set()
            if not resume.wait(5):raise TimeoutError("fixture parser not released")
            return parser(*a,**kw)
        with patch.object(api,"from_capture",held):
            with ThreadPoolExecutor(max_workers=2) as pool:
                processing=pool.submit(self.send,c,link,q)
                try:
                    self.assertTrue(entered.wait(5))
                    decision=pool.submit(intervene).result(3)
                finally:
                    resume.set()
                outcome=processing.result(5)
        self.assertEqual(calls,[q["nonce"]])
        return decision,outcome

    def test_concurrent_eof_truncation_and_duplicate_cannot_complete_reserved_frame(self):
        for event in ("eof","truncated","duplicate"):
            with self.subTest(event=event):
                c,link=self.new();self.accept_baseline(c,link);q=c.request()
                full=data(q)
                if event=="eof":action=c.close
                elif event=="truncated":action=lambda:c.receive(link,envelope(q,full),full[:-1])
                else:action=lambda:self.send(c,link,q)
                earlier,later=self.blocked_parse(c,link,q,action)
                self.assertIs(earlier,None if event=="eof" else Outcome.MISSING_SAMPLE)
                self.assertIs(later,Outcome.MISSING_SAMPLE)
                self.no_recovery(c,link,q)

    def test_reentrant_receive_cancels_without_starting_second_parser(self):
        c,link=self.new();q=c.request()
        original=api.from_capture
        hits=[]
        def nest(*args,**kw):
            self.assertIsNone(c.request())
            hits.append(self.send(c,link,q))
            return original(*args,**kw)
        with patch.object(api,"from_capture",nest):
            self.assertIs(self.send(c,link,q),Outcome.MISSING_SAMPLE)
        self.assertEqual(hits,[Outcome.MISSING_SAMPLE])
        self.no_recovery(c,link,q)

    def test_challenge_construction_failure_retires_current_stream(self):
        c,link=self.new();first=self.accept_baseline(c,link)
        # Exercise a failure of this module's nonce-request seam, without
        # changing the generator or interacting with a real issuer.
        with patch.object(api,"token_hex",side_effect=[OSError("fixture request generation failed"),"f"*32]):
            try:c.request()
            except OSError:pass
            else:pass                         # Accept either explicit error or None on the first call.
            resumed=c.request()
            accepted=None if resumed is None else self.send(c,link,resumed)
        self.assertIsNone(resumed,("same failed stream restarted after nonce construction failed",accepted))
        self.no_recovery(c,link,first)

    def test_generation_failure_before_first_frame_cannot_restart(self):
        c,link=self.new()
        orphan=dict(seq=1,nonce="a"*32,session=SCOPE.session)
        with patch.object(api,"token_hex",side_effect=[OSError("fixture request generation failed"),"b"*32]) as mint:
            try:
                self.assertIsNone(c.request())
            except OSError:
                pass
            self.no_recovery(c,link,orphan)
            self.assertEqual(mint.call_count,1)

    def test_repeated_generated_nonce_retires_pair_without_emitting_second_request(self):
        c,link=self.new()
        existing="a"*32
        with patch.object(api,"token_hex",side_effect=[existing,existing,"b"*32]) as mint:
            first=self.accept_baseline(c,link)
            self.assertEqual(first["nonce"],existing)
            self.assertIsNone(c.request())
            invalid_again=dict(seq=2,nonce=existing,session=SCOPE.session)
            expected_if_recovered=dict(seq=2,nonce="b"*32,session=SCOPE.session)
            self.no_recovery(c,link,invalid_again)
            self.no_recovery(c,link,expected_if_recovered)
            self.assertEqual(mint.call_count,2)

    def test_invalid_generated_nonce_at_either_position_is_terminal(self):
        class StringSubtype(str):pass
        patterns=(None,17,False,b"e"*32,"f"*31,"f"*33,"F"*32,"g"*32,"e"*31+"\u200b",
                  StringSubtype("e"*32))
        for position in (1,2):
            for invalid in patterns:
                with self.subTest(position=position,invalid=repr(invalid)):
                    c,link=self.new()
                    first=self.accept_baseline(c,link) if position==2 else None
                    with patch.object(api,"token_hex",side_effect=[invalid,"b"*32]) as mint:
                        self.assertIsNone(c.request())
                        desired=dict(seq=position,nonce="b"*32,session=SCOPE.session)
                        self.no_recovery(c,link,desired)
                        self.assertEqual(mint.call_count,1)
                    if first is not None:self.no_recovery(c,link,first)

    def test_distinct_lowercase_hex_challenges_still_complete_normally(self):
        c,link=self.new()
        with patch.object(api,"token_hex",side_effect=["0"*32,"f"*32]) as mint:
            first=self.accept_baseline(c,link)
            second=c.request()
            self.assertEqual((first["nonce"],second["nonce"]),("0"*32,"f"*32))
            self.assertIs(self.send(c,link,second),Outcome.NO_OBSERVED_CHANGE)
            self.assertIsNone(c.request())
            self.assertEqual(mint.call_count,2)
