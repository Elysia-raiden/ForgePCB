"""Independent tests for holder-local board watch and synthetic delivery."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from threading import Event, Thread
from time import monotonic
import unittest
from unittest.mock import patch

from forgepcb import board_host as bhost, page_observation as page, project_host, session_core as core
from forgepcb.board_observation import BoardObservation
from forgepcb.live_page_sample import ReadScope
from test_board_observation import FivePageBoard, SyntheticOwner, expected, OPERATOR
from test_page_roles_composed import native


TEXT = "e900"


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def envelope(req, scope, source, *, text):
    focus = dict(documentType=1, uuid=scope.page, parentProjectUuid=scope.project, tabId=scope.tab)
    raw = wire({"ok": True, "value": {
        "captureId": req["nonce"], "seq": req["seq"], "project": {"fields": {"uuid":scope.project}},
        "page": {"fields": {"uuid": scope.page, "parentSchematicUuid":scope.schematic}},
        "activeBefore": {"fields":focus}, "activeAfter": {"fields":focus.copy()},
        "object": {"id":scope.target,"type":"Text","content":text},
        "documentSource": {"api":"SYS_FileManager.getDocumentSource","status":"complete",
                           "source":source.decode(),"utf8Bytes":len(source)},
    }})
    return dict(stage="same_read", rc=0, seq=req["seq"], bytes=len(raw), sessionId=scope.session,
                captureId=req["nonce"], sha256=sha256(raw).hexdigest()), raw


class R3WatchTests(unittest.TestCase):
    def setUp(self):
        f=FivePageBoard()
        self.fixture=f
        self.anchor=f.left
        self.sibling=next(iter(f.extra))
        self.other_board=f.base.right.page
        self.before,self.after={},{}
        for doc in (self.anchor,self.sibling):
            path=f.path(doc)
            original=f.base.members[path]
            self.before[doc]=original+native("TEXT",TEXT,901,value="before")
            self.after[doc]=original+native("TEXT",TEXT,901,value="after")
            f.base.repin_file(path,self.before[doc])
        self.owner=SyntheticOwner(*f.archive())
        self.link=object()
        self.owner.link=self.link
        self.port=core.OwnerPort(
            lambda link:self.owner.cut if link is self.link else None,
            lambda _g,link,cut,op:link is self.link and cut==self.owner.cut and op==OPERATOR,
            self.owner.unexpected_write, lambda *_:False,self.owner.unexpected_write,self.owner.authority,
        )
        self.observation=BoardObservation(self.owner.cut,self.owner.pair,self.owner.hashes)
        self.auth=self.owner.authority

    def install(self, ttl=30):
        self.grant=self.auth.issue_read(self.link,self.owner.cut,OPERATOR,ttl=ttl)
        self.host=bhost.BoardHost(self.owner.ledger,self.port,self.link,self.observation,self.owner.capture,
                                  self.grant,OPERATOR)
        self.addCleanup(self.host.close)
        return self.host

    def scope(self, doc):
        return ReadScope(self.owner.cut.session,self.owner.cut.project,self.owner.pair.inventory.request.sch,
                         doc,f"{doc}@{self.owner.cut.project}",TEXT)

    def request(self, host=None):
        b=self.host if host is None else host
        with ExitStack() as d:
            key=b.deliver({"op":"observe"},d).get("observation_id")
        with ExitStack() as d:
            return b.deliver({"op":"board-observation","observation_id":key},d)

    def sample(self, watch, scope, seq, *, text="before"):
        with patch.object(page,"token_hex",return_value=str(seq)*32):
            q=watch.request()
        self.assertEqual(q["seq"],seq)
        return envelope(q,scope,(self.before if text=="before" else self.after)[scope.page],text=text)

    def active(self, grant):
        with self.auth._lock:
            return self.auth._active(grant)

    def test_r1_replacement_route_removed_and_true_holder_rejects_other_parent_or_board(self):
        host=self.install()
        anchor=self.scope(self.anchor)
        self.assertFalse(hasattr(core.Authority,"watch_board_page"))
        # The old alternate parent lives on the other board of this exact inventory.
        other_parent=self.fixture.base.right.sch
        self.assertIsNone(host.watch_page(replace(anchor,schematic=other_parent)))
        self.assertIsNone(host.watch_page(self.scope(self.other_board)))
        self.assertIsNone(host.watch_page(replace(self.scope(self.other_board),schematic=other_parent)))
        self.assertIsNone(host.watch_page(replace(anchor,session="wrong-synthetic-session")))
        self.assertIsNone(host.watch_page(replace(anchor,project="wrong-synthetic-project")))
        self.assertIsNotNone(self.active(self.grant))
        self.assertEqual(self.request(),expected(self.owner.pair))

    def test_genuine_non_anchor_change_revokes_old_notice_of_this_host(self):
        host=self.install()
        scope=self.scope(self.sibling)
        self.assertIn(scope.page,dict(self.observation.page_hashes))
        self.assertNotEqual(scope.page,self.owner.cut.page)
        self.assertNotEqual(scope.target,self.owner.cut.target)
        watched=host.watch_page(scope)
        self.assertIs(type(watched),page.PageObservation)
        a=self.sample(watched,scope,1)
        self.assertEqual(watched.receive(self.link,*a).value,"no_observed_change")
        notice=host._core.offer(host._ticket)
        self.assertIs(type(notice),core.Notice)
        b=self.sample(watched,scope,2,text="after")
        self.assertEqual(watched.receive(self.link,*b).value,"observed_body_changed")
        self.assertIsNone(self.active(self.grant))
        self.assertIsNone(host._core.take(host._ticket,notice))
        self.assertEqual(self.request(),{"status":"STALE"})

    def test_eof_in_both_channels_does_not_leave_existing_notice_or_grant(self):
        for side in ("watch","stdio"):
            with self.subTest(side=side):
                self.link=object()
                host=self.install()
                watched=host.watch_page(self.scope(self.sibling))
                ticket=host._ticket
                notice=host._core.offer(ticket)
                self.assertIs(type(notice),core.Notice)
                if side=="watch":
                    watched.close()
                else:
                    project_host.serve(host,[],StringIO())
                    self.assertTrue(host.closed)
                self.assertIsNone(self.active(self.grant))
                self.assertIsNone(host._core.take(ticket,notice))
                host.close()

    def test_old_watch_eof_or_wrong_link_retires_only_old_grant(self):
        holder=self.install()
        scope=self.scope(self.sibling)
        old=holder.watch_page(scope)
        old_grant=holder._grant
        old_notice=holder._core.offer(holder._ticket)
        first=self.sample(old,scope,1)
        self.assertEqual(old.receive(self.link,*first).value,"no_observed_change")
        last=self.sample(old,scope,2,text="after")
        holder.close()
        self.assertIsNone(holder.watch_page(scope))
        self.link=object()
        new=self.install()
        new_grant=new._grant
        self.assertIsNot(new_grant,old_grant)
        self.assertEqual(old.receive(self.link,*last).value,"missing_or_unchecked_sample")
        old.close()
        self.assertIsNone(holder._core.take(holder._ticket,old_notice))
        self.assertIsNone(self.active(old_grant))
        self.assertIsNotNone(self.active(new_grant))
        self.assertEqual(self.request(new),expected(self.owner.pair))

    def test_equal_non_anchor_frames_do_not_renew_the_grant(self):
        host=self.install(ttl=2)
        clock=[monotonic()]
        with patch.object(core,"monotonic",side_effect=lambda:clock[0]):
            scope=self.scope(self.sibling)
            watch=host.watch_page(scope)
            with self.auth._lock:
                original=self.auth._grants.copy()
            for seq, offset in ((1,.1),(2,1.8)):
                clock[0]=original[self.grant][0]-2+offset
                h,r=self.sample(watch,scope,seq)
                self.assertEqual(watch.receive(self.link,h,r).value,"no_observed_change")
            with self.auth._lock:
                self.assertEqual(self.auth._grants,original)
            clock[0]=original[self.grant][0]
            self.assertIsNone(host.watch_page(scope))
            self.assertEqual(self.request(),{"status":"STALE"})

    def test_eof_during_non_anchor_parse_fences_old_notice(self):
        host=self.install()
        scope=self.scope(self.sibling)
        watch=host.watch_page(scope)
        first=self.sample(watch,scope,1)
        self.assertEqual(watch.receive(self.link,*first).value,"no_observed_change")
        notice=host._core.offer(host._ticket)
        waiting, resume=Event(), Event()
        results=[]
        parse=page.from_capture
        last=self.sample(watch,scope,2)
        def paused(*a,**kw):
            waiting.set()
            if not resume.wait(5):
                raise RuntimeError("synthetic parser not resumed")
            return parse(*a,**kw)
        proc=Thread(target=lambda:results.append(watch.receive(self.link,*last).value),daemon=True)
        with patch.object(page,"from_capture",paused):
            proc.start()
            try:
                self.assertTrue(waiting.wait(2))
                watch.close()
                self.assertIsNone(host._core.take(host._ticket,notice))
                self.assertIsNone(self.active(self.grant))
            finally:
                resume.set()
                proc.join(2)
        self.assertFalse(proc.is_alive())
        self.assertEqual(results,["missing_or_unchecked_sample"])
        self.assertEqual(self.request(),{"status":"STALE"})

    def test_revoked_reader_cannot_redisclose_the_observation_key(self):
        host = self.install()
        self.assertTrue(self.auth.revoke(self.grant))
        with ExitStack() as stack:
            self.assertEqual(host.deliver({"op": "observe"}, stack), {"status": "STALE"})

    def test_wrong_tab_never_installs_a_veto_or_retires_a_valid_reader(self):
        host=self.install()
        real=self.scope(self.sibling)
        wrong=replace(real,tab=self.scope(self.other_board).tab)
        self.assertIsNone(host.watch_page(wrong))
        self.assertIsNotNone(host.watch_page(real))
        self.assertEqual(self.request(),expected(self.owner.pair))

    def test_sink_error_releases_delivery_guard_and_host_eof_revokes_existing_grant(self):
        host=self.install()
        scope=self.scope(self.sibling)
        self.assertIsNotNone(host.watch_page(scope))
        with ExitStack() as d:
            key=host.deliver({"op":"observe"},d)["observation_id"]
        class FailingSink:
            def write(self, _line):
                raise OSError("synthetic sink failure")
            def flush(self):
                raise AssertionError("must not flush after write failure")
        with self.assertRaisesRegex(OSError,"synthetic sink failure"):
            project_host.serve(host,[json.dumps({"op":"board-observation","observation_id":key})],FailingSink())
        self.assertTrue(host.closed)
        self.assertIsNone(self.active(self.grant))
        self.assertIsNone(host.watch_page(scope))
        self.assertEqual(self.request(),{"status":"STALE"})
        # A fresh lease on a new link is still possible; the old disclosure
        # guard was released before host teardown.
        self.link=object()
        self.install()
        self.assertEqual(self.request(),expected(self.owner.pair))
