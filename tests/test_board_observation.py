"""Real reader and SessionCore, with independent synthetic board and owner fixtures."""
from base64 import b64decode, b64encode
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, main

from forgepcb import native_board_selection
from forgepcb.board_netlists import BoardPair
from forgepcb.board_observation import BoardObservation, BoardOriginals, retained_reader
from forgepcb.session_core import Authority, Cut, Notice, OwnerLedger, OwnerPort, SessionCore, Ticket
from test_page_roles_board import FullBoard, b, saved_carrier


OPERATOR = "synthetic-test-operator"


class FivePageBoard(FullBoard):
    """Use the native role fixture, protecting another board and 5 selected pages."""

    def __init__(self):
        self.extra = {}
        super().__init__()
        base = self.base
        pin = base.registration.inventory
        profile = json.loads(base.members[pin.entry])
        docs = list(pin.documents)
        for n in (20, 21, 22):
            uid = b.token(n)
            path, title = f"sch/{n}.extra.esch2", f"Signal sheet {n}"
            self.extra[uid] = path, title
            self.rows[uid] = [(f"e{n}1", "NET_PORT", None, None, None)]
            raw = self.original_for(uid)
            base.members[path] = raw
            docs.append(native_board_selection.Document("page",uid,title,base.left.sch,path,b.digest(raw)))
            profile["profile"]["sheets"][uid] = {"uuid":uid,"title":title,"schematic_uuid":base.left.sch}
        base.members[pin.entry] = b.wire(profile)
        base.pin = replace(pin,entry_sha256=b.digest(base.members[pin.entry]),documents=tuple(docs))
        base.registration = replace(base.registration,inventory=base.pin)
        for uid in self.extra:
            self.rebuild(uid)
        for capture in self.captures.values():
            capture["ready"] = sorted(self.captures)

    def path(self, page):
        return self.extra[page][0] if page in self.extra else super().path(page)

    def original_for(self, page):
        if page not in self.extra:
            return super().original_for(page)
        rows = [(local,uid,ref) for local,_,uid,ref,_ in self.rows[page]]
        return saved_carrier(page,self.extra[page][1],self.base.left.sch,rows)

    def frames(self):
        return {page:b.wire({"ok":True,"value":self.captures[page]})
                for page in reversed(self.captures)}

    def archive(self):
        base = self.base
        pages = self.frames()
        return (base.registration, BoardOriginals(base.session,dict(base.members),base.originals,pages),
                tuple((page,b.digest(raw)) for page,raw in sorted(pages.items())))


def expected(pair):
    req = pair.inventory.request
    return {"status":"REFERENCE_ONLY","scope":"retained_board_census","board":req.board,"pcb":req.pcb,
            "pages":5,"covered":2,"rows":12,"transferred":3,"excluded":1,"repeated_uids":1,
            "attribution":"UNVERIFIED","connectivity":"UNVERIFIED","engineering_approval":False,
            "authorizes_write":False,"authorizes_release":False}


class SyntheticOwner:
    def __init__(self, pair, originals, hashes, revision="synthetic-r1"):
        if pair.session != "frozen-synthetic-session":
            raise ValueError("the test owner may only grant its synthetic fixture")
        self.pair, self.originals, self.hashes = pair, originals, hashes
        request = pair.inventory.request
        self.cut = Cut("synthetic-client",pair.session,pair.project_id,request.page,request.pcb,
                       "synthetic-epoch",revision)
        self.authority, self.ledger = Authority(), OwnerLedger()
        self.authority.advance(self.cut)
        self.reads = []
        self.last_reply = None
        self.link = self.port = None

    def connect(self):
        self.link = object()
        observation = BoardObservation(self.cut,self.pair,self.hashes)
        reader = retained_reader(self.link,observation,self.capture)
        def read_current(link, request):
            reply = reader(link,request)
            self.last_reply = (request,reply)
            return reply
        self.port = OwnerPort(lambda link:self.cut if link is self.link else None,
                              lambda _g,link,cut,operator:link is self.link and cut==self.cut and operator==OPERATOR,
                              read_current,lambda *_:False,self.unexpected_write,self.authority)
        return SessionCore.start(self.ledger,self.port)

    def capture(self, _link, request):
        self.reads.append(request)
        return self.originals

    @staticmethod
    def unexpected_write(_intent):
        raise AssertionError("board census does not support writes")

    def attach(self, core):
        grant = self.authority.issue_read(self.link,self.cut,OPERATOR,ttl=30)
        return grant,core.attach(self.link,grant,OPERATOR,ttl=30)


def disk_encode(raw):
    return b64encode(raw).decode("ascii")


def stage_fixture(folder, pair, originals, hashes):
    # The owner witness and captured bytes are distinct files. Never derive pins on reopen.
    (folder/"witness.json").write_bytes(b.wire({"pair":asdict(pair),"page_hashes":hashes}))
    (folder/"capture.json").write_bytes(b.wire({
        "session":originals.session,
        "members":{k:disk_encode(v) for k,v in originals.members.items()},
        "exports":[disk_encode(v) for v in originals.exports],
        "pages":{k:disk_encode(v) for k,v in originals.pages.items()},
    }))


def reopen_fixture(folder):
    witness = json.loads((folder/"witness.json").read_bytes())
    pin = dict(witness["pair"])
    pin["inventory"] = native_board_selection.load_pin(pin["inventory"])
    raw = json.loads((folder/"capture.json").read_bytes())
    def unpack(s):
        return b64decode(s,validate=True)
    originals = BoardOriginals(raw["session"],{k:unpack(v) for k,v in raw["members"].items()},
                               tuple(unpack(v) for v in raw["exports"]),{k:unpack(v) for k,v in raw["pages"].items()})
    return BoardPair(**pin),originals,tuple(map(tuple,witness["page_hashes"]))


def cold_child(folder):
    owner = SyntheticOwner(*reopen_fixture(folder),revision="synthetic-new-process")
    core = owner.connect()
    try:
        unlicensed = core.attach(owner.link,object(),OPERATOR)
        if unlicensed is not None or owner.reads:
            raise RuntimeError("cold attach inherited permission")
        _, ticket = owner.attach(core)
        if type(ticket) is not Ticket:
            raise RuntimeError("explicit synthetic cold permit did not attach")
        notice = core.offer(ticket)
        data = core.take(ticket,notice) if notice is not None else None
        print(json.dumps({"pid":os.getpid(),"unlicensed_attach":False,"notice":notice is not None,
                          "summary":json.loads(data) if data is not None else None,
                          "sha256":sha256(data).hexdigest() if data is not None else None,
                          "capture_calls":len(owner.reads)}))
    finally:
        if not core.close():
            raise RuntimeError("cold controller did not close")


class BoardObservationTests(TestCase):
    def setUp(self):
        self.pair,self.originals,self.hashes = FivePageBoard().archive()

    def open_owner(self, originals=None, hashes=None):
        owner=SyntheticOwner(self.pair,originals if originals is not None else self.originals,
                             hashes if hashes is not None else self.hashes)
        core=owner.connect()
        self.assertIsNotNone(core)
        self.addCleanup(core.close)
        return owner,core

    def delivered(self, owner, core):
        _, ticket = owner.attach(core)
        self.assertIs(type(ticket),Ticket)
        notice=core.offer(ticket)
        self.assertIs(type(notice),Notice)
        raw=core.take(ticket,notice)
        self.assertIs(type(raw),bytes)
        self.assertLessEqual(len(raw),4096)
        self.assertEqual(json.loads(raw),expected(owner.pair))
        self.assertIsNone(core.take(ticket,notice))
        return raw

    def test_board_reader_delivers_only_compact_reference_on_same_request(self):
        owner,core=self.open_owner()
        self.delivered(owner,core)
        request,reply=owner.last_reply
        self.assertIs(reply.request,request)
        self.assertEqual(owner.reads,[request])
        self.assertEqual(reply.cut,owner.cut)

    def test_bad_exports_scope_or_originals_never_produce_a_notice(self):
        captured=self.originals
        page,other=tuple(captured.pages)[:2]
        wrong_pages=captured.pages|{page:captured.pages[other],other:captured.pages[page]}
        table={
            "wrong_session":(replace(captured,session="different-synthetic-session"),None),
            "swapped_exports":(replace(captured,exports=captured.exports[::-1]),None),
            "missing_page":(replace(captured,pages={k:v for k,v in captured.pages.items() if k!=page}),None),
            "changed_page":(replace(captured,pages=captured.pages|{page:captured.pages[page]+b" "}),None),
            "changed_saved_inventory":(replace(captured,members=captured.members|
                  {self.pair.inventory.entry:captured.members[self.pair.inventory.entry]+b" "}),None),
            "swapped_pages_even_with_rehashed_declarations":(replace(captured,pages=wrong_pages),
                  tuple((k,b.digest(v)) for k,v in wrong_pages.items())),
        }
        for label,(originals,hashes) in table.items():
            with self.subTest(label=label):
                o,core=self.open_owner(originals,hashes)
                _,ticket=o.attach(core)
                self.assertIs(type(ticket),Ticket)
                self.assertIsNone(core.offer(ticket))
                self.assertIsNone(core.take(ticket,None))
                self.assertEqual(len(o.reads),1)
                self.assertTrue(core.close())

    def test_revoked_notice_cannot_be_recovered_by_a_new_controller(self):
        o,core=self.open_owner()
        old_grant,old_ticket=o.attach(core)
        old_notice=core.offer(old_ticket)
        self.assertIs(type(old_notice),Notice)
        self.assertTrue(o.authority.revoke(old_grant))
        self.assertIsNone(core.take(old_ticket,old_notice))
        self.assertTrue(core.close())

        fresh=o.connect()
        self.assertIsNotNone(fresh)
        self.addCleanup(fresh.close)
        self.assertIsNone(fresh.attach(o.link,old_grant,OPERATOR))
        self.assertIsNone(fresh.take(old_ticket,old_notice))
        self.assertEqual(len(o.reads),1)
        self.delivered(o,fresh)

    def test_restoring_same_cut_after_generation_changes_does_not_restore_notice(self):
        o,core=self.open_owner()
        _,ticket=o.attach(core)
        notice=core.offer(ticket)
        self.assertIs(type(notice),Notice)
        old=o.cut
        o.cut=replace(old,revision="synthetic-r2")
        o.authority.advance(o.cut)
        o.cut=old
        o.authority.advance(old)
        self.assertIsNone(core.take(ticket,notice))

    def test_cold_process_can_recover_exact_fixture_but_not_grants_or_corrupt_bytes(self):
        o,core=self.open_owner()
        first=self.delivered(o,core)
        self.assertTrue(core.close())
        with TemporaryDirectory(dir=os.environ.get("FORGEPCB_BOARD_OBSERVATION_TMPDIR")) as temp:
            folder=Path(temp)
            stage_fixture(folder,self.pair,self.originals,self.hashes)
            call=("import runpy,sys;from pathlib import Path;"
                  "p=Path(sys.argv.pop(1)).resolve();"
                  "sys.path[:0]=[str(p.parent.parent),str(p.parent)];"
                  "runpy.run_path(str(p),run_name='__main__')")
            def child():
                result=subprocess.run([sys.executable,"-I","-B","-X","utf8","-c",call,
                    str(Path(__file__).resolve()),"--cold",str(folder)],capture_output=True,timeout=12)
                self.assertEqual(result.returncode,0,result.stderr.decode("utf-8","replace"))
                row=json.loads(result.stdout)
                self.assertNotEqual(row["pid"],os.getpid())
                self.assertFalse(row["unlicensed_attach"])
                self.assertEqual(row["capture_calls"],1)
                return row
            good=child()
            self.assertTrue(good["notice"])
            self.assertEqual(good["summary"],expected(self.pair))
            self.assertEqual(good["sha256"],sha256(first).hexdigest())
            witness=(folder/"witness.json").read_bytes()
            capture=(folder/"capture.json")
            corrupt=json.loads(capture.read_bytes())
            corrupt["exports"][1]=disk_encode(self.originals.exports[1]+b" ")
            capture.write_bytes(b.wire(corrupt))
            denied=child()
            self.assertFalse(denied["notice"])
            self.assertIsNone(denied["summary"])
            self.assertIsNone(denied["sha256"])
            self.assertEqual((folder/"witness.json").read_bytes(),witness)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--cold"]:
        cold_child(Path(sys.argv[2]))
    else:
        main()
