"""Portable controls for one-time owner tickets bound to a preinstalled read root."""
from concurrent.futures import ThreadPoolExecutor
from copy import copy, deepcopy
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Barrier
from time import sleep
from unittest import TestCase, main

from forgepcb import project_host, session_core as core
from forgepcb.board_host import BoardHost
from forgepcb.board_observation import BoardObservation, BoardOriginals
from test_assembly_window_contract import digest, inputs, wire

OPERATOR = "synthetic-window-duty-reader"


def originals_and_observations():
    """Same link-capable scope, two independently shaped roots (2 versus 1 pages)."""
    held, pair, files, raw = inputs()
    assert held.session == "synthetic-archive"
    req = pair.inventory.request
    current = core.Cut("synthetic-client", held.session, held.project_id, req.page, req.pcb,
                       "synthetic-owner-epoch", "same-revision")
    p0, removed = held.page_order
    assert p0 == req.page and p0 != removed
    d, = [d for d in pair.inventory.documents if d.uid == removed]
    smaller_files = dict(files)
    del smaller_files[d.path]
    entry = pair.inventory.entry
    profile = json.loads(smaller_files[entry])
    del profile["profile"]["sheets"][removed]
    smaller_files[entry] = wire(profile)
    other = replace(pair, inventory=replace(pair.inventory,
        entry_sha256=digest(smaller_files[entry]),
        documents=tuple(doc for doc in pair.inventory.documents if doc is not d)))

    def material(reg, saved, page_ids):
        carriers = {reg.inventory.entry, *(doc.path for doc in reg.inventory.documents)}
        pages = {uid:raw["PAGE:"+uid] for uid in page_ids}
        return (BoardObservation(current,reg,tuple((p,digest(v)) for p,v in pages.items())),
                BoardOriginals(held.session,{p:saved[p] for p in carriers},
                               (raw["PRE_SCH"],raw["PRE_PCB"]),pages))
    return current, material(pair,files,(p0,removed)), material(other,smaller_files,(p0,))


def root_for(link, observation):
    from forgepcb.board_control import BoardReadRoot
    return BoardReadRoot(link, observation)


def serve(host, messages):
    sink = StringIO()
    project_host.serve(host, (wire(m)+b"\n" for m in messages), sink)
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def ask(key, **fields):
    return dict(op="board-observation",observation_id=key,**fields)


class Holder:
    def __init__(self):
        self.cut, self.a, self.b = originals_and_observations()
        self.link = object()
        self.auth = core.Authority()
        self.auth.advance(self.cut)
        self.port = self.make_port(self.auth)
        self.ledger = core.OwnerLedger()
        self.reads = []

    def make_port(self, authority, *, active=True):
        return core.OwnerPort(lambda x: self.cut if x is self.link and active else None,
           lambda _,link,cut,operator: link is self.link and cut==self.cut and operator==OPERATOR,
           lambda *_: None,lambda *_: False,lambda *_: False,authority)

    def capture(self, material):
        def capture(link, request):
            assert link is self.link and type(request) is core.ReadRequest and request.cut == self.cut
            self.reads.append(request)
            return material[1]
        return capture

    def install(self, root, ticket, *, material=None, port=None, ledger=None):
        return root.install(self.ledger if ledger is None else ledger,
                            self.port if port is None else port,ticket,
                            self.capture(self.a if material is None else material))


class BoardBoundTests(TestCase):
    def denied(self, thunk):
        try:
            host = thunk()
        except ValueError:
            return
        if type(host) is BoardHost:
            host.close()
        self.fail("a denied installation must raise ValueError")

    def assert_reference(self, value, pages):
        self.assertEqual((value["status"],value["pages"]),("REFERENCE_ONLY",pages))
        self.assertFalse(set(value) & {"copy_entry_path","saved_snapshot_sha256","live_grant","ticket","grant"})
        for flag in ("engineering_approval","authorizes_write","authorizes_release"):
            self.assertIs(value[flag],False)

    def test_same_scope_other_root_cannot_install_paired_observation_and_capture(self):
        h = Holder()
        self.assertEqual(h.a[0].cut,h.b[0].cut)
        self.assertNotEqual(h.a[0].pair.inventory.entry_sha256,h.b[0].pair.inventory.entry_sha256)
        a,b = root_for(h.link,h.a[0]),root_for(h.link,h.b[0])
        original = a.issue(h.auth,OPERATOR,ttl=30)
        self.assertIsNotNone(original)
        self.denied(lambda:h.install(b,original,material=h.b))
        self.assertEqual(h.reads,[])
        original_host=h.install(a,original)
        self.assert_reference(serve(original_host,[ask(original_host._key)])[0],2)
        # Both roots are lawful *with their own* ticket. The rejected B bytes
        # are not simply malformed or wrong-scope; B really describes 1 page.
        independent=Holder()
        b=root_for(independent.link,independent.b[0])
        tb=b.issue(independent.auth,OPERATOR,ttl=30)
        host=independent.install(b,tb,material=independent.b)
        self.addCleanup(host.close)
        out=serve(host,[ask(host._key)])
        self.assert_reference(out[0],1)

    def test_one_ticket_cannot_install_twice_even_with_an_unused_ledger(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        ticket=a.issue(h.auth,OPERATOR,ttl=30)
        host=h.install(a,ticket)
        self.addCleanup(host.close)
        self.denied(lambda:h.install(a,ticket,ledger=core.OwnerLedger()))
        self.assertEqual(h.reads,[])
        first,second=serve(host,[ask(host._key),ask(host._key)])
        self.assert_reference(first,2)
        self.assertEqual(first,second)
        self.assertEqual(len(h.reads),2)
        self.assertIsNot(h.reads[0],h.reads[1])

    def test_ticket_does_not_transfer_to_same_observation_wrapped_again(self):
        h=Holder()
        a,b=root_for(h.link,h.a[0]),root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=30)
        self.denied(lambda:h.install(b,t))
        self.assertEqual(h.reads,[])

    def test_registration_cannot_be_copied_with_pending_ticket(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=30)
        for duplicate in (copy,deepcopy):
            with self.assertRaises(TypeError):
                duplicate(a)
        host=h.install(a,t)
        self.addCleanup(host.close)
        self.assert_reference(serve(host,[ask(host._key)])[0],2)

    def test_concurrent_install_has_one_winner_even_with_distinct_ledgers(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=30)
        sync=Barrier(2,timeout=5)

        def install():
            sync.wait()
            try:
                return h.install(a,t,ledger=core.OwnerLedger())
            except ValueError:
                return None

        with ThreadPoolExecutor(max_workers=2) as executor:
            f1,f2=(executor.submit(install) for _ in range(2))
            hosts=[x for x in (f1.result(timeout=6),f2.result(timeout=6)) if x is not None]
        for host in hosts:
            self.addCleanup(host.close)
        self.assertEqual(len(hosts),1)
        self.assertEqual(h.reads,[])

    def test_new_authority_with_same_scope_cannot_redeem_another_authority_ticket(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        other=core.Authority()
        other.advance(h.cut)
        t=a.issue(h.auth,OPERATOR,ttl=30)
        self.denied(lambda:h.install(a,t,port=h.make_port(other)))
        self.denied(lambda:h.install(a,t))
        self.assertIsNone(a.issue(h.auth,OPERATOR,ttl=30))
        self.assertEqual(h.reads,[])

    def test_pending_ticket_revoked_before_install_cannot_be_reissued_implicitly(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=30)
        self.assertIsNotNone(t)
        self.assertIsNone(a.issue(h.auth,OPERATOR,ttl=30))
        self.assertIs(a.revoke(),True)
        self.denied(lambda:h.install(a,t))
        self.assertIs(a.revoke(),False)
        self.assertIsNone(a.issue(h.auth,OPERATOR,ttl=30))
        self.assertEqual(h.reads,[])

    def test_root_revoke_also_covers_the_installed_reader(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=30)
        host=h.install(a,t)
        self.addCleanup(host.close)
        self.assertIs(a.revoke(),True)
        self.assertEqual(serve(host,[dict(op="observe"),ask(host._key)]),[{"status":"STALE"}]*2)
        self.assertEqual(h.reads,[])

    def test_expired_ticket_cannot_start_new_lifetime_at_install(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=1)
        self.assertIsNotNone(t)
        sleep(1.05)
        self.denied(lambda:h.install(a,t))
        self.assertEqual(h.reads,[])

    def test_raw_authority_grant_cannot_be_used_in_place_of_root_ticket(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        raw=h.auth.issue_read(h.link,h.cut,OPERATOR)
        self.assertIsNotNone(raw)
        self.denied(lambda:h.install(a,raw))
        self.assertEqual(h.reads,[])

    def test_wrong_captured_root_is_denied_after_registration_before_any_reference(self):
        h=Holder()
        a=root_for(h.link,h.a[0])
        t=a.issue(h.auth,OPERATOR,ttl=30)
        host=h.install(a,t,material=h.b)
        self.addCleanup(host.close)
        report=serve(host,[dict(op="observe"),ask(host._key),dict(op="observe")])
        self.assertEqual([v["status"] for v in report],["REGISTERED","STALE","STALE"])
        self.assertEqual(report[1:],[{"status":"STALE"}]*2)
        self.assertEqual(len(h.reads),1)

    def test_stdio_does_not_install_roots_or_redeem_tickets(self):
        import forgepcb
        package=Path(forgepcb.__file__).resolve().parent.parent
        env=os.environ|{"PYTHONPATH":os.pathsep.join((str(package),str(package/"tests")))}
        argv=[sys.executable,"-B","-X","utf8",str(Path(__file__).resolve()),"--stdio-child"]
        with subprocess.Popen(argv,cwd=package,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as p:
            try:
                # The launcher chooses root A and binds the new host. No caller
                # key is assumed; use the original one read over the real pipe.
                p.stdin.write(b'{"op":"observe"}\n');p.stdin.flush()
                import threading
                from queue import Queue
                q=Queue()
                threading.Thread(target=lambda:q.put(p.stdout.readline()),daemon=True).start()
                first=json.loads(q.get(timeout=8))
                self.assertEqual(first["status"],"REGISTERED")
                k=first["observation_id"]
                controls=[
                    dict(op="install-board",root="other",ticket="guessed"),
                    dict(op="observe",read_root="temporary"),
                    ask(k,root="other",ticket="guessed"),
                    ask("archive-digest"),
                    ask(k),ask(k),dict(op="close"),
                ]
                raw,err=p.communicate(b"".join(wire(x)+b"\n" for x in controls),timeout=8)
                self.assertEqual(p.returncode,0,err.decode())
            finally:
                if p.poll() is None:
                    p.kill();p.communicate()
        reports=[json.loads(r) for r in raw.splitlines()]
        self.assertEqual([r["status"] for r in reports],
                         ["ERROR","ERROR","ERROR","STALE","REFERENCE_ONLY","REFERENCE_ONLY","CLOSED"])
        self.assert_reference(reports[4],2)
        self.assertEqual(reports[4],reports[5])
        self.assertEqual(json.loads(err),dict(reads=2,distinct=True))


def stdio_child():
    h=Holder()
    root=root_for(h.link,h.a[0])
    t=root.issue(h.auth,OPERATOR,ttl=30)
    host=h.install(root,t)
    project_host.serve(host,sys.stdin.buffer,sys.stdout)
    assert host.closed
    print(json.dumps(dict(reads=len(h.reads),distinct=len({id(r) for r in h.reads})==len(h.reads))),
          file=sys.stderr,flush=True)


if __name__=="__main__":
    stdio_child() if sys.argv[1:2]==["--stdio-child"] else main()
