"""Real NTFS guards and synthetic dual-window archives; fixtures do not use EDA."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ctypes as ct
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from forgepcb import assembly_cut as cut, assembly_disk_source as disk, assembly_dual_archive as dual
from forgepcb import assembly_dual_disk as entry, board_domain
from test_assembly_dual_archive import _archive, _log, _wire
from test_assembly_workbook import bom, bom_row


def writer_access(path):
    """Ask Win32 for existing-file write access without modifying the data."""
    api=board_domain._kernel()
    handle=api.CreateFileW(str(path),0x40000000,7,None,3,0x00200000,None)
    if handle==ct.c_void_p(-1).value:
        return ct.get_last_error()
    assert handle
    api.CloseHandle(handle)
    return 0


@unittest.skipUnless(os.name=="nt","member-held delivery requires Windows")
class DualDiskDeliveryTests(unittest.TestCase):
    def setUp(self):
        scope=tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.scope=Path(scope.name).resolve()
        self.a=_archive(1)
        self.b=_archive(2,lambda _:bom(bom_row(supplier="SEPARATE")))
        self.trace=_wire(_log(self.a,self.b))
        self.sequence=dual.HeldArchiveSequence(sha256(self.trace).hexdigest(),self.a.held.session,self.b.held.session)
        self.paths=tuple((key,f"original-{i}.bin") for i,key in enumerate(self.a.artifacts))
        self.first,self.second=self.stage("one")

    def stage(self,label):
        staged=[]
        for name,obj in (("first",self.a),("second",self.b)):
            root=self.scope/label/name
            root.mkdir(parents=True)
            files={"saved/"+p:v for p,v in obj.files.items()}
            files.update({"artifacts/"+p:obj.artifacts[r] for r,p in self.paths})
            files.update({"retained-journal.json":obj.journal,"source-capture.log":self.trace})
            for path,data in files.items():
                place=root/path;place.parent.mkdir(parents=True,exist_ok=True)
                with place.open("xb") as f:f.write(data)
            stamp=cut.Stamp("source-capture.log",len(self.trace),self.sequence.trace_sha256)
            staged.append(entry.RecoveryWindow(root,obj.held,obj.registration,(stamp,)))
        return tuple(staged)

    def call(self, sink, first=None, second=None):
        return entry.deliver_offline_recovery_windows(self.sequence,first or self.first,second or self.second,
                   artifact_files=self.paths,sink=sink,controlled_offline=True)

    def test_comparison_uses_same_held_stream_once_then_flush(self):
        held={}; observed=[]
        lock=entry._lock_member
        read=disk._read_open_member
        def watch_lock(api,plan,member,stack):
            source=lock(api,plan,member,stack)
            self.assertNotIn((plan.root,member),held)
            held[plan.root,member]=source
            return source
        def watch_read(source,root,name,*args):
            self.assertIs(source,held[root,name])
            self.assertNotIn((root,name),observed)
            observed.append((root,name))
            return read(source,root,name,*args)
        one=self.first.root/"retained-journal.json"
        two=self.second.root/"retained-journal.json"
        owner=self
        class Sink(StringIO):
            def flush(self):
                owner.assertEqual(len(held),len(observed))
                owner.assertTrue(all(not f.closed for f in held.values()))
                owner.assertEqual([writer_access(p) for p in (one,two)],[32,32])
                return super().flush()
        sink=Sink()
        with (patch.object(entry,"_lock_member",side_effect=watch_lock),
              patch.object(disk,"_read_open_member",side_effect=watch_read),
              patch.object(disk,"_read_one",side_effect=AssertionError("reopened a content file"))):
            result=self.call(sink)
        self.assertEqual(len(observed),len(held))
        self.assertTrue(all(f.closed for f in held.values()))
        self.assertEqual(result["status"],"REFERENCE_ONLY")
        self.assertFalse(result["live_grant"] or result["authorizes_release"])
        self.assertEqual(json.loads(sink.getvalue())["archive_roles"][0]["session"],self.a.held.session)
        self.assertEqual([writer_access(p) for p in (one,two)],[0,0])

    def test_already_open_writer_refuses_before_any_content_and_rolls_back(self):
        closed=[]
        original=entry._lock_member
        def monitor(*a):
            stream=original(*a)
            closed.append(stream)
            return stream
        f=self.second.root/"retained-journal.json"
        sink=StringIO()
        with (f.open("r+b"),
              patch.object(entry,"_lock_member",side_effect=monitor),
              patch.object(disk,"_read_open_member") as read):
            with self.assertRaises(entry.MemberHoldError) as state:self.call(sink)
            self.assertEqual((state.exception.member,state.exception.winerror),(f.name,32))
            self.assertGreater(len(closed),1)
            self.assertTrue(all(v.closed for v in closed))
            read.assert_not_called()
            self.assertEqual(sink.getvalue(),"")
            with ExitStack() as stack:
                for side in (self.first,self.second):self.assertTrue(stack.enter_context(board_domain.exclusive_root(side.root)).current())

    def test_writer_excluded_in_last_first_to_second_fence_gap(self):
        watched=False; order=[]
        compare=dual.compare_closed_archive_windows
        check=disk._recheck
        def counted(*a,**k):
            nonlocal watched
            result=compare(*a,**k);watched=True;return result
        def fence(capture):
            if watched:
                order.append(capture.root)
                if capture.root==self.second.root:
                    self.assertEqual(order,[self.first.root,self.second.root])
                    self.assertEqual(writer_access(self.first.root/"retained-journal.json"),32)
            return check(capture)
        with (patch.object(dual,"compare_closed_archive_windows",side_effect=counted),
              patch.object(disk,"_recheck",side_effect=fence)):
            self.assertEqual(self.call(StringIO())["status"],"REFERENCE_ONLY")
        self.assertEqual(order,[self.first.root,self.second.root])

    def test_flush_exception_and_short_write_release_members_and_roots(self):
        owner=self
        target=self.first.root/"retained-journal.json"
        class Abort(StringIO):
            def flush(self):
                owner.assertEqual(writer_access(target),32)
                raise OSError("fixture flush stopped")
        class Short(StringIO):
            def write(self,s):
                owner.assertEqual(writer_access(target),32)
                return len(s)-1
            def flush(self):raise AssertionError("must not confirm a short write")
        for sink,reason in ((Abort(),"flush stopped"),(Short(),"incomplete archive delivery")):
            with self.subTest(reason=reason),self.assertRaisesRegex((OSError,disk.DiskSourceError),reason):
                self.call(sink)
            self.assertEqual(writer_access(target),0)
            with board_domain.exclusive_root(self.second.root) as again:self.assertTrue(again.current())

    def test_disjoint_recoveries_deliver_while_first_pair_flushes(self):
        entering=Event();release=Event()
        alt1,alt2=self.stage("two")
        owner=self
        class Paused(StringIO):
            def flush(self):
                entering.set()
                if not release.wait(8):raise AssertionError("flush barrier expired")
                return super().flush()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(self.call,Paused())
            try:
                self.assertTrue(entering.wait(8))
                self.assertEqual(writer_access(self.first.root/"retained-journal.json"),32)
                b=pool.submit(self.call,StringIO(),alt1,alt2)
                self.assertEqual(b.result(timeout=8)["status"],"REFERENCE_ONLY")
                self.assertFalse(a.done())
                with self.assertRaisesRegex(OSError,"board root already held"):owner.call(StringIO())
            finally:release.set()
            self.assertEqual(a.result(timeout=8)["status"],"REFERENCE_ONLY")


if __name__=="__main__":unittest.main()
