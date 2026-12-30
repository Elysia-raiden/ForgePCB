"""One capture per disk, then real single- and dual-window consumers."""
from collections import Counter
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import assembly_cut as cut, assembly_disk_source as disk, assembly_dual_archive as dual
from forgepcb import assembly_dual_disk as entry, assembly_window_contract as window
from test_assembly_dual_archive import _archive, _log, _wire, digest
from test_assembly_workbook import bom, bom_row


class DualRecoveryDiskTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp=Path(temp.name).resolve()
        self.a=_archive(1)
        self.b=_archive(2,lambda _:bom(bom_row(supplier='SECOND')))
        self.trace=_wire(_log(self.a,self.b))
        self.sequence=dual.HeldArchiveSequence(digest(self.trace),self.a.held.session,self.b.held.session)
        self.names=tuple((key,'capture-'+str(i)+'.bin') for i,key in enumerate(self.a.artifacts,1))
        assert self.a.artifacts.keys()==self.b.artifacts.keys()==dict(self.names).keys()
        self.f=self.stage('first',self.a)
        self.s=self.stage('second',self.b)

    def stage(self, folder, archive):
        root=self.temp/folder; root.mkdir()
        raw={'saved/'+name:value for name,value in archive.files.items()}
        raw.update({'artifacts/'+name:archive.artifacts[key] for key,name in self.names})
        raw.update({'retained-journal.json':archive.journal,'source-capture.log':self.trace})
        for name,data in raw.items():
            dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as f:f.write(data)
        stamp=cut.Stamp('source-capture.log',len(self.trace),digest(self.trace))
        return entry.RecoveryWindow(root,archive.held,archive.registration,(stamp,))

    def call(self, f=None, s=None, **opts):
        given=dict(artifact_files=self.names,controlled_offline=True);given.update(opts)
        return entry.compare_offline_recovery_windows(self.sequence,f or self.f,s or self.s,**given)

    def test_one_content_read_per_file_passes_identical_operands_to_both_layers(self):
        seen=[];calls=[];original_dual=dual.compare_closed_archive_windows; original_single=window.review_single_window
        def checked_pair(pin,first,second,*,trace):
            assert not seen;seen.extend((first,second))
            self.assertEqual(trace,self.trace)
            return original_dual(pin,first,second,trace=trace)
        def checked_window(h,reg,*,files,artifacts,journal):
            frozen=seen[len(calls)];calls.append(h.session)
            self.assertIs(files,frozen.files)
            self.assertIs(artifacts,frozen.artifacts)
            self.assertIs(journal,frozen.journal)
            return original_single(h,reg,files=files,artifacts=artifacts,journal=journal)
        with patch.object(disk,'_read_one',wraps=disk._read_one) as opened, \
             patch.object(dual,'compare_closed_archive_windows',side_effect=checked_pair), \
             patch.object(window,'review_single_window',side_effect=checked_window):
            report=self.call()
        counts=Counter((str(c.args[0]),c.args[1]) for c in opened.call_args_list)
        self.assertEqual(set(counts.values()),{1})
        self.assertEqual(len(counts),2*(len(self.a.files)+len(self.a.artifacts)+2))
        self.assertEqual(calls,[self.a.held.session,self.b.held.session])
        self.assertTrue(report['same_placement_findings'])
        self.assertFalse(report['same_source'])
        self.assertFalse(report['live_grant'])

    def test_single_root_cannot_supply_two_distinct_expected_windows(self):
        replaced=replace(self.s,root=self.f.root)
        with patch.object(disk,'_read_one',wraps=disk._read_one) as read:
            with self.assertRaisesRegex(disk.DiskSourceError,'physical recovery roots'):
                self.call(s=replaced)
            read.assert_not_called()

    def test_ordered_window_roles_cannot_be_reversed(self):
        with patch.object(disk,'_read_one',wraps=disk._read_one) as read:
            with self.assertRaisesRegex(disk.DiskSourceError,'ordered sessions'):
                self.call(self.s,self.f)
            read.assert_not_called()

    def test_same_historic_copy_does_not_authorize_swapping_local_roots(self):
        self.assertEqual(self.f.held.copy_entry_path,self.s.held.copy_entry_path)
        with self.assertRaisesRegex(disk.DiskSourceError,'mismatch: retained-journal.json'):
            self.call(replace(self.f,root=self.s.root),replace(self.s,root=self.f.root))

    def test_wrong_workbook_role_rejected_from_disk(self):
        n=dict(self.names)
        (self.s.root/'artifacts'/n['BOM']).write_bytes(self.b.artifacts['PNP'])
        with self.assertRaisesRegex(disk.DiskSourceError,'mismatch: artifacts/'+n['BOM']):
            self.call()

    def test_unknown_or_changed_sequence_trace_fails_before_delivery(self):
        no_trace=replace(self.s,companions=())
        with self.assertRaisesRegex(disk.DiskSourceError,'independently held sequence'):
            self.call(s=no_trace)
        (self.s.root/'source-capture.log').write_bytes(b'x'+self.trace[1:])
        with self.assertRaisesRegex(disk.DiskSourceError,'digest mismatch: source-capture.log'):
            self.call()

    def test_first_window_drift_between_captures_will_not_reach_dual_consumer(self):
        actual=entry._hold
        def after_first(operand, *args):
            cap=actual(operand,*args)
            if operand is self.f:
                (self.f.root/'retained-journal.json').write_bytes(b'changed while holding the first archive')
            return cap
        with patch.object(entry,'_hold',side_effect=after_first), patch.object(dual,'compare_closed_archive_windows') as consumer:
            with self.assertRaisesRegex(disk.DiskSourceError,'inventory changed'):
                self.call()
            consumer.assert_not_called()

    def test_second_window_drift_during_comparison_prevents_return(self):
        actual=dual.compare_closed_archive_windows
        def before_delivery(*args, **kwargs):
            result=actual(*args,**kwargs)
            (self.s.root/'retained-journal.json').write_bytes(b'changed after successful pure comparison')
            return result
        with patch.object(dual,'compare_closed_archive_windows',side_effect=before_delivery):
            with self.assertRaisesRegex(disk.DiskSourceError,'inventory changed'):
                self.call()

    def test_guard_requires_two_exclusive_offline_copies(self):
        with self.assertRaisesRegex(disk.DiskSourceError,'controlled exclusive'):
            self.call(controlled_offline=False)


if __name__=='__main__':unittest.main()
