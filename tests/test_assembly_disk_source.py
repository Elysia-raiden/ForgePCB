"""Physical recovery intake tests; real archive replay is independent of these fixtures."""
from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import assembly_cut as cut, assembly_disk_source as disk, assembly_window_contract as window, native_board_selection as native


def stamp(name, data):
    return cut.Stamp(name, len(data), sha256(data).hexdigest())


class RecoveryDisk(unittest.TestCase):
    def setUp(self):
        # The caller of the test suite supplies its intended test temporary root.
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base/'copy'
        self.saved = {'Root.eprj3':b'held entry', 'pcb/V1.epcb2':b'actual independent board', 'intro.md':b'inventory note'}
        roles=(*window.ARTIFACTS,'PAGE:page-id','PAGE_SCH:page-id')
        self.artifacts = {role:('independent '+role).encode() for role in roles}
        self.role_names = tuple((role,'Role-'+str(i)+'.bin') for i,role in enumerate(roles))
        self.journal = b'independently held event journal'
        self.metadata = {'retained-contract.json':b'copied evidence only', 'source-capture.log':b'independent capture log'}
        self.held=window.HeldAssemblyWindow(native.Chain('page-id','schematic','board','pcb'),'project','session',
                '/held/Root.eprj3','0'*64,tuple(stamp(k,v) for k,v in self.saved.items()),('page-id',),
                tuple(stamp(k,v) for k,v in self.artifacts.items()),(),sha256(self.journal).hexdigest())
        self.companions=tuple(stamp(k,v) for k,v in self.metadata.items())
        self.registration=object()

    def put(self, path, data):
        dest=self.root/path;dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('xb') as fd:fd.write(data)

    def install(self, *, omit=(), rename=None, different=None):
        files={'saved/'+k:v for k,v in self.saved.items()}
        files.update({'artifacts/'+n:self.artifacts[r] for r,n in self.role_names})
        files.update(self.metadata);files['retained-journal.json']=self.journal
        for key,val in files.items():
            if key not in omit:
                self.put((rename or {}).get(key,key),(different or {}).get(key,val))

    def call(self, **extra):
        opts=dict(held=self.held, registration=self.registration, artifact_files=self.role_names,
                  companions=self.companions, controlled_offline=True)
        opts.update(extra)
        return disk.review_offline_recovery(self.root,**opts)

    def refuses(self, why, **extra):
        with patch.object(window,'review_single_window') as consumer:
            with self.assertRaisesRegex(disk.DiskSourceError,why):self.call(**extra)
            consumer.assert_not_called()

    def test_exact_files_forward_same_held_and_unmodified_roles(self):
        self.install()
        with patch.object(window,'review_single_window',return_value='reviewed') as consumer:
            self.assertEqual(self.call(),'reviewed')
            consumer.assert_called_once_with(self.held,self.registration,files=self.saved,artifacts=self.artifacts,journal=self.journal)

    def test_requires_explicit_offline_scope(self):
        self.refuses('controlled exclusive',controlled_offline=False)

    def test_saved_case_alias_is_not_resolved_as_expected_name(self):
        self.install(rename={'saved/pcb/V1.epcb2':'saved/pcb/v1.epcb2'})
        self.refuses('unexpected recovery entry.*saved/pcb/v1.epcb2')

    def test_artifact_case_alias_refused_even_when_only_case_changed(self):
        orig='artifacts/'+dict(self.role_names)['BOM']
        self.install(rename={orig:orig.lower()})
        self.refuses('unexpected recovery entry.*artifacts/role')

    def test_saved_and_artifact_lexical_aliases_refused(self):
        bad=replace(self.held,saved_members=self.held.saved_members+(stamp('./intro.md',b'z'),))
        self.refuses('invalid retained relative path',held=bad)
        changed=tuple((r,'nested/./'+p if r=='BOM' else p) for r,p in self.role_names)
        self.refuses('invalid recovery path',artifact_files=changed)

    def test_held_case_collision_and_role_path_reuse_are_refused(self):
        alias=tuple((r,'role-1.bin' if r=='BOM' else p) for r,p in self.role_names)
        self.refuses('conflicting held recovery paths',artifact_files=alias)
        dup=tuple((r,'Role-1.bin' if r=='BOM' else p) for r,p in self.role_names)
        self.refuses('complete one-to-one',artifact_files=dup)

    def test_missing_auxiliary_saved_file_refused(self):
        self.install(omit=('saved/intro.md',))
        self.refuses('missing recovery entries beneath saved: intro.md')

    def test_missing_workbook_role_material_refused(self):
        file=dict(self.role_names)['PNP']
        self.install(omit=('artifacts/'+file,))
        self.refuses('missing recovery entries beneath artifacts: '+file)

    def test_extras_are_not_descended_or_opened(self):
        self.install()
        self.put('saved/unregistered/never-read.txt',b'not an expected object')
        original=os.scandir
        def guard(where):
            self.assertNotEqual(Path(where).name,'unregistered')
            return original(where)
        with patch.object(disk.os,'scandir',side_effect=guard):
            self.refuses('unexpected recovery entry.*saved/unregistered')

    def test_extra_root_file_refused(self):
        self.install()
        self.put('bogus-extra',b'should not be read')
        self.refuses('unexpected recovery entry.*bogus-extra')

    def test_same_size_other_bytes_refused_at_exact_path(self):
        self.install(different={'saved/pcb/V1.epcb2':b'X'*len(self.saved['pcb/V1.epcb2'])})
        self.refuses('recovery digest mismatch: saved/pcb/V1.epcb2')

    def test_same_size_other_workbook_refused(self):
        file=dict(self.role_names)['BOM']
        self.install(different={'artifacts/'+file:b'X'*len(self.artifacts['BOM'])})
        self.refuses('recovery digest mismatch: artifacts/'+file)

    def test_substituted_companion_and_journal_are_not_trusted(self):
        self.install(different={'retained-contract.json':b'X'*len(self.metadata['retained-contract.json'])})
        self.refuses('recovery digest mismatch: retained-contract.json')

    def test_journal_content_checked_before_parser(self):
        self.install(different={'retained-journal.json':b'rewritten log'})
        self.refuses('recovery digest mismatch: retained-journal.json')

    def test_native_hard_link_refused(self):
        name='saved/pcb/V1.epcb2'
        self.install(omit=(name,))
        outside=self.base/'external-source';outside.write_bytes(self.saved['pcb/V1.epcb2'])
        (self.root/'saved/pcb').mkdir()
        os.link(outside,self.root/name)
        self.refuses('hard-linked.*saved/pcb/V1.epcb2')

    def make_directory_link(self, link, target):
        if os.name=='nt':
            exe=Path('C:/Program Files/PowerShell/7/pwsh.exe')
            q=lambda p:"'"+str(p).replace("'","''")+"'"
            script="New-Item -ItemType Junction -Path "+q(link)+" -Target "+q(target)+" -ErrorAction Stop | Out-Null"
            subprocess.run([str(exe),'-NoLogo','-NoProfile','-EncodedCommand',b64encode(script.encode('utf-16le')).decode()],
                           check=True,capture_output=True)
            self.addCleanup(os.rmdir,link)
        else:
            link.symlink_to(target,target_is_directory=True)
            self.addCleanup(link.unlink)

    def test_native_junction_or_symlink_refused_for_registered_directory(self):
        self.install(omit=('saved/pcb/V1.epcb2',))
        target=self.base/'not-owned';target.mkdir()
        (target/'V1.epcb2').write_bytes(self.saved['pcb/V1.epcb2'])
        self.make_directory_link(self.root/'saved/pcb',target)
        self.refuses('link or reparse point: saved/pcb')

    def test_root_or_parent_cannot_be_supplied_through_directory_link(self):
        self.install()
        alias=self.base/'same-bytes-link'
        self.make_directory_link(alias,self.root)
        self.root=alias
        self.refuses('link or reparse point: recovery ancestor')

    def test_surprise_entry_after_first_read_never_reaches_consumer(self):
        self.install()
        orig=disk._read_one
        created=False
        def late(*a):
            nonlocal created
            raw=orig(*a)
            if not created:
                created=True
                self.put('saved/late-entry.txt',b'do not read')
            return raw
        with patch.object(disk,'_read_one',side_effect=late):
            self.refuses('unexpected recovery entry.*saved/late-entry.txt')


if __name__=='__main__':unittest.main()
