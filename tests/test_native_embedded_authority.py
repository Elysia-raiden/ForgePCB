"""Repetition is admissible only with a complete, independently held library registration."""
from dataclasses import replace
from hashlib import sha256
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files as n, native_file_strict as strict_files
from forgepcb.source_checks import Source
from test_a22_native_files_entry import NativeFilesFixture
from test_a38_native_library_diagnostics import library


def digest(b):
    return sha256(b).hexdigest()


class Embedding:
    """Author the source releases and placement inventory before the reader runs."""

    def __init__(self, root, groups):
        self.fixture = NativeFilesFixture(root)
        contents = self.fixture.originals.copy()
        declared = []
        for kind, uid, carriers in groups:
            source_bytes = library(kind, uid, {"v": "synthetic-library-release"}).encode()
            original = Source("independent-catalog/"+uid, "release-7", digest(source_bytes))
            places = []
            for carrier in carriers:
                places.append((carrier, len(contents[carrier].splitlines())+1))
                contents[carrier] += source_bytes
            declared.append((kind, uid, original, source_bytes, places))
        self.identity = replace(self.fixture.retained, files=tuple(
            replace(f,sha256=digest(contents[f.relative_path])) for f in self.fixture.retained.files))
        carriers = {f.relative_path:f for f in self.identity.files}
        declarations = tuple(n.RetainedEmbeddedLibrary(kind, uid, source, original_bytes, tuple(
            n.EmbeddedLibraryOccurrence(carriers[carrier], line, source) for carrier,line in locs))
            for kind,uid,source,original_bytes,locs in declared)
        for name,b in contents.items():
            (root/name).write_bytes(b)
        # Explicitly retain the identities of the created fixture objects
        # before observation, as a local owner would do for its current lease.
        self.authority = n.EmbeddedLibraryAuthority(
            self.identity, declarations, n._ident(root.lstat()),
            tuple(sorted((name,n._ident((root/name).lstat())) for name in contents)))
        self.files = self.fixture.files

    def inspect(self, authority=None, identity=None):
        return n.inspect(self.files,expected=self.identity if identity is None else identity,
                         library_authority=authority)


class NativeEmbeddedAuthorityTests(TestCase):
    def view(self, *groups):
        return Embedding(Path(self.enterContext(TemporaryDirectory()))/"saved",groups or
                         (("SYMBOL","symbol-shared",("board.epcb2","one.esch2")),))

    def test_actual_scoped_duplicate_keeps_both_carriers_without_new_domain_approval(self):
        f=self.view(("SYMBOL","symbol-shared",("board.epcb2","one.esch2")),
                    ("FOOTPRINT","land-shared",("board.epcb2","two.esch2")))
        old=f.fixture.snapshot()
        default=f.inspect()
        report,snapshot=n._inspect(f.files,expected=f.identity,library_authority=f.authority)
        self.assertEqual(default.state,"HOLD")
        self.assertEqual((report.state,report.identity_state),("OBSERVED","MATCH"))
        qualified=[g for g in report.gaps if g.reason=="retained_shared_library_declaration"]
        self.assertEqual({g.object_id for g in qualified},{"symbol-shared","land-shared"})
        self.assertTrue(all(g.section_byte_relation=="IDENTICAL" and g.severity=="ADVISORY" for g in qualified))
        self.assertEqual(set(report.supported_domains),{"file_bytes","declared_document_set"})
        self.assertIn("electrical_connectivity_unverified",{g.reason for g in report.gaps})
        self.assertIs(snapshot.matched_identity,f.identity)
        self.assertEqual(snapshot.pcb.data,f.files.pcb.read_bytes())
        self.assertEqual(snapshot.pages[0].data,f.files.pages[0].read_bytes())
        self.assertEqual(report.duplicate_document_counts["total"],2)
        self.assertEqual(report.duplicate_document_counts["omitted"],0)
        self.assertEqual(f.fixture.snapshot(),old)
        self.assertNotIn("synthetic-library-release",json.dumps(report.record()))

    def test_identical_bytes_conflicting_authority_or_version_remain_blocking(self):
        f=self.view()
        d,=f.authority.declarations
        a,b=d.occurrences
        for foreign in (replace(b.source,reference="unrelated"),
                        replace(b.source,revision="release-8"),replace(b.source,sha256="9"*64)):
            with self.subTest(foreign=foreign):
                altered=replace(d,occurrences=(a,replace(b,source=foreign)))
                report=f.inspect(replace(f.authority,declarations=(altered,)))
                self.assertEqual((report.state,report.identity_state),("HOLD","UNVERIFIED"))
                self.assertEqual(report.gaps[0].section_byte_relation,"IDENTICAL")

    def test_partial_or_repeated_occurrence_cannot_bless_others_in_the_group(self):
        f=self.view(("SYMBOL","three-copies",("board.epcb2","one.esch2","two.esch2")))
        d,=f.authority.declarations
        a,b,c=d.occurrences
        self.assertEqual(f.inspect(f.authority).state,"OBSERVED")
        for subset in ((a,b),(a,b,b),(a,b,replace(c,line=c.line+1))):
            a1=replace(f.authority,declarations=(replace(d,occurrences=subset),))
            r=f.inspect(a1)
            self.assertEqual(r.state,"HOLD")
            self.assertEqual(len([g for g in r.gaps if g.reason=="duplicate_document_uuid"]),2)
        self.assertEqual(f.inspect(replace(f.authority,declarations=(d,d))).state,"HOLD")

    def test_project_revision_carrier_role_and_contents_must_match(self):
        f=self.view()
        old=f.identity
        for current in (replace(old,project_id="other"),replace(old,revision="new-with-same-bytes")):
            self.assertEqual(f.inspect(f.authority,identity=current).state,"HOLD")
        d,=f.authority.declarations
        a,b=d.occurrences
        borrowed=replace(b,carrier=replace(b.carrier,document_id="another-page"))
        self.assertEqual(f.inspect(replace(f.authority,declarations=(replace(d,occurrences=(a,borrowed)),))).state,"HOLD")
        f.files.pages[0].write_bytes(f.files.pages[0].read_bytes()+b"\r\n")
        self.assertEqual(f.inspect(f.authority).state,"HOLD")

    def test_authority_does_not_move_to_a_byte_identical_copy(self):
        f=self.view()
        root=f.files.entry.parent
        copied=root.parent/"copied"
        shutil.copytree(root,copied)
        other=n.NativeFileSet(copied/f.files.entry.name,
                              tuple(copied/p.name for p in f.files.pages),copied/f.files.pcb.name)
        self.assertEqual(n.inspect(other,expected=f.identity,library_authority=f.authority).state,"HOLD")
        self.assertEqual(f.inspect(f.authority).state,"OBSERVED")

    def test_byte_identical_new_carrier_does_not_reuse_permission(self):
        f=self.view()
        old=f.files.pcb
        replacement=old.with_name("fixed-fresh.epcb2")
        replacement.write_bytes(old.read_bytes())
        replacement.replace(old)
        self.assertEqual(f.inspect(f.authority).state,"HOLD")

    def test_raw_original_from_another_definition_is_not_accepted(self):
        f=self.view()
        d,=f.authority.declarations
        other=library("SYMBOL","symbol-shared",{"v":"other payload"}).encode()
        fake_source=replace(d.source,sha256=digest(other))
        altered=replace(d,source=fake_source,original=other,
                        occurrences=tuple(replace(r,source=fake_source) for r in d.occurrences))
        self.assertEqual(f.inspect(replace(f.authority,declarations=(altered,))).state,"HOLD")

    def test_different_document_kind_primary_or_device_do_not_gain_permission(self):
        for groups in (
            (("SYMBOL","overlap",("board.epcb2",)),("FOOTPRINT","overlap",("one.esch2",))),
            (("SYMBOL","board-id",("board.epcb2","one.esch2")),),
            (("DEVICE","shared-device",("board.epcb2","one.esch2")),),
            (("SYMBOL","same-file",("board.epcb2","board.epcb2")),),
        ):
            with self.subTest(groups=groups):
                f=self.view(*groups)
                self.assertEqual(f.inspect(f.authority).state,"HOLD")

    def test_drift_after_same_source_proof_withholds_snapshot(self):
        f=self.view()
        check=n._retained_library_groups
        def change_after_proof(*args,**kwargs):
            got=check(*args,**kwargs)
            self.assertEqual(got,{"symbol-shared"})
            f.files.pcb.write_bytes(f.files.pcb.read_bytes()+b"\r\n")
            return got
        with patch.object(n,"_retained_library_groups",side_effect=change_after_proof):
            report,snap=n._inspect(f.files,expected=f.identity,library_authority=f.authority)
        self.assertIsNone(snap)
        self.assertEqual((report.state,report.gaps[0].reason),("HOLD","file_set_drifted"))

    def test_admission_for_one_group_never_masks_other_blocker(self):
        f=self.view(("SYMBOL","verified",("board.epcb2","one.esch2")),
                    ("FOOTPRINT","unknown",("board.epcb2","two.esch2")))
        a=replace(f.authority,declarations=f.authority.declarations[:1])
        report=f.inspect(a)
        self.assertEqual(report.state,"HOLD")
        self.assertEqual(report.gaps[0].object_id,"unknown")
        self.assertEqual(strict_files.record(report,required=("dual-netlist",))["strict"]["summary"]["first"]["object_id"],"unknown")
        self.assertTrue(any(g.object_id=="verified" and g.reason=="retained_shared_library_declaration" for g in report.gaps))

    def test_untrusted_value_cannot_fill_authority_and_file_identity_alone_is_insufficient(self):
        f=self.view()
        legacy=f.inspect()
        wrong=f.inspect({"declarations": f.authority.declarations, "identity":f.identity})
        self.assertEqual(legacy.record(),wrong.record())
        self.assertEqual(f.inspect().state,"HOLD")
        self.assertEqual(n.inspect(f.files,library_authority=f.authority).state,"HOLD")
