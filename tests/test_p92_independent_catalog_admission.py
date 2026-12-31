"""An independently authored local test catalog before a native read; never a production issuer."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import native_files as native
from forgepcb.source_checks import Source
from test_a22_native_files_entry import NativeFilesFixture
from test_a38_native_library_diagnostics import library


def digest(raw):
    return sha256(raw).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + '\n').encode('utf8')


def pins(root):
    facts = {}
    for path in sorted(root.rglob('*')):
        if path.is_file():
            info = path.stat()
            raw = path.read_bytes()
            facts[path.relative_to(root).as_posix()] = dict(bytes=len(raw), sha256=digest(raw),
                entity=native._ident(info), mtime_ns=info.st_mtime_ns)
    return facts


class IndependentCatalogAdmissionTests(TestCase):
    def exercise(self, arm):
        base = Path(self.enterContext(TemporaryDirectory(prefix='p92-independent-')))
        catalog, control, saved = (base / name for name in ('catalog', 'control', 'saved'))
        catalog.mkdir(); control.mkdir()
        release = 'p92-catalog-release-1'
        ids = ('p92-symbol-original', 'p92-footprint-original')
        roles = ('SYMBOL', 'FOOTPRINT')
        locations = {ids[0]: ('board.epcb2', 'one.esch2'), ids[1]: ('board.epcb2', 'two.esch2')}
        values = {ids[0]: library(roles[0], ids[0], {'v':'P92-specific-symbol-original'}).encode('utf8'),
                  ids[1]: library(roles[1], ids[1], {'v':'P92-specific-footprint-original'}).encode('utf8')}
        # Controlled test catalog holder originates release bytes and freezes manifest before any saved project exists.
        self.assertFalse(saved.exists())
        entries = []
        for uid, role in zip(ids, roles, strict=True):
            if arm == 'missing_independent_source' and uid == ids[0]:
                continue
            original = values[uid]
            catalog_name = uid + '.bin'
            (catalog / catalog_name).write_bytes(original)
            asserted_role = roles[1] if arm == 'wrong_role_same_bytes' and uid == ids[0] else role
            ref = 'fixture:independent-catalog/P92/' + uid
            entries.append(dict(uid=uid, document_type=asserted_role, file=catalog_name,
                                source=dict(reference=ref, revision=release, sha256=digest(original))))
        manifest = dict(holder='P92-controlled-test-holder-only', release=release, declarations=entries,
                        purpose='software verification fixture; no production authority')
        raw_manifest = wire(manifest)
        (catalog / 'manifest.json').write_bytes(raw_manifest)
        retained_manifest_sha = digest(raw_manifest)
        sequence = ['independent_catalog_released_and_manifest_frozen']
        catalog_first = pins(catalog)
        self.assertFalse(saved.exists())
        self.assertEqual(len(entries), 1 if arm == 'missing_independent_source' else 2)
        self.assertEqual(len({row['source']['reference'] for row in entries}), len(entries))
        self.assertEqual({row['source']['revision'] for row in entries}, {release})

        fixture = NativeFilesFixture(saved)
        self.assertNotEqual(native._ident(catalog.stat()), native._ident(saved.stat()))
        contents = fixture.originals.copy()
        occurrences = {}
        for uid in ids:
            rows = []
            for i, name in enumerate(locations[uid]):
                value = values[uid]
                if arm == 'same_uuid_different_content' and uid == ids[0] and i == 1:
                    # Actual native same UUID but changed body; no new catalog version signed to hide this mismatch.
                    value = library('SYMBOL', uid, {'v':'P92-different-symbol-content'}).encode('utf8')
                    self.assertNotEqual(digest(value), digest(values[uid]))
                line = len(contents[name].splitlines()) + 1
                contents[name] += value
                rows.append(dict(file=name, line=line, section_sha256=digest(value), section_bytes=len(value)))
            occurrences[uid] = rows
        expected = replace(fixture.retained, revision='P92-authored-saved-cut-1', files=tuple(
            replace(row, sha256=digest(contents[row.relative_path])) for row in fixture.retained.files))
        for name, value in contents.items():
            (saved / name).write_bytes(value)
        sequence.append('independent_project_identity_and_complete_occurrence_positions_fixed')
        self.assertEqual(pins(catalog), catalog_first)
        self.assertEqual(digest((catalog / 'manifest.json').read_bytes()), retained_manifest_sha)
        carriers = {row.relative_path:row for row in expected.files}
        # Direct controlled test-holder typed interface. It reads the actual independently retained originals,
        # not bytes extracted from the selected native raw files. No generic path->owner parser is added.
        declarations = []
        for row in entries:
            uid = row['uid']
            original = (catalog / row['file']).read_bytes()
            retained = Source(**row['source'])
            self.assertEqual(digest(original), retained.sha256)
            self.assertTrue(all(native._ident((catalog/row['file']).stat()) != native._ident((saved/name).stat())
                                for name in contents))
            declarations.append(native.RetainedEmbeddedLibrary(row['document_type'], uid, retained, original,
                tuple(native.EmbeddedLibraryOccurrence(carriers[at['file']], at['line'], retained)
                      for at in occurrences[uid])))
        authority = native.EmbeddedLibraryAuthority(expected, tuple(declarations), native._ident(saved.lstat()),
            tuple(sorted((name, native._ident((saved/name).lstat())) for name in contents)))
        self.assertEqual(authority.identity, expected)
        if arm == 'missing_independent_source':
            self.assertFalse(any(row.document_id==ids[0] for row in authority.declarations))
            self.assertFalse((catalog / (ids[0]+'.bin')).exists())
        if arm == 'wrong_role_same_bytes':
            self.assertEqual(authority.declarations[0].document_type, 'FOOTPRINT')
            self.assertEqual(authority.declarations[0].original, values[ids[0]])
        if arm == 'same_uuid_different_content':
            self.assertNotEqual(occurrences[ids[0]][0]['section_sha256'], occurrences[ids[0]][1]['section_sha256'])
        else:
            self.assertEqual(occurrences[ids[0]][0]['section_sha256'], occurrences[ids[0]][1]['section_sha256'])
        expected_wire = asdict(expected) | {'format': native.IDENTITY_FORMAT}
        (control / 'expected-native.json').write_bytes(wire(expected_wire))
        association = dict(test_holder='P92-controlled-test-holder-only', catalog_manifest_sha256=retained_manifest_sha,
            identity=expected_wire, root_entity=authority.root_entity, carrier_entities=authority.carrier_entities,
            catalog_root_entity=native._ident(catalog.stat()), source_occurrences=occurrences,
            supplied_declarations=[dict(document_type=x.document_type, uid=x.document_id, source=asdict(x.source),
                original_sha256=digest(x.original), occurrences=[asdict(y) for y in x.occurrences]) for x in authority.declarations])
        (control / 'held-association.json').write_bytes(wire(association))
        sequence.append('typed_fixture_authority_bound_before_native_inspect')
        before = pins(base)
        # Actual pre-existing API under test. No patch/mock, no private replacement parser.
        report = native.inspect(fixture.files, expected=expected, library_authority=authority)
        sequence.append('real_native_inspect_returned')
        after = pins(base)
        # Preserve actual independently authored fixture bytes and inspection result after protection verification.
        evidence_root = os.getenv('FORGEPCB_P92_EVIDENCE_DIR')
        if evidence_root:
            out = Path(evidence_root) / arm
            out.mkdir(parents=True)
            for name in before:
                q = out / 'raw' / name; q.parent.mkdir(parents=True,exist_ok=True); q.write_bytes((base/name).read_bytes())
            (out/'result.json').write_bytes(wire(dict(arm=arm, pid=os.getpid(), sequence=sequence, pre=before, post=after,
                catalog_before=catalog_first, association=association, report=report.record(),
                scope='isolated synthetic owner; no engineering, physical, production or source issuance claim')))


        self.assertEqual(after, before)
        self.assertEqual(pins(catalog), catalog_first)
        self.assertEqual({x.relative_path:x.sha256 for x in report.files}, {n:digest(b) for n,b in contents.items()})
        self.assertEqual(report.duplicate_document_counts['total'], 2)
        self.assertEqual(report.duplicate_document_counts['omitted'], 0)
        self.assertEqual(report.duplicate_document_counts['groups_by_kind'], {'shared_embedded_library':2})
        selected = [g for g in report.gaps if g.object_id in ids and g.reason in ("duplicate_document_uuid", "retained_shared_library_declaration")]
        self.assertEqual(len(selected), 2)
        group = {g.object_id:g for g in selected}
        self.assertEqual(set(group), set(ids))
        other = group[ids[1]]
        self.assertEqual((other.reason,other.severity,other.section_byte_relation),
                         ('retained_shared_library_declaration','ADVISORY','IDENTICAL'))
        for uid in ids:
            expected_places = {(x['file'],x['line']) for x in occurrences[uid]}
            self.assertEqual({(x.file,x.line) for x in group[uid].sources}, expected_places)
        target = group[ids[0]]
        if arm == 'correct_same_version':
            self.assertEqual((report.state,report.identity_state), ('OBSERVED','MATCH'))
            self.assertEqual((target.reason,target.severity,target.section_byte_relation),
                             ('retained_shared_library_declaration','ADVISORY','IDENTICAL'))
            self.assertEqual(set(report.supported_domains), {'file_bytes','declared_document_set'})
            self.assertTrue({'frame_geometry_unverified','electrical_connectivity_unverified','assembly_unverified',
                             'drc_unverified','client_save_unverified'} <= {x.reason for x in report.gaps})
        else:
            self.assertEqual((report.state,report.identity_state), ('HOLD','UNVERIFIED'))
            self.assertEqual((target.reason,target.severity), ('duplicate_document_uuid','BLOCKING'))
            self.assertEqual(target.section_byte_relation, 'DIFFERENT' if arm == 'same_uuid_different_content' else 'IDENTICAL')
        self.assertNotIn('P92-specific-symbol-original',json.dumps(report.record()))
        self.assertNotIn('P92-specific-footprint-original',json.dumps(report.record()))
        self.assertEqual(report.expected_revision, expected.revision if arm == 'correct_same_version' else None)
    def test_correct_same_version(self):
        self.exercise('correct_same_version')

    def test_wrong_role_same_bytes(self):
        self.exercise('wrong_role_same_bytes')

    def test_same_uuid_different_content(self):
        self.exercise('same_uuid_different_content')

    def test_missing_independent_source(self):
        self.exercise('missing_independent_source')
