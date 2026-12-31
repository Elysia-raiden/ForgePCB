"""Composed saved-page role checks, using the checked-in portable BoardPair fixture."""
from copy import deepcopy
from dataclasses import replace
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from forgepcb import board_netlists, page_roles as api, saved_symbol_pins
import test_board_netlists as b

GROUPS = {'COMPONENT': 'part', 'NET_FLAG': 'netflag', 'NET_PORT': 'netport', 'DRAWING': 'sheet',
          'NON_ELECTRICAL_FLAG': 'nonElectrical_symbol', 'SHORT_CIRCUIT_FLAG': 'short_symbol',
          'OFF_PAGE_CONNECTOR': 'offPageConnector', 'DIFFERENTIAL_PAIRS_FLAG': 'diffPairsFlag', 'CBB_SYMBOL': 'block_symbol'}
SUPPORTED = ('COMPONENT', 'NET_FLAG', 'NET_PORT', 'DRAWING')


def row(native_id, typ, uid=None, ref=None):
    return {'id': native_id, 'uid': uid, 'ref': ref,
            # Deliberately misleading names. Neither names nor library names supply identity.
            'Name': 'Drawing-Symbol_A3' if typ == 'COMPONENT' else 'X4',
            'roleEvidence': {'filteredTypes': [typ],
                             'getterMap': {'getState_ComponentType': {'kind': 'string', 'value': GROUPS[typ]}},
                             'source': {'ok': True, 'primitiveId': native_id, 'uid': uid,
                                        'designator': '' if ref is None else ref,
                                        'propertyFields': {} if ref is None else {'Unique ID': uid}}}}


def item(cap, ident='e101'):
    return next(row for row in cap['rows'] if row['id'] == ident)


def grouping(cap):
    return cap['roleCatalog']['groupQueries']

r = SimpleNamespace(GROUPS=GROUPS, row=row, item=item, grouping=grouping)

def native(kind, record, ticket=1, **body):
    return b.wire({'type': kind, 'id': record, 'ticket': ticket}) + b'||' + b.wire(body) + b'|\n'


def saved_page(uid, title, parent, instances):
    raw = native('DOCHEAD', 'head', docType='SCH_PAGE', uuid=uid, client='fixture-writer', version='v1')
    raw += native('META', 'META', title=title, schematic=parent)
    for idx, (record, physical_uid, ref) in enumerate(instances, 1):
        raw += native('COMPONENT', record, idx, attrs={}, partId='fixture-part')
        if physical_uid is not None:
            raw += native('ATTR', f'attr-{idx}-uid', idx+10, parentId=record, key='Unique ID', value=physical_uid)
            raw += native('ATTR', f'attr-{idx}-ref', idx+10, parentId=record, key='Designator', value=ref)
    return raw


def keyed_in_uid_space(raw):
    data = json.loads(raw)
    data['components'] = {part['props']['Unique ID']: part for part in data['components'].values()}
    return b.wire(data)


class Composed:
    def __init__(self, *, uid_keys=True):
        base = b.BoardPairPortableTests('test_connectivity_literals_and_properties_are_separate_from_authorization')
        base.setUp()
        self.left, self.right, self.project, self.session = base.left, base.right, base.project, base.session
        self.other_page = b.token(9)
        self.other_path = 'sch/97.same-schematic.esch2'
        self.selected_path = next(x.path for x in base.pin.documents if x.uid == self.left.page)
        self.selected_pcb = next(x.path for x in base.pin.documents if x.uid == self.left.pcb)
        self.foreign_pcb = next(x.path for x in base.pin.documents if x.uid == self.right.pcb)
        self.foreign_page = next(x.path for x in base.pin.documents if x.uid == self.right.page)
        self.members = dict(base.files)
        base.profile['sheets'][self.other_page] = {'uuid': self.other_page, 'title': 'Second signal page',
                                                  'schematic_uuid': self.left.sch}
        self.members[base.entry] = base.entry_data(base.profile)
        # e101 also appears on the sibling page, there without physical identity. It is not in the selected scope.
        self.members[self.other_path] = saved_page(self.other_page, 'Second signal page', self.left.sch,
                                                  [('e101', None, None)])
        self.instances = [('e101', 'uid-1', 'R1'), ('e104', None, None), ('e102', None, None),
                          ('e105', 'uid-2', 'R2'), ('e103', None, None)]
        self.members[self.selected_path] = self.page(self.instances)
        self.pin = replace(base.pin, entry_sha256=b.digest(self.members[base.entry]), documents=(
            *(replace(doc, sha256=b.digest(self.members[doc.path])) for doc in base.pin.documents),
            b.bs.Document('page', self.other_page, 'Second signal page', self.left.sch, self.other_path,
                          b.digest(self.members[self.other_path]))))
        # The untouched portable originals are a separate arm, not changed in the fixture on disk.
        self.originals = tuple(map(keyed_in_uid_space, (base.sch, base.pcb))) if uid_keys else (base.sch, base.pcb)
        self.registration = base.register(originals=self.originals, pin=self.pin)
        scope = {'doc': self.left.page, 'project': self.project, 'tab': f'{self.left.page}@{self.project}',
                 'board': self.left.board, 'pcb': self.left.pcb, 'schematic': self.left.sch}
        self.capture = {'project': self.project, 'tab': scope['tab'], 'before': dict(scope), 'after': dict(scope),
                        'barrier': True, 'ready': [self.other_page, self.left.page], 'rosterCount': 5,
                        'text': self.originals[0].decode('utf-8'),
                        'rows': [r.row('e104', 'DRAWING'), r.row('e105', 'COMPONENT', 'uid-2', 'R2'),
                                 r.row('e102', 'NET_FLAG'), r.row('e101', 'COMPONENT', 'uid-1', 'R1'),
                                 r.row('e103', 'NET_PORT')],
                        'roleCatalog': {'groupQueries': {k: {'enumValue': enum, 'ids': []} for k, enum in r.GROUPS.items()}}}
        for row in self.capture['rows']:
            self.groups[row['roleEvidence']['filteredTypes'][0]]['ids'].append(row['id'])

    @property
    def groups(self):
        return r.grouping(self.capture)

    def page(self, instances, *, parent=None):
        return saved_page(self.left.page, 'Input', self.left.sch if parent is None else parent, instances)

    def record(self, local):
        return r.item(self.capture, local)

    def redefine_live(self, local, kind, uid=None, ref=None):
        old = self.record(local)
        prev = old['roleEvidence']['filteredTypes'][0]
        self.groups[prev]['ids'].remove(local)
        self.groups[kind]['ids'].append(local)
        self.capture['rows'][self.capture['rows'].index(old)] = r.row(local, kind, uid, ref)

    def repin_file(self, path, raw):
        self.members[path] = raw
        pin = replace(self.registration.inventory, documents=tuple(
            replace(doc, sha256=b.digest(raw)) if doc.path == path else doc for doc in self.registration.inventory.documents))
        self.registration = replace(self.registration, inventory=pin)

    def pair(self):
        return board_netlists.compare_pair(self.registration, requested=self.left, members=self.members,
                                           session=self.session, originals=self.originals)

    def census(self):
        tables = [{row["props"]["Unique ID"]: row for row in json.loads(raw)["components"].values()}
                  for raw in self.originals]
        return api.census(self.capture, self.left, self.project, tuple(local for local, _, _ in self.instances),
                          *tables)

    def review(self, **changes):
        page_raw = b.wire({'ok': True, 'value': self.capture})
        options = {'requested': self.left, 'members': self.members, 'session': self.session,
                   'originals': self.originals, 'page_raw': page_raw, 'page_digest': b.digest(page_raw), 'uid': 'uid-1'}
        return api.review_page(self.registration, **(options | changes))


class GatingContract(unittest.TestCase):
    def test_actual_composed_review_preserves_reference_only_and_every_input_row(self):
        x = Composed()
        original_cap, original_files = deepcopy(x.capture), dict(x.members)
        standalone = x.pair()
        with (patch('builtins.open', side_effect=AssertionError('unexpected file access')),
              patch('os.open', side_effect=AssertionError('unexpected low-level file access'))):
            result = x.review()
        scope = result.pop('page_census')
        self.assertEqual(result, standalone)
        self.assertEqual(scope, {'page': x.left.page, 'total': 5, 'parts': 2, 'local_id': 'e101',
                                 'uid': 'uid-1', 'ref': 'R1', 'procurement_identity': 'UNVERIFIED'})
        self.assertEqual(result['status'], 'REFERENCE_ONLY')
        self.assertEqual(result['connectivity'], 'UNVERIFIED')
        self.assertFalse(result['engineering_approval'] or result['authorizes_write'] or result['authorizes_release'])
        self.assertEqual((x.capture, x.members), (original_cap, original_files))

    def test_same_local_id_on_sibling_page_does_not_override_selected_obj(self):
        x = Composed()
        self.assertIn(b'"id":"e101"', x.members[x.other_path])
        self.assertIn(b'"id":"e101"', x.members[x.selected_path])
        self.assertEqual(x.review()['page_census']['local_id'], 'e101')
        self.assertEqual(x.review(uid='uid-2')['page_census']['local_id'], 'e105')

    def test_coherent_uid_and_ref_swap_passes_live_census_but_saved_join_rejects(self):
        x = Composed()
        x.redefine_live('e101', 'COMPONENT', 'uid-2', 'R2')
        x.redefine_live('e105', 'COMPONENT', 'uid-1', 'R1')
        self.assertEqual(x.census()['uid-1']['id'], 'e105')
        self.assertEqual(x.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_coherent_physical_to_auxiliary_relabel_rejects_even_other_target(self):
        x = Composed()
        x.redefine_live('e101', 'NET_FLAG')
        self.assertEqual(set(x.census()), {'uid-2'})
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review(uid='uid-2')

    def test_auxiliary_cannot_borrow_and_replace_existing_valid_physical_identity(self):
        x = Composed()
        x.redefine_live('e101', 'NET_PORT')
        x.redefine_live('e103', 'COMPONENT', 'uid-1', 'R1')
        self.assertEqual(x.census()['uid-1']['id'], 'e103')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_missing_or_replaced_same_schematic_ready_page_does_not_fall_back(self):
        for arm in ('missing_sibling', 'missing_selected', 'wrong_schematic', 'duplicate', 'absent'):
            with self.subTest(arm=arm):
                x = Composed()
                if arm == 'absent':
                    del x.capture['ready']
                else:
                    x.capture['ready'] = {'missing_sibling': [x.left.page], 'missing_selected': [x.other_page],
                                          'wrong_schematic': [x.left.page, x.right.page],
                                          'duplicate': [x.left.page, x.left.page]}[arm]
                self.assertEqual(len(x.census()), 2)
                with self.assertRaisesRegex(ValueError, 'incomplete page observation|inconsistent native page census'):
                    x.review()

    def test_wrong_page_carrier_is_not_rescued_by_fresh_expected_digest(self):
        x = Composed()
        x.repin_file(x.selected_path, x.members[x.other_path])
        with self.assertRaisesRegex(ValueError, 'primary_identity_mismatch:'):
            x.review()

    def test_same_page_uuid_and_title_but_wrong_saved_parent_does_not_bind(self):
        x = Composed()
        x.repin_file(x.selected_path, x.page(x.instances, parent=x.right.sch))
        with self.assertRaisesRegex(ValueError, 'primary_meta_binding_mismatch:'):
            x.review()

    def test_wrong_pcb_carrier_is_not_rescued_by_fresh_expected_digest(self):
        x = Composed()
        x.repin_file(x.selected_pcb, x.members[x.foreign_pcb])
        with self.assertRaisesRegex(ValueError, 'primary_identity_mismatch:'):
            x.review()

    def test_missing_protected_page_does_not_fall_back_to_valid_current_page(self):
        x = Composed()
        del x.members[x.other_path]
        with self.assertRaisesRegex(ValueError, 'protected_inventory_mismatch'):
            x.review()

    def test_same_page_local_id_duplicate_even_with_different_ticket_rejects(self):
        x = Composed()
        new = x.members[x.selected_path] + native('COMPONENT', 'e101', 301, attrs={}, partId='fixture-part')
        x.repin_file(x.selected_path, new)
        self.assertEqual(x.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'multiple_record_versions'):
            x.review()

    def test_duplicate_saved_identity_declaration_by_different_attr_id_rejects(self):
        x = Composed()
        x.repin_file(x.selected_path, x.members[x.selected_path] + native(
            'ATTR', 'extra-uid', 302, parentId='e101', key='Unique ID', value='uid-1'))
        self.assertEqual(x.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_page_digest_stays_exact_and_embedded_text_must_name_sch_role(self):
        x = Composed()
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review(page_digest='0' * 64)
        x.capture['text'] = x.originals[1].decode('utf-8')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()


class CompatibilityContract(unittest.TestCase):
    def test_unchanged_portable_enet_object_addresses_can_compose_by_unique_id(self):
        # Independent envelope address is not a second instance identity. Preserve the existing
        # portable originals (keys raw-sch-N and raw-pcb-N), which compare_pair accepts unchanged.
        x = Composed(uid_keys=False)
        y = Composed(uid_keys=True)
        x_pair, y_pair = x.pair(), y.pair()
        # Every source map is compared against its own original raw role, not its peer.
        for variant, result, uid_keys in ((x, x_pair, False), (y, y_pair, True)):
            comparison = result['comparison']
            self.assertEqual(result['status'], 'REFERENCE_ONLY')
            self.assertFalse(result['engineering_approval'] or result['authorizes_write'] or result['authorizes_release'])
            self.assertEqual(comparison['counts'], {'property': 2})
            self.assertEqual(comparison['sample_object_ids'], {'property': ['uid-1', 'uid-2']})
            expected = {'property': []}
            pointers = 0
            for i, uid in enumerate(('uid-1', 'uid-2'), 1):
                entry = {}
                for role, prefix, raw, values in zip(
                        ('schematic', 'pcb'), ('raw-sch', 'raw-pcb'), variant.originals,
                        (('10k', '3.3k'), ('10000', '3300')), strict=True):
                    key = uid if uid_keys else f'{prefix}-{i}'
                    component, field = f'/components/{key}', f'/components/{key}/props/Value'
                    source = comparison['sample_sources']['property'][i-1][role]
                    self.assertEqual(source['sha256'], b.digest(raw))
                    self.assertEqual(source['component_pointer'], component)
                    self.assertEqual(source['field_pointer'], field)
                    def at(pointer):
                        value = json.loads(raw)
                        for segment in pointer.split('/')[1:]:
                            value = value[segment.replace('~1', '/').replace('~0', '~')]
                        return value
                    self.assertEqual(at(source['component_pointer'])['props']['Unique ID'], uid)
                    self.assertEqual(at(source['field_pointer']), values[i-1])
                    pointers += 2
                    entry[role] = {'sha256': b.digest(raw),
                                   'component_pointer': component, 'field_pointer': field}
                expected['property'].append(entry)
            self.assertEqual(pointers, 8)
            self.assertEqual(comparison['sample_sources'], expected)
        self.assertNotEqual(x_pair['comparison']['sample_sources'], y_pair['comparison']['sample_sources'])
        x_values, y_values = deepcopy(x_pair), deepcopy(y_pair)
        del x_values['comparison']['sample_sources']
        del y_values['comparison']['sample_sources']
        self.assertEqual(x_values, y_values)
        x_review, y_review = x.review(), y.review()
        self.assertEqual(x_review['page_census'], y_review['page_census'])
        for result, pair in ((x_review, x_pair), (y_review, y_pair)):
            review_values = deepcopy(result)
            del review_values['page_census']
            self.assertEqual(review_values, pair)




class BusinessIdentityControls(unittest.TestCase):
    @staticmethod
    def refresh_enet(x, side, key, new):
        originals = list(x.originals)
        raw = json.loads(originals[side])
        raw["components"]["uid-1"]["props"][key] = new
        originals[side] = b.wire(raw)
        x.originals = tuple(originals)
        x.registration = replace(x.registration, schematic_sha256=b.digest(originals[0]),
                                 pcb_sha256=b.digest(originals[1]))
        x.capture["text"] = originals[0].decode("utf-8")

    def test_raw_key_spelling_cannot_vouch_for_business_uid_in_either_role(self):
        for side in (0, 1):
            with self.subTest(side=side):
                x = Composed()
                self.refresh_enet(x, side, "Unique ID", "not-the-saved-uid")
                row = json.loads(x.originals[side])["components"]["uid-1"]
                self.assertEqual(row["props"]["Unique ID"], "not-the-saved-uid")
                self.assertEqual(x.pair()["status"], "REFERENCE_ONLY")
                with self.assertRaisesRegex(ValueError, "incomplete page observation"):
                    x.review()

    def test_matched_business_uid_does_not_accept_wrong_ref_in_either_role(self):
        for side in (0, 1):
            with self.subTest(side=side):
                x = Composed()
                self.refresh_enet(x, side, "Designator", "R99")
                self.assertEqual(x.pair()["status"], "REFERENCE_ONLY")
                with self.assertRaisesRegex(ValueError, "inconsistent native page census"):
                    x.review()

    def test_cross_page_same_local_id_cannot_supply_other_physical_identity(self):
        x = Composed(uid_keys=False)
        peer = saved_page(x.other_page, "Second signal page", x.left.sch, [("e101", "uid-2", "R2")])
        x.repin_file(x.other_path, peer)
        self.assertEqual(x.review()["page_census"]["uid"], "uid-1")
        x.redefine_live("e101", "COMPONENT", "uid-2", "R2")
        x.redefine_live("e105", "COMPONENT", "uid-1", "R1")
        self.assertEqual(x.census()["uid-2"]["id"], "e101")
        with self.assertRaisesRegex(ValueError, "inconsistent native page census"):
            x.review()
