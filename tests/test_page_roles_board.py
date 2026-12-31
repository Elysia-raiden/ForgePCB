"""Full-board page-role census on the existing portable BoardPair fixture."""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from test_page_roles_composed import Composed, api, b, native, r


def stateful_row(local, kind, uid=None, ref=None, transfer=None):
    result = r.row(local, kind, uid, ref)
    if transfer is not None:
        evidence = result['roleEvidence']
        evidence['source']['propertyFields'].update({'Convert to PCB': transfer, 'Add into BOM': transfer})
        for field in ('getState_AddIntoBom', 'getState_AddIntoPcb'):
            evidence['getterMap'][field] = {'kind': 'boolean', 'value': transfer == 'yes'}
    return result


def saved_carrier(uuid, title, parent, instances):
    raw = native('DOCHEAD', 'head', docType='SCH_PAGE', uuid=uuid, client='fixture-writer', version='v1')
    raw += native('META', 'META', title=title, schematic=parent)
    for i, (local, uid, ref) in enumerate(instances, 1):
        raw += native('COMPONENT', local, i, attrs={}, partId='arbitrary-display-part')
        if uid is not None:
            raw += native('ATTR', f'a{i}-uid', i+10, parentId=local, key='Unique ID', value=uid)
        if ref is not None:
            raw += native('ATTR', f'a{i}-ref', i+10, parentId=local, key='Designator', value=ref)
    return raw


class FullBoard:
    def __init__(self, *, uid_keys=False):
        self.base = Composed(uid_keys=uid_keys)
        self.left, self.peer = self.base.left.page, self.base.other_page
        self.rows = {
            self.left: [('e101', 'COMPONENT', 'uid-1', 'R1', 'yes'),
                        ('e102', 'NET_FLAG', None, None, None),
                        ('e103', 'NET_PORT', None, None, None),
                        ('e104', 'DRAWING', None, None, None),
                        ('e106', 'SHORT_CIRCUIT_FLAG', '', None, None),
                        ('e107', 'COMPONENT', 'uid-dnp', 'N7', 'no')],
            self.peer: [('e101', 'COMPONENT', 'uid-1', 'R1', 'yes'),
                        ('e105', 'COMPONENT', 'uid-2', 'R2', 'yes'),
                        ('e102', 'NET_FLAG', None, None, None)],
        }
        self.captures = {}
        for page in self.rows:
            self.rebuild(page)

    def path(self, page):
        return self.base.selected_path if page == self.left else self.base.other_path

    def original_for(self, page):
        title = 'Input' if page == self.left else 'Second signal page'
        instances = [(local, uid, ref) for local, _, uid, ref, _ in self.rows[page]]
        return saved_carrier(page, title, self.base.left.sch, instances)

    def rebuild(self, page):
        self.base.repin_file(self.path(page), self.original_for(page))
        x = self.base
        scope = {'doc': page, 'project': x.project, 'tab': f'{page}@{x.project}', 'board': x.left.board,
                 'pcb': x.left.pcb, 'schematic': x.left.sch}
        groups = {k: {'enumValue': v, 'ids': []} for k, v in r.GROUPS.items()}
        values = []
        for local, kind, uid, ref, transfer in reversed(self.rows[page]):
            groups[kind]['ids'].append(local)
            values.append(stateful_row(local, kind, uid, ref, transfer))
        self.captures[page] = {'before': dict(scope), 'after': dict(scope), 'project': x.project, 'tab': scope['tab'],
                               'barrier': True, 'text': x.originals[0].decode('utf-8'), 'rows': values,
                               'ready': [self.peer, self.left], 'rosterCount': len(values),
                               'roleCatalog': {'groupQueries': groups}}

    def live(self, local, page=None):
        return r.item(self.captures[page or self.left], local)

    def load_export(self, side, update):
        old = self.base.originals[side]
        data = json.loads(old)
        update(data['components'])
        both = list(self.base.originals)
        both[side] = b.wire(data)
        self.base.originals = tuple(both)
        self.base.registration = replace(self.base.registration, schematic_sha256=b.digest(both[0]), pcb_sha256=b.digest(both[1]))
        for cap in self.captures.values():
            cap['text'] = both[0].decode('utf-8')

    def frames(self):
        # Reverse insertion order to exercise page key binding, not iteration order.
        return {page: b.wire({'ok': True, 'value': self.captures[page]}) for page in (self.peer, self.left)}

    def review(self, *, frames=None, digests=None, requested=None):
        if frames is None:
            frames = self.frames()
        if digests is None:
            digests = {page: b.digest(wire) for page, wire in frames.items()}
        x = self.base
        return api.review_board(x.registration, requested or x.left, x.members, x.session, x.originals, frames, digests)


class BoardComposition(TestCase):
    def test_all_pages_reference_only_raw_original_keys_and_scoped_repetition(self):
        x = FullBoard()
        captures, files = deepcopy(x.captures), dict(x.base.members)
        y = FullBoard(uid_keys=True)
        with (patch('builtins.open', side_effect=AssertionError('unexpected filesystem access')),
              patch('os.open', side_effect=AssertionError('unexpected low-level open'))):
            report = x.review()
        other_report = y.review()
        # Only the original byte provenance differs; verify both complete source maps
        # against their own raw role before excluding that one field from comparison.
        for variant, result, uid_keys in ((x, report, False), (y, other_report, True)):
            comparison = result['comparison']
            self.assertEqual(comparison['sample_object_ids'], {'property': ['uid-1', 'uid-2']})
            self.assertEqual(comparison['counts'], {'property': 2})
            self.assertEqual(result['status'], 'REFERENCE_ONLY')
            expected = {'property': []}
            pointers = 0
            for i, uid in enumerate(('uid-1', 'uid-2'), 1):
                entry = {}
                for role, prefix, raw, values in zip(
                        ('schematic', 'pcb'), ('raw-sch', 'raw-pcb'), variant.base.originals,
                        (('10k', '3.3k'), ('10000', '3300')), strict=True):
                    key = uid if uid_keys else f'{prefix}-{i}'
                    component = f'/components/{key}'
                    field = component + '/props/Value'
                    source = comparison['sample_sources']['property'][i-1][role]
                    self.assertEqual(source['sha256'], b.digest(raw))
                    self.assertEqual(source['component_pointer'], component)
                    self.assertEqual(source['field_pointer'], field)
                    # Resolve the returned pointers in this role's original, never the peer.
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
        self.assertNotEqual(report['comparison']['sample_sources'],
                            other_report['comparison']['sample_sources'])
        report_values, other_values = deepcopy(report), deepcopy(other_report)
        del report_values['comparison']['sample_sources']
        del other_values['comparison']['sample_sources']
        self.assertEqual(report_values, other_values)
        self.assertEqual(report.pop('board_census'), {
            'pages': {x.left: {'rows': 6, 'transferred': 1, 'excluded': 1},
                      x.peer: {'rows': 3, 'transferred': 2, 'excluded': 0}},
            'covered': 2, 'repeated': {'uid-1': [(x.left, 'e101'), (x.peer, 'e101')]},
            'excluded': {'uid-dnp': [(x.left, 'e107')]}, 'attribution': 'UNVERIFIED'})
        self.assertEqual(report, x.base.pair())
        self.assertEqual(report['status'], 'REFERENCE_ONLY')
        self.assertFalse(report['engineering_approval'] or report['authorizes_write'] or report['authorizes_release'])
        self.assertEqual((x.captures, x.base.members), (captures, files))

    def test_repeated_uid_with_distinct_scoped_local_ids_is_reported_not_coalesced(self):
        x = FullBoard()
        x.rows[x.peer][0] = ('e111', 'COMPONENT', 'uid-1', 'R1', 'yes')
        x.rebuild(x.peer)
        c = x.review()['board_census']
        self.assertEqual(c['covered'], 2)
        self.assertEqual(c['repeated'], {'uid-1': [(x.left, 'e101'), (x.peer, 'e111')]})

    def test_repeated_physical_declaration_conflicting_business_ref_rejects(self):
        x = FullBoard()
        x.rows[x.peer][0] = ('e101', 'COMPONENT', 'uid-1', 'R99', 'yes')
        x.rebuild(x.peer)
        self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_no_transfer_needs_explicit_source_switches_and_both_typed_false_getters(self):
        for field in ('Convert to PCB', 'Add into BOM', 'getState_AddIntoBom', 'getState_AddIntoPcb'):
            with self.subTest(field=field):
                x = FullBoard()
                e = x.live('e107')['roleEvidence']
                if field.startswith('getState'):
                    e['getterMap'][field] = {'kind': 'boolean', 'value': 0}
                elif field == 'Convert to PCB':
                    del e['source']['propertyFields'][field]
                else:
                    e['source']['propertyFields'][field] = 'yes'
                with self.assertRaises(ValueError):
                    x.review()

    def test_no_transfer_must_be_absent_from_each_original_enet(self):
        for side in (0, 1):
            with self.subTest(side=side):
                x = FullBoard()
                def add(table):
                    record = deepcopy(next(iter(table.values())))
                    record['props'].update({'Unique ID': 'uid-dnp', 'Designator': 'N7'})
                    table['independent-dnp-address'] = record
                x.load_export(side, add)
                self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
                with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
                    x.review()

    def test_short_flag_distinguishes_empty_uid_from_null_ref_and_exact_saved_attr(self):
        for arm in ('live-null', 'live-ref-empty', 'disk-missing', 'disk-null', 'disk-ref-empty'):
            with self.subTest(arm=arm):
                x = FullBoard()
                row = x.live('e106')
                source = row['roleEvidence']['source']
                if arm == 'live-null':
                    row['uid'] = source['uid'] = None
                elif arm == 'live-ref-empty':
                    row['ref'] = ''
                else:
                    path = x.path(x.left)
                    raw = x.base.members[path]
                    if arm == 'disk-missing':
                        raw = b''.join(line for line in raw.splitlines(keepends=True) if b'"id":"a5-uid"' not in line)
                    elif arm == 'disk-null':
                        raw = raw.replace(native('ATTR', 'a5-uid', 15, parentId='e106', key='Unique ID', value=''),
                                          native('ATTR', 'a5-uid', 15, parentId='e106', key='Unique ID', value=None))
                    else:
                        raw += native('ATTR', 'new-short-ref', 51, parentId='e106', key='Designator', value='')
                    self.assertNotEqual(raw, x.base.members[path])
                    x.base.repin_file(path, raw)
                    self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
                with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
                    x.review()

    def test_same_set_of_scope_bytes_cannot_swap_page_capture_ownership(self):
        x = FullBoard()
        frames = x.frames()
        frames[x.left], frames[x.peer] = frames[x.peer], frames[x.left]
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review(frames=frames)

    def test_saved_attr_cannot_borrow_parent_component_from_another_page(self):
        x = FullBoard()
        path = x.path(x.left)
        old = x.base.members[path]
        changed = old.replace(native('ATTR', 'a1-uid', 11, parentId='e101', key='Unique ID', value='uid-1'),
                              native('ATTR', 'a1-uid', 11, parentId='e105', key='Unique ID', value='uid-1'))
        self.assertNotEqual(old, changed)
        x.base.repin_file(path, changed)
        self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'incomplete board observation'):
            x.review()

    def test_omitting_frame_or_digest_or_pointing_at_other_schematic_does_not_cover_board(self):
        for arm in ('frame', 'digest', 'foreign', 'ready-short', 'ready-cross'):
            with self.subTest(arm=arm):
                x = FullBoard()
                if arm.startswith('ready'):
                    x.captures[x.left]['ready'] = ([x.left] if arm == 'ready-short'
                                                   else [x.left, x.base.right.page])
                frames = x.frames()
                digests = {p: b.digest(raw) for p, raw in frames.items()}
                if arm == 'frame':
                    del frames[x.peer]
                    del digests[x.peer]
                elif arm == 'digest':
                    del digests[x.peer]
                elif arm == 'foreign':
                    frames[x.base.right.page] = frames.pop(x.peer)
                    digests[x.base.right.page] = digests.pop(x.peer)
                with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
                    x.review(frames=frames, digests=digests)

    def test_complete_page_count_cannot_mask_missing_transferred_uid(self):
        x = FullBoard()
        # Both frames are fully mapped and internally coherent, but the complete board export still has uid-2.
        x.rows[x.peer] = [item for item in x.rows[x.peer] if item[0] != 'e105']
        x.rebuild(x.peer)
        self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_each_original_netlist_must_bind_actual_uid_not_object_key(self):
        for side in (0, 1):
            with self.subTest(side=side):
                x = FullBoard(uid_keys=True)
                x.load_export(side, lambda table: table['uid-2']['props'].update({'Unique ID': 'foreign-uid'}))
                self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
                with self.assertRaisesRegex(ValueError, 'incomplete board observation'):
                    x.review()

    def test_page_digest_or_rehashed_reply_text_cannot_bind_other_role(self):
        x = FullBoard()
        frames = x.frames()
        digests = {p: b.digest(raw) for p, raw in frames.items()}
        digests[x.peer] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review(frames=frames, digests=digests)
        x.captures[x.peer]['text'] = x.base.originals[1].decode('utf-8')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()


class SavedTransferAndCrossPageIdentity(TestCase):
    @staticmethod
    def declare(x, local, v, *, page=None, ident='saved-switch', field='Convert to PCB'):
        path = x.path(page or x.left)
        raw = x.base.members[path] + native('ATTR', ident, 202, parentId=local, key=field, value=v)
        x.base.repin_file(path, raw)

    def test_each_saved_transfer_and_bom_mismatch_rejects_in_both_directions(self):
        for field in ('Convert to PCB', 'Add into BOM'):
            for local, contradictory in (('e107', 'yes'), ('e101', 'no')):
                with self.subTest(field=field, local=local, saved=contradictory):
                    x = FullBoard()
                    self.declare(x, local, contradictory, field=field)
                    self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
                    with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
                        x.review()

    def test_saved_transfer_witness_is_checked_on_the_sibling_page_too(self):
        x = FullBoard()
        self.declare(x, 'e105', 'no', page=x.peer)
        self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_explicit_matching_literals_and_unset_empty_slots_remain_distinct(self):
        control = FullBoard().review()
        for saved_left, saved_peer in (('no', 'yes'), ('', '')):
            with self.subTest(saved_left=saved_left, saved_peer=saved_peer):
                x = FullBoard()
                for idx, field in enumerate(('Convert to PCB', 'Add into BOM')):
                    self.declare(x, 'e107', saved_left, ident=f'left-switch-{idx}', field=field)
                    self.declare(x, 'e105', saved_peer, page=x.peer, ident=f'peer-switch-{idx}', field=field)
                self.assertEqual(x.review(), control)

    def test_only_literal_yes_no_or_empty_is_admitted_from_saved_transfer_attrs(self):
        for bad in (None, False, 0, 'NO', ' no '):
            with self.subTest(bad=bad):
                x = FullBoard()
                self.declare(x, 'e107', bad)
                with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
                    x.review()

    def test_duplicate_or_inline_saved_switch_declarations_do_not_choose_a_winner(self):
        x = FullBoard()
        self.declare(x, 'e107', 'no', ident='switch1')
        self.declare(x, 'e107', 'no', ident='switch2')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()
        x = FullBoard()
        path = x.path(x.left)
        before = x.base.members[path]
        edited = before.replace(native('COMPONENT', 'e107', 6, attrs={}, partId='arbitrary-display-part'),
                                native('COMPONENT', 'e107', 6, attrs={'Convert to PCB': 'no'}, partId='arbitrary-display-part'))
        self.assertNotEqual(edited, before)
        x.base.repin_file(path, edited)
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_cross_page_excluded_uid_and_ref_conflicts_fail_in_each_mapping_direction(self):
        for uid, ref in (('uid-dnp', 'N9'), ('different-excluded', 'N7')):
            with self.subTest(uid=uid, ref=ref):
                x = FullBoard()
                x.rows[x.peer].append(('e108', 'COMPONENT', uid, ref, 'no'))
                x.rebuild(x.peer)
                self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
                with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
                    x.review()

    def test_excluded_uid_cannot_reuse_transferred_reference_from_another_page(self):
        x = FullBoard()
        x.rows[x.left][-1] = ('e107', 'COMPONENT', 'uid-dnp', 'R2', 'no')
        x.rebuild(x.left)
        self.assertEqual(x.base.pair()['status'], 'REFERENCE_ONLY')
        with self.assertRaisesRegex(ValueError, 'inconsistent native page census'):
            x.review()

    def test_exact_repeated_excluded_identity_keeps_both_declarations_without_a_transfer(self):
        x = FullBoard()
        x.rows[x.peer].append(('e108', 'COMPONENT', 'uid-dnp', 'N7', 'no'))
        x.rebuild(x.peer)
        report = x.review()
        c = report['board_census']
        self.assertEqual(c['excluded'], {'uid-dnp': [(x.left, 'e107'), (x.peer, 'e108')]})
        self.assertNotIn('uid-dnp', c['repeated'])
        self.assertEqual(c['covered'], 2)
        self.assertFalse(report['engineering_approval'])
