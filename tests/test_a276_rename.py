"""A276: visible ref_rename samples retain the exact stable object identity."""
from unittest import TestCase
from forgepcb import nets


def _part(ref, pins=None):
    return nets.Part(ref, {'01': 'N', '1': 'N'} if pins is None else pins, {})


class RefRenameObjectIdsTests(TestCase):
    def test_equal_display_pair_has_distinct_current_stable_ids(self):
        for uid in ('old-page/~uid', 'other-page/~uid'):
            with self.subTest(uid=uid):
                left = {uid: _part('R1')}
                right = {uid: _part('R9')}
                self.assertEqual(list(nets.changes(left, right)), [('ref_rename', ['R1', 'R9'])])
                expected = {'before': {'parts': 1, 'pins': 2, 'unnamed': 0, 'nets': 1},
                            'after': {'parts': 1, 'pins': 2, 'unnamed': 0, 'nets': 1},
                            'counts': {'ref_rename': 1}, 'sample': {'ref_rename': [['R1', 'R9']]},
                            'omitted': 0, 'sample_object_ids': {'ref_rename': [uid]}}
                self.assertEqual(nets.compare(left, right), expected)
                self.assertEqual(nets.check(left, right), expected | {'connectivity': 'FAIL', 'properties': 'MATCH'})

    def test_swap_and_reordered_input_use_original_event_order(self):
        left = {'z-current': _part('R1'), 'a-current': _part('R2')}
        right = {'z-current': _part('R2'), 'a-current': _part('R1')}
        expected = [('ref_rename', ['R2', 'R1']), ('ref_rename', ['R1', 'R2'])]
        for a, b in ((left, right), (dict(reversed(tuple(left.items()))), dict(reversed(tuple(right.items()))))):
            with self.subTest(order=list(a)):
                self.assertEqual(list(nets.changes(a, b)), expected)
                self.assertEqual(nets.compare(a, b, 1).get('sample_object_ids'), {'ref_rename': ['a-current']})
                self.assertEqual(nets.compare(a, b, 5).get('sample_object_ids'), {'ref_rename': ['a-current', 'z-current']})

    def test_mixed_visible_prefix_preserves_other_ids_and_empty_sample_categories(self):
        a = {'z': _part('A1'), 'y': _part('A2'), 'x': _part('A3'), 'w': _part('A4'),
             'v': _part('A5'), 'u': _part('A6'), 'old': _part('OLD', {'01': 'N'})}
        b = {'u': _part('B6'), 'v': _part('B5'), 'w': _part('B4'), 'x': _part('B3'),
             'y': _part('B2'), 'z': _part('B1', {'01': 'ERR', '1': 'N'}), 'new': _part('NEW', {'1': 'N'})}
        expected_counts = {'removed': 1, 'added': 1, 'ref_rename': 6, 'pin': 1}
        expected_order = [['A1', 'B1'], ['A2', 'B2'], ['A3', 'B3'], ['A4', 'B4'], ['A5', 'B5'], ['A6', 'B6']]
        for limit in (0, 1, 5):
            with self.subTest(limit=limit):
                result = nets.compare(a, b, limit)
                self.assertEqual(result['counts'], expected_counts)
                self.assertEqual(result['sample']['ref_rename'], expected_order[:limit])
                self.assertEqual(result['omitted'], sum(max(0, count-limit) for count in expected_counts.values()))
                if limit == 0:
                    self.assertEqual(result['sample'], {key: [] for key in expected_counts})
                    self.assertNotIn('sample_object_ids', result)
                else:
                    self.assertEqual(result['sample_object_ids'], {'removed': ['old'], 'added': ['new'], 'pin': ['z'],
                                                                   'ref_rename': ['z', 'y', 'x', 'w', 'v', 'u'][:limit]})

    def test_no_ref_rename_preserves_uid_replacement_and_public_lazy_binary(self):
        a, b = {}, {}
        lazy = nets.changes(a, b)
        a['discarded'] = _part('SAME')
        b['newly-added'] = _part('SAME')
        self.assertEqual(list(lazy), [('removed', 'SAME'), ('added', 'SAME')])
        report = nets.compare(a, b)
        self.assertEqual(report['sample_object_ids'], {'removed': ['discarded'], 'added': ['newly-added']})
        self.assertNotIn('ref_rename', report['sample_object_ids'])
        self.assertNotIn('sample_object_ids', nets.compare(a, a))
