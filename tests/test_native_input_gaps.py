"""Diagnostics for a rejected native input must not authorize an incomplete workspace."""
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest

from forgepcb.event_inputs import NativeReadback
from forgepcb.transaction_inputs import decode, encode, parse
from forgepcb.transactions import Workspace
from forgepcb.project import canonical
from test_event_inputs import bound, native_root
from test_transaction_workspace import LOGIC, TASK


class RejectedNativeInputTests(unittest.TestCase):
    def setUp(self):
        _, self.root, self.ids = native_root()

    def packet(self, **changes):
        observed = bound(self.root.history, replace(self.root.physical, **changes))
        return parse(canonical(encode(observed)))

    def test_workspace_rejects_unknown_coverage_before_writing(self):
        observed = bound(self.root.history, replace(self.root.physical, stack=None, traces=None))
        with tempfile.TemporaryDirectory() as tmp:
            with closing(sqlite3.connect(Path(tmp) / 'state.db')) as db:
                with self.assertRaisesRegex(ValueError, '^有效输入不完整$') as error:
                    Workspace.create(db, TASK, logical=LOGIC, native=observed)
                self.assertFalse(db.execute('SELECT name FROM sqlite_master').fetchall())
                self.assertEqual(len(list(Path(tmp).iterdir())), 1)
                self.assertEqual(error.exception.input_revision, '1')
                self.assertEqual(error.exception.native_gaps, (
                    dict(kind='stackup', count=1, sample=('stackup',)),
                    dict(kind='trace-coverage', count=1, sample=('trace-coverage',)),
                ))

    def test_unknown_endpoints_do_not_hide_other_kinds_or_expose_raw_originals(self):
        trace = self.root.physical.traces[0]
        traces = tuple(replace(trace, copper_id=f'segment-{n}', terminals=None)
                       for n in reversed(range(9)))
        with self.assertRaisesRegex(ValueError, '有效输入不完整') as error:
            decode(NativeReadback, self.packet(placements=(), traces=traces))
        self.assertEqual(error.exception.native_gaps, (
            dict(kind='copper', count=9, sample=tuple('copper/segment-' + str(i) for i in range(4))),
            dict(kind='placement', count=2, sample=tuple(sorted('placement/' + k for k in self.ids.values()))),
        ))
        self.assertNotIn('capture-1', str(vars(error.exception)))

    def test_workspace_bounds_path_like_and_long_ids_without_losing_gaps(self):
        trace = self.root.physical.traces[0]
        ids = ('/fixture/private/board', r'X:\fixture\board', 'q' * 4096, 'slot-1')
        traces = tuple(replace(trace, copper_id=x, terminals=None) for x in ids)
        observed = bound(self.root.history, replace(self.root.physical, traces=traces))
        with tempfile.TemporaryDirectory() as tmp:
            with closing(sqlite3.connect(Path(tmp) / 'state.db')) as db:
                with self.assertRaisesRegex(ValueError, '^有效输入不完整$') as error:
                    Workspace.create(db, TASK, logical=LOGIC, native=observed)
                self.assertFalse(db.execute('SELECT name FROM sqlite_master').fetchall())
                group, = error.exception.native_gaps
                self.assertEqual((group['kind'], group['count']), ('copper', 4))
                self.assertIn('copper/slot-1', group['sample'])
                self.assertEqual(len(set(group['sample'])), 4)
                self.assertNotIn('fixture', repr(vars(error.exception)))
                self.assertLess(len(repr(vars(error.exception))), 512)
                with self.assertRaises(ValueError) as again:
                    decode(NativeReadback, self.packet(traces=traces[::-1]))
                self.assertEqual(again.exception.native_gaps, (group,))

    def test_rejected_version_is_also_bounded(self):
        from forgepcb.identity_history import History, Revision
        data, root, _ = native_root()
        revision = '/fixture/assembly/' + 'x' * 300
        h = History.bootstrap(Revision(revision, 1, None, data))
        physical = replace(root.physical, identity=h.head, placements=(), traces=None,
                           source=replace(root.physical.source, revision=revision))
        with self.assertRaisesRegex(ValueError, '^有效输入不完整$') as error:
            decode(NativeReadback, parse(canonical(encode(bound(h, physical)))))
        self.assertTrue(error.exception.input_revision.startswith('sha256:'))
        self.assertNotIn('fixture', repr(vars(error.exception)))
        self.assertLessEqual(len(error.exception.input_revision), 72)

    def test_explicit_empty_differs_from_unknown(self):
        self.assertTrue(decode(NativeReadback, self.packet(traces=())).snapshot().complete)
        with self.assertRaisesRegex(ValueError, '有效输入不完整') as error:
            decode(NativeReadback, self.packet(traces=None))
        self.assertEqual(error.exception.native_gaps, (
            dict(kind='trace-coverage', count=1, sample=('trace-coverage',)),
        ))

    def test_rejected_anchor_and_extra_fields_have_no_gap_details(self):
        for field in ('expected_physical_sha256', 'extra'):
            with self.subTest(field=field):
                doc = self.packet(stack=None, traces=None)
                doc[field] = '0' * 64
                with self.assertRaises(ValueError) as error:
                    decode(NativeReadback, doc)
                self.assertNotEqual(str(error.exception), '有效输入不完整')
                self.assertFalse(hasattr(error.exception, 'native_gaps'))
                self.assertFalse(hasattr(error.exception, 'input_revision'))
