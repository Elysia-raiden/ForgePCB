"""Regression of the actual Workspace frontier inventory's final read boundary.

Only fresh software fixtures. No external issuer, solver, or engineering grant.
"""
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import circuit_frontier_audit as audit, circuit_frontier_review as review
from forgepcb.configuration_verification import PLAN_REFERENCE, dispatch_inputs
from forgepcb.project import canonical
from forgepcb.transactions import Workspace
import test_workspace_case_frontier_audit as prior


def fingerprint(data):
    return sha256(data).hexdigest()


class FrontierReviewReadWindowTests(TestCase):
    def exercise(self, arm):
        fixture, historical, current, _, bundle = prior.WorkspaceCaseFrontierTests.make(self)
        payload = canonical(bundle).encode()
        grant = audit.Authority(current['origin'], current['pin'], fingerprint(payload))
        archive = audit.Evidence(grant, payload)
        old_plan = dispatch_inputs(current)[0]
        self.assertEqual(old_plan['status'], 'PLANNED')
        sources = current['task'].sources
        removed = [(source, text) for source, text in sources if source.reference == PLAN_REFERENCE]
        self.assertEqual(len(removed), 1)
        source, old_text = removed[0]
        self.assertEqual(source.sha256, fingerprint(old_text.encode()))
        self.assertEqual([cut['generation'] for cut in bundle['cuts']], [3, 4, 5])
        self.assertEqual(bundle['cuts'][0]['workspace_pin'], historical['pin'])
        self.assertEqual(bundle['cuts'][-1]['workspace_pin'], current['pin'])
        self.assertNotEqual(historical['pin'], current['pin'])
        note = fixture.db.parent.parent / 'p90-unrelated-note.md'
        old_note = b'unbound test explanation, before\n'
        new_note = b'unbound test explanation, after\n'
        note.write_bytes(old_note)
        self.assertFalse(any(str(note) in ref.reference or note.name in ref.reference for ref, _ in sources))
        before = fixture.db.read_bytes()
        writer = []
        temporal = []
        actual_compare = review.compare
        intermediate = []
        with closing(sqlite3.connect(fixture.db.resolve().as_uri() + '?mode=ro', uri=True)) as connection:
            workspace = Workspace(connection, current['origin'])
            actual_recover = workspace.recover

            def recover(*, expected):
                temporal.append({'stage': 'recover', 'expected': expected,
                                 'db_sha256': fingerprint(fixture.db.read_bytes())})
                return actual_recover(expected=expected)

            def during(frames, doc, log):
                self.assertEqual(doc, bundle)
                self.assertEqual(frames[-1]['workspace_pin'], current['pin'])
                value = actual_compare(frames, doc, log)
                self.assertEqual(value['state'], 'VERIFIED', value)
                self.assertEqual(value['cut']['workspace_pin'], current['pin'])
                self.assertEqual([r['generation'] for r in value['not_compared']], [3, 4])
                self.assertEqual(fixture.db.read_bytes(), before)
                intermediate.append(value)
                temporal.append({'stage': 'actual_compare_done', 'pin': value['cut']['workspace_pin'],
                                 'db_sha256': fingerprint(before)})
                if arm == 'withdraw_effective_plan':
                    new_task = replace(current['task'], generation=current['task'].generation + 1,
                                       sources=tuple(row for row in sources if row[0].reference != PLAN_REFERENCE))
                    # Independent fixture-owned writer; the audit connection is genuinely read-only.
                    with closing(sqlite3.connect(fixture.db)) as actor:
                        w = Workspace(actor, current['origin'])
                        action = w.replace_task(new_task, expected=current['pin'])
                        after = w.recover()
                    self.assertEqual(action, {'state': 'REBOUND'})
                    self.assertNotEqual(after['pin'], current['pin'])
                    self.assertEqual(after['task'].generation, 6)
                    self.assertFalse(any(ref.reference == PLAN_REFERENCE for ref, _ in after['task'].sources))
                    self.assertNotEqual(dispatch_inputs(after)[0]['status'], 'PLANNED')
                    self.assertEqual(after['evidence'][:-1], current['evidence'])
                    self.assertEqual(after['event_log'], current['event_log'])
                    self.assertEqual(after['checkpoint'], current['checkpoint'])
                    writer.append({'action': action, 'pin': after['pin'], 'new_generation': after['task'].generation,
                                   'plan_after': dispatch_inputs(after)[0], 'preserved_old_evidence': True,
                                   'preserved_original_event_log': True})
                    temporal.append({'stage': 'fixture_writer_rebound', 'db_sha256': fingerprint(fixture.db.read_bytes())})
                elif arm == 'unbound_explanation':
                    note.write_bytes(new_note)
                    temporal.append({'stage': 'unbound_note_changed', 'note_sha256': fingerprint(new_note),
                                     'db_sha256': fingerprint(fixture.db.read_bytes())})
                else:
                    self.assertEqual(arm, 'static_normal')
                return value

            # Wrap real functions solely to deterministically interleave the fixture writer.
            with patch.object(workspace, 'recover', side_effect=recover), patch.object(review, 'compare', side_effect=during):
                result = audit.audit_workspace(workspace, expected_pin=current['pin'], evidence=archive)
        after_bytes = fixture.db.read_bytes()
        self.assertEqual(len(intermediate), 1)
        self.assertEqual(temporal[0]['stage'], 'recover')
        self.assertEqual(temporal[-1]['stage'], 'recover')
        self.assertEqual([x['expected'] for x in temporal if x['stage']=='recover'], [current['pin'], current['pin']])
        self.assertEqual(temporal[-1]['db_sha256'], fingerprint(after_bytes))
        self.assertEqual((result['verdict'], result['authorizes_dispatch'], result['authorizes_release']), ('UNKNOWN', False, False))
        self.assertEqual(archive.payload, payload)
        self.assertEqual(archive.authority, grant)
        if arm == 'withdraw_effective_plan':
            self.assertNotEqual(before, after_bytes)
            self.assertEqual(len(writer), 1)
            self.assertEqual((result['status'], result['reason'], result['review_inventory']['state']), ('HOLD','workspace_cut_moved','HOLD'))
            self.assertEqual((result['cuts'], result['frontier'], result['verified_through']), ([], None, None))
            inventory = result['review_inventory']
            self.assertEqual((inventory['cut'], inventory['full'], inventory['incremental'], inventory['not_compared']), (None, [], [], []))
            self.assertEqual(note.read_bytes(), old_note)
        else:
            self.assertEqual(before, after_bytes)
            self.assertEqual(writer, [])
            self.assertEqual((result['status'], result['reason']), ('VERIFIED_HISTORY', None))
            self.assertEqual(result['review_inventory'], intermediate[0])
            self.assertEqual(result['frontier']['workspace_pin'], current['pin'])
            self.assertEqual(note.read_bytes(), new_note if arm == 'unbound_explanation' else old_note)

    def test_static_normal(self):
        self.exercise('static_normal')

    def test_withdraw_effective_plan_after_real_comparison(self):
        self.exercise('withdraw_effective_plan')

    def test_only_unrelated_explanation_changes(self):
        self.exercise('unbound_explanation')
