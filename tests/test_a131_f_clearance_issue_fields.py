"""Preserve only the selected source-backed fields of the saved clearance issue."""
from decimal import Decimal
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import native_files
import test_a28_saved_residual_cli as public

ACL = 'saved-clearance'
DOMAINS = (ACL, 'board-frame', 'clearance-inputs', 'rectangular-copper', 'saved-copper-path', 'saved-residual')
FRAME = 'BOARD_OUTLINE_DIMENSIONS_MISMATCH'
VIA = 'THROUGH_VIA_DIMENSION'
EDGE = 'COPPER_BOARD_EDGE'
PAIR = 'COPPER_PAIR_SPACING'
FIELDS = {'observed_size_mil', 'expected_size_mil', 'dimension', 'edge', 'native_layers'}


def original(c):
    return native_files.inspect_retained(c.current.files, identity_path=c.pin, evidence_path=c.scope,
        board_outline_path=c.outline, clearance_rules_path=c.rules, saved_clearance=True)


class A131FClearanceIssueFieldTests(TestCase):
    def test_current_source_field_reaches_real_cli_without_changing_priority(self):
        arms = [
            ('frame-width', (597, 450), {}, FRAME, (597, 450)),
            ('frame-height', (600, 449), {}, FRAME, (600, 449)),
            ('frame-both', (599, 451), {}, FRAME, (599, 451)),
            ('clean', (600, 450), {}, None, ()),
            ('via-both', (600, 450), {'diameter':25, 'drill':13}, VIA, ('diameter', 'drill')),
            ('via-diameter', (600, 450), {'diameter':25}, VIA, ('diameter',)),
            ('via-drill', (600, 450), {'drill':13}, VIA, ('drill',)),
            ('board-edge', (600, 450), {'edge':250}, EDGE, ('left', 'right', 'left', 'right')),
            ('copper-pair', (600, 450), {'clearance':200}, PAIR, ([2], [2], [2], [1])),
        ]
        for label, size, thresholds, reason, expected in arms:
            c = public.A28SavedResidualCliTests()
            c.setUp()
            try:
                c.setup_cuts()
                initial = {'edge':250, 'clearance':200, 'diameter':24, 'drill':12} if reason == FRAME else {'edge':1, 'clearance':1, 'diameter':24, 'drill':12}
                c.write(c.outline, dict(unit='mil', width=size[0], height=size[1]))
                rules = json.loads(c.rules.read_bytes())
                c.write(c.rules, rules | initial | thresholds)
                scoped = json.loads(c.scope.read_bytes())
                for role, path in (('board_outline', c.outline), ('clearance_rules', c.rules)):
                    scoped[role]['sha256'] = sha256(path.read_bytes()).hexdigest()
                c.write(c.scope, scoped)
                raw = original(c).consumers['saved_clearance']
                raw_rows = [r for r in raw['issues'] if r.get('code') == reason]
                for need in ((ACL,), DOMAINS, DOMAINS[::-1]):
                    with self.subTest(label=label, domains=need):
                        ec, result, lanes = c.cold(need)
                        lane = lanes[ACL]
                        self.assertEqual((ec, lane['state']), (int(reason is not None), 'MISMATCH' if reason else 'MATCH'))
                        if reason != FRAME:
                            self.assertTrue(lane['clearance_check']['evaluated'])
                        if reason is None:
                            self.assertTrue(all(v['state']=='MATCH' for v in lanes.values()))
                            self.assertFalse(lane['issues'])
                            continue
                        if len(need) > 1:
                            state = ('MISMATCH','MISMATCH','MISMATCH','UNVERIFIED','MATCH','MATCH') if reason == FRAME else ('MISMATCH','MATCH','MATCH','MATCH','MATCH','MATCH')
                            self.assertEqual({k:lanes[k]['state'] for k in DOMAINS}, dict(zip(DOMAINS,state)))
                            self.assertEqual(result['strict']['summary']['first']['domain'], 'board-frame' if reason == FRAME else ACL)
                        rows = [r for r in lane['issues'] if r['reason'] == reason]
                        self.assertEqual(len(rows), 1 if reason == FRAME else len(expected))
                        for row, source in zip(rows, raw_rows):
                            self.assertEqual(row['line'], source['location']['line'])
                            present = {'observed_size_mil','expected_size_mil'} if reason == FRAME else {{VIA:'dimension',EDGE:'edge',PAIR:'native_layers'}[reason]}
                            self.assertEqual(FIELDS & row.keys(), present)
                            self.assertEqual({k:row[k] for k in present}, {k:json.loads(json.dumps(source[k])) for k in present})
                        if reason == FRAME:
                            row, = rows
                            self.assertEqual((row['line'],row['source_domain'], lane['rule_evidence']['state'],lane['clearance_check']['evaluated']), (8,'board-frame','BOUND',False))
                            self.assertEqual(tuple(map(Decimal,row['observed_size_mil'])), (600,450))
                            self.assertEqual(tuple(map(Decimal,row['expected_size_mil'])), expected)
                        else:
                            field = {VIA:'dimension',EDGE:'edge',PAIR:'native_layers'}[reason]
                            self.assertEqual(tuple(r[field] for r in rows), expected)
                            if reason == VIA:
                                for row in rows:
                                    value = row['dimension']
                                    self.assertEqual((row['line'],Decimal(row['measured_mil']),Decimal(row['required_mil']),row['comparison']),
                                        (11, 24 if value=='diameter' else 12, thresholds[value], 'EXACT_VALUE'))
                            if reason == EDGE:
                                self.assertEqual(tuple(r['line'] for r in rows), (9,10,31,38))
            finally:
                c.doCleanups()
