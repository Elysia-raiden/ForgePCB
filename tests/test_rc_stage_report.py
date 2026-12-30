"""Synthetic complete owner role sets; no retained field capture in these tests."""

from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
import json
import re
import unittest

from forgepcb import rc_stage_report as r
from test_assembly_window_contract import bind
from test_rc_bracketed_endpoint_portable import synthetic_cut


def raw(x):return json.dumps(x,ensure_ascii=False,separators=(',',':')).encode('utf-8')
def digest(x):return sha256(x).hexdigest()


def fixture(phase,*, side_drift=False, uids=None, seed=208):
    value=3300 if phase=='EARLY_RESTORE' else 6800
    target=Decimal(value),Decimal('1e-6')
    intent_raw=raw(dict(reference_source='synthetic predeclared stage intent',phase=phase,resistance_ohm=value,
                        capacitance_f='0.000001'))
    # Derive the observed fixture from a separate specified test operand. A
    # drift arm never changes the expected selection or signed intent bytes.
    values=('3.3kΩ' if phase=='EARLY_RESTORE' else '6.8kΩ','1uF')
    options={} if uids is None else dict(uids=uids)
    first=synthetic_cut(seed=seed,values=values,**options)
    if side_drift:
        first=synthetic_cut(seed=seed,values=values,**options,enet_value_overrides={
            ('pcb',first['selection'].resistor_uid):'9.1kΩ'})
    base=first['held']; reg=first['registration']; files=first['files']; art=first['artifacts']
    selection=replace(first['selection'],expected_resistance_ohm=target[0],expected_capacitance_f=target[1])
    haves=[]; pins=[]; deliveries=[]; n=1
    for ordinal in ('FIRST','SECOND'):
        sid=f'fixture-{phase}-{ordinal}'
        held,trace=bind(replace(base,session=sid),art)
        pair=replace(reg,session=sid)
        pages={u:re.sub('[^A-Z0-9]+','_',next(d.title for d in reg.inventory.documents if d.uid==u).upper())
               for u in held.page_order}
        def own():
            yield 'PRE_SCH','PRE_SCH'
            yield 'PRE_PCB','PRE_PCB'
            for p in held.page_order:
                yield 'PAGE:'+p,'PAGE_REPLY_'+pages[p]
                yield 'PAGE_SCH:'+p,'SCH_'+pages[p]
            for name,producer in [('PCB_MIDDLE','PCB'),('BOM','BOM'),('PNP','PNP'),('POST_SCH','POST_SCH'),('POST_PCB','POST_PCB')]:
                yield name,producer
        roles={}
        for key,tag in own():
            role=ordinal+'_'+tag
            b=art[key]; roles[key]=role
            deliveries.append(dict(role=role,session=sid,bytes=len(b),sha256=digest(b),metadata_line=n,payload_line=n+1))
            n+=2
        pins.append(r.WindowPin(sid,digest(trace)))
        haves.append(r.WindowEvidence(held,pair,files,art,trace,roles))
    receipt=raw(dict(format='forgepcb.owner-held-two-window-wire-receipt/1',wire=dict(sessions=[p.sid for p in pins],
                      deliveries=deliveries,stream_sha256=digest(raw([phase,'synthetic holder stream'])),
                      observations_sha256=digest(raw([phase,'synthetic held observations'])))))
    plan=r.StagePlan(phase,selection,(r.IntentSource('target','synthetic/independent-intent.json',digest(intent_raw)),),
                    base.saved_snapshot_sha256,digest(receipt),tuple(pins))
    return plan,r.StageEvidence({'target':intent_raw},receipt,tuple(haves))


class StageReportTest(unittest.TestCase):
    def obtain(self,a=None,b=None):
        early=fixture('EARLY_RESTORE') if a is None else a
        post=fixture('POST_SAVED') if b is None else b
        out=r.review_rc_stages(early[0],post[0],early=early[1],post=post[1])
        self.assertEqual(out['actual_response'],'MISSING_EVIDENCE')
        self.assertEqual(out['intermediate'],dict(status='NOT_RECORDED',inferred=False))
        self.assertFalse(out['transition_observed'] or out['live_grant'] or out['engineering_approval']
                         or out['authorizes_write'] or out['authorizes_dispatch'] or out['authorizes_release'])
        return out

    def test_two_valid_complete_stages_with_same_three_ends(self):
        out=self.obtain()
        self.assertEqual((out['status'],out['terminal_identity']),('REFERENCE_ONLY','SAME_RETAINED_ENDPOINTS'),out)
        comp=out['comparison']
        self.assertEqual((comp['early_declared_si']['resistance_ohm'],comp['post_declared_si']['resistance_ohm']),(3300.,6800.))
        self.assertEqual([x['pin'] for x in comp['endpoints']],['2','2','5'])
        for stage in out['stages'].values():
            self.assertEqual(len(stage['windows']),2)
            self.assertTrue(all(x['original_roles']['POST_SCH']['role'].endswith('_POST_SCH') for x in stage['windows']))

    def test_missing_stage_or_window_cannot_reuse_the_other(self):
        a,b=fixture('EARLY_RESTORE'),fixture('POST_SAVED')
        for absent in (None,replace(b[1],windows=b[1].windows[:1])):
            with self.subTest(have_partial=absent is not None):
                out=self.obtain(a,(b[0],absent))
                self.assertNotIn('comparison',out)
                self.assertEqual(out['stages']['EARLY_RESTORE']['status'],'REFERENCE_ONLY')
                self.assertEqual(out['stages']['POST_SAVED']['status'],'UNVERIFIED')

    def test_single_side_value_drift_rejected_after_valid_owner_roles(self):
        out=self.obtain(b=fixture('POST_SAVED',side_drift=True))
        self.assertEqual(out['reason'],'STAGE_EVIDENCE_INCOMPLETE')
        self.assertNotIn('comparison',out)
        post=out['stages']['POST_SAVED']
        self.assertNotIn('endpoints',post)
        for win in post['windows']:
            self.assertIn('original_roles',win)
            self.assertEqual(win['reason'],'BRANCH_LITERAL_OR_REFERENCE_TERMINAL_DIFFERS')

    def test_equal_bytes_do_not_allow_post_role_as_pre_or_borrow_other_window(self):
        p,e=fixture('POST_SAVED')
        a,b=e.windows
        self.assertEqual(a.artifacts['POST_SCH'],a.artifacts['PRE_SCH'])
        own=a.owner_role_by_artifact
        same_window_swap=dict(own,PRE_SCH=own['POST_SCH'],POST_SCH=own['PRE_SCH'])
        other_window=dict(own,PRE_SCH=b.owner_role_by_artifact['PRE_SCH'])
        for mapping in (same_window_swap,other_window):
            with self.subTest(wrong=mapping['PRE_SCH']):
                alt=replace(a,owner_role_by_artifact=mapping)
                out=self.obtain(b=(p,replace(e,windows=(alt,b))))
                self.assertEqual(out['stages']['POST_SAVED']['windows'][0]['reason'],'OWNER_ROLE_OR_SESSION_MISMATCH')
                self.assertNotIn('comparison',out)

    def test_changed_independent_intent_cannot_be_recovered_from_observed_nominal(self):
        p,e=fixture('POST_SAVED')
        altered=replace(e,intent_originals={'target':b'{"resistance_ohm":6800}'})
        out=self.obtain(b=(p,altered))
        self.assertEqual(out['stages']['POST_SAVED']['reason'],'INDEPENDENT_INTENT_SOURCE_MISMATCH')
        self.assertNotIn('comparison',out)

    def test_old_stage_expectation_cannot_be_used_on_post(self):
        p,e=fixture('POST_SAVED')
        plan=replace(p,selection=replace(p.selection,expected_resistance_ohm=Decimal('3300')))
        out=self.obtain(b=(plan,e))
        self.assertNotIn('comparison',out)
        self.assertEqual([w['reason'] for w in out['stages']['POST_SAVED']['windows']],
                         ['UNEXPECTED_COMPONENT_QUANTITY']*2)

    def test_individually_admitted_replacement_endpoint_is_not_same_by_coordinate(self):
        out=self.obtain(b=fixture('POST_SAVED',uids=('other-r','other-c','other-u')))
        self.assertEqual([d['status'] for d in out['stages'].values()],['REFERENCE_ONLY','REFERENCE_ONLY'])
        self.assertEqual((out['reason'],out['terminal_identity']),
                         ('STAGE_ENDPOINT_IDENTITY_DIFFERS','DIFFERENT_RETAINED_ENDPOINTS'))
        self.assertNotIn('comparison',out)

    def test_same_holder_and_snapshot_not_two_stage_evidence(self):
        p,e=fixture('EARLY_RESTORE')
        out=self.obtain(a=(p,e),b=(replace(p,stage='POST_SAVED'),e))
        self.assertEqual([d['status'] for d in out['stages'].values()],['REFERENCE_ONLY','REFERENCE_ONLY'])
        self.assertEqual(out['reason'],'INDEPENDENT_STAGE_EVIDENCE_REUSED')
        self.assertNotIn('comparison',out)
