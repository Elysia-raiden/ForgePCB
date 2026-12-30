"""No retained design bytes are used in these split-stage controls."""

from dataclasses import replace
from decimal import Decimal
import unittest

from forgepcb import assembly_cut as cut, rc_three_stage_report as three
from test_assembly_window_contract import bind
from test_rc_stage_report import fixture,raw,digest


def middle(drift=True,*,uid_alias=False,seed=208):
    uids=('different-middle-r','fixture-capacitor','fixture-input') if uid_alias else None
    plan,evidence=fixture('synthetic-mid-owner',side_drift=drift,uids=uids,seed=seed)
    known=raw({'intent':'synthetic planned distinct observations','SCH_ohm':6800,'PCB_ohm':9100})
    origin=three.edges.IntentSource('middle_bilateral','synthetic/mid-intent.json',digest(known))
    # This is a distinct synthetic saved cut, not just a second name for
    # the identical boundary snapshot with changed ENET export bytes.
    changed=[];pins=[]
    for w in evidence.windows:
        files=w.files|{'notes.md':b'Independently retained synthetic physical PRE.'}
        stamps=tuple(cut.Stamp(n,len(x),digest(x)) for n,x in sorted(files.items()))
        snapshot=digest(raw([(s.name,s.size,s.sha256) for s in stamps]))
        h,j=bind(replace(w.held,saved_members=stamps,saved_snapshot_sha256=snapshot),w.artifacts)
        changed.append(replace(w,held=h,files=files,journal=j))
        pins.append(three.edges.WindowPin(h.session,digest(j)))
    plan=replace(plan,stage='PHYSICAL_PRE_SPLIT',intents=(origin,),
                 saved_snapshot_sha256=snapshot,windows=tuple(pins),
                 selection=replace(plan.selection,expected_resistance_ohm=Decimal('9100')))
    return three.SplitPlan(plan,Decimal('6800')),replace(evidence,windows=tuple(changed),
                                                         intent_originals={'middle_bilateral':known})


class SplitReportTests(unittest.TestCase):
    def run_view(self,mid,*, missing=False):
        a,e=fixture('EARLY_RESTORE')
        c,g=fixture('POST_SAVED')
        out=three.review_rc_three_stages(a,mid[0],c,early=e,middle=None if missing else mid[1],post=g)
        self.assertEqual(out['status'],'UNVERIFIED')
        self.assertEqual(out['actual_response'],'MISSING_EVIDENCE')
        self.assertEqual(out['edge_terminal_identity'],'SAME_RETAINED_ENDPOINTS')
        self.assertIn('edge_comparison',out)
        self.assertFalse(out['transition_observed'] or out['live_grant'] or out['engineering_approval'])
        b=out['stages']['PHYSICAL_PRE_SPLIT']
        self.assertFalse({'endpoints','declared_nominal_si','saved_reference_legs','actual_calculation'}&b.keys())
        return b

    def test_both_sided_proof_shows_split_with_no_middle_nominal(self):
        view=self.run_view(middle())
        self.assertEqual(view['status'],'REJECTED_BILATERAL_VALUE_SPLIT')
        self.assertEqual({k:v['literal'] for k,v in view['observed_side_literals'].items()},{'SCH':'6.8kΩ','PCB':'9.1kΩ'})
        self.assertEqual(len(view['windows']),2)
        for win in view['windows']:
            self.assertEqual(win['strict_single_window'],'REFERENCE_ONLY')
            self.assertEqual(win['both_target_rejections'],{'9100':'BRANCH_LITERAL_OR_REFERENCE_TERMINAL_DIFFERS',
                                                          '6800':'BRANCH_LITERAL_OR_REFERENCE_TERMINAL_DIFFERS'})

    def test_missing_middle_window_does_not_publish_half_a_split(self):
        plan,proof=middle()
        for e in (None,replace(proof,windows=proof.windows[:1])):
            view=self.run_view((plan,e),missing=e is None)
            self.assertEqual(view['status'],'UNVERIFIED')
            self.assertNotIn('observed_side_literals',view)
            self.assertIn(view['reason'],('MISSING_MIDDLE_STAGE_EVIDENCE','MISSING_MIDDLE_WINDOW'))

    def test_marker_agreement_on_both_sides_is_not_a_rejected_split_stage(self):
        view=self.run_view(middle(drift=False))
        self.assertEqual(view['reason'],'MIDDLE_WINDOW_EVIDENCE_INCOMPLETE')
        self.assertEqual([win['reason'] for win in view['windows']],['MIDDLE_SIDE_LITERAL_PLAN_MISMATCH']*2)
        self.assertNotIn('observed_side_literals',view)

    def test_middle_second_window_must_retain_its_own_journal(self):
        p,e=middle()
        a,b=e.windows
        view=self.run_view((p,replace(e,windows=(a,replace(b,journal=a.journal)))))
        self.assertEqual(view['status'],'UNVERIFIED')
        self.assertNotIn('observed_side_literals',view)
        self.assertFalse(any('observed_side_literals' in item for item in view['windows']))

    def test_interchanging_independent_side_intents_cannot_reclassify_split(self):
        p,e=middle()
        altered=replace(p,expected_schematic_ohm=Decimal('9100'),
                        held_plan=replace(p.held_plan,selection=replace(p.held_plan.selection,expected_resistance_ohm=Decimal('6800'))))
        view=self.run_view((altered,e))
        self.assertEqual(view['reason'],'MIDDLE_WINDOW_EVIDENCE_INCOMPLETE')
        self.assertEqual([win['reason'] for win in view['windows']],['MIDDLE_SIDE_LITERAL_PLAN_MISMATCH']*2)
        self.assertNotIn('observed_side_literals',view)

    def test_same_label_and_geometry_midpoint_cannot_replace_one_selected_uid(self):
        view=self.run_view(middle(uid_alias=True))
        self.assertEqual(view['reason'],'MIDDLE_TARGET_SELECTION_DIFFERS')
        self.assertNotIn('observed_side_literals',view)

    def test_same_uids_in_another_project_are_not_linked_to_the_edge_comparison(self):
        view=self.run_view(middle(seed=209))
        self.assertEqual(view['reason'],'MIDDLE_WINDOW_EVIDENCE_INCOMPLETE')
        self.assertEqual([w['reason'] for w in view['windows']],['MIDDLE_WINDOW_CONTEXT_MISMATCH']*2)
        self.assertNotIn('observed_side_literals',view)
