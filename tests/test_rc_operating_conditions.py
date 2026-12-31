"""Independent synthetic selector inputs; no captured physical measurements."""
from dataclasses import replace
import unittest
from forgepcb import rc_three_stage_report as three
from forgepcb._rc_reference import rc_measure
from test_rc_stage_report import fixture
from test_rc_three_stage_report import middle

CATEGORIES={'excitation','source_impedance','load','nodes','sampling'}

def stages():return fixture('EARLY_RESTORE'),middle(),fixture('POST_SAVED')
def review(a,b,c):return three.review_rc_three_stages(a[0],b[0],c[0],early=a[1],middle=b[1],post=c[1])

class OperatingConditionTests(unittest.TestCase):
    def test_complete_three_stage_selector_separates_saved_model_and_actual(self):
        out=review(*stages());g=out['operating_conditions']
        self.assertEqual(g['status'],'MISSING_EVIDENCE');self.assertEqual(g['same_project_three_stage_context'],'REFERENCE_ONLY')
        self.assertEqual(out['status'],'UNVERIFIED');self.assertEqual(out['actual_response'],'MISSING_EVIDENCE')
        self.assertFalse(g['transition_observed'] or g['ideal_assumptions_adopted'] or g['engineering_approval'] or g['live_grant'] or g['authorizes_write'] or g['authorizes_dispatch'] or g['authorizes_release'])
        self.assertIsNone(g['nominal_tau_s']);self.assertIsNone(g['nominal_fc_hz'])
        for phase,row in g['stages'].items():
            self.assertEqual(set(row['categories']),CATEGORIES)
            self.assertEqual(row['provenance']['status'],'REFERENCE_ONLY')
            self.assertEqual(len(row['provenance']['windows']),2)
            for window in row['provenance']['windows']:
                self.assertIn('PRE_SCH',window['retained_role_names'])
                self.assertNotIn('AC_CAPTURE',window['retained_role_names'])
                self.assertNotIn('STEP_CAPTURE',window['retained_role_names'])
            self.assertIsNone(row['model_inputs']['source_impedance_ohm']);self.assertIsNone(row['model_inputs']['termination'])
            for item in row['categories'].values():
                self.assertEqual(item['measurement']['status'],'MISSING_EVIDENCE')
                self.assertEqual(item['measurement']['source_kind'],'ACTUAL_MEASUREMENT');self.assertIsNone(item['measurement']['source'])
                self.assertTrue(item['measurement']['required'])
                self.assertEqual(item['model_parameter']['status'],'MISSING_EVIDENCE');self.assertEqual(item['model_parameter']['source_kind'],'MODEL_PARAMETER')
        first=g['stages']['EARLY_RESTORE'];last=g['stages']['POST_SAVED']
        self.assertEqual(first['model_inputs']['declared_nominal_si'],{'resistance_ohm':3300.,'capacitance_f':1e-6})
        self.assertEqual(last['model_inputs']['declared_nominal_si'],{'resistance_ohm':6800.,'capacitance_f':1e-6})
        self.assertEqual(first['model_inputs']['source_kind'],'SAVED_DECLARATION_INPUT_ONLY')
        self.assertEqual(first['categories']['excitation']['saved_declaration']['reason'],'SAVED_DRIVE_NET_LABEL_NOT_STIMULUS')
        self.assertEqual(first['categories']['excitation']['saved_declaration']['value']['saved_net'],'OFFSET')
        self.assertEqual(first['categories']['load']['saved_declaration']['value']['input_role'],'IN2+')
        self.assertEqual(first['categories']['load']['saved_declaration']['reason'],'SAVED_BRANCH_INPUT_ROLE_NOT_IMPEDANCE')
        self.assertEqual(first['categories']['nodes']['saved_declaration']['value']['saved_return_role']['saved_net'],'GND')
        self.assertEqual([t['pin'] for t in first['categories']['nodes']['saved_declaration']['value']['terminals']],['2','2','5'])
        self.assertEqual(first['categories']['source_impedance']['saved_declaration']['status'],'MISSING_EVIDENCE')
        self.assertEqual(first['categories']['sampling']['saved_declaration']['status'],'MISSING_EVIDENCE')
        ids=[w['session'] for row in g['stages'].values() for w in row['provenance']['windows']]
        self.assertEqual(len(set(ids)),6)

    def test_middle_split_never_inherits_adjacent_model_or_saved_nodes(self):
        result=review(*stages())['operating_conditions']['stages']['PHYSICAL_PRE_SPLIT']
        self.assertEqual(result['stage_status'],'REJECTED_BILATERAL_VALUE_SPLIT')
        self.assertEqual(result['saved_declaration']['observed_side_literals']['SCH']['literal'],'6.8kΩ')
        self.assertEqual(result['saved_declaration']['observed_side_literals']['PCB']['literal'],'9.1kΩ')
        self.assertNotIn('declared_nominal_si',result['model_inputs'])
        self.assertEqual(result['model_inputs']['reason'],'BILATERAL_NOMINAL_DISAGREEMENT')
        for category in CATEGORIES:self.assertEqual(result['categories'][category]['saved_declaration']['status'],'MISSING_EVIDENCE')
        self.assertNotIn('midpoint',result['provenance']['context'])

    def test_wrong_same_labels_but_other_project_middle_does_not_get_scope(self):
        a,_,c=stages();out=review(a,middle(seed=209),c);g=out['operating_conditions']
        self.assertEqual(g['same_project_three_stage_context'],'UNVERIFIED')
        mid=g['stages']['PHYSICAL_PRE_SPLIT'];self.assertEqual(mid['provenance']['status'],'UNVERIFIED')
        self.assertNotIn('saved_declaration',mid);self.assertNotIn('declared_nominal_si',mid['model_inputs'])
        self.assertEqual(g['stages']['EARLY_RESTORE']['provenance']['status'],'REFERENCE_ONLY')

    def test_missing_and_wrong_window_provenance_preserves_edge_not_middle(self):
        a,b,c=stages();first,second=b[1].windows
        for evidence in (None,replace(b[1],windows=(first,)),replace(b[1],windows=(first,replace(second,journal=first.journal))),replace(b[1],receipt=a[1].receipt)):
            with self.subTest(evidence=type(evidence).__name__):
                out=review(a,(b[0],evidence),c);g=out['operating_conditions'];mid=g['stages']['PHYSICAL_PRE_SPLIT']
                self.assertEqual(g['same_project_three_stage_context'],'UNVERIFIED');self.assertEqual(mid['provenance']['status'],'UNVERIFIED')
                self.assertNotIn('saved_declaration',mid);self.assertNotIn('declared_nominal_si',mid['model_inputs'])
                self.assertEqual(g['stages']['POST_SAVED']['model_inputs']['declared_nominal_si']['resistance_ohm'],6800.)

    def test_missing_post_does_not_supply_model_for_post_or_claim_shared_context(self):
        a,b,c=stages();out=review(a,b,(c[0],None));g=out['operating_conditions']
        self.assertEqual(g['same_project_three_stage_context'],'UNVERIFIED')
        self.assertEqual(g['stages']['POST_SAVED']['provenance']['status'],'UNVERIFIED')
        self.assertNotIn('declared_nominal_si',g['stages']['POST_SAVED']['model_inputs'])
        self.assertEqual(g['stages']['EARLY_RESTORE']['model_inputs']['declared_nominal_si']['resistance_ohm'],3300.)

    def test_external_claims_and_ideal_model_cannot_promote_measurement(self):
        fake={'status':'REFERENCE_ONLY','actual_response':'MEASURED','declared_nominal_si':{'resistance_ohm':3300.,'capacitance_f':1e-6},'authorizes_release':True}
        out=three.review_rc_three_stages(fake,fake,fake,early=fake,middle=fake,post=fake);g=out['operating_conditions']
        self.assertEqual(g['status'],'MISSING_EVIDENCE');self.assertEqual(g['same_project_three_stage_context'],'UNVERIFIED')
        self.assertTrue(all('declared_nominal_si' not in row['model_inputs'] for row in g['stages'].values()))
        self.assertFalse(g['authorizes_release']);self.assertIsNone(g['nominal_fc_hz'])
        # A model alone may have nominal numbers; it still has no ac/step measurement.
        ideal=rc_measure.measure(rc_measure.IdealRC(3300,1e-6,0,'open'))
        self.assertIsNotNone(ideal.nominal_fc_hz);self.assertEqual(ideal.status,'MISSING_EVIDENCE')
        self.assertEqual(ideal.ac.status,'MISSING_EVIDENCE');self.assertEqual(ideal.step.status,'MISSING_EVIDENCE')
