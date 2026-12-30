"""Portable public-entry tests for exact native value differences."""
from hashlib import sha256
import json
import unittest

from test_targeted_persistence import Synthetic
from forgepcb.targeted_persistence import _identity, core


def mutate(fixture, role, literal):
    if literal is None:
        return
    raw=fixture.raw[role]
    needle=b'"props":{'
    if raw.count(needle)!=1:
        raise ValueError('synthetic props shape changed')
    updated=raw.replace(needle,needle+b'"NativeExtra":'+literal.encode('ascii')+b',',1)
    marker=fixture.by('EXPORT_'+role)
    fields={'bytes':len(updated),'sha256':sha256(updated).hexdigest()}
    marker['payload'].update(size=fields['bytes'],sha256=fields['sha256'])
    fixture.transfer[role]=fields|{'event_id':marker['event_id']}
    fixture.raw[role]=updated


def case(before=None, post=None, *, cold=...):
    s=Synthetic()
    mutate(s,'PRE_PCB',before)
    mutate(s,'POST_PCB',post)
    mutate(s,'REOPEN_PCB',post if cold is ... else cold)
    return s,s.run()


class NativePrecision(unittest.TestCase):
    def require_additional_rejection(self,before,after,path):
        fixture,observed=case(before,after)
        self.assertEqual(observed['status'],'PASS','literal comparison is not a persistence-side failure')
        self.assertTrue(observed['no_product_or_hardware_release'])
        self.assertEqual(observed['strict_single_value']['status'],'REJECT')
        self.assertEqual(observed['strict_single_value']['reason'],'NOT_STRICT_SINGLE_VALUE')
        changed=observed['strict_single_value']['changes']['pcb']
        self.assertEqual([d['path'] for d in changed],[path,'/components/u1/props/Value'])
        self.assertEqual(observed['strict_single_value']['changes']['sch'],[])
        self.assertEqual(len(fixture.callbacks),1)
        return changed[0]

    def test_list_bool_integer_float_and_nested_mapping_are_not_python_equal(self):
        for before,after,tail in [('[true]','[1]','/0'),('[1.0]','[1]','/0'),
                                  ('[{"mode":true}]','[{"mode":1}]','/0/mode')]:
            with self.subTest(before=before,after=after):
                self.require_additional_rejection(before,after,'/components/u1/props/NativeExtra'+tail)

    def test_list_order_and_length_are_preserved(self):
        for before,after,paths in [('["a","b"]','["b","a"]', ['NativeExtra/0','NativeExtra/1','Value']),
                                   ('[1]','[1,2]', ['NativeExtra','Value'])]:
            with self.subTest(before=before,after=after):
                _,r=case(before,after)
                self.assertEqual((r['status'],r['strict_single_value']['status']),('PASS','REJECT'))
                self.assertEqual([x['path'] for x in r['strict_single_value']['changes']['pcb']],
                                 ['/components/u1/props/'+x for x in paths])

    def test_finite_tokens_with_same_float_are_still_differentiated(self):
        for before,after,tail in [('1.00000000000000001','1.00000000000000002',''),
                                  ('[9007199254740992.0]','[9007199254740993.0]','/0'),
                                  ('[1e-999]','[2e-999]','/0'),('1.0','1e0','')]:
            with self.subTest(before=before,after=after):
                d=self.require_additional_rejection(before,after,'/components/u1/props/NativeExtra'+tail)
                a,b=before.strip('[]'),after.strip('[]')
                self.assertEqual(float(a),float(b))
                wire = json.loads(json.dumps(d,allow_nan=False))
                self.assertEqual((wire['before_literal'],wire['after_literal']),(a,b))

    def test_identical_finite_float_token_and_list_do_not_create_false_change(self):
        for v in ('1.00000000000000001','[1e-999,1.0,{"x":true}]'):
            with self.subTest(literal=v):
                _,r=case(v,v)
                self.assertEqual((r['status'],r['strict_single_value']['status']),('PASS','PASS'))

    def test_invalid_pre_numbers_do_not_reach_prechecker_or_archive(self):
        for bad in ('NaN','Infinity','-Infinity','1e999','-1e999','[NaN]','[1e999]'):
            with self.subTest(literal=bad):
                s,r=case(bad,bad)
                self.assertEqual(r['stages']['before'],{'status':'REJECT','reason':'INVALID_NATIVE_JSON'})
                self.assertEqual(r['strict_single_value']['status'],'HOLD')
                self.assertEqual(s.callbacks,[])
                self.assertEqual(s.requests,[('native','PRE_SCH'),('native','PRE_PCB')])
                json.dumps(r,allow_nan=False)

    def test_valid_pre_invalid_post_reads_do_not_fall_back_to_cold(self):
        for bad in ('NaN','Infinity','-Infinity','1e999','-1e999','[NaN]','[1e999]','1e','+1','01'):
            with self.subTest(literal=bad):
                s,r=case(None,bad)
                self.assertEqual(r['stages']['reopen'],{'status':'REJECT','reason':'INVALID_NATIVE_JSON'})
                self.assertEqual(r['strict_single_value']['status'],'HOLD')
                self.assertEqual([r['stages'][k]['status'] for k in ('before','written','first_close')],['PASS']*3)
                self.assertEqual([name for kind,name in s.requests if kind=='native'],['PRE_SCH','PRE_PCB','POST_PCB','POST_SCH'])
                json.dumps(r,allow_nan=False)

    def test_bad_cold_export_holds_persistence_without_laundering_valid_bounded_post(self):
        _,r=case(cold='[NaN]')
        self.assertEqual(r['stages']['reopen'],{'status':'REJECT','reason':'INVALID_NATIVE_JSON'})
        self.assertEqual(r['strict_single_value']['status'],'PASS')
        self.assertTrue(r['strict_single_value']['not_a_persistence_verdict'])
        self.assertNotIn('application_cold_reopen',r['facts'])
        json.dumps(r,allow_nan=False)

    def test_two_decoders_retain_distinct_failure_shapes_on_bad_json(self):
        for token in (b'NaN',b'Infinity',b'-Infinity',b'1e999'):
            with self.subTest(token=token):
                with self.assertRaisesRegex(_identity.Refused,'INVALID_NATIVE_JSON'):
                    _identity.native_fields(token)
                with self.assertRaisesRegex(core.Gap,'NATIVE_INVALID_JSON'):
                    core.strict_json(token)
        d=b'{"already":1,"already":2}'
        with self.assertRaisesRegex(_identity.Refused,'DUPLICATE_NATIVE_KEY'):
            _identity.native_fields(d)
        with self.assertRaisesRegex(core.Gap,'NATIVE_DUPLICATE_KEY'):
            core.strict_json(d)
