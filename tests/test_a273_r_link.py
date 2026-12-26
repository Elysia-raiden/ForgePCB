"""A273-R: literal PCB same-UID conflicting reference must not hide other facts."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from forgepcb.native_file_endpoints import PinnedNetlist, IndependentNetlists, inspect, compare_saved_pcb_nets
from test_a22_native_file_endpoints import NativeFileEndpointsTests

UID='gge-稳定-3'; REF='β-417'; BASE={'01':'$3','1':'$3'}
class LinkTests(TestCase):
    def setUp(self):
        f=NativeFileEndpointsTests();f.setUp();self.addCleanup(f.doCleanups)
        self.s,self.fp=f.capture();self.pin=f.inventory();self.intent=f.assembly_intent(self.fp)
    def side(self,role,ref,pins,uid=UID,shared=False):
        key='sch/~8' if role=='SCHEMATIC' else 'pcb/~71'
        name='retained-sch' if role=='SCHEMATIC' or shared else 'retained-pcb'
        loc='retained-sch.json' if role=='SCHEMATIC' else 'retained-pcb.json'
        raw=json.dumps({'version':'2.0.0','projectId':'测试::工程','components':{key:{'props':{'Unique ID':uid,'Designator':ref,'Footprint':'PKG-8'},'pinInfoMap':{n:{'number':n,'net':v} for n,v in pins.items()}}}},ensure_ascii=False).encode()
        return PinnedNetlist(role,name,loc,raw,sha256(raw).hexdigest(),'r1',self.fp)
    def run_case(self,sref,sp,pref,pp,want,*,puid=UID,shared=False):
        a=self.side('SCHEMATIC',sref,sp);b=self.side('PCB',pref,pp,puid,shared)
        result=inspect(self.s,pin_inventory=self.pin,netlists=IndependentNetlists(a,b),assembly_intent=self.intent)
        direct=compare_saved_pcb_nets(self.s,b)
        self.assertEqual(result['native_endpoints']['state'],'READ')
        if shared:
            self.assertEqual(result['dual_netlist'],{'state':'UNVERIFIED','reason':'netlist_sources_not_distinct'})
            return
        link=result['dual_netlist']['native_link']
        observed=[(x['role'],x['reason'],x.get('number')) for x in link['issues']]
        self.assertEqual(observed,want)
        self.assertEqual(link['state'],'MISMATCH' if want else 'MATCH')
        for x in link['issues']:
            if x['reason']=='designator_mismatch':
                role=x['role'];key='pcb~1~071' if role=='PCB' else 'sch~1~08'
                self.assertEqual(x['comparison']['input']['location'],'/components/'+key+'/props/Designator')
                self.assertEqual(x['comparison']['saved']['location'],'图 .epcb2:13' if role=='PCB' else '页 added.esch2:5')
            if x['reason']=='pcb_pad_net_mismatch':
                n=x['number'];self.assertEqual(x['locator'],'图 .epcb2:15' if n=='01' else '图 .epcb2:16')
                self.assertEqual(x['comparison']['input']['location'],'/components/pcb~1~071/pinInfoMap/'+n+'/net')
                self.assertEqual(x['comparison']['input']['raw'],{'pin':n,'net':pp[n]})
                self.assertEqual(x['comparison']['saved']['raw'],{'pin':n,'net':'$3'})
                self.assertTrue(any(y.get('pin')==n and y['reason']=='pcb_pad_net_mismatch' for y in direct['issues']))
            if x['reason']=='pin_inventory_mismatch':
                self.assertEqual(x['comparison']['input']['raw']['only_pins'],tuple(sorted(set(pp)-set(BASE))))
                self.assertEqual(x['comparison']['saved']['raw']['only_pins'],tuple(sorted(set(BASE)-set(pp))))
        if any(x[1]=='designator_mismatch' for x in want):
            self.assertEqual(result['assembly']['intent']['reason'],'assembly_intent_requires_current_independent_netlist_identities')
    def test_wrong_ref_and_common_net_conflicts(self):
        D=('PCB','designator_mismatch',None);N=lambda n:('PCB','pcb_pad_net_mismatch',n)
        for label,pp,w in [('01',{'01':'ERR','1':'$3'},[D,N('01')]),('1',{'01':'$3','1':'ERR'},[D,N('1')]),('both',{'01':'ERR','1':'ERR2'},[D,N('01'),N('1')])]:
            with self.subTest(label=label):self.run_case(REF,BASE,'R9',pp,w)
    def test_wrong_ref_missing_literal_roster(self):
        D=('PCB','designator_mismatch',None);R=('PCB','pin_inventory_mismatch',None);N=lambda n:('PCB','pcb_pad_net_mismatch',n)
        for label,pp,w in [('missing1',{'01':'ERR'},[D,R,N('01')]),('missing01',{'1':'ERR'},[D,R,N('1')])]:
            with self.subTest(label=label):self.run_case(REF,BASE,'R9',pp,w)
    def test_wrong_ref_extra_or_roster_only(self):
        D=('PCB','designator_mismatch',None);R=('PCB','pin_inventory_mismatch',None);N=('PCB','pcb_pad_net_mismatch','01')
        for label,pp,w in [('extra-net',{'01':'ERR','1':'$3','3':'X'},[D,R,N]),('missing-only',{'01':'$3'},[D,R]),('extra-only',{'01':'$3','1':'$3','3':'X'},[D,R])]:
            with self.subTest(label=label):self.run_case(REF,BASE,'R9',pp,w)
    def test_synchronized_wrong_tables_still_expose_board(self):
        S=('SCHEMATIC','designator_mismatch',None);D=('PCB','designator_mismatch',None);R=('PCB','pin_inventory_mismatch',None);N=('PCB','pcb_pad_net_mismatch','01')
        for label,pins,w in [('same-net',{'01':'ERR','1':'$3'},[S,D,N]),('same-roster',{'01':'ERR'},[S,D,R,N])]:
            with self.subTest(label=label):self.run_case('R9',pins,'R9',pins,w)
    def test_original_ref_net_and_restore_controls(self):
        self.run_case(REF,BASE,REF,BASE,[])
        self.run_case(REF,BASE,'R9',BASE,[('PCB','designator_mismatch',None)])
        self.run_case(REF,BASE,REF,{'01':'ERR','1':'$3'},[('PCB','pcb_pad_net_mismatch','01')])
        self.run_case(REF,BASE,REF,{'01':'ERR'},[('PCB','pin_inventory_mismatch',None),('PCB','pcb_pad_net_mismatch','01')])
        self.run_case(REF,BASE,REF,BASE,[])
    def test_schematic_uid_and_source_refusals_preserved(self):
        self.run_case('R9',{'01':'ERR'},REF,BASE,[('SCHEMATIC','designator_mismatch',None)])
        self.run_case(REF,BASE,REF,{'01':'ERR','1':'$3'},[('PCB','uid_not_in_native_endpoints',None),('PCB','missing_uid',None)],puid='different-stable-uid')
        self.run_case(REF,BASE,'R9',{'01':'ERR','1':'$3'},[],shared=True)
