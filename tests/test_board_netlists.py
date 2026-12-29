"""Synthetic board-scoped export comparisons."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_board_selection as bs
from forgepcb.board_netlists import BoardPair, compare_pair
from forgepcb import board_netlists


def token(n): return f'{n:016x}'


def wire(value): return json.dumps(value,ensure_ascii=False,separators=(',',':')).encode('utf8')


def digest(data): return sha256(data).hexdigest()


def row(kind,data): return wire({'type':kind})+b'||'+wire(data)+b'|\n'


def carrier(role,uid,title,parent):
    typ,prop=('PCB','board') if role=='pcb' else ('SCH_PAGE','schematic')
    return (row('DOCHEAD',{'docType':'SYMBOL','uuid':'synthetic-companion'}) +
            row('META',{'title':title}) + row('DOCHEAD',{'docType':typ,'uuid':uid}) +
            row('META',{'title':title,prop:parent}))


class BoardPairPortableTests(TestCase):
    def setUp(self):
        self.left=bs.Chain(*map(token,(5,3,1,7)))
        self.right=bs.Chain(*map(token,(6,4,2,8)))
        a,b=self.left,self.right
        self.entry='portable-synthetic.eprj3'
        self.project='frozen-synthetic-project'
        self.session='frozen-synthetic-session'
        self.profile={'boards':{a.board:{'uuid':a.board,'title':'Front-end'},b.board:{'uuid':b.board,'title':'Auxiliary'}},
                      'schematics':{a.sch:{'uuid':a.sch,'name':'Signal','board':a.board},b.sch:{'uuid':b.sch,'name':'Test','board':b.board}},
                      'sheets':{a.page:{'uuid':a.page,'title':'Input','schematic_uuid':a.sch},
                                b.page:{'uuid':b.page,'title':'Jig','schematic_uuid':b.sch}},
                      'pcbs':{a.pcb:{'uuid':a.pcb,'title':'Left board','board':a.board},
                              b.pcb:{'uuid':b.pcb,'title':'Right board','board':b.board}}}
        self.files={self.entry:self.entry_data(self.profile)}
        docs=[]
        for role,uid,title,parent,path in (('pcb',b.pcb,'Right board',b.board,'pcb/00.enclosing.epcb2'),
                    ('page',b.page,'Jig',b.sch,'sch/00.enclosing.esch2'),
                    ('pcb',a.pcb,'Left board',a.board,'pcb/99.chosen.epcb2'),
                    ('page',a.page,'Input',a.sch,'sch/99.chosen.esch2')):
            selected=carrier(role,uid,title,parent)
            self.files[path]=selected
            docs.append(bs.Document(role,uid,title,parent,path,digest(selected)))
        self.pin=bs.Pin(a,self.entry,digest(self.files[self.entry]),
            tuple((uid,r['title']) for uid,r in sorted(self.profile['boards'].items())),
            tuple((uid,r['name'],r['board']) for uid,r in sorted(self.profile['schematics'].items())),tuple(docs))
        self.sch=self.enet('raw-sch',('10k','3.3k'),('A','A'))
        self.pcb=self.enet('raw-pcb',('10000','3300'),('A','A'))
        self.pair=self.register()

    def entry_data(self, profile):
        return wire({'format':'folder','profile':profile,'default_sheet':self.right.page})

    def enet(self, key, values, assignments, project=None):
        parts={}
        for i,(value,network) in enumerate(zip(values,assignments,strict=True),1):
            parts[f'{key}-{i}']={'props':{'Unique ID':f'uid-{i}','Designator':f'R{i}','Footprint':'fixture-0603',
                                         'Value':value},
                                'pinInfoMap':{'01':{'number':'01','net':network},'1':{'number':'1','net':'common'}}}
        return wire({'version':'2.0.0','projectId':self.project if project is None else project,'components':parts})

    def register(self, *, originals=None, pin=None):
        a,b=originals or (self.sch,self.pcb)
        return BoardPair(self.pin if pin is None else pin,self.session,self.project,digest(a),digest(b))

    def compare(self, registration=None, **overrides):
        opts=dict(requested=self.left,members=self.files,session=self.session,originals=(self.sch,self.pcb))|overrides
        return compare_pair(self.pair if registration is None else registration,**opts)

    def test_connectivity_literals_and_properties_are_separate_from_authorization(self):
        copied=dict(self.files)
        with (patch('builtins.open',side_effect=AssertionError('unexpected file open')),
              patch('os.open',side_effect=AssertionError('unexpected low-level open'))):
            report=self.compare()
        self.assertEqual(report['status'],'REFERENCE_ONLY')
        self.assertEqual((report['board'],report['schematic'],report['pcb']),(self.left.board,self.left.sch,self.left.pcb))
        comparison=report['comparison']
        self.assertEqual((comparison['connectivity'],comparison['properties'],comparison['counts']),('PASS','REVIEW',{'property':2}))
        self.assertEqual((report['connectivity'],report['engineering_approval'],report['authorizes_write'],report['authorizes_release']),
                         ('UNVERIFIED',False,False,False))
        self.assertNotIn('scope_grant',report)
        self.assertEqual(self.files,copied)

    def test_limit_zero_truncates_only_preview(self):
        pcb=self.enet('raw-pcb',('10000','3300'),('',''))
        actual=(self.sch,pcb); pin=self.register(originals=actual)
        a,b,c=(self.compare(pin,originals=actual,limit=n)['comparison'] for n in (0,1,5))
        self.assertEqual([v['counts'] for v in (a,b,c)],[{'property':2,'pin':2}]*3)
        self.assertEqual(a['sample'],{'property':[],'pin':[]})
        self.assertEqual([v['omitted'] for v in (a,b,c)],[4,2,0])
        self.assertEqual([v['connectivity'] for v in (a,b,c)],['FAIL']*3)
        self.assertTrue(all(v['properties']=='REVIEW' for v in (a,b,c)))
        with self.assertRaisesRegex(ValueError,'invalid board pair'):
            self.compare(limit=True)

    def test_wrong_board_wrong_session_and_mixed_authenticated_chain_refuse(self):
        with self.assertRaisesRegex(ValueError,'invalid board pair'):
            self.compare(session='other-session')
        with self.assertRaisesRegex(bs.Rejected,'request_pin_mismatch'):
            self.compare(requested=self.right)
        mixed=replace(self.left,pcb=self.right.pcb)
        with self.assertRaisesRegex(bs.Rejected,'requested_chain_mismatch'):
            self.compare(self.register(pin=replace(self.pin,request=mixed)),requested=mixed)

    def test_equal_board_labels_do_not_launder_different_parent_claims(self):
        p=deepcopy(self.profile)
        p['pcbs'][self.left.pcb]['board']=self.right.board
        p['pcbs'][self.right.pcb]['board']=self.left.board
        repinned=self.entry_data(p)
        # The directory-name/title stays identical; explicit document pins still attest original parents.
        with self.assertRaisesRegex(bs.Rejected,'independent_manifest_document_mismatch:pcb'):
            self.compare(self.register(pin=replace(self.pin,entry_sha256=digest(repinned))),members=self.files|{self.entry:repinned})
        pc=next(x for x in self.pin.documents if x.uid==self.left.pcb)
        wrong=carrier('pcb',pc.uid,pc.title,self.right.board)
        pins=tuple(replace(x,sha256=digest(wrong)) if x.path==pc.path else x for x in self.pin.documents)
        with self.assertRaisesRegex(bs.Rejected,'primary_meta_binding_mismatch:'):
            self.compare(self.register(pin=replace(self.pin,documents=pins)),members=self.files|{pc.path:wrong})

    def test_retained_files_cannot_be_substituted_by_old_entries_or_other_roles(self):
        pcb_path=next(x.path for x in self.pin.documents if x.uid==self.left.pcb)
        with self.assertRaisesRegex(bs.Rejected,'member_digest_mismatch:'):
            self.compare(members=self.files|{pcb_path:self.files[pcb_path]+b' '})
        olds=(self.enet('raw-sch',('20k','3.3k'),('A','A')),self.pcb)
        for originals in (olds,(self.pcb,self.sch),(self.sch,self.sch)):
            with self.subTest(originals_hashes=tuple(map(digest,originals))), self.assertRaisesRegex(ValueError,'board pair original mismatch'):
                self.compare(originals=originals)

    def test_missing_target_or_protected_carrier_or_second_enet_does_not_fall_back(self):
        for uid in (self.left.pcb,self.right.pcb,self.right.page):
            page=next(x.path for x in self.pin.documents if x.uid==uid)
            with self.subTest(uid=uid), self.assertRaisesRegex(bs.Rejected,'protected_inventory_mismatch'):
                self.compare(members={p:v for p,v in self.files.items() if p!=page})
        with self.assertRaisesRegex(ValueError,'invalid board pair'):
            self.compare(originals=(self.sch,))

    def test_project_and_role_shape_still_checked_after_fresh_hash_pair(self):
        pcb=self.enet('raw-pcb',('10000','3300'),('A','A'),'wrong-project')
        with self.assertRaisesRegex(ValueError,'运行项目不一致'):
            self.compare(self.register(originals=(self.sch,pcb)),originals=(self.sch,pcb))
        # Different original bytes alone are inadequate when both role payloads are the same.
        same=(self.sch,self.sch+b'\n')
        with self.assertRaisesRegex(ValueError,'indistinguishable export roles'):
            self.compare(self.register(originals=same),originals=same)

    def test_self_consistent_caller_registration_is_not_session_or_board_authentication(self):
        # ENET has no board/session anchor. A caller can attest the same pair
        # to another valid board and session; the comparison creates no grant.
        registration=replace(self.pair,inventory=replace(self.pin,request=self.right),session='different-attestation')
        result=self.compare(registration,requested=self.right,session='different-attestation')
        self.assertEqual((result['board'],result['status'],result['connectivity']),
                         (self.right.board,'REFERENCE_ONLY','UNVERIFIED'))
        self.assertEqual((result['engineering_approval'],result['authorizes_write'],result['authorizes_release']),
                         (False,False,False))
