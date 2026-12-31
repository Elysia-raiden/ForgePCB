"""P110 fresh two-board/page software evidence; no editor, holder, or physical NC."""
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
import json
from unittest import TestCase
from forgepcb import native_board_selection as b,saved_pin_observation as o

H=lambda raw:sha256(raw).hexdigest()
def j(x):return json.dumps(x,ensure_ascii=True,separators=(',',':')).encode('ascii')
def row(kind,id,data):return j({'type':kind,'ticket':1}|({'id':id} if id is not None else {}))+b'||'+j(data)+b'|\n'
def head(role,uid):return row('DOCHEAD',None,{'docType':role,'uuid':uid,'client':'synthetic-slot6','version':'v110'})
def attr(id,parent,key,value,**kw):return row('ATTR',id,dict(parentId=parent,key=key,value=value,**kw))
left=b.Chain(*[f'{i:016x}' for i in (1101,1102,1103,1104)]);right=b.Chain(*[f'{i:016x}' for i in (1201,1202,1203,1204)])
LP='sch/slot6-left.esch2';RP='sch/slot6-right.esch2';LB='pcb/slot6-left.epcb2';RB='pcb/slot6-right.epcb2';ENTRY='p110-synthetic.eprj3'
LU='slot6-left-instance';RU='slot6-right-instance';REF='J110';INST='inst';PART='p110-part';SYM='p110-local-sym'

def marker(pin='pin-a',x=27,y=-4.5):return attr('marker-'+pin,INST+'-'+pin,'NO_CONNECT','yes',x=x,y=y)
def page_rows(chain,uid,title,*,annotations=(),broken_pin=False,remove_b=False):
    data=head('SYMBOL',SYM)+row('PART',PART,{'title':'Software marker study'})
    # Independent literal roster prescribed before observing; "NC" label not a declaration.
    pins=[('pin-a',2.5,-4,'01','IN'),('pin-b',-3,1.25,'1','NC')]
    for id,x,y,n,name in pins:
        if id=='pin-b' and remove_b:continue
        if id!='pin-b' or not broken_pin:data+=row('PIN',id,dict(partId=PART,x=x,y=y,yAxisDirection='up'))
        data+=attr('number-'+id,id,'Pin Number',n,partId=PART)+attr('name-'+id,id,'Pin Name',name,partId=PART)
    data+=head('SCH_PAGE',chain.page)+row('META','page-meta',dict(title=title,schematic=chain.sch))
    data+=row('COMPONENT',INST,dict(partId=PART,x=23,y=-7,rotation=90,isMirror=False,yAxisDirection='up',attrs={}))
    data+=attr('uid',INST,'Unique ID',uid)+attr('reference',INST,'Designator',REF)+attr('symref',INST,'Symbol',SYM)
    return data+b''.join(annotations)
def board_rows(chain,title):return head('PCB',chain.pcb)+row('META','meta',dict(title=title,board=chain.board))
def scene(lraw,rraw):
    profile={'boards':{left.board:{'uuid':left.board,'title':'Board-L'},right.board:{'uuid':right.board,'title':'Board-R'}},'schematics':{left.sch:{'uuid':left.sch,'name':'Schema-L','board':left.board},right.sch:{'uuid':right.sch,'name':'Schema-R','board':right.board}},'sheets':{left.page:{'uuid':left.page,'title':'Page-L','schematic_uuid':left.sch},right.page:{'uuid':right.page,'title':'Page-R','schematic_uuid':right.sch}},'pcbs':{left.pcb:{'uuid':left.pcb,'title':'PCB-L','board':left.board},right.pcb:{'uuid':right.pcb,'title':'PCB-R','board':right.board}}}
    files={ENTRY:j({'format':'folder','default_sheet':right.page,'profile':profile}),LP:lraw,RP:rraw,LB:board_rows(left,'PCB-L'),RB:board_rows(right,'PCB-R')}
    pins=[]
    for key,role,uid,title,parent in ((LP,'page',left.page,'Page-L',left.sch),(RP,'page',right.page,'Page-R',right.sch),(LB,'pcb',left.pcb,'PCB-L',left.board),(RB,'pcb',right.pcb,'PCB-R',right.board)):
        pins.append(b.Document(role,uid,title,parent,key,H(files[key])))
    expected=b.Pin(left,ENTRY,H(files[ENTRY]),tuple(sorted((k,a['title']) for k,a in profile['boards'].items())),tuple(sorted((k,a['name'],a['board']) for k,a in profile['schematics'].items())),tuple(pins))
    return files,expected

def lookup(r):return {p.number:p for p in r.pins}
def holes(r):return {g.code for g in r.gaps}

class P110SavedPinScope(TestCase):
    def select(self,files,pin):
        out=b.select_bytes(requested=pin.request,independent=pin,members=files)
        self.assertEqual(out['status'],'REFERENCE_ONLY');self.assertEqual(out['active']['page']['path'],LP);self.assertEqual(out['active']['pcb']['path'],LB)
        self.assertFalse(any(out[k] for k in ('authorizes_write','engineering_approval','authorizes_dispatch','authorizes_release')))
        return out
    def make(self,raw):
        files,pin=scene(raw,page_rows(right,RU,'Page-R'));s=self.select(files,pin);cut=o.Cut(s['active']['page']['path'],s['active']['page']['sha256'],left.page)
        return files,pin,s,o.Target(cut,INST,LU,REF),o.RotationBasis(cut,'independently-declared-synthetic-ccw-frame','CCW')
    def report(self,raw):
        files,pin,s,target,basis=self.make(raw);r=o.observe(files[LP],target,rotation_basis=basis)
        self.assertFalse(r.engineering_approval or r.authorizes_dispatch or r.authorizes_write);self.assertEqual(r.connectivity,'UNVERIFIED');return r
    def test_correct_board_page_rotation_and_explicit_marker_distinct_from_label(self):
        r=self.report(page_rows(left,LU,'Page-L',annotations=(marker(),)))
        pp=lookup(r);a,bp=pp['01'],pp['1'];self.assertEqual(r.status,'REFERENCE_ONLY');self.assertTrue(r.roster_complete and r.points_complete and r.nc_complete)
        self.assertEqual(a.local_point,(Fraction(5,2),-4));self.assertEqual(a.saved_point,(27,Fraction(-9,2)));self.assertEqual(bp.saved_point,(Fraction(87,4),-10))
        self.assertEqual((a.section_local_id,a.instance_pin_id,a.pin_source.line,a.number_source.line,a.name_source.line),('pin-a','inst-pin-a',3,4,5));self.assertEqual((bp.pin_source.line,bp.number_source.line,bp.name_source.line),(6,7,8))
        self.assertEqual((r.instance.source.line,r.instance.uid_source.line,r.instance.designator_source.line,r.symbol.instance_reference.line),(11,12,13,14));self.assertEqual((a.nc.state,a.nc.sources[0].line,a.nc.saved_point),('EXPLICIT_AT_SAVED_PIN',15,(27,Fraction(-9,2))))
        self.assertEqual((bp.name,bp.nc.state),('NC','NO_DECLARATION'));self.assertEqual(bp.nc.sources,());self.assertIsNone(bp.nc.saved_point)
        self.assertEqual(r.library_selection,'UNVERIFIED')
    def test_wrong_page_same_label_wrong_board_and_wrong_original(self):
        files,pin,s,t,basis=self.make(page_rows(left,LU,'Page-L',annotations=(marker(),)))
        # New requested wrong cross-board relationship, not silent page reassignment.
        wrong=replace(left,page=right.page)
        with self.assertRaises(b.Rejected) as e:b.select_bytes(requested=wrong,independent=replace(pin,request=wrong),members=files)
        self.assertEqual(str(e.exception),'requested_chain_mismatch')
        foreign=files[RP];d=o.observe(foreign,t,rotation_basis=basis);repinned=replace(t,cut=replace(t.cut,sha256=H(foreign)))
        q=o.observe(foreign,repinned,rotation_basis=replace(basis,cut=repinned.cut));uid=o.observe(files[LP],replace(t,uid=RU),rotation_basis=basis)
        for r in (d,q,uid):self.assertEqual(r.status,'UNVERIFIED');self.assertEqual(r.pins,());self.assertFalse(r.roster_complete or r.nc_complete)
        self.assertEqual(holes(d),{'saved_original_pin_mismatch'});self.assertEqual(holes(uid),{'instance_identity_mismatch'});self.assertIn(next(iter(holes(q))),{'saved_page_unverified','saved_page_or_record_scope_unverified'})
        # Wrong page same text/labels has own independent valid target, not this target.
        other=b.select_bytes(requested=right,independent=replace(pin,request=right),members=files)
        cut=o.Cut(other['active']['page']['path'],other['active']['page']['sha256'],right.page);target=o.Target(cut,INST,RU,REF)
        own=o.observe(foreign,target,rotation_basis=o.RotationBasis(cut,'other-page-synthetic-frame','CCW'));self.assertEqual(own.status,'REFERENCE_ONLY');self.assertEqual(set(lookup(own)),{'01','1'});self.assertTrue(all(x.nc.state=='NO_DECLARATION' for x in own.pins))
    def test_marker_wrong_exact_location_and_missing_or_wrong_basis(self):
        r=self.report(page_rows(left,LU,'Page-L',annotations=(marker(x=27.0001),)));self.assertEqual(r.status,'UNVERIFIED');self.assertEqual(holes(r),{'nc_location_mismatch'});self.assertEqual(lookup(r)['01'].nc.state,'UNVERIFIED');self.assertTrue(r.points_complete and r.roster_complete);self.assertFalse(r.nc_complete)
        files,pin,s,t,basis=self.make(page_rows(left,LU,'Page-L',annotations=(marker(),)));absent=o.observe(files[LP],t);wrong=o.observe(files[LP],t,rotation_basis=replace(basis,positive='CW'));wrongcut=o.observe(files[LP],t,rotation_basis=replace(basis,cut=replace(t.cut,sha256='0'*64)))
        self.assertEqual(holes(absent),{'quarter_turn_basis_unverified','nc_anchor_unverified'});self.assertEqual(holes(wrongcut),holes(absent));self.assertEqual(holes(wrong),{'nc_location_mismatch'});self.assertTrue(all(p.saved_point is None for p in absent.pins));self.assertEqual(lookup(wrong)['01'].nc.state,'UNVERIFIED')
    def test_unread_pin_orphan_marker_and_label_only(self):
        gap=self.report(page_rows(left,LU,'Page-L',broken_pin=True));self.assertEqual(gap.status,'UNVERIFIED');self.assertEqual(gap.pins,());self.assertFalse(gap.roster_complete or gap.points_complete or gap.nc_complete);self.assertIn(next(iter(holes(gap))),{'symbol_pin_roster_unverified','saved_page_or_record_scope_unverified'})
        orphan=self.report(page_rows(left,LU,'Page-L',remove_b=True,annotations=(marker('pin-b',x=21.75,y=-10),)));self.assertEqual(orphan.status,'UNVERIFIED');self.assertEqual(set(lookup(orphan)),{'01'});self.assertEqual(holes(orphan),{'nc_unknown_pin_suffix'});self.assertEqual(orphan.gaps[0].sources[0].record_id,'marker-pin-b');self.assertFalse(orphan.nc_complete);self.assertEqual(lookup(orphan)['01'].nc.state,'NO_DECLARATION')
        labels=self.report(page_rows(left,LU,'Page-L'));self.assertEqual(labels.status,'REFERENCE_ONLY');self.assertEqual(lookup(labels)['1'].name,'NC');self.assertTrue(all(p.nc.state=='NO_DECLARATION' for p in labels.pins));self.assertEqual(labels.connectivity,'UNVERIFIED');self.assertFalse(labels.authorizes_write or labels.engineering_approval)
