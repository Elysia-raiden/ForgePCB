"""Full synthetic archive tests for the bounded RC endpoint composition.

Native carriers, project and document IDs, local IDs, wire coordinates,
workbooks, journal and ENETs are generated in memory. All reads under test
use the production parsers.
"""

from dataclasses import replace
from decimal import Decimal
import json
import unittest

from forgepcb import assembly_cut as cut, assembly_window_contract as window, board_netlists
from forgepcb import multipart_map, native_board_selection as native, rc_bracketed_endpoint as rc
from test_assembly_window_contract import ROLE_ENUM, bind, event_fixture, f as focus
from test_assembly_workbook import bom, bom_row, pnp, pnp_row
from test_multipart_map import attr, digest, head, row, wire

SYNTHETIC_UIDS = ('fixture-resistor','fixture-capacitor','fixture-input')
SYNTHETIC_REFS = ('R42','C51','U13')
SYNTHETIC_NET = 'fixture-midpoint'
NOMINAL = ('6.8kΩ','1uF')
GROUND_FLAG = 'fixture-ground-flag'
GROUND_SYMBOL = 'fixture-ground-symbol'
GROUND_DEVICE = 'fixture-ground-device'
ALTERNATE_FLAG_SYMBOL = 'fixture-alternate-flag-symbol'


def _record(kind, key, **body):
    return row(kind, key, body)


def _part(prop, units, misplaced_pin=False):
    result = head('SYMBOL',prop['Symbol'],version='demo-symbol-revision')
    for unit, pins in units.items():
        result += _record('PART',unit,title=unit)
        for number, (x,y,name) in pins.items():
            k = 'terminal-'+number
            result += _record('PIN',k,partId=unit,x=x+(1 if misplaced_pin and number=='5' else 0),y=y,yAxisDirection='up')
            result += attr(k,'Pin Number',number,partId=unit)
            result += attr(k,'Pin Name',name,partId=unit)
    return result


def _device(prop):
    return head('DEVICE',prop['Device']) + _record('META','META',attributes={k:prop[k] for k in ('Symbol','Footprint','Value')})


def _schematic(uid, home, title, parts, *, wires=(), misplaced_pin=False, reference_rows=b''):
    result=head('SCH_PAGE',uid)+_record('META','META',title=title,schematic=home)
    for key,p,unit,x,y,angle,_ in parts:
        result += _record('COMPONENT',key,partId=unit,x=x,y=y,rotation=angle,isMirror=False,yAxisDirection='up',attrs={})
        result += b''.join(attr(key,k,p[k]) for k in ('Unique ID','Designator','Device','Symbol'))
    for name,a,b in wires:
        result += _record('LINE',name,lineGroup='synth-midpoint-segments',startX=a[0],startY=a[1],endX=b[0],endY=b[1])
    result += reference_rows
    for _,p,_,_,_,_,units in parts:
        result += _device(p) + _part(p,units,misplaced_pin and p['Designator'].startswith('U'))
    return result


def _references_on_output(*, point_ground, ground_marker):
    # Adding named WIRE rows activates the existing midpoint ownership check.
    # Its WIRE is retained with no new midpoint NET semantics in this fixture.
    out = _record('WIRE','synth-midpoint-segments')
    for wire_id,name,a,b in (('fixture-offset-leg','OFFSET',(9,61),(16,61)),
                             ('fixture-ground-leg','GND',(49,43) if point_ground else (49,37),(49,43))):
        out += _record('WIRE',wire_id)
        out += attr(wire_id,'NET',name,yAxisDirection='up')
        out += _record('LINE',wire_id+'-segment',lineGroup=wire_id,startX=a[0],startY=a[1],endX=b[0],endY=b[1],
                       yAxisDirection='up')
    if point_ground and ground_marker:
        unit='fixture-flag-unit'
        out += _record('COMPONENT',GROUND_FLAG,partId=unit,x=49,y=43,rotation=0,isMirror=False,yAxisDirection='up',attrs={})
        out += attr(GROUND_FLAG,'Symbol',GROUND_SYMBOL)+attr(GROUND_FLAG,'Device',GROUND_DEVICE)
        # This is an independent retained Device declaration, not inline
        # instance metadata nor a guess from the marker's displayed Name.
        out += head('DEVICE',GROUND_DEVICE,version='fixture-device-revision')
        out += _record('META','META',attributes={'Global Net Name':'GND','Name':'GND','Symbol':GROUND_SYMBOL})
        for symbol,pin in ((GROUND_SYMBOL,'synth-pin-flag'),(ALTERNATE_FLAG_SYMBOL,'synth-alternate-pin')):
            # The alternate SECTION is valid, equally shaped and co-located
            # if selected; it is nevertheless a different symbol identity.
            out += head('SYMBOL',symbol,version='fixture-marker-revision')+_record('PART',unit)
            out += _record('PIN',pin,partId=unit,x=0,y=0,yAxisDirection='up')
            out += attr(pin,'Pin Number','1',partId=unit)
    return out


def _parts(uids, refs, midpoint, values, *, drop_electrical_value=False, fourth_terminal=False):
    r,c,u=uids
    r_ref,c_ref,u_ref=refs
    resistance,capacitance=values
    def one(uid,ref,value):
        tag=ref.lower()
        return {'Unique ID':uid,'Designator':ref,'Value':value,'Device':'synth-dev-'+tag,
                'Symbol':'synth-sym-'+tag,'Footprint':'synth-foot-'+tag,'FootprintName':'test-land-'+tag}
    props = (one(r,r_ref,resistance),one(c,c_ref,None if drop_electrical_value else capacitance),
             one(u,u_ref,'fixture-amplifier'))
    ru={'resistor-unit':{'1':(-7,0,'1'),'2':(7,0,'2')}}
    cu={'capacitor-unit':{'1':(-9,0,'1'),'2':(9,0,'2')}}
    uu={'some-other-input-unit':{'1':(9,0,'OUT1')}, 'measured-label-only-unit':{'5':(-12,-4,'IN2+')}}
    maps=({'1':'OFFSET','2':midpoint},{'1':midpoint if fourth_terminal else 'GND','2':midpoint},{'1':'synth-first-output','5':midpoint})
    return props,(ru,cu,uu),maps


def _board(uid, home, props, nets, owners, *, omit_pad_net=False):
    result=(head('PCB',uid)+_record('META','META',title='Invented board',board=home)
            +_record('CANVAS','canvas',originX=0,originY=0,unit='mil')
            +_record('LAYER','["LAYER",1]',layerId=1,layerType='TOP',use=True)
            +_record('LAYER','["LAYER",2]',layerId=2,layerType='BOTTOM',use=True))
    for i,(owner,p,numbers) in enumerate(zip(owners,props,nets,strict=True),1):
        result += _record('COMPONENT',owner,x=20*i,y=-20*i,angle=0,layerId=1,locked=False,attrs={'Unique ID':p['Unique ID']})
        result += b''.join(attr(owner,k,p[k]) for k in ('Designator','Device','Footprint'))
        for pin,net in numbers.items():
            if omit_pad_net and p['Designator'].startswith('U') and pin=='5':
                continue
            result += _record('PAD_NET',['PAD_NET',owner,pin,'land-'+pin],padNet=net)
    for p,numbers in zip(props,nets,strict=True):
        result += head('FOOTPRINT',p['Footprint'])
        result += b''.join(_record('PAD','land-'+pin,num=pin) for pin in numbers)
        result += _device(p)
    return result


def _page_reply(h, page, sch, parts, *, point_ground_marker=False):
    rows=[]
    for owner,p,*_ in parts:
        uid,ref=p['Unique ID'],p['Designator']
        role=dict(filteredTypes=['COMPONENT'],getterMap=dict(getState_ComponentType=dict(kind='string',value='part'),
            getState_AddIntoBom=dict(kind='boolean',value=True),getState_AddIntoPcb=dict(kind='boolean',value=True)),
            source=dict(ok=True,primitiveId=owner,uid=uid,designator=ref,
                        propertyFields={'Add into BOM':'yes','Convert to PCB':'yes'}))
        rows.append(dict(id=owner,uid=uid,ref=ref,roleEvidence=role))
    group={name:dict(enumValue=enum,ids=[r['id'] for r in rows] if name=='COMPONENT' else []) for name,enum in ROLE_ENUM.items()}
    if point_ground_marker:
        owner=GROUND_FLAG
        evidence=dict(filteredTypes=['NET_FLAG'],getterMap=dict(getState_ComponentType=dict(kind='string',value='netflag')),
                      source=dict(ok=True,primitiveId=owner,uid=None,designator='',propertyFields={}))
        rows.append(dict(id=owner,uid=None,ref=None,roleEvidence=evidence))
        group['NET_FLAG']['ids'].append(owner)
    scope=focus(h,page)
    return wire(dict(ok=True,value=dict(before=scope,after=scope,project=h.project_id,tab=scope['tab'],barrier=True,
                           ready=list(h.page_order),text=sch.decode('utf-8'),rows=rows,rosterCount=len(rows),
                           roleCatalog=dict(groupQueries=group))))


def synthetic_cut(*, seed=17, uids=SYNTHETIC_UIDS, refs=SYNTHETIC_REFS, midpoint=SYNTHETIC_NET, values=NOMINAL,
                  enet_value_overrides=None, omit_pad_net=False, broken_wire=False,
                  drop_electrical_value=False, fourth_terminal=False, misplaced_pin=False, uid_alias_keys=False,
                  point_ground=False, ground_marker=True):
    props,units,nets=_parts(uids,refs,midpoint,values,drop_electrical_value=drop_electrical_value,fourth_terminal=fourth_terminal)
    p,s,b,a,pcb,b2,s2,p2,pcb2=(f'{100*seed+i:016x}' for i in range(1,10))
    q=native.Chain(p,s,b,pcb)
    project=f'invented-project-{seed}'; session=f'invented-closed-window-{seed}'; name=f'invented-{seed}.eprj3'
    entries={
        'boards':{b:dict(uuid=b,title='Invented board'),b2:dict(uuid=b2,title='Other board')},
        'schematics':{s:dict(uuid=s,board=b,name='Demo circuit'),s2:dict(uuid=s2,board=b2,name='Unselected circuit')},
        'sheets':{k:dict(uuid=k,title=t,schematic_uuid=home) for k,t,home in ((p,'load-and-pole',s),(a,'other-unit',s),(p2,'protected',s2))},
        'pcbs':{pcb:dict(uuid=pcb,title='Invented board',board=b),pcb2:dict(uuid=pcb2,title='Other board',board=b2)},
    }
    local=lambda thing:f'primitive-{seed}-{thing}'
    output=((local('r'),props[0],next(iter(units[0])),23,61,0,units[0]),
            (local('c'),props[1],next(iter(units[1])),49,52,90,units[1]),
            (local('u-input'),props[2],list(units[2])[1],85,65,0,units[2]))
    sibling=((local('u-other'),props[2],next(iter(units[2])),11,13,0,units[2]),)
    owners=tuple(map(local,('board-r','board-c','board-u')))
    wire_ends=(('leg-one',(30,61),(49,61)),('leg-two',(49,61),(72 if broken_wire else 73,61)))
    entries_bytes=wire(dict(format='folder',default_sheet=p,profile=entries))
    reference_rows=_references_on_output(point_ground=point_ground,ground_marker=ground_marker)
    docs=(('page',p,'load-and-pole',s,'sch/load.esch2',_schematic(p,s,'load-and-pole',output,wires=wire_ends,
          misplaced_pin=misplaced_pin,reference_rows=reference_rows)),
          ('page',a,'other-unit',s,'sch/other-unit.esch2',_schematic(a,s,'other-unit',sibling,misplaced_pin=misplaced_pin)),
          ('page',p2,'protected',s2,'sch/untouched.esch2',_schematic(p2,s2,'protected',())),
          ('pcb',pcb,'Invented board',b,'pcb/demo.epcb2',_board(pcb,b,props,nets,owners,omit_pad_net=omit_pad_net)),
          ('pcb',pcb2,'Other board',b2,'pcb/untouched.epcb2',head('PCB',pcb2)+_record('META','META',title='Other board',board=b2)))
    files={name:entries_bytes,'notes.md':b'Pure synthetic immutable extra member.'}|{path:raw for *_,path,raw in docs}
    pin=native.Pin(q,name,digest(entries_bytes),((b,'Invented board'),(b2,'Other board')),
                   ((s,'Demo circuit',b),(s2,'Unselected circuit',b2)),
                   tuple(native.Document(role,uid,title,home,path,digest(raw)) for role,uid,title,home,path,raw in docs))

    def enet(side):
        parts={}
        for i,(pr,m) in enumerate(zip(props,nets,strict=True)):
            attrs={k:v for k,v in pr.items() if k!='Symbol' or side=='sch'}
            key = (side,attrs['Unique ID'])
            if enet_value_overrides is not None and key in enet_value_overrides:
                attrs['Value'] = enet_value_overrides[key]
            if attrs['Value'] is None:attrs.pop('Value')
            key=f'invented-{side}-export-key-{i}' if uid_alias_keys else attrs['Unique ID']
            parts[key]=dict(props=attrs,pinInfoMap={n:dict(number=n,net=net) for n,net in m.items()})
        return wire(dict(version='2.0.0',projectId=project,components=parts))
    sch,board=enet('sch'),enet('pcb')
    registration=board_netlists.BoardPair(pin,session,project,digest(sch),digest(board))
    stamps=tuple(cut.Stamp(n,len(b),digest(b)) for n,b in sorted(files.items()))
    expected_roster=tuple(sorted((cut.Instance(pr['Unique ID'],pr['Designator'],owner)
                                  for pr,owner in zip(props,owners,strict=True)),key=lambda x:(x.uid,x.ref,x.primitive)))
    unbound=window.HeldAssemblyWindow(q,project,session,'/tmp/synthetic/'+name,
             digest(wire([(t.name,t.size,t.sha256) for t in stamps])),stamps,(p,a),(),expected_roster,'')

    final_bom=[];final_pnp=[]
    for i,pr in enumerate(props,1):
        de,foot=pr['Designator'],pr['FootprintName']
        b=list(bom_row(i,ref=de,footprint=foot))
        b[2]=b[5]=pr['Value'] or ''
        final_bom.append(tuple(b))
        r=list(pnp_row(ref=de,angle=0,footprint=foot)); mm=f'{Decimal(i)*Decimal("0.508")}mm'
        r[3:9]=[mm,mm,mm,mm,mm,mm]
        r[13]=r[14]=pr['Value'] or ''
        final_pnp.append(tuple(r))
    artifacts=dict(PRE_SCH=sch,POST_SCH=sch,PRE_PCB=board,POST_PCB=board,PCB_MIDDLE=board,
                   BOM=bom(*final_bom),PNP=pnp(*final_pnp))
    for page,source in ((p,output),(a,sibling)):
        artifacts['PAGE:'+page]=_page_reply(unbound,page,sch,source,point_ground_marker=page==p and point_ground and ground_marker)
        artifacts['PAGE_SCH:'+page]=sch
    held,journal=bind(unbound,artifacts)
    return dict(held=held,registration=registration,files=files,artifacts=artifacts,journal=journal,
                selection=rc.RCSelection(*uids,midpoint))


class PortableBracketedRC(unittest.TestCase):
    def assert_no_authority(self, result):
        for key in ('live_grant','engineering_approval','authorizes_write','authorizes_dispatch','authorizes_release'):
            self.assertIs(result[key],False)

    def deny(self, inputs, reason, detail=None):
        out=rc.review_bracketed_rc(**inputs)
        self.assertEqual(out['status'],'UNVERIFIED',out)
        if reason is not None:self.assertEqual(out.get('reason'),reason,out)
        self.assertFalse({'endpoints','complete_midpoint_endpoints','actual_calculation'} & out.keys())
        self.assert_no_authority(out)
        if detail is not None:self.assertIn(detail,out.get('detail',''))

    def upstream_assembly(self, inputs):
        data={k:v for k,v in inputs.items() if k!='selection'}
        admitted=window.review_single_window(**data)
        self.assertEqual(admitted['status'],'REFERENCE_ONLY')
        self.assertEqual(admitted['board_census']['covered'],3)
        self.assertEqual(admitted['coverage']['designator_coverage'],'MATCH')
        return admitted

    def multipart_result(self, inputs, uid):
        h,r,files,art=(inputs[k] for k in ('held','registration','files','artifacts'))
        m={n:files[n] for n in (r.inventory.entry,*(x.path for x in r.inventory.documents))}
        pages={p:art['PAGE:'+p] for p in h.page_order}
        return multipart_map.review_multipart(r,h.requested,m,h.session,(art['PRE_SCH'],art['PRE_PCB']),
                                               pages,{p:digest(v) for p,v in pages.items()},target_uid=uid)

    def upstream_multipart(self, inputs, uid):
        result=self.multipart_result(inputs,uid)
        self.assertEqual(result['status'],'REFERENCE_ONLY',result)
        return result

    def reference(self,data,refs,values):
        result=rc.review_bracketed_rc(**data)
        self.assertEqual(result['status'],'REFERENCE_ONLY',result)
        self.assertEqual((result['input_role'],result['multipart_input_pins']),('IN2+',2))
        self.assertNotIn('u13_input_role',result)
        self.assertNotIn('multipart_u13_pins',result)
        got=result['endpoints']; self.assertEqual(set(got),set(refs))
        sel=data['selection']
        pairs=[(sel.resistor_uid,'2'),(sel.capacitor_uid,'2'),(sel.input_uid,'5')]
        self.assertEqual([(got[r]['uid'],got[r]['pin']) for r in refs],pairs)
        self.assertEqual(result['complete_midpoint_endpoints'],sorted(pairs))
        self.assertEqual(result['midpoint'],sel.midpoint)
        self.assertEqual(tuple(got[r]['saved_literal'] for r in refs[:2]),values)
        self.assertEqual(result['declared_nominal_si'],dict(resistance_ohm=6800.,capacitance_f=1e-6))
        self.assertEqual((result['physical_load'],result['source_impedance']),('UNVERIFIED','UNVERIFIED'))
        actual=result['actual_calculation']
        self.assertEqual((actual['status'],actual['nominal_tau_s'],actual['nominal_fc_hz']),('MISSING_EVIDENCE',None,None))
        for side in ('ac','step'):
            self.assertEqual(actual[side],dict(status='MISSING_EVIDENCE',gap='ideal_zero_ohm_source_and_open_load_unproven',intersections=()))
        self.assert_no_authority(result)
        return result

    def test_two_invented_projects(self):
        for seed in (17,29):
            with self.subTest(seed=seed):
                data=synthetic_cut(seed=seed)
                result=self.reference(data,SYNTHETIC_REFS,NOMINAL)
                self.assertEqual((result['status'],result['session'],result['pages'],result['assembly_refs']),
                    ('REFERENCE_ONLY',f'invented-closed-window-{seed}',2,3), result)
                self.assertEqual((result['board'],result['pcb'],result['page']),
                    (data['held'].requested.board,data['held'].requested.pcb,data['held'].requested.page))
                matches=result['endpoints']
                self.assertEqual([matches[n]['schematic']['point'] for n in ('R42','C51','U13')],[(30,61),(49,61),(73,61)])
                self.assertEqual([matches[n]['pcb']['owner'] for n in ('R42','C51','U13')],
                                 [f'primitive-{seed}-board-{k}' for k in ('r','c','u')])
                self.assertEqual(result['saved_group']['group'],'synth-midpoint-segments')
                self.assertEqual(matches['U13']['schematic']['unit'],'measured-label-only-unit')

    def test_each_coherently_renamed_uid_passes_and_stale_uid_fails(self):
        for i in range(3):
            with self.subTest(component=i):
                changed=tuple(f'alternate-uid-{i}' if i==k else u for k,u in enumerate(SYNTHETIC_UIDS))
                data=synthetic_cut(uids=changed)
                self.upstream_assembly(data)
                self.upstream_multipart(data,changed[2])
                self.reference(data,SYNTHETIC_REFS,NOMINAL)
                stale=rc.RCSelection(*SYNTHETIC_UIDS,data['selection'].midpoint)
                self.deny(data|{'selection':stale},None)

    def test_net_rename_requires_selected_new_net(self):
        data=synthetic_cut(midpoint='independent-midpoint-wire-name')
        self.upstream_assembly(data)
        upstream=self.upstream_multipart(data,data['selection'].input_uid)
        self.assertEqual(upstream['pins']['5']['pcb_pad']['net'],'independent-midpoint-wire-name')
        self.reference(data,SYNTHETIC_REFS,NOMINAL)
        stale=replace(data['selection'],midpoint=SYNTHETIC_NET)
        self.deny(data|{'selection':stale},'INPUT_5_NOT_SELECTED_NONINVERTING_INPUT')

    def test_ref_uid_net_and_equivalent_units_can_all_change_in_one_cut(self):
        refs=('R203','C307','U59')
        data=synthetic_cut(seed=61,refs=refs,uids=('next-cut-r','next-cut-c','next-cut-u'),
                           midpoint='new-runtime-midpoint',values=('6800Ω','1000nF'))
        self.reference(data,refs,('6800Ω','1000nF'))
        old=replace(rc.AWG_OFFSET_U13_5,midpoint=data['selection'].midpoint)
        self.deny(data|{'selection':old},None)

    def test_same_si_value_in_distinct_independently_coherent_unit_spellings(self):
        variants=(('6800Ω','1000nF'),('0.0068MΩ','1000000pF'),('6.8 kΩ','0.001mF'),('6800 Ω','1µF'))
        for values in variants:
            with self.subTest(values=values):
                self.reference(synthetic_cut(values=values),SYNTHETIC_REFS,values)

    def test_equivalent_value_on_one_original_does_not_replace_literal_witness(self):
        data=synthetic_cut(enet_value_overrides={('pcb',SYNTHETIC_UIDS[0]):'6800Ω'})
        self.upstream_assembly(data)
        self.deny(data,'BRANCH_LITERAL_OR_REFERENCE_TERMINAL_DIFFERS')

    def test_coherent_wrong_units_and_quantities_are_rejected(self):
        cases=(
          (('6.8kF','1uF'),'INVALID_COMPONENT_QUANTITY'),
          (('6.8kΩ','1uΩ'),'INVALID_COMPONENT_QUANTITY'),
          (('6.8Ω','1uF'),'UNEXPECTED_COMPONENT_QUANTITY'),
          (('6.8kΩ','1mF'),'UNEXPECTED_COMPONENT_QUANTITY'),
          (('6800.00000000000000001Ω','1uF'),'UNEXPECTED_COMPONENT_QUANTITY'),
          (('6.8kΩ','1.00000000000000000001uF'),'UNEXPECTED_COMPONENT_QUANTITY'),
        )
        for values,reason in cases:
            with self.subTest(values=values):
                data=synthetic_cut(values=values)
                self.upstream_assembly(data)
                self.deny(data,reason)

    def test_mixed_project_identity_and_true_initial_or_terminal_gaps(self):
        data=synthetic_cut()
        other=synthetic_cut(seed=29)
        self.deny(data|{'registration':other['registration']},'SINGLE_WINDOW_UNVERIFIED','outside the held window')
        wrong=replace(data['registration'],project_id=other['registration'].project_id)
        self.deny(data|{'registration':wrong},'SINGLE_WINDOW_UNVERIFIED','outside the held window')
        art=data['artifacts'];h=data['held']
        for role in ('PRE_SCH','POST_PCB','PAGE:'+h.page_order[-1]):
            with self.subTest(missing=role):
                self.deny(data|{'artifacts':{k:v for k,v in art.items() if k!=role}},'SINGLE_WINDOW_UNVERIFIED',role)
        ev=[e for e in event_fixture(h,art) if e['event']!='POST_PCB']
        gap,journal=bind(h,art,ev)
        self.deny(data|dict(held=gap,journal=journal),'SINGLE_WINDOW_UNVERIFIED','missing ordered live evidence: POST_PCB')

    def test_bound_archive_is_not_a_substitute_for_terminal_or_value_evidence(self):
        for fixture,why in ((dict(omit_pad_net=True),'INPUT_MULTIPART_UNVERIFIED'),
                            (dict(broken_wire=True),'SAVED_MIDPOINT_GROUP_NOT_UNIQUE_OR_DISCONNECTED'),
                            (dict(misplaced_pin=True),'SAVED_MIDPOINT_GROUP_NOT_UNIQUE_OR_DISCONNECTED'),
                            (dict(drop_electrical_value=True),'BRANCH_VALUE_MISSING'),
                            (dict(fourth_terminal=True),'ENET_MIDPOINT_ENDPOINT_SET_DIFFERS')):
            with self.subTest(fixture=fixture):
                data=synthetic_cut(**fixture)
                self.upstream_assembly(data)
                self.deny(data,why)

    def test_upstream_assembly_can_read_non_uid_enet_keys_but_multipart_cannot(self):
        data=synthetic_cut(uid_alias_keys=True)
        self.upstream_assembly(data)
        result=self.multipart_result(data,data['selection'].input_uid)
        self.assertEqual((result['status'],result['reason']),('UNVERIFIED','incomplete_multipart_observation'))
        self.deny(data,'INPUT_MULTIPART_UNVERIFIED')


if __name__=='__main__':
    unittest.main()
