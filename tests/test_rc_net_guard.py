"""Parameterized local fork of the frozen portable generator; no altered product parsers."""

from dataclasses import replace
from decimal import Decimal
import json
import unittest
from io import BytesIO
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from forgepcb import assembly_cut as cut, assembly_window_contract as window, board_netlists
from forgepcb import multipart_map, native_board_selection as native, rc_bracketed_endpoint as rc
from test_assembly_window_contract import ROLE_ENUM, bind, f as focus
from test_assembly_workbook import bom, bom_row, pnp, pnp_row
from test_multipart_map import attr, digest, head, row, wire


def _record(kind, key, **body):
    return row(kind, key, body)


def _fixed_zip(raw):
    # Portable's XML writer uses the wall clock in ZIP headers. Keep its literal
    # XML bytes but remove that nondeterministic metadata in this synthetic fixture.
    output = BytesIO()
    with ZipFile(BytesIO(raw)) as source, ZipFile(output, "w") as target:
        for name in source.namelist():
            entry = ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            entry.create_system = 0
            entry.external_attr = 0o600 << 16
            target.writestr(entry, source.read(name), compress_type=ZIP_STORED)
    return output.getvalue()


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


def _schematic(uid, home, title, parts, *, wires=(), misplaced_pin=False):
    result=head('SCH_PAGE',uid)+_record('META','META',title=title,schematic=home)
    for key,p,unit,x,y,angle,_ in parts:
        result += _record('COMPONENT',key,partId=unit,x=x,y=y,rotation=angle,isMirror=False,yAxisDirection='up',attrs={})
        result += b''.join(attr(key,k,p[k]) for k in ('Unique ID','Designator','Device','Symbol'))
    if wires:
        result += _record('WIRE','synth-midpoint-segments',groupId='',locked=False,zIndex=1)
    for name,a,b in wires:
        result += _record('LINE',name,lineGroup='synth-midpoint-segments',startX=a[0],startY=a[1],endX=b[0],endY=b[1],yAxisDirection='up')
    if wires:
        # Both reference contacts are local named lines, distinct from the
        # midpoint. Keep these prerequisites identical in all five NET arms.
        for net, owner, a, b in (
            ('OFFSET', 'synthetic-offset-leg', (8,61), (16,61)),
            ('GND', 'synthetic-ground-leg', (49,34), (49,43)),
        ):
            result += _record('WIRE',owner,groupId='',locked=False)
            result += _record('LINE',owner+'-segment',lineGroup=owner,startX=a[0],startY=a[1],
                              endX=b[0],endY=b[1],yAxisDirection='up')
            result += row('ATTR',owner+'-name',dict(parentId=owner,key='NET',value=net,yAxisDirection='up'))
    for _,p,_,_,_,_,units in parts:
        result += _device(p) + _part(p,units,misplaced_pin and p['Designator']=='U13')
    return result


def _parts(uids, midpoint, *, refs, values, drop_electrical_value=False, fourth_terminal=False):
    r,c,u=uids
    def one(uid,ref,value):
        tag=ref.lower()
        return {'Unique ID':uid,'Designator':ref,'Value':value,'Device':'synth-dev-'+tag,
                'Symbol':'synth-sym-'+tag,'Footprint':'synth-foot-'+tag,'FootprintName':'test-land-'+tag}
    props = (one(r,refs[0],values[0]),one(c,refs[1],None if drop_electrical_value else values[1]),one(u,refs[2],'fixture-amplifier'))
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
            if omit_pad_net and p['Designator']=='U13' and pin=='5':
                continue
            result += _record('PAD_NET',['PAD_NET',owner,pin,'land-'+pin],padNet=net)
    for p,numbers in zip(props,nets,strict=True):
        result += head('FOOTPRINT',p['Footprint'])
        result += b''.join(_record('PAD','land-'+pin,num=pin) for pin in numbers)
        result += _device(p)
    return result


def _page_reply(h, page, sch, parts):
    rows=[]
    for owner,p,*_ in parts:
        uid,ref=p['Unique ID'],p['Designator']
        role=dict(filteredTypes=['COMPONENT'],getterMap=dict(getState_ComponentType=dict(kind='string',value='part'),
            getState_AddIntoBom=dict(kind='boolean',value=True),getState_AddIntoPcb=dict(kind='boolean',value=True)),
            source=dict(ok=True,primitiveId=owner,uid=uid,designator=ref,
                        propertyFields={'Add into BOM':'yes','Convert to PCB':'yes'}))
        rows.append(dict(id=owner,uid=uid,ref=ref,roleEvidence=role))
    group={name:dict(enumValue=enum,ids=[r['id'] for r in rows] if name=='COMPONENT' else []) for name,enum in ROLE_ENUM.items()}
    scope=focus(h,page)
    return wire(dict(ok=True,value=dict(before=scope,after=scope,project=h.project_id,tab=scope['tab'],barrier=True,
                           ready=list(h.page_order),text=sch.decode('utf-8'),rows=rows,rosterCount=len(rows),
                           roleCatalog=dict(groupQueries=group))))


def synthetic_cut(*, seed, uids, midpoint, refs, values, omit_pad_net=False, broken_wire=False,
                  drop_electrical_value=False, fourth_terminal=False, misplaced_pin=False, uid_alias_keys=False):
    props,units,nets=_parts(uids,midpoint,refs=refs,values=values,
                            drop_electrical_value=drop_electrical_value,fourth_terminal=fourth_terminal)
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
    docs=(('page',p,'load-and-pole',s,'sch/load.esch2',_schematic(p,s,'load-and-pole',output,wires=wire_ends,misplaced_pin=misplaced_pin)),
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
        br=list(bom_row(i,ref=de,footprint=foot))
        br[2]=br[5]=pr['Value'] or ''
        final_bom.append(tuple(br))
        r=list(pnp_row(ref=de,angle=0,footprint=foot)); mm=f'{Decimal(i)*Decimal("0.508")}mm'
        r[3:9]=[mm,mm,mm,mm,mm,mm]
        r[13]=r[14]=pr['Value'] or ''
        final_pnp.append(tuple(r))
    artifacts=dict(PRE_SCH=sch,POST_SCH=sch,PRE_PCB=board,POST_PCB=board,PCB_MIDDLE=board,
                   BOM=_fixed_zip(bom(*final_bom)),PNP=_fixed_zip(pnp(*final_pnp)))
    for page,source in ((p,output),(a,sibling)):
        artifacts['PAGE:'+page]=_page_reply(unbound,page,sch,source)
        artifacts['PAGE_SCH:'+page]=sch
    held,journal=bind(unbound,artifacts)
    return dict(held=held,registration=registration,files=files,artifacts=artifacts,journal=journal,
                selection=rc.RCSelection(*uids,midpoint))


MIDPOINT = "SYNTH_RETAINED_NET"
GROUP = "synth-midpoint-segments"
UIDS = ("synthetic-net-r", "synthetic-net-c", "synthetic-net-input")
REFS = ("R235", "C143", "U19")
CASES = {
    "anonymous": ((), "REFERENCE_ONLY"),
    "same_name_local": (((MIDPOINT, {}),), "REFERENCE_ONLY"),
    "different_name": ((("GND", {}),), "SAVED_NET_DECLARATION_CONFLICT"),
    "same_name_duplicate": (((MIDPOINT, {}), (MIDPOINT, {})), "SAVED_NET_DECLARATION_NOT_UNIQUE"),
    "same_name_foreign_partition": (((MIDPOINT, {"partitionId": "foreign-partition"}),), "SAVED_NET_DECLARATION_CONFLICT"),
}


def fixture_with_midpoint_labels(labels):
    args = synthetic_cut(seed=97, uids=UIDS, midpoint=MIDPOINT, refs=REFS, values=("6800Ω", "1000nF"))
    if not labels:
        return args
    path = "sch/load.esch2"
    raw = args["files"][path]
    rows = raw.splitlines(keepends=True)
    owners = [i for i,line in enumerate(rows) if
              (json.loads(line.partition(b"||")[0]).get("type"), json.loads(line.partition(b"||")[0]).get("id"))
              == ("WIRE", GROUP)]
    assert len(owners) == 1
    n = owners[0] + 1
    rows[n:n] = [row("ATTR", f"synthetic-midpoint-net-label-{i}",
                     dict(parentId=GROUP, key="NET", value=value, x=49, y=61, yAxisDirection="up")
                     | extra) for i,(value,extra) in enumerate(labels)]
    changed = b"".join(rows)
    files = args["files"] | {path:changed}
    held = args["held"]
    saved = tuple(cut.Stamp(k,len(v),digest(v)) for k,v in sorted(files.items()))
    snapshot = digest(wire([(s.name,s.size,s.sha256) for s in saved]))
    held,journal = bind(replace(held,saved_members=saved,saved_snapshot_sha256=snapshot),args["artifacts"])
    reg = args["registration"]
    docs = tuple(replace(doc,sha256=digest(changed)) if doc.path==path else doc for doc in reg.inventory.documents)
    reg = replace(reg,inventory=replace(reg.inventory,documents=docs))
    return args | dict(held=held,registration=reg,files=files,journal=journal)


def authority_closed(out):
    return all(out[k] is False for k in ("live_grant","engineering_approval","authorizes_write",
                                          "authorizes_dispatch","authorizes_release"))


class SavedRCCandidateNetTests(unittest.TestCase):
    def verify_case(self, name):
        declarations, expected = CASES[name]
        args = fixture_with_midpoint_labels(declarations)
        admitted = window.review_single_window(**{k:v for k,v in args.items() if k!="selection"})
        self.assertEqual(admitted["status"], "REFERENCE_ONLY")
        self.assertEqual(admitted["board_census"]["covered"], 3)
        result = rc.review_bracketed_rc(**args)
        self.assertTrue(authority_closed(result))
        if expected == "REFERENCE_ONLY":
            self.assertEqual((result["status"], result["midpoint"]), ("REFERENCE_ONLY", MIDPOINT))
            self.assertEqual({tuple(x) for x in result["complete_midpoint_endpoints"]},
                             set(zip(UIDS,("2","2","5"),strict=True)))
            self.assertEqual(result["actual_calculation"]["status"], "MISSING_EVIDENCE")
        else:
            self.assertEqual((result["status"], result.get("reason")), ("UNVERIFIED",expected), result)
            self.assertFalse({"endpoints","complete_midpoint_endpoints","actual_calculation"} & result.keys())

    def test_anonymous_selected_wire_keeps_reference(self):
        self.verify_case("anonymous")

    def test_matching_local_net_declaration_keeps_reference(self):
        self.verify_case("same_name_local")

    def test_conflicting_selected_net_declaration_withholds_endpoints(self):
        self.verify_case("different_name")

    def test_duplicate_matching_declarations_do_not_make_a_witness(self):
        self.verify_case("same_name_duplicate")

    def test_matching_declaration_from_foreign_partition_withholds_endpoints(self):
        self.verify_case("same_name_foreign_partition")


if __name__ == "__main__":
    unittest.main()
