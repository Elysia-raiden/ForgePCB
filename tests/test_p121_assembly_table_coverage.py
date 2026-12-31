"""Scoped synthetic coverage through the existing strict file inspection path."""
from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import csv, io, json
from forgepcb import native_files, native_file_strict, native_file_assembly_reconcile as bridge, assembly_reconcile

ROLES = ('bom.tsv', 'positions.tsv', 'assembly-bom.tsv', 'assembly-positions.tsv')
PATHS = ('bom_path', 'positions_path', 'assembly_bom_path', 'assembly_positions_path')

def h(raw): return sha256(raw).hexdigest()
def j(obj): return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
def record(kind, body, key=None):
    return j({'type':kind} if key is None else {'type':kind,'id':key,'ticket':1}) + b'||' + j(body) + b'|\n'
def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as target: target.write(raw)
    return path

def tsv(fields, rows):
    text=io.StringIO(newline=''); writer=csv.DictWriter(text,fieldnames=fields,delimiter='\t'); writer.writeheader();writer.writerows(rows)
    return text.getvalue().encode('utf-16')

def make(root, *, earlier=False, multi=False):
    root.mkdir(); native=root/'saved'; native.mkdir()
    # Four different objects, two fitted by machine; explicit independently declared roles.
    specs=[('J721','uid-old-721' if earlier else 'uid-new-721','P1','PKG-A','FIT','machine','B',-9 if earlier else -8,5,270),
           ('R722','uid-machine-722','2200','PKG-B','FIT','machine','T',10,0,0),
           ('L723','uid-hand-723','L','PKG-C','FIT','hand','T',3,-4,90),
           ('C724','uid-nofit-724','C','PKG-D','DNP',None,'B',1,5,0)]
    project='private-fixture-721'; revision='earlier' if earlier else 'present'; pcb='pcb721'; page='page721'
    profile={'pcbs':{pcb:{}}|({'adjacent':{}} if multi else {}),'sheets':{page:{}}}
    raw={'entry.eprj3':j({'name':project,'format':'folder','profile':profile}),
         'page.esch2':record('DOCHEAD',{'docType':'SCH_PAGE','uuid':page,'client':'fixture'}),
         'board.epcb2':record('DOCHEAD',{'docType':'PCB','uuid':pcb,'client':'fixture'})}
    parts, places, states, plan, bom, pos, mb, mp=[],{},[],[],[],[],[],[]
    for i,(ref,uid,value,pkg,state,method,face,x,y,a) in enumerate(specs):
        raw['board.epcb2']+=record('COMPONENT',{'x':x,'y':y,'angle':a,'locked':False,'layerId':1 if face=='T' else 2,'attrs':{'Designator':ref,'Unique ID':uid}},f'anchor-{i}')
        parts.append({'id':ref,'object_id':uid,'value':value,'pins':{'01':'a','1':'b'},'footprint':{'name':pkg}});places[ref]=[x,y,a]
        states.append({'object_id':uid,'state':state,'installation':method,'layer':face})
        plan.append({'object_id':uid,'designator':ref,'state':state,'installation':method,'included':method=='machine','pose':{'layer':face,'x_nm':x*25400,'y_nm':y*25400,'rotation_mdeg':a*1000}})
        common={'Designator':ref,'Value':value,'Footprint':pkg,'Unique ID':uid};b=common|{'Quantity':'1'};q=common|{'Mid X':f'{x}mil','Mid Y':f'{y}mil','Layer':face,'Rotation':str(a),'Pins':'2'};bom.append(b);pos.append(q)
        if method=='machine':mb.append(b);mp.append(q)
    for name,data in raw.items():put(native/name,data)
    sums={k:h(v) for k,v in raw.items()};fingerprint=h(j(sums));kinds={'entry.eprj3':('ENTRY',None),'page.esch2':('SCHEMATIC',page),'board.epcb2':('PCB',pcb)}
    identity=put(root/'identity.json',j({'format':'forgepcb.native-files-identity/1','project_id':project,'project_name':project,'revision':revision,'files':[{'relative_path':n,'role':r,'document_id':d,'sha256':sums[n]} for n,(r,d) in kinds.items()]}))
    coords={'frame':'native_top','length_unit':'mil','angle_unit':'deg'};variant='fixture-721';intent=put(root/'intent.json',j({'revision':fingerprint,'variant':variant,'parts':parts,'pcb':{'place':places},'assembly':{'revision':fingerprint,'variant':variant,'coordinates':coords,'items':states}}))
    bf=['Designator','Quantity','Value','Footprint','Unique ID'];pf=['Designator','Mid X','Mid Y','Layer','Rotation','Pins','Value','Footprint','Unique ID']
    tables={n:put(root/n,b) for n,b in zip(ROLES,[tsv(bf,bom),tsv(pf,pos),tsv(bf,mb),tsv(pf,mp)],strict=True)}
    # Fixture-only retained report shape; no issuer or export operation is represented.
    report=put(root/'report.json',j({'status':'PASS','scope':'timer_export_checks','release':'REVIEW','fingerprint':fingerprint,'assembly':{'source':'explicit','revision':fingerprint,'variant':variant,'coordinates':coords,'items':sorted(plan,key=lambda x:x['object_id'])},'assembly_parts':2,'files':{n:h(p.read_bytes()) for n,p in tables.items()}}))
    evidence={'format':'forgepcb.native-files-consumer-evidence/1','project_id':project,'revision':revision,'native_fingerprint':fingerprint,'editor':'fixture','frame':None,'pin_inventory':None,'netlists':None,'assembly_intent':{'source_id':'fixture-intent-holder','sha256':h(intent.read_bytes())},'verification_report':{'source_id':'fixture-report-holder','sha256':h(report.read_bytes())}}
    return dict(files=native_files.NativeFileSet(native/'entry.eprj3',(native/'page.esch2',),native/'board.epcb2'),identity=identity,intent=intent,report=report,evidence=put(root/'evidence.json',j(evidence)),evidence_obj=evidence,tables=tables,pos=pos,pf=pf,fingerprint=fingerprint)

def snapshot(root):
    return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mtime_ns,p.stat().st_ino) for p in root.rglob('*') if p.is_file()}

class AssemblyTableCoverage(TestCase):
    def check_case(self, scene, *, tables=None, report=None, evidence=None):
        carried=[]; original=bridge.read_reconciliation
        def capture(*args,**kw):
            value=original(*args,**kw);carried.append(value);return value
        chosen=scene['tables'] if tables is None else tables
        opts={k:chosen[r] for k,r in zip(PATHS,ROLES) if r in chosen}
        with patch.object(bridge,'read_reconciliation',side_effect=capture),patch.object(assembly_reconcile,'_read_table',wraps=assembly_reconcile._read_table) as parser:
            body=native_file_strict.inspect(scene['files'],required=('assembly-tables',),identity_path=scene['identity'],evidence_path=evidence or scene['evidence'],assembly_intent_path=scene['intent'],verification_report_path=report or scene['report'],**opts)
        domain=body['strict']['domains'][0]
        self.assertTrue({'physical_assembly','manufacturing','release'}<=set(domain['outside_scope']))
        if carried:
            self.assertEqual(len(carried),1);self.assertIs(carried[0]['authorizes_manufacturing'],False)
            self.assertEqual(domain['tables'],tuple({k:r[k] for k in ('table','binding','rows','expected')} for r in carried[0]['tables']))
        return body,domain,carried,parser.call_count
    def test_real_file_report_expected_observed_missing_old_wrong_identity(self):
        with TemporaryDirectory(prefix='p121-coverage-own-') as owned:
            root=Path(owned);present=make(root/'present');earlier=make(root/'earlier',earlier=True);multi=make(root/'multi',multi=True)
            bad=put(root/'wrong-uid.tsv',tsv(present['pf'],[present['pos'][0]|{'Unique ID':'unrelated-new-uid'},*present['pos'][1:]]));short=put(root/'missing-one.tsv',tsv(present['pf'],present['pos'][1:]));old_evidence=put(root/'old-reference.json',j(present['evidence_obj']|{'verification_report':{'source_id':'fixture-old-holder','sha256':h(earlier['report'].read_bytes())}}));before=snapshot(root)
            for kind,scene,tables,report,evidence,expected,reads in (
                ('current',present,None,None,None,'MATCH',4),
                ('missing-bom',present,{n:p for n,p in present['tables'].items() if n!='bom.tsv'},None,None,'UNVERIFIED',3),
                ('missing-machine-position',present,{n:p for n,p in present['tables'].items() if n!='assembly-positions.tsv'},None,None,'UNVERIFIED',3),
                ('wrong-uid',present,present['tables']|{'positions.tsv':bad},None,None,'MISMATCH',4),
                ('missing-row',present,present['tables']|{'positions.tsv':short},None,None,'MISMATCH',4),
                ('old-table',present,present['tables']|{'positions.tsv':earlier['tables']['positions.tsv']},None,None,'MISMATCH',4),
                ('old-report',present,earlier['tables'],earlier['report'],old_evidence,'MISMATCH',0),
                ('multi',multi,None,None,None,'UNVERIFIED',0),
            ):
                with self.subTest(kind=kind):
                    body,d,low,seen=self.check_case(scene,tables=tables,report=report,evidence=evidence);self.assertEqual((d['state'],seen),(expected,reads))
                    if kind=='multi':
                        self.assertEqual((body['state'],d['issues'][0]['reason'],low),('HOLD','exactly_one_declared_pcb_required',[]));self.assertNotIn('tables',d);continue
                    if kind=='old-report':
                        self.assertEqual(d['tables'],());self.assertEqual(d['issues'][0]['reason'],'candidate_version_mismatch');continue
                    self.assertEqual(body['identity_state'],'MATCH');self.assertEqual([r['expected'] for r in d['tables']],[4,4,2,2])
                    roles={r['table']:r for r in d['tables']}
                    if kind=='current':self.assertEqual([r['rows'] for r in roles.values()],[4,4,2,2]);self.assertTrue(all(r['binding']=='MATCH' for r in roles.values()))
                    if kind.startswith('missing-') and kind!='missing-row':
                        role='bom.tsv' if kind=='missing-bom' else 'assembly-positions.tsv';self.assertIsNone(roles[role]['rows']);self.assertEqual(roles[role]['binding'],'UNVERIFIED');self.assertTrue(any(x['reason']=='missing_table' and x['input']==role and x['file'] is None for x in d['issues']))
                    if kind in ('wrong-uid','missing-row','old-table'):
                        self.assertEqual(roles['positions.tsv']['binding'],'MISMATCH');self.assertEqual(roles['positions.tsv']['rows'],3 if kind=='missing-row' else 4)
                        reason='missing_part' if kind=='missing-row' else 'identity_mismatch';loc=next(r for r in d['issues'] if r['reason']==reason)
                        self.assertEqual((loc['input'],loc['object_id'],loc['object_ref'],loc.get('line')),('positions.tsv','uid-new-721','J721',None if kind=='missing-row' else 2));self.assertIsNotNone(loc['file'])
            self.assertEqual(snapshot(root),before)
    def test_existing_default_no_optional_table_read_and_exact_coverage_boundary(self):
        with TemporaryDirectory(prefix='p121-default-own-') as owned:
            root=Path(owned);scene=make(root/'default');before=snapshot(root)
            with patch.object(native_files,'_aux_source',wraps=native_files._aux_source) as paths,patch.object(bridge,'read_reconciliation',wraps=bridge.read_reconciliation) as read:
                baseline=native_files.inspect_retained(scene['files'],identity_path=scene['identity']).record();with_unused=native_files.inspect_retained(scene['files'],identity_path=scene['identity'],verification_report_path=scene['report'],**dict(zip(PATHS,scene['tables'].values(),strict=True))).record()
            self.assertEqual(baseline,with_unused);self.assertEqual([c.args[0] for c in paths.call_args_list],[scene['identity'],scene['identity']]);self.assertEqual(read.call_count,0);self.assertEqual(snapshot(root),before)
        base={'table':'bom.tsv','binding':'UNVERIFIED','rows':None}
        rows=tuple(base|{'expected':v} for v in (0,3,True,-1,'3',None,2.0))+(base,)
        self.assertEqual(native_file_strict._table_coverage({'tables':rows}),(base,)*len(rows))
        self.assertEqual(native_file_strict._table_coverage({'tables':rows},include_expected=True),(base|{'expected':0},base|{'expected':3},*(base for _ in range(len(rows)-2))))
