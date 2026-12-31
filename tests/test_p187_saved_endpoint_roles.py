"""P187 two self-owned synthetic saved endpoint cuts, no actual client."""
from pathlib import Path
from dataclasses import asdict
from tempfile import TemporaryDirectory
from contextlib import ExitStack,redirect_stdout,redirect_stderr
from hashlib import sha256
from unittest import TestCase,mock
from io import StringIO
import json,os,socket,subprocess
from forgepcb import __main__ as cli, native_files as nf, native_file_endpoints as ep, project, control,builder,transactions
import test_jlc_adapter as g

def wire(x):return json.dumps(x,ensure_ascii=False,separators=(',',':')).encode('utf8')
def sha(b):return sha256(b).hexdigest()
def put(p,b):
 p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(b)
NATIVE=('fixture.eprj3','board.epcb2','z-first.esch2','a-second.esch2')
KINDS=(('ENTRY',None),('PCB','board-id'),('SCHEMATIC','p'),('SCHEMATIC','added'))
ARMS=('a_default','a_strict','a_hard','b_default','b_strict','b_swap_roles','b_old_identity','b_no_inventory')
def source_doc(key,uid,ref,net,pins):return dict(version='2.0.0',projectId=net,components={key:dict(props={'Unique ID':uid,'Designator':ref,'Footprint':'PKG-8'},pinInfoMap={n:dict(number=n,net=v) for n,v in pins.items()})})

def fixture(root,realm):
 uid='p187-owner-'+realm; owner='p187-local-owner-'+realm; sch_owner='p187-sch-owner-'+realm;ref='P187-R61';net='OWN-N187';project_id='p187-only-'+realm; pname='P187-'+realm; out={}
 for v in ('a','b'):
  base=root/v;base.mkdir(); items=g.files(move=True,ref=ref,net=net); raw={}
  for i,(name,item) in enumerate(zip(NATIVE,items,strict=True)):
   if i==0:
    d=json.loads(item.raw);d['name']=pname;raw[name]=wire(d)
   else:raw[name]=item.raw.decode().replace(g.UID,uid).replace(g.PCB_ID,owner).replace(g.SCH_ID,sch_owner).encode()
  board=raw['board.epcb2']; lines=board.splitlines(keepends=True); outboard=[]
  for line in lines:
   h,b=line.split(b'||',1);head=json.loads(h);body=json.loads(b.strip().removesuffix(b'|'))
   if head['type']=='PAD_NET' and json.loads(head['id'])[2]=='01' and v=='b':
    body['padNet']='';line=wire(head)+b'||'+wire(body)+b'|\r\n'
   outboard.append(line)
  if v=='a':outboard.append(g.row('PAD_NET',['PAD_NET',owner,'002','e187'],dict(padNet=net),70).encode())
  raw['board.epcb2']=b''.join(outboard);pins=[dict(relative_path=name,role=role,document_id=doc,sha256=sha(raw[name])) for name,(role,doc) in zip(NATIVE,KINDS,strict=True)];fp=project.digest({x['relative_path']:x['sha256'] for x in pins})
  rev='P187-cut-'+v;idn=dict(format='forgepcb.native-files-identity/1',project_id=project_id,revision=rev,project_name=pname,files=pins)
  inv=g.expected_pins(rev,project=project_id,components=[dict(native_id=uid,package='PKG-8',pins=['01','1','002'])]).raw
  sch=source_doc('sch/key~187',uid,ref,project_id,{'01':net,'1':net,'002':net if v=='a' else 'ONLY-SCHEMATIC-002'})
  pcb=source_doc('pcb/key~187',uid,ref,project_id,{'01':net if v=='a' else '','1':net,**({'002':net} if v=='a' else {})})
  schraw=wire(sch);pcbraw=wire(pcb)
  def evidence(pr):return wire(dict(format='forgepcb.native-files-consumer-evidence/1',project_id=project_id,revision=rev,native_fingerprint=fp,editor='4.1.128',frame=asdict(g.FRAME),assembly_intent=None,pin_inventory=dict(source_id='owned-inventory-'+v,sha256=sha(inv)),netlists={'schematic':dict(source_id='owned-sch-'+v,sha256=sha(schraw)),'pcb':dict(source_id='owned-pcb-'+v,sha256=sha(pr))}))
  raw.update({'identity.json':wire(idn),'pin-inventory.json':inv,'schematic.json':schraw,'pcb.json':pcbraw,'evidence.json':evidence(pcbraw),'unselected-malformed.esch2':b'not selected, malformed sentinel P187'})
  if v=='a':
   hard=source_doc('pcb/key~187',uid,ref,project_id,{'01':'HARD-OTHER-NET','1':net,'002':net});hardraw=wire(hard);raw.update({'pcb-hard.json':hardraw,'evidence-hard.json':evidence(hardraw)})
  for name,b in raw.items():put(base/name,b)
  out[v]={'root':base,'raw_names':tuple(raw),'fp':fp,'uid':uid,'owner':owner,'rev':rev,'net':net,'pad_lines':[(i+1,json.loads(json.loads(line.split(b'||')[0])['id']),json.loads(line.split(b'||')[1].strip().removesuffix(b'|'))['padNet']) for i,line in enumerate(raw['board.epcb2'].splitlines()) if json.loads(line.split(b'||')[0])['type']=='PAD_NET']}
 return out

def stamps(scene):
 result={}
 for v,row in scene.items():
  for name in row['raw_names']:
   path=row['root']/name;b=path.read_bytes();s=path.stat();result[v+'/'+name]=(len(b),sha(b),s.st_mtime_ns,s.st_dev,s.st_ino)
 return result

def run(scene,label,logroot):
 version=label[0];row=scene[version];root=row['root'];strict=not label.endswith('default')
 identity=scene['a']['root']/'identity.json' if label=='b_old_identity' else root/'identity.json'; evidence=root/('evidence-hard.json' if label=='a_hard' else 'evidence.json')
 sch=root/('pcb.json' if label=='b_swap_roles' else 'schematic.json');pcb=root/('schematic.json' if label=='b_swap_roles' else 'pcb-hard.json' if label=='a_hard' else 'pcb.json'); inv=None if label=='b_no_inventory' else root/'pin-inventory.json'
 argv=['native-files','inspect','--entry',str(root/NATIVE[0]),'--pcb',str(root/NATIVE[1]),'--page',str(root/NATIVE[2]),'--page',str(root/NATIVE[3]),'--identity',str(identity),'--evidence',str(evidence),'--schematic-netlist',str(sch),'--pcb-netlist',str(pcb)]
 if inv is not None:argv.extend(['--pin-inventory',str(inv)])
 if strict:argv.extend(['--require','saved-endpoints'])
 before=stamps(scene);put(logroot/(label+'-argv.json'),wire(argv));seen=[];capture=[]; raw=[];projected=[];guard=[];read0=nf._read;ins0=nf._inspect;open0=Path.open
 allowed={root/name for name in NATIVE}|{identity,evidence,sch,pcb}|({inv} if inv else set())
 def read(base,key,identity):
  f=Path(base)/key;seen.append(str(f));assert f in allowed,('unexpected read',f);return read0(base,key,identity)
 def inspect(*args,**kw):
  report,snapshot=ins0(*args,**kw);capture.append(snapshot)
  native=(report.consumers or {}).get('endpoints',{}).get('native_endpoints',{})
  projected.append(native)
  if snapshot is not None and snapshot.matched_identity is not None:
   count=len(seen);raw.append(ep.read_saved_pcb_endpoints(snapshot));assert len(seen)==count
  return report,snapshot
 def noopen(path,*a,**kw):
  if path.name=='unselected-malformed.esch2':guard.append('sentinel');raise AssertionError('unselected sentinel read')
  return open0(path,*a,**kw)
 def deny(k):
  def no(*a,**kw):guard.append(k);raise AssertionError(k)
  return no
 stdout=StringIO();stderr=StringIO()
 with ExitStack() as st:
  for obj,key in ((Path,'iterdir'),(Path,'glob'),(Path,'rglob'),(transactions.Workspace,'_publish'),(os,'link'),(subprocess,'Popen'),(socket,'socket'),(control,'build'),(builder,'build'),(builder,'run')):st.enter_context(mock.patch.object(obj,key,side_effect=deny(key)))
  st.enter_context(mock.patch.object(nf,'_read',read));st.enter_context(mock.patch.object(nf,'_inspect',inspect));st.enter_context(mock.patch.object(Path,'open',noopen))
  with redirect_stdout(stdout),redirect_stderr(stderr):code=cli.main(argv)
 text=stdout.getvalue();put(logroot/(label+'-stdout.json'),text.encode());put(logroot/(label+'-stderr.txt'),stderr.getvalue().encode());actual=json.loads(text);after=stamps(scene);domain=None if not strict else actual['strict']['domains'][0]
 data={'label':label,'argv':argv,'code':code,'actual':actual,'raw_board':raw,'projected_native':projected,'read_calls':seen,'capture_count':len(capture),'guards':guard,'before':before,'after':after,'pad_lines':row['pad_lines'],'checks':[]}
 def ck(k,v):data['checks'].append([k,bool(v)])
 ck('preserve all source bytes/stat',before==after);ck('no unexpected reads or runtime',not guard and not any('unselected-malformed' in f for f in seen) and stderr.getvalue()=='');ck('current capture once',len(capture)==1)
 if label=='b_old_identity':
  ck('old held identity rejects',actual['identity_state']!='MATCH' and not raw and code==1)
 else:
  ck('identity exact current',actual['identity_state']=='MATCH' and actual['observed_fingerprint']==row['fp']);ck('one actual retained raw board',len(raw)==1 and raw[0]['state']=='READ')
  items=raw[0]['items'];pads={x['pin']:x for x in items};ck('literal raw owner/rows only',all(x['uid']==row['uid'] and x['owner_id']==row['owner'] and x['pad_net_source']['domain']=='PCB' for x in items));ck('literal pins not guessed',set(pads)==({'01','1','002'} if version=='a' else {'01','1'}));ck('source raw literal 01',pads['01']['pcb_pad_net']==(row['net'] if version=='a' else ''))
  ck('each original exact source line',all(any(i==x['pad_net_source']['line'] and key[2]==x['pin'] and key[3]==x['local_pad_id'] and net==x['pcb_pad_net'] for i,key,net in row['pad_lines']) for x in items))
  if strict:
   expected='MATCH' if label=='a_strict' else 'MISMATCH' if label=='a_hard' else 'UNVERIFIED';ck('legacy strict unchanged',domain['state']==expected and code==(0 if expected=='MATCH' else 1))
   if label=='a_hard':ck('real hard conflict retained',any(x['reason']=='pcb_pad_net_mismatch' and x['pin']=='01' for x in domain['issues']))
  else:
   ck('ordinary observed',code==0 and actual['state']=='OBSERVED' and 'strict' not in actual)
   native=actual['consumers']['endpoints']['native_endpoints'];ck('legacy native read states',native['state']==('READ' if version=='a' else 'UNKNOWN' if native['state']=='UNKNOWN' else 'UNVERIFIED'))
   if version=='b':ck('legacy did not invent endpoint from missing data',not native['components'] and any(gap['reason']=='missing_native_pin' for gap in native['gaps']))
 key='saved_pcb_empty_net_literals'
 supplement=projected[0].get(key) if projected else None
 if label in ('b_default','b_strict'):
  ck('actual correct role raw-only supplement',supplement is not None and supplement['scope']=='saved_pcb_pad_net_literal_only' and supplement['total']==1 and supplement['omitted']==0)
  item,=supplement['items']
  ck('only proven literal 01 never 002',item['role']=='saved_pcb' and item['uid']==row['uid'] and item['owner_id']==row['owner'] and item['pin']=='01' and item['pcb_pad_net']=='' and item['local_pad_id']=='e7' and item['location']=='board.epcb2:'+str(item['pad_net_source']['line']))
  if label=='b_default':ck('existing ordinary CLI public exact evidence',actual['consumers']['endpoints']['native_endpoints'][key]==json.loads(wire(supplement)))
  else:ck('strict output still no full consumers', 'consumers' not in actual and key not in actual)
 else:ck('no unsupported/other role disclosure',supplement is None)
 return data

class P187Ordinary(TestCase):
 def test_new_two_cuts(self):
  with TemporaryDirectory() as d:
   root=Path(d);scene=fixture(root,'ordinary');logroot=root/'log';logroot.mkdir()
   for arm in ARMS:
    d=run(scene,arm,logroot)
    for key,value in d['checks']:self.assertTrue(value,(arm,key,d['code'],d['actual'].get('strict'),d['raw_board']))