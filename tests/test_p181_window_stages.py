"""P181 own synthetic stage evidence. No special env or persistent output in normal unittest."""
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from unittest import TestCase,mock
import json,os,socket,subprocess
from forgepcb import assembly_window_contract as win, assembly_cut as cut, assembly_workbook as wb, page_roles, control,builder,transactions
from test_assembly_window_contract import inputs,bind,event_fixture
from test_assembly_workbook import bom,bom_row,pnp,pnp_row

ARMS=('normal','missing_after_pnp','wrong_pnp_role','wrong_after_pnp_role','missing_pnp','wrong_journal','bound_coord','bound_qty')
def wire(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'),default=str).encode('utf8')
def sha(x):return sha256(x).hexdigest()
def put(path,raw):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as f:f.write(raw)
def stamp(raw):return cut.Stamp('',len(raw),sha(raw))
def fixture(label,realm):
 h,r,files,art=inputs(); h=replace(h,session='p181-'+realm+'-'+label,copy_entry_path='/fixture/p181-'+realm+'-'+label+'/synthetic.eprj3');r=replace(r,session=h.session)
 files['support.md']=('independent retained P181 '+realm+' '+label).encode()
 members=tuple(cut.Stamp(k,len(raw),sha(raw)) for k,raw in sorted(files.items()))
 h=replace(h,saved_members=members,saved_snapshot_sha256=sha(wire([[x.name,x.size,x.sha256] for x in members])))
 item=list(pnp_row(face='B',angle=270));item[3:7]=['4.250mm','-2.125mm','1.270mm','-2.540mm'];
 if label=='bound_coord':item[5]='private-bad-unit-p181';art['PNP']=pnp(tuple(item))
 elif label=='bound_qty':art['BOM']=bom(bom_row(),bom_row(2,3,'R81'))
 rows=event_fixture(h,art)
 if label=='missing_after_pnp':rows=[e for e in rows if e['event']!='AFTER_PNP']
 if label=='wrong_pnp_role':
  target=next(e for e in rows if e['event']=='PNP');other=next(e for e in rows if e['event']=='BOM');target['method']=other['method'];target['artifact']=other['artifact']
 if label=='wrong_after_pnp_role':
  target=next(e for e in rows if e['event']=='AFTER_PNP'); target['snapshot_sha256']=sha(b'other independent synthetic scope')
 held,journal=bind(h,art,rows)
 if label=='missing_pnp':art={k:v for k,v in art.items() if k!='PNP'}
 if label=='wrong_journal':journal+=b' '
 return held,r,files,art,journal

def preserve(root,files,art,journal,h,r):
 paths={}
 for name,data in files.items():paths['files/'+name]=data
 for name,data in art.items():paths['artifacts/'+name.replace(':','-')+'.bin']=data
 paths['journal.json']=journal;paths['held.json']=wire(asdict(h));paths['registration.json']=wire(asdict(r))
 for name,b in paths.items():put(root/name,b)
 return list(paths)
def current(root,names):
 out={}
 for name in names:
  p=root/name;s=p.stat();b=p.read_bytes();out[name]=dict(bytes=len(b),sha256=sha(b),device=s.st_dev,inode=s.st_ino,mtime_ns=s.st_mtime_ns)
 return out

def exercise(label,realm,root):
 h,r,files,art,journal=fixture(label,realm);root.mkdir(); names=preserve(root,files,art,journal,h,r); before=current(root,names);count={};blocked={};timeline=[]
 def guard(k):
  def zero(*a,**kw):blocked[k]=blocked.get(k,0)+1;raise AssertionError('unexpected '+k)
  return zero
 def wrap(k,fn):
  def actual(*a,**kw): count[k]=count.get(k,0)+1;timeline.append(k);return fn(*a,**kw)
  return actual
 with ExitStack() as st:
  for obj,key in ((win,'_journal'),(page_roles,'review_board'),(wb,'compare_workbook_references'),(wb,'parse_bom'),(wb,'parse_pick_place')):
   st.enter_context(mock.patch.object(obj,key,wrap(key,getattr(obj,key))))
  for obj,key in ((control,'build'),(builder,'build'),(builder,'run'),(transactions.Workspace,'_publish'),(os,'link'),(subprocess,'Popen'),(socket,'socket')):
   st.enter_context(mock.patch.object(obj,key,side_effect=guard(key)))
  result=None;error=None
  try:result=win.review_single_window(h,r,files=files,artifacts=art,journal=journal)
  except (wb.WorkbookError,cut.CutMismatch) as e:error={'type':type(e).__name__,'text':str(e),'args':e.args}
 after=current(root,names); data=dict(label=label,realm=realm,result=result,error=error,counts=count,timeline=timeline,blocked=blocked,before=before,after=after,checks=[])
 def ck(k,v):data['checks'].append([k,bool(v)])
 ck('same original bytes/entity/stat',before==after); ck('zero external/call grants',not blocked)
 if label=='normal':
  ck('reference only',result and result['status']=='REFERENCE_ONLY' and result['cut_binding']=='MATCH_INDEPENDENT_WINDOW_ARTIFACTS')
  ck('no authority',result and all(result[k] is False for k in ('live_grant','engineering_approval','authorizes_write','authorizes_release')) and result['physical_identity']==result['procurement_identity']=='UNVERIFIED')
  ck('valid actual stages before parse',timeline[:3]==['_journal','review_board','compare_workbook_references'] and count.get('parse_bom')==count.get('parse_pick_place')==2)
 else:
  expect={'missing_after_pnp':'missing ordered live evidence: AFTER_PNP','wrong_pnp_role':'window evidence does not fit expected event: PNP; producer method does not match required PNP role','wrong_after_pnp_role':'window evidence does not fit expected event: AFTER_PNP; retained checkpoint snapshot mismatch','missing_pnp':'missing independently retained artifacts: PNP','wrong_journal':'independent window journal digest mismatch',
   'bound_coord':'coordinate is not an mm literal of at most three decimals [role=PNP, row=2, column=Ref X, cell=F2]','bound_qty':'BOM quantity does not equal explicit designators [role=BOM, row=3]'}[label]
  ck('actual first error',error and error['text']==expect and error['args']==(expect,) and result is None)
  if label.startswith('bound_'):
   ck('only bound parser after verified journal',timeline[:3]==['_journal','review_board','compare_workbook_references'] and count.get('parse_bom')==1 and count.get('parse_pick_place',0)==(1 if label=='bound_coord' else 0))
  else:
   ck('before downstream and parser',count.get('review_board',0)==count.get('compare_workbook_references',0)==count.get('parse_bom',0)==count.get('parse_pick_place',0)==0)
   ck('journal gate actually reached',count.get('_journal',0)==(0 if label=='missing_pnp' else 1))
  ck('no secret raw field or invented cell', 'private-bad-unit-p181' not in str(error) and (label.startswith('bound_') or all(x not in str(error) for x in ('row=','column=','cell='))))
 return data

class P181OrdinaryTests(TestCase):
 def test_new_scope_actual_read_gate(self):
  with TemporaryDirectory() as d:
   for label in ARMS:
    data=exercise(label,'ordinary',Path(d)/label)
    for key,ok in data['checks']:
     self.assertTrue(ok,(label,key,data['error'],data['timeline']))