"""P192 real pure retained-window readers, entirely fictional independently held inputs."""
from dataclasses import asdict,replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from unittest import TestCase,mock
import json,os,socket,subprocess
from forgepcb import assembly_window_contract as win,assembly_cut as cut,assembly_workbook as wb,page_roles,control,builder,transactions
from test_assembly_window_contract import inputs,bind,event_fixture
from test_assembly_workbook import workbook,bom,bom_row,pnp,pnp_row

ARMS=('normal','bom_header','pnp_header','old_digest','missing_after_pnp','bound_qty','bound_coord','bad_archive')
HEADER_REASON='BOM/PNP header unsupported, reordered, duplicated or missing'
def wire(x):return json.dumps(x,ensure_ascii=False,separators=(',',':'),default=str).encode('utf8')
def sha(b):return sha256(b).hexdigest()
def put(path,raw):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as f:f.write(raw)

def fixture(label,realm):
 h,r,files,art=inputs();h=replace(h,session='p192-'+realm+'-'+label,copy_entry_path='/fixture/p192-'+realm+'-'+label+'/synthetic.eprj3');r=replace(r,session=h.session)
 files['support.md']=('own independent P192 retained window '+realm+' '+label).encode(); members=tuple(cut.Stamp(k,len(raw),sha(raw)) for k,raw in sorted(files.items()));h=replace(h,saved_members=members,saved_snapshot_sha256=sha(wire([[x.name,x.size,x.sha256] for x in members])))
 p_row=list(pnp_row(face='B',angle=270));p_row[3:7]=['4.250mm','-2.125mm','1.270mm','-2.540mm'];p_row=tuple(p_row)
 bom_header=tuple([wb.BOM_HEAD[1],wb.BOM_HEAD[0],*wb.BOM_HEAD[2:]])
 pnp_header=tuple([wb.PNP_HEAD[0],wb.PNP_HEAD[0],*wb.PNP_HEAD[2:]])
 if label=='bom_header':art['BOM']=workbook(bom_header,(bom_row(),))
 if label=='pnp_header':art['PNP']=workbook(pnp_header,(p_row,))
 if label=='bound_qty':art['BOM']=bom(bom_row(),bom_row(2,4,'R73'))
 if label=='bound_coord':art['PNP']=pnp((*p_row[:5],'P192-PRIVATE-INVALID-COORD',*p_row[6:]))
 if label=='bad_archive':art['PNP']=b'P192 synthetic unsupported non-zip archive'
 rows=event_fixture(h,art)
 if label=='missing_after_pnp':rows=[row for row in rows if row['event']!='AFTER_PNP']
 held,journal=bind(h,art,rows); extra={}
 if label=='old_digest':extra={'old-held-pnp.bin':art['PNP']};art=dict(art,PNP=workbook(pnp_header,(p_row,)))
 return held,r,files,art,journal,extra

def preserve(root,h,r,files,art,journal,extra):
 paths={**{'files/'+k:v for k,v in files.items()},**{'artifacts/'+k.replace(':','-')+'.bin':v for k,v in art.items()},**extra,'journal.json':journal,'held.json':wire(asdict(h)),'registration.json':wire(asdict(r))}
 for name,b in paths.items():put(root/name,b)
 return tuple(paths)
def current(root,names):
 out={}
 for name in names:
  p=root/name;s=p.stat();b=p.read_bytes();out[name]={'bytes':len(b),'sha256':sha(b),'device':s.st_dev,'inode':s.st_ino,'mtime_ns':s.st_mtime_ns}
 return out

def caught(fn):
 try:return {'result':fn(),'error':None,'private_header_role':None}
 except (wb.WorkbookError,cut.CutMismatch) as exc:return {'result':None,'error':dict(type=type(exc).__name__,text=str(exc),args=exc.args),'private_header_role':getattr(exc,'_source_header_role',None)}

def exercise(label,realm,root):
 h,r,files,art,journal,extra=fixture(label,realm);root.mkdir();names=preserve(root,h,r,files,art,journal,extra);before=current(root,names);count={}; timeline=[];blocked=[]
 def guard(k):
  def no(*a,**kw):blocked.append(k);raise AssertionError('unexpected '+k)
  return no
 def wrap(k,fn):
  def actual(*a,**kw):count[k]=count.get(k,0)+1;timeline.append(k);return fn(*a,**kw)
  return actual
 with ExitStack() as st:
  for obj,key in ((win,'_journal'),(page_roles,'review_board'),(wb,'compare_workbook_references'),(wb,'parse_bom'),(wb,'parse_pick_place')):st.enter_context(mock.patch.object(obj,key,wrap(key,getattr(obj,key))))
  for obj,key in ((control,'build'),(builder,'build'),(builder,'run'),(transactions.Workspace,'_publish'),(os,'link'),(subprocess,'Popen'),(socket,'socket')):st.enter_context(mock.patch.object(obj,key,side_effect=guard(key)))
  bound=caught(lambda:win.review_single_window(h,r,files=files,artifacts=art,journal=journal));bound_count=dict(count);bound_timeline=list(timeline);direct=ordinary=None;direct_calls=ordinary_calls=[]
  if label in ('bom_header','pnp_header','bad_archive'):
   role='BOM' if label=='bom_header' else 'PNP';fn=wb.parse_bom if role=='BOM' else wb.parse_pick_place
   direct=caught(lambda:fn(art[role]));direct_calls=timeline[len(bound_timeline):];start=len(timeline)
   scope={k:files[k] for k in {r.inventory.entry,*(d.path for d in r.inventory.documents)}}
   ordinary=caught(lambda:wb.compare_workbook_references(r,h.requested,scope,h.session,(art['PRE_SCH'],art['PRE_PCB']),bom_raw=art['BOM'],pnp_raw=art['PNP']));ordinary_calls=timeline[start:]
 after=current(root,names);data=dict(label=label,realm=realm,bound=bound,bound_count=bound_count,bound_timeline=bound_timeline,direct=direct,direct_calls=direct_calls,ordinary=ordinary,ordinary_calls=ordinary_calls,blocked=blocked,before=before,after=after,checks=[])
 def ck(k,v):data['checks'].append([k,bool(v)])
 ck('raw byte/entity/stat unchanged',before==after);ck('zero actual runtime',not blocked)
 if label=='normal':
  x=bound['result'];ck('reference only current bound',x and x['status']=='REFERENCE_ONLY' and x['cut_binding']=='MATCH_INDEPENDENT_WINDOW_ARTIFACTS');ck('no authority',x and all(x[k] is False for k in ('live_grant','engineering_approval','authorizes_write','authorizes_release')) and x['procurement_identity']==x['physical_identity']=='UNVERIFIED');ck('actual normal parse after barriers',bound_timeline[:3]==['_journal','review_board','compare_workbook_references'] and bound_count.get('parse_bom')==bound_count.get('parse_pick_place')==2)
 else:
  reason={'bom_header':HEADER_REASON+' [role=BOM]','pnp_header':HEADER_REASON+' [role=PNP]','old_digest':'single-window role digest mismatch: PNP','missing_after_pnp':'missing ordered live evidence: AFTER_PNP','bound_qty':'BOM quantity does not equal explicit designators [role=BOM, row=3]','bound_coord':'coordinate is not an mm literal of at most three decimals [role=PNP, row=2, column=Ref X, cell=F2]','bad_archive':'not a supported XLSX package'}[label]
  errtype='CutMismatch' if label=='old_digest' else 'WindowMismatch' if label=='missing_after_pnp' else 'WorkbookError';ck('actual first type/str/args exact',bound['error']==dict(type=errtype,text=reason,args=(reason,)))
  if label in ('old_digest','missing_after_pnp'):
   ck('zero parser/role/compare before exact gate',bound_count.get('parse_bom',0)==bound_count.get('parse_pick_place',0)==bound_count.get('review_board',0)==bound_count.get('compare_workbook_references',0)==0);ck('actual journal arrival',bound_count.get('_journal',0)==(1 if label=='missing_after_pnp' else 0))
  else:
   ck('bound actual stages before parser',bound_timeline[:3]==['_journal','review_board','compare_workbook_references'] and bound_count.get('parse_bom')==1 and bound_count.get('parse_pick_place',0)==(0 if label in ('bom_header','bound_qty') else 1))
  if label in ('bom_header','pnp_header','bad_archive'):
   original=HEADER_REASON if label.endswith('header') else 'not a supported XLSX package';expected=dict(type='WorkbookError',text=original,args=(original,));ck('direct and ordinary old exact error',direct['error']==ordinary['error']==expected);ck('actual verified header private provenance only',direct['private_header_role']==ordinary['private_header_role']==('BOM' if label=='bom_header' else 'PNP' if label=='pnp_header' else None));ck('actual direct isolated parser',direct_calls==['parse_bom' if label=='bom_header' else 'parse_pick_place']);ck('actual separate ordinary calls',ordinary_calls==(['compare_workbook_references','parse_bom'] if label=='bom_header' else ['compare_workbook_references','parse_bom','parse_pick_place']))
  ck('no illegal raw/private value, no guessed row or column', 'P192-PRIVATE-INVALID-COORD' not in str(bound['error']) and (label in ('bound_qty','bound_coord') or all(z not in str(bound['error']) for z in ('row=','column=','cell='))))
 return data

class P192Ordinary(TestCase):
 def test_new_independent_header_role(self):
  with TemporaryDirectory() as d:
   for label in ARMS:
    x=exercise(label,'ordinary',Path(d)/label)
    for k,v in x['checks']:self.assertTrue(v,(label,k,x['bound'],x['bound_timeline']))