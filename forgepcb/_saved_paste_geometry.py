"""Exact geometry internals; callers must first admit both retained saved cuts."""
from collections import Counter
from decimal import Decimal
from fractions import Fraction
import json

DRAW = {'ARC','BEZIER','CIRCLE','ELLIPSE','FILL','FPC_FILL','IMAGE','LAYER_FILL','LINE','OBJ','POLY','RECT','REGION','STRING','TEXT'}
DECORATION = {'CANVAS','ELE_PLACEHOLDER','LAYER','LAYER_PHYS','META','NET','PAD','PRIMITIVE','RULE','RULE_TEMPLATE','RULE_SELECTOR','ACTIVE_LAYER','ATTR'}
FILL_FIELDS = {'partitionId','groupId','netName','layerId','width','fillStyle','path','locked','zIndex','isBridgingCopper','networkList','refs'}


def duplicate_keys(rows):
    answer = {}
    for k, v in rows:
        if k in answer: raise ValueError('duplicate_json_key')
        answer[k] = v
    return answer


def reject_number(_): raise ValueError('invalid_numeric_token')


def obj(raw):
    return json.loads(raw,parse_float=Decimal,object_pairs_hook=duplicate_keys,parse_constant=reject_number)


def number(v):
    if type(v) not in (int,Decimal) or not Decimal(v).is_finite() or Decimal(v).copy_abs()>10**9:
        raise ValueError('non_exact_coordinate')
    d=Decimal(v); _,digits,exp=d.as_tuple()
    if len(digits)>40 or exp<-30:raise ValueError('non_exact_coordinate')
    return d


def compkey(k):
    if not isinstance(k,str) or not k:raise ValueError('invalid_id')
    if k.startswith('['):
        p=obj(k)
        level=p
        for _ in range(12):
            if any(type(x) not in (int,str,list) for x in level):raise ValueError('unsupported_composite_id')
            level=[j for x in level if type(x) is list for j in x]
            if not level:break
        else:raise ValueError('unsupported_composite_id')
        return json.dumps(p,separators=(',',':'),ensure_ascii=False)
    return k


def sections(raw):
    docs={}; owners=set(); seen=set(); active=None
    lines=raw.decode('utf-8-sig').split('\n')
    for line, text in enumerate(lines,1):
        text=text.removesuffix('\r')
        if not text:continue
        a, sep, b = text.partition('||')
        if not sep or (not b.endswith('|') and not (line==len(lines) and b.endswith('}') and not raw.endswith(b'\n'))):
            raise ValueError(f'invalid_saved_frame:{line}')
        hd=obj(a); typ=hd['type']; t=hd['ticket']
        if type(t) is not int or t<0 or 'pend' in hd or 'revoke' in hd or typ=='DELETE_DOC':raise ValueError('unsupported_native_lifecycle')
        payload=b.removesuffix('|');v=obj(payload) if payload else None
        if typ=='DOCHEAD':
            d,u=v['docType'],v['uuid']
            if d not in ('PCB','FOOTPRINT','DEVICE','SYMBOL','FONT','BLOB') or u in owners:raise ValueError('document_scope_unknown')
            owners.add(u);active=(d,u);docs[active]={};seen=set();continue
        if active is None:raise ValueError('missing_dochead')
        if active[0] not in ('PCB','FOOTPRINT'):continue
        k=compkey(hd['id']); stamp=(k,t); live=docs[active]
        if stamp in seen or k in live and typ!=live[k][0]:raise ValueError('conflicting_record_identity')
        seen.add(stamp)
        if not live.get(k) or t>live[k][1]:live[k]=(typ,t,line,v)
    return docs


def effective(rows,kind):
    return {k:r for k,r in rows.items() if r[0]==kind and r[3] is not None}


def evidence(doc,k,r):
    return {'document':doc,'native_object_id':k,'ticket':r[1],'line':r[2]}


def _mentions_layer(value, layer_id):
    # Invalid spellings still claim the reserved layer; they never become
    # accepted layer identities.
    return (value == layer_id
            or type(value) is str and value.strip().lstrip('0') == str(layer_id))


def _layer_issue(rows, layer_id, role, *, optional=False):
    expected_key=json.dumps(['LAYER',layer_id],separators=(',',':'))
    for key,row in effective(rows,'LAYER').items():
        if key == expected_key:
            continue
        # Native layer IDs are in the composite record key. A competing role
        # or alias is not equivalent to an old file with no declaration.
        decoded=obj(key) if key.startswith('[') else None
        key_alias=(type(decoded) is list and len(decoded)>=2 and decoded[0]=='LAYER'
                   and _mentions_layer(decoded[1],layer_id))
        attrs=row[3]
        body_alias=(type(attrs) is dict and
                    (attrs.get('layerType')==role or _mentions_layer(attrs.get('layerId'),layer_id)))
        if key_alias or body_alias:
            return 'ambiguous'
    if expected_key not in rows:
        return None if optional else 'not_bound'
    record=rows[expected_key]
    attrs=record[3]
    if (record[0]!='LAYER' or type(attrs) is not dict or attrs.get('layerType')!=role
            or attrs.get('use') is not True
            or ('layerId' in attrs and (type(attrs['layerId']) is not int or attrs['layerId']!=layer_id))):
        return 'not_bound'
    return None


def _check_layer_records(rows, document):
    """Require canonical layer keys within this carrier, never infer numeric aliases."""
    for key, record in rows.items():
        if record[0] != 'LAYER':
            continue
        pair = obj(key) if key.startswith('[') else None
        if (type(pair) is not list or len(pair) != 2 or pair[0] != 'LAYER'
                or type(pair[1]) is not int or pair[1] <= 0):
            raise ValueError('invalid_layer_record_key')
        attrs = record[3]
        if attrs is None:
            continue
        if (type(attrs) is not dict or attrs.get('docType', document) != document
                or attrs.get('partitionId') not in (None, '') or attrs.get('lineGroup') not in (None, '')
                or attrs.get('parentId') not in (None, '')
                or any(v not in (None, '') and not (type(v) is int and v == 0)
                       for v in (attrs.get('groupId'), attrs.get('groupID')))):
            raise ValueError('layer_owner_unbound')
        if 'layerId' in attrs and (type(attrs['layerId']) is not int or attrs['layerId'] != pair[1]):
            raise ValueError('layer_record_identity_conflict')


def enabled_paste(rows):
    issue=_layer_issue(rows,7,'TOP_PASTE_MASK')
    if issue=='ambiguous':
        raise ValueError('top_paste_layer_role_ambiguous')
    if issue:
        raise ValueError('top_paste_layer_not_bound')


def frame(rows):
    canvases=effective(rows,'CANVAS')
    if set(canvases)!={'CANVAS'}:raise ValueError('canvas_frame_unverified')
    body=canvases['CANVAS'][3]
    if any(number(body[k])!=0 for k in ('originX','originY')) or body.get('unit') not in ('mil','mm'):
        raise ValueError('canvas_frame_unverified')
    if any(k in body for k in ('angle','rotation','mirror','scale','transform','flip')):
        raise ValueError('canvas_frame_unverified')
    return body['unit']


def perimeter(path):
    if type(path) is not list or len(path)<9 or len(path)%2!=1 or path[2]!='L':
        raise ValueError('unsupported_aperture_path')
    x=path[:2]+path[3:]
    p=tuple((number(x[i]),number(x[i+1])) for i in range(0,len(x),2))
    if p[0]!=p[-1] or len(p)>129 or len(set(p[:-1]))!=len(p)-1:
        raise ValueError('unsupported_aperture_path')
    q=p[:-1]
    f=[tuple(map(Fraction,point)) for point in p]
    edges=list(zip(f,f[1:]))
    def orientation(a,b,c):return (b[0]-a[0])*(c[1]-a[1])-(b[1]-a[1])*(c[0]-a[0])
    def intersect(a,b,c,d):
        return (all(max(min(a[i],b[i]),min(c[i],d[i]))<=min(max(a[i],b[i]),max(c[i],d[i])) for i in (0,1))
                and orientation(a,b,c)*orientation(a,b,d)<=0 and orientation(c,d,a)*orientation(c,d,b)<=0)
    area=sum(a[0]*b[1]-a[1]*b[0] for a,b in edges)
    if not area or any(intersect(a,b,c,d) for i,(a,b) in enumerate(edges) for k,(c,d) in enumerate(edges)
                       if i+1<k and (i!=0 or k!=len(edges)-1)):
        raise ValueError('unsupported_aperture_path')
    f=f[:-1]
    # Remove an exactly collinear, interior subdivision. No tolerance or approximate interpolation.
    simple=[]
    for i,b in enumerate(f):
        a,c=f[i-1],f[(i+1)%len(f)]
        if orientation(a,b,c)==0:
            if not all(min(a[j],c[j])<=b[j]<=max(a[j],c[j]) for j in (0,1)):
                raise ValueError('unsupported_aperture_path')
        else:simple.append(q[i])
    q=tuple(simple)
    # Allow first-vertex rotation and winding, not silently reinterpolated arcs.
    return min(alt[i:]+alt[:i] for alt in (q,q[::-1]) for i in range(len(q)))


def footprint_shapes(rows,doc):
    enabled_paste(rows)
    _check_layer_records(rows, 'FOOTPRINT')
    shapes=[]
    for k,r in rows.items():
        typ,_,_,v=r
        if v is None:continue
        if typ in DECORATION:continue
        if typ not in DRAW:raise ValueError('unsupported_footprint_record')
        layer=v.get('layerId')
        if type(layer) is not int or v.get('layerIdReplacements'):raise ValueError('unresolved_drawing_layer')
        if layer!=7:continue
        if (typ!='FILL' or v.keys()-FILL_FIELDS or v.get('fillStyle')!='SOLID'
              or type(v.get('groupId',0)) is not int or v.get('groupId',0)!=0 or v.get('partitionId')
              or v.get('netName') not in (None,'') or v.get('refs') or v.get('networkList')
              or (v.get('isBridgingCopper') is not None and v.get('isBridgingCopper') is not False)):
            raise ValueError('unsupported_top_paste_primitive')
        width=number(v['width'])
        if width<0:raise ValueError('unsupported_aperture_width')
        shapes.append(((width,perimeter(v['path'])),evidence(doc,k,r)))
    if not shapes:raise ValueError('no_observed_explicit_apertures')
    return shapes


def prepare(raw,pcb):
    docs=sections(raw)
    if [u for d,u in docs if d=='PCB']!=[pcb]:raise ValueError('selected_pcb_scope_unknown')
    main=docs['PCB',pcb]; enabled_paste(main)
    return docs,pcb,frame(main),effective(main,'COMPONENT'),effective(main,'ATTR'),effective(main,'PAD_NET')


def _local_pcb_row(body):
    def ungrouped(value):
        return value in (None,'') or type(value) is int and value==0
    return (body.get('docType','PCB')=='PCB'
            and body.get('partitionId') in (None,'') and body.get('lineGroup') in (None,'')
            and ungrouped(body.get('groupId')) and ungrouped(body.get('groupID')))


def member(prepared,uid):
    docs,pcb,board_unit,components,attrs,term=prepared
    def inline(r):return r[3].get('attrs',{}).get('Unique ID')
    external=[r[3] for r in attrs.values() if r[3].get('key')=='Unique ID' and r[3].get('value')==uid]
    bindings=[(k,r) for k,r in components.items() if inline(r)==uid]
    if len(bindings)!=1:raise ValueError('uid_unresolved_or_ambiguous')
    owner,row=bindings[0]; body=row[3]; own=body['attrs']
    owner_external=[r[3] for r in attrs.values() if r[3].get('key')=='Unique ID' and r[3].get('parentId')==owner]
    if (any(a.get('parentId')!=owner or not _local_pcb_row(a) for a in external)
          or len(owner_external)>1 or any(a.get('value')!=uid for a in owner_external)):
        raise ValueError('uid_unresolved_or_ambiguous')
    group=body.get('groupId')
    if (type(body.get('layerId')) is not int or body['layerId']!=1 or body.get('partitionId')
          or (group not in (None,'') and (type(group) is not int or group!=0)) or own.get('Reuse Block')
          or any(body.get(k) is not None and body.get(k) is not False for k in ('mirror','isMirror','flip','reverse'))
          or body.get('layerIdReplacements') or body.get('scale') is not None or body.get('rotation') is not None):
        raise ValueError('unsupported_instance_transform')
    # A linked ATTR proves only its own ownership, never that of COMPONENT.
    if not _local_pcb_row(body) or body.get('parentId') not in (None,''):
        raise ValueError('component_owner_unbound')
    if _layer_issue(docs['PCB',pcb],1,'TOP',optional=True):
        raise ValueError('instance_top_layer_unverified')
    _check_layer_records(docs['PCB',pcb], 'PCB')
    pose=tuple(number(body[a]) for a in ('x','y','angle'))
    links=[r for r in attrs.values() if r[3].get('parentId')==owner and r[3].get('key')=='Footprint']
    if any(not _local_pcb_row(r[3]) for r in links):
        raise ValueError('footprint_link_unbound')
    copies=[r[3]['value'] for r in links]+([own['Footprint']] if 'Footprint' in own else [])
    if len(links)>1 or not copies or len(set(copies))!=1:raise ValueError('footprint_link_unbound')
    lib=copies[0]; fp=docs['FOOTPRINT',lib]; local_pads={}; nets={}
    if _layer_issue(fp,1,'TOP',optional=True):
        raise ValueError('footprint_top_layer_unverified')
    for k,r in effective(fp,'PAD').items():
        b=r[3]; no=b['num']
        if type(no) is not str or not no or no in local_pads or type(b['layerId']) is not int or b['layerId']!=1:
            raise ValueError('pad_identity_or_copper_role_unknown')
        local_pads[no]=(k,{x:v for x,v in b.items() if x!='zIndex'})
    for k,r in term.items():
        p=obj(k)
        if type(p) is not list or len(p)!=4 or p[0]!='PAD_NET':raise ValueError('malformed_pad_net_id')
        _,o,no,local=p
        if o!=owner:continue
        if no in nets or no not in local_pads or local_pads[no][0]!=local or type(r[3]['padNet']) is not str:
            raise ValueError('pad_net_identity_unknown')
        nets[no]=r[3]['padNet']
    if not local_pads or nets.keys()!=local_pads.keys():raise ValueError('pad_net_coverage_unknown')
    return {'pcb':pcb,'footprint':lib,'component':evidence(pcb,owner,row),'pose':pose,'units':(board_unit,frame(fp)),
            'pads':{n:(v[1],nets[n]) for n,v in local_pads.items()},'apertures':footprint_shapes(fp,lib)}


def exact(v):
    """Keep JSON bool and numbers distinct, including nested native pad fields."""
    if type(v) is dict:return tuple((k,exact(x)) for k,x in sorted(v.items()))
    if type(v) in (list,tuple):return tuple(exact(x) for x in v)
    return ('number',Decimal(v)) if type(v) in (int,Decimal) else (type(v).__name__,v)


def diff(before,after):
    if before['pose']!=after['pose']:raise ValueError('instance_pose_changed')
    if before['units']!=after['units']:raise ValueError('canvas_units_changed')
    l,r=(Counter(k for k,_ in x['apertures']) for x in (before,after))
    def missing(x,c):
        for k,src in x['apertures']:
            if c[k]:
                c[k]-=1
                yield k,src
    return l!=r,tuple(missing(before,l-r)),tuple(missing(after,r-l))
