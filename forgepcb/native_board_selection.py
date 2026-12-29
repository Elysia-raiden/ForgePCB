"""Select one board and its page from an explicitly pinned, immutable byte bundle."""
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import PurePosixPath
import json
import re
import unicodedata

LIMIT=12_000_000
ID=re.compile(r'(?:[0-9a-f]{16}|[0-9a-f]{32})\Z')
HASH=re.compile(r'[0-9a-f]{64}\Z')


class Rejected(ValueError): pass


def need(ok,reason):
    if not ok: raise Rejected(reason)


@dataclass(frozen=True, slots=True)
class Chain:
    page: str
    sch: str
    board: str
    pcb: str


@dataclass(frozen=True, slots=True)
class Document:
    role: str
    uid: str
    title: str
    parent: str
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Pin:
    """Supplied by an independent caller; never derived from the candidate project read."""
    request: Chain
    entry: str
    entry_sha256: str
    boards: tuple[tuple[str,str], ...]
    schematics: tuple[tuple[str,str,str], ...]
    documents: tuple[Document, ...]


def load_pin(doc):
    try:
        need(set(doc)=={'request','entry','entry_sha256','boards','schematics','documents'},'pin_shape')
        return Pin(Chain(**doc['request']),doc['entry'],doc['entry_sha256'],tuple(map(tuple,doc['boards'])),
                   tuple(map(tuple,doc['schematics'])),tuple(Document(**r) for r in doc['documents']))
    except (TypeError,KeyError) as e: raise Rejected('pin_shape') from e


def key(s):
    need(type(s) is str and 0<len(s)<=255 and s==s.strip() and s.isprintable(),'invalid_title')
    return unicodedata.normalize('NFC',s).casefold()


def rel(s, suffix):
    need(type(s) is str and len(s)<=600 and not any(c in s for c in '\\:\x00'),'invalid_path')
    p=PurePosixPath(s)
    need(not p.is_absolute() and p.as_posix()==s and p.suffix.lower()==suffix
         and '.' not in p.parts and '..' not in p.parts and all(key(v) for v in p.parts),'invalid_path')
    return p


def matches(p,x): return type(x) is str and p.fullmatch(x) is not None
def digest(raw): return sha256(raw).hexdigest()


def object_keys(rows):
    out={}
    for name,v in rows:
        need(name not in out,'duplicate_json_key')
        out[name]=v
    return out


def parsed(raw):
    try: return json.loads(raw,object_pairs_hook=object_keys,
        parse_constant=lambda value: need(False,'invalid_json_number'))
    except (ValueError,UnicodeError) as exc:
        if isinstance(exc,Rejected): raise
        raise Rejected('invalid_json') from exc


def manifest(raw):
    m=parsed(raw)
    need(type(m) is dict and m.get('format')=='folder' and type(m.get('profile')) is dict,'entry_profile')
    p=m['profile']
    need(not p.get('panels'),'unsupported_panels')
    categories={}
    ids=set()
    for kind,title,parent in [('boards','title',None),('schematics','name','board'),
                              ('sheets','title','schematic_uuid'),('pcbs','title','board')]:
        src=p.get(kind)
        need(type(src) is dict and 0<len(src)<=64,'incomplete_manifest:'+kind)
        need(not ids.intersection(src),'duplicate_declared_uuid')
        ids.update(src)
        rows={}
        for uid,r in src.items():
            need(matches(ID,uid) and type(r) is dict and r.get('uuid')==uid,'declared_key_id_mismatch:'+kind)
            name=r.get(title)
            key(name)
            parent_uid=r.get(parent) if parent else None
            need(parent is None or matches(ID,parent_uid),'invalid_parent:'+kind)
            rows[uid]=(name,parent_uid)
        # Page titles are local to their schematic, not global identifiers.
        names = {(parent_uid if kind == 'sheets' else None, key(name))
                 for name, parent_uid in rows.values()}
        need(len(names) == len(rows), 'duplicate_title:' + kind)
        categories[kind]=rows
    b,s,pg,pcb=(categories[n] for n in ('boards','schematics','sheets','pcbs'))
    need(2<=len(b)==len(s)==len(pcb),'multi_board_scope_only')
    need({v[1] for v in s.values()}==set(b)=={v[1] for v in pcb.values()},'board_coverage_ambiguous')
    need({v[1] for v in pg.values()}==set(s),'schematic_page_coverage_ambiguous')
    return b,s,pg,pcb


def native(raw,doc,declared_uids):
    wanted='PCB' if doc.role=='pcb' else 'SCH_PAGE'
    active=False;primary=None;meta=None;ids=set()
    for n,line in enumerate(raw.splitlines(),1):
        if not line.strip(): continue
        h,delimiter,b=line.partition(b'||')
        need(delimiter,'native_frame:'+doc.path)
        header=parsed(h)
        need(type(header) is dict and type(header.get('type')) is str,'native_header:'+doc.path)
        if header['type']=='DOCHEAD':
            body=parsed(b.removesuffix(b'|'))
            need(type(body) is dict and type(body.get('docType')) is str and type(body.get('uuid')) is str,
                 'native_dochead:'+doc.path)
            identity=body['uuid']; key(identity)
            need(identity not in ids,'repeated_native_dochead_uuid:'+doc.path)
            ids.add(identity)
            typ=body.get('docType')
            active=(typ==wanted)
            if active:
                need(primary is None and matches(ID,identity),'duplicate_or_invalid_primary:'+doc.path)
                primary=(identity,n)
            else:
                need(typ not in {'PCB','SCH_PAGE'} and identity not in declared_uids,'foreign_primary:'+doc.path)
        elif active and header['type']=='META':
            need(meta is None,'duplicate_primary_meta:'+doc.path)
            meta=(parsed(b.removesuffix(b'|')),n)
    need(primary is not None and meta is not None and primary[0]==doc.uid,'primary_identity_mismatch:'+doc.path)
    body,meta_line=meta
    field='board' if doc.role=='pcb' else 'schematic'
    need(type(body) is dict and (body.get('title'),body.get(field))==(doc.title,doc.parent),'primary_meta_binding_mismatch:'+doc.path)
    return dict(path=doc.path,role=doc.role,uid=doc.uid,title=doc.title,parent=doc.parent,
                dochead_line=primary[1],meta_line=meta_line,sha256=doc.sha256,bytes=len(raw))


def select_bytes(*, requested, independent, members):
    need(type(independent) is Pin and type(requested) is Chain,'explicit_pin_and_request_required')
    need(all(matches(ID,v) for v in asdict(requested).values()) and requested==independent.request,'request_pin_mismatch')
    entry=rel(independent.entry,'.eprj3')
    need(len(entry.parts)==1 and matches(HASH,independent.entry_sha256),'entry_pin')
    docs=independent.documents
    need(type(docs) is tuple and 1<=len(docs)<=128 and all(type(d) is Document and d.role in ('page','pcb')
         and matches(ID,d.uid) and matches(ID,d.parent) and matches(HASH,d.sha256) for d in docs),'document_pins')
    paths=[independent.entry]+[rel(d.path,'.epcb2' if d.role=='pcb' else '.esch2').as_posix() for d in docs]
    need(len({unicodedata.normalize('NFC',p).casefold() for p in paths})==len(paths),'duplicate_pinned_path')
    need(len({d.uid for d in docs})==len(docs),'duplicate_pinned_document')
    need(type(members) is dict and set(members)==set(paths),'protected_inventory_mismatch')
    need(all(type(x) is bytes and 0<len(x)<=LIMIT for x in members.values()),'member_bounds')
    # Same-version authority covers the entry, every declared page, and every PCB.
    need(digest(members[independent.entry])==independent.entry_sha256,'entry_digest_mismatch')
    expected_hashes={d.path:d.sha256 for d in docs}
    for path,h in expected_hashes.items():
        need(digest(members[path])==h,'member_digest_mismatch:'+path)
    b,s,pg,pcs=manifest(members[independent.entry])
    board_rows=tuple(sorted((k,v[0]) for k,v in b.items())); sch_rows=tuple(sorted((k,*v) for k,v in s.items()))
    need(independent.boards==board_rows and independent.schematics==sch_rows,'independent_board_schematic_mismatch')
    for role,table in [('page',pg),('pcb',pcs)]:
        need({d.uid:(d.title,d.parent) for d in docs if d.role==role}==table,'independent_manifest_document_mismatch:'+role)
    p=requested
    need(p.page in pg and p.sch in s and p.board in b and p.pcb in pcs and pg[p.page][1]==p.sch
         and s[p.sch][1]==p.board and pcs[p.pcb][1]==p.board,'requested_chain_mismatch')
    observed={d.uid:native(members[d.path],d,set(b)|set(s)|set(pg)|set(pcs)) for d in docs}
    keep=sorted(set(observed)-{p.page,p.pcb})
    return dict(status='REFERENCE_ONLY',scope='pinned_multi_board_selection',requested=asdict(p),
                entry=dict(path=independent.entry,sha256=independent.entry_sha256),
                active=dict(page=observed[p.page],pcb=observed[p.pcb]),
                protected=[observed[uid] for uid in keep],authorizes_write=False,engineering_approval=False,
                authorizes_dispatch=False,authorizes_release=False)
