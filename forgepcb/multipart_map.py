"""Retained cross-page part/pin attribution for one explicit repeated UID.

Caller must independently pin the native cut, the complete capture set and the
same-session export originals. No filesystem reads, live grant, library election,
physical verification or procurement claim. Keep empty literal nets and their pads.
"""
from hashlib import sha256
import json

from . import client_netlists, client_part, native_board_selection, native_files, page_roles, saved_symbol_pins


class _Gap(ValueError):
    pass


def _need(ok, code):
    if not ok:
        raise _Gap(code)


def _digest(raw):
    return sha256(raw).hexdigest()


def _rows(section):
    return [(n,h,r) for n,h,r in saved_symbol_pins._rows(section) if r is not None]


def _placement_markers(rows, owner, local):
    markers = {}
    for _, header, body in rows:
        if (header["type"] == "ATTR" and body.get("parentId") == owner
                and body.get("key") in ("Reuse Block", "Group ID")):
            client_part._owner_marker(markers, body, local(body))
    _need(all(markers.values()), "placement_owner_not_local_or_unique")


def _attr(rows, owner, key, local):
    found=[(n,r) for n,h,r in rows if h['type']=='ATTR' and r.get('parentId')==owner and r.get('key')==key]
    _need(len(found)==1, 'instance_attribute_not_unique')
    (n,val),=found
    _need(local(val) and native_files._label(val.get('value')), 'instance_attribute_not_local_literal')
    return val['value'],n


def _section_list(path, raw, uid, kind):
    return list(saved_symbol_pins._sections(((path,raw),),{uid:kind}))


def _local_document_row(body, kind, *, parent=None):
    return (type(body) is dict and body.get('docType',kind)==kind
            and body.get('partitionId') in (None,'') and body.get('lineGroup') in (None,'')
            and client_part._ungrouped(body.get('groupId')) and client_part._ungrouped(body.get('groupID'))
            and (body.get('parentId') in (None,'') if parent is None else body.get('parentId')==parent))


def _section(source, kind, uid):
    """Admit the root of exactly the document about to be consumed."""
    rows=[s for s in source if s[1]==uid]
    _need(len(rows)==1 and rows[0][0]==kind, 'document_definition_not_unique')
    section=rows[0]
    # A pinned carrier and unique UUID establish the selection, not the
    # section's ownership. Do not apply this test to unused embedded sections.
    first,head,body=next(saved_symbol_pins._rows(section),(None,{},None))
    _need(first==section[3] and head.get('type')=='DOCHEAD' and _local_document_row(body,kind)
          and body.get('docType')==kind and body.get('uuid')==uid
          and body.get('partId') in (None,''),kind.lower()+'_header_not_local')
    return section


def _symbol(section):
    rows=_rows(section)
    # The root was admitted by _section; check the owned rows separately.
    part_lines={}; pins={}
    for n,h,r in rows[1:]:
        kind=h['type']
        if kind=='PART':
            _need(_local_document_row(r,'SYMBOL') and r.get('partId') in (None,'')
                  and native_files._label(h['id']),'symbol_part_not_local')
            part_lines[h['id']]=n
        elif kind=='PIN':
            _need(_local_document_row(r,'SYMBOL') and native_files._label(h['id'])
                  and native_files._label(r.get('partId')),'symbol_pin_not_local')
            pins[h['id']]=(n,r['partId'])
    _need(1<len(part_lines)<=32 and 0<len(pins)<=256, 'multipart_symbol_shape_unverified')
    labels={}; names={}
    for n,h,r in rows[1:]:
        if h['type']!='ATTR' or r.get('key') not in ('Pin Number','Pin Name'):
            continue
        atom=r.get('parentId'); key=r['key']
        _need(atom in pins and r.get('partId')==pins[atom][1], 'pin_attribute_authority_mismatch')
        _need(_local_document_row(r,'SYMBOL',parent=atom),'symbol_pin_attribute_not_local')
        target=labels if key=='Pin Number' else names
        val=r.get('value')
        _need(atom not in target and type(val) is str and (not val and key=='Pin Name' or native_files._label(val)),
              'nonunique_or_nonliteral_pin_attribute')
        target[atom]=(n,val)
    _need(pins.keys()==labels.keys(), 'symbol_pin_number_missing')
    _need(len({label for _,label in labels.values()})==len(labels), 'symbol_physical_pin_overlap')
    units={unit:{} for unit in part_lines}
    for atom,(line,unit) in pins.items():
        _need(unit in units and native_files._label(unit), 'pin_without_saved_part')
        loc,label=labels[atom]
        x=dict(atom=atom,line=line,number_line=loc)
        if atom in names:
            x.update(display_name=names[atom][1],name_line=names[atom][0])
        units[unit][label]=x
    _need(all(units.values()),'empty_saved_part')
    return part_lines,units


def _placed_unit(page, owner, uid, ref, dev, sym):
    rows=_rows(page)
    distinct=[(n,r) for n,h,r in rows if h['type']=='COMPONENT' and h['id']==owner]
    _need(len(distinct)==1, 'page_component_not_unique')
    (line,body),=distinct
    inline=body.get('attrs',{})
    _need(type(inline) is dict and client_part._local_value_page(body) and body.get('parentId') in (None,'')
          and inline.get('Reuse Block') in (None,'')
          and client_part._ungrouped(inline.get('Group ID')), 'component_not_local_page_instance')
    _placement_markers(rows, owner, client_part._local_value_page)
    # The page's direct ATTRs are the only supported saved Device/Symbol links.
    # An equal inline reference is still an unsupported second declaration.
    _need(not {'Device','Symbol'}.intersection(inline)
          and all(inline.get(k) in (None,'[]') for k in ('Devices','Symbols')),
          'inline_page_definition_not_supported')
    for field,expected in (('Unique ID',uid),('Designator',ref),('Device',dev),('Symbol',sym)):
        actual,_=_attr(rows,owner,field,client_part._local_value_page)
        _need(actual==expected,'page_instance_export_identity_conflict')
    unit=body.get('partId')
    _need(native_files._label(unit),'saved_part_id_missing')
    return unit,line


def _board(source, board_id, uid, ref, dev, foot):
    primary=_section(source,'PCB',board_id); rows=_rows(primary)
    component=[(n,h['id'],r) for n,h,r in rows if h['type']=='COMPONENT' and r.get('attrs',{}).get('Unique ID')==uid]
    _need(len(component)==1,'physical_uid_not_unique')
    (n,owner,body),=component
    _need(native_files._reference_key(owner) and client_part._local_board_row(body) and body.get('parentId') in (None,'')
          and body['attrs'].get('Reuse Block') in (None,'') and client_part._ungrouped(body['attrs'].get('Group ID')),
          'physical_instance_not_local')
    _need('Symbol' not in body['attrs'] and body['attrs'].get('Symbols') in (None,'[]'),
          'inline_board_symbol_not_supported')
    _placement_markers(rows, owner, client_part._local_board_row)
    claims=[r for _,h,r in rows if h['type']=='ATTR' and r.get('key')=='Unique ID' and (r.get('parentId')==owner or r.get('value')==uid)]
    _need(len(claims)<=1 and all(r.get('parentId')==owner and r.get('value')==uid and client_part._local_board_row(r) for r in claims),
          'physical_uid_alias')
    attr_lines={}
    for field,wanted in (('Designator',ref),('Device',dev),('Footprint',foot)):
        value,loc=_attr(rows,owner,field,client_part._local_board_row)
        _need(value==wanted and body['attrs'].get(field,value)==value, 'physical_binding_export_conflict')
        attr_lines[field]=loc

    footprint=_section(source,'FOOTPRINT',foot)
    pads={}
    for line,h,r in _rows(footprint):
        if h['type']!='PAD':
            continue
        _need(_local_document_row(r,'FOOTPRINT'),'footprint_pad_not_local')
        number=r.get('num')
        _need(native_files._label(number) and number not in pads and native_files._reference_key(h['id']), 'footprint_pad_number_ambiguous')
        pads[number]=(h['id'],line)
    _need(bool(pads), 'no_saved_physical_pads')
    terminals={}
    for line,h,r in rows:
        if h['type']!='PAD_NET':
            continue
        key=json.loads(h['id'])
        _need(type(key) is list and len(key)==4 and key[0]=='PAD_NET','invalid_pad_net_record')
        _,instance,number,local_pad=key
        if instance != owner:
            continue
        _need(client_part._local_board_row(r) and r.get('parentId') in (None,''),
              'physical_pad_net_not_local')
        _need(number in pads and local_pad==pads[number][0] and number not in terminals and type(r.get('padNet')) is str,
              'physical_pad_net_identity_conflict')
        terminals[number]=dict(local_pad=local_pad,pad_line=pads[number][1],pad_net_line=line,net=r['padNet'])
    _need(pads.keys()==terminals.keys(),'physical_pad_net_coverage_incomplete')
    return dict(owner=owner,component_line=n,attributes=attr_lines,footprint=foot,footprint_section_sha256=_digest(footprint[4])),terminals


def _review(registration, requested, members, session, originals, page_raws, page_digests, target_uid):
    _need(native_files._label(target_uid),'explicit_repeated_uid_required')
    _need(type(members) is dict and type(page_raws) is dict and type(page_digests) is dict, 'retained_inputs_required')
    members, page_raws, page_digests = members.copy(), page_raws.copy(), page_digests.copy()
    try:
        report=page_roles.review_board(registration,requested,members,session,originals,page_raws,page_digests)
    except ValueError:
        raise _Gap('board_census_unverified') from None
    board=report['board_census']
    repeated=board['repeated'].get(target_uid)
    _need(report['status']=='REFERENCE_ONLY' and type(repeated) is list and 1<len(repeated)<=32,
          'explicit_uid_not_repeated_in_checked_board')
    _need(len({page for page,_ in repeated})==len(repeated), 'duplicate_page_occurrence')

    project=registration.project_id
    exports=[client_netlists._read(raw,project)[0]['components'][target_uid] for raw in originals]
    a,b=(x['props'] for x in exports)
    _need(all(a[k]==b[k] for k in ('Unique ID','Designator','Device','Footprint')) and a['Unique ID']==target_uid,
          'export_identity_or_footprint_conflict')
    ref,dev,foot,sym=(a[k] for k in ('Designator','Device','Footprint','Symbol'))
    _need(all(native_files._label(x) for x in (ref,dev,foot,sym)) and b.get('Symbol',sym)==sym,
          'symbol_identity_unverified')

    paths={d.uid:d.path for d in registration.inventory.documents if d.role=='page' and d.parent==requested.sch}
    origins=[]; linkage={}; seen_units=set(); signature=None
    part_lines,definition=None,None
    for page_id,owner in repeated:
        path=paths[page_id]
        archive=members[path]
        source=_section_list(path,archive,page_id,'SCH_PAGE')
        page=_section(source,'SCH_PAGE',page_id)
        part,line=_placed_unit(page,owner,target_uid,ref,dev,sym)
        symbol=_section(source,'SYMBOL',sym)
        if signature is None:
            signature=symbol[4]
            part_lines,definition=_symbol(symbol)
        else:
            _need(signature==symbol[4], 'symbol_originals_differ_between_pages')
            # The parsed offsets of repeated copies must remain source relative; add each local origin.
        _need(part in definition and part not in seen_units, 'saved_part_id_absent_or_repeated')
        seen_units.add(part)
        shift=symbol[3]-origins[0]['symbol_header_line'] if origins else 0
        position=dict(page=page_id,file=path,source_sha256=_digest(archive),page_reply_sha256=page_digests[page_id],
                      local_id=owner,component_line=line,part_id=part,symbol_header_line=symbol[3],part_line=part_lines[part]+shift,
                      pin_numbers=sorted(definition[part]))
        origins.append(position)
        for number,point in definition[part].items():
            _need(number not in linkage,'duplicate_unit_pin_claim')
            origin={key:(v+shift if key.endswith('line') else v) for key,v in point.items()}
            linkage[number]=dict(page=page_id,local_id=owner,part_id=part,symbol_pin=origin)
    _need(seen_units==definition.keys(), 'multipart_placement_coverage_incomplete')

    pcb_doc,=(d for d in registration.inventory.documents if d.role=='pcb' and d.uid==requested.pcb)
    pcb=members[pcb_doc.path]
    physical,terminals=_board(_section_list(pcb_doc.path,pcb,requested.pcb,'PCB'),requested.pcb,target_uid,ref,dev,foot)
    maps=[x['pinInfoMap'] for x in exports]
    _need(all(m.keys()==linkage.keys()==terminals.keys() for m in maps),'physical_and_symbol_pin_coverage_conflict')
    for number,terminal in terminals.items():
        _need(all(m[number]['number']==number and type(m[number]['net']) is str and m[number]['net']==terminal['net'] for m in maps),
              'pin_number_or_net_export_conflict')
        linkage[number]['pcb_pad']=terminal
    physical.update(file=pcb_doc.path,source_sha256=_digest(pcb))
    return dict(status='REFERENCE_ONLY', target=dict(uid=target_uid,ref=ref),
                cut=dict(session=session,project_id=project,board=requested.board,schematic=requested.sch,pcb=requested.pcb,
                         entry_sha256=registration.inventory.entry_sha256,schematic_export_sha256=registration.schematic_sha256,
                         pcb_export_sha256=registration.pcb_sha256),
                symbol=dict(uuid=sym,raw_section_sha256=_digest(signature)),device=dev,placements=origins,physical=physical,
                pins={key:linkage[key] for key in sorted(linkage)}, literal_empty_net_count=sum(t['net']=='' for t in terminals.values()))


def review_multipart(registration, requested, members, session, originals, page_raws, page_digests, *, target_uid):
    """Report one exact saved partition; withhold all mapped pins on loss of evidence."""
    common=dict(scope='saved_multipart_pin_attribution_only',selected_library=None,procurement_identity='UNVERIFIED',
                engineering_approval=False,authorizes_write=False,authorizes_dispatch=False,authorizes_release=False)
    try:
        return common|_review(registration,requested,members,session,originals,page_raws,page_digests,target_uid)
    except _Gap as exc:
        return common|dict(status='UNVERIFIED',reason=str(exc))
    except (ValueError,TypeError,LookupError,AttributeError,ArithmeticError,RecursionError) as exc:
        return common|dict(status='UNVERIFIED',reason='incomplete_multipart_observation')
