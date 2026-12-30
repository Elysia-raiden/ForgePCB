"""Reference one explicitly named retained AWG RC endpoint, never an actual load model."""

from dataclasses import asdict, dataclass
from decimal import Decimal
import json
import re

from . import assembly_cut, assembly_window_contract as window, client_netlists, client_part, multipart_map as multipart
from . import saved_symbol_pins as native
from ._rc_reference import rc_measure


@dataclass(frozen=True)
class RCSelection:
    resistor_uid: str
    capacitor_uid: str
    input_uid: str
    midpoint: str
    # Legacy selections describe the post-edit AWG target. For other revisions
    # supply independently specified SI values, never inferred from the capture.
    expected_resistance_ohm: Decimal = Decimal("6800")
    expected_capacitance_f: Decimal = Decimal("1e-6")


AWG_OFFSET_U13_5 = RCSelection('gge1363', 'gge1364', 'gge1383', '$5N2829')


class _Missing(ValueError):
    pass


def _need(value, reason):
    if not value:
        raise _Missing(reason)


def _one(items, reason):
    values = list(items)
    _need(len(values) == 1, reason)
    return values[0]


def _rows(section):
    return [(line, h['type'], h.get('id'), body) for line, h, body in native._rows(section) if body is not None]


def _attr(rows, owner, name):
    return [(line, body) for line, kind, _, body in rows if kind == 'ATTR'
            and body.get('parentId') == owner and body.get('key') == name]


def _saved_value(rows, declared, sections, owner, body, *, local):
    direct = _attr(rows, owner, 'Value')
    attrs = body.get('attrs', {})
    _need(type(attrs) is dict and len(direct) + ('Value' in attrs) <= 1, 'SAVED_VALUE_AUTHORITY_AMBIGUOUS')
    if direct:
        line, a = direct[0]
        _need(local(a), 'SAVED_VALUE_NOT_LOCAL')
        return a['value'], line, 'instance_attr'
    if 'Value' in attrs:
        return attrs['Value'], None, 'instance_inline'
    device = multipart._section(sections, 'DEVICE', declared['Device'])
    line, _, _, meta = _one((row for row in _rows(device) if row[1] == 'META'), 'SAVED_DEVICE_META_AMBIGUOUS')
    definition = meta['attributes']
    _need(all(definition[k] == declared[k] for k in ('Symbol', 'Footprint')), 'SAVED_DEVICE_SCOPE_MISMATCH')
    return definition['Value'], line, 'device_default'


def _contact(section, page_rows, owner, pin, definition):
    line, _, _, body = _one((r for r in page_rows if r[1:3] == ('COMPONENT', owner)), 'SAVED_PAGE_OWNER_MISSING')
    _need(client_part._local_value_page(body) and body.get('parentId') in (None, '') and body.get('isMirror') is False
          and body.get('yAxisDirection') == 'up' and type(body.get('rotation')) is int
          and body['rotation'] in (0,90), 'SELECTED_PAGE_POSE_UNSUPPORTED')
    unit = body['partId']
    rows = _rows(section)
    _one((r for r in rows if r[1:3] == ('PART',unit)), 'SAVED_SYMBOL_PART_MISSING')
    number_line, _, _, number = _one((r for r in rows if r[1] == 'ATTR' and r[3].get('key') == 'Pin Number'
                                     and r[3].get('value') == pin and r[3].get('partId') == unit),
                                    'SAVED_SYMBOL_PIN_NUMBER_AMBIGUOUS')
    atom = number['parentId']
    pin_line, _, _, p = _one((r for r in rows if r[1:3] == ('PIN', atom) and r[3].get('partId') == unit),
                             'SAVED_SYMBOL_PIN_OWNER_MISMATCH')
    _need(multipart._local_document_row(number,'SYMBOL',parent=atom) and multipart._local_document_row(p,'SYMBOL')
          and p.get('yAxisDirection') == 'up' and all(type(x) is int for x in (body['x'],body['y'],p['x'],p['y'])),
          'SELECTED_PIN_COORDINATES_UNSUPPORTED')
    x,y = (p['x'],p['y']) if body['rotation'] == 0 else (-p['y'],p['x'])
    if definition is not None:
        _need((definition['part_id'],definition['symbol_pin']['atom'],definition['symbol_pin']['line'],
               definition['symbol_pin']['number_line']) == (unit,atom,pin_line,number_line), 'MULTIPART_SAVED_PIN_CONFLICT')
    return dict(owner=owner,component_line=line,unit=unit,symbol_pin=atom,pin_line=pin_line,
                pin_number_line=number_line,point=(body['x']+x,body['y']+y)), body


def _common_group(page_rows, points):
    groups = {}
    for line,kind,_,body in page_rows:
        if kind != 'LINE' or not isinstance(body.get('lineGroup'),str) or not body['lineGroup']:
            continue
        a,b = ((body[k+'X'],body[k+'Y']) for k in ('start','end'))
        if not all(type(x) is int for x in a+b) or not (a[0] == b[0] or a[1] == b[1]):
            continue
        groups.setdefault(body['lineGroup'],[]).append((line,a,b))
    complete = []
    for key, lines in groups.items():
        by_point = {}
        for line,a,b in lines:
            by_point.setdefault(a,[]).append((line,b))
            by_point.setdefault(b,[]).append((line,a))
        if not points <= by_point.keys():
            continue
        pending = [min(points)]; visited = set(); used = set()
        while pending:
            p = pending.pop()
            if p in visited:
                continue
            visited.add(p)
            for line, other in by_point[p]:
                used.add(line)
                if other not in visited:
                    pending.append(other)
        if points <= visited:
            complete.append((key, [line for line in lines if line[0] in used]))
    return _one(complete,'SAVED_MIDPOINT_GROUP_NOT_UNIQUE_OR_DISCONNECTED')


def _local_wire_geometry(body):
    return (body.get('docType','SCH_PAGE') == 'SCH_PAGE' and body.get('partitionId') in (None,'')
            and body.get('parentId') in (None,'')
            and all(client_part._ungrouped(body.get(k)) for k in ('groupId','groupID'))
            and body.get('yAxisDirection','up') == 'up')


def _on_segment(point, a, b):
    x,y = point
    return (min(a[0],b[0]) <= x <= max(a[0],b[0]) and min(a[1],b[1]) <= y <= max(a[1],b[1])
            and (x-a[0])*(b[1]-a[1]) == (y-a[1])*(b[0]-a[0]))


def _check_net_label(page_rows, group, expected):
    # A line group may be anonymous. An explicit label is separate evidence:
    # never invent a label from an export or let it override a conflicting one.
    wire = _one((row for _, kind, owner, row in page_rows
                 if kind == 'WIRE' and owner == group), 'SAVED_MIDPOINT_WIRE_NOT_UNIQUE')
    attrs = wire.get('attrs', {})
    _need(type(attrs) is dict and 'NET' not in attrs, 'SAVED_NET_DECLARATION_CONFLICT')
    labels = [body for _, kind, _, body in page_rows if kind == 'ATTR'
              and body.get('parentId') == group and body.get('key') == 'NET']
    if not labels:
        return
    label = _one(labels, 'SAVED_NET_DECLARATION_NOT_UNIQUE')
    _need(_local_wire_geometry({k: v for k, v in label.items() if k != 'parentId'})
          and label.get('lineGroup') in (None, '', group)
          and label.get('value') == expected, 'SAVED_NET_DECLARATION_CONFLICT')


def _validate_wire_group(page_rows, group, segments):
    _need(all(r[3].get('yAxisDirection','up') == 'up' for r in page_rows if r[1] == 'CANVAS'),
          'SAVED_MIDPOINT_LINE_SCOPE_OR_AXIS_UNVERIFIED')
    wires = {r[2]:r[3] for r in page_rows if r[1] == 'WIRE'}
    if wires:
        _need(group in wires and _local_wire_geometry(wires[group]) and wires[group].get('lineGroup') in (None,''),
              'SAVED_MIDPOINT_LINE_SCOPE_OR_AXIS_UNVERIFIED')
    used = {n for n,_,_ in segments}
    for line,kind,_,body in page_rows:
        if kind != 'LINE' or body.get('lineGroup') != group:
            continue
        a,b = ((body[k+'X'],body[k+'Y']) for k in ('start','end'))
        _need(_local_wire_geometry(body) and all(type(x) is int for x in a+b) and a != b
              and (a[0] == b[0] or a[1] == b[1]),'SAVED_MIDPOINT_LINE_SCOPE_OR_AXIS_UNVERIFIED')
        # Shared endpoints were traversed above. Do not treat an unmodelled
        # interior-only branch as absent or silently add a topology rule.
        if line not in used:
            _need(not any(_on_segment(a,c,d) or _on_segment(b,c,d) or _on_segment(c,a,b) or _on_segment(d,a,b)
                          for _,c,d in segments),'SAVED_MIDPOINT_LINE_ATTACHMENT_UNVERIFIED')


def _saved_pin_contacts(sections, page_rows, roles, segments):
    """Re-enumerate contact identities from saved placements and symbol atoms.

    Orthogonal non-mirrored local poses bound this census. Other placements
    are never made eligible for RC selection, and an unknown pin is not NC.
    """
    role_by_owner = {r['id']:r for r in roles}
    symbols = {}
    references, owner_markers = {}, {}
    why = 'SAVED_MIDPOINT_CONTACT_CENSUS_UNVERIFIED'
    for _,kind,_,body in page_rows:
        if kind == 'ATTR':
            if body.get('key') == 'Symbol':
                references.setdefault(body.get('parentId'),[]).append(body)
            elif body.get('key') in ('Reuse Block','Group ID'):
                owner_markers.setdefault(body.get('parentId'),[]).append(body)
    attached = set()
    for _,kind,owner,body in page_rows:
        if kind != 'COMPONENT':
            continue
        role = role_by_owner[owner]
        attrs = body.get('attrs', {})
        angle = body.get('rotation')
        _need(type(attrs) is dict and client_part._local_value_page(body) and body.get('parentId') in (None,'')
              and body.get('isMirror') is False and (body.get('mirror') is None or body['mirror'] is False)
              and body.get('yAxisDirection') == 'up' and type(angle) is int and angle in (0,90,180,270)
              and all(type(body.get(k)) is int for k in ('x','y')) and attrs.get('Reuse Block') in (None,'')
              and client_part._ungrouped(attrs.get('Group ID')) and 'Symbol' not in attrs
              and attrs.get('Symbols') in (None,'[]'),why)
        markers = {}
        for marker in owner_markers.get(owner,()):
            client_part._owner_marker(markers,marker,client_part._local_value_page(marker))
        _need(all(markers.values()),why)
        ref = _one(references.get(owner,()),why)
        _need(client_part._local_value_page(ref),why)
        sym = ref['value']
        if sym not in symbols:
            rows = _rows(multipart._section(sections,'SYMBOL',sym))
            parts = {key for _,k,key,b in rows if k == 'PART' and multipart._local_document_row(b,'SYMBOL')}
            pins = {}
            for _,k,key,b in rows:
                if k == 'PIN':
                    _need(b.get('partId') in parts and multipart._local_document_row(b,'SYMBOL')
                          and b.get('yAxisDirection') == 'up' and all(type(b.get(axis)) is int for axis in ('x','y')),why)
                    pins.setdefault(b['partId'],[]).append((key,b['x'],b['y']))
            symbols[sym] = parts,pins
        parts,pins = symbols[sym]
        unit = body['partId']
        local = pins.get(unit,())
        _need(unit in parts,why)
        if not local:
            _need(role['uid'] is None and role['ref'] is None and role['roleEvidence']['filteredTypes'] == ['DRAWING'],why)
        for atom,x,y in local:
            dx,dy = ((x,y),(-y,x),(-x,-y),(y,-x))[angle//90]
            point = body['x']+dx,body['y']+dy
            if any(_on_segment(point,a,b) for _,a,b in segments):
                attached.add((owner,atom))
    return attached


def _terminal(pcb_rows, sections, props, owner, pin, net):
    instance_line, _, primitive, b = _one((r for r in pcb_rows if r[1] == 'COMPONENT'
                                   and r[3].get('attrs', {}).get('Unique ID') == props['Unique ID']), 'SAVED_PCB_UID_AMBIGUOUS')
    _need(primitive == owner and client_part._local_board_row(b) and b.get('parentId') in (None,''), 'PCB_ROSTER_OWNER_CONFLICT')
    footprint = multipart._section(sections,'FOOTPRINT',props['Footprint'])
    pad_line, _, pad, pad_body = _one((r for r in _rows(footprint) if r[1] == 'PAD' and r[3].get('num') == pin),
                                      'FOOTPRINT_PAD_NUMBER_AMBIGUOUS')
    _need(multipart._local_document_row(pad_body,'FOOTPRINT'),'FOOTPRINT_PAD_NOT_LOCAL')
    terminal_rows = ((n,json.loads(k),body) for n,kind,k,body in pcb_rows if kind == 'PAD_NET')
    pad_net_line, key, net_body = _one((r for r in terminal_rows if r[1][1:3] == [owner,pin]),'SAVED_PAD_NET_NOT_UNIQUE')
    _need(key == ['PAD_NET',owner,pin,pad] and net_body.get('padNet') == net and client_part._local_board_row(net_body)
          and net_body.get('parentId') in (None,''),'SAVED_PAD_NET_CONFLICT')
    return dict(owner=owner,component_line=instance_line,local_pad=pad,pad_line=pad_line,pad_net_line=pad_net_line,net=net), b


def _reference_name_local(body):
    return client_part._local_value_page(body) and body.get('yAxisDirection','up') == 'up'


def _saved_reference_leg(sections, page_rows, runtime_rows, contact, expected_net, midpoint_contacts):
    """Bind one pin's own saved geometry to its same-page explicit net name."""
    point = contact['point']
    wire_gap = 'SAVED_SCH_REFERENCE_WIRE_UNVERIFIED'
    net_gap = 'SAVED_SCH_REFERENCE_NET_UNVERIFIED'
    point_gap = 'SAVED_SCH_REFERENCE_POINT_MARKER_UNVERIFIED'
    try:
        group,segments = _common_group(page_rows,{point})
    except _Missing:
        raise _Missing(wire_gap) from None
    # The group must be unique at this terminal even when a competing line
    # passes through it at an interior point instead of a graph vertex.
    touching = set()
    for _,kind,_,body in page_rows:
        if kind != 'LINE':
            continue
        a,b = ((body.get(k+'X'),body.get(k+'Y')) for k in ('start','end'))
        if all(type(x) is int for x in a+b) and _on_segment(point,a,b):
            candidate = body.get('lineGroup')
            _need(type(candidate) is str and candidate,wire_gap)
            touching.add(candidate)
    _need(touching == {group},wire_gap)
    wire_line,_,_,wire = _one((r for r in page_rows if r[1:3] == ('WIRE',group)),wire_gap)
    _need(_local_wire_geometry(wire) and wire.get('lineGroup') in (None,'')
          and all(r[3].get('yAxisDirection','up') == 'up' for r in page_rows if r[1] == 'CANVAS'),wire_gap)
    wire_attrs = wire.get('attrs',{})
    _need(type(wire_attrs) is dict and 'NET' not in wire_attrs,net_gap)
    label_line,label = _one(_attr(page_rows,group,'NET'),net_gap)
    _need(_reference_name_local(label) and label.get('value') == expected_net,net_gap)
    point_only = any(a == b for _,a,b in segments)
    if point_only:
        raw_lines = [(n,b) for n,k,_,b in page_rows if k == 'LINE' and b.get('lineGroup') == group]
        _need(len(raw_lines) == len(segments) == 1 and segments[0][1:] == (point,point)
              and _local_wire_geometry(raw_lines[0][1]),point_gap)
    else:
        try:
            _validate_wire_group(page_rows,group,segments)
        except _Missing:
            raise _Missing(wire_gap) from None

    attached = _saved_pin_contacts(sections,page_rows,runtime_rows,segments)
    target = contact['owner'],contact['symbol_pin']
    _need(target in attached,wire_gap)
    _need(attached.isdisjoint(midpoint_contacts), 'SAVED_REFERENCE_TOUCHES_MIDPOINT')
    roles = {r['id']:r for r in runtime_rows}
    markers = []
    for owner,atom in sorted(attached-{target}):
        role = roles[owner]
        evidence = role['roleEvidence']
        known = {'NET_FLAG':('netflag','Global Net Name'),'NET_PORT':('netport','Name')}
        types = evidence['filteredTypes']
        if len(types) != 1 or types[0] not in known:
            continue
        value,key = known[types[0]]
        getter = evidence['getterMap']['getState_ComponentType']
        _need(role['uid'] is None and role['ref'] is None and getter == dict(kind='string',value=value),wire_gap)
        if types[0] == 'NET_FLAG':
            instance = _one((b for _,k,i,b in page_rows if (k,i) == ('COMPONENT',owner)),point_gap)
            attrs = instance.get('attrs', {})
            _need(type(attrs) is dict and not {'Device', 'Symbol', key}.intersection(attrs), net_gap)
            _, device = _one(_attr(page_rows,owner,'Device'),point_gap)
            _, symbol = _one(_attr(page_rows,owner,'Symbol'),point_gap)
            _need(_reference_name_local(device) and _reference_name_local(symbol), point_gap)
            definition = multipart._section(sections,'DEVICE',device['value'])
            _, _, _, meta = _one((r for r in _rows(definition) if r[1] == 'META'), point_gap)
            _need(multipart._local_document_row(meta, 'DEVICE')
                  and meta['attributes'].get('Symbol') == symbol['value'], point_gap)
            _need(meta['attributes'].get(key) == expected_net, net_gap)
        named = _attr(page_rows,owner,key)
        _need(len(named) <= 1 and all(_reference_name_local(a) and a.get('value') == expected_net for _,a in named),
              net_gap)
        markers.append(dict(owner=owner,symbol_pin=atom,kind=types[0],name_line=named[0][0] if named else None))
    if point_only:
        # A point carrier adds no conductive length. It is useful only as
        # a co-located local marker at the independently proven target pin.
        _need(len(attached) == 2 and len(markers) == 1 and markers[0]['kind'] == 'NET_FLAG',point_gap)
        marker = markers[0]
        instance = _one((b for _,k,owner,b in page_rows if (k,owner) == ('COMPONENT',marker['owner'])),point_gap)
        _,symbol = _one(_attr(page_rows,marker['owner'],'Symbol'),point_gap)
        owned = _rows(multipart._section(sections,'SYMBOL',symbol['value']))
        pin = _one((atom for _,kind,atom,b in owned if kind == 'PIN' and b.get('partId') == instance['partId']),point_gap)
        _need(pin == marker['symbol_pin'],point_gap)
    return dict(**contact,net=expected_net,wire=group,wire_line=wire_line,net_attr_line=label_line,
                line_rows=sorted(n for n,_,_ in segments),markers=markers,
                evidence='COLOCATED_NET_FLAG_PIN' if point_only else 'LOCAL_NAMED_WIRE_CONTACT')


def _nominal(text, unit, expected):
    # Compare the declared SI quantity without rounding the incoming decimal.
    _need(type(text) is str and len(text) <= 64, 'INVALID_COMPONENT_QUANTITY')
    match = re.fullmatch(r"([0-9]+(?:[.][0-9]+)?)\s*([pnuµμmkM]?)" + unit, text, re.ASCII)
    _need(match is not None, 'INVALID_COMPONENT_QUANTITY')
    exponent = {"p": -12, "n": -9, "u": -6, "µ": -6, "μ": -6, "m": -3,
                "": 0, "k": 3, "M": 6}[match[2]]
    value = Decimal(match[1] + 'e' + str(exponent))
    _need(type(expected) is Decimal and expected.is_finite() and expected > 0,
          'INVALID_EXPECTED_COMPONENT_QUANTITY')
    _need(value == expected, 'UNEXPECTED_COMPONENT_QUANTITY')
    return float(value)


def _net_roster(sides, selection):
    midpoint = selection.midpoint
    wanted = {(selection.resistor_uid,'2'),(selection.capacitor_uid,'2'),(selection.input_uid,'5')}
    for _, view, _ in sides:
        actual = {(uid,num) for uid, item in view.items() for num, name in item.pins.items() if name == midpoint}
        _need(actual == wanted, 'ENET_MIDPOINT_ENDPOINT_SET_DIFFERS')
    return sorted(wanted)


def _review(held, registration, files, artifacts, journal, selection):
    _need(type(selection) is RCSelection and all(type(k) is str and k and k == k.strip()
          for k in (selection.resistor_uid,selection.capacitor_uid,selection.input_uid,selection.midpoint))
          and len({selection.resistor_uid, selection.capacitor_uid, selection.input_uid}) == 3
          and selection.midpoint not in ('OFFSET','GND'), 'EXPLICIT_RC_ENDPOINT_REQUIRED')
    _need(type(files) is type(artifacts) is dict,'RETAINED_BYTES_REQUIRED')
    files,artifacts = files.copy(), artifacts.copy()
    admitted = window.review_single_window(held,registration,files=files,artifacts=artifacts,journal=journal)
    _need(admitted['status'] == 'REFERENCE_ONLY' and admitted['cut_binding'] == 'MATCH_INDEPENDENT_WINDOW_ARTIFACTS'
          and admitted['session'] == held.session and admitted['live_grant'] is False,'SINGLE_WINDOW_NOT_ADMITTED')
    inv,q = registration.inventory,held.requested
    members = {n:files[n] for n in (inv.entry,*(d.path for d in inv.documents))}
    raw = (artifacts['PRE_SCH'],artifacts['PRE_PCB'])
    frames = {u:artifacts['PAGE:'+u] for u in held.page_order}
    stamps = {x.name:x.sha256 for x in held.artifact_roles}
    pages = {u:stamps['PAGE:'+u] for u in held.page_order}
    place = {r.uid:(r.ref,r.primitive) for r in held.workbook_roster}
    r_ref, c_ref, u_ref = (place[uid][0] for uid in (
        selection.resistor_uid, selection.capacitor_uid, selection.input_uid))
    _need(all(re.fullmatch(prefix + r"[0-9]+", ref)
              for prefix, ref in zip("RCU", (r_ref,c_ref,u_ref))), 'UNSUPPORTED_BRANCH_DESIGNATOR')
    target = multipart.review_multipart(registration,q,members,held.session,raw,frames,pages,target_uid=selection.input_uid)
    _need(target['status'] == 'REFERENCE_ONLY' and target['cut']['session'] == held.session
          and target['target'] == {'uid':selection.input_uid,'ref':u_ref},'INPUT_MULTIPART_UNVERIFIED')
    leg = target['pins']['5']
    _need((leg['pcb_pad']['net'],leg['symbol_pin']['display_name'],leg['page']) == (selection.midpoint,'IN2+',q.page),
          'INPUT_5_NOT_SELECTED_NONINVERTING_INPUT')
    sides = tuple(client_netlists._read(b,held.project_id) for b in raw)
    midpoint = _net_roster(sides,selection)
    output = _one((d.path for d in inv.documents if d.uid == q.page and d.role == 'page'),'OUTPUT_SAVED_CARRIER_AMBIGUOUS')
    board = _one((d.path for d in inv.documents if d.uid == q.pcb and d.role == 'pcb'),'PCB_SAVED_CARRIER_AMBIGUOUS')
    ss = list(native._sections(((output,members[output]),),{q.page:'SCH_PAGE'}))
    bs = list(native._sections(((board,members[board]),),{q.pcb:'PCB'}))
    pr = _rows(multipart._section(ss,'SCH_PAGE',q.page)); br = _rows(multipart._section(bs,'PCB',q.pcb))
    out_rows = json.loads(frames[q.page])['value']['rows']
    outputs, references = {}, []
    for ref,uid,pin,terminal_1 in [(r_ref,selection.resistor_uid,'2','OFFSET'),
                                  (c_ref,selection.capacitor_uid,'2','GND'),
                                  (u_ref,selection.input_uid,'5',None)]:
        sch,pcb = (s[2][uid] for s in sides)
        literal = sch.get('Value') if terminal_1 is not None else None
        if terminal_1 is not None:
            _need(type(literal) is str and literal, 'BRANCH_VALUE_MISSING')
        _need(all(a['Designator'] == ref and a['Unique ID'] == uid for a in (sch,pcb)) and place[uid][0] == ref,
              'BRANCH_COMPONENT_UID_OR_REFDES_DIFFERS')
        row = _one((r for r in out_rows if r.get('uid') == uid and r.get('ref') == ref),'OUTPUT_PAGE_INSTANCE_UNVERIFIED')
        if terminal_1 is not None:
            _need(all(s[1][uid].pins == {'1':terminal_1,'2':selection.midpoint} for s in sides)
                  and sch.get('Value') == pcb.get('Value') == literal,'BRANCH_LITERAL_OR_REFERENCE_TERMINAL_DIFFERS')
            multipart._placed_unit(multipart._section(ss,'SCH_PAGE',q.page),row['id'],uid,ref,sch['Device'],sch['Symbol'])
            client_part._board_reference(multipart._section(bs,'PCB',q.pcb),sch,pcb)
            references.append((ref,pcb,place[uid][1],terminal_1,sch['Symbol'],row['id']))
        c,pbody = _contact(multipart._section(ss,'SYMBOL',sch['Symbol']),pr,row['id'],pin,leg if ref == u_ref else None)
        t,bbody = _terminal(br,bs,pcb,place[uid][1],pin,selection.midpoint)
        if ref == u_ref:
            _need((c['owner'],t['owner'],t['local_pad'],t['pad_net_line']) ==
                  (leg['local_id'],target['physical']['owner'],leg['pcb_pad']['local_pad'],leg['pcb_pad']['pad_net_line']),
                  'INPUT_MULTIPART_TERMINAL_CONFLICT')
        result = dict(uid=uid,pin=pin,schematic=c,pcb=t)
        if literal is not None:
            pcb_definition_expectation = {'Symbol':sch['Symbol']} | pcb
            sources = [_saved_value(pr,sch,ss,row['id'],pbody,local=client_part._local_value_page),
                       _saved_value(br,pcb_definition_expectation,bs,place[uid][1],bbody,local=client_part._local_board_row)]
            _need(all(v[0] == literal for v in sources),'SAVED_BRANCH_VALUE_DIFFERS_FROM_BOTH_ORIGINALS')
            for i,side in enumerate(('schematic','pcb')):
                _, line, origin = sources[i]
                result[side]['value_source'] = dict(kind=origin,line=line or result[side]['component_line'])
            result['saved_literal'] = literal
        outputs[ref] = result
    pad_net_rows = [json.loads(r[2]) for r in br if r[1] == 'PAD_NET' and r[3].get('padNet') == selection.midpoint]
    expected = {('PAD_NET',o['pcb']['owner'],o['pin'],o['pcb']['local_pad']) for o in outputs.values()}
    _need(len(pad_net_rows) == len(expected) and set(map(tuple,pad_net_rows)) == expected,'SAVED_PCB_MIDPOINT_COVERAGE_DIFFERS')
    saved_pcb_legs = {}
    for ref,pcb,owner,reference_net,symbol,page_owner in references:
        try:
            saved_pcb_legs[ref],_ = _terminal(br,bs,pcb,owner,'1',reference_net)
        except _Missing:
            raise _Missing('SAVED_PCB_REFERENCE_TERMINAL_CONFLICT') from None
    points = {o['schematic']['point'] for o in outputs.values()}
    _need(len(points) == len(outputs),'SAVED_MIDPOINT_CONTACTS_NOT_DISTINCT')
    group,segments = _common_group(pr,points)
    _validate_wire_group(pr,group,segments)
    _check_net_label(pr, group, selection.midpoint)
    # A label on a different wire touching any selected pin must not silently
    # disappear merely because that wire does not span the other two pins.
    for _, kind, _, body in pr:
        if kind != "LINE" or body.get("lineGroup") == group:
            continue
        a, b = ((body.get(k+"X"), body.get(k+"Y")) for k in ("start", "end"))
        if all(type(v) is int for v in a + b):
            _need(not any(_on_segment(point, a, b) for point in points),
                  "SAVED_MIDPOINT_AMBIGUOUS_WIRE_CONTACT")
    attached = _saved_pin_contacts(ss,pr,out_rows,segments)
    expected_contacts = {(o['schematic']['owner'],o['schematic']['symbol_pin']) for o in outputs.values()}
    _need(attached == expected_contacts,'SAVED_SCH_MIDPOINT_ENDPOINT_SET_DIFFERS')
    lines = sorted(line for line,_,_ in segments)
    saved_reference_legs = {}
    for ref,pcb,owner,reference_net,symbol,page_owner in references:
        try:
            contact,_ = _contact(multipart._section(ss,'SYMBOL',symbol),pr,page_owner,'1',None)
        except _Missing:
            raise _Missing('SAVED_SCH_REFERENCE_PIN_UNVERIFIED') from None
        saved_reference_legs[ref] = dict(uid=pcb['Unique ID'],pin='1',pcb=saved_pcb_legs[ref],
            schematic=_saved_reference_leg(ss,pr,out_rows,contact,reference_net,expected_contacts))
    resistance = _nominal(outputs[r_ref]['saved_literal'], 'Ω', selection.expected_resistance_ohm)
    capacitance = _nominal(outputs[c_ref]['saved_literal'], 'F', selection.expected_capacitance_f)
    actual = rc_measure.measure(rc_measure.IdealRC(resistance,capacitance,None,'unverified'))
    _need((actual.status,actual.nominal_tau_s,actual.nominal_fc_hz) == ('MISSING_EVIDENCE',None,None)
          and not actual.ac.intersections and not actual.step.intersections,'ACTUAL_RC_EVIDENCE_GATE_INCONSISTENT')
    return dict(status='REFERENCE_ONLY',session=held.session,cut_binding=admitted['cut_binding'],saved_snapshot_sha256=held.saved_snapshot_sha256,
                bracketed_raw_enets_match=admitted['bracketed_raw_enets_match'],pages=len(held.page_order),
                assembly_refs=admitted['board_census']['covered'],multipart_input_pins=len(target['pins']),
                board=q.board,pcb=q.pcb,page=q.page,midpoint=selection.midpoint,complete_midpoint_endpoints=midpoint,
                saved_group=dict(page_file=output,pcb_file=board,group=group,line_rows=lines),endpoints=outputs,
                saved_reference_legs=saved_reference_legs,
                declared_nominal_si=dict(resistance_ohm=resistance,capacitance_f=capacitance),actual_calculation=asdict(actual),
                input_role='IN2+',physical_load='UNVERIFIED',source_impedance='UNVERIFIED')


def review_bracketed_rc(held, registration, *, files, artifacts, journal, selection):
    """One pinned closed window; role attribution only, no load inference or sign-off."""
    guard = dict(scope='same_window_saved_awg_rc_attribution_only',live_grant=False,engineering_approval=False,
                 authorizes_write=False,authorizes_dispatch=False,authorizes_release=False)
    try:
        return guard | _review(held,registration,files,artifacts,journal,selection)
    except assembly_cut.CutMismatch as err:
        return guard | dict(status='UNVERIFIED',reason='SINGLE_WINDOW_UNVERIFIED',detail=str(err))
    except _Missing as err:
        return guard | dict(status='UNVERIFIED',reason=str(err))
    except (ValueError,TypeError,LookupError,AttributeError,ArithmeticError,RecursionError):
        return guard | dict(status='UNVERIFIED',reason='INCOMPLETE_BRACKETED_RC_OBSERVATION')
