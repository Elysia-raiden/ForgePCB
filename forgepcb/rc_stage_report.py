"""Read-only comparison of two owner-pinned, independently selected RC stages."""

from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
import json
import re
from typing import Mapping

from . import assembly_window_contract as window, board_netlists, nets, rc_bracketed_endpoint as rc


_FORMAT = 'forgepcb.owner-held-two-window-wire-receipt/1'
_SHA256 = re.compile(r'[0-9a-f]{64}\Z')
_PAGE_TAG = re.compile(r'[A-Z][A-Z0-9_]*\Z')
_STAGES = ('EARLY_RESTORE', 'POST_SAVED')
_ROLES = ('PRE_SCH','PRE_PCB','PCB_MIDDLE','BOM','PNP','POST_SCH','POST_PCB')
_DENIED = dict(live_grant=False,engineering_approval=False,authorizes_write=False,
               authorizes_dispatch=False,authorizes_release=False)


@dataclass(frozen=True)
class IntentSource:
    role: str
    locator: str
    sha256: str


@dataclass(frozen=True)
class WindowPin:
    sid: str
    projected_journal_sha256: str


@dataclass(frozen=True)
class StagePlan:
    """Caller-held intent/receipt pins, not inferred from the captured ENET."""
    stage: str
    selection: rc.RCSelection
    intents: tuple[IntentSource, ...]
    saved_snapshot_sha256: str
    owner_receipt_sha256: str
    windows: tuple[WindowPin, WindowPin]


@dataclass(frozen=True)
class WindowEvidence:
    held: window.HeldAssemblyWindow
    registration: board_netlists.BoardPair
    files: Mapping[str, bytes]
    artifacts: Mapping[str, bytes]
    journal: bytes
    owner_role_by_artifact: Mapping[str,str]


@dataclass(frozen=True)
class StageEvidence:
    intent_originals: Mapping[str,bytes]
    receipt: bytes
    windows: tuple[WindowEvidence, ...]


class _Absent(ValueError):
    pass


def _need(ok,reason):
    if not ok:
        raise _Absent(reason)


def _digest(raw):
    return sha256(raw).hexdigest()


def _sha(s):
    return type(s) is str and _SHA256.fullmatch(s) is not None


def _text(s):
    return type(s) is str and 0 < len(s) <= 600 and s == s.strip() and s.isprintable()


def _expect(plan,phase):
    _need(type(plan) is StagePlan and plan.stage==phase,'INDEPENDENT_STAGE_PLAN_REQUIRED')
    p=plan.selection
    _need(type(p) is rc.RCSelection and all(type(k) is Decimal and k.is_finite() and k>0 for k in
          (p.expected_resistance_ohm,p.expected_capacitance_f)),'INVALID_INDEPENDENT_EXPECTATION')
    _need(type(plan.intents) is tuple and 0<len(plan.intents)<=8 and
          all(type(s) is IntentSource and _text(s.role) and _text(s.locator) and _sha(s.sha256) for s in plan.intents)
          and len({s.role for s in plan.intents})==len(plan.intents),'INDEPENDENT_INTENT_PINS_REQUIRED')
    _need(_sha(plan.saved_snapshot_sha256) and _sha(plan.owner_receipt_sha256)
          and type(plan.windows) is tuple and len(plan.windows)==2
          and all(type(x) is WindowPin and _text(x.sid) and _sha(x.projected_journal_sha256) for x in plan.windows)
          and plan.windows[0].sid!=plan.windows[1].sid,'TWO_INDEPENDENT_WINDOW_PINS_REQUIRED')
    return dict(resistance_ohm=str(p.expected_resistance_ohm),capacitance_f=str(p.expected_capacitance_f),
                sources=[dict(role=s.role,locator=s.locator,sha256=s.sha256) for s in plan.intents])


def _receipt(raw,plan):
    _need(type(raw) is bytes and 0<len(raw)<=256_000 and _digest(raw)==plan.owner_receipt_sha256,
          'OWNER_RECEIPT_PIN_MISMATCH')
    parsed=json.loads(raw,object_pairs_hook=nets.unique_object)
    _need(parsed.get('format')==_FORMAT,'UNSUPPORTED_OWNER_RECEIPT')
    content=parsed['wire']
    sids=tuple(p.sid for p in plan.windows)
    _need(type(content['sessions']) is list and tuple(content['sessions'])==sids
          and _sha(content['stream_sha256']) and _sha(content['observations_sha256']),
          'OWNER_WINDOW_PAIR_MISMATCH')
    roles=content['deliveries']
    _need(type(roles) is list and 0<len(roles)<=256,'OWNER_ROLE_INVENTORY_UNVERIFIED')
    indexed={}
    previous_line=0
    for row in roles:
        name,sid=row['role'],row['session']
        line,pl=row['metadata_line'],row['payload_line']
        _need(type(name) is str and name not in indexed and sid in sids
              and name.startswith(('FIRST_' if sid==sids[0] else 'SECOND_'))
              and type(line) is int and type(pl) is int and line>previous_line and pl==line+1
              and type(row['bytes']) is int and row['bytes']>0 and _sha(row['sha256']),
              'OWNER_ROLE_INVENTORY_UNVERIFIED')
        previous_line=pl
        indexed[name]=row
    return indexed,content['stream_sha256'],content['observations_sha256']


def _role_map(supplied,held,prefix,receipt):
    expected=set(_ROLES)|{kind+page for page in held.page_order for kind in ('PAGE:','PAGE_SCH:')}
    art, roles=dict(supplied.artifacts),dict(supplied.owner_role_by_artifact)
    _need(set(art)==set(roles)==expected and all(type(x) is str for x in roles.values())
          and len(set(roles.values()))==len(roles),'INCOMPLETE_WINDOW_ROLE_MAP')
    stamps={r.name:(r.size,r.sha256) for r in held.artifact_roles}
    _need(len(stamps)==len(held.artifact_roles) and set(stamps)==expected,'WINDOW_ARTIFACT_PINS_MISMATCH')
    for name in _ROLES:
        _need(roles[name]==prefix+('PCB' if name=='PCB_MIDDLE' else name),'OWNER_ROLE_OR_SESSION_MISMATCH')
    reply_prefix=prefix+'PAGE_REPLY_'
    page_roles=[]
    for page in held.page_order:
        source=roles['PAGE:'+page]
        tag=source.removeprefix(reply_prefix)
        _need(source.startswith(reply_prefix) and _PAGE_TAG.fullmatch(tag) and
              roles['PAGE_SCH:'+page]==prefix+'SCH_'+tag,'OWNER_ROLE_OR_SESSION_MISMATCH')
        page_roles.append(receipt[source]['metadata_line'])
    _need(page_roles==sorted(set(page_roles)),'OWNER_PAGE_ROLE_ORDER_MISMATCH')
    origins={}
    for key,name in roles.items():
        row=receipt.get(name)
        _need(row is not None and row['session']==held.session,'OWNER_ROLE_OR_SESSION_MISMATCH')
        raw=art[key]
        _need(type(raw) is bytes and (len(raw),_digest(raw))==stamps[key]==(row['bytes'],row['sha256']),
              'OWNER_ARTIFACT_MISMATCH')
        origins[key]=dict(role=name,session=row['session'],sha256=row['sha256'],raw_line=row['metadata_line'],
                          payload_line=row['payload_line'])
    return art,origins


def _endpoint_identity(r,selection):
    by_uid={row['uid']:(ref,row) for ref,row in r['endpoints'].items()}
    output=[]
    for kind,uid in (('resistor',selection.resistor_uid),('capacitor',selection.capacitor_uid),('input',selection.input_uid)):
        ref,e=by_uid[uid]
        output.append(dict(role=kind,uid=uid,ref=ref,pin=e['pin'],net=e['pcb']['net'],
                           schematic_instance=e['schematic']['owner'],symbol_pin=e['schematic']['symbol_pin'],
                           pcb_instance=e['pcb']['owner'],pad=e['pcb']['local_pad']))
    return output


def _one_window(item,pin,prefix,receipt,plan):
    _need(type(item) is WindowEvidence and type(item.held) is window.HeldAssemblyWindow and
          type(item.registration) is board_netlists.BoardPair,'RETAINED_WINDOW_INPUT_REQUIRED')
    h=item.held
    _need(h.session==pin.sid and h.journal_sha256==pin.projected_journal_sha256 and
          h.saved_snapshot_sha256==plan.saved_snapshot_sha256,'WINDOW_PHASE_PIN_MISMATCH')
    art,origins=_role_map(item,h,prefix,receipt)
    result=rc.review_bracketed_rc(h,item.registration,files=dict(item.files),artifacts=art,
                                  journal=item.journal,selection=plan.selection)
    row=dict(session=h.session,projected_journal_sha256=pin.projected_journal_sha256,
             original_roles=origins,status=result['status'])
    if result['status']!='REFERENCE_ONLY':
        return row|{'reason':result.get('reason','WINDOW_RC_UNVERIFIED')},None
    response=result['actual_calculation']
    _need((response['status'],response['nominal_tau_s'],response['nominal_fc_hz'])==('MISSING_EVIDENCE',None,None)
          and not response['ac']['intersections'] and not response['step']['intersections']
          and all(result[k] is False for k in _DENIED),'ACTUAL_OR_AUTHORITY_OUTSIDE_SCOPE')
    evidence=dict(project=item.registration.project_id,board=result['board'],schematic=h.requested.sch,
                  page=result['page'],pcb=result['pcb'],midpoint=result['midpoint'],input_role=result['input_role'],
                  terminals=_endpoint_identity(result,plan.selection))
    held_summary=dict(identity=evidence,declared_nominal_si=result['declared_nominal_si'],
        endpoints=result['endpoints'],saved_reference_legs=result['saved_reference_legs'],
        actual_response='MISSING_EVIDENCE')
    return row,held_summary


def _phase(phase,plan,evidence):
    row=dict(stage=phase,status='UNVERIFIED')
    try:
        row['expected_si']=_expect(plan,phase)
        _need(type(evidence) is StageEvidence,'MISSING_STAGE_EVIDENCE')
        originals=dict(evidence.intent_originals)
        _need(set(originals)=={x.role for x in plan.intents} and all(
              type(originals[x.role]) is bytes and _digest(originals[x.role])==x.sha256 for x in plan.intents),
              'INDEPENDENT_INTENT_SOURCE_MISMATCH')
        receipt,stream,trace=_receipt(evidence.receipt,plan)
        row.update(saved_snapshot_sha256=plan.saved_snapshot_sha256,owner_receipt_sha256=plan.owner_receipt_sha256,
                   owner_stream_sha256=stream,owner_trace_sha256=trace,windows=[])
        _need(type(evidence.windows) is tuple and len(evidence.windows)==2,'MISSING_HELD_WINDOW')
        summaries=[]
        for index,(item,pin) in enumerate(zip(evidence.windows,plan.windows,strict=True)):
            try:
                child,value=_one_window(item,pin,('FIRST_' if index==0 else 'SECOND_'),receipt,plan)
            except _Absent as exc:
                child,value=dict(session=pin.sid,status='UNVERIFIED',reason=str(exc)),None
            except (ValueError,TypeError,LookupError,AttributeError,ArithmeticError,RecursionError):
                child,value=dict(session=pin.sid,status='UNVERIFIED',reason='INCOMPLETE_WINDOW_EVIDENCE'),None
            row['windows'].append(child)
            summaries.append(value)
        _need(all(v is not None for v in summaries),'HELD_WINDOW_DID_NOT_ADMIT_RC')
        _need(summaries[0]==summaries[1],'TWO_WINDOWS_DISAGREE')
        return row|summaries[0]|dict(status='REFERENCE_ONLY')
    except _Absent as exc:
        return row|dict(reason=str(exc))
    except (ValueError,TypeError,LookupError,AttributeError,ArithmeticError,RecursionError):
        return row|dict(reason='INCOMPLETE_STAGE_EVIDENCE')


def review_rc_stages(early_plan, post_plan, *, early=None, post=None):
    """Re-evaluate both expected stages; no implication of a recorded transition."""
    first,last=(_phase(phase,plan,evidence) for phase,plan,evidence in
                zip(_STAGES,(early_plan,post_plan),(early,post),strict=True))
    result=dict(scope='retained_rc_stages_only',status='UNVERIFIED',
                stages={x['stage']:x for x in (first,last)},terminal_identity='UNVERIFIED',
                intermediate=dict(status='NOT_RECORDED',inferred=False),
                transition_observed=False,actual_response='MISSING_EVIDENCE',**_DENIED)
    if any(row['status']!='REFERENCE_ONLY' for row in (first,last)):
        return result|dict(reason='STAGE_EVIDENCE_INCOMPLETE')
    overlap={w['session'] for w in first['windows']}&{w['session'] for w in last['windows']}
    if (overlap or first['owner_receipt_sha256']==last['owner_receipt_sha256']
            or first['saved_snapshot_sha256']==last['saved_snapshot_sha256']):
        return result|dict(reason='INDEPENDENT_STAGE_EVIDENCE_REUSED')
    if first['identity']!=last['identity']:
        return result|dict(reason='STAGE_ENDPOINT_IDENTITY_DIFFERS',terminal_identity='DIFFERENT_RETAINED_ENDPOINTS')
    return result|dict(status='REFERENCE_ONLY',terminal_identity='SAME_RETAINED_ENDPOINTS',
        comparison=dict(endpoints=first['identity']['terminals'],midpoint=first['identity']['midpoint'],
                        early_declared_si=first['declared_nominal_si'],post_declared_si=last['declared_nominal_si']))
