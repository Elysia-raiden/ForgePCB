"""Present a separately held split physical PRE without accepting it as RC."""

from dataclasses import dataclass, replace
from decimal import Decimal

from . import assembly_window_contract, client_netlists, rc_bracketed_endpoint as rc, rc_stage_report as edges
from .rc_operating_conditions import _operating_conditions


@dataclass(frozen=True)
class SplitPlan:
    held_plan: edges.StagePlan
    expected_schematic_ohm: Decimal


def _none(row, reason):
    return row | dict(status='UNVERIFIED',reason=reason)


def _intent_ok(plan):
    p=plan.held_plan.selection.expected_resistance_ohm
    s=plan.expected_schematic_ohm
    edges._need(type(s) is Decimal and s.is_finite() and s>0 and p!=s,'DISTINCT_BILATERAL_INTENTS_REQUIRED')
    return s,p


def _side_value(payload,role,expected,held,selection,ref):
    _,nets,properties=client_netlists._read(payload,held.project_id)
    uid=selection.resistor_uid
    prop=properties[uid]
    edges._need(prop['Designator']==ref and prop['Unique ID']==uid and
               nets[uid].pins=={'1':'OFFSET','2':selection.midpoint},'MIDDLE_R42_SIDE_IDENTITY_UNVERIFIED')
    literal=prop.get('Value')
    try:
        rc._nominal(literal,'Ω',expected)
    except rc._Missing:
        raise edges._Absent('MIDDLE_SIDE_LITERAL_PLAN_MISMATCH') from None
    return dict(side=role,ref=ref,uid=uid,literal=literal,independent_expected_ohm=str(expected))


def _check_window(item,pin,prefix,records,plan,s,p,edge_identity):
    h=item.held
    edges._need(h.session==pin.sid and h.journal_sha256==pin.projected_journal_sha256 and
                h.saved_snapshot_sha256==plan.saved_snapshot_sha256,'WINDOW_PHASE_PIN_MISMATCH')
    q=h.requested
    edges._need((item.registration.project_id,q.board,q.sch,q.page,q.pcb)==tuple(edge_identity[k] for k in
               ('project','board','schematic','page','pcb')),'MIDDLE_WINDOW_CONTEXT_MISMATCH')
    owners={v.uid:(v.ref,v.primitive) for v in h.workbook_roster}
    edges._need(all(owners.get(t['uid'])==(t['ref'],t['pcb_instance']) for t in edge_identity['terminals']),
               'MIDDLE_WINDOW_ENDPOINT_SELECTION_UNLINKED')
    art,origins=edges._role_map(item,h,prefix,records)
    admitted=assembly_window_contract.review_single_window(h,item.registration,files=dict(item.files),artifacts=art,journal=item.journal)
    edges._need(admitted['status']=='REFERENCE_ONLY' and not admitted['live_grant'],'MIDDLE_WINDOW_ASSEMBLY_UNVERIFIED')
    selection=plan.selection
    ref,=(x.ref for x in h.workbook_roster if x.uid==selection.resistor_uid)
    rolls={}
    for side,expected in (('SCH',s),('PCB',p)):
        tag='PRE_'+side
        rolls[side]=_side_value(art[tag],side,expected,h,selection,ref)|dict(owner_role=origins[tag]['role'])
    edges._need(rolls['SCH']['literal']!=rolls['PCB']['literal'],'MIDDLE_NO_OBSERVED_VALUE_SPLIT')
    reasons={}
    for expected in (p,s):
        arm=replace(selection,expected_resistance_ohm=expected)
        x=rc.review_bracketed_rc(h,item.registration,files=dict(item.files),artifacts=art,journal=item.journal,selection=arm)
        edges._need((x['status'],x.get('reason'))==('UNVERIFIED','BRANCH_LITERAL_OR_REFERENCE_TERMINAL_DIFFERS')
                    and not {'endpoints','saved_reference_legs','declared_nominal_si','actual_calculation'}&x.keys()
                    and all(x[k] is False for k in edges._DENIED),'MIDDLE_NOT_REJECTED_AT_BILATERAL_GATE')
        reasons[str(expected)]=x['reason']
    return dict(session=h.session,projected_journal_sha256=pin.projected_journal_sha256,
                original_roles=origins,strict_single_window='REFERENCE_ONLY',
                status='REJECTED_BILATERAL_VALUE_SPLIT',both_target_rejections=reasons),rolls


def _middle(plan,evidence,others,edge):
    row=dict(stage='PHYSICAL_PRE_SPLIT',windows=[])
    try:
        edges._need(type(plan) is SplitPlan,'INDEPENDENT_MIDDLE_PLAN_REQUIRED')
        p=plan.held_plan
        expected=edges._expect(p,'PHYSICAL_PRE_SPLIT')
        s,b=_intent_ok(plan)
        row['independent_side_expectations']=dict(SCH_ohm=str(s),PCB_ohm=str(b),sources=expected['sources'])
        edges._need(type(evidence) is edges.StageEvidence,'MISSING_MIDDLE_STAGE_EVIDENCE')
        edges._need(edge['status']=='REFERENCE_ONLY' and edge['terminal_identity']=='SAME_RETAINED_ENDPOINTS',
                   'MIDDLE_EDGE_SCOPE_UNVERIFIED')
        identity=edge['stages']['EARLY_RESTORE']['identity']
        selected=p.selection
        edges._need([selected.resistor_uid,selected.capacitor_uid,selected.input_uid]==[t['uid'] for t in identity['terminals']]
                   and selected.midpoint==identity['midpoint'],'MIDDLE_TARGET_SELECTION_DIFFERS')
        originals=dict(evidence.intent_originals)
        edges._need(originals.keys()=={v.role for v in p.intents} and all(
            type(originals[x.role]) is bytes and edges._digest(originals[x.role])==x.sha256 for x in p.intents),
            'INDEPENDENT_INTENT_SOURCE_MISMATCH')
        for other in others:
            if type(other) is edges.StagePlan:
                edges._need(p.owner_receipt_sha256!=other.owner_receipt_sha256 and
                            p.saved_snapshot_sha256!=other.saved_snapshot_sha256 and
                            not {w.sid for w in p.windows}&{w.sid for w in other.windows},
                            'INDEPENDENT_MIDDLE_EVIDENCE_REUSED')
        records,stream,trace=edges._receipt(evidence.receipt,p)
        row.update(owner_receipt_sha256=p.owner_receipt_sha256,saved_snapshot_sha256=p.saved_snapshot_sha256,
                   owner_stream_sha256=stream,owner_trace_sha256=trace)
        edges._need(type(evidence.windows) is tuple and len(evidence.windows)==2,'MISSING_MIDDLE_WINDOW')
        values=[]
        for i,(item,pin) in enumerate(zip(evidence.windows,p.windows,strict=True)):
            try:
                observed,value=_check_window(item,pin,'FIRST_' if i==0 else 'SECOND_',records,p,s,b,identity)
            except edges._Absent as exc:
                observed,value=dict(session=pin.sid,status='UNVERIFIED',reason=str(exc)),None
            except (ValueError,TypeError,LookupError,AttributeError,ArithmeticError,RecursionError):
                observed,value=dict(session=pin.sid,status='UNVERIFIED',reason='INCOMPLETE_MIDDLE_WINDOW'),None
            row['windows'].append(observed)
            values.append(value)
        edges._need(all(v is not None for v in values),'MIDDLE_WINDOW_EVIDENCE_INCOMPLETE')
        summary=lambda val:{side:{k:x for k,x in role.items() if k!='owner_role'} for side,role in val.items()}
        subtotals=[summary(v) for v in values]
        edges._need(subtotals[0]==subtotals[1],'MIDDLE_WINDOWS_DISAGREE')
        for win,value in zip(row['windows'],values,strict=True):
            win['observed_side_literals']=value
        # Only the common context already checked independently in both middle windows;
        # no middle midpoint endpoint or whole-stage nominal RC is inferred.
        verified_context={k:identity[k] for k in ('project','board','schematic','page','pcb')}
        return row|dict(status='REJECTED_BILATERAL_VALUE_SPLIT',observed_side_literals=subtotals[0],
                        verified_context=verified_context)
    except edges._Absent as exc:
        return _none(row,str(exc))
    except (ValueError,TypeError,LookupError,AttributeError,ArithmeticError,RecursionError):
        return _none(row,'INCOMPLETE_MIDDLE_STAGE_EVIDENCE')


def review_rc_three_stages(early_plan,middle_plan,post_plan,*,early=None,middle=None,post=None):
    """Keep the bounded endpoint report separate from an unaccepted physical PRE."""
    edge=edges.review_rc_stages(early_plan,post_plan,early=early,post=post)
    split=_middle(middle_plan,middle,(early_plan,post_plan),edge)
    result=dict(scope='retained_rc_three_stage_diagnostic_only',status='UNVERIFIED',
        reason='MIDDLE_BILATERAL_VALUE_SPLIT' if split['status']=='REJECTED_BILATERAL_VALUE_SPLIT' else 'MIDDLE_EVIDENCE_INCOMPLETE',
        stages={'EARLY_RESTORE':edge['stages']['EARLY_RESTORE'],'PHYSICAL_PRE_SPLIT':split,
                'POST_SAVED':edge['stages']['POST_SAVED']},edge_terminal_identity=edge['terminal_identity'],
        edge_status=edge['status'],transition_observed=False,actual_response='MISSING_EVIDENCE',**edges._DENIED)
    if edge['status']=='REFERENCE_ONLY':
        result['edge_comparison']=edge['comparison']
    else:
        result['edge_reason']=edge.get('reason')
    result['operating_conditions']=_operating_conditions(result['stages'],edge['status'])
    return result
