"""Read-only preservation of explicitly stored top-paste contours on two pinned cuts."""
from dataclasses import asdict, dataclass
from decimal import Decimal

from . import _saved_paste_geometry as geometry, native_board_selection as boards


@dataclass(frozen=True, slots=True)
class PairPin:
    """Trusted caller's independently retained before/after inventory and exact UID roster.

    No pin is calculated from the members accepted by ``compare``. This type is
    not a credential, live lease, intent approval, chronological or causal proof.
    """

    requested: boards.Chain
    before: boards.Pin
    after: boards.Pin
    protected_uids: tuple[str, ...]


_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)
_SCOPE = 'pinned_saved_explicit_top_paste_contours'


def _unverified(reason, *, side=None, detail=None):
    return dict(scope=_SCOPE, state='UNVERIFIED', coverage='UNVERIFIED', disposition='WITHHELD',
                reason=reason, side=side, detail=detail, members=[], counts=None,
                exact_geometry_comparison=False, causal_link='UNVERIFIED', engineering_approval=False,
                authorizes_write=False, authorizes_dispatch=False, authorizes_release=False)


def _held(pin):
    return (type(pin) is PairPin and type(pin.requested) is boards.Chain and type(pin.before) is boards.Pin
            and type(pin.after) is boards.Pin and type(pin.protected_uids) is tuple
            and 0 < len(pin.protected_uids) <= 32
            and all(type(s) is str and 0<len(s)<=160 and s.strip()==s and s.isprintable()
                    for s in pin.protected_uids) and len(set(pin.protected_uids))==len(pin.protected_uids))


def _admit(requested, independent, members):
    if type(members) is not dict or len(members)>129:
        raise boards.Rejected('exact_saved_members_required')
    # Do not select one dictionary and then inspect a later externally mutated one.
    immutable_bytes = members.copy()
    selected = boards.select_bytes(requested=requested, independent=independent, members=immutable_bytes)
    board = selected['active']['pcb']
    if selected['status']!='REFERENCE_ONLY' or board['uid']!=requested.pcb or board['parent']!=requested.board:
        raise boards.Rejected('selected_pcb_identity_mismatch')
    return selected, immutable_bytes[board['path']]


def _reason(ex):
    # Do not surface arbitrary JSON fragments/decode context, just bounded stable errors.
    if type(ex) is ValueError and ex.args and type(ex.args[0]) is str:
        code=ex.args[0].partition(':')[0]
        if len(code)<=96 and code and all(c=='_' or 'a'<=c<='z' for c in code):
            return code
    return 'saved_paste_geometry_unverified'



def _member_reason(ex):
    """Identify only the member reader's missing selected footprint lookup."""
    if type(ex) is KeyError and len(ex.args) == 1:
        missing = ex.args[0]
        if (type(missing) is tuple and len(missing) == 2
                and type(missing[0]) is str and missing[0] == 'FOOTPRINT'
                and type(missing[1]) is str and 0 < len(missing[1]) <= 160
                and missing[1] == missing[1].strip() and missing[1].isprintable()):
            return 'selected_footprint_original_missing'
    return _reason(ex)


def _fixed(n: Decimal):
    s=format(n, 'f')
    return '0' if n==0 else s.rstrip('0').rstrip('.') if '.' in s else s


def _witness(shape, origin, path):
    width,points=shape
    # Decimal strings, still in footprint-local native units. The implicit closing
    # edge joins the last vertex to the first; no CAM rendering or area inference.
    return dict(source=dict(origin,file=path), layer=7, layer_role='TOP_PASTE_MASK', fill_style='SOLID',
                frame='footprint_local_native', width=_fixed(width), closed=True,
                vertices=[[_fixed(x),_fixed(y)] for x,y in points])


def compare(independent, *, before_members, after_members, limit=8):
    """Admit both full selections, then compare the pinned roster's exact line rings.

    A MATCH only concerns supported, explicitly retained shapes and says nothing
    about other board writes, paste produced implicitly from pads, or fabrication.
    An UNVERIFIED result never supplies positive preservation for the protected set.
    """
    if not _held(independent) or type(limit) is not int or limit < 0 or limit > 32:
        return _unverified('independent_pair_pin_or_limit_required')
    admitted=[]
    for side,pin,members in (('before',independent.before,before_members),('after',independent.after,after_members)):
        try:
            admitted.append(_admit(independent.requested,pin,members))
        except boards.Rejected as ex:
            return _unverified('retained_inventory_rejected',side=side,detail=str(ex))
        except _ERRORS:
            return _unverified('retained_inventory_rejected',side=side,detail='invalid_saved_members')

    prepared=[]
    for side,(selected,raw) in zip(('before','after'),admitted):
        try:
            prepared.append(geometry.prepare(raw,selected['active']['pcb']['uid']))
        except _ERRORS as ex:
            return _unverified('retained_paste_input_unverified',side=side,detail=_reason(ex))

    results=[]
    remaining=[limit,limit]
    paths=[s['active']['pcb']['path'] for s,_ in admitted]
    for uid in independent.protected_uids:
        observed=[]
        fail=None
        for side,cut in zip(('before','after'),prepared):
            try:
                observed.append(geometry.member(cut,uid))
            except _ERRORS as ex:
                fail=dict(uid=uid,state='UNVERIFIED',reason=_member_reason(ex),side=side)
                break
        if fail:
            results.append(fail)
            continue
        a,b=observed
        try:
            different,left,right=geometry.diff(a,b)
        except _ERRORS as ex:
            results.append(dict(uid=uid,state='UNVERIFIED',reason=_reason(ex),side='pair'))
            continue
        witnesses=[]
        for i,group in enumerate((left,right)):
            count=min(len(group),remaining[i]);remaining[i]-=count
            witnesses.append([_witness(shape,src,paths[i]) for shape,src in group[:count]])
        results.append(dict(uid=uid,state='CHANGED' if different else 'MATCH',
                            reason='saved_top_paste_geometry_changed' if different else 'same_supported_saved_apertures',
                            same_selected_copper_pads_and_nets=geometry.exact(a['pads'])==geometry.exact(b['pads']),
                            selected_component=[dict(x['component'],file=p) for x,p in zip((a,b),paths)],
                            footprint_uuids=[a['footprint'],b['footprint']],
                            apertures=[len(a['apertures']),len(b['apertures'])],
                            before_only_count=len(left), after_only_count=len(right),
                            before_only=witnesses[0],after_only=witnesses[1],
                            omitted=[len(left)-len(witnesses[0]),len(right)-len(witnesses[1])]))
    counts={label:sum(row['state']==label for row in results) for label in ('MATCH','CHANGED','UNVERIFIED')}
    state='CHANGED' if counts['CHANGED'] else 'UNVERIFIED' if counts['UNVERIFIED'] else 'MATCH'
    return dict(scope=_SCOPE,state=state,coverage='INCOMPLETE' if counts['UNVERIFIED'] else 'COMPLETE',
                disposition='BLOCKED' if state=='CHANGED' else 'WITHHELD' if state=='UNVERIFIED' else 'REFERENCE_ONLY',
                requested=asdict(independent.requested),members=results,counts=counts,
                admitted_cuts=[dict(entry=s['entry'],pcb=s['active']['pcb'],protected_count=len(s['protected'])) for s,_ in admitted],
                exact_geometry_comparison=bool(counts['MATCH']+counts['CHANGED']), causal_link='UNVERIFIED',engineering_approval=False,
                authorizes_write=False,authorizes_dispatch=False,authorizes_release=False)
