"""Read-only bridge from an admitted capture to the existing sync reviewer."""
from dataclasses import dataclass
from hashlib import sha256
from typing import Mapping

from .. import board_netlists, native_board_selection as boards, sync_review
from .core import ValueReviewRequest

ROLES=tuple(f"{p}_{s}" for p in ("PRE","POST","REOPEN") for s in ("SCH","PCB"))


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


@dataclass(frozen=True)
class HeldReviewSources:
    """Trusted side's retained PRE and closed cut, not a signer.

    The two native inventory pins and original capture receipt stamps must
    already be independently held by the caller. Never derive an expected
    member hash from the proposed bytes received by review.
    """
    launch_id: str
    ticket_sha256: str
    request: boards.Chain
    before_pin: boards.Pin
    after_pin: boards.Pin
    before_members: Mapping
    source_cut_inventory: Mapping
    original_role_witnesses: Mapping
    original_phase_witnesses: Mapping
    protected_uids: tuple[str,...]


def pin_members(pin, snapshots):
    names={pin.entry} | {d.path for d in pin.documents}
    need(names<=set(snapshots),"REVIEW_MISSING_PIN_MEMBER")
    # Shallow selection: exact same immutable byte objects, no second read.
    return {name:snapshots[name] for name in names}


def review(request, held):
    need(isinstance(request,ValueReviewRequest) and isinstance(held,HeldReviewSources),"REVIEW_UNBOUND_INPUT")
    need((request.launch_id,request.ticket_sha256)==(held.launch_id,held.ticket_sha256),
         "REVIEW_WRONG_CAPTURE")
    need(set(request.native)==set(request.native_witnesses)==set(held.original_role_witnesses)==set(ROLES),
         "REVIEW_NEEDS_SIX_ORIGINALS")
    need(request.closed_inventory==held.source_cut_inventory,"REVIEW_WRONG_CLOSED_INVENTORY")
    phase=request.phase_witnesses
    required = {"DISK_AFTER_EXPLICIT_SAVE", "BEFORE_CLOSE", "CLOSED", "AFTER",
                "CUT_START", "CUT_COMPLETE", "REOPEN_SESSION", "DISK_AFTER_REEXPORT"}
    need(required <= held.original_phase_witnesses.keys(), "REVIEW_INCOMPLETE_PHASE_WITNESSES")
    for key,wanted in held.original_phase_witnesses.items():
        need(phase.get(key)==wanted,"REVIEW_WRONG_PHASE_WITNESS:"+key)
    for role in ROLES:
        stamp=request.native_witnesses[role]
        wanted=held.original_role_witnesses[role]
        raw=request.native[role]
        need(stamp==wanted,"REVIEW_WRONG_ROLE_WITNESS:"+role)
        need(type(raw) is bytes and len(raw)==stamp["bytes"] and sha256(raw).hexdigest()==stamp["sha256"],
             "REVIEW_ROLE_BYTES_DIFFER:"+role)
    pre,post,cold=(tuple(request.native_witnesses[f"{stage}_{s}"] for s in ("SCH","PCB"))
                   for stage in ("PRE","POST","REOPEN"))
    old=pre[0]["session"]
    new=cold[0]["session"]
    need(old==request.before_binding.session_id and new==request.reopened_session and old!=new and
         all(r["session"]==old for r in pre+post) and all(r["session"]==new for r in cold),
         "REVIEW_POST_IS_NOT_COLD_REOPEN")
    need(phase["DISK_AFTER_EXPLICIT_SAVE"]["monotonic_ns"]<post[1]["monotonic_ns"]<post[0]["monotonic_ns"]<
         phase["BEFORE_CLOSE"]["monotonic_ns"]<phase["CLOSED"]["monotonic_ns"]<
         phase["AFTER"]["monotonic_ns"]<phase["CUT_START"]["monotonic_ns"]<
         phase["CUT_COMPLETE"]["monotonic_ns"]<phase["REOPEN_SESSION"]["monotonic_ns"]<
         cold[1]["monotonic_ns"]<cold[0]["monotonic_ns"]<phase["DISK_AFTER_REEXPORT"]["monotonic_ns"],
         "REVIEW_EXPORT_OUTSIDE_SAVED_WINDOW")
    need(len({r["clock_id"] for r in pre+post+cold+tuple(held.original_phase_witnesses.values())})==1,
         "REVIEW_WRONG_CAPTURE_CLOCK")
    need(all(request.native["POST_"+side]==request.native["REOPEN_"+side] for side in ("SCH","PCB")),
         "REVIEW_COLD_DOES_NOT_MATCH_POST")
    need((request.before_binding.native_sch_sha256,request.before_binding.native_pcb_sha256)==
         (pre[0]["sha256"],pre[1]["sha256"]) and request.before_binding.final_pre_event_id==pre[1]["event_id"],
         "REVIEW_WRONG_BEFORE_BINDING")
    project=request.before_binding.runtime_token
    def export(which,pin,snapshot,stamps):
        pair=board_netlists.BoardPair(pin,old,project,*[s["sha256"] for s in stamps])
        return sync_review.Export(pair,pin_members(pin,snapshot),old,
                                  (request.native[which+"_SCH"],request.native[which+"_PCB"]))
    e0=export("PRE",held.before_pin,held.before_members,pre)
    e1=export("POST",held.after_pin,request.closed_archive,post)
    target=request.target
    return sync_review.review_value_sync(e0,e1,requested=held.request,uid=target["uid"],previous=target["from"],
                                       expected=target["to"],protected_uids=held.protected_uids,limit=8)
