"""Portable targeted persistence continuation over immutable, pre-parsed capture records."""
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from . import _identity as identity
from . import _targeted as ack

STAGES=("before","written","first_close","reopen","second_close")
PENDING={"status":"HOLD","reason":"PREREQUISITE_NOT_PROVEN"}
SIDES=("sch","pcb")
NAMES=set("""BUNDLE BEFORE CLIENT API TARGETED_PUBLIC_DOCS SCOPE SESSION BRIDGE LIVE_TREE
EXPORT_PRE_SCH EXPORT_PRE_PCB APPLY_SCOPE APPLY_ATTEMPT APPLY_RETURN APPLY_UNCONFIRMED DISK_AFTER_MODIFY
FRESH_GET_ATTEMPT FRESH_GET_AFTER_MODIFY DISK_BEFORE_EXPLICIT_SAVE SAVE_ATTEMPT SAVE_RETURN SAVE_UNCONFIRMED
DISK_AFTER_EXPLICIT_SAVE EXPORT_POST_PCB EXPORT_POST_SCH POST_SCOPE BEFORE_CLOSE CLOSED AFTER CUT_START
CUT_COMPLETE DISK_BEFORE_REOPEN REOPEN_SESSION DISK_AFTER_REOPEN BRIDGE_REOPEN REOPEN_TREE
EXPORT_REOPEN_PCB EXPORT_REOPEN_SCH DISK_AFTER_REEXPORT REOPEN_CLOSED DISK_AFTER_REOPEN_CLOSE""".split())


class Gap(Exception):
    def __init__(self,status,reason,**details):
        super().__init__(reason)
        self.status,self.reason,self.details=status,reason,details


@dataclass(frozen=True)
class PrecheckBinding:
    """Join keys for a verified, external BEFORE receipt; not a signature."""
    launch_id: str
    ticket_sha256: str
    project_snapshot_id: str
    edit_manifest_sha256: str
    runtime_token: str
    session_id: str
    final_pre_event_id: str
    native_sch_sha256: str
    native_pcb_sha256: str


@dataclass(frozen=True)
class PrecheckRequest:
    binding: PrecheckBinding
    events: tuple[dict, ...]
    native: dict[str, bytes]


@dataclass(frozen=True)
class PrecheckReceipt:
    binding: PrecheckBinding
    checker_id: str
    status: str
    reason: str | None = None


@dataclass(frozen=True)
class ValueReviewRequest:
    """Closed-cut review view of already-admitted objects, not a new grant."""
    launch_id: str
    ticket_sha256: str
    target: Mapping
    before_binding: PrecheckBinding
    native: Mapping
    native_witnesses: Mapping
    closed_archive: Mapping
    closed_inventory: Mapping
    phase_witnesses: Mapping
    reopened_session: str


def hold(reason,**details):
    raise Gap("HOLD",reason,**details)


def need(condition,reason,**details):
    if not condition:
        raise Gap("REJECT",reason,**details)


def sha(raw):
    return sha256(raw).hexdigest()


def is_digest(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)


class _LiteralInt(int):
    def __new__(cls, token):
        value = super().__new__(cls, token)
        value.literal = token
        return value


class _LiteralFloat(float):
    """Keep the original token for strict comparisons, including sub-ULP deltas."""
    def __new__(cls, token):
        result = super().__new__(cls, identity._finite(token))
        result.literal = token
        return result


def strict_json(raw):
    def unique(pairs):
        need(len(pairs)==len(dict(pairs)),"NATIVE_DUPLICATE_KEY")
        return dict(pairs)
    try:
        return identity.decode_native(raw, unique, parse_float=_LiteralFloat, parse_int=_LiteralInt)
    except (TypeError,ValueError,UnicodeError,RecursionError,OverflowError):
        raise Gap("REJECT","NATIVE_INVALID_JSON") from None


class Tape:
    """Walk only through the original witness being consumed, never past it."""
    def __init__(self,ticket,ticket_sha256,registration,events,withheld=()):
        if registration is None:
            hold("COLLECTOR_REGISTRATION_MISSING")
        need(is_digest(ticket_sha256) and registration.get("ticket_sha256")==ticket_sha256 and
             bool(ticket["clock_id"]) and registration["clock_id"]==ticket["clock_id"] and
             registration["launch_id"]==ticket["launch_id"] and
             type(registration["monotonic_ns"]) is int and registration["monotonic_ns"]>=0,"COLLECTOR_REGISTRATION_WRONG")
        self.events=list(events)
        self.withheld=set(withheld)
        self.ticket=ticket
        self.clock=registration["monotonic_ns"]
        self.position=-1
        self.scanned=-1
        self.labels=set()
        self.witness={}

    def slot(self,name):
        candidates=[] if name in self.withheld else [i for i,r in enumerate(self.events) if r.get("event")==name]
        if not candidates:
            hold("MISSING_EVENT",event=name)
        return candidates[0]

    def scan_through(self,index):
        """Validate the original envelopes through a known evidence fence."""
        for i in range(self.scanned+1,index+1):
            row=self.events[i]
            event=row.get("event")
            if row.get("clock") is None:
                hold("MISSING_EVENT_CLOCK",event=event)
            clock=row["clock"]
            expected=f"{self.ticket['launch_id']}:{i+1}"
            need(event in NAMES and row.get("event_id")==clock.get("event_id")==expected and
                 clock.get("event")==event,"EVENT_CLOCK_PAIR_MISMATCH",event=event)
            need(clock.get("clock_id")==self.ticket["clock_id"],"CLOCK_DOMAIN_MISMATCH",event=event)
            v=clock.get("monotonic_ns")
            need(type(v) is int and v>self.clock,"CLOCK_NOT_INCREASING",event=event)
            need(event=="API" or event not in self.labels,"DUPLICATE_EVENT",event=event)
            self.labels.add(event)
            self.clock=v
            self.scanned=i

    def take(self,name):
        index=self.slot(name)
        need(index>self.position,"EVENT_OUT_OF_ORDER",event=name)
        self.scan_through(index)
        self.position=index
        row=self.events[index]
        self.witness[name]={"event_id":row["event_id"],"clock_id":row["clock"]["clock_id"],
                            "monotonic_ns":row["clock"]["monotonic_ns"],
                            "source_utc_unix_ns":row["clock"].get("utc_unix_ns")}
        return row["payload"]

    def upto(self):
        return self.events[:self.position+1]

    def disallow_seen(self,name,reason):
        need(name not in self.labels,reason,event=name)


def snapshot(data,roster,event):
    need(isinstance(data,dict),"INVALID_SNAPSHOT",event=event)
    if set(roster)-set(data):
        hold("MISSING_SNAPSHOT_MEMBER",event=event,path=min(set(roster)-set(data)))
    need(set(data)==set(roster),"UNEXPECTED_SNAPSHOT_MEMBER",event=event)
    for p,r in data.items():
        digest=r.get("sha256")
        need(type(r.get("bytes")) is int and r["bytes"]>=0 and type(r.get("mtime_ns")) is int and
             isinstance(digest,str) and len(digest)==64 and all(x in "0123456789abcdef" for x in digest),
             "INVALID_SNAPSHOT_MEMBER",event=event,path=p)
    return data


def signatures(data):
    return {p:(v["bytes"],v["sha256"]) for p,v in data.items()}


def mismatches(a,b):
    sa,sb=signatures(a),signatures(b)
    return [p for p in sorted(sa) if sa[p]!=sb[p]]


def stable(now, reference, protected, name, reason):
    drift=mismatches(now,reference)
    need(not drift,reason,event=name,path=drift[0] if drift else None)
    same_protected(now,reference,protected,name)


def same_protected(now, baseline, protected, event):
    for key in sorted(protected):
        need(now[key]==baseline[key],"PROTECTED_MEMBER_TOUCHED",event=event,path=key)


def exact_bytes(read, key, evidence, kind):
    try:
        raw=read(key)
    except (FileNotFoundError, KeyError):
        hold("MISSING_"+kind+"_BYTES",artifact=key)
    except OSError as exc:
        hold(kind+"_READ_NOT_AVAILABLE",artifact=key,read_error=type(exc).__name__)
    if raw is None:
        hold("MISSING_"+kind+"_BYTES",artifact=key)
    need(isinstance(raw,bytes) and len(raw)==evidence["bytes"] and sha(raw)==evidence["sha256"],
         kind+"_BYTES_MISMATCH",artifact=key)
    return raw


def close_same(row,sid):
    return row=={"session":sid,"status":"closed"}


def topology_view(doc):
    need(isinstance(doc,dict) and doc.get("version")=="2.0.0" and isinstance(doc.get("components"),dict),
         "NATIVE_BAD_DOCUMENT")
    components={}
    for c in doc["components"].values():
        props=c.get("props")
        pins=c.get("pinInfoMap")
        uid=props.get("Unique ID") if isinstance(props,dict) else None
        need(isinstance(uid,str) and uid and uid not in components and isinstance(pins,dict),"NATIVE_UID_OR_PINS_INVALID")
        net={}
        for pin,row in pins.items():
            need(isinstance(row,dict) and row.get("number")==pin and isinstance(row.get("net"),str),
                 "NATIVE_PIN_INVALID",component_id=uid,pin=pin)
            net[pin]=row["net"]
        components[uid]=net
    return components


def _with_literals(row):
    # Missing fields and replaced containers need their original numeric tokens
    # just as much as individual scalar changes. Avoid a second recursive walk.
    for side in ("before", "after"):
        stack = [(False, row[side])]
        chunks = []
        numeric = False
        while stack:
            punctuation, value = stack.pop()
            if punctuation:
                chunks.append(value)
            elif type(value) in (_LiteralInt, _LiteralFloat):
                numeric = True
                chunks.append(value.literal)
            elif type(value) in (dict, list):
                obj = type(value) is dict
                chunks.append("{" if obj else "[")
                stack.append((True, "}" if obj else "]"))
                keys = list(value) if obj else range(len(value))
                for index in reversed(range(len(keys))):
                    key = keys[index]
                    stack.append((False, value[key]))
                    if obj:
                        stack.append((True, json.dumps(key) + ":"))
                    if index:
                        stack.append((True, ","))
            else:
                chunks.append(json.dumps(value, allow_nan=False))
        if numeric:
            row[side + "_literal"] = "".join(chunks)
    return row


def difference(a,b,path=""):
    # Flat, iterative walk over decoded JSON fields. No path or directory walk.
    stack=[(a,b,path)]
    while stack:
        left,right,key=stack.pop()
        if type(left) is type(right) is dict:
            for k in reversed(sorted(set(left)|set(right))):
                child=key+"/"+k.replace("~","~0").replace("/","~1")
                if k not in left or k not in right:
                    yield _with_literals({"path":child,"before_present":k in left,"after_present":k in right,
                           "before":left.get(k),"after":right.get(k)})
                else:
                    stack.append((left[k],right[k],child))
        elif type(left) is type(right) is list and len(left) == len(right):
            for index in reversed(range(len(left))):
                stack.append((left[index], right[index], key + "/" + str(index)))
        elif (type(left) is not type(right) or left != right
              or (type(left) in (_LiteralInt, _LiteralFloat) and left.literal != right.literal)):
            row = {"path":key,"before_present":True,"after_present":True,"before":left,"after":right}
            yield _with_literals(row)


def strict_value(pre,post,target):
    pairs={}
    for side in SIDES:
        one=pre[side][1]
        two=post[side][1]
        def keyed(doc):
            fields={k:v for k,v in doc.items() if k!="components"}
            fields["components"]={c["props"]["Unique ID"]:c for c in doc["components"].values()}
            return fields
        pairs[side]=list(difference(keyed(strict_json(one)),keyed(strict_json(two))))
    want="/components/"+target["uid"].replace("~","~0").replace("/","~1")+"/props/Value"
    desired={"path":want,"before_present":True,"after_present":True,"before":target["from"],"after":target["to"]}
    return {"status":"PASS" if pairs=={"sch":[],"pcb":[desired]} else "REJECT",
            "reason":None if pairs=={"sch":[],"pcb":[desired]} else "NOT_STRICT_SINGLE_VALUE",
            "changes":pairs,"not_a_persistence_verdict":True}


def apply_fact(fact):
    if fact["status"]!="PASS":
        raise Gap(fact["status"],fact["reason"])


def evaluate(*, ticket: Mapping, ticket_sha256: str, registration: Mapping | None, events: Sequence[Mapping],
             transfer_pins: Mapping, archive_index: Mapping | None,
             native_read: Callable[[str],bytes | None], archive_read: Callable[[str],bytes | None],
             precheck: Callable[[PrecheckRequest],PrecheckReceipt], plan: Mapping, withheld_events=(),
             review_value: Callable[[ValueReviewRequest],Mapping] | None=None):
    """Supplied evidence is immutable; readers return original bytes or None.

    precheck is the caller's independent pre-open/native checker on only the PRE view.
    A PASS receipt must match this capture/session/version/evidence; no statement
    here authenticates who issued it. Transfer and closed cut custody are upstream.
    Optional review_value runs only on the same six original ENET objects and
    closed bytes already admitted through genuine cold readback. It does not
    affect persistence or replace the independent strict literal comparison.
    No file system, editor, timestamp generation or hardware operations here.
    """
    verdicts={n:dict(PENDING) for n in STAGES}
    facts={}
    local={}
    strict={"status":"HOLD","reason":"POST_NATIVE_PAIR_NOT_VERIFIED","not_a_persistence_verdict":True}
    stage="before"
    tape=None
    first=None
    pre=None
    post=None
    rejected_post=None
    opened=None
    target=None
    pending_review=None
    review={"status":"HOLD","reason":"COLD_READBACK_NOT_ADMITTED"}
    review_native={}
    review_witness={}
    held_cut={}
    try:
        tape=Tape(ticket,ticket_sha256,registration,events,withheld_events)
        policy=ticket["targeted_ack_policy"]
        approved=ticket["prospective_disk_contract"]
        roster=plan["members"]
        protected=set(approved["protected_paths"])
        target=policy["target"]
        edit=ticket["independent_edit"]
        need(is_digest(plan.get("project_snapshot_id")) and is_digest(edit.get("manifest_sha256")) and
             edit["project_snapshot_id"]==plan["project_snapshot_id"] and
             edit["runtime_token"]==plan["expected_runtime_token"] and
             edit["document_scope"]==plan["document_scope"],"TICKET_INDEPENDENT_PLAN_MISMATCH")
        def read_snap(name,nested=False):
            raw=tape.take(name)
            return snapshot(raw["files"] if nested else raw,roster,name)

        def native_pair(phase,sess,side_order):
            witnessed,blobs={},{}
            for side in side_order:
                role=phase+"_"+side.upper()
                tag="EXPORT_"+role
                desc=tape.take(tag)
                if not isinstance(transfer_pins,dict) or role not in transfer_pins:
                    hold("MISSING_NATIVE_TRANSFER",artifact=role,event=tag)
                sent=transfer_pins[role]
                need(desc.get("session")==sess["session"],"NATIVE_TRANSFER_SESSION_MISMATCH",artifact=role,event=tag)
                need((sent.get("event_id"),sent.get("sha256"),sent.get("bytes"))==
                     (tape.witness[tag]["event_id"],desc.get("sha256"),desc.get("size")),
                     "NATIVE_TRANSFER_WITNESS_MISMATCH",artifact=role,event=tag)
                data=exact_bytes(native_read,role,sent,"NATIVE")
                need(isinstance(desc.get("focus_before"),dict) and isinstance(desc.get("focus_after"),dict),
                     "EXPORTED_SCOPE_NOT_OBSERVED",artifact=role,event=tag)
                witnessed[side]={"session":desc["session"],"before":desc["focus_before"],"after":desc["focus_after"]}
                blobs[side]=({"bytes":sent["bytes"],"sha256":sent["sha256"]},data)
            try:
                scope=identity.bind_views(plan,sess,witnessed,blobs)
            except identity.Refused as exc:
                raise Gap("REJECT",str(exc),phase=phase) from None
            if review_value is not None:
                for side,(_,data) in blobs.items():
                    role=f"{phase}_{side.upper()}"
                    tag="EXPORT_"+role
                    review_native[role]=data
                    review_witness[role]=dict(tape.witness[tag],session=sess["session"],
                                              sha256=blobs[side][0]["sha256"],bytes=len(data))
            return blobs,scope

        def recorded_post():
            # Both callers use the same original window and the same outcome;
            # no late old-session reply may backfill either claim.
            nonlocal tape,post,rejected_post
            if post is not None:
                return post
            if rejected_post is not None:
                status,reason,details=rejected_post
                raise Gap(status,reason,**details)
            branch=Tape(ticket,ticket_sha256,registration,events,withheld_events)
            active=tape
            try:
                branch.take("EXPORT_PRE_PCB")
                lower=branch.slot("DISK_AFTER_EXPLICIT_SAVE")
                upper=branch.slot("BEFORE_CLOSE")
                pcb_slot=branch.slot("EXPORT_POST_PCB")
                sch_slot=branch.slot("EXPORT_POST_SCH")
                for event,index in (("EXPORT_POST_PCB",pcb_slot),("EXPORT_POST_SCH",sch_slot)):
                    need(lower<index<upper,"POST_EXPORT_OUTSIDE_SAVE_WINDOW",event=event,
                         position="before_save_snapshot" if index<=lower else "after_preclose_snapshot",
                         lower="DISK_AFTER_EXPLICIT_SAVE",upper="BEFORE_CLOSE")
                need(pcb_slot<sch_slot,"POST_EXPORT_PAIR_OUT_OF_ORDER",event="EXPORT_POST_SCH")
                # Only the original preclose fence can bound a POST. A close
                # or reopen event already present before it is contradictory.
                terminal={"CLOSED","AFTER","CUT_START","CUT_COMPLETE","DISK_BEFORE_REOPEN",
                          "REOPEN_SESSION","REOPEN_CLOSED","DISK_AFTER_REOPEN_CLOSE"}
                earlier=next((r.get("event") for r in branch.events[:upper] if r.get("event") in terminal),None)
                need(earlier is None,"POST_WINDOW_ALREADY_CLOSED",event=earlier,upper="BEFORE_CLOSE")
                # Check every original clock through the fence *before* any
                # POST byte reader is called. A later repeat cannot change
                # the independently valid comparison or fill a missing slot.
                # The continuing tape still checks such contradictions in
                # whichever later stage actually observes them.
                branch.take("DISK_AFTER_EXPLICIT_SAVE")
                branch.scan_through(upper)
                tape=branch
                pair,_=native_pair("POST",opened,("pcb","sch"))
                branch.take("BEFORE_CLOSE")
                post=pair
            except Gap as gap:
                rejected_post=(gap.status,gap.reason,gap.details)
                raise
            finally:
                tape=active
            local["post_source_events"]=branch.witness
            return pair

        bundle=tape.take("BUNDLE")
        need(bundle.get("manifest_sha256")==ticket["independent_edit"]["manifest_sha256"] and bundle.get("edit_packaged_directly") is True,
             "EDIT_INPUT_ENVELOPE_MISMATCH")
        baseline=read_snap("BEFORE")
        docs=tape.take("TARGETED_PUBLIC_DOCS")
        opened=tape.take("SESSION")
        sid=opened["session"]
        bridge=tape.take("BRIDGE")
        tape.take("LIVE_TREE")
        pre,pre_scope=native_pair("PRE",opened,SIDES)
        try:
            identity.bind_open(plan,opened,bridge,pre_scope["opened_session_id"])
        except identity.Refused as exc:
            raise Gap("REJECT",str(exc),event="SESSION") from None
        binding=PrecheckBinding(ticket["launch_id"],ticket_sha256,plan["project_snapshot_id"],edit["manifest_sha256"],
                                plan["expected_runtime_token"],sid,tape.witness["EXPORT_PRE_PCB"]["event_id"],
                                pre["sch"][0]["sha256"],pre["pcb"][0]["sha256"])
        try:
            before_result=precheck(PrecheckRequest(binding,tuple(deepcopy(tape.upto())),
                                   {f"PRE_{side.upper()}":blob for side,(_,blob) in pre.items()}))
        except OSError as exc:
            raise Gap("HOLD","PRECHECK_SOURCE_UNAVAILABLE",read_error=type(exc).__name__) from None
        except (ValueError,KeyError,TypeError) as exc:
            raise Gap("REJECT","PRE_BINDING_NOT_ACCEPTED",error_type=type(exc).__name__) from None
        if before_result is None:
            hold("MISSING_PRECHECK_RECEIPT")
        need(isinstance(before_result,PrecheckReceipt) and isinstance(before_result.checker_id,str) and
             bool(before_result.checker_id) and before_result.binding==binding,"PRECHECK_RECEIPT_BINDING_MISMATCH")
        need(before_result.status in {"PASS","HOLD","REJECT"} and
             ((before_result.reason is None) if before_result.status=="PASS" else
              isinstance(before_result.reason,str) and bool(before_result.reason)), "INVALID_PRECHECK_STATUS")
        if before_result.status!="PASS":
            raise Gap(before_result.status,before_result.reason,checker_id=before_result.checker_id)
        local["independent_precheck"]={"checker_id":before_result.checker_id,"binding":asdict(binding)}
        local["before_scope"]=pre_scope
        verdicts[stage]={"status":"PASS","reason":None}

        stage="written"
        tape.take("APPLY_SCOPE")
        tape.take("APPLY_ATTEMPT")
        tape.take("APPLY_RETURN")
        tape.disallow_seen("APPLY_UNCONFIRMED","MODIFY_OUTCOME_UNCONFIRMED")
        response=ack.evaluate(policy,opened,tape.upto())["request_response"]
        facts["apply_response"]=response
        apply_fact(response)
        disk_after_modify=read_snap("DISK_AFTER_MODIFY")
        stable(disk_after_modify,baseline,protected,"DISK_AFTER_MODIFY","DISK_CHANGED_BEFORE_EXPLICIT_SAVE")
        tape.take("FRESH_GET_ATTEMPT")
        tape.take("FRESH_GET_AFTER_MODIFY")
        tape.disallow_seen("APPLY_UNCONFIRMED","MODIFY_OUTCOME_UNCONFIRMED")
        fresh=ack.evaluate(policy,opened,tape.upto())["new_value_observation"]
        facts["fresh_get"]=fresh
        apply_fact(fresh)
        before_save=read_snap("DISK_BEFORE_EXPLICIT_SAVE")
        stable(before_save,baseline,protected,"DISK_BEFORE_EXPLICIT_SAVE","DISK_CHANGED_BEFORE_EXPLICIT_SAVE")
        attempt=tape.take("SAVE_ATTEMPT")
        need(attempt.get("session")==sid and attempt.get("method")=="PCB_Document.save" and
             type(attempt.get("attempt")) is int and attempt["attempt"]==1,"SAVE_ATTEMPT_NOT_BOUND")
        saved_return=tape.take("SAVE_RETURN")
        tape.disallow_seen("SAVE_UNCONFIRMED","SAVE_OUTCOME_UNCONFIRMED")
        need(docs.get("save",{}).get("returns",{}).get("type")=="boolean","DOCUMENTED_SAVE_RETURN_NOT_BOOLEAN")
        scope=plan["document_scope"]
        wanted={"id":target["id"],"uid":target["uid"],"ref":target["ref"],"value":target["to"]}
        guard=saved_return.get("scope",{})
        board=guard.get("currentBoard",{})
        need((guard.get("board"),guard.get("focused"),guard.get("pcb"),guard.get("schematic"))==
             (scope["board"],scope["pcb"],scope["pcb"],scope["sch"]) and
             (board.get("uuid"),board.get("pcb"),board.get("schematic"))==(scope["board"],scope["pcb"],scope["sch"])
             and saved_return.get("target")==wanted,"SAVE_REPLY_SCOPE_MISMATCH")
        if saved_return.get("result") is None:
            hold("SAVE_BOOLEAN_NOT_OBSERVED")
        need(saved_return.get("result") is True and saved_return.get("resultType")=="boolean","SAVE_NOT_ACKNOWLEDGED")
        facts["explicit_save"]={"status":"PASS","reason":"BOUND_SEPARATE_SAVE_TRUE"}
        written=read_snap("DISK_AFTER_EXPLICIT_SAVE")
        tape.disallow_seen("SAVE_UNCONFIRMED","SAVE_OUTCOME_UNCONFIRMED")
        same_protected(written,baseline,protected,"DISK_AFTER_EXPLICIT_SAVE")
        changed=set(mismatches(written,baseline))
        expected=set(approved["expected_write_paths"])
        if not changed:
            hold("SAVE_BYTES_NOT_OBSERVED")
        need(changed==expected,"UNEXPECTED_SAVE_BYTE_SCOPE",observed=sorted(changed))
        facts["written_bytes"]={"status":"PASS","paths":sorted(changed),
            "interval":[tape.witness["DISK_BEFORE_EXPLICIT_SAVE"],tape.witness["DISK_AFTER_EXPLICIT_SAVE"]]}
        verdicts[stage]={"status":"PASS","reason":None}

        stage="first_close"
        before_close=read_snap("BEFORE_CLOSE")
        stable(before_close,written,protected,"BEFORE_CLOSE","BYTES_DRIFT_BEFORE_CLOSE")
        need(close_same(tape.take("CLOSED"),sid),"FIRST_CLOSE_NOT_NORMAL_OR_WRONG_SESSION")
        cut=read_snap("AFTER",nested=True)
        stable(cut,written,protected,"AFTER","BYTES_DRIFT_AFTER_FIRST_CLOSE")
        for marker in ("CUT_START","CUT_COMPLETE"):
            need(tape.take(marker)=={"cut":"after-first-closed-before-reopen","session":sid},
                 "CUT_WRONG_PHASE_OR_SESSION",event=marker)
        if archive_index is None:
            hold("MISSING_ARCHIVE_INDEX")
        if set(roster)-set(archive_index):
            hold("MISSING_ARCHIVE_INDEX_MEMBER",path=min(set(roster)-set(archive_index)))
        need(archive_index==cut,"ARCHIVE_SOURCE_INDEX_MISMATCH")
        n=0
        for name in sorted(roster):
            data=exact_bytes(archive_read,name,cut[name],"ARCHIVE")
            n+=len(data)
            if review_value is not None:
                held_cut[name]=data
        facts["closed_archive"]={"status":"PASS","members":len(roster),"bytes":n,"session":sid}
        verdicts[stage]={"status":"PASS","reason":None}

        stage="reopen"
        # POST was recorded before first close; consume its bytes for live identity
        # and topology only now. Do not move the source record or change its time.
        post=recorded_post()
        for side in SIDES:
            topology_view(strict_json(pre[side][1]))
            topology_view(strict_json(post[side][1]))
        strict=strict_value(pre,post,target)
        before_open=read_snap("DISK_BEFORE_REOPEN")
        stable(before_open,cut,protected,"DISK_BEFORE_REOPEN","BYTES_DRIFT_BEFORE_REOPEN")
        reopened=tape.take("REOPEN_SESSION")
        new=reopened.get("session")
        need(isinstance(new,str) and new and new!=sid and reopened.get("previous")==sid,
             "REOPEN_SESSION_NOT_FRESH_OR_LINKED")
        opened_disk=read_snap("DISK_AFTER_REOPEN")
        stable(opened_disk,cut,protected,"DISK_AFTER_REOPEN","REOPEN_DISK_BYTES_DRIFT")
        new_bridge=tape.take("BRIDGE_REOPEN")
        need(new_bridge.get("session")==new,"REOPEN_BRIDGE_WRONG_SESSION")
        try:
            identity.bind_open(plan,reopened,new_bridge,new)
        except identity.Refused as exc:
            raise Gap("REJECT",str(exc),event="REOPEN_SESSION") from None
        tree=tape.take("REOPEN_TREE")
        old_tree=next(row["payload"] for row in tape.upto() if row["event"]=="LIVE_TREE")
        same_catalog=lambda label: sorted(tree.get(label,[]),key=lambda x:x["uuid"])==sorted(old_tree.get(label,[]),key=lambda x:x["uuid"])
        need(tree.get("session")==new and tree.get("ready") is True and
             tree.get("project")==plan["expected_runtime_token"] and
             same_catalog("pages") and same_catalog("pcbs"),"REOPEN_TREE_NOT_BOUND")
        cold,live_scope=native_pair("REOPEN",reopened,("pcb","sch"))
        need(all(cold[side][1]==post[side][1] for side in SIDES),"REOPEN_NATIVE_BYTES_DRIFT")
        reference=topology_view(strict_json(pre["pcb"][1]))
        for label,pair in (("PRE",pre),("POST",post),("REOPEN",cold)):
            for side in SIDES:
                actual=topology_view(strict_json(pair[side][1]))
                need(actual==reference,"NATIVE_TOPOLOGY_CHANGED",artifact=label+"_"+side.upper())
        after_export=read_snap("DISK_AFTER_REEXPORT")
        stable(after_export,cut,protected,"DISK_AFTER_REEXPORT","BYTES_DRIFT_AFTER_COLD_EXPORT")
        facts["application_cold_reopen"]={"status":"PASS","session":new,"previous":sid,"same_path":reopened["path"],
            "both_native_bytes_match_post":True,"topology_matches_pre":True,"scope":live_scope}
        verdicts[stage]={"status":"PASS","reason":None}
        if review_value is not None:
            try:
                pending_review=deepcopy(ValueReviewRequest(ticket["launch_id"],ticket_sha256,dict(target),binding,
                    dict(review_native),deepcopy(review_witness),dict(held_cut),deepcopy(cut),
                    deepcopy(tape.witness | local["post_source_events"]),new))
            except Exception as err:
                review={"status":"HOLD","reason":"VALUE_REVIEW_SNAPSHOT_FAILED","error_type":type(err).__name__}

        stage="second_close"
        need(close_same(tape.take("REOPEN_CLOSED"),new),"SECOND_CLOSE_NOT_NORMAL_OR_WRONG_SESSION")
        closed=read_snap("DISK_AFTER_REOPEN_CLOSE")
        stable(closed,cut,protected,"DISK_AFTER_REOPEN_CLOSE","SECOND_CLOSE_BYTES_DRIFT")
        facts["final_close"]={"status":"PASS","session":new,"archive_members_equal":len(roster)}
        verdicts[stage]={"status":"PASS","reason":None}

    except Gap as gap:
        verdicts[stage]={"status":gap.status,"reason":gap.reason}
        first={"stage":stage,"reason":gap.reason,**gap.details}
    except (TypeError,KeyError,AttributeError,IndexError,ValueError) as exc:
        verdicts[stage]={"status":"REJECT","reason":"INVALID_PARSED_EVIDENCE"}
        first={"stage":stage,"reason":"INVALID_PARSED_EVIDENCE","diagnostic":type(exc).__name__+":"+str(exc)}
    if strict["status"]=="HOLD" and pre is not None and verdicts["before"]["status"]=="PASS":
        # This is a side observation, not a prerequisite or a persistence pass.
        # Even a missing archive or late close cannot wipe definite PRE/POST changes.
        try:
            post=post if post is not None else recorded_post()
            for side in SIDES:
                topology_view(strict_json(pre[side][1]))
                topology_view(strict_json(post[side][1]))
            strict=strict_value(pre,post,target)
        except Gap as gap:
            strict={"status":"HOLD","reason":gap.reason,"not_a_persistence_verdict":True}
        except (KeyError,TypeError,ValueError,AttributeError):
            strict={"status":"HOLD","reason":"INVALID_NATIVE_COMPARISON_EVIDENCE","not_a_persistence_verdict":True}
    result={"status":verdicts[stage]["status"],"stages":verdicts,"first_issue":first,
            "facts":facts,"strict_single_value":strict,"witnesses":tape.witness if tape is not None else {},
            "additional_source_references":local,"no_product_or_hardware_release":True}
    if review_value is not None:
        # Deliver only after the persistence verdict is final, even on a failed
        # second close. Nothing in the callback can supply a missing witness.
        if pending_review is not None:
            try:
                raw_review=review_value(pending_review)
                need(isinstance(raw_review,Mapping),"INVALID_VALUE_REVIEW_RESULT")
                down=deepcopy(dict(raw_review))
                need(down.get("status") in {"BLOCKED","REFERENCE_ONLY","HOLD","REJECT"},
                     "INVALID_VALUE_REVIEW_RESULT")
                review=down
            except Gap as err:
                review={"status":err.status,"reason":err.reason}
            except OSError:
                review={"status":"HOLD","reason":"VALUE_REVIEW_SOURCE_UNAVAILABLE"}
            except Exception as err:
                review={"status":"REJECT","reason":"VALUE_REVIEW_NOT_ADMITTED","error_type":type(err).__name__}
        result["product_value_sync_review"]=review
    return result
