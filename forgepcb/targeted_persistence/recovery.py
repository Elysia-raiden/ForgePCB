"""Read-only recovery evidence consumer for a previously witnessed targeted change.

Nothing here restores a file, opens a document, grants a lease or signs a record.
The caller independently holds source/cold capture tickets and exact receipts.
"""
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import PurePosixPath
import json

from .core import evaluate as evaluate_persistence

STAGES=("source_persistence","post_seed","restored_pre","new_cold_open")
PENDING={"status":"HOLD","reason":"PREREQUISITE_NOT_PROVEN"}


@dataclass(frozen=True)
class HeldRecovery:
    ticket_sha256: str
    edit_manifest_sha256: str
    before_inventory: Mapping
    after_inventory: Mapping
    seeded_witness_sha256: str
    restored_witness_sha256: str
    cold_preflight_sha256: str
    cold_summary_sha256: str
    cold_wire_sha256: str
    cold_result_sha256: str
    cold_nonce: str
    cold_session: str
    prior_sessions: tuple[str,...]
    entry: str
    excluded_pcb: str
    getter_field: str | None = None
    getter_event: str = "NATIVE_GET"


@dataclass(frozen=True)
class Evidence:
    seeded_witness: bytes | None
    restored_witness: bytes | None
    cold_preflight: bytes | None
    cold_summary: bytes | None
    cold_wire: bytes | None
    cold_result: bytes | None
    cold_stdin_manifest: bytes | None = None


@dataclass(frozen=True)
class HeldR3Path:
    """Independently held initial request and exact raw CLI/packet provenance."""
    expected_path: str
    open_argv: tuple[str,...]
    stdin_manifest_sha256: str
    open_stdout_sha256: str
    close_stdout_sha256: str


@dataclass(frozen=True)
class ReadFile:
    data: bytes
    identity: tuple[int,int]
    mtime_ns: int


@dataclass(frozen=True)
class ColdObservation:
    """Original pinned cold wire, including its SCOPE and adjacent EXPORT/RAW tags."""
    events: Mapping
    order: tuple[str,...]
    native: Mapping
    separately_recorded: Mapping = field(default_factory=dict)


def cold_wire_order(getter_event):
    """Canonical evidence order shared by the decoder and recovery consumer."""
    return ("BUNDLE","BEFORE","SCOPE","SESSION","BRIDGE","LIVE_TREE","EXPORT_SCH","RAW_SCH",
            "EXPORT_PCB","RAW_PCB",getter_event,"BEFORE_CLOSE","CLOSED","AFTER")


class Refused(Exception):
    def __init__(self,status,reason,**fields):
        super().__init__(reason)
        self.status,self.reason,self.fields=status,reason,fields


def abort(reason,**fields):
    raise Refused("REJECT",reason,**fields)


def hold(reason,**fields):
    raise Refused("HOLD",reason,**fields)


def need(ok,why,**fields):
    if not ok:
        abort(why,**fields)


def sha(raw):
    return sha256(raw).hexdigest()


def digest(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)


def word(x):
    return isinstance(x,str) and bool(x) and x==x.strip()


def fields(row):
    need(isinstance(row,Mapping) and type(row.get("bytes")) is int and row["bytes"]>=0 and
         digest(row.get("sha256")),"INVALID_SNAPSHOT_ROW")
    return row["sha256"],row["bytes"]


def inventory(rows):
    need(isinstance(rows,Mapping),"INVALID_SNAPSHOT")
    result={}
    for p,v in rows.items():
        need(word(p) and "\\" not in p and ":" not in p,"INVALID_MEMBER_NAME")
        path=PurePosixPath(p)
        need(path.parts and not path.is_absolute() and ".." not in path.parts and path.as_posix()==p,"INVALID_MEMBER_NAME")
        result[p]=fields(v)
    return result


def enc(raw):
    try:
        def strict(rows):
            need(len(rows)==len(dict(rows)),"DUPLICATE_WITNESS_FIELD")
            return dict(rows)
        return json.loads(raw,object_pairs_hook=strict)
    except (TypeError,UnicodeError,ValueError):
        abort("INVALID_JSON_WITNESS")


def pinned(raw,expect,label, *, json_body=True):
    if raw is None:
        hold("MISSING_HELD_EVIDENCE",artifact=label)
    need(type(raw) is bytes and digest(expect) and sha(raw)==expect,"WRONG_HELD_EVIDENCE_HASH",artifact=label)
    if not json_body:
        return raw
    obj=enc(raw)
    need(isinstance(obj,dict),"INVALID_HELD_EVIDENCE_ROOT",artifact=label)
    return obj


def id_pair(value):
    need(isinstance(value,(tuple,list)) and len(value)==2 and
         all(type(x) is int and x>=0 for x in value) and value[1]>0,"INVALID_PHYSICAL_IDENTITY")
    return tuple(value)


def witness_meta(row):
    ident=row.get("identity")
    if ident is None and "dev" in row and "ino" in row:
        ident=(row["dev"],row["ino"])
    need(type(row.get("mtime_ns")) is int and row["mtime_ns"]>=0,"INVALID_FILE_MTIME")
    return fields(row),id_pair(ident),row["mtime_ns"]


def stage_read(reader,path):
    try:
        item=reader(path)
    except (FileNotFoundError,KeyError):
        item=None
    except OSError as err:
        hold("ARTIFACT_READ_UNAVAILABLE",artifact=path,error_type=type(err).__name__)
    if item is None:
        hold("MISSING_ARTIFACT_BYTES",artifact=path)
    return item


def physical(reader,path,want,kind):
    value=stage_read(reader,path)
    need(isinstance(value,ReadFile) and type(value.data) is bytes and
         type(value.mtime_ns) is int and value.mtime_ns>=0,"INVALID_FILE_RECEIPT",artifact=path)
    if (sha(value.data),len(value.data))!=fields(want):
        abort(kind+"_BYTES_MISMATCH",artifact=path)
    if ("identity" in want or "dev" in want) and ((sha(value.data),len(value.data)),id_pair(value.identity),value.mtime_ns)!=witness_meta(want):
        abort(kind+"_PHYSICAL_WITNESS_MISMATCH",artifact=path)
    return value


def distinct(rows,existing=()):
    primary={id_pair(x) for x in existing}
    assigned=[id_pair(x) for x in rows]
    need(len(set(assigned))==len(assigned) and not (set(assigned)&primary),"SHARED_OR_ALIASED_MEMBER_IDENTITY")


def registered_entry(plan, members, entry):
    runtime=plan.get("runtime_entry")
    need(word(runtime) and "\\" not in runtime,"UNBOUND_COLD_ENTRY_MEMBER")
    opened=PurePosixPath(runtime)
    need(opened.is_absolute() and ".." not in opened.parts,"UNBOUND_COLD_ENTRY_MEMBER")
    matching={member for member in members
              if opened.parts[-len(PurePosixPath(member).parts):]==PurePosixPath(member).parts}
    need(matching=={entry} and plan.get("entry",entry)==entry,"UNBOUND_COLD_ENTRY_MEMBER")
    return runtime


def _r3_receipts(prepare,saved,result,packet,pin,path_pin,pre_idx):
    expected=path_pin.expected_path
    request=path_pin.open_argv
    shape=PurePosixPath(expected) if word(expected) else None
    need(shape is not None and shape.is_absolute() and not expected.startswith("//") and
         shape.as_posix()==expected and "\\" not in expected and ".." not in shape.parts and
         type(request) is tuple and request==("open","--path",expected,"--headless","false","--mode","offline") and
         prepare["expected_open"]==packet["open_argv"]==list(request),"R3_HELD_OPEN_REQUEST_MISMATCH")
    want={"project/"+k:v for k,v in pre_idx.items()}
    packed=inventory(packet["entries"])
    probe=packed.pop("probe.py",None)
    need(set(want)==set(packed) and packed==want and probe is not None and
         probe[0]==prepare["probe_sha256"]==result["probe_sha256"] and
         inventory(prepare["expected_entries"])==inventory(packet["entries"]) and
         digest(packet["stdin_sha256"]) and packet["stdin_sha256"]==result["stdin_sha256"] and
         result["exact_stdin_manifest_reproduced"] is True,"R3_STDIN_MANIFEST_MISMATCH")
    need(prepare["restoration_sha256"]==result["restoration_sha256"]==pin.restored_witness_sha256 and
         prepare["nonce"]==pin.cold_nonce and result["wire_sha256"]==saved["raw_sha256"]==pin.cold_wire_sha256 and
         result["status"]=="INDEPENDENT_OFFLINE_PATH_AND_RECOVERY_MATCH" and
         result["started_editor_in_verifier"] is False,
         "COLD_CLONE_LINEAGE_MISMATCH")


def _matching_props(doc,uid):
    components=doc.get("components")
    if not isinstance(uid,str) or not uid or not isinstance(components,dict):
        return []
    return [p for r in components.values() if isinstance(r,dict) and
            isinstance(p:=r.get("props"),dict) and p.get("Unique ID")==uid]


def _target_value_pair(documents,uid):
    """Only compare original native Value strings on the held UID."""
    sides={}
    for role in ("SCH","PCB"):
        rows=_matching_props(documents[role],uid)
        literal=None
        if not rows:
            status="UID_NOT_FOUND"
        elif len(rows)!=1:
            status="UID_NOT_UNIQUE"
        elif "Value" not in rows[0]:
            status="VALUE_NOT_RECORDED"
        elif not isinstance(rows[0]["Value"],str) or not rows[0]["Value"].strip():
            status="VALUE_NOT_NONEMPTY_TEXT"
        else:
            status="OBSERVED"
            literal=rows[0]["Value"]
        sides[role]={"status":status,"literal":literal}
    status="UNVERIFIED"
    if all(v["status"]=="OBSERVED" for v in sides.values()):
        status="MATCH" if sides["SCH"]["literal"]==sides["PCB"]["literal"] else "DIFFERENT"
    return {"status":status,"sides":sides}


def scope_get(doc,held_target,plan,session,original_pcb_doc,field):
    result=doc["getter"]
    scope=plan["document_scope"]
    focus={"active":scope["pcb"],"project":plan["expected_runtime_token"],"board":scope["board"],
           "pcb":scope["pcb"],"schematic":scope["sch"],"current_pcb":scope["pcb"]}
    need(doc["method"]=="PCB_PrimitiveComponent.get" and doc["session"]==session and
         result["before"]==result["after"]==focus and result["target"]==
         {"designator":held_target["ref"],"id":held_target["id"],"uid":held_target["uid"]},
         "GETTER_SCOPE_MISMATCH")
    need(result["value"]=={"kind":"string","literal":held_target["from"],"present":True},"GETTER_VALUE_NOT_PRE")
    if field is not None:
        rows=_matching_props(original_pcb_doc,held_target["uid"])
        need(len(rows)==1,"GETTER_ORIGINAL_TARGET_NOT_UNIQUE")
        expect=rows[0].get(field)
        need(isinstance(expect,str) and result["supplier_id"]=={"kind":"string","literal":expect},
             "GETTER_AUXILIARY_FIELD_NOT_PRE")
    return {"value":result["value"]["literal"],"auxiliary_reference_field":field,
            "auxiliary_value":result["supplier_id"]["literal"] if field is not None else None}


def evaluate_recovery(*, pinned_case: HeldRecovery, source_inputs: Mapping, evidence: Evidence,
                      pre_read: Callable[[str],ReadFile | None], restored_read: Callable[[str],ReadFile | None],
                      clone_read: Callable[[str],ReadFile | None],
                      decode_cold: Callable[[bytes],ColdObservation] | None = None,
                      r3_path: HeldR3Path | None = None, getter_separately_recorded: bool = False) -> dict:
    """Reuse targeted persistence; consume independent receipts and original held bytes.

    decode_cold checks the original wire and retained raw exports; file readers
    vouch for stable original nonlinked file metadata. Pins must be supplied
    by a custodian, not derived from the proposed file or a caller-declared PASS.
    """
    stages={key:dict(PENDING) for key in STAGES}
    facts={}
    original=None
    issue=None
    stage="source_persistence"

    def accept(details):
        stages[stage]={"status":"PASS","reason":None}
        facts[stage]=details

    try:
        pin=pinned_case
        need(isinstance(pin,HeldRecovery) and isinstance(evidence,Evidence),"INDEPENDENT_RECOVERY_PINS_REQUIRED")
        pre_idx,after_idx=inventory(pin.before_inventory),inventory(pin.after_inventory)
        plan=source_inputs["plan"]
        need(pre_idx and pre_idx.keys()==after_idx.keys() and inventory(plan["members"])==pre_idx and
             inventory(source_inputs["archive_index"])==after_idx,"SOURCE_CAPTURE_VERSION_MISMATCH")
        need(source_inputs["ticket_sha256"]==pin.ticket_sha256 and
             source_inputs["ticket"]["independent_edit"]["manifest_sha256"]==pin.edit_manifest_sha256,
             "SOURCE_CAPTURE_PIN_MISMATCH")
        wrong={n for n in pre_idx if pre_idx[n]!=after_idx[n]}
        approved=set(source_inputs["ticket"]["prospective_disk_contract"]["expected_write_paths"])
        need(wrong and wrong==approved,"NO_ACTUAL_POST_DELTA_OR_WRONG_SCOPE")
        wires,archive={},{}
        def keep(role):
            if role not in wires:
                wires[role]=source_inputs["native_read"](role)
            return wires[role]
        def keep_archive(name):
            if name not in archive:
                archive[name]=source_inputs["archive_read"](name)
            return archive[name]
        original=evaluate_persistence(**dict(source_inputs,native_read=keep,archive_read=keep_archive))
        if original["status"]!="PASS":
            raise Refused(original["status"],"SOURCE_PERSISTENCE_NOT_ESTABLISHED",source_issue=original["first_issue"])
        need(set(archive)==set(pre_idx) and all(type(b) is bytes and (sha(b),len(b))==after_idx[k]
                                                for k,b in archive.items()),"SOURCE_REAL_ARCHIVE_NOT_RETAINED")
        old=original["facts"]["closed_archive"]["session"]
        prior_reopen=original["facts"]["final_close"]["session"]
        accept(dict(sessions=[old,prior_reopen],actual_saved_changed_paths=sorted(wrong),
                    independent_strict_source_verdict=original["strict_single_value"]["status"]))

        stage="post_seed"
        seed=pinned(evidence.seeded_witness,pin.seeded_witness_sha256,"post_seed")
        sf=seed["files"]
        need(seed.get("status")=="VERIFIED_REAL_POST_SEED" and inventory(sf)==after_idx and
             set(seed["actually_different_from_PRE"])==wrong,"UNTOUCHED_TEMPLATE_OR_WRONG_SAVED_SEED")
        seeded_dir=id_pair(seed["physical_project_directory"])
        seed_ids={k:witness_meta(v)[1] for k,v in sf.items()}
        distinct(seed_ids.values())
        accept(dict(members=len(sf),root_id=list(seeded_dir),matched_actual_post=True))

        stage="restored_pre"
        restore=pinned(evidence.restored_witness,pin.restored_witness_sha256,"restored_pre")
        rf=restore["files"]
        need(restore.get("status")=="VERIFIED_REAL_POST_TO_PRE_RESTORE" and
             restore["initial_witness_sha256"]==pin.seeded_witness_sha256 and
             id_pair(restore["physical_project_directory"])==seeded_dir and
             restore["initial_reader_pid"]==seed["reader_pid"] and
             restore["reader_pid"]!=seed["reader_pid"],"RESTORE_NOT_INDEPENDENT_SAME_ROOT")
        need(inventory(rf)==pre_idx and set(restore["restored_paths"])==wrong and
             set(restore["unchanged_file_entities"])==set(pre_idx)-wrong,"RESTORE_MEMBER_SCOPE_MISMATCH")
        retained={}
        pre_ids={}
        for name in sorted(pre_idx):
            expected=physical(pre_read,name,pin.before_inventory[name],"PRE")
            current=physical(restored_read,name,rf[name],"RESTORED")
            need(expected.data==current.data,"RESTORED_NOT_BYTE_IDENTICAL",artifact=name)
            meta=witness_meta(rf[name])
            if name in wrong:
                need(meta[1] not in seed_ids.values(),"DIFFERENT_POST_MEMBER_NOT_REPLACED",artifact=name)
            else:
                need(meta==witness_meta(sf[name]),"PROTECTED_SEEDED_ENTITY_CHANGED",artifact=name)
            pre_ids[name]=id_pair(expected.identity)
            retained[name]=meta[1]
        distinct(pre_ids.values(),seed_ids.values())
        distinct(retained.values(),pre_ids.values())
        accept(dict(members=len(rf),changed_replaced=sorted(wrong),protected_unchanged=sorted(set(rf)-wrong)))

        stage="new_cold_open"
        runtime_entry=registered_entry(plan,pre_idx,pin.entry)
        prepare=pinned(evidence.cold_preflight,pin.cold_preflight_sha256,"cold_preflight")
        saved=pinned(evidence.cold_summary,pin.cold_summary_sha256,"cold_summary")
        result=pinned(evidence.cold_result,pin.cold_result_sha256,"cold_result")
        wire=pinned(evidence.cold_wire,pin.cold_wire_sha256,"cold_wire",json_body=False)
        need(prepare.get("status")=="PREPARED_NO_EDA","COLD_CLONE_LINEAGE_MISMATCH")
        if r3_path is not None:
            need(type(r3_path) is HeldR3Path and decode_cold is None,"R3_INDEPENDENT_PATH_PIN_REQUIRED")
            # The successful source persistence already consumed the independent
            # runtime entry. A different root cannot be introduced by R3 packets.
            need(r3_path.expected_path==runtime_entry,"R3_RUNTIME_ENTRY_MISMATCH")
            packet=pinned(evidence.cold_stdin_manifest,r3_path.stdin_manifest_sha256,"cold_stdin_manifest")
            _r3_receipts(prepare,saved,result,packet,pin,r3_path,pre_idx)
        else:
            need(callable(decode_cold),"COLD_WIRE_READER_UNAVAILABLE")
            need(prepare["source_restored_receipt_sha256"]==pin.restored_witness_sha256 and
                 prepare["source_post_seed_receipt_sha256"]==pin.seeded_witness_sha256 and
                 prepare["nonce"]==pin.cold_nonce and saved["raw_sha256"]==pin.cold_wire_sha256 and
                 result["frozen_restore_witness"]==pin.restored_witness_sha256,"COLD_CLONE_LINEAGE_MISMATCH")
        clone=prepare["clone"]
        origin=prepare["source_before"]["restored"]
        need(inventory(clone)==inventory(origin)==pre_idx and
             all(witness_meta(origin[p])==witness_meta(rf[p]) for p in rf),"COLD_CLONE_NOT_FROM_RESTORED_INSTANCE")
        distinct([witness_meta(x)[1] for x in clone.values()],
                 (*retained.values(),*pre_ids.values(),*seed_ids.values()))
        for name,row in sorted(clone.items()):
            physical(clone_read,name,row,"COLD_CLONE")
        try:
            if r3_path is None:
                decoded=decode_cold(wire)
            else:
                from .restore_wire import decode_r3_cold_wire
                decoded=decode_r3_cold_wire(wire,path_pin=r3_path,session=pin.cold_session,
                    receiver_cli_sha256=result["raw_cli_sha256"],getter_event=pin.getter_event,
                    getter_separately_recorded=getter_separately_recorded)
        except OSError:
            hold("COLD_WIRE_READER_UNAVAILABLE")
        need(isinstance(decoded,ColdObservation) and decoded.events==saved["observations"] and
             set(decoded.separately_recorded)<={pin.getter_event} and
             not set(decoded.separately_recorded)&set(decoded.events),"COLD_WIRE_OBSERVATIONS_MISMATCH")
        events=dict(decoded.events)|dict(decoded.separately_recorded)
        order=cold_wire_order(pin.getter_event)
        need(word(pin.getter_event) and len(set(order))==len(order) and decoded.order==order,"COLD_WIRE_ORDER_MISMATCH")
        sess=events["SESSION"]["session"]
        used={old,prior_reopen,*pin.prior_sessions}
        need(word(sess) and sess==pin.cold_session and sess not in used and
             events["SESSION"]["new_reopen"] is True and events["SESSION"]["mode"]=="OFFLINE",
             "OLD_SESSION_IS_NOT_NEW_COLD_OPEN")
        need(events["BUNDLE"]["nonce"]==pin.cold_nonce and events["BUNDLE"]["exact_manifest"] is True and
             events["BUNDLE"]["manifest_sha256"]==events["SESSION"]["manifest_sha256"]==pin.edit_manifest_sha256,
             "COLD_BUNDLE_PIN_MISMATCH")
        s=plan["document_scope"]
        scope=events["SCOPE"]
        need(events["BRIDGE"]=={"mode":"OFFLINE","version":plan["bridge_build"]} and
             (scope["board"],scope["schematic"],scope["pcb"],scope["other_pcb"])==
             (s["board"],s["sch"],s["pcb"],pin.excluded_pcb) and pin.excluded_pcb!=s["pcb"],
             "COLD_BOARD_SCOPE_MISMATCH")
        es,ep=events["EXPORT_SCH"],events["EXPORT_PCB"]
        need(es["active"]==s["page"] and es["barrier"] is True and es["ready"] and
             es["ready"][-1]==s["page"] and set(es["ready"])==set(scope["v1_pages"]) and
             (ep["active"],ep["board"],ep["schematic"],ep["excluded"])==
             (s["pcb"],s["board"],s["sch"],pin.excluded_pcb),"COLD_EXPORT_SCOPE_MISMATCH")
        tree=events["LIVE_TREE"]
        need(tree["ready"] is True and {r["uuid"] for r in tree["pcbs"]}=={s["pcb"],pin.excluded_pcb} and
             {r["uuid"] for r in tree["pages"] if r["parent"]==s["sch"]}==set(scope["v1_pages"]),
             "COLD_TREE_MISMATCH")
        documents={}
        for heading in ("SCH","PCB"):
            exp=events["EXPORT_"+heading]
            bits=decoded.native.get(heading)
            if bits is None:
                hold("MISSING_COLD_NATIVE_BYTES",role=heading)
            need(type(bits) is bytes and exp["session"]==sess and (len(bits),sha(bits))==(exp["size"],exp["sha256"])
                 and bits==wires["PRE_"+heading],
                 "COLD_EXPORT_NOT_ORIGINAL_PRE",role=heading)
            documents[heading]=enc(bits)
            need(documents[heading]["projectId"]==plan["expected_runtime_token"],
                 "COLD_EXPORT_NOT_ORIGINAL_PRE",role=heading)
        getter_receipt="readonly_getter" if r3_path is not None else "getter"
        need(result.get(getter_receipt,{}).get("receipt")==events[pin.getter_event],"COLD_GETTER_RECEIPT_MISMATCH")
        held_target=source_inputs["ticket"]["targeted_ack_policy"]["target"]
        getter=scope_get(events[pin.getter_event],held_target,plan,sess,documents["PCB"],pin.getter_field)
        guard=events["BEFORE"]
        close=events["AFTER"]["files"]
        need(inventory(guard)==inventory(events["BEFORE_CLOSE"])==inventory(close)==pre_idx and
             events["AFTER"]["content_unchanged"] is True and events["CLOSED"]=={"session":sess,"status":"closed"},
             "COLD_CLOSE_OR_DURABLE_BYTES_MISMATCH")
        needs=set(p for p in guard if guard[p]["mtime_ns"]!=events["BEFORE_CLOSE"][p]["mtime_ns"])
        final=set(p for p in guard if guard[p]["mtime_ns"]!=close[p]["mtime_ns"])
        need((needs|final)<={pin.entry} and final==set(events["AFTER"]["mtime_changed"]),
             "COLD_PROTECTED_TIMESTAMP_MOVED")
        if r3_path is not None:
            need(type(saved["slot_exit"]) is int and saved["slot_exit"]==0 and result["session"]==sess and
                 result["host_inputs_and_clones_unchanged"] is True and
                 result["normal_close_and_slot_released"] is True,"COLD_CLEANUP_NOT_WITNESSED")
        else:
            need(saved["exit_code"]==result["slot_exit"]==0 and
                 all(result.get(k) is True for k in ("host_clone_unchanged","host_sources_unchanged","ordinary_slot_removed")) and
                 result["session"]["session"]==sess,"COLD_CLEANUP_NOT_WITNESSED")
        proof=dict(session=sess,both_original_PRE_enet_equal=True,normal_close=True,checked_member_count=len(pre_idx),
                   source_is_registered_restored_root=True,getter=getter,
                   target_native_value_agreement=_target_value_pair(documents,held_target["uid"]))
        if r3_path is not None:
            proof["opened_path_verified"]=True
        accept(proof)

    except Refused as exc:
        stages[stage]={"status":exc.status,"reason":exc.reason}
        issue=dict(stage=stage,reason=exc.reason,**exc.fields)
    except (TypeError,ValueError,KeyError,AttributeError,IndexError) as exc:
        stages[stage]={"status":"REJECT","reason":"MALFORMED_RECOVERY_EVIDENCE"}
        issue={"stage":stage,"reason":"MALFORMED_RECOVERY_EVIDENCE","error_type":type(exc).__name__}
    return {"status":stages[stage]["status"],"stages":stages,"facts":facts,"first_issue":issue,
            "source_result":original,"scope":"recorded_recovery_and_readback_reference",
            "authorizes_write":False,"authorizes_restore":False,"authorizes_release":False}
