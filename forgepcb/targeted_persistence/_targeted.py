"""Pure narrow PCB modify reply and independent getter policy; embedded in the official-shaped probe."""
MODIFY = "PCB_PrimitiveComponent.modify"
GET = "PCB_PrimitiveComponent.get"
COMPONENT = "IPCB_PrimitiveComponent"


def verdict(status, reason, **extra):
    return {"status":status,"reason":reason,**extra}


def rpc_scope(row, scope, runtime):
    return isinstance(row,dict) and row=={
        "board":scope["board"],"pcb":scope["pcb"],"schematic":scope["sch"],
        "focused":scope["pcb"],"project":runtime,
    }


def canonical_target(policy):
    return {k:policy["target"][k] for k in ("id","uid","ref")}


def docs_supported(docs):
    try:
        modify,get=docs["modify"],docs["get"]
        if not (modify["visibility"] in {"beta","public"} and get["visibility"] in {"beta","public"} and
                modify["isAsync"] is True and get["isAsync"] is True and
                [p["name"] for p in modify["params"] if p["required"]]==["primitiveId","property"] and
                [p["name"] for p in get["params"] if p["required"]]==["primitiveIds"] and
                get["returns"]["type"]==COMPONENT):
            return None
        ret=modify["returns"]["type"]
        return ret if ret in {COMPONENT,"boolean"} else None
    except (KeyError,TypeError,AttributeError):
        return None


def apply_attempt_binding(policy,opened,attempt):
    sid=opened["session"]
    expected=canonical_target(policy)
    opts={"otherProperty":{"Value":policy["target"]["to"]}}
    return isinstance(attempt,dict) and attempt.get("session")==sid and attempt.get("method")==MODIFY and \
        attempt.get("operation_id")==policy["operation_id"] and attempt.get("invoke_id")==policy["modify_invoke_id"] and \
        type(attempt.get("attempt")) is int and attempt["attempt"]==1 and \
        (attempt.get("primitive"),attempt.get("uid"),attempt.get("ref"),attempt.get("options"))==(
            expected["id"],expected["uid"],expected["ref"],opts)


def check_echo(row,policy,opened,method,key):
    return isinstance(row,dict) and row=={
        "session":opened["session"],"operation_id":policy["operation_id"],
        "invoke_id":policy[key],"method":method,"primitive_id":policy["target"]["id"],
    }


def response_fact(policy,opened,attempt,reply,doc_type):
    if attempt is None:
        return verdict("HOLD","MODIFY_ATTEMPT_NOT_WITNESSED")
    if not apply_attempt_binding(policy,opened,attempt):
        return verdict("REJECT","MODIFY_ATTEMPT_BINDING_MISMATCH")
    if reply is None:
        return verdict("HOLD","MODIFY_REPLY_NOT_WITNESSED")
    if not check_echo(reply.get("collector_binding"),policy,opened,MODIFY,"modify_invoke_id"):
        return verdict("REJECT","MODIFY_REPLY_ORIGIN_MISMATCH")
    if not rpc_scope(reply.get("reply_focus"),policy["scope"],policy["runtime_token"]):
        return verdict("REJECT","MODIFY_REPLY_SCOPE_MISMATCH")
    inventory=reply.get("inventory")
    expected=canonical_target(policy)
    if not isinstance(inventory,dict) or inventory.get("target")!=dict(expected,value=policy["target"]["from"]):
        return verdict("REJECT","MODIFY_PRE_OBJECT_NOT_BOUND")
    native=reply.get("native_reply")
    if not isinstance(native,dict):
        return verdict("HOLD","MODIFY_RETURN_SHAPE_NOT_WITNESSED")
    kind=native.get("kind")
    if kind=="boolean":
        value=native.get("value")
        if type(value) is not bool or set(native)!={"kind","value"}:
            return verdict("REJECT","INVALID_EXPLICIT_BOOLEAN_REPLY")
        if not value:
            return verdict("REJECT","MODIFY_RETURNED_FALSE")
        if doc_type!="boolean" and not (doc_type==COMPONENT and policy["explicit_bool_compatibility"] is True):
            return verdict("HOLD","BOOLEAN_COMPATIBILITY_NOT_PREDECLARED")
        return verdict("PASS","BOUND_EXPLICIT_TRUE",shape="boolean",
                       documented_return_type=doc_type,used_compatibility=doc_type!="boolean")
    if kind=="object":
        if doc_type!=COMPONENT:
            return verdict("HOLD","OBJECT_RETURN_TYPE_NOT_SUPPORTED_BY_DOCS")
        if native.get("non_null") is not True or native.get("handle") is None:
            return verdict("HOLD","RETURNED_HANDLE_IDENTITY_MISSING")
        if native["handle"]!=expected:
            return verdict("REJECT","RETURNED_HANDLE_WRONG_PRIMITIVE")
        # Never read or qualify the new value from this returned handle.
        return verdict("PASS","BOUND_DOCUMENTED_RETURNED_HANDLE",shape="object",returned_target=expected)
    return verdict("HOLD","NO_ACCEPTED_MODIFY_RESPONSE",shape=kind)


def fresh_fact(policy,opened,attempt,get_attempt,fresh):
    if attempt is None or not apply_attempt_binding(policy,opened,attempt):
        return verdict("HOLD","NO_BOUND_MODIFY_ATTEMPT_FOR_LATER_OBSERVATION")
    if get_attempt is None or fresh is None:
        return verdict("HOLD","SEPARATE_FRESH_GET_NOT_WITNESSED")
    if policy["fresh_invoke_id"]==policy["modify_invoke_id"] or not check_echo(
            get_attempt,policy,opened,GET,"fresh_invoke_id") or not check_echo(
            fresh.get("collector_binding"),policy,opened,GET,"fresh_invoke_id"):
        return verdict("REJECT","FRESH_GET_ORIGIN_MISMATCH")
    if not rpc_scope(fresh.get("fresh_focus"),policy["scope"],policy["runtime_token"]):
        return verdict("REJECT","FRESH_GET_SCOPE_MISMATCH")
    read=fresh.get("target")
    if read is None:
        return verdict("HOLD","FRESH_GET_RETURNED_NO_HANDLE")
    if not isinstance(read,dict) or {k:read.get(k) for k in ("id","uid","ref")}!=canonical_target(policy):
        return verdict("REJECT","FRESH_GET_WRONG_PRIMITIVE")
    value=read.get("value")
    if not isinstance(value,str):
        return verdict("HOLD","FRESH_VALUE_NOT_AVAILABLE")
    if value!=policy["target"]["to"]:
        return verdict("REJECT","FRESH_VALUE_DOES_NOT_MATCH",observed_value=value)
    return verdict("PASS","INDEPENDENT_NATIVE_GET_MATCHED",observed_value=value,read_target=canonical_target(policy))


def ordered(*entries):
    # Called on original registered collector values, never on an invented order.
    clocks=[r["clock"]["monotonic_ns"] for r in entries]
    return all(a<b for a,b in zip(clocks,clocks[1:]))


def evaluate(policy,opened,events):
    """Two independent facts, plus ownership/order/explicit-save checks. Never certifies disk."""
    map_={}
    for row in events:
        name=row["event"]
        if name in {"TARGETED_PUBLIC_DOCS","APPLY_ATTEMPT","APPLY_RETURN","APPLY_UNCONFIRMED",
                    "FRESH_GET_ATTEMPT","FRESH_GET_AFTER_MODIFY","SAVE_ATTEMPT","SAVE_RETURN"}:
            if name in map_:
                bad=verdict("REJECT","DUPLICATE_TARGETED_EVENT",name=name)
                return {"request_response":bad,"new_value_observation":bad,"disk_or_function_verified":False}
            map_[name]=row
    def payload(key):
        return map_[key]["payload"] if key in map_ else None
    doc=docs_supported(payload("TARGETED_PUBLIC_DOCS"))
    start="APPLY_ATTEMPT"
    ret="APPLY_RETURN"
    get="FRESH_GET_ATTEMPT"
    fresh="FRESH_GET_AFTER_MODIFY"
    save="SAVE_ATTEMPT"
    response=response_fact(policy,opened,payload(start),payload(ret),doc)
    value=fresh_fact(policy,opened,payload(start),payload(get),payload(fresh))
    docs_before=doc is not None and start in map_ and ordered(map_["TARGETED_PUBLIC_DOCS"],map_[start])
    if not docs_before:
        if response["status"]=="PASS":
            response=verdict("HOLD","TARGETED_API_DOCUMENTATION_NOT_WITNESSED")
        if value["status"]=="PASS":
            value=verdict("HOLD","TARGETED_GET_DOCUMENTATION_NOT_WITNESSED")
    if start in map_ and ret in map_ and not ordered(map_[start],map_[ret]):
        response=verdict("REJECT","MODIFY_REPLY_BEFORE_ATTEMPT")
    if "APPLY_UNCONFIRMED" in map_:
        response=verdict("REJECT" if ret in map_ else "HOLD","MODIFY_OUTCOME_UNCONFIRMED")
    if all(k in map_ for k in (start,get,fresh)):
        end_before_get=ret if ret in map_ else ("APPLY_UNCONFIRMED" if "APPLY_UNCONFIRMED" in map_ else None)
        timeline=[start]+([end_before_get] if end_before_get else [])+[get,fresh]
        if not ordered(*(map_[k] for k in timeline)):
            value=verdict("REJECT","FRESH_GET_NOT_AFTER_MODIFY")
        elif save in map_ and not ordered(map_[fresh],map_[save]):
            value=verdict("REJECT","FRESH_GET_NOT_BEFORE_SAVE")
        elif "SAVE_RETURN" in map_ and save not in map_ and value["status"]=="PASS":
            value=verdict("HOLD","EXPLICIT_SAVE_BOUNDARY_NOT_WITNESSED")
    evidence={key:{"event_id":row["event_id"],"monotonic_ns":row["clock"]["monotonic_ns"]}
              for key,row in map_.items()}
    return {"request_response":response,"new_value_observation":value,
            "documented_modify_return_type":doc,"evidence":evidence,
            "save_observed_separately":payload("SAVE_RETURN") is not None,
            "disk_or_function_verified":False}
