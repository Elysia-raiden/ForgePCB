"""v0.5 P03：受信启动器下的配置预检、按任务查数和同版原件回读。

启动器提供配置文件位置与 SHA-256（见 cli_context_inputs.Host）；调用者只
选择已登记的名称、草稿和游标。不启动观察器、模型、队列或真实 EDA。
"""
from base64 import b64decode, urlsafe_b64encode
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
from time import time
from zlib import crc32, decompressobj, error as ZlibError

from . import configuration as conf, task_context as tc, task_context_original as originals
from .cli_context_inputs import Host, document, read_limited, shape, typed
from .cli_context_views import frame_for, represent
from .configuration_models import key_id
from .project import canonical, digest
from .task_context_access import Access, bounded, guard, integer, labels, selection_guard, sha

CHANGE = "forgepcb.context-change/1"
PAGE = "forgepcb.context-page/1"
SNAPSHOT_PAGE = "forgepcb.context-snapshot-page/1"
KINDS = ("fact", "resource", "lock", "boundary", "policy")


def register(commands):
    p = commands.add_parser("context", help="按工程上下文预检、查询和拉取版本变化")
    subs = p.add_subparsers(dest="context_command", required=True)
    verbs = dict(config="查看当前已确认的配置", preview="只读预检一项配置草稿",
                 commit="提交有独立批准的配置草稿", changes="拉取配置变化或恢复摘要",
                 query="按已授权任务查询事实", original="读取已授权的同版原件片段")
    for verb, help_ in verbs.items():
        s = subs.add_parser(verb, help=help_)
        s.add_argument("--measure", action="store_true")
        if verb in ("preview", "commit"):
            s.add_argument("draft", type=Path)
        if verb == "commit":
            s.add_argument("--approve", required=True, metavar="PROPOSAL")
        if verb in ("query", "config", "changes"):
            s.add_argument("--limit", type=int, default=5)
        if verb in ("config", "changes"):
            s.add_argument("--kind", choices=KINDS, action="append")
        if verb == "changes":
            s.add_argument("--since", help="最后确认的变化游标")
            s.add_argument("--gap", action="store_true", help="通知调用侧断档，重建当前摘要")
            s.add_argument("--snapshot-cursor", help="当前配置快照的分页游标")
        if verb == "query":
            s.add_argument("--task", required=True, help="部署方登记的任务名称")
            s.add_argument("--view", default="structured",
                           choices=("structured", "text", "topology", "coordinates", "render"))
            s.add_argument("--cursor", help="本版事实分页游标")
            s.add_argument("--known", help="已缓存的完整事实选择摘要；只核对时不返回事实")
        if verb == "original":
            s.add_argument("--ref", required=True, help="受权原件回退名称")


def rejected(reason, status="DENIED"):
    return dict(status=status, reason=reason, writes=0)


def pack(payload):
    return urlsafe_b64encode(canonical(payload).encode("utf-8")).decode("ascii")


def unpack(token, protocol, keys):
    if not token or len(token) > 4096:
        raise ValueError("缺少有界游标")
    p = shape(document(b64decode(token, altchars=b"-_", validate=True)), ("format", *keys))
    if p["format"] != protocol:
        raise ValueError("游标类型不符")
    return p


def cfg_for(host):
    row = shape(host.data["configuration"], ("file", "origin"))
    cfg = conf.Configuration(host.file(row["file"]), row["origin"])
    if cfg.recover()["project"] != host.data["project"]:
        raise ValueError("项目与受信配置不符")
    return cfg


def draft_for(file, actor, allowed):
    row = shape(document(read_limited(file, 256 * 1024)), ("parent", "operation", "edits"))
    sha(row["parent"])
    labels(row["operation"])
    edits = typed(tuple[conf.Edit, ...], row["edits"])
    if any(edit.key not in allowed for edit in edits):
        return None
    return conf.Draft(row["parent"], row["operation"], actor, edits)


def approval_for(host, actor, draft, token, now):
    sha(token)
    pending = host.data["approvals"].get(token)
    if pending is None:
        return False
    mark = shape(pending, ("operation", "parent", "actor", "approver", "starts", "expires", "withdrawn"))
    return (typed(conf.Actor, mark["actor"]) == actor
            and typed(conf.Actor, mark["approver"]).role == "USER"
            and mark["operation"] == draft.operation and mark["parent"] == draft.parent
            and integer(mark["starts"]) and integer(mark["expires"], 1)
            and mark["starts"] <= now < mark["expires"] and mark["withdrawn"] is False)


def draft_command(args, host, cfg, actor, now):
    keys = typed(tuple[tuple[str, ...], ...], host.data["edit_keys"])
    for key in keys:
        key_id(key)
    draft = draft_for(args.draft, actor, set(keys))
    if draft is None:
        return rejected("configuration_edit_scope")
    if args.context_command == "preview":
        return cfg.preflight(draft) | dict(actor=asdict(actor), writes=0)
    if not approval_for(host, actor, draft, args.approve, now):
        return rejected("explicit_approval_required")
    return cfg.commit(draft, approved=args.approve)


def version_key(state, kinds):
    return digest([CHANGE, state["project"], state["origin"], state["mode"], kinds])


def view_values(state, kinds, limit, offset=0):
    rows = [(json.loads(k), v) for k, v in state["values"].items()]
    rows = [dict(key=k, value=v) for k, v in sorted(rows) if k[0] in kinds]
    return dict(values=rows[offset:offset+limit], total=len(rows), omitted=max(0, len(rows)-offset-limit))


def resource_summary(value, limit):
    result = value.copy()
    for key in ("feasible", "conflicts"):
        result[key] = value[key][:limit]
        result[key + "_count"] = len(value[key])
        result[key + "_omitted"] = max(0, len(value[key])-limit)
    return result


def cursor_changes(state, scope, pin, generation):
    return pack(dict(format=CHANGE, scope=scope, pin=pin, generation=generation))


def snapshot_view(state, base, scope, args, kinds, reason):
    binding = digest([SNAPSHOT_PAGE, scope, state["pin"], args.limit])
    offset = 0
    if args.snapshot_cursor is not None:
        cursor = unpack(args.snapshot_cursor, SNAPSHOT_PAGE, ("binding", "offset"))
        offset = cursor["offset"]
        if cursor["binding"] != binding or not integer(offset, 1) or offset % args.limit:
            return rejected("snapshot_cursor_scope", "STALE")
    snapshot = view_values(state, kinds, args.limit, offset)
    if offset and offset >= snapshot["total"]:
        return rejected("snapshot_cursor_range", "STALE")
    next_page = pack(dict(format=SNAPSHOT_PAGE, binding=binding, offset=offset+args.limit))
    snapshot["next_snapshot_cursor"] = next_page if snapshot["omitted"] else None
    return base | dict(status="SNAPSHOT", reason=reason, snapshot=snapshot)


def change_view(state, args, kinds):
    scope = version_key(state, kinds)
    head = dict(project=state["project"], mode=state["mode"], pin=state["pin"], generation=state["generation"])
    current = cursor_changes(state, scope, state["pin"], state["generation"])
    base = dict(current=head, next_change_cursor=current, writes=0)
    if args.snapshot_cursor is not None:
        if args.gap or args.since:
            return rejected("choose_snapshot_page_or_changes")
        return snapshot_view(state, base, scope, args, kinds, "snapshot_page")
    if not args.since and not args.gap:
        return snapshot_view(state, base, scope, args, kinds, "initial")
    last = None
    if args.since:
        last = unpack(args.since, CHANGE, ("scope", "pin", "generation"))
        sha(last["pin"])
        if last["scope"] != scope or not integer(last["generation"], 1):
            return rejected("change_cursor_scope", "STALE")
        # A client-declared gap recovers a snapshot but cannot repurpose a foreign/future cursor.
        first = state["events"][0]["parent"] if state["events"] else state["pin"]
        chain = {1: first, **{event["generation"]: event["pin"] for event in state["events"]}}
        if chain.get(last["generation"]) != last["pin"]:
            return rejected("change_cursor_history", "STALE")
    if args.gap:
        return snapshot_view(state, base, scope, args, kinds, "known_gap")
    events, upto = [], last["generation"]
    for row in state["events"]:
        if row["generation"] <= upto:
            continue
        keys = [(json.loads(k), k) for k in row["after"]]
        changes = [dict(key=key, before=row["before"][k], after=row["after"][k])
                   for key, k in keys if key[0] in kinds]
        if changes and len(events) == args.limit:
            return base | dict(status="CHANGES", events=events, has_more=True,
                               next_change_cursor=cursor_changes(state, scope, chain[upto], upto))
        if changes:
            events.append({k: row[k] for k in ("generation", "operation", "actor", "parent", "pin",
                                               "semantic_digest")} | dict(changes=changes))
        upto = row["generation"]
    return base | dict(status="CHANGES" if events else "UNCHANGED", events=events, has_more=False)


def read_original(host, ref, current, actor, now):
    row = host.original(ref)
    if row is None:
        return rejected("original_not_authorized")
    request, manifest, expected, access, filename = row
    if access.grant.target.actor != actor.id:
        return rejected("original_principal")
    args = dict(current=current, manifest=manifest, expected_manifest=expected, access=access, now=now)
    # 先由 P02 预检清单、期限、精确定位和编码下界；拒绝时不打开字节。
    check = originals.read_original(request, blobs={}, **args)
    if check.get("reason") != "original_bytes_digest":
        return check
    try:
        raw = read_limited(host.file(filename), 64 * 1024 * 1024)
    except (OSError, ValueError):
        return rejected("original_unavailable")
    return originals.read_original(request, blobs={request.sha256: raw}, **args)


def original_for_view(host, ref, current, actor, now):
    # 坏目录项不是任务事实；不能因展开入口失效泄露名称或中断其余已选事实。
    try:
        return read_original(host, ref, current, actor, now)
    except (OSError, AttributeError, KeyError, TypeError, ValueError):
        return rejected("original_unavailable")


def original_aliases(host, entries, current, actor, now):
    """在选中页内按完整 P02 位置匹配，只披露实际可读的目录名称。"""
    outstanding = {canonical(row["original"]) for row in entries
                   if row["kind"] == "fact" and row["original"] is not None}
    refs = {}
    for name, row in sorted(host.data["originals"].items()):
        if not outstanding:
            break
        if type(row) is not dict or "request" not in row:
            continue
        locator = canonical(row["request"])
        if locator not in outstanding:
            continue
        result = original_for_view(host, name, current, actor, now)
        if result["status"] == "READ":
            refs[locator] = name
            outstanding.remove(locator)
    return refs


def png_file(raw):
    """有限 PNG：非隔行 8 位灰度、RGB 或相应带 alpha，拒绝其他格式和附加块。"""
    if len(raw) > 65536 or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    offset, data, row_bytes, height = 8, bytearray(), 0, 0
    while offset + 12 <= len(raw):
        size, kind = unpack_from(">I4s", raw, offset)
        end = offset + 8 + size
        if end + 4 > len(raw) or crc32(raw[offset+4:end]) != unpack_from(">I", raw, end)[0]:
            return False
        if offset == 8:
            if kind != b"IHDR" or size != 13:
                return False
            width, height, depth, color, compression, filtering, interlace = unpack_from(
                ">IIBBBBB", raw, offset+8)
            channels = {0:1, 2:3, 4:2, 6:4}.get(color)
            if (not 1 <= width <= 1024 or not 1 <= height <= 1024 or channels is None
                    or (depth, compression, filtering, interlace) != (8, 0, 0, 0)):
                return False
            row_bytes = width * channels + 1
        elif kind == b"IDAT":
            data.extend(raw[offset+8:end])
        elif kind == b"IEND":
            if size != 0 or not data or end + 4 != len(raw):
                return False
            # 限界解压到精确扫描行大小；额外字节即失败，不继续展开压缩炸弹。
            expected = row_bytes * height
            inflater = decompressobj()
            try:
                pixels = inflater.decompress(data, expected + 1)
            except ZlibError:
                return False
            return (len(pixels) == expected and inflater.eof
                    and not inflater.unused_data and not inflater.unconsumed_tail
                    # 固定深度/通道下每个合法滤波器均可逆；非法滤波号不可解码。
                    and all(mode <= 4 for mode in pixels[::row_bytes]))
        else:
            return False
        offset = end + 4
    return False


def render(host, name, page, identity, version, actor, now):
    keys = [fact["object_id"] for fact in identity["facts"]]
    attestation = host.data.get("renders", {}).get(name)
    if attestation is None:
        return dict(status="UNAVAILABLE", reason="no_trusted_render", omitted=keys)
    shape(attestation, ("selection_digest", "objects", "original_ref", "media_type"))
    ref = attestation["original_ref"]
    if (attestation["selection_digest"] != page["selection_digest"] or attestation["objects"] != keys
            or attestation["media_type"] != "image/png" or not keys):
        return dict(status="UNAVAILABLE", reason="render_coverage_or_version", omitted=keys)
    result = original_for_view(host, ref, version, actor, now)
    if result["status"] != "READ":
        return dict(status="UNAVAILABLE", reason="render_original_not_verified", omitted=keys)
    raw = b64decode(result["data"])
    if sha256(raw).hexdigest() != result["source"]["sha256"] or not png_file(raw):
        return dict(status="UNAVAILABLE", reason="render_original_not_verified", omitted=keys)
    return dict(status="AVAILABLE", original_ref=ref, media_type="image/png", source=result["source"],
                location=result["location"], objects=keys, omitted=[], bytes_included=False)


def fact_query(args, host, current, spec, actor, now):
    row = host.data["tasks"].get(args.task)
    if row is None:
        return rejected("task_not_authorized")
    shape(row, ("task", "access"))
    task, access = typed(tc.Task, row["task"]), typed(Access, row["access"])
    if task.version != current:
        return rejected("task_version", "STALE")
    if access.grant.target.actor != actor.id:
        return rejected("fact_principal")
    if reason := guard(access, current.scope(task.selector), now):
        return rejected(reason)
    # Access（含独立签发锚）只来自部署摘要封存的 Host，不能由任务、捕获、游标
    # 或此入口推导。先拒绝旧/无效授权；P02 随后核对实际选数再给出任何条目。
    if reason := selection_guard(access, now):
        return rejected(reason)
    capture = host.capture(spec)
    frame = frame_for(spec["frame"], capture)
    scope = digest([PAGE, host.data["project"], spec["configuration_pin"], task.selector,
                    access.authorization_sha256, frame, args.limit])
    cursor = None
    if args.cursor:
        cursor_doc = unpack(args.cursor, PAGE, ("scope", "position"))
        if cursor_doc["scope"] != scope:
            return rejected("fact_cursor_scope", "STALE")
        cursor = typed(tuple[str, int], cursor_doc["position"])
    result = tc.select(task, capture=capture, current=current, expected_capture=spec["stamp"],
                       access=access, now=now, limit=args.limit, cursor=cursor)
    if result["status"] == "DENIED":
        return result | (dict(status="STALE") if result["reason"] == "cursor_binding" else {})
    result["configuration_pin"] = spec["configuration_pin"]
    result["task_selector"] = task.selector
    result["selection_digest"] = digest(["forgepcb.context-selection/1", result["dependency_digest"], frame])
    next_page = result.pop("next_cursor")
    result["next_page_cursor"] = pack(dict(format=PAGE, scope=scope, position=next_page)) if next_page else None
    entries = result.pop("entries")
    if args.known is not None and args.view != "render":
        sha(args.known)
        if args.known == result["selection_digest"]:
            value = result | dict(unchanged=True, original_aliases_revalidated=False)
            return value if bounded(value, access.grant) else rejected("view_budget")
    # An index for rights-scoped deep links; the selected fact's P02 locator is always preserved.
    refs = original_aliases(host, entries, current, actor, now)
    value = represent(entries, args.view, capture, frame, refs)
    if args.view == "render":
        value["render"] = render(host, args.task, result, value, current, actor, now)
        value["losses"].extend(dict(object_id=x, reason=value["render"].get("reason"))
                               for x in value["render"]["omitted"])
    output = result | dict(view=args.view, representation=value)
    return output if bounded(output, access.grant) else rejected("view_budget")


def execute(args):
    host = Host()
    verb = args.context_command
    actor = typed(conf.Actor, host.data["actor"])
    if verb in ("config", "changes", "preview", "commit") and not host.data["configuration_read"]:
        return rejected("configuration_read_scope")
    cfg = cfg_for(host)
    now = int(time())
    if verb in ("preview", "commit"):
        return draft_command(args, host, cfg, actor, now)
    state = cfg.recover()
    if verb in ("config", "changes"):
        if not integer(args.limit, 1) or args.limit > 50:
            return rejected("page_limit")
        kinds = tuple(sorted(set(args.kind or KINDS)))
        if verb == "changes":
            return change_view(state, args, kinds)
        inspected = cfg.inspect()
        if inspected["pin"] != state["pin"]:
            return rejected("configuration_changed", "STALE")
        return dict(status="CURRENT", project=state["project"], mode=state["mode"], pin=state["pin"],
                    generation=state["generation"], config=view_values(state, kinds, args.limit),
                    resources=resource_summary(inspected["resources"], args.limit),
                    boundary=inspected["boundary"], writes=0)
    if host.data["capture"] is None:
        return rejected("capture_missing", "UNKNOWN")
    version, spec = host.capture_ref()
    if ((version.project, version.mode) != (state["project"], state["mode"])
            or spec["configuration_pin"] != state["pin"]):
        return rejected("capture_not_current", "STALE")
    if verb == "original":
        # Same pinned version, but original fallback does not open or parse the capture.
        result = read_original(host, args.ref, version, actor, now)
    else:
        result = fact_query(args, host, version, spec, actor, now)
    if cfg.recover()["pin"] != state["pin"]:
        return rejected("configuration_changed", "STALE")
    return result
