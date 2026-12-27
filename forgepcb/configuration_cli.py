"""Persistent logical project configuration; never runs checks or writes native EDA data."""
import json
from math import isfinite
from pathlib import Path
import sqlite3
import sys

from .nets import unique_object
from .configuration_service import ConfigurationService, _anchor, _existing, _show


def add_parser(commands):
    config = commands.add_parser("config", help="初始化、试配、确认或查询持久逻辑工程配置")
    actions = config.add_subparsers(dest="config_action", required=True)
    for action, label in (("init", "兼容创建旧版工程，不绑定首次检查要求"),
                          ("init-checked", "创建绑定首次检查要求的逻辑工程"),
                          ("seed", "从已登记工程原件读取只读的配置初稿"),
                          ("preview", "只读试配，不提交"),
                          ("quick-plan", "首次配置确认后，在登记预算内预览基础检查优先顺序，不执行"),
                          ("confirm", "明确绑定预览与父版后提交"),
                          ("show", "冷读当前配置和最后一次确认"),
                          ("history", "核对首次检查登记与确认历史，不执行或授权"),
                          ("plan-recovery", "只读说明缺少的计划原件和无需重提的设置"),
                          ("query", "按稳定目标查询同版事实与已提交差异"),
                          ("facts", "按同一切点查询有范围的最小证据链"),
                          ("results", "在可信宿主许可下只读 SI3 结果"),
                          ("anomaly", "在可信宿主许可下只读异常复核"),
                          ("continuation", "在可信宿主许可下只读同版任务接续"),
                          ("changes", "按独立尾针和范围拉取已提交的配置变化"),
                          ("replace-task", "按父针登记独立任务包的新代次"),
                          ("commit-logical", "提交经独立审批的完整逻辑目标")):
        parser = actions.add_parser(action, help=label)
        if action == "seed":
            parser.description = label
            parser.epilog = ("默认输出含来源的完整回复。仅当 state 为 AVAILABLE 时，单独保存返回中的 draft 对象供 "
                             "preview --draft 使用。不要把完整回复作为草稿。"
                             "也可将 --draft-only 的标准输出显式重定向为 UTF-8 草稿文件；"
                             "仅可信尾针匹配且初稿已核时输出，失败的标准输出为空。"
                             "未核到独立初稿时，请向工程提供方索取。")
            parser.add_argument("--draft-only", action="store_true",
                                help="只在核到初稿时输出草稿 JSON；不自动写文件，失败诊断仅到标准错误")
        parser.add_argument("--db", type=Path, required=True, help="专用本地 SQLite 文件")
        parser.add_argument("--origin", type=Path, required=True, help="单独保存的工程锚点文件")
        if action in ("init", "init-checked"):
            parser.add_argument("--bundle", type=Path, required=True, help="{task, logical} JSON")
        if action == "init-checked":
            parser.add_argument("--first-checks", type=Path, required=True,
                                help="工程提供方的独立登记 JSON：format、bundle_sha256、checks")
            parser.add_argument("--expect", required=True,
                                help="独立保存的登记规范 JSON 的 SHA-256，仅核对一致性，不认证来源")
        if action in ("preview", "confirm"):
            source = parser.add_mutually_exclusive_group(required=True) if action == "preview" else parser
            source.add_argument("--draft", type=Path, required=action == "confirm",
                                help="候选配置 JSON 对象；从 seed 完整回复中只保存 draft 字段，或直接使用 seed --draft-only 的输出")
            if action == "preview":
                source.add_argument("--stdin-draft", action="store_true",
                                    help="配合 --pin 从标准输入读取一个 UTF-8 草稿至 EOF，最多 1 MiB，仅试配")
        if action == "quick-plan":
            parser.add_argument("--max-calls", type=int, required=True, help="本次试算的候选数量上限")
            parser.add_argument("--max-cost-micros", type=int, required=True, help="本次试算的估计成本上限")
        if action in ("seed", "preview", "quick-plan", "confirm", "show", "history", "plan-recovery", "query", "facts", "results", "anomaly", "continuation", "changes",
                      "replace-task", "commit-logical"):
            parser.add_argument("--pin", required=action not in ("show", "preview"), help="可信工作区尾针")
        if action == "history":
            parser.add_argument("--lock-port", help="仅追溯指定端口的用户显式锁来源")
        if action == "show":
            parser.add_argument("--include-logical", action="store_true",
                                help="返回供独立审查的完整逻辑输入，必须同时指定 --pin")
        if action == "replace-task":
            parser.add_argument("--task", required=True, type=Path, help="完整新代次的 TaskPackage JSON")
        if action == "commit-logical":
            parser.add_argument("--target", required=True, type=Path, help="完整目标 LogicalDesign JSON")
            parser.add_argument("--approval", required=True, type=Path, help="独立提供的 Approval JSON")
            from .circuit_frontier_binding import add_write_args
            add_write_args(parser)
        if action == "query":
            parser.add_argument("--target", required=True, help="逻辑事实 ID、port/<ID> 或 check/<ID>")
            parser.add_argument("--since-revision", help="同一工作区已提交的逻辑基础版")
        if action == "results":
            parser.add_argument("--check-id", help="详情检查 ID；与 scope、mode 一并指定")
            parser.add_argument("--scope", help="精确范围")
            parser.add_argument("--mode", help="精确工况")
        if action == "continuation":
            parser.add_argument("--section", choices=("goals", "locks", "attention", "targets"), help="显式展开一类详情")
            parser.add_argument("--view-anchor", help="同版概览返回的对照标识，不是授权")
            parser.add_argument("--page", type=int, help="零起算详情页")
        if action == "facts":
            from .logical_object_facts_cli import add_facts_arguments
            add_facts_arguments(parser)
        if action == "changes":
            parser.add_argument("--scope", action="append", required=True,
                                help="configuration、port/<ID> 或 check/<ID>；可重复")
            parser.add_argument("--since", type=Path, help="由调用方独立保留的变化针 JSON")
            parser.add_argument("--page", type=Path, help="同一尾针、起点和范围的分页针 JSON")
            parser.add_argument("--limit", default=5, type=int, help="每页相关已提交事件数（1–50）")
        if action == "confirm":
            parser.add_argument("--preview-digest", required=True, help="试配返回的 preview_digest")
            parser.add_argument("--operation-id", required=True, help="唯一操作标识，精确重试复用")
            parser.add_argument("--actor", required=True, help="显式记录的操作者标识")


def _finite(token):
    number = float(token)
    if not isfinite(number):
        raise ValueError("JSON 不接受非有限数值")
    return number


def _json_object(text):
    result = json.loads(text, object_pairs_hook=unique_object,
                        parse_float=_finite, parse_constant=_finite)
    if type(result) is not dict:
        raise ValueError("JSON 根必须为对象")
    return result


def _read_json(path):
    return _json_object(path.read_text(encoding="utf-8"))


def _preview_draft(args, pin):
    if not getattr(args, "stdin_draft", False):
        return _read_json(args.draft)
    if not pin or args.draft is not None:
        raise ValueError("标准输入试配须指定 --pin，且不能与 --draft 同用")
    limit = 1024 * 1024
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("标准输入草稿超过 1 MiB")
    try:
        return _json_object(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("标准输入须为单个有效 UTF-8 JSON 草稿对象") from None


def _init(args):
    bundle = _read_json(args.bundle)
    if args.config_action == "init":
        return ConfigurationService.initialize(args.db, args.origin, bundle)

    from .configuration_transition import FirstChecks
    from .project import digest
    from .transaction_inputs import decode

    registration = _read_json(args.first_checks)
    if (set(registration) != {"format", "bundle_sha256", "checks"}
            or registration["format"] != "forgepcb.first-configuration/1"
            or digest(registration) != args.expect):
        raise ValueError("首次检查登记格式或独立摘要不符")
    if registration["bundle_sha256"] != digest(bundle):
        raise ValueError("首次检查登记与初始任务包不符")
    checks = decode(FirstChecks, registration["checks"])
    return ConfigurationService.initialize(args.db, args.origin, bundle, first_checks=checks)


def _seed(args):
    return ConfigurationService._locate(args.db, args.origin).seed(expected_pin=getattr(args, "pin", None))


def run_seed_draft_only(args):
    """Opt-in CLI output; failed reads cannot leave a draft on stdout."""
    try:
        seed = _seed(args)
        if seed["state"] != "AVAILABLE":
            print(f"初稿未核：{seed['reason']}。", file=sys.stderr)
            return 1
        draft = seed["draft"]
        if seed["pin"] != args.pin or type(draft) is not dict or set(draft) != {"requirements", "library", "checks"}:
            raise ValueError("初稿或其切点与当前请求不符")
        line = json.dumps(draft, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, sqlite3.Error) as error:
        print(f"无法输出初稿：{error}", file=sys.stderr)
        return 2
    print(line)
    return 0


def command(args, *, si3_authorize=None, anomaly_authorize=None, continuation_authorize=None,
            feedback_authorize=None):
    from .event_inputs import LogicalDesign
    from .transaction_inputs import Approval, TaskPackage, decode

    action = args.config_action
    if action in ("init", "init-checked"):
        return _init(args)
    if action == "results":
        from .workbench_si3 import command
        return command(args, authorize=si3_authorize)
    if action == "anomaly":
        from .workbench_anomaly_entry import command
        return command(args, authorize=anomaly_authorize)
    if action == "continuation":
        from .workbench_continuation_controls import command
        return command(args, authorize=continuation_authorize)
    if action == "facts":
        from .logical_object_facts_cli import run_facts
        return run_facts(args, feedback_authorize=feedback_authorize)
    pin = getattr(args, "pin", None)
    if action == "plan-recovery":
        from .configuration_plan_recovery_requirements import read
        return read(ConfigurationService._locate(args.db, args.origin), expected_pin=pin)
    if action == "history":
        from .configuration_history import read
        return read(ConfigurationService._locate(args.db, args.origin), expected_pin=pin, lock_port=args.lock_port)
    if action == "changes":
        from .configuration_changes import _reply

        try:
            service = ConfigurationService._locate(args.db, args.origin)
        except (OSError, ValueError, TypeError, RecursionError):
            return _reply("HOLD", "workspace_origin_unverified")
        try:
            since = _read_json(args.since) if args.since is not None else None
            page = _read_json(args.page) if args.page is not None else None
        except (OSError, ValueError, TypeError, RecursionError):
            return _reply("HOLD", "change_cursor_input_unreadable")
        return service.changes(expected_pin=pin, scope=tuple(args.scope), since=since,
                               page=page, limit=args.limit)
    if action == "seed":
        return _seed(args)
    service = ConfigurationService.open(args.db, args.origin)
    if action == "quick-plan":
        from .configuration_quick_plan import preview
        return preview(service, expected_pin=pin, max_calls=args.max_calls,
                       max_cost_micros=args.max_cost_micros)
    if action == "show":
        return service.show(expected_pin=pin, include_logical=getattr(args, "include_logical", False))
    if action == "query":
        return service.query(args.target, expected_pin=pin, since_revision=args.since_revision)
    if action == "preview":
        return service.preview(_preview_draft(args, pin), expected_pin=pin)
    if action == "confirm":
        return service.confirm(_read_json(args.draft), expected_pin=pin, preview_digest=args.preview_digest,
                               operation_id=args.operation_id, actor=args.actor)
    if action == "replace-task":
        task = decode(TaskPackage, _read_json(args.task))
        with service._workspace(write=True) as workspace:
            return workspace.replace_task(task, expected=pin)
    if action == "commit-logical":
        approval = decode(Approval, _read_json(args.approval))
        if approval.pin != pin:
            raise ValueError("命令尾针与审批父针不符")
        target = decode(LogicalDesign, _read_json(args.target))
        from .circuit_frontier_binding import commit_and_capture

        with service._workspace(write=True) as workspace:
            return commit_and_capture(args, workspace, target, approval)
    raise ValueError("未知配置命令")
