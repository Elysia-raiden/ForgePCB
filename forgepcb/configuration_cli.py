"""Persistent logical project configuration; never runs checks or writes native EDA data."""
from contextlib import closing
import json
from math import isfinite
import os
from pathlib import Path
import re
import sqlite3

from .nets import unique_object
from .project import canonical


def add_parser(commands):
    config = commands.add_parser("config", help="初始化、试配、确认或查询持久逻辑工程配置")
    actions = config.add_subparsers(dest="config_action", required=True)
    for action, label in (("init", "从独立任务包创建磁盘工程"),
                          ("preview", "只读试配，不提交"),
                          ("confirm", "明确绑定预览与父版后提交"),
                          ("show", "冷读当前配置和最后一次确认"),
                          ("query", "按稳定目标查询同版事实与已提交差异"),
                          ("replace-task", "按父针登记独立任务包的新代次"),
                          ("commit-logical", "提交经独立审批的完整逻辑目标")):
        parser = actions.add_parser(action, help=label)
        parser.add_argument("--db", type=Path, required=True, help="专用本地 SQLite 文件")
        parser.add_argument("--origin", type=Path, required=True, help="单独保存的工程锚点文件")
        if action == "init":
            parser.add_argument("--bundle", type=Path, required=True, help="{task, logical} JSON")
        if action in ("preview", "confirm"):
            parser.add_argument("--draft", type=Path, required=True, help="候选配置 JSON")
        if action in ("confirm", "show", "query", "replace-task", "commit-logical"):
            parser.add_argument("--pin", required=action != "show", help="可信工作区尾针")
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
        if action == "confirm":
            parser.add_argument("--preview-digest", required=True, help="试配返回的 preview_digest")
            parser.add_argument("--operation-id", required=True, help="唯一操作标识，精确重试复用")
            parser.add_argument("--actor", required=True, help="显式记录的操作者标识")


def _finite(token):
    number = float(token)
    if not isfinite(number):
        raise ValueError("JSON 不接受非有限数值")
    return number


def _read_json(path):
    result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                        parse_float=_finite, parse_constant=_finite)
    if type(result) is not dict:
        raise ValueError("JSON 根必须为对象")
    return result


def _existing(path, mode):
    path = path.resolve(strict=True)
    if not path.is_file():
        raise ValueError("工作区数据库必须是已有的文件")
    # SQLite's default connection could silently create an empty DB if the file disappears.
    return sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)


def _anchor(path):
    if not path.is_file():
        raise ValueError("缺少单独保存的工作区锚点文件")
    value = path.read_text(encoding="ascii").removesuffix("\n")
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("工作区锚点格式不符")
    return value


def _show(state):
    from .configuration_verification import read_plan

    task = state["task"]
    logical = state["inputs"].get("logical")
    if logical is None:
        raise ValueError("工作区缺少逻辑工程")
    events = [event.record() for event in state["events"]]
    saved = state["configuration_confirmation"]
    preview = saved["confirmation"]["preview"] if saved is not None else None
    if saved is None:
        configuration_status = "NOT_CONFIGURED"
    elif (saved["event"]["revision"] == logical.revision
          and preview["generation"] + 1 == task.generation):
        configuration_status = "CONFIRMED_CURRENT"
    else:
        configuration_status = "HISTORICAL_CONFIRMATION"
    return {
        "status": "OK",
        "project_id": task.project_id,
        "generation": task.generation,
        "revision": logical.revision,
        "pin": state["pin"],
        "event_checkpoint": state["checkpoint"],
        "configuration": state["configuration"],
        "configuration_status": configuration_status,
        "sources": preview["sources"] if preview is not None else None,
        "verification": preview["verification"] if preview is not None else None,
        "verification_plan": read_plan(state),
        "last_confirmation": saved,
        "events": events,
        "workspace_blockers": state["blockers"],
        "next_action": state["next_action"],
    }


def _init(args):
    from .event_inputs import LogicalDesign
    from .transaction_inputs import TaskPackage, decode
    from .transactions import Workspace

    bundle = _read_json(args.bundle)
    if set(bundle) != {"task", "logical"}:
        raise ValueError("初始输入必须只含 task 和 logical")
    task = decode(TaskPackage, bundle["task"])
    logical = decode(LogicalDesign, bundle["logical"])
    task.check({"logical": logical})
    if task.generation != 1:
        raise ValueError("初始任务代次必须为 1")
    if logical.configuration is not None:
        raise ValueError("初始配置只能通过确认事务产生")
    if args.db.resolve() == args.origin.resolve():
        raise ValueError("工作区数据库和锚点必须是独立文件")
    if not args.origin.parent.is_dir() or args.origin.exists() or args.origin.is_symlink():
        raise ValueError("工作区锚点必须是现有目录中的新文件")
    with args.db.open("xb"):
        pass
    with closing(_existing(args.db, "rw")) as connection:
        workspace = Workspace.create(connection, task, logical=logical)
        state = workspace.recover()
    with args.origin.open("x", encoding="ascii", newline="\n") as stream:
        stream.write(workspace.origin + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return _show(state) | {"status": "INITIALIZED"}


def command(args):
    from .event_inputs import LogicalDesign
    from .transaction_inputs import Approval, TaskPackage, decode, encode
    from .transactions import Workspace

    action = args.config_action
    if action == "init":
        return _init(args)
    include_logical = getattr(args, "include_logical", False)
    if include_logical and not args.pin:
        raise ValueError("导出完整逻辑输入必须给出可信尾针 --pin")
    origin = _anchor(args.origin)
    draft = _read_json(args.draft) if action in ("preview", "confirm") else None
    write = action in ("confirm", "replace-task", "commit-logical")
    with closing(_existing(args.db, "rw" if write else "ro")) as connection:
        workspace = Workspace(connection, origin)
        if action == "confirm":
            return workspace.confirm_configuration(
                draft, pin=args.pin, operation_id=args.operation_id, actor=args.actor,
                preview_digest=args.preview_digest)
        if action == "replace-task":
            task = decode(TaskPackage, _read_json(args.task))
            return workspace.replace_task(task, expected=args.pin)
        if action == "commit-logical":
            approval = decode(Approval, _read_json(args.approval))
            if approval.pin != args.pin:
                raise ValueError("命令尾针与审批父针不符")
            target = decode(LogicalDesign, _read_json(args.target))
            from .circuit_frontier_binding import commit_and_capture
            return commit_and_capture(args, workspace, target, approval)
        state = workspace.recover(expected=getattr(args, "pin", None))
    if action == "show":
        result = _show(state)
        if include_logical:
            result["logical"] = encode(state["inputs"]["logical"])
        return result
    if action == "query":
        from .configuration_query import query

        return query(state, target=args.target, since_revision=args.since_revision)

    from .configuration_workflow import evaluate

    task = state["task"]
    logical = state["inputs"].get("logical")
    if logical is None:
        raise ValueError("工作区缺少逻辑工程")
    preview = evaluate(task, logical, draft)
    blockers = list(state["blockers"])
    if ("logical", "configuration") not in task.rules:
        blockers.append("configuration_not_allowed")
    if any((domain, key) == ("logical", "configuration") for domain, key, _ in task.locks):
        blockers.append("configuration_fact_locked")
    if preview["status"] == "READY" and canonical(preview["configuration"]) == logical.configuration:
        blockers.append("configuration_unchanged")
    return preview | {
        "pin": state["pin"],
        "workspace_blockers": state["blockers"],
        "confirmation_blockers": blockers,
        "can_confirm": preview["status"] == "READY" and not blockers,
    }
