"""Optional thin A10 parser/handler for the shared config command."""
from dataclasses import asdict
import json
import sqlite3

from .configuration_service import ConfigurationService
from .logical_object_facts import FactPage, present, read_facts
from .nets import unique_object


def add_facts_arguments(parser):
    """Attach to a config action whose shared arguments already include db/origin/pin."""
    parser.add_argument("--target", required=True, help="精确的逻辑对象、检查或编译问题 ID")
    parser.add_argument("--feedback", action="store_true", help="由可信宿主核准的电路或电阻反馈标称视图")
    parser.add_argument("--format", choices=("topology", "text"), default="topology")
    parser.add_argument("--limit", type=int, default=32, help="每页事实数（1–50）")
    parser.add_argument("--page", help="上一页 next_page JSON；不是文件名或授权凭据")


def run_facts(args, *, feedback_authorize=None):
    """Return one dictionary for the existing config CLI machine emitter."""
    page = None
    mode = getattr(args, "format", "topology")
    try:
        value = getattr(args, "page", None)
        if value is not None:
            if type(value) is not str or len(value) > 1024:
                raise ValueError("invalid cursor input")
            page = json.loads(value, object_pairs_hook=unique_object)
            if type(page) is not dict:
                raise ValueError("invalid cursor input")
    except (TypeError, ValueError, RecursionError):
        result = FactPage("HOLD", None, gaps=("fact_cursor_input_unreadable",))
    else:
        try:
            service = ConfigurationService.open(args.db, args.origin)
        except (OSError, TypeError, ValueError, sqlite3.Error):
            result = FactPage("HOLD", None, gaps=("workspace_origin_unverified",))
        else:
            if getattr(args, "feedback", False):
                from .feedback_facts import read_feedback
                result = read_feedback(service, args.target, expected_pin=args.pin, limit=args.limit,
                                       page=page, authorize=feedback_authorize)
            else:
                result = read_facts(service, args.target, expected_pin=args.pin, limit=args.limit, page=page)
    if mode == "text":
        data = asdict(result)
        del data["items"]
        return data | {"text": present(result, format="text")}
    return present(result, format="topology")
