"""Common read-only UI entry for the existing independently authorized P04 lane."""
from dataclasses import asdict, replace
import json

from . import logical_continuation as p04
from . import logical_continuation_view as view
from .configuration_service import ConfigurationService
from .nets import unique_object
from .project import canonical


DETAIL_SECTIONS = view._SECTIONS
_CUT_KEYS = {"project_id", "pin", "revision", "generation", "event_checkpoint", "scope_sha256"}
_ANCHOR_BYTES = 2048
_UNAVAILABLE = p04.Continuation("UNAVAILABLE", ("authorization_unavailable",))


class _AnchorOverBudget(ValueError):
    pass


def _valid_anchor(anchor):
    if type(anchor) is not view.DetailAnchor or type(anchor.cut) is not p04.Cut:
        return False
    cut = anchor.cut
    return view._cut_ok(cut) and all(map(p04._sha, (cut.scope_sha256, anchor.report_sha256)))


def encode_anchor(anchor: view.DetailAnchor) -> str:
    """Serialize the comparison anchor as one CLI argument, never a grant."""
    if not _valid_anchor(anchor):
        raise ValueError("exact continuation detail anchor required")
    encoded = canonical(asdict(anchor))
    if len(encoded.encode("utf-8")) > _ANCHOR_BYTES:
        raise _AnchorOverBudget("continuation detail anchor exceeds the UTF-8 byte limit")
    return encoded


def parse_selection(*, section=None, anchor=None, page=None) -> view.DetailRequest | None:
    """Decode one published section, one comparison anchor and a zero-based page."""
    if section is None and anchor is None and page is None:
        return None
    if (type(section) is not str or section not in DETAIL_SECTIONS or type(anchor) is not str
            or len(anchor) > _ANCHOR_BYTES or page is not None and (type(page) is not int or page < 0)):
        raise ValueError("published continuation section, anchor and nonnegative page required")
    try:
        if len(anchor.encode("utf-8")) > _ANCHOR_BYTES:
            raise ValueError("continuation anchor exceeds its bound")
        wire = json.loads(anchor, object_pairs_hook=unique_object)
        if (type(wire) is not dict or wire.keys() != {"cut", "report_sha256"}
                or type(wire["cut"]) is not dict or wire["cut"].keys() != _CUT_KEYS):
            raise ValueError("continuation anchor fields do not match")
        decoded = view.DetailAnchor(p04.Cut(**wire["cut"]), wire["report_sha256"])
        encode_anchor(decoded)  # The same canonical-byte limit as on output.
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("exact continuation detail anchor required") from exc
    return view.DetailRequest(decoded, section, 0 if page is None else page)


def _summary_with_supported_detail(report, expected):
    result = view.summary(report, expected=expected)
    if result.anchor is None:
        return result
    try:
        encode_anchor(result.anchor)
    except _AnchorOverBudget:
        # Preserve the verified current overview, but do not offer an anchor
        # that neither programmatic nor CLI detail can accept.
        omitted = result.metrics.omitted_rows
        note = f"还有 {omitted} 条本范围内容未显示，可展开详情。"
        limit = "本版定位信息超过详情传输上限，不能展开。"
        if omitted and result.text.endswith(note):
            text = result.text.removesuffix(note) + f"还有 {omitted} 条本范围内容未显示。" + limit
        else:
            text = result.text + "\n" + limit
        return replace(result, reason="continuation_detail_anchor_over_budget", text=text,
                       metrics=replace(result.metrics, utf8_bytes=len(text.encode("utf-8"))),
                       anchor=None, sections=())
    return result


def read_exact(service: ConfigurationService, expected: view.ViewCut, *, authorize=None,
               prior: p04.Cut | None = None, selection: view.DetailRequest | None = None) -> view.View:
    """Read one fresh P04 report, then apply the same pure summary or detail.

    The live host callback is supplied outside this entry. Neither the
    caller's cut nor a detail selection changes the host's read scope.
    Prior is an optional separate P04 input, never taken out of a selection.
    """
    if (type(service) is not ConfigurationService or not callable(authorize)
            or type(expected) is not view.ViewCut or not view._cut_ok(expected)
            or prior is not None and type(prior) is not p04.Cut):
        return view.summary(_UNAVAILABLE, expected=expected)
    if selection is not None:
        if (type(selection) is not view.DetailRequest
                or type(selection.section) is not str or selection.section not in DETAIL_SECTIONS
                or type(selection.page) is not int or selection.page < 0):
            return view.summary(_UNAVAILABLE, expected=expected)
        try:
            encode_anchor(selection.anchor)
        except ValueError:
            return view.summary(_UNAVAILABLE, expected=expected)
    report = service.continuation(authorize=authorize, prior=prior)
    if selection is None:
        return _summary_with_supported_detail(report, expected)
    return view.detail(report, expected=expected, request=selection)
