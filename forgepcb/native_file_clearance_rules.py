"""Explicit, caller-retained physical thresholds for a saved native file cut."""

from dataclasses import dataclass, field
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
import json
import re

from . import native_pour, nets
from .native_file_endpoints import _matched_file_cut
from .native_files import NativeFileIdentity, NativeFileSnapshot
from .pcb_preflight import _format_mil


RULES_FORMAT = "forgepcb.native-files-clearance-rules/1"
_SCOPE_FIELDS = ("source_id", "project_id", "revision", "native_fingerprint")
_FIELDS = ("edge", "clearance", "diameter", "drill")
_NATIVE_LAYERS = (("T", 1), ("B", 2))
_KEYS = {"format", "unit", "native_layers", *_SCOPE_FIELDS, *_FIELDS}
_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_BYTES = 4096


@dataclass(frozen=True)
class PinnedClearanceRules:
    """Path-free original bytes and a separately held expected scope and hash."""

    source_id: str
    locator: str
    data: bytes = field(repr=False)
    expected_sha256: str
    project_id: str
    revision: str
    native_fingerprint: str


@dataclass(frozen=True)
class ClearanceThresholds:
    """Physical grid.Rules attributes only, exact in mil.

    Edge and different-net clearance are minima; diameter and drill are
    exact required dimensions of a through via, as in clearance.verify.
    Routing step and tight_bounds are unrelated and never given defaults here.
    """

    edge: Fraction
    clearance: Fraction
    diameter: Fraction
    drill: Fraction
    native_layers: tuple[tuple[str, int], ...]


def _label(value):
    return type(value) is str and 0 < len(value) <= 512 and value == value.strip() and value.isprintable()


def _hash(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _issue(code, reason, locator=None, key=None):
    return dict(state="UNVERIFIED", code=code, reason=reason, input="clearance_rules", file=locator,
                location=dict(path=locator, line=None, object_id=key), next_step="select_same_cut_clearance_rules")


def _absent(*issues):
    return None, dict(state="UNVERIFIED", scope="retained_two_layer_clearance_rules_only", thresholds_mil=None,
                      native_layers=None, source=None, issues=list(issues))


def read_rules(snapshot: NativeFileSnapshot, *,
               supplied: PinnedClearanceRules | None = None) -> tuple[ClearanceThresholds | None, dict]:
    """Admit explicit rules; BOUND only verifies retained input, never clearance."""
    if supplied is None:
        return _absent(_issue("INDEPENDENT_CLEARANCE_RULES_MISSING", "缺独立留存的净距规则"))
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        return _absent(_issue("INDEPENDENT_NATIVE_IDENTITY_REQUIRED", "缺独立固定的保存文件版本"))
    files = snapshot.entry, *snapshot.pages, snapshot.pcb
    try:
        if (snapshot.project_name != snapshot.matched_identity.project_name or snapshot.entry.role != "ENTRY"
                or snapshot.pcb.role != "PCB" or any(page.role != "SCHEMATIC" for page in snapshot.pages)
                or not _matched_file_cut(snapshot, files)):
            raise ValueError
    except _ERRORS:
        return _absent(_issue("NATIVE_FILE_CUT_UNVERIFIED", "捕获文件与独立同版清单不符"))
    if type(supplied) is not PinnedClearanceRules or not _label(supplied.locator):
        return _absent(_issue("CLEARANCE_RULE_SOURCE_UNVERIFIED", "缺规则原件的明确来源和位置"))
    path = supplied.locator

    def stop(code, reason, key=None):
        return _absent(_issue(code, reason, path, key))

    if (not _label(supplied.source_id) or not _hash(supplied.expected_sha256)
            or type(supplied.data) is not bytes or not 0 < len(supplied.data) <= _MAX_BYTES
            or any(path == row.relative_path or supplied.expected_sha256 == row.sha256 for row in files)):
        return stop("CLEARANCE_RULE_SOURCE_UNVERIFIED", "规则须是明确选定的独立原件和摘要")
    identity = snapshot.matched_identity
    if (supplied.project_id, supplied.revision, supplied.native_fingerprint) != (
            identity.project_id, identity.revision, snapshot.observed_fingerprint):
        return stop("CLEARANCE_RULE_CUT_UNVERIFIED", "独立规则与当前保存文件的工程、版本或指纹不符")
    if sha256(supplied.data).hexdigest() != supplied.expected_sha256:
        return stop("CLEARANCE_RULE_DIGEST_UNVERIFIED", "规则原件与独立留存摘要不符")
    try:
        raw = json.loads(supplied.data.decode("utf-8-sig"), object_pairs_hook=nets.unique_object,
                         parse_float=Decimal, parse_constant=native_pour._number)
    except _ERRORS:
        return stop("CLEARANCE_RULE_FORMAT_UNVERIFIED", "规则不是支持的唯一键 JSON")
    if type(raw) is not dict or raw.get("format") != RULES_FORMAT:
        return stop("CLEARANCE_RULE_FORMAT_UNVERIFIED", "规则格式未获支持", "format")
    for key in _SCOPE_FIELDS:
        if key not in raw or type(raw[key]) is not str or raw[key] != getattr(supplied, key):
            return stop("CLEARANCE_RULE_SCOPE_UNVERIFIED", "规则原件声明与独立留存来源或版本不符", key)
    if raw.keys() != _KEYS:
        issues = [_issue("CLEARANCE_RULE_FIELD_MISSING", "缺显式必填规则字段", path, key)
                  for key in sorted(_KEYS - raw.keys())]
        if raw.keys() - _KEYS:
            issues.append(_issue("CLEARANCE_RULE_FIELD_UNSUPPORTED", "含未声明支持的规则字段", path))
        return _absent(*issues)
    if raw["unit"] != "mil":
        return stop("CLEARANCE_RULE_UNIT_UNVERIFIED", "仅支持显式 mil 规则，不猜单位或换算", "unit")
    layers = raw["native_layers"]
    if (type(layers) is not dict or layers != dict(_NATIVE_LAYERS)
            or any(type(layer) is not int for layer in layers.values())):
        return stop("CLEARANCE_RULE_LAYER_SCOPE_UNVERIFIED", "只支持明确的原生铜层 T=1、B=2", "native_layers")

    exact, issues = {}, []
    for key in _FIELDS:
        try:
            value = native_pour._number(raw[key])
            if value < 0 or (key in ("diameter", "drill") and value == 0):
                raise ValueError
            exact[key] = value
        except _ERRORS:
            issues.append(_issue("CLEARANCE_RULE_VALUE_UNVERIFIED", "阈值须为有界精确 mil 数值", path, key))
    if "diameter" in exact and "drill" in exact and exact["drill"] >= exact["diameter"]:
        issues.append(_issue("CLEARANCE_RULE_VIA_CONTRADICTION", "贯通孔外径必须严格大于钻径", path, "drill"))
    if issues:
        return _absent(*issues)

    thresholds = ClearanceThresholds(**exact, native_layers=_NATIVE_LAYERS)
    source = {key: getattr(supplied, key) for key in _SCOPE_FIELDS}
    source.update(locator=path, sha256=supplied.expected_sha256)
    return thresholds, dict(state="BOUND", scope="retained_two_layer_clearance_rules_only",
                            thresholds_mil={key: _format_mil(exact[key]) for key in _FIELDS},
                            native_layers=dict(_NATIVE_LAYERS), source=source, issues=[])
