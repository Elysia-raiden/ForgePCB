"""T04/Y07 旧版规则例外的只读对账，不变更门禁、续发例外或执行检查。

可信调用者独立固定前后完整 View、规则目录、例外原件和回执。只报告已授权
的旧例外以及该规则和稳定对象的义务；当前完整门禁可由调用方另行核查。
两个输入是同一工程、同域的独立观察，不声称它们是相邻的已提交事件。
"""
from dataclasses import asdict, dataclass
import re

from . import rules
from .project import canonical, digest
from .receipts import CheckResult


def _text(value):
    return type(value) is str and bool(value.strip())


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _typed(rows, cls):
    return type(rows) is tuple and all(type(r) is cls for r in rows)


def original_digest(grant: rules.ExceptionGrant):
    """完整原件的定位摘要，不证明签发者身份，也不签发新的例外。"""
    if type(grant) is not rules.ExceptionGrant:
        raise ValueError("需要原始规则例外")
    return digest(["exception-original:1", asdict(grant)])


@dataclass(frozen=True)
class Revocation:
    """可信目录的独立撤回依据；仅凭旧名称或目录中找不到一项不算撤回。"""
    original_sha256: str
    source: str

    def __post_init__(self):
        if not _hex(self.original_sha256) or not _text(self.source):
            raise ValueError("需要撤回原件摘要和来源")


@dataclass(frozen=True)
class Frame:
    view: rules.View
    catalog: tuple[rules.Rule, ...]
    exceptions: tuple[rules.ExceptionGrant, ...] = ()
    receipts: tuple[CheckResult, ...] = ()
    revocations: tuple[Revocation, ...] = ()

    def __post_init__(self):
        if (type(self.view) is not rules.View or not _typed(self.catalog, rules.Rule)
                or not _typed(self.exceptions, rules.ExceptionGrant)
                or not _typed(self.receipts, CheckResult)
                or not _typed(self.revocations, Revocation)
                or len({r.original_sha256 for r in self.revocations}) != len(self.revocations)):
            raise ValueError("需要规范规则投影、原件、回执和撤回记录")

    @property
    def fingerprint(self):
        """供可信上游保管；不可用重新哈希待验输入来获取读权。"""
        tables = (self.catalog, self.exceptions, self.receipts, self.revocations)
        return digest(["exception-frame:1", asdict(self.view),
                       *[sorted((asdict(r) for r in table), key=canonical) for table in tables]])


@dataclass(frozen=True)
class Authority:
    """授权披露列出的旧例外、来源及其稳定规则/对象的义务，不含其他报告。"""
    project_id: str
    domain: str
    before_sha256: str
    after_sha256: str
    grant_ids: tuple[str, ...]

    def __post_init__(self):
        if (not _text(self.project_id) or self.domain not in rules.DOMAINS
                or not _hex(self.before_sha256) or not _hex(self.after_sha256)
                or type(self.grant_ids) is not tuple or not all(_text(k) for k in self.grant_ids)
                or len(set(self.grant_ids)) != len(self.grant_ids)):
            raise ValueError("需要可信前后锚点和明确的例外读取范围")


def _full(frame):
    try:
        return rules.stage_full(frame.view, frame.catalog, exceptions=frame.exceptions,
                                receipts=frame.receipts)
    except (ValueError, TypeError, RecursionError):
        # Do not filter invalid grants and rerun to manufacture a successful gate.
        return None


def _one_or_none(rows, key, value):
    matched = [row for row in rows if getattr(row, key) == value]
    return matched[0] if len(matched) == 1 else None


def _object_coverage_missing(view, object_id):
    return bool(view.missing_collections) and not any(s.object_id == object_id for s in view.subjects)


def _state(frame, full, original, original_rule):
    anchor = original_digest(original)
    revoked = _one_or_none(frame.revocations, "original_sha256", anchor)
    offered = _one_or_none(frame.exceptions, "grant_id", original.grant_id)
    rule = _one_or_none(frame.catalog, "rule_id", original.rule_id)
    retained = offered == original
    if revoked is not None:
        return dict(state="WITHDRAWN", reason="explicit_revocation", source=revoked.source,
                    catalog_conflict=retained)
    if rule is None:
        if any(r.rule_id == original.rule_id for r in frame.catalog):
            return dict(state="UNKNOWN", reason="ambiguous_rule_catalog")
        return dict(state="OUT_OF_SCOPE", reason="rule_not_in_catalog")
    if rule.version != original.rule_version:
        return dict(state="OUT_OF_SCOPE", reason="rule_version_changed")
    if frame.view.facts.revision != original.revision:
        return dict(state="EXPIRED", reason="snapshot_revision_changed")
    if (frame.view.mode != original.mode or original.mode not in rule.modes
            or frame.view.facts.snapshot_kind != rule.domain):
        return dict(state="OUT_OF_SCOPE", reason="outside_mode_or_domain")
    if original_rule is not None and original_rule != rule:
        return dict(state="UNKNOWN", reason="rule_changed_without_new_version")
    if not retained:
        return dict(state="UNKNOWN", reason=("different_original_with_same_id" if offered is not None
                                             else "original_not_observed"))
    if full is None:
        return dict(state="UNKNOWN", reason="stage_full_unavailable")
    used = next((row for row in full["exceptions"] if row["grant_id"] == original.grant_id), None)
    if used is None:
        return dict(state="UNKNOWN", reason="application_not_observed")
    result = used["reason"]
    if result == "outside_rule_scope":
        if _object_coverage_missing(frame.view, original.object_id):
            return dict(state="UNKNOWN", reason="object_coverage_unknown")
        return dict(state="OUT_OF_SCOPE", reason=result)
    if result == "exception_length_exceeded":
        return dict(state="OUT_OF_SCOPE", reason=result, observed_length_nm=used["length_nm"])
    if result is not None:
        return dict(state="UNKNOWN", reason=result)
    applied = [r for r in full["activations"] if original.grant_id in r["exceptions"]]
    if any(r["exceptions"] != [original.grant_id] for r in applied):
        return dict(state="UNKNOWN", reason="overlapping_exceptions")
    if not applied:
        return dict(state="UNKNOWN", reason="application_not_observed")
    return dict(state="APPLIES", reason="exact_compiled_application", observed_length_nm=used["length_nm"])


def _location(row, original):
    piece = row.get("fragment")
    if piece is None:
        return "scope_unresolved"
    if any(piece[k] is not None and piece[k] != getattr(original, k) for k in ("layer", "region")):
        return "outside_original"
    if piece["layer"] is None or piece["region"] is None:
        return "scope_unresolved"
    return "original_region_layer"


def _obligations(frame, full, original, state):
    # The compiler may emit generic unknown rows only when it lacks other
    # matches. Neither their absence nor another object's valid activation
    # establishes coverage of this authorized stable object.
    if full is None or _object_coverage_missing(frame.view, original.object_id):
        return None
    gaps = {g["scope"]: g["reason"] for g in full["gaps"]}
    rows = {}
    for row in full["activations"]:
        if not row["hard"] or row["rule_id"] != original.rule_id:
            continue
        if row["object_id"] != original.object_id or row["applicability"] == "NOT_APPLICABLE":
            continue
        scope = row["scope"]
        rows[scope] = dict(scope=scope, rule_id=row["rule_id"], version=row["version"],
                           check_id=row["check_id"], object_id=row["object_id"],
                           fragment_id=row["fragment_id"], mode=row["mode"],
                           location_relation=_location(row, original), execution=row["execution"],
                           applicability=row["applicability"], coverage_gap=gaps.get(scope),
                           expected_input_sha256=row["input_hash"],
                           compiler_lists_grant_id=original.grant_id in row["exceptions"],
                           old_exception_applies=state["state"] == "APPLIES"
                           and row["exceptions"] == [original.grant_id])
    return rows


def _affected(before, after):
    # Indicate per-scope change only where the old grant's location is, was,
    # or might be involved. Other actual current obligations are still listed
    # separately; they do not inherit a waiver from the affected area.
    if before is None or after is None:
        return None
    return tuple(dict(scope=k, before=before.get(k), after=after.get(k))
                 for k in sorted(before.keys() | after.keys())
                 if before.get(k) != after.get(k) and
                 any(row is not None and row["location_relation"] != "outside_original"
                     for row in (before.get(k), after.get(k))))


def _unknown(reason):
    return dict(status="UNKNOWN", reason=reason, rows=())


def compare(before: Frame, after: Frame, *, authority: Authority):
    """Compare two authorized frames. APPLIES is not a PASS.

    None means the object's obligations cannot be enumerated, unlike an
    empty tuple. No affected-scope diff is possible if either side is unknown.
    """
    if type(before) is not Frame or type(after) is not Frame or type(authority) is not Authority:
        raise ValueError("需独立固定的前后帧和当前读取范围")
    a, b = before.view.facts, after.view.facts
    if (any((s.project_id, s.snapshot_kind) != (authority.project_id, authority.domain) for s in (a, b))
            or (a.revision == b.revision and a != b)):
        return _unknown("snapshot_boundary_mismatch")
    try:
        bound = (before.fingerprint, after.fingerprint) == (authority.before_sha256, authority.after_sha256)
    except (ValueError, TypeError, RecursionError):
        bound = False
    if not bound:
        return _unknown("frame_binding_mismatch")

    old_plan, new_plan = _full(before), _full(after)
    rows = []
    for grant_id in sorted(authority.grant_ids):
        original = _one_or_none(before.exceptions, "grant_id", grant_id)
        if original is None:
            rows.append(dict(grant_id=grant_id, state="UNKNOWN", reason="old_original_not_verified"))
            continue
        original_rule = _one_or_none(before.catalog, "rule_id", original.rule_id)
        old = _state(before, old_plan, original, original_rule)
        current = _state(after, new_plan, original, original_rule)
        old_checks = _obligations(before, old_plan, original, old)
        new_checks = _obligations(after, new_plan, original, current)
        rows.append(dict(grant_id=grant_id, original_sha256=original_digest(original),
                         original_source=original.source, rule_id=original.rule_id,
                         rule_version=original.rule_version, object_id=original.object_id,
                         original_revision=original.revision, original_mode=original.mode,
                         region=original.region, layer=original.layer,
                         before=old, after=current,
                         before_obligations=None if old_checks is None else tuple(old_checks.values()),
                         current_obligations=None if new_checks is None else tuple(new_checks.values()),
                         affected_obligations=_affected(old_checks, new_checks)))
    return dict(status="REVIEWED", project_id=authority.project_id, domain=authority.domain,
                before_revision=a.revision, after_revision=b.revision, rows=tuple(rows))
