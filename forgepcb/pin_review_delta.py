"""X03：当前库变更的脚序/复用复核说明。只解释真实核验结果。

调用方提供受限库、独立原件、外部固定的断言摘要和当前撤回状态。
不读取引用的原件路径、不生成断言、不迁移旧签收、不交付新回执或权限。
"""
from copy import deepcopy
from dataclasses import dataclass

from . import source_checks
from .receipts import assess_evidence


@dataclass(frozen=True)
class LibraryVersion:
    revision: str
    scope: str
    library: dict
    pinout: source_checks.LibraryPinoutReview | None = None
    functions: source_checks.LibraryReview | None = None

    def __post_init__(self):
        if (type(self.revision) is not str or not self.revision.strip()
                or type(self.scope) is not str or not self.scope.strip()
                or type(self.library) is not dict
                or self.pinout is not None and type(self.pinout) is not source_checks.LibraryPinoutReview
                or self.functions is not None and type(self.functions) is not source_checks.LibraryReview):
            raise ValueError("需要明确修订、范围、受限库和对应范围的独立复核输入")


def _binding(report, supplied):
    trace = report["provenance"]
    # 摘要及可复核引用是来源说明，而非签认，也不转交原件字节。
    return dict(revision=trace["revision"], scope=trace["scope"], verifier=trace["verifier"],
                source=trace.get("source"), locator=trace.get("locator"), artifact_sha256=trace.get("artifact"),
                reviewed_hash=(trace.get("review") or None) if supplied else None,
                assertion_hash=trace.get("assertion"), assertion_source=trace.get("assertion_source"),
                assertion_locator=trace.get("assertion_locator"), assertion_revision=trace.get("assertion_revision"),
                assertion_scope=trace.get("assertion_scope"), assertion_version=trace.get("assertion_version"),
                assertion_lineage=trace.get("assertion_lineage"),
                extraction_version=trace.get("extraction_version") if supplied else None,
                extraction_lineage=trace.get("lineage") if supplied else None,
                reviewed_verifier=trace.get("reviewed_verifier") if supplied else None,
                withdrawn=trace.get("withdrawn") if supplied else None)


def _binding_gaps(binding, observed):
    """分解核验器的实际绑定字段；这些原因不另作通过/失败判决。"""
    reasons = []
    if not observed:
        reasons.append("library_observation_unavailable")
    if binding["withdrawn"] is True:
        reasons.append("independent_source_withdrawn")
    for field, why in (("artifact_sha256", "independent_original_missing"),
                       ("assertion_hash", "independent_assertion_missing"),
                       ("reviewed_hash", "external_review_digest_missing")):
        if binding[field] is None:
            reasons.append(why)
    for left, right, why in (
            ("revision", "assertion_revision", "review_revision_mismatch"),
            ("scope", "assertion_scope", "review_scope_mismatch"),
            ("source", "assertion_source", "independent_source_mismatch"),
            ("locator", "assertion_locator", "source_locator_mismatch"),
            ("assertion_hash", "reviewed_hash", "assertion_digest_mismatch"),
            ("verifier", "reviewed_verifier", "review_verifier_mismatch")):
        if binding[left] is not None and binding[right] is not None and binding[left] != binding[right]:
            reasons.append(why)
    if (binding["source"] is not None and binding["artifact_sha256"] is not None
            and binding["source"]["sha256"] != binding["artifact_sha256"]):
        reasons.append("independent_original_digest_mismatch")
    return tuple(reasons)


def _verified(report, supplied, *, pinout):
    receipt, coverage = report["receipt"], report["coverage"]
    binding = _binding(report, supplied)
    check_id = "source.pinout" if pinout else "source.library"
    verdict = assess_evidence(receipt, revision=binding["revision"], key=(check_id, binding["scope"]))
    observed, expected = coverage["required"], coverage["asserted"]
    findings = []
    for found in receipt.findings:
        key = "pad:" + found.cause[4:] if pinout and found.cause.startswith("pin:") else found.cause
        findings.append(dict(cause=found.cause, severity=found.severity,
                             expected=expected.get(key), observed=observed.get(key)))
    # 仅将核验器实际比较过的项标为已比；错版时不把旧断言覆盖当本版依据。
    return dict(binding=binding, reported_verdict=verdict.reported_verdict, verdict=verdict.effective_verdict,
                validity=verdict.validity, coverage=verdict.coverage, verifier_gap=receipt.gap,
                binding_gaps=_binding_gaps(binding, observed), findings=tuple(findings),
                compared=coverage["compared"],
                unasserted=coverage["unasserted"] if coverage["compared"] else (),
                absent_from_library=coverage["absent_from_library"] if coverage["compared"] else ())


def _observe(bundle):
    library = deepcopy(bundle.library)  # 脚序与复用消费同一份本地输入，不由一方填补另一方。
    # 只用空证据取得核验器的可观察脚表；没有独立断言/原件/钉值仍是 UNKNOWN。
    pinout = bundle.pinout or source_checks.LibraryPinoutReview(None, None, None, "observation-only",
                                                              ("no-review-supplied",), False)
    pins = source_checks.verify_library_pinout(bundle.revision, bundle.scope, library=library, review=pinout)
    functions = source_checks.verify_library(bundle.revision, bundle.scope, library=library, review=bundle.functions)
    return pins, functions


def _changes(old, new):
    return tuple(dict(field=field, before=old.get(field), after=new.get(field))
                 for field in sorted(old.keys() | new.keys()) if old.get(field) != new.get(field))


def _facts_delta(old, new, *, pinout):
    left, right = (report["coverage"]["required"] for report in (old, new))
    if not left or not right:
        # 从一侧无法解析不推断所有脚/功能已经被删掉。
        return None
    if not pinout:
        left, right = ({k: v for k, v in facts.items() if k.startswith("mux:")} for facts in (left, right))
    return _changes(left, right)


def _domain(old, new, old_review, new_review, *, pinout, physical_changes=()):
    prior, current = (_verified(report, supplied, pinout=pinout)
                      for report, supplied in ((old, old_review), (new, new_review)))
    bindings = _changes(prior["binding"], current["binding"])
    facts = _facts_delta(old, new, pinout=pinout)
    if current["verdict"] == "FAIL":
        disposition = "CONFIRMED_VIOLATION"
    elif current["verdict"] != "PASS":
        disposition = "REVIEW_REQUIRED"
    elif prior["verdict"] == "PASS" and facts == () and physical_changes == () and not bindings:
        disposition = "UNCHANGED_VERIFIED"
    else:
        disposition = "CURRENT_INDEPENDENT_REVIEW"
    return dict(disposition=disposition, observed_changes=facts, binding_changes=bindings,
                physical_dependency_changes=physical_changes, previous=prior, current=current)


def explain(before, after):
    """分别对前后版本调用正式核验器；返回原因/观察，不给新库签发回执。

    observed_changes=None 意味着一侧无法形成该域的实际事实，不表示相同。
    即使两张脚表一致，也不可替代全库适用范围和功能复用的独立复核。
    """
    if type(before) is not LibraryVersion or type(after) is not LibraryVersion:
        raise ValueError("需要前后两份独立可核对的库输入")
    old_pins, old_functions = _observe(before)
    new_pins, new_functions = _observe(after)
    pinout = _domain(old_pins, new_pins, before.pinout, after.pinout, pinout=True)
    functions = _domain(old_functions, new_functions, before.functions, after.functions, pinout=False,
                        physical_changes=pinout["observed_changes"])
    return dict(pinout=pinout, functions=functions,
                previous_library_digest=old_pins["provenance"].get("library"),
                current_library_digest=new_pins["provenance"].get("library"),
                issues_receipt=False, authorizes_reuse=False)
