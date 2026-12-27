"""P793 read-only admission projection, without the separate receipt authority."""

from . import configuration_admission as admission, configuration_compare as comparison


def _label(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


_ADMISSION_EVIDENCE_FIELDS = (
    "upstream_entry", "upstream_status", "upstream_gate", "issues",
    "obligations", "auto_candidates", "manual_candidates", "manual_pending",
    "exclusions", "unmatched_preferences", "unused_triggers", "budget",
)


def _project_admission_sheet(sheet):
    """只复制 admission.review 已给出的证据和缺口，不重算回执判据。"""
    plan = sheet["plan"]
    if plan is None:
        return dict(mode=sheet["mode"], domain=sheet["domain"], generation=sheet["generation"],
                    state=sheet["state"], reason=sheet["reason"], evidence=(),
                    original_gaps=())
    evidence = {key: plan[key] for key in _ADMISSION_EVIDENCE_FIELDS}
    return dict(mode=sheet["mode"], domain=sheet["domain"], generation=sheet["generation"],
                state=sheet["state"], reason=sheet["reason"], evidence=evidence,
                original_gaps=plan["coverage_gaps"])


def review_admission(limits, library, candidates, observations, *, authority, rule_bindings,
                     selected_candidate_ids, resource_budget=10000):
    """运行真实 admission.review 后投影用户选定的两个候选。

    RuleBinding、Candidate 和 Observation 都由调用方独立登记。本入口不
    创建 CheckResult、不调用回执判据，也不把 admission 的状态改写成新的
    通过或失败结论。输出只保留选定候选的原始证据片段和原始 coverage_gaps。
    """
    if (type(candidates) is not tuple or not candidates
            or any(type(row) is not comparison.Candidate for row in candidates)
            or type(observations) is not tuple
            or any(type(row) is not admission.Observation for row in observations)
            or type(rule_bindings) is not tuple
            or any(type(row) is not admission.RuleBinding for row in rule_bindings)
            or type(selected_candidate_ids) is not tuple
            or len(selected_candidate_ids) != 2
            or len(set(selected_candidate_ids)) != 2
            or any(not _label(row) for row in selected_candidate_ids)
            or any(row not in {candidate.candidate_id for candidate in candidates}
                   for row in selected_candidate_ids)):
        raise ValueError("需要独立登记的候选、RuleBinding、Observation 和两个选定候选")

    # This is deliberately the real admission entry. Its returned candidate
    # rows are the only source for the projection below.
    admitted = admission.review(
        limits, library, candidates, observations, authority=authority,
        rule_bindings=rule_bindings, resource_budget=resource_budget,
    )
    rows = {row["candidate_id"]: row for row in admitted["candidates"]}
    projected = []
    for candidate_id in selected_candidate_ids:
        row = rows[candidate_id]
        sheets = tuple(_project_admission_sheet(sheet)
                       for sheet in row["verification_by_mode"])
        projected.append(dict(
            candidate_id=row["candidate_id"],
            author=row["author"],
            admission_status=row["status"],
            review_state=row["review_state"],
            evidence=tuple(sheet["evidence"] for sheet in sheets),
            verification=tuple(sheets),
            original_gaps=tuple(gap for sheet in sheets for gap in sheet["original_gaps"]),
        ))
    return dict(
        project_id=admitted["project_id"],
        revision=admitted["revision"],
        selected_candidate_ids=selected_candidate_ids,
        candidates=tuple(projected),
        authorizes_confirmation=False,
        authorizes_dispatch=False,
    )
