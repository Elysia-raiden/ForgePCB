"""Q46-C03: current-scope review of historical decisions, advisory only.

The trusted caller supplies the current context and distinct, independently
recorded process bindings and record keys. Old access, record names, and
historical free text do not establish applicability. Nothing in the report
is a current decision, lock, permission, or instruction to publish.
"""
from dataclasses import dataclass
import re

from . import knowledge


def _label(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Current:
    """Trusted present context with exact stable topics, not display-name matching.

    process_sha256 pins the independently observed current process witness.
    """

    context: knowledge.Context
    principal: str
    now: int
    subjects: tuple[str, ...]
    process_subject: str
    process_sha256: str | None = None

    def __post_init__(self):
        if (type(self.context) is not knowledge.Context or not _label(self.principal)
                or type(self.now) is not int or self.now < 0
                or type(self.subjects) is not tuple or not self.subjects
                or not all(_label(s) for s in self.subjects) or len(set(self.subjects)) != len(self.subjects)
                or not _label(self.process_subject)
                or (self.process_sha256 is not None and not _sha(self.process_sha256))):
            raise ValueError("需要已核当前项目、读者、主题与工艺锚点")
        object.__setattr__(self, "subjects", tuple(sorted(self.subjects)))


@dataclass(frozen=True)
class RecordAt:
    """A normalized registered record and its independently supplied catalog key.

    Keep the key separate so that an unpermitted private body is never hashed
    just to discover whether its fingerprint is authorized.
    """

    fingerprint: str
    record: knowledge.Record

    def __post_init__(self):
        if not _sha(self.fingerprint) or type(self.record) is not knowledge.Record:
            raise ValueError("需要已登记的知识记录")


@dataclass(frozen=True)
class Basis:
    """Independent historical association, not one inferred from a decision."""

    decision_sha256: str
    process_sha256: str

    def __post_init__(self):
        if not _sha(self.decision_sha256) or not _sha(self.process_sha256):
            raise ValueError("需要独立的历史决策和工艺记录摘要")


@dataclass(frozen=True)
class Reminder:
    subject: str
    record_id: str
    decision_sha256: str
    prior_revision: str
    historical_state: str
    outcome: str  # REFERENCE_ONLY / REEVALUATE / UNKNOWN
    changed: tuple[str, ...]
    reasons: tuple[str, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True)
class Report:
    status: str  # REVIEWED / UNKNOWN
    reason: str
    reminders: tuple[Reminder, ...] = ()


def _access(current, permit):
    # An old token is not a substitute for an exact current-context permit.
    if (type(permit) is knowledge.Access and permit.principal == current.principal
            and permit.context == current.context and permit.granted_at <= current.now < permit.expires_at):
        return permit
    return None


def _selected(entries, current, permit, subjects, choose):
    allowed = set(permit.record_hashes) if permit is not None else set()
    scopes = set(subjects)
    selected, invalid = {}, set()
    for entry in entries:
        record = entry.record
        if record.private and entry.fingerprint not in allowed:
            continue
        if (record.subject not in scopes or (record.context.project, record.context.scope) !=
                (current.context.project, current.context.scope) or not choose(entry)):
            continue
        if record.fingerprint != entry.fingerprint:
            invalid.add(entry.fingerprint)
            continue
        selected[entry.fingerprint] = record
    # Do not choose between two declarations of the same key when one is wrong.
    return {k: selected[k] for k in sorted(selected.keys() - invalid)}


def _lookup(current, subjects, selected, evidence, permit):
    proof = {key: evidence.get(key) for key in selected}
    return knowledge.lookup(current.context, subjects, now=current.now, channel="local",
                            records=tuple(selected.values()), evidence=proof, access=permit)


def _basis_links(historical_basis, visible):
    links = {}
    for item in historical_basis:
        if item.decision_sha256 in visible:
            links.setdefault(item.decision_sha256, set()).add(item.process_sha256)
    return {key: next(iter(values)) for key, values in links.items() if len(values) == 1}


def _process(record):
    # Not record ID, topic wording or an experience statement.
    return record.source, record.locator, record.value.layer, record.value.ref


def _evaluate(row, old, now):
    changed = tuple(row["changed"])
    reasons, gaps = [], []
    if changed:
        reasons.append("context_changed")
    if row["action"] == "REEVALUATE" and row["state"] == "rejected":
        reasons.append("historical_rejection")
    if old is None:
        gaps.append("historical_process_unverified")
    if now is None:
        gaps.append("current_process_unverified")
    if old is not None and now is not None and _process(old) != _process(now):
        reasons.append("process_evidence_changed")
    if reasons:
        outcome = "REEVALUATE"
    elif gaps:
        outcome = "UNKNOWN"
    else:
        outcome = "REFERENCE_ONLY"
        reasons.append("same_context_and_verified_process")
    return Reminder(row["subject"], row["record_id"], row["fingerprint"], row["context"]["revision"],
                    row["state"], outcome, changed, tuple(reasons), tuple(gaps))


def revisit(current: Current, *, records: tuple[RecordAt, ...], evidence: dict[str, knowledge.Evidence],
            historical_basis: tuple[Basis, ...] = (), current_access: knowledge.Access | None = None):
    """Only currently admitted historical reminders can affect the output.

    First obtain the actual local reminder projection. Then, independently,
    check process witnesses for those admitted decisions and the current one.
    A qualified historical witness may describe an older context, never serve
    as current process evidence. Unavailable/revoked private history is
    indistinguishable from absent history, including when it has basis links.
    """
    if (type(current) is not Current or type(records) is not tuple
            or any(type(row) is not RecordAt for row in records) or type(evidence) is not dict
            or type(historical_basis) is not tuple or any(type(item) is not Basis for item in historical_basis)):
        raise ValueError("需要可信当前范围、记录、依据与历史工艺关联")
    permit = _access(current, current_access)
    history = _selected(records, current, permit, current.subjects,
                        lambda entry: type(entry.record.value) is knowledge.Decision)
    visible = _lookup(current, current.subjects, history, evidence, permit)["reminders"]
    # Do not consume filtered historical reason/id/source at all.
    if not visible:
        return Report("UNKNOWN", "no_visible_history")
    links = _basis_links(historical_basis, {row["fingerprint"] for row in visible})
    wanted = set(links.values())
    if current.process_sha256 is not None:
        wanted.add(current.process_sha256)
    processes = _selected(records, current, permit, (current.process_subject,),
                          lambda entry: entry.fingerprint in wanted and
                          type(entry.record.value) is knowledge.Fact and
                          entry.record.value.layer in ("fact", "measurement"))
    admission = _lookup(current, (current.process_subject,), processes, evidence, permit)
    exact = {row["fingerprint"] for row in admission["items"]}
    historical = exact | {row["fingerprint"] for row in admission["filtered"] if row["reason"] == "inapplicable"}
    now = processes[current.process_sha256] if current.process_sha256 in exact else None
    result = []
    for row in visible:
        decision_key = row["fingerprint"]
        old_key = links.get(decision_key)
        old = processes[old_key] if old_key in historical else None
        # Never join another decision's or another revision's process record
        # by topic, suffix similarity, or source label.
        if old is not None and old.context != history[decision_key].context:
            old = None
        result.append(_evaluate(row, old, now))
    return Report("REVIEWED", "advisory_history_only", tuple(result))
