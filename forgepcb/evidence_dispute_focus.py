"""Z11/Z12: local design questions from proved, applicable source differences.

The existing fact reader owns admission, comparison, and original access.
This bridge neither consumes a caller-supplied verdict nor returns any part
of the fact reader's source witness. An affected option means a dependency of
an authorized option, not a recommended, prohibited, or executable action.
"""
from dataclasses import dataclass
import re

from . import context_budget, events, fact_disagreement, knowledge


def _key(value):
    # Stable display identifiers, not arbitrary descriptions or locators.
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", value) is not None


@dataclass(frozen=True, repr=False)
class Premise:
    """Independently registered link, not inferred from a source or display name."""

    object_id: str
    context: knowledge.Context
    subject: str
    fact: str
    dimension: str


@dataclass(frozen=True, repr=False)
class Current:
    """Trusted caller's already-authorized, local projection; not a grant format.

    The binding represents an independently pinned, readable logical frame.
    The caller selects optional actions already visible to this recipient.
    It supplies an existing fact-reader Access independently of the premise
    link. This object does not create either design or source permission.
    """

    binding: events.Binding
    premise: Premise
    options: tuple[str, ...]
    comparison: fact_disagreement.Access


@dataclass(frozen=True)
class Report:
    """DISAGREEMENT, CONSISTENT, UNKNOWN, or neutral UNAVAILABLE.

    An empty affected list does not rule out unseen, indirect, or other
    dependencies. A question is an advisory category, never a check result.
    """

    state: str
    premise_id: str | None = None
    affected_options: tuple[str, ...] = ()
    question: str | None = None


_UNAVAILABLE = Report("UNAVAILABLE")
_QUESTIONS = (
    ("verify_independent_sources", "VERIFY_INDEPENDENT_ORIGINS"),
    ("obtain_same_layer_evidence", "COMPARE_SAME_KIND_OF_EVIDENCE"),
    ("obtain_comparable_quantity", "VERIFY_QUANTITY_AND_UNIT"),
)


def _current(query, controller):
    try:
        frame = controller(query)
    except Exception:
        return None
    if (type(frame) is not Current or type(frame.binding) is not events.Binding
            or type(frame.premise) is not Premise
            or type(frame.premise.context) is not knowledge.Context
            or type(frame.comparison) is not fact_disagreement.Access
            or type(frame.comparison.query) is not fact_disagreement.Query or frame.comparison.query != query
            or not _key(frame.premise.object_id)
            or (frame.premise.object_id, frame.premise.context, frame.premise.subject,
                frame.premise.fact, frame.premise.dimension) !=
            (query.object_id, query.context, query.subject, query.fact, query.dimension)
            or type(frame.options) is not tuple or not all(_key(key) for key in frame.options)
            or len(set(frame.options)) != len(frame.options)):
        return None
    return frame


def _linked(query, frame, options):
    binding = frame.binding
    if (type(binding.snapshot) is not events.Snapshot or binding.snapshot.snapshot_kind != "logical"
            or context_budget.Scope.for_binding(binding) != query.scope
            or {query.object_id, *options} - set(binding.roots)
            or query.object_id in options):
        return None
    facts = binding.snapshot.index()
    # Only the caller-named options and actual direct, outgoing dependencies
    # of those options are in the result. A graph neighbor is not an option.
    return tuple(key for key in options if query.object_id in facts[key].depends_on)


def read(query: fact_disagreement.Query, *, current, records, evidence, artifacts) -> Report:
    """Ask at most one next question, with no source details or proposed decision.

    The provider must supply the current independently approved design scope
    and fact-reader access together on every call. This is a synchronous local
    observation: the existing reader checks the live authorized evidence and
    the design frame is checked in that same callback, including its last
    comparison check. This is not permanent authorization or an atomic
    guarantee against updates after the read.
    """
    if type(query) is not fact_disagreement.Query:
        return _UNAVAILABLE
    first = _current(query, current)
    if first is None:
        return _UNAVAILABLE
    options = tuple(sorted(first.options))
    try:
        linked = _linked(query, first, options)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return _UNAVAILABLE
    if linked is None:
        return _UNAVAILABLE

    lost = False

    def comparator_access(checked):
        nonlocal lost
        if lost:
            return None
        frame = _current(checked, current) if checked == query else None
        lost = (frame is None or frame.binding != first.binding
                or tuple(sorted(frame.options)) != options)
        return None if lost else frame.comparison

    observed = fact_disagreement.read(query, current_authorization=comparator_access,
                                      records=records, evidence=evidence, artifacts=artifacts)
    if lost or observed.state == "UNAVAILABLE":
        return _UNAVAILABLE
    if observed.state == "DISAGREEMENT" and observed.pair is not None:
        if observed.pair.relation == "independent_sources":
            return Report("DISAGREEMENT", query.object_id, linked, "VERIFY_DISPUTED_PREMISE")
        # Direct editions of a single series may disagree, but they are not
        # two independent origins. Ask which edition applies; do not rank them.
        return Report("UNKNOWN", query.object_id, question="VERIFY_APPLICABLE_EDITION")
    if observed.state == "CONSISTENT":
        return Report("CONSISTENT", query.object_id)
    # A filtered old/withdrawn/private record is not an output fact. Missing
    # and unproved current coverage deliberately share the same public question.
    question = next((question for reason, question in _QUESTIONS if reason in observed.next_evidence),
                    "OBTAIN_CURRENT_COMPARABLE_EVIDENCE")
    return Report("UNKNOWN", query.object_id, question=question)
