"""Nominal only: the host supplies a current, independently reviewed declaration.

Never build that review from the paired document. A digest ties the review to
a particular topology declaration, not to an authenticated reviewer. The
trusted host passes None if either the review or the binding is unavailable.
"""
from dataclasses import asdict, dataclass
from fractions import Fraction

from . import feedback_topology, resistor_origin
from .project import canonical, digest


@dataclass(frozen=True)
class NominalReview:
    topology_sha256: str
    approved: bool
    model_id: str
    part_number: str
    base_mv: int
    target_id: str
    rail: str
    min_mv: int
    max_mv: int


def topology_digest(binding: feedback_topology.FeedbackBinding) -> str:
    """Pin every declared field, including the workspace head; arms are unordered."""
    doc = asdict(binding)
    doc["resistors"] = sorted(doc["resistors"], key=lambda r: r["target"])
    return digest(doc)


def _agrees(binding, review, doc):
    if (review.approved is not True or review.model_id != "ideal-adjustable-v1"
            or review.part_number != binding.controller.model or review.rail != binding.rail
            or not feedback_topology._names(review.target_id)
            or not all(type(n) is int for n in (review.base_mv, review.min_mv, review.max_mv))
            or review.base_mv != 800 or not 0 < review.min_mv <= review.max_mv
            or review.topology_sha256 != topology_digest(binding)):
        return False
    model = dict(id=review.model_id, approved=True, part_number=review.part_number, base_mv=review.base_mv)
    target = dict(id=review.target_id, rail=review.rail, min_mv=review.min_mv, max_mv=review.max_mv)
    # Unlike Python equality, canonical JSON distinguishes true, 1 and 1.0.
    return (canonical(doc.get("model")) == canonical(model)
            and canonical(doc.get("target")) == canonical(target))


def assess(state, binding, review):
    unavailable = dict(verdict="UNKNOWN", reason="nominal_basis_unverified")
    if type(review) is not NominalReview or review.approved is not True:
        return unavailable
    pairs = {}
    trace = feedback_topology._identify(state, binding, pairs)
    if trace["status"] != "IDENTIFIED":
        return unavailable
    doc, _ = pairs[binding.resistors[0].source]
    if not _agrees(binding, review, doc):
        return unavailable

    # The BOM is a cross-check, never a substitute for either observed arm.
    bom = doc.get("bom")
    gaps = []
    for role, arm in trace["arms"].items():
        uid = arm["target"].rsplit("/", 1)[1]
        if type(bom) is not dict or not resistor_origin._matches(bom.get(uid), arm["ohm"]):
            gaps.append(dict(reason="bom_value_unverified", role=role, target=arm["target"]))
    arms = trace["arms"]
    mv = review.base_mv * (1 + Fraction(arms["upper"]["ohm"], arms["lower"]["ohm"]))
    margin = min(mv - review.min_mv, review.max_mv - mv)
    verdict = "FAIL" if margin < 0 else "UNKNOWN" if gaps else "PASS"
    return dict(scope="ideal_nominal_setpoint_only", verdict=verdict, nominal_mv=str(mv),
                margin_mv=str(margin), review=asdict(review), topology=trace,
                gaps=sorted(gaps, key=lambda row: row["target"]))
