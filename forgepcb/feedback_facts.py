"""Bounded nominal facts. Only a live host can enable this view."""
from dataclasses import asdict, dataclass
import os

from . import feedback_nominal, logical_object_facts as facts
from .configuration_service import ConfigurationService, _anchor
from .feedback_topology import FeedbackBinding
from .project import digest
from .transactions import Workspace, WorkspacePinMismatch


@dataclass(frozen=True, repr=False)
class FeedbackAccess:
    """A trusted host decision for this handle, cut and exact requested target.

    The non-secret decision revision changes on regrant. It is not an
    authorization token. The host returns None on revocation.
    """
    workspace: Workspace
    cut: facts.FactCut
    target: str
    decision_revision: str
    binding: FeedbackBinding
    review: feedback_nominal.NominalReview


def _access(authorize, workspace, cut, target):
    try:
        grant = authorize(workspace, cut, target)
        if (type(grant) is FeedbackAccess and grant.workspace is workspace
                and grant.cut is cut and grant.target == target
                and type(grant.decision_revision) is str and grant.decision_revision.strip()
                and type(grant.binding) is FeedbackBinding
                and type(grant.review) is feedback_nominal.NominalReview):
            # Snapshot before the read. Dataclass equality alone conflates 1 and True.
            key = digest([grant.decision_revision, asdict(grant.binding), asdict(grant.review)])
            # Never compute a different subnetwork in response to a mistargeted grant.
            arms = grant.binding.resistors
            if (len(arms) != 2 or not all(facts._target(arm.target) and arm.target.startswith("part/")
                                          for arm in arms)):
                return None, None
            circuits = {"circuit/" + arm.target.split("/")[1] for arm in arms}
            if len(circuits) != 1 or target not in circuits | {arm.target for arm in arms}:
                return None, None
            return grant, key
    except Exception:
        pass
    return None, None


def _project(cut, target, result, decision, limit, cursor):
    trace = result["topology"]
    arms = trace["arms"]
    circuit = "circuit/" + arms["upper"]["target"].split("/")[1]
    ctrl, load, review = trace["controller"], trace["load"], result["review"]
    common = dict(scope=result["scope"], nominal_verdict=result["verdict"], rail=trace["rail"])
    header = facts._item(
        "target", target, ("feedback", decision), **common, circuit=circuit,
        model_id=review["model_id"], part_number=review["part_number"], base_mv=review["base_mv"],
        goal=review["target_id"], min_mv=review["min_mv"], max_mv=review["max_mv"],
        nominal_mv=result["nominal_mv"], margin_mv=result["margin_mv"],
        controller=ctrl["uid"], output_pin=ctrl["output"], sense_pin=ctrl["sense"],
        reference_pin=ctrl["reference"], sense=trace["sense"], reference=trace["reference"],
        load=load["uid"], load_pin=load["supply"], return_pin=load["return_pin"],
        source_sha256=trace["source"]["sha256"])
    items = [header]
    for role in ("upper", "lower"):
        arm = arms[role]
        items.append(facts._item("object", arm["target"], "feedback_arm", **common, role=role,
                                 ohm=arm["ohm"], sense_pin=arm["sense_pin"],
                                 schematic_pointer=arm["pointers"]["sch"], board_pointer=arm["pointers"]["pcb"]))
    gaps = tuple(row["reason"] + ":" + row["target"] for row in result["gaps"])
    status = "OK" if result["verdict"] == "PASS" else result["verdict"]
    return facts._page(cut, target, status, tuple(items), gaps, limit, cursor)


def read_feedback(service, target, *, expected_pin, authorize=None, limit=32, page=None):
    """Current point-in-time authorization per page; never accept an argv grant."""
    unavailable = facts._hold("feedback_read_unverified")
    if (type(service) is not ConfigurationService or not facts._target(target)
            or not target.startswith(("part/", "circuit/")) or not facts._sha(expected_pin)
            or not callable(authorize) or type(limit) is not int or not 1 <= limit <= facts._MAX_ROWS):
        return unavailable
    try:
        cursor = facts._cursor(page)
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=expected_pin)
            if state["blockers"]:
                return unavailable
            cut = facts._cut(state)
            grant, decision = _access(authorize, workspace, cut, target)
            if grant is None:
                return unavailable
            result = feedback_nominal.assess(state, grant.binding, grant.review)
            if "topology" not in result:
                return unavailable
            answer = _project(cut, target, result, decision, limit, cursor)
            if answer.status == "HOLD":
                return unavailable
            # The final host decision follows the last full recovery. Bracket
            # both with the same read-only connection's change counter: a
            # commit inside that callback must invalidate the decision too.
            db = workspace._db
            version, = db.execute("PRAGMA main.data_version").fetchone()
            if not facts._current(service, opened, workspace, state):
                return unavailable
            _, final = _access(authorize, workspace, cut, target)
            if (final == decision and workspace._db is db and not db.in_transaction
                    and os.path.samestat(opened, service.database_path.stat())
                    and _anchor(service.origin_path) == service.workspace_origin
                    and db.execute("PRAGMA main.data_version").fetchone() == (version,)):
                return answer
    except WorkspacePinMismatch:
        return facts._hold("workspace_pin_mismatch")
    except facts._READ_ERRORS:
        pass
    return unavailable
