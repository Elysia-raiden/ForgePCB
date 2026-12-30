"""Owner-side reader for a retained board census. Never derives a live cut."""
from dataclasses import dataclass
import json

from .board_netlists import BoardPair
from .page_roles import review_board
from .session_core import Cut, ReadRequest, Reply


@dataclass(frozen=True, slots=True)
class BoardObservation:
    """Independently installed by the owner, never reconstructed from a wire request."""
    cut: Cut
    pair: BoardPair
    page_hashes: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class BoardOriginals:
    """All bytes must come from one owner capture, including the saved inventory."""
    session: str
    members: dict
    exports: tuple[bytes, bytes]
    pages: dict


def retained_reader(link, observation, capture):
    """Build OwnerPort.read_current only. SessionCore owns permission and final delivery."""
    if (type(link) is not object or type(observation) is not BoardObservation or not callable(capture)
            or type(observation.cut) is not Cut or not observation.cut.valid()
            or type(observation.pair) is not BoardPair or type(observation.page_hashes) is not tuple):
        raise ValueError("invalid board observation")
    cut, pair = observation.cut, observation.pair
    requested = pair.inventory.request
    if ((cut.session, cut.project, cut.page, cut.target)
            != (pair.session, pair.project_id, requested.page, requested.pcb)):
        raise ValueError("wrong board observation scope")
    hashes = dict(observation.page_hashes)
    if len(hashes) != len(observation.page_hashes):
        raise ValueError("duplicate page registration")

    def read_current(owner_link, request):
        if owner_link is not link or type(request) is not ReadRequest or request.cut != cut:
            return None
        captured = capture(owner_link, request)
        if type(captured) is not BoardOriginals or captured.session != cut.session:
            return None
        report = review_board(pair, requested, captured.members, captured.session,
                              captured.exports, captured.pages, hashes)
        census = report["board_census"]
        # Never expose the raw project or unbounded location lists through SessionCore.
        summary = dict(status="REFERENCE_ONLY", scope="retained_board_census",
                       board=requested.board, pcb=requested.pcb,
                       pages=len(census["pages"]), covered=census["covered"],
                       rows=sum(v["rows"] for v in census["pages"].values()),
                       transferred=sum(v["transferred"] for v in census["pages"].values()),
                       excluded=sum(map(len, census["excluded"].values())),
                       repeated_uids=len(census["repeated"]), attribution=census["attribution"],
                       connectivity=report["connectivity"], engineering_approval=False,
                       authorizes_write=False, authorizes_release=False)
        return Reply(request, cut, json.dumps(summary, separators=(",", ":")).encode("utf-8"))

    return read_current
