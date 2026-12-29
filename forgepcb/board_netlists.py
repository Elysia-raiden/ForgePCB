"""Offline netlist comparison for a registered board, not a live host grant."""
from dataclasses import dataclass
from hashlib import sha256

from . import client_netlists, native_board_selection as boards, native_files, nets


@dataclass(frozen=True, slots=True)
class BoardPair:
    """Trusted catalog entry: the caller witnessed one export session and both roles.

    The projectId field alone cannot distinguish projects. No session identity
    is inferred from the files and no pin is attributed to a specific page.
    """
    inventory: boards.Pin
    session: str
    project_id: str
    schematic_sha256: str
    pcb_sha256: str


def compare_pair(registration, *, requested, members, session, originals, limit=5):
    """Compare the two exports as literals, not as evidence of saved-board parity."""
    if (type(registration) is not BoardPair or type(session) is not str
            or not native_files._label(session) or registration.session != session
            or not native_files._label(registration.project_id)
            or type(originals) is not tuple or len(originals) != 2
            or any(type(raw) is not bytes or not 0 < len(raw) <= native_files._FILE_LIMIT
                   for raw in originals)
            or type(limit) is not int or not 0 <= limit <= 32):
        raise ValueError("invalid board pair")
    expected = registration.schematic_sha256, registration.pcb_sha256
    if expected[0] == expected[1] or tuple(sha256(raw).hexdigest() for raw in originals) != expected:
        raise ValueError("board pair original mismatch")
    boards.select_bytes(requested=requested, independent=registration.inventory, members=members)
    left, right = (client_netlists._read(raw, registration.project_id) for raw in originals)
    if left[0] == right[0]:
        raise ValueError("indistinguishable export roles")
    return dict(status="REFERENCE_ONLY", scope="registered_board_export_literals",
                board=requested.board, schematic=requested.sch, pcb=requested.pcb,
                comparison=nets.check(left[1], right[1], limit),
                connectivity="UNVERIFIED", engineering_approval=False,
                authorizes_write=False, authorizes_release=False)
