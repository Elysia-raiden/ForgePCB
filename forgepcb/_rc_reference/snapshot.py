"""Bind an immutable multi-board byte selection to an independently registered historical run.

Trusted in-process caller only. Does not attest the circuit, launch a solver,
or infer the source of the saved values. No live filesystem or wire inputs.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from ..native_board_selection import Chain, Pin, select_bytes
from .holder import CardHolder, SavedRun
from .reference_view import Selection


@dataclass(frozen=True, slots=True)
class SnapshotRegistration:
    """Issued together by the trusted historical catalog, never by the read caller.

    Keep all protected document hashes, not just the board and page IDs.
    The legacy revision formula is intentionally unchanged.
    """
    inventory: Pin
    run: SavedRun


def select_snapshot(holder, owner, *, requested, inventory, members, registration):
    if (type(holder) is not CardHolder or type(requested) is not Chain
            or type(inventory) is not Pin or type(members) is not dict
            or type(registration) is not SnapshotRegistration
            or type(registration.inventory) is not Pin or registration.inventory != inventory
            or type(registration.run) is not SavedRun or type(registration.run.selection) is not Selection):
        raise ValueError("invalid saved snapshot")
    run = registration.run
    frozen = members.copy()
    selected = select_bytes(requested=requested, independent=inventory, members=frozen)
    page = selected["active"]["page"]
    identity = dict(board=requested.board, schematic=requested.sch,
                    page=requested.page, pcb=requested.pcb)
    basis = dict(entry=selected["entry"]["sha256"], page=page["sha256"], identity=identity)
    encoded = json.dumps(basis, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    selection = run.selection
    if ((selection.revision, selection.board, selection.page, selection.source_sha256)
            != (sha256(encoded).hexdigest(), requested.board, requested.page, page["sha256"])):
        raise ValueError("saved snapshot registration mismatch")
    return holder.select_saved(owner, run, selection,
                               run.ac_sha256, run.step_sha256)
