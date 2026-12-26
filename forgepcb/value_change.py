"""Owner-only comparison of one declaration across adjacent saved checkpoints.

The owner attests the mapping of checkpoint tokens to identity heads, both
original pairs, their disclosure rights and the protected set in one sample.
This is a handoff on a single trusted controller, not a lease or a commit.
"""
from dataclasses import dataclass
from pathlib import Path

from . import checkpoint_change as checkpoints, client_netlists, client_values, native_files, project_host


@dataclass(frozen=True)
class Grant:
    checkpoints: checkpoints.Pair
    before: client_values.Target
    after: client_values.Target


def _valid(grant):
    if (type(grant) is not Grant or not checkpoints._valid(grant.checkpoints)
            or type(grant.before) is not client_values.Target or type(grant.after) is not client_values.Target):
        return False
    pair = grant.checkpoints
    left, right = grant.before, grant.after
    for target, files, key in ((left, pair.before, pair.previous_id), (right, pair.after, pair.observation_id)):
        if (target.scope.observation_id != key or target.scope.fingerprint != files.anchor.fingerprint
                or target.head.project_id != files.anchor.project_id):
            return False
    # Only compare a stable target. Equal IDs do not imply equal definitions.
    return (left.head == right.parent and left.scope.page == right.scope.page
            and left.scope.document == right.scope.document and left.uid == right.uid
            and left.persistent_id == right.persistent_id and left.page_local == right.page_local
            and left.board_local == right.board_local and left.device == right.device and left.symbol == right.symbol)


def _documents(cut, scope):
    root = cut.files.entry.parent
    entry = cut.files.entry.name
    documents = ((key, project_host._bytes(root, key, stamp)) for key, stamp in cut.stamps.items()
                 if Path(key).suffix.lower() in (".esch2", ".epcb2"))
    return client_netlists.matches_documents(scope, entry, project_host._bytes(root, entry, cut.stamps[entry]),
                                             documents)


def _delta(files, grant, before, after):
    # Do not hand off literal values, individual digests or private file paths.
    changes = {"lines": [], "origins": [], "declarations": []}
    for side in ("page", "board"):
        for kind in ("inline", "external", "definition", "export"):
            a = getattr(getattr(before, side), kind)
            b = getattr(getattr(after, side), kind)
            for key in ("line", "origin", "declaration"):
                if getattr(a, key) != getattr(b, key):
                    changes[key + "s"].append(f"{side}.{kind}")
    return dict(files, scope="checkpoint_value_declarations", observation_id=grant.checkpoints.observation_id,
                effective_value="UNVERIFIED", **changes)


def bind(host, previous, before, after, *, current, read_before, read_after):
    """Bind two histories to fresh callbacks without enabling a JSON operation.

    Use dedicated observations without standalone client-netlist registrations.
    current() supplies one Grant or None. Each provider returns the two ordered
    exports and complete page reply for its own cut. Never accept cached previews.
    A stale reader is permanently retired, without retiring a successor session.
    """
    if type(host) is not project_host.ProjectHost or not all(map(callable, (current, read_before, read_after))):
        raise ValueError("需要当前工程与两侧独立原件")
    cuts, grant = checkpoints._registration(host, previous, current)
    if not _valid(grant):
        raise ValueError("相邻声明的目标、观察或身份不符")
    targets = grant.before, grant.after
    rosters = client_values._roster(before, grant.before), client_values._roster(after, grant.after)
    sessions = previous, host
    retired = False
    reading = False

    def attached():
        return not retired and all(session._client_nets is None and session._client_board == target.scope.document
                                   for session, target in zip(sessions, targets))

    def permission():
        live = current()
        return grant.checkpoints if _valid(live) and live == grant else None

    check_files = checkpoints._reader(host, previous, cuts, grant.checkpoints, permission, attached)
    if not attached() or not all(_documents(cut, target.scope) for cut, target in zip(cuts, targets)):
        raise ValueError("页板文档与检查点不符")

    def stale():
        nonlocal retired
        retired = True
        return {"status": "STALE"}

    def review():
        nonlocal reading
        if retired or reading:
            return stale()
        reading = True
        try:
            files, retained = check_files()
            if retained is None or not retained():
                return stale()
            sides = []
            for cut, target, roster, read in zip(cuts, targets, rosters, (read_before, read_after)):
                try:
                    raw = read()
                except Exception:
                    # A provider failure must not leak the other side or the file delta.
                    return {"status": "UNVERIFIED"} if retained() else stale()
                if not retained():
                    return stale()
                try:
                    sides.append(client_values._capture(cut, target, raw, roster))
                except native_files._ERRORS + (IndexError,):
                    return {"status": "UNVERIFIED"} if retained() else stale()
            result = _delta(files, grant, *sides)
            return result if retained() else stale()
        finally:
            reading = False

    return review
