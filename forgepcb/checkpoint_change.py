"""Reference-only checkpoint evidence for two observed, fully disclosed inventories.

The controller, not the request, holds both grants, the externally retained
revision tokens, the protected set and the private checkpoint database. This
is a point-in-time check with a single trusted writer, not a filesystem lock.
"""
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import stat

from . import capture_change as capture, project


@dataclass(frozen=True)
class Pair:
    state: Path
    before: capture.Grant
    after: capture.Grant
    previous_id: str
    observation_id: str
    protected: tuple[str, ...]


def _valid(pair):
    if (type(pair) is not Pair or not isinstance(pair.state, Path) or not pair.state.is_absolute()
            or ".." in pair.state.parts or type(pair.protected) is not tuple
            or not all(type(x) is str and x for x in (pair.previous_id, pair.observation_id, *pair.protected))):
        return False
    for grant in (pair.before, pair.after):
        if (type(grant) is not capture.Grant or not capture._valid_anchor(grant.anchor)
                or not capture._valid_artifacts(grant.visible) or len(grant.visible) > 32):
            return False
    left, right = pair.before.anchor, pair.after.anchor
    return (left.root != right.root and left.revision != right.revision
            and (left.project_id, left.candidate_id) == (right.project_id, right.candidate_id)
            and all(not pair.state.is_relative_to(root) for root in (left.root, right.root))
            and pair.before.visible == pair.after.visible
            and len(set(pair.protected)) == len(pair.protected)
            and set(pair.protected) <= {item.logical_id for item in pair.before.visible})


def _identity(state):
    directory = capture._native_root(state.parent)
    info = state.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_ino
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("需要独立的本地检查点库")
    return directory, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _matches(pair, cuts, identity):
    """Do not infer adjacency from two matching file fingerprints."""
    try:
        if _identity(pair.state) != identity:
            return False
        with closing(project.open_state(pair.state)) as db:
            db.execute("BEGIN")
            keys = {item.key for item in pair.before.visible}
            left, right = pair.before.anchor, pair.after.anchor
            tail = db.execute("SELECT token FROM revisions ORDER BY id DESC LIMIT 2").fetchall()
            if tail != [(right.revision,), (left.revision,)]:
                return False
            checked = set()
            for anchor, cut in zip((left, right), cuts):
                record = project.revision(db, anchor.revision)
                if (record["revision"] != anchor.revision or record["fingerprint"] != anchor.fingerprint
                        or set(cut.hashes) != keys or record["files"] != cut.hashes):
                    return False
                project._verify_objects(db, cut.hashes, checked)
            return record["parent"] == left.revision and _identity(pair.state) == identity
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RecursionError):
        return False


def bind(host, previous, current):
    """Register a trusted local authority once, never a path from JSON."""
    from .project_host import ProjectHost

    if (type(previous) is not ProjectHost or previous is host or host._checkpoint_change is not None
            or not callable(current) or not host.cut or not previous.cut):
        raise ValueError("需要两个已观察的独立会话")
    cuts = previous.cut, host.cut
    pair = current()

    def attached():
        return (not host.closed and not previous.closed and host.cut is cuts[1] and previous.cut is cuts[0]
                and host.key == pair.observation_id and previous.key == pair.previous_id
                and host.root == cuts[1].files.entry.parent == pair.after.anchor.root
                and previous.root == cuts[0].files.entry.parent == pair.before.anchor.root
                and host.parent_root == previous.root)

    if not _valid(pair) or not attached():
        raise ValueError("需要两侧当前授权与对应的工程根")
    identity = _identity(pair.state)
    if not _matches(pair, cuts, identity):
        raise ValueError("当前观察与独立检查点不符")

    def live():
        try:
            grant = current()
            return (_valid(grant) and grant == pair and attached()
                    and host._checkpoint_change is read)
        except Exception:
            return False

    def retained():
        # Confirm both inventories and their database on both sides of
        # the final authority sample. Never keep a DB lock across callbacks.
        return (live() and all(c.current() for c in cuts) and _matches(pair, cuts, identity)
                and live() and all(c.current() for c in reversed(cuts)) and _matches(pair, cuts, identity)
                and attached() and host._checkpoint_change is read)

    def read():
        if not attached():
            return dict(status="STALE"), None
        changed = sorted(item.logical_id for item in pair.before.visible
                         if cuts[0].hashes[item.key] != cuts[1].hashes[item.key])
        return dict(status="REFERENCE_ONLY", scope="checkpoint_file_bytes",
                    changed=changed, protected_changes=sorted(set(pair.protected).intersection(changed)),
                    previous_observation_id=pair.previous_id, full_recheck=True,
                    authorizes_write=False, authorizes_dispatch=False, engineering_approval=False), retained

    host._checkpoint_change = read
