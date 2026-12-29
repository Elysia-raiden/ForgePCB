"""Reference-only checkpoint evidence for two observed, fully disclosed inventories.

The controller, not the request, holds both grants, the externally retained
revision tokens, the protected set and the private checkpoint database. This
is a point-in-time check with a single trusted writer, not a filesystem lock.
"""
from contextlib import closing
from hashlib import sha256
from dataclasses import dataclass
from pathlib import Path
import re
import sqlite3
import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .placement_binding import PlacementScope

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


def _registration(host, previous, current):
    """A grant may describe the opening observations, never their replacements."""
    from .project_host import ProjectHost

    if (type(previous) is not ProjectHost or previous is host or host.closed or previous.closed
            or host.cut is None or previous.cut is None or host.key is None or previous.key is None
            or host.root != host.cut.files.entry.parent or previous.root != previous.cut.files.entry.parent
            or host.parent_root != previous.root):
        raise ValueError("需要两个已观察的独立会话")
    cuts = previous.cut, host.cut
    keys = previous.key, host.key
    grant = current()
    if (previous.cut is not cuts[0] or host.cut is not cuts[1]
            or (previous.key, host.key) != keys):
        raise ValueError("登记期间观察已更换")
    return cuts, grant


def bind(host, previous, current):
    """Register a trusted local authority once, never a path from JSON."""
    if host._checkpoint_change is not None or not callable(current):
        raise ValueError("需要独立的当期检查点授权")
    cuts, pair = _registration(host, previous, current)
    if host._checkpoint_change is not None:
        raise ValueError("检查点已绑定")
    read = _reader(host, previous, cuts, pair, current, lambda: host._checkpoint_change is read)
    host._checkpoint_change = read


def _reader(host, previous, cuts, pair, current, registered):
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
            return _valid(grant) and grant == pair and attached() and registered()
        except Exception:
            return False

    def retained():
        # Confirm both inventories and their database on both sides of
        # the final authority sample. Never keep a DB lock across callbacks.
        return (live() and all(c.current() for c in cuts) and _matches(pair, cuts, identity)
                and live() and all(c.current() for c in reversed(cuts)) and _matches(pair, cuts, identity)
                and attached() and registered())

    def read():
        if not attached():
            return dict(status="STALE"), None
        changed = sorted(item.logical_id for item in pair.before.visible
                         if cuts[0].hashes[item.key] != cuts[1].hashes[item.key])
        return dict(status="REFERENCE_ONLY", scope="checkpoint_file_bytes",
                    changed=changed, protected_changes=sorted(set(pair.protected).intersection(changed)),
                    previous_observation_id=pair.previous_id, full_recheck=True,
                    authorizes_write=False, authorizes_dispatch=False, engineering_approval=False), retained

    return read


@dataclass(frozen=True)
class Translation:
    """One controller-issued operation; identity versions need not be file hashes."""

    operation_id: str
    checkpoints: Pair
    before: "PlacementScope"
    after: "PlacementScope"
    expected_delta_nm: tuple[int, int]


def _translation(scope):
    from .placement_binding import _valid_scope

    if (type(scope) is not Translation or not _valid(scope.checkpoints)
            or type(scope.operation_id) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", scope.operation_id)
            or type(scope.expected_delta_nm) is not tuple or len(scope.expected_delta_nm) != 2
            or any(type(n) is not int or abs(n) >= 2**53 for n in scope.expected_delta_nm)):
        return False
    pair = scope.checkpoints
    for placement, grant, key in ((scope.before, pair.before, pair.previous_id),
                                  (scope.after, pair.after, pair.observation_id)):
        if (not _valid_scope(placement) or placement.observation_id != key
                or placement.fingerprint != grant.anchor.fingerprint
                or placement.head.project_id != grant.anchor.project_id):
            return False
    return scope.before.document == scope.after.document and scope.before.target == scope.after.target


def _teardrops(cut, document):
    from . import native_poses, project_host
    root = cut.files.entry.parent
    key = cut.files.pcb.relative_to(root).as_posix()
    raw = project_host._bytes(root, key, cut.stamps[key])
    if sha256(raw).hexdigest() != cut.hashes[key]:
        raise ValueError("板文件不属于当前观察")
    saved = native_poses._read_saved(raw, document)
    return {k: r for k, r in saved.board.items() if r.kind == "TEARDROP"}


def _same_payload(a, b):
    # JSON booleans must not compare equal to numeric 0 or 1.
    if type(a) is bool or type(b) is bool:
        return a is b
    if isinstance(a, dict):
        return (isinstance(b, dict) and a.keys() == b.keys()
                and all(_same_payload(v, b[k]) for k, v in a.items()))
    if isinstance(a, list):
        return (isinstance(b, list) and len(a) == len(b)
                and all(_same_payload(x, y) for x, y in zip(a, b)))
    return a == b


def _teardrop_delta(cuts, document):
    old, new = (_teardrops(cut, document) for cut in cuts)
    issues = []
    count = 0
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        if a and b and _same_payload(a.body, b.body):
            continue
        if a is None or a.body is None:
            change = "tombstone_changed" if b is None or b.body is None else "added"
        else:
            change = "removed" if b is None or b.body is None else "changed"
        count += 1
        if len(issues) < 8:
            issues.append(dict(kind="TEARDROP", local_id=key if len(key)<=160 and key.isprintable() else None,
                               change=change,
                               before_line=a.line if a else None, after_line=b.line if b else None))
    return dict(count=count, omitted=count-len(issues), items=issues)


def bind_review(host, previous, before, after, current):
    """Bind one combined proof, not two cached views or two separate grants."""
    from . import placement_binding

    if host._checkpoint_review is not None or not callable(current):
        raise ValueError("需要独立的当期操作授权")
    cuts, scope = _registration(host, previous, current)
    if host._checkpoint_review is not None or not _translation(scope):
        raise ValueError("操作范围与观察不符")
    lost = False

    def live():
        nonlocal lost
        if not lost:
            try:
                grant = current()
                if _translation(grant) and grant == scope and host._checkpoint_review is review:
                    return True
            except Exception:
                pass
            lost = True
        return False

    def poses():
        return (scope.before, scope.after) if live() else None

    def review(document, local_id):
        if (document, local_id) != (scope.after.document, scope.after.target.component_key):
            return dict(status="UNVERIFIED"), None
        files, retained = read_files()
        if retained is None or not retained():
            return dict(status="STALE"), None
        delta = placement_binding.preview_change(previous, before, host, after, current=poses)
        if lost or delta["status"] == "STALE":
            return dict(status="STALE"), None
        if delta["status"] != "REFERENCE_ONLY":
            return dict(status=delta["status"]), retained

        actions = []
        if not live():
            return dict(status="STALE"), None
        try:
            changes = _teardrop_delta(cuts, document)
        except (OSError, ValueError, KeyError, TypeError, ArithmeticError, RecursionError):
            return dict(status="UNVERIFIED"), retained
        if changes["count"]:
            actions.append("review_teardrop_changes")
            files["teardrop_changes"] = changes
        if files["protected_changes"]:
            actions.append("review_protected_files")
        if (delta["delta_nm"] != scope.expected_delta_nm
                or set(delta["changed"]) - {"x_nm", "y_nm"}
                or (delta["before"]["pose"]["locked"] and delta["changed"])):
            actions.append("review_translation")
        if delta["before"]["gaps"] or delta["after"]["gaps"]:
            actions.append("complete_native_evidence")
        actions.append("full_recheck")
        return dict(files, scope="checkpoint_translation", document=document, local_id=local_id,
                    operation_id=scope.operation_id, placement=delta, required_actions=actions), retained

    read_files = _reader(host, previous, cuts, scope.checkpoints,
                         lambda: scope.checkpoints if live() else None,
                         lambda: host._checkpoint_review is review)
    host._checkpoint_review = review
