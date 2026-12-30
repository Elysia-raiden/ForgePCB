"""Exact disk intake for a controlled exclusive offline assembly recovery copy.

This path-based reader does not confine a hostile concurrent namespace writer.
The caller must own the local copy and exclude writers for the entire read.
It never issues a pin, mutates the copy, or changes the historical session/path.
"""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import stat
import unicodedata

from . import assembly_cut as cut, assembly_window_contract as window

_JOURNAL = "retained-journal.json"
_COMPANIONS = frozenset(("retained-contract.json", "source-capture.log"))
_LIMIT = cut.MAX_SAVED_BYTES
_TAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


@dataclass(frozen=True, slots=True)
class _Recovery:
    """In-process captured bytes and a metadata-only stability witness."""
    root: Path
    tree: dict
    snapshot: tuple
    files: dict[str, bytes]
    artifacts: dict[str, bytes]
    journal: bytes
    companions: dict[str, bytes]


@dataclass(frozen=True, slots=True)
class _RecoveryPlan:
    root: Path
    tree: dict
    snapshot: tuple
    declared: dict
    member_names: tuple[str, ...]
    artifact_names: dict[str, str]
    companion_names: tuple[str, ...]


class DiskSourceError(window.WindowMismatch):
    """The disk copy cannot supply the held archive with exact names and bytes."""


def _require(ok, reason):
    if not ok:
        raise DiskSourceError(reason)


def _key(name):
    return unicodedata.normalize("NFC", name).casefold()


def _parts(name):
    _require(type(name) is str and 0 < len(name) <= 600 and name.isprintable()
             and not any(c in name for c in ("\\", ":", "\0")), "invalid recovery path")
    p = PurePosixPath(name)
    _require(not p.is_absolute() and p.as_posix() == name and len(p.parts) <= 32
             and p.parts and all(c not in (".", "..") and not c.endswith((".", " ")) for c in p.parts),
             "invalid recovery path")
    return p.parts


def _identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_size, value.st_mtime_ns, getattr(value, "st_file_attributes", 0),
            getattr(value, "st_reparse_tag", 0))


def _shape(value):
    return (*_identity(value), value.st_ctime_ns)


def _plain(info, is_dir, label):
    # The existing native preflight uses the same lstat/reparse + handle-identity
    # boundary. Its private _read is intentionally not called: it reads without
    # a limit and has no full, role-keyed inventory contract.
    _require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & _TAG
             and not getattr(info, "st_reparse_tag", 0), "link or reparse point: " + label)
    kind = stat.S_ISDIR if is_dir else stat.S_ISREG
    _require(kind(info.st_mode), "unexpected recovery object type: " + label)
    if not is_dir:
        _require(info.st_nlink == 1, "hard-linked or unidentifiable file: " + label)


def _anchor(root):
    _require(root.is_absolute() and len(root.parts) > 1 and ".." not in root.parts
             and not root.drive.startswith(("\\\\", "//")), "local absolute recovery directory required")
    if os.name == "nt":
        from ctypes import windll
        _require(windll.kernel32.GetDriveTypeW(root.anchor) == 3, "local fixed recovery drive required")
    parent = Path(root.anchor)
    _plain(parent.lstat(), True, "recovery anchor")
    for name in root.parts[1:]:
        # Case-insensitive Path equality is insufficient on Windows. Each
        # path component is selected by an actual enumerated spelling.
        with os.scandir(parent) as entries:
            hit = next((e for e in entries if e.name == name), None)
            _require(hit is not None, "recovery root spelling mismatch")
            info = (parent / hit.name).lstat()
        _plain(info, True, "recovery ancestor")
        parent = parent / name
    return parent


def _expect_tree(declared):
    tree = {(): {}}
    for rel in declared:
        parts = _parts(rel)
        for i, name in enumerate(parts):
            base, child_dir = parts[:i], i < len(parts) - 1
            entries = tree.setdefault(base, {})
            alternate = next((k for k in entries if _key(k) == _key(name)), None)
            _require(alternate is None or alternate == name and entries[name] == child_dir,
                     "conflicting held recovery paths")
            entries[name] = child_dir
    return tree


def _inventory(root, tree):
    files, dirs = {}, {}
    for base in sorted(tree, key=lambda p: (len(p), p)):
        folder = root.joinpath(*base)
        rel = "/".join(base) or "."
        current = folder.lstat()
        _plain(current, True, rel)
        if base:
            _require(dirs[rel] == _shape(current), "recovery directory changed while enumerating: " + rel)
        else:
            dirs[rel] = _shape(current)
        want = tree[base]
        actual = set()
        with os.scandir(folder) as entries:
            for e in entries:
                # Unknown directories are never descended and unknown files
                # are never opened. Report only the enumerated relative name.
                name = e.name
                here = "/".join((*base, name))
                _require(name in want, "unexpected recovery entry spelling or extra entry: " + here)
                # On Windows DirEntry's cached stat can leave inode/link count
                # at zero. An explicit lstat supplies the identity we compare
                # to the eventual open handle.
                info = (folder / name).lstat()
                _plain(info, want[name], here)
                _require(name not in actual, "repeated disk recovery entry: " + here)
                actual.add(name)
                (dirs if want[name] else files)[here] = _shape(info)
        missing = sorted(set(want) - actual)
        _require(not missing, "missing recovery entries beneath " + rel + ": " + ", ".join(missing))
        _require(_shape(folder.lstat()) == dirs[rel], "recovery directory changed while enumerating: " + rel)
    return files, dirs


def _member_path(root, name, record, cap, expected_size):
    path = root.joinpath(*_parts(name))
    stamp = path.lstat()
    _plain(stamp, False, name)
    _require(_shape(stamp) == record, "recovery file changed before open: " + name)
    _require(0 < stamp.st_size <= cap and (expected_size is None or stamp.st_size == expected_size),
             "recovery size or byte limit mismatch: " + name)
    return path, stamp


def _read_open_member(source, root, name, record, cap, expected_sha, expected_size):
    """Consume one ordinary member from its already-open read handle."""
    path, stamp = _member_path(root, name, record, cap, expected_size)
    opened = os.fstat(source.fileno())
    _plain(opened, False, name)
    # Windows stat and fstat may describe ctime differently even for one inode.
    _require(_identity(opened) == _identity(stamp) and _shape(path.lstat()) == record and source.tell() == 0,
             "recovery entry changed during open: " + name)
    raw = source.read(stamp.st_size + 1)
    _require(_shape(os.fstat(source.fileno())) == _shape(opened) and _shape(path.lstat()) == record,
             "recovery entry changed during read: " + name)
    _require(len(raw) == stamp.st_size and sha256(raw).hexdigest() == expected_sha, "recovery digest mismatch: " + name)
    return raw


def _read_one(root, name, record, cap, expected_sha, expected_size):
    path, _ = _member_path(root, name, record, cap, expected_size)
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as source:
        return _read_open_member(source, root, name, record, cap, expected_sha, expected_size)


def _recheck(captured):
    """Check directory/file identities again without reopening any file stream."""
    try:
        seen = _inventory(_anchor(captured.root), captured.tree)
        _require(seen == captured.snapshot, "recovery inventory changed during reading")
    except OSError:
        raise DiskSourceError("cannot open the controlled recovery copy") from None


def _plan_recovery(root, *, held, artifact_files, companions, controlled_offline):
    """Check the expected layout and directory identities before reading content."""
    _require(controlled_offline is True, "controlled exclusive offline recovery copy required")
    _require(type(held) is window.HeldAssemblyWindow and type(artifact_files) is tuple
             and type(held.page_order) is tuple and 0 < len(held.page_order) <= window.PAGE_LIMIT,
             "independently held recovery layout required")
    pages = held.page_order
    _require(all(type(p) is str for p in pages), "invalid held recovery pages")
    roles = (*window.ARTIFACTS, *("PAGE:"+p for p in pages), *("PAGE_SCH:"+p for p in pages))
    try:
        members = cut._stamps(held.saved_members)
        expected = cut._stamps(held.artifact_roles, roles=roles)
        outside = cut._stamps(companions, maximum=window.JOURNAL_LIMIT) if companions else {}
    except cut.CutMismatch as exc:
        raise DiskSourceError(str(exc)) from None
    _require(type(companions) is tuple and outside.keys() <= _COMPANIONS and cut._hex64(held.journal_sha256),
             "unsupported recovery companions or journal pin")
    _require(sum(s.size for s in members.values()) <= _LIMIT and sum(s.size for s in expected.values()) <= _LIMIT,
             "recovery archive exceeds aggregate byte budget")
    names = {}
    for x in artifact_files:
        _require(type(x) is tuple and len(x) == 2 and type(x[0]) is str and x[0] not in names,
                 "invalid or repeated recovery artifact role path")
        _parts(x[1]); names[x[0]] = x[1]
    _require(names.keys() == expected.keys() and len(set(names.values())) == len(names),
             "artifact path mapping is not a complete one-to-one held role set")
    declared = {_JOURNAL: (window.JOURNAL_LIMIT, held.journal_sha256, None)}
    for label, stamps in (("saved/",members), ("artifacts/",expected), ("",outside)):
        for key,s in stamps.items():
            p = label + (names[key] if label == "artifacts/" else key)
            _require(p not in declared, "repeated recovery path")
            quota = window.JOURNAL_LIMIT if not label else (
                window.workbooks.LIMITS["archive_bytes"] if label == "artifacts/" and key in ("BOM","PNP") else cut.MAX_MEMBER_BYTES)
            declared[p] = (quota, s.sha256, s.size)
    tree = _expect_tree(declared)
    try:
        root = _anchor(Path(root))
        snapshot = _inventory(root, tree)
    except OSError:
        raise DiskSourceError("cannot open the controlled recovery copy") from None
    return _RecoveryPlan(root, tree, snapshot, declared, tuple(members), names, tuple(outside))


def _read_recovery(plan, *, sources=None):
    """Capture once, optionally from handles the trusted launcher already holds."""
    try:
        if sources is None:
            files = {k:_read_one(plan.root,k,plan.snapshot[0][k],*limits) for k,limits in plan.declared.items()}
        else:
            _require(sources.keys()==plan.declared.keys(), "held recovery handles do not cover the plan")
            files = {k:_read_open_member(sources[k],plan.root,k,plan.snapshot[0][k],*limits)
                     for k,limits in plan.declared.items()}
    except OSError:
        raise DiskSourceError("cannot open the controlled recovery copy") from None
    captured = _Recovery(plan.root, plan.tree, plan.snapshot,
        files={k:files["saved/"+k] for k in plan.member_names},
        artifacts={k:files["artifacts/"+v] for k,v in plan.artifact_names.items()},
        journal=files[_JOURNAL], companions={k:files[k] for k in plan.companion_names})
    _recheck(captured)
    return captured


def _hold_recovery(root, *, held, artifact_files, companions, controlled_offline):
    return _read_recovery(_plan_recovery(root, held=held, artifact_files=artifact_files,
                                        companions=companions, controlled_offline=controlled_offline))


def review_offline_recovery(root, *, held, registration, artifact_files, companions=(), controlled_offline=False):
    """Read one independently registered capsule, then invoke the window contract.

    The caller supplies the trusted window, expected role-to-relative-name
    mapping beneath artifacts/, and any explicitly stamped metadata companions
    at the root. saved/ always holds the complete held saved-member set.
    retained-journal.json is checked against held.journal_sha256. This function
    does not build authority from the copies of the manifest or capture log.
    """
    captured = _hold_recovery(root, held=held, artifact_files=artifact_files, companions=companions,
                             controlled_offline=controlled_offline)
    return window.review_single_window(held, registration, files=captured.files,
                                         artifacts=captured.artifacts, journal=captured.journal)
