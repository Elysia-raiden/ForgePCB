"""Read-only, audience-scoped comparisons of two independently pinned native captures."""

from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat

from . import export_guard, project


@dataclass(frozen=True)
class Anchor:
    """Issued independently of this audit, not out of its candidate readback."""

    project_id: str
    candidate_id: str
    revision: str
    root: Path
    fingerprint: str


@dataclass(frozen=True)
class Artifact:
    """An approved public logical ID for an exact relative native inventory key."""

    logical_id: str
    key: str


@dataclass(frozen=True)
class Grant:
    """Current full native-root capture authority, with narrower disclosure rights."""

    anchor: Anchor
    visible: tuple[Artifact, ...]


@dataclass(frozen=True)
class Change:
    logical_id: str
    kind: str


@dataclass(frozen=True)
class Report:
    status: str
    changes: tuple[Change, ...]
    reason: str | None
    next_step: str
    scope: str = "authorized_native_file_bytes_only"
    authorizes_write: bool = False


def _valid_anchor(anchor):
    return (type(anchor) is Anchor
            and all(type(value) is str and value for value in
                    (anchor.project_id, anchor.candidate_id, anchor.revision))
            and isinstance(anchor.root, Path) and anchor.root.is_absolute()
            and bool(anchor.root.name) and ".." not in anchor.root.parts
            and type(anchor.fingerprint) is str
            and re.fullmatch("[0-9a-f]{64}", anchor.fingerprint) is not None)


def _valid_artifacts(visible):
    if type(visible) is not tuple or not visible:
        return False
    for item in visible:
        if (type(item) is not Artifact or type(item.logical_id) is not str
                or re.fullmatch("[A-Za-z][A-Za-z0-9_-]{0,47}", item.logical_id) is None
                or type(item.key) is not str or not item.key
                or any(c in item.key for c in "\\:\0")
                or any(part in ("", ".", "..") or part.rstrip(" .") != part
                       or PureWindowsPath(part).is_reserved() for part in item.key.split("/"))
                or PurePosixPath(item.key).suffix.lower() not in project.EXTENSIONS):
            return False
    return (len({item.logical_id for item in visible}) == len(visible)
            and len({item.key for item in visible}) == len(visible))


def _native_root(root):
    # Check enclosing directories as well as the final component before the
    # existing native reader. Like the guard, this is not an OS writer lock.
    for folder in (*reversed(root.parents), root):
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError
    return info.st_dev, info.st_ino


def _unknown(reason):
    return Report("UNKNOWN", (), reason,
                  "recapture_with_current_authorization" if reason != "collect_after"
                  else "collect_independently_pinned_after")


class CaptureChange:
    """An in-process, two-stage audit, not an issued permit or a new seal.

    The trusted local `authorize(anchors)` returns a tuple of exact Grants in
    request order, or None. It must decide from independently retained pins and
    current authority; it must not create grants from requested anchors. A
    report's two-grant answer is one authoritative view, not two unrelated
    permission checks. Whole-root read access is required by project.snapshot;
    only the exact logical keys disclosed at both capture and report are visible.

    Record before and after the save, or use two separately pinned retained
    roots. No file is created or restored. Full snapshots and digests are never
    returned. Two agreeing reads are not an editor lock or proof against ABA.
    This is for stable local custody, not isolation against hostile filesystem
    replacement; it does not prove parser/editor equivalence or export readiness.
    """

    def __init__(self, authorize):
        self._authorize = authorize
        self._before = None
        self._after = None
        self._before_anchor = None
        self._after_anchor = None
        self._capture_visible = []
        self._before_attempted = False
        self._after_attempted = False
        self._issue = None

    def _grants(self, *anchors):
        try:
            grants = self._authorize(anchors)
        except Exception:
            # Authorization backend messages can expose private names and paths.
            return None
        if (type(grants) is not tuple or len(grants) != len(anchors)
                or any(type(grant) is not Grant or not _valid_anchor(grant.anchor)
                       or grant.anchor != anchor or not _valid_artifacts(grant.visible)
                       for grant, anchor in zip(grants, anchors))):
            return None
        return grants

    def _sample(self, anchor):
        if not _valid_anchor(anchor):
            self._issue = "capture_binding_unverified"
            return None
        grants = self._grants(anchor)
        if grants is None:
            self._issue = "capture_authorization_unavailable"
            return None
        visible = set(grants[0].visible)
        # Retain only the authorized display scope, even when disk sampling
        # later fails. A report with no current overlap may not tell which
        # capture previously succeeded or failed.
        self._capture_visible.append(visible)

        def current():
            grants = self._grants(anchor)
            if grants is None:
                return False
            visible.intersection_update(grants[0].visible)
            return bool(visible)

        try:
            identity = _native_root(anchor.root)
            first = export_guard.capture(anchor.root, "静态采集")
            if not current():
                self._issue = "capture_authorization_unavailable"
                return None
            if _native_root(anchor.root) != identity:
                raise ValueError
            try:
                export_guard.validate_copy(anchor.root, first)
            except AttributeError as error:
                # The native validator calls doc.get on the decoded JSON
                # entry; a valid JSON scalar or array has no such method.
                # Do not treat unrelated reader/backend errors as bad input.
                if error.name != "get" or type(error.obj) not in (list, str, int, float, bool, type(None)):
                    raise
                raise ValueError from None
            if not current():
                self._issue = "capture_authorization_unavailable"
                return None
            if _native_root(anchor.root) != identity:
                raise ValueError
            second = export_guard.capture(anchor.root, "静态复取")
            if _native_root(anchor.root) != identity:
                raise ValueError
            export_guard.compare(first, second, "静态复取")
            if project.digest(first) != anchor.fingerprint:
                raise ValueError
            if not current():
                self._issue = "capture_authorization_unavailable"
                return None
        except (OSError, ValueError, RecursionError):
            self._issue = "capture_unverified"
            return None
        # Keep only the initially and repeatedly permitted rows; retain no
        # out-of-scope path, value, or row count in the comparison state.
        return anchor, {item: first.get(item.key) for item in visible}

    def capture_before(self, anchor: Anchor):
        if self._before_attempted:
            raise ValueError("before capture already attempted")
        self._before_attempted = True
        if _valid_anchor(anchor):
            self._before_anchor = anchor
        self._before = self._sample(anchor)

    def capture_after(self, anchor: Anchor):
        if not self._before_attempted or self._after_attempted:
            raise ValueError("after capture cannot be taken now")
        self._after_attempted = True
        if _valid_anchor(anchor):
            self._after_anchor = anchor
        if self._before is None:
            return
        before = self._before[0]
        if (not _valid_anchor(anchor)
                or (before.project_id, before.candidate_id) != (anchor.project_id, anchor.candidate_id)
                or (before.revision == anchor.revision and before.fingerprint != anchor.fingerprint)):
            self._issue = "capture_binding_unverified"
            return
        self._after = self._sample(anchor)

    def report(self) -> Report:
        # Authorize the requested roles, not just successful reads. A stored
        # error and a successful comparison must be equally inaccessible
        # after the same withdrawal. Reporting never reopens either root.
        if self._before_anchor is None:
            return _unknown("capture_binding_unverified")  # no valid earlier anchor to authorize
        anchors = (self._before_anchor,)
        if self._after_attempted:
            if self._after_anchor is None:
                return _unknown("capture_authorization_unavailable")
            anchors += (self._after_anchor,)
        grants = self._grants(*anchors)
        if grants is None:
            return _unknown("capture_authorization_unavailable")
        visible = set(grants[0].visible)
        for grant in grants[1:]:
            visible.intersection_update(grant.visible)
        for captured in self._capture_visible:
            visible.intersection_update(captured)
        if not visible:
            return _unknown("capture_authorization_unavailable")

        if self._issue is not None:
            return _unknown(self._issue)
        if self._before is None:
            return _unknown("capture_binding_unverified")
        if self._after is None:
            return _unknown("capture_unverified" if self._after_attempted else "collect_after")
        _, old = self._before
        _, new = self._after
        visible.intersection_update(old, new)
        if not visible:
            return _unknown("capture_authorization_unavailable")

        if not any(old[item] is not None or new[item] is not None for item in visible):
            return _unknown("no_observed_artifacts")
        changes = sorted((item for item in visible if old[item] != new[item]),
                         key=lambda item: item.logical_id)
        if not changes:
            return Report("UNCHANGED", (), None, "retain_for_scoped_review")
        details = tuple(Change(item.logical_id, "ADDED" if old[item] is None else
                               "REMOVED" if new[item] is None else "BYTES_CHANGED")
                        for item in changes)
        only_config = all(PurePosixPath(item.key).suffix.lower() == ".ecfg" for item in changes)
        return Report("CONFIG_ONLY" if only_config else "CHANGED", details, None,
                      "review_changes_before_next_export")
