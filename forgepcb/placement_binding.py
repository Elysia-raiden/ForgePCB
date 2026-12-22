"""Read-only comparison of one saved placement with an independently pinned capture."""

from dataclasses import asdict, dataclass

from . import native_files as nf
from .constraints import scaled_integer
from .event_inputs import NativeReadback
from .events import impact
from .identity_history import Head
from .pose_delta import InstanceLink
from .project_host import ProjectHost, _inventory
from .transaction_inputs import IncompleteNativeInput


@dataclass(frozen=True)
class PlacementScope:
    """Trusted caller owns this association. Never infer it from either input."""

    observation_id: str
    fingerprint: str
    document: str
    head: Head
    physical_sha256: str
    target: InstanceLink
    locked: bool
    frame: str


def _current(provider):
    try:
        scope = provider()
    except Exception:
        return None
    return _valid_scope(scope)


def _valid_scope(scope):
    if (type(scope) is not PlacementScope or type(scope.target) is not InstanceLink
            or type(scope.locked) is not bool or type(scope.head) is not Head
            or type(scope.head.generation) is not int or type(scope.target.instance) is not tuple
            or scope.frame != "native-top-xy-mil"):
        return None
    target = scope.target
    fields = (scope.observation_id, scope.fingerprint, scope.document, scope.physical_sha256,
              scope.head.project_id, scope.head.version, scope.head.digest, scope.frame,
              target.object_id, target.native_id, target.component_key, *target.instance)
    if all(type(value) is str and value for value in fields):
        return scope


def _pair(data, scope, row):
    target = scope.target
    snapshot = data.snapshot()
    binding, = [item for item in data.history.bindings(scope.head)
                if item["native_id"] == target.native_id]
    if (binding["persistent_id"] != target.object_id or tuple(binding["instance"]) != target.instance
            or row["uid"] != target.native_id or row["local_id"] != target.component_key
            or row["document"] != scope.document):
        raise ValueError("unverified saved instance")
    component, = [item for item in data.observation()["snapshot"]["components"]
                  if item["native_id"] == target.native_id and tuple(item["instance"]) == target.instance]
    placed, = [item for item in data.physical.placements if item.component_id == target.object_id]
    pose, raw = placed.pose, row["placement"]
    if (component["ref"] != row["designator"] or pose.face != "front"
            or raw["side"] != "TOP" or raw["layer_id"] != 1
            or pose.angle_mdeg not in (0, 180000) or raw["angle_mdeg"] not in (0, 180000)):
        raise ValueError("unsupported placement basis")
    expected = dict(x_nm=pose.x_nm, y_nm=pose.y_nm, angle_mdeg=pose.angle_mdeg, locked=scope.locked)
    saved = dict(x_nm=scaled_integer(raw["x_mil"], "mil"), y_nm=scaled_integer(raw["y_mil"], "mil"),
                 angle_mdeg=raw["angle_mdeg"], locked=raw["locked"])
    differences = tuple(key for key in expected if saved[key] != expected[key])
    return dict(status="MISMATCH" if differences else "MATCH", engineering_approval=False,
                scope="single_saved_placement_only", object_id="placement/" + target.object_id,
                observation_id=scope.observation_id, line=row["line"], differences=differences,
                expected=expected, saved=saved, complete_snapshot=snapshot.complete)


def compare(host, data, *, current):
    """Compare locally, never commit. The caller owns a read-only scope provider.

    Bracket the last disk read with revocation checks; do not mistake this for
    an atomic snapshot across the external owner and the filesystem.
    """
    def authorized():
        return (_current(current) == scope and not host.closed
                and host.key == scope.observation_id and host.cut is cut)

    scope = _current(current)
    if scope is None or type(host) is not ProjectHost or type(data) is not NativeReadback:
        return dict(status="UNVERIFIED")
    try:
        cut = host.cut
        if (host.closed or cut is None or host.key != scope.observation_id
                or cut.fingerprint != scope.fingerprint or data.expected != scope.head
                or type(data.expected.generation) is not int
                or data.expected_physical_sha256 != scope.physical_sha256):
            return dict(status="STALE")
        row = host.request(dict(op="saved-placement", observation_id=scope.observation_id,
                                document=scope.document, local_id=scope.target.component_key))
        if (row["status"] == "STALE" or row.get("fingerprint") != scope.fingerprint
                or row.get("observation_id") != scope.observation_id):
            return dict(status="STALE")
        if row["status"] != "REFERENCE_ONLY":
            return dict(status="UNVERIFIED")
        result = _pair(data, scope, row)
        if not authorized() or not cut.current() or not authorized():
            return dict(status="STALE")
        return result
    except nf._ERRORS:
        return dict(status="UNVERIFIED")


def preview_change(previous_host, before, current_host, after, *, current):
    """Show one adjacent pose change, without manufacturing a commit or a receipt.

    The trusted owner supplies both grants together, in order, with the same
    coordinate datum. This narrow path rejects rekeys. Incomplete captures
    still require a full recheck; the delta is never a dispatch instruction.
    """
    def grants():
        try:
            pair = current()
        except Exception:
            return None
        if type(pair) is tuple and len(pair) == 2 and all(map(_valid_scope, pair)):
            return pair
        return None

    def location(row, snapshot):
        # Report coverage by kind, not unrelated component or net identities.
        gaps = () if snapshot.complete else IncompleteNativeInput(snapshot).native_gaps
        return dict(observation_id=row["observation_id"], line=row["line"], pose=row["saved"],
                    gaps={g["kind"]: g["count"] for g in gaps})

    pair = grants()
    if (not pair or type(before) is not NativeReadback or type(after) is not NativeReadback
            or type(previous_host) is not ProjectHost or type(current_host) is not ProjectHost
            or previous_host is current_host):
        return dict(status="UNVERIFIED")
    left, right = pair
    hosts = (previous_host, current_host)
    cuts = tuple(host.cut for host in hosts)

    def same_sessions():
        return all(cut is not None and host.cut is cut and not host.closed and host.key == scope.observation_id
                   for host, cut, scope in zip(hosts, cuts, pair))

    def retained():
        return grants() == pair and same_sessions()

    try:
        if (left.target != right.target or left.document != right.document
                or left.observation_id == right.observation_id
                or after.observation()["parent"] != asdict(before.expected)
                or after.physical.parent_sha256 != before.expected_physical_sha256):
            return dict(status="UNVERIFIED")
        rows = []
        for host, data, scope in zip(hosts, (before, after), pair):
            result = compare(host, data, current=lambda scope=scope: scope if retained() else None)
            if result["status"] != "MATCH":
                return dict(status=result["status"])
            rows.append(result)
        old, new = before.snapshot(), after.snapshot()
        change = impact(old, new)
        a, b = (row["saved"] for row in rows)
        reply = dict(status="REFERENCE_ONLY", object_id=rows[0]["object_id"],
                     before=location(rows[0], old), after=location(rows[1], new),
                     changed=tuple(key for key in a if a[key] != b[key]),
                     delta_nm=(b["x_nm"] - a["x_nm"], b["y_nm"] - a["y_nm"]),
                     full_recheck=change.full_recheck, authorizes_dispatch=False,
                     engineering_approval=False)
        # A quick inventory can reject a changed set but cannot witness file
        # contents or the session. Bracket the successor with full predecessor
        # reads, then confirm both live observation identities after disk I/O.
        # This serial handoff is not an atomic filesystem snapshot.
        if not retained():
            return dict(status="STALE")
        try:
            if any(_inventory(host.root)[1] != cut.stamps for host, cut in zip(hosts, cuts)):
                return dict(status="STALE")
        except (OSError, ValueError):
            return dict(status="STALE")
        if not (cuts[0].current() and cuts[1].current() and cuts[0].current() and retained()):
            return dict(status="STALE")
        # The last owner sample above is the observation point. Both byte
        # witnesses must span it. Check live session identities locally after
        # these reads; calling the provider again would move that point.
        if not cuts[1].current() or not cuts[0].current() or not same_sessions():
            return dict(status="STALE")
        return reply
    except nf._ERRORS:
        return dict(status="UNVERIFIED")
