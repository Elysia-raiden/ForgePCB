"""Host-bound view of an already registered adjacent native readback event."""
from collections import Counter
from dataclasses import dataclass
import re
from threading import RLock

from . import checkpoint_change as saved, native_files as nf, native_poses
from .constraints import scaled_integer
from .event_inputs import NativeReadback
from .events import EventLog
from .native_endpoint_pose_dependency_recheck import (
    _endpoint_roots, _references, review_placed_endpoint_recheck,
)


@dataclass(frozen=True)
class Scope:
    """Independent owner's binding of two retained saved cuts to two capture seals.

    The file identities name each retained native cut, not just its project title.
    Physical seals and the log checkpoint are supplied by the same trusted owner
    from independently retained originals. They cannot be filled in by stdio.
    """

    checkpoints: saved.Pair
    root_entities: tuple
    file_identities: tuple[nf.NativeFileIdentity, nf.NativeFileIdentity]
    physical_sha256: tuple[str, str]
    log_checkpoint: str
    event_id: str
    mode: str
    target_persistent_id: str


@dataclass(frozen=True)
class Capture:
    scope: Scope
    log: EventLog
    before: NativeReadback
    after: NativeReadback
    rules: tuple
    exceptions: tuple = ()
    receipts: tuple = ()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _linked(sample):
    if (type(sample) is not Capture or type(sample.scope) is not Scope
            or type(sample.log) is not EventLog or type(sample.before) is not NativeReadback
            or type(sample.after) is not NativeReadback
            or any(type(items) is not tuple for items in (sample.rules, sample.exceptions, sample.receipts))):
        return False
    scope = sample.scope
    if (not saved._valid(scope.checkpoints)
            or not nf._label(scope.mode) or not nf._label(scope.target_persistent_id)
            or type(scope.root_entities) is not tuple or len(scope.root_entities) != 2
            or scope.root_entities[0] == scope.root_entities[1]
            or type(scope.file_identities) is not tuple or len(scope.file_identities) != 2
            or any(type(identity) is not nf.NativeFileIdentity for identity in scope.file_identities)
            or type(scope.physical_sha256) is not tuple or len(scope.physical_sha256) != 2
            or not all(map(_sha, (*scope.physical_sha256, scope.log_checkpoint, scope.event_id)))):
        return False
    pair = scope.checkpoints
    for grant, identity, physical, data in zip((pair.before, pair.after), scope.file_identities,
                                                scope.physical_sha256, (sample.before, sample.after), strict=True):
        if (grant.anchor.project_id != identity.project_id or identity.project_id != data.expected.project_id
                or identity.revision != data.expected.version or physical != data.expected_physical_sha256):
            return False
    log = sample.log
    last = log.events[-1] if log.events else None
    return (last is not None and last.event_id == scope.event_id
            and last.after.snapshot_kind == "native" and log.head("native") == last.after
            and log.checkpoint == scope.log_checkpoint)


def _saved_placements_match(cut, identity, data, target):
    """Corroborate retained physical data against the actual, already pinned PCB.

    The history, not a designator or a board-local row key, resolves each stable
    component to its native UID. The board pose reader rejects duplicate UIDs
    and unsupported frames. Compare exact common fields; no pad or lock promise
    follows from the component position in a PhysicalReadback.
    """
    board, = (f for f in identity.files if f.role == "PCB")
    board_key = cut.files.pcb.relative_to(cut.files.entry.parent).as_posix()
    if board.relative_path != board_key:
        return False
    from .project_host import _bytes

    raw = _bytes(cut.files.entry.parent, board_key, cut.stamps[board_key])
    saved_board = native_poses._read_saved(raw, board.document_id)
    records = saved_board.project(poses=True)
    native_poses._layers(records)
    by_uid = {uid: (ref, key, body)
              for ref, (uid, key, body) in native_poses._saved_components(records).items()}
    bindings = data.history.bindings(data.expected)
    stable = {row["persistent_id"]: row for row in bindings}
    uid_counts = Counter(row["native_id"] for row in bindings)
    components = {(tuple(row["instance"]), row["native_id"]): row
                  for row in data.observation()["snapshot"]["components"]}
    placements = data.physical.placements
    if not any(row.component_id == target for row in placements):
        return False
    for row in placements:
        binding = stable[row.component_id]
        uid = binding["native_id"]
        if uid_counts[uid] != 1 or uid not in by_uid:
            return False
        ref, key, body = by_uid[uid]
        if (key in saved_board.component_deletions
                or components[tuple(binding["instance"]), uid]["ref"] != ref):
            return False
        x, y, angle, layer, _ = native_poses._pose(body, "layerId", "angle")
        saved_pose = (scaled_integer(str(x), "mil"), scaled_integer(str(y), "mil"),
                      angle, {1: "front", 2: "back"}[layer])
        wanted = row.pose
        if saved_pose != (wanted.x_nm, wanted.y_nm, wanted.angle_mdeg, wanted.face):
            return False
    return True


def _view(result, before):
    # Stage-full is independent of the plan. Relate only gaps in the scopes
    # already proved to depend on this target; the owner did not grant other rows.
    plan, full = result["committed"], result["stage_full"]
    changes = result["dependency_changes"]
    # A removed scope has no later activation to carry a dependency row.
    # Disclose it only if its old inputs explicitly used this target's endpoint.
    withdrawn = []
    if result["pose_changed"] and not plan["full_recheck"] and plan["withdrawn"]:
        roots = _endpoint_roots(before, before.snapshot(), result["target_persistent_id"])
        for row in plan["withdrawn"]:
            refs = _references(row, roots)
            if refs and row["input_hash"] is not None:
                withdrawn.append(dict(check_id=row["check_id"], scope=row["scope"],
                                      object_id=row["object_id"], fragment_id=row["fragment_id"],
                                      before_endpoints=refs, before_input_hash=row["input_hash"]))
    if plan["full_recheck"]:
        reason = "incomplete_dependency_evidence"
    elif result["pose_changed"] is None:
        reason = "target_pose_unverified"
    elif result["pose_changed"] and not (changes or withdrawn):
        reason = "target_dependency_unverified"
    else:
        reason = None
    gaps = {(item["check_id"], item["scope"]): item for item in full["gaps"]}
    rows = []
    for change in changes:
        gap = gaps.get((change["check_id"], change["scope"]))
        rows.append(dict(change, evidence_gap=gap["reason"] if gap is not None else None))
    return dict(status="REFERENCE_ONLY", scope="native_endpoint_pose_recheck",
                target_persistent_id=result["target_persistent_id"],
                pose_changed=result["pose_changed"], full_recheck=reason is not None,
                full_recheck_reason=reason, needs_recheck=rows, withdrawn_scopes=withdrawn,
                check_execution="NOT_PERFORMED_BY_QUERY", authorizes_write=False,
                authorizes_dispatch=False, engineering_approval=False)


class _DeliveryLease:
    """One serial host; the owner may withdraw from another thread."""

    def __init__(self, read, validate):
        self._read = read
        self._validate = validate
        self._delivery = RLock()
        self.retired = False

    def retire(self):
        with self._delivery:
            self.retired = True

    def __call__(self, target):
        return self._read(target)

    def admit(self, delivery):
        # Never invoke an external owner callback while holding the lock:
        # it may itself wait for a withdrawing worker.
        if not self._validate():
            return False
        delivery.enter_context(self._delivery)
        return not self.retired


def bind(host, previous, current):
    """Install one owner-only lease. After loss, observe and authorize anew."""
    if host._endpoint_pose_recheck is not None or not callable(current):
        raise ValueError("需要新的观察和独立读取授权")
    cuts, held = saved._registration(host, previous, current)
    if not _linked(held):
        raise ValueError("需要独立保存及原生读回原件")
    scope = held.scope
    pair = scope.checkpoints
    roots = (pair.before.anchor.root, pair.after.anchor.root)
    identity = saved._identity(pair.state)

    def attached():
        return (not host.closed and not previous.closed and previous.cut is cuts[0] and host.cut is cuts[1]
                and (previous.key, host.key) == (pair.previous_id, pair.observation_id)
                and (previous.root, host.root) == roots and host.parent_root == roots[0]
                and all(c.files.entry.parent == r for c, r in zip(cuts, roots, strict=True))
                and tuple(nf._ident(root.lstat()) for root in roots) == scope.root_entities)

    if (host._endpoint_pose_recheck is not None or not attached()
            or not saved._matches(pair, cuts, identity)):
        raise ValueError("原件与当前相邻切点不符")
    for cut, expected, data in zip(cuts, scope.file_identities, (held.before, held.after), strict=True):
        inspected = nf.inspect(cut.files, expected=expected)
        if inspected.state != "OBSERVED" or inspected.identity_state != "MATCH":
            raise ValueError("当前观察与独立留存的页板归属不符")
        try:
            matches = _saved_placements_match(cut, expected, data, scope.target_persistent_id)
        except nf._ERRORS:
            matches = False
        if not matches:
            raise ValueError("保存板与独立读回的实例位姿不匹配或未核实")
    if not attached() or not all(c.current() for c in cuts):
        raise ValueError("登记期间观察已更换")

    busy = False

    def bound():
        return not lease.retired and host._endpoint_pose_recheck is lease and attached()

    def fresh():
        return bound() and all(c.current() for c in cuts) and saved._matches(pair, cuts, identity)

    def same():
        # A second owner sample and the original log checkpoint are both needed:
        # the Capture may reference a mutable EventLog which compares by identity.
        now = current()
        return now == held and _linked(now)

    def stale():
        lease.retire()
        return {"status": "STALE"}

    def read(target):
        nonlocal busy
        if lease.retired or busy:
            return stale()
        if target != scope.target_persistent_id:
            return {"status": "UNVERIFIED"}
        busy = True
        try:
            if not fresh() or not same() or not fresh():
                return stale()
            try:
                result = review_placed_endpoint_recheck(
                    held.log, held.log.events[-1], held.before, held.after, held.rules,
                    target_persistent_id=scope.target_persistent_id, mode=scope.mode,
                    exceptions=held.exceptions, receipts=held.receipts)
                answer = _view(result, held.before)
            except (TypeError, ValueError, KeyError, AttributeError, ArithmeticError):
                answer = {"status": "UNVERIFIED"}
            # Observe authority again in the terminal window; then corroborate
            # both actual file cuts and the live log, not a cached plan.
            if not fresh() or not same() or not fresh() or not _linked(held):
                return stale()
            return answer if answer["status"] != "REFERENCE_ONLY" else dict(answer, observation_id=pair.observation_id)
        except Exception:
            # A local holder may throw during renewal or file/DB verification.
            # No partially built evidence survives this boundary.
            return stale()
        finally:
            busy = False

    def validate():
        nonlocal busy
        if not lease.retired and not busy:
            busy = True
            try:
                if fresh() and same() and fresh() and _linked(held):
                    return True
            except Exception:
                # Fail closed if any ownership or source check became unavailable.
                pass
            finally:
                busy = False
        stale()
        return False

    lease = _DeliveryLease(read, validate)
    host._endpoint_pose_recheck = lease
    return lease.retire
