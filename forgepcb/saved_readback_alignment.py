"""Align three read-only evidences under one live synthetic pair holder."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from os import fspath
from pathlib import Path

from . import (client_values, native_files as nf, native_poses, native_value_readback as v2,
               nets, project, project_host, protected_declarations as s2, saved_page_value_readback as page,
               saved_symbol_pins as native_docs, transaction_inputs as wire)
from .event_inputs import NativeReadback


_ERRORS = nf._ERRORS + (IndexError, StopIteration)
_ROLES = ("before", "after")


@dataclass(frozen=True, repr=False)
class PoseSource:
    root: Path
    root_entity: tuple[int, int, int]
    checkpoint: str
    fingerprint: str
    document: str
    sha256: str
    original: bytes


@dataclass(frozen=True, repr=False)
class Sample:
    custody: page.Pair
    page_allowed: bool
    poses: tuple[PoseSource | None, PoseSource | None]
    plan_inputs: s2.Sample | None


class _Unverified(ValueError):
    pass


def _need(ok):
    if not ok:
        raise _Unverified("independent_pair_unverified")


def _frame(side, host, cut, key):
    _need(type(side) is page.Side and type(side.anchors) is tuple and bool(side.anchors))
    first = side.anchors[0]
    files = v2._shape(first, side.originals)
    scope = first.target.scope
    detected_page, = cut.files.pages
    _need(host.root == first.root == cut.files.entry.parent
          and first.root == first.root.resolve(strict=True) and nf._ident(first.root.lstat()) == first.root_entity
          and scope.observation_id == key and scope.fingerprint == cut.fingerprint
          and set(files.values()) == set(cut.hashes)
          and (files["entry"], files["page"], files["board"]) == (
              cut.files.entry.name, detected_page.relative_to(first.root).as_posix(),
              cut.files.pcb.relative_to(first.root).as_posix()))
    held = side.originals
    ck = json.loads(held.checkpoint, object_pairs_hook=nets.unique_object)
    _need(type(ck) is dict and set(ck) == {"created", "files", "fingerprint", "name", "parent", "revision", "task"}
          and ck["files"] == cut.hashes and ck["fingerprint"] == cut.fingerprint
          and (ck["revision"], ck["parent"]) == (first.tail, first.parent_tail)
          and project.digest({k: v for k, v in ck.items() if k != "revision"}) == first.tail)
    native = wire.decode(NativeReadback, dict(history=held.identity.decode("utf-8"),
        expected=asdict(first.target.head), physical=json.loads(held.physical, object_pairs_hook=nets.unique_object),
        expected_physical_sha256=first.physical_pin))
    parent = first.target.parent
    _need(native.observation()["parent"] == (asdict(parent) if parent else None)
          and native.physical.parent_sha256 == first.physical_parent and native.physical.source == first.physical_source)
    roster = client_values._roster(native.history, first.target)
    ids = {r["persistent_id"]: r["native_id"] for r in native.history.bindings(first.target.head)}
    members = {}
    for anchor in side.anchors:
        v2._shape(anchor, held)
        target = anchor.target
        _need(page._common(anchor) == page._common(first)
              and target.persistent_id not in members and ids.get(target.persistent_id) == target.uid
              and tuple(sorted(roster[target.uid][2].items())) == anchor.pins)
        members[target.persistent_id] = anchor
    _need(ids.keys() == members.keys()
          and len({a.target.page_local for a in members.values()}) == len(members)
          and len({a.target.board_local for a in members.values()}) == len(members))
    return first, members, native, roster


def _pair_frames(custody, hosts, cuts, keys):
    _need(type(custody) is page.Pair)
    frames = tuple(_frame(side, host, cut, key) for side, host, cut, key in
                   zip((custody.before, custody.after), hosts, cuts, keys, strict=True))
    (a, old, p, _), (b, new, q, _) = frames
    _need(a.root != b.root and a.root_entity != b.root_entity and a.tail != b.tail and b.parent_tail == a.tail
          and a.target.head == b.target.parent and b.target.head.generation == a.target.head.generation + 1
          and q.physical.parent_sha256 == p.expected_physical_sha256
          and json.loads(q.history.dumps())["records"][:-1] == json.loads(p.history.dumps())["records"]
          and old.keys() == new.keys()
          and all(page._ownership(old[k]) == page._ownership(new[k]) for k in old)
          and (a.authority_holder, a.original_holder, a.authority_epoch)
          == (b.authority_holder, b.original_holder, b.authority_epoch))
    return frames


def _pose_rows(source, frame, cut):
    if source is None:
        return {}, "pose_not_held"
    a, members, _, roster = frame
    scope = a.target.scope
    if not (type(source.original) is bytes and 0 < len(source.original) <= nf._FILE_LIMIT
            and sha256(source.original).hexdigest() == source.sha256
            and (source.root, source.root_entity, source.checkpoint, source.fingerprint, source.document)
            == (a.root, a.root_entity, a.tail, scope.fingerprint, scope.document)):
        return {}, "pose_scope_unverified"
    try:
        observed = native_poses.read_poses(a.root, fingerprint=cut.fingerprint, observations=source.original)
        f = dict(a.files)["board"]
        records = native_poses._records(project_host._bytes(a.root, f, cut.stamps[f]), scope.document)
        saved = native_poses._saved_components(records)
        by_uid = {r["object_id"]: r for r in observed}
    except _ERRORS:
        # A valid but old envelope is not an admitted pose or a disagreement
        # with the page. Classify it separately after the real reader rejects.
        try:
            _, _, envelope = nets.decode(source.original)
        except _ERRORS:
            envelope = None
        if envelope is not None and envelope["fingerprint"] != cut.fingerprint:
            return {}, "pose_envelope_cut_mismatch"
        return {}, "pose_original_unverified"
    _need(len(by_uid) == len(observed))
    results = {}
    for key, member in members.items():
        target = member.target
        ref = roster[target.uid][0]
        pose = by_uid.get(target.uid)
        if pose is None or pose["ref"] != ref or tuple(saved.get(ref, ())[:2]) != (target.uid, target.board_local):
            return {}, "pose_identity_unverified"
        results[key] = dict(fingerprint=cut.fingerprint, checkpoint=a.tail, document=scope.document, file=f,
                            file_sha256=cut.hashes[f], envelope_sha256=source.sha256,
                            local_id=target.board_local, uid=target.uid, ref=ref, x_mil=pose["x"],
                            y_mil=pose["y"], angle_deg=pose["angle"], face={1:"front",2:"back"}[pose["layer"]],
                            layer=pose["layer"], locked=pose["locked"])
    return results, None


def _plan_roles(operation, sample, custody, frames):
    if operation is None or sample is None or operation._link is None:
        return {}, "plan_not_held"
    if sample.association is not operation._link[0]:
        return {}, "plan_association_unverified"
    keys = frames[0][1].keys()
    plan = operation._plan
    required = {plan.target, *plan.protected}
    if required != {(key, "page.external", "Value") for key in keys}:
        return {}, "plan_coverage_unverified"
    def originals(x):
        return x.checkpoint, x.identity, x.physical, x.replies

    def cut_identity(a):
        return (a.root, a.root_entity, a.tail, a.parent_tail, a.original_pins, a.physical_pin,
                a.physical_parent, a.target.scope, a.target.head, a.target.parent)

    for supplied, side, (_, expected, _, _) in zip(
            (sample.before, sample.after), (custody.before, custody.after), frames, strict=True):
        if (type(supplied) is not s2.Side or type(supplied.originals) is not v2.Originals
                or originals(supplied.originals) != originals(side.originals)
                or type(supplied.members) is not tuple):
            return {}, "plan_coverage_unverified"
        members = {}
        for member in supplied.members:
            if type(member) is not s2.Member or type(member.target) is not client_values.Target:
                return {}, "plan_coverage_unverified"
            members[member.target.persistent_id] = member
        if members.keys() != expected.keys() or len(members) != len(supplied.members):
            return {}, "plan_coverage_unverified"
        # Independent roles can have different holder labels. They must refer
        # to the same original inputs and actual independently observed cut.
        if type(supplied.anchor) is not v2.Anchor or not any(
                cut_identity(supplied.anchor) == cut_identity(a) for a in expected.values()):
            return {}, "plan_scope_unverified"
        for key, a in expected.items():
            member = members[key]
            if (member.target, member.source, member.pins) != (a.target, a.source, a.pins):
                return {}, "plan_scope_unverified"
    return {k: "target" if k == plan.target[0] else "protected" for k in keys}, None


def _pin(sample):
    def unsupported(obj):
        if type(obj) is bytes:
            return {"sha256": sha256(obj).hexdigest()}
        return fspath(obj)
    return sha256(json.dumps(asdict(sample), ensure_ascii=False, sort_keys=True, allow_nan=False,
                            separators=(",", ":"), default=unsupported).encode()).hexdigest()


def bind(previous, host, *, current, operation=None):
    """Bind a single local joint holder; install only the existing S2 hook.

    The owner has already prepared/linked operation before/at the saved cut,
    but must not have installed a separate S2 callback. The page reader and
    this S2 hook only see the admitted snapshot of this joint holder.
    """
    return _bind(previous, host, current=current, operation=operation)


def _bind(previous, host, *, current, operation=None, review=None):
    if (type(previous) is not project_host.ProjectHost or type(host) is not project_host.ProjectHost
            or previous is host or not callable(current)
            or (operation is not None and (type(operation) is not s2._Operation
                or operation._host is not host or operation._previous is not previous
                or host._declaration_operation is not operation or host._checkpoint_value_set is not None))):
        raise ValueError("independent managed pair and its own prepared operation required")
    hosts = previous, host
    cuts, keys = (previous.cut, host.cut), (previous.key, host.key)
    roots = previous.root, host.root
    retired = busy = False
    active = None
    hook = None

    def live():
        return (not retired and (previous.root, host.root) == roots and host.parent_root == roots[0]
                and all(h.cut is c and c is not None and h.key == key and type(key) is str and not h.closed
                        and c.files.entry.parent == root and c.current()
                        for h, c, key, root in zip(hosts, cuts, keys, roots, strict=True))
                and (hook is None or (host._checkpoint_value_set is hook and not operation._withdrawn)))

    def take():
        _need(live())
        try:
            now = current()
        except Exception:
            raise _Unverified("holder_unverified") from None
        _need(live() and type(now) is Sample and type(now.page_allowed) is bool and type(now.poses) is tuple
              and len(now.poses) == 2 and all(p is None or type(p) is PoseSource for p in now.poses)
              and (now.plan_inputs is None or type(now.plan_inputs) is s2.Sample))
        frames = _pair_frames(now.custody, hosts, cuts, keys)
        roles, reason = _plan_roles(operation, now.plan_inputs, now.custody, frames)
        seal = _pin(now), tuple(sorted(roles.items())), reason
        _need(live())
        return now, frames, roles, reason, seal

    def plan_holder():
        return active.plan_inputs if active is not None else None

    def start():
        nonlocal active, hook
        opening, _, roles, _, seal = take()
        if roles:
            active = opening
            try:
                host.bind_checkpoint_value_set(previous, operation=operation, sample=plan_holder)
                hook = host._checkpoint_value_set
            finally:
                active = None
        return seal

    try:
        bound = start()
    except _ERRORS:
        bound = None

    def stale():
        nonlocal retired
        retired = True
        return {"status": "STALE"}

    def read():
        nonlocal active, busy
        if retired or busy or not live():
            return stale()
        if bound is None:
            return {"status": "UNVERIFIED", "reason": "independent_pair_unverified"}
        busy = True
        try:
            now, frames, roles, plan_reason, seal = take()
            if bound != seal:
                return stale()
            page_rows, page_reason = {}, "page_not_held"
            if now.page_allowed:
                page_reader = page.bind(previous, host, current=lambda: now.custody)
                for key in sorted(frames[0][1]):
                    row = page_reader(key)
                    if row["status"] == "STALE":
                        return stale()
                    if row["status"] != "REFERENCE_ONLY":
                        page_rows = {}
                        page_reason = "page_original_unverified"
                        break
                    page_rows[key] = row
                else:
                    page_reason = None
            board = tuple(_pose_rows(src, frame, cut) for src,frame,cut in zip(now.poses,frames,cuts,strict=True))
            result = None
            declared_roles = roles.copy()
            if roles:
                active = now
                a = frames[1][1][operation._plan.target[0]].target
                try:
                    result = host.request(dict(op="checkpoint-review", view="page_external_set",
                                          observation_id=keys[1], document=a.scope.page, local_id=a.page_local))
                finally:
                    active = None
                if result["status"] == "STALE":
                    return stale()
                if result["status"] not in ("REFERENCE_ONLY", "BLOCKED"):
                    plan_reason = "plan_original_unverified"
                    roles = {}
            members = []
            for key in sorted(frames[0][1]):
                sides = {}
                for i, tag in enumerate(_ROLES):
                    a = frames[i][1][key]
                    t = a.target
                    declaration = page_rows[key][tag] if key in page_rows else None
                    pose = board[i][0].get(key)
                    sides[tag] = dict(project=t.scope.project_id, uid=t.uid, fingerprint=cuts[i].fingerprint,
                        checkpoint=a.tail, root_entity=a.root_entity, page_document=t.scope.page,
                        board_document=t.scope.document, page_local=t.page_local if declaration is not None else None,
                        board_local=t.board_local if pose is not None else None, page_value=declaration, pose=pose)
                pair_complete = all(side["page_value"] is not None and side["pose"] is not None
                                    for side in sides.values())
                members.append(dict(persistent_id=key, evidence=sides, plan_role=roles.get(key),
                                    relation="ALIGNED" if pair_complete and key in roles else
                                    "PARTIAL" if key in page_rows or any(key in b for b,_ in board) or key in roles else
                                    "UNVERIFIED"))
            answer = dict(status="REFERENCE_ONLY", scope="managed_saved_readback_alignment",
                          members=members, page_issue=page_reason, pose_issues={k:v[1] for k,v in zip(_ROLES,board)},
                          plan=dict(status=result["status"] if result is not None else "UNVERIFIED",
                                    reason=result.get("reason") if result is not None and not plan_reason else plan_reason),
                          effective_value="UNVERIFIED", engineering_approval=False,
                          authorizes_write=False, authorizes_dispatch=False)
            if review is not None:
                # The internal adjacent-cut review finishes before the shared
                # terminal fence. It cannot run on a detached old report.
                if result is not None:
                    answer["plan"] = dict(status=result["status"], reason=result.get("reason"))
                answer = review(answer, declared_roles, cuts)
            if take()[4] != seal or retired:
                return stale()
            return answer
        except _ERRORS:
            return stale()
        finally:
            busy = False

    return read
