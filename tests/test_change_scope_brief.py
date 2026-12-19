from dataclasses import asdict, replace
from decimal import Decimal
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import boundary, change_scope_brief as brief, events, identity, identity_history, impact_trace
from forgepcb import interface_locks as locks
from forgepcb.event_inputs import NativeReadback, record_commit
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.stackup import Interval, Layer, Mask


INSTANCE = ("合成页",)
A = INSTANCE, "jack-A"
B = INSTANCE, "jack-B"
SIGNAL_A = locks.Signal("request", "in", 3300, "high-z", "D", "v1")
SIGNAL_B = locks.Signal("reply", "out", 3300, "low", "D", "v1")
POSE = locks.Pose(1, 2, 90000, "front")
MOVED = replace(POSE, x_nm=5100)
DEVICE = locks.Device("public-model", "pair", "known-map", "fit")


def source(version, tag):
    return Source("synthetic://原件/" + tag, version, sha256(tag.encode()).hexdigest())


def view(logical, rev, poses, external, *, copper=None):
    return locks.InterfaceView(logical, rev, "boot", "private normalized view " + rev,
                               poses, {A: DEVICE, B: DEVICE}, {"a": SIGNAL_A, "b": SIGNAL_B},
                               copper if copper is not None else {}, external)


class Scene:
    def __init__(self, *, change="move", whitelist=True, mask_unknown=False, hidden=False,
                 other_root=False):
        # Both ports deliberately share exactly the same display reference.
        jack = identity.Component(*A, "page", "J7", "pair", {"01": identity.Pin("a"), "1": identity.Pin("b")})
        other = identity.Component(*B, "page", "J7", "pair", {"01": identity.Pin("a"), "1": identity.Pin("b")})
        logical = identity.Snapshot("demo", {"page": "原图"}, {"a": "same", "b": "same"}, (jack, other))
        h = identity_history.History.bootstrap(identity_history.Revision("r1", 1, None, logical))
        pid = {item["native_id"]: item["persistent_id"] for item in h.bindings(h.head)}
        self.a, self.b = pid[A[1]], pid[B[1]]
        self.symbol, self.placement, self.part = (f"{k}/{self.a}" for k in ("symbol", "placement", "component"))
        self.other = f"symbol/{self.b}"
        self.copper, self.rule = "copper/route", "rule-input/route"
        self.external = {(*A, "01"): SIGNAL_A, (*A, "1"): SIGNAL_B,
                         (*B, "01"): SIGNAL_A, (*B, "1"): SIGNAL_B}
        copper = locks.Copper("a", "outside", "top", "exact-ribbon", "none", "pad-01")
        trace_edit = change in ("trace-layer", "trace-geometry")
        previous_track = Trace("route", "a", "top", 10, ((1, 2), (20, 2)),
                               (PadEnd(self.b if change == "swap" else self.a, "01"),),
                               () if trace_edit else ("bottom",))
        poses = {A: POSE, B: POSE}
        v1 = view(logical, "r1", poses, self.external, copper={"route": copper})
        if other_root:
            # Same names, versions and stable hardware IDs; the actual parent
            # history and the branch's independent facts change.
            logical = replace(logical, pages={"page": "another independently known root"})
            h = identity_history.History.bootstrap(identity_history.Revision("r1", 1, None, logical))
            v1 = replace(v1, logical=logical)
            assert [row["persistent_id"] for row in h.bindings(h.head)] == list(pid.values())
        ref = replace(jack, ref="J9") if change == "rename" else jack
        if change == "swap":
            ref = replace(ref, pins={"01": identity.Pin("b"), "1": identity.Pin("a")})
        if hidden:
            other = replace(other, ref="not visible J475")
        v2log = replace(logical, components=(ref, other))
        revision = identity_history.Revision("r2", 2, h.head, v2log)
        h2, check = h.advance(revision)
        assert check["recorded"]
        new_track, new_copper = previous_track, copper
        if change == "trace-layer":
            new_track, new_copper = replace(previous_track, layer_id="bottom"), replace(copper, layer="bottom")
        elif change == "trace-geometry":
            new_track, new_copper = replace(previous_track, vertices_nm=((1, 2), (22, 2))), replace(
                copper, geometry="independent opaque geometry B")
        v2 = view(v2log, "r2", {A: MOVED if change == "move" else POSE, B: POSE},
                  self.external, copper={"route": new_copper})
        c = Layer("top", "copper", Interval(12, 13), source("r1", "foil"))
        core = Layer("core", "dielectric", Interval(100, 120), source("r1", "core"), Interval(3, 4))
        stack = PhysicalStack((c, core, replace(c, layer_id="bottom")), Mask(source("r1", "mask"), False))
        ph1 = PhysicalReadback(h.head, source("r1", "first-capture"), None, stack,
                               (Placed(self.a, POSE), Placed(self.b, POSE)), (previous_track,))
        ph2 = PhysicalReadback(h2.head, source("r2", "next-capture"), ph1.fingerprint(),
                               replace(stack, mask=None) if mask_unknown else stack,
                               (Placed(self.a, v2.poses[A]), Placed(self.b, POSE)), (new_track,))
        self.captures = brief.PhysicalPair(ph1, ph2)
        left, right = (NativeReadback(hist, hist.head, capture, capture.fingerprint())
                       for hist, capture in ((h, ph1), (h2, ph2)))
        self.log = events.EventLog(left.snapshot())
        self.event, self.real_impact = record_commit(self.log, left, right, kind="native_readback",
                                                     operation_id="one", cause_id="synthetic",
                                                     sequence=1, parent_event_id=None)
        ep01, ep1 = (INSTANCE, self.a, "01"), (INSTANCE, self.a, "1")
        edits = ()
        if whitelist and change == "move":
            edits = (locks.Edit("pose", self.a, POSE, MOVED, INSTANCE),)
        elif whitelist and change == "rename":
            edits = (locks.Edit("ref", self.a, "J7", "J9", INSTANCE),)
        elif whitelist and trace_edit:
            edits = (locks.Edit("copper", "route", copper, new_copper),)
        elif whitelist and change == "swap":
            other01, other1 = (INSTANCE, self.b, "01"), (INSTANCE, self.b, "1")

            def net(signal, *ends):
                return locks.Net(signal, tuple(sorted(ends)))
            edits = (locks.Edit("net", "a", net(SIGNAL_A, ep01, other01), net(SIGNAL_A, ep1, other01)),
                     locks.Edit("net", "b", net(SIGNAL_B, ep1, other1), net(SIGNAL_B, ep01, other1)))
        pinout = {ep01: locks.PinLock("a", SIGNAL_A), ep1: locks.PinLock("b", SIGNAL_B),
                  (INSTANCE, self.b, "01"): locks.PinLock("a", SIGNAL_A),
                  (INSTANCE, self.b, "1"): locks.PinLock("b", SIGNAL_B)}
        intent = locks.Intent("demo", "r1", "boot", "private approval origin", "private lock source", pinout, (), edits)
        contract = locks.LockSet(h.head, v1.fingerprint(), intent)
        rule = boundary.Fact("permissions", "write", "allowed", "confirmed", "private grant source",
                             "private decider", ("boot",), "change", "before_write")
        limits = boundary.Boundary("demo", "r1", (rule,))
        self.inputs = brief.LockInputs(v1, v2, contract, limits, h, revision)
        self.permit = locks.WritePermit(h.head, "boot", boundary.Operation.WRITE, contract.scope_hash(v2),
                                        rule.source, rule.decider, 10, 20, False)
        self.scope = brief.Scope("demo", "r1", "r2", "native", self.event.event_id, "boot", "first-window")
        event_hash = sha256(self.event.dumps().encode()).hexdigest()
        ids = (self.symbol, self.placement, self.part, self.other, self.copper, self.rule, "net/a", "net/b")
        changes = ((self.placement,) if change == "move" else (self.symbol,) if change == "rename"
                   else (self.copper,) if trace_edit else (self.part, "net/a", "net/b")) if whitelist else ()
        self.access = brief.Access(self.scope, "auditor", 11, brief.EventAccess("read-era", self.log.checkpoint,
                                     event_hash, ids, ids, changes),
                                  brief.LockAccess("lock-era", event_hash, self.inputs.fingerprint(), ids, changes,
                                      (brief.Link(self.symbol, "ref", self.a, INSTANCE),
                                       brief.Link(self.placement, "pose", self.a, INSTANCE),
                                       brief.Link(self.part, "pin", self.a, INSTANCE, "01"),
                                       brief.Link(self.part, "pin", self.a, INSTANCE, "1"),
                                       brief.Link(self.other, "ref", self.b, INSTANCE),
                                       brief.Link(self.copper, "copper", "route"),
                                       brief.Link("net/a", "net", "a"), brief.Link("net/b", "net", "b"))),
                                  self.permit)
        self.opened = []
        self.after_event = lambda: None
        self.after_locks = lambda: None
        self.after_captures = lambda: None

    def event_source(self, grant):
        assert self.access.event == grant
        self.opened.append("event")
        self.after_event()
        return self.log

    def lock_source(self, grant):
        assert self.access.lock == grant
        self.opened.append("locks")
        self.after_locks()
        return self.inputs

    def capture_source(self, grant):
        assert self.access.event == grant and grant.trace_captures
        self.opened.append("captures")
        self.after_captures()
        return self.captures

    def permit_captures(self):
        self.access = replace(self.access, event=replace(self.access.event, trace_captures=True))

    def repin_after(self, after, edits):
        contract = self.inputs.contract
        contract = replace(contract, intent=replace(contract.intent, allowed=edits))
        self.inputs = replace(self.inputs, contract=contract, after=after)
        self.access = replace(self.access, lock=replace(self.access.lock, inputs_hash=self.inputs.fingerprint()),
                              write_permit=replace(self.permit, scope_hash=contract.scope_hash(after)))

    def read(self, *targets, scope=None, reader="auditor"):
        return brief.read(brief.Query(scope or self.scope, reader, targets), current=lambda: self.access,
                          load_event=self.event_source, load_locks=self.lock_source,
                          load_captures=self.capture_source)

    def inspect(self):
        d = self.inputs
        return locks.preflight(d.before, d.after, d.contract, d.limits, history=d.history, candidate=d.candidate,
                               now=self.access.now, permit=self.access.write_permit)


def rows(report):
    return {row.object_id: row for row in report.rows}


class ChangeScopeBriefTests(unittest.TestCase):
    def test_real_approved_pose_and_window_outside_observation_never_amend_write_set(self):
        scene = Scene()
        self.assertEqual(scene.inspect()["status"], "PASS")
        pinned = (scene.log.dumps(), scene.log.checkpoint, scene.inputs.history.dumps(), scene.inputs.fingerprint())
        report = scene.read(scene.placement, scene.copper, scene.rule)
        s = rows(report)
        self.assertFalse(report.authorizes_execution)
        self.assertFalse(s[scene.placement].impact.outside_fact_scope)
        self.assertEqual(s[scene.placement].locks, (brief.Lock("pose", None, "CHANGED", True, event_binding="MATCHED"),))
        self.assertEqual(s[scene.copper].impact.observation, "RECHECK")
        self.assertEqual(s[scene.copper].locks, (brief.Lock("copper", None, "UNCHANGED"),))
        w = s[scene.rule].impact
        self.assertEqual((w.change, w.observation, w.temporal_support), ("UNCHANGED", "RECHECK", "both"))
        self.assertEqual(w.edges, (brief.Edge(scene.placement, scene.copper, ("before", "after")),
                                   brief.Edge(scene.copper, scene.rule, ("before", "after"))))
        self.assertIn(scene.rule, scene.real_impact.observe_ids)
        self.assertNotIn(scene.rule, scene.real_impact.changed_ids)
        self.assertEqual((scene.log.dumps(), scene.log.checkpoint, scene.inputs.history.dumps(),
                          scene.inputs.fingerprint()), pinned)
        exported = canonical(asdict(report))
        for value in (scene.log.checkpoint, scene.permit.scope_hash, scene.access.event.event_hash,
                      "private grant source", "private decider", "合成页", "J7", "private lock source"):
            self.assertNotIn(value, exported)

    def test_same_display_name_no_alias_binding_and_label_not_a_pin_change(self):
        scene = Scene(change="rename")
        self.assertFalse(scene.inspect()["electrical_change"])
        s = rows(scene.read(scene.symbol, scene.other, scene.part))
        self.assertEqual(s[scene.symbol].locks, (brief.Lock("ref", None, "CHANGED", True, event_binding="MATCHED"),))
        self.assertEqual(s[scene.other].locks, (brief.Lock("ref", None, "UNCHANGED", event_binding="MATCHED"),))
        self.assertEqual(s[scene.part].locks, (brief.Lock("pin", "01", "UNCHANGED", event_binding="PARTIAL"),
                                              brief.Lock("pin", "1", "UNCHANGED", event_binding="PARTIAL")))
        forged = brief.Link(scene.symbol, "ref", scene.b, INSTANCE)
        links = (forged, *scene.access.lock.links[1:])
        scene.access = replace(scene.access, lock=replace(scene.access.lock, links=links))
        self.assertIsNone(rows(scene.read(scene.symbol))[scene.symbol].locks)
        self.assertFalse(scene.read("J7").rows)

    def test_real_pin_lock_violations_survive_unknown_dependencies_and_empty_approval(self):
        scene = Scene(change="swap", mask_unknown=True)
        checked = scene.inspect()
        self.assertIn("pinout", checked["blockers"])
        self.assertTrue(scene.real_impact.full_recheck)
        s = rows(scene.read(scene.part, scene.rule, "net/a"))
        self.assertEqual(s[scene.part].locks, (brief.Lock("pin", "01", "VIOLATION", violations=("pin_contract_after",), event_binding="PARTIAL"),
                                              brief.Lock("pin", "1", "VIOLATION", violations=("pin_contract_after",), event_binding="PARTIAL")))
        self.assertEqual(s[scene.rule].impact.basis, "relationship_unavailable")
        self.assertEqual(s[scene.rule].impact.observation, "RECHECK")
        self.assertEqual(s["net/a"].locks, (brief.Lock("net", None, "CHANGED", True, event_binding="MATCHED"),))
        scene.access = replace(scene.access, write_permit=replace(scene.permit, revoked=True))
        s2 = rows(scene.read(scene.part, scene.rule, "net/a"))
        self.assertEqual(s2[scene.part], s[scene.part])
        self.assertFalse(s2["net/a"].locks[0].approved_edit)

    def test_before_after_authority_expiry_missing_scope_and_real_outside_edit(self):
        scene = Scene(whitelist=False)
        self.assertIn("outside_whitelist", scene.inspect()["blockers"])
        finding = rows(scene.read(scene.placement))[scene.placement]
        self.assertTrue(finding.impact.outside_fact_scope)
        self.assertEqual(finding.locks, (brief.Lock("pose", None, "VIOLATION", False,
                                                    ("outside_lock_scope", "outside_write_window"), event_binding="MATCHED"),))
        valid = Scene()
        for bad in (replace(valid.permit, source="other"), replace(valid.permit, mode="run"),
                    replace(valid.permit, parent=replace(valid.permit.parent, digest="2" * 64)),
                    replace(valid.permit, expires_at=11), replace(valid.permit, revoked=True)):
            valid.access = replace(valid.access, write_permit=bad)
            self.assertFalse(rows(valid.read(valid.placement))[valid.placement].locks[0].approved_edit)
        valid.access = replace(valid.access, write_permit=valid.permit)
        valid.after_locks = lambda: setattr(valid, "access", replace(valid.access, now=20))
        self.assertFalse(rows(valid.read(valid.placement))[valid.placement].locks[0].approved_edit)
        self.assertEqual(valid.inspect()["permit_status"], "FAIL")

    def test_malformed_permit_not_a_source_of_rows_or_a_reason_to_erase_known_violation(self):
        scene = Scene(change="swap")
        scene.access = replace(scene.access, write_permit=replace(scene.permit, revoked=0))
        s = rows(scene.read(scene.part, "net/a"))
        self.assertEqual(s[scene.part].locks[0].violations, ("pin_contract_after",))
        self.assertFalse(s["net/a"].locks[0].approved_edit)
        only = (brief.Link(scene.part, "pin", scene.a, INSTANCE, "wrong-token-shaped-pin"),)
        scene.access = replace(scene.access, lock=replace(scene.access.lock, links=only))
        self.assertEqual(rows(scene.read(scene.part))[scene.part].locks, (brief.Lock("pin", None, "UNKNOWN"),))
        self.assertNotIn("wrong-token-shaped-pin", canonical(asdict(scene.read(scene.part))))
        forbidden = Scene()
        policy = forbidden.inputs.limits
        forbidden.inputs = replace(forbidden.inputs, limits=replace(policy, facts=(replace(
            policy.facts[0], value="forbidden"),)))
        forbidden.access = replace(forbidden.access, lock=replace(forbidden.access.lock,
                                                                    inputs_hash=forbidden.inputs.fingerprint()))
        self.assertEqual(rows(forbidden.read(forbidden.placement))[forbidden.placement].locks,
                         (brief.Lock("pose", None, "VIOLATION", False, ("write_forbidden",), event_binding="MATCHED"),))

    def test_same_heads_and_true_preflight_cannot_smuggle_different_pose_or_face(self):
        for field, value in (("x_nm", 6100), ("y_nm", 999), ("angle_mdeg", 180000), ("face", "back")):
            with self.subTest(field=field):
                scene = Scene()
                old, expected = scene.inputs.before.poses[A], scene.inputs.after.poses[A]
                other = replace(expected, **{field: value})
                proposal = replace(scene.inputs.after, poses=scene.inputs.after.poses | {A: other})
                scene.repin_after(proposal, (locks.Edit("pose", scene.a, old, other, INSTANCE),))
                self.assertEqual(scene.inspect()["status"], "PASS")
                s = rows(scene.read(scene.placement, scene.copper))
                self.assertEqual(s[scene.placement].impact.change, "CHANGED")
                self.assertEqual(s[scene.placement].locks, (brief.Lock("pose", None, "UNKNOWN",
                                                                      event_binding="MISMATCH"),))
                self.assertEqual(s[scene.copper].impact.observation, "RECHECK")
        old_drift = Scene()
        old = old_drift.inputs.before
        other_parent_pose = replace(old.poses[A], y_nm=822)
        new_parent = replace(old, poses=old.poses | {A: other_parent_pose})
        contract = replace(old_drift.inputs.contract, baseline_hash=new_parent.fingerprint())
        old_drift.inputs = replace(old_drift.inputs, before=new_parent, contract=contract)
        old_drift.repin_after(old_drift.inputs.after, (locks.Edit("pose", old_drift.a, other_parent_pose, MOVED, INSTANCE),))
        self.assertEqual(old_drift.inspect()["status"], "PASS")
        self.assertEqual(rows(old_drift.read(old_drift.placement))[old_drift.placement].locks[0].event_binding,
                         "MISMATCH")

    def test_trace_layer_requires_actual_captures_and_all_common_fields_on_both_sides(self):
        scene = Scene(change="trace-layer")
        self.assertEqual(scene.inspect()["status"], "PASS")
        self.assertIn(scene.copper, scene.real_impact.changed_ids)
        unknown = rows(scene.read(scene.copper))[scene.copper]
        self.assertEqual(unknown.locks, (brief.Lock("copper", None, "CHANGED"),))
        self.assertEqual(scene.opened, ["event", "locks"])
        scene.permit_captures()
        row = rows(scene.read(scene.copper, scene.rule))
        self.assertEqual(row[scene.copper].locks, (brief.Lock("copper", None, "CHANGED", True,
                                                            event_binding="MATCHED"),))
        self.assertEqual(row[scene.rule].impact.observation, "RECHECK")
        self.assertIsNone(row[scene.rule].locks)
        archived = scene.captures
        scene.captures = replace(archived, after=replace(archived.after, source=source("r2", "wrong capture")))
        self.assertEqual(rows(scene.read(scene.copper))[scene.copper], unknown)
        scene.captures = archived
        scene.after_captures = lambda: setattr(scene, "access", replace(scene.access, event=None))
        retracted = rows(scene.read(scene.copper))[scene.copper]
        self.assertIsNone(retracted.impact)
        self.assertIsNone(retracted.locks[0].approved_edit)
        mismatch = Scene(change="trace-layer")
        mismatch.permit_captures()
        d = mismatch.inputs
        other = replace(d.after.copper["route"], layer="top_aux")
        mismatch.repin_after(replace(d.after, copper={"route": other}),
                             (locks.Edit("copper", "route", d.before.copper["route"], other),))
        self.assertEqual(mismatch.inspect()["status"], "PASS")
        r = rows(mismatch.read(mismatch.copper))[mismatch.copper]
        self.assertEqual(r.locks, (brief.Lock("copper", None, "UNKNOWN", event_binding="MISMATCH"),))
        self.assertEqual(r.impact.change, "CHANGED")

    def test_opaque_geometry_change_and_signal_do_not_become_cross_source_approval(self):
        geometry = Scene(change="trace-geometry")
        geometry.permit_captures()
        self.assertEqual(geometry.inspect()["status"], "PASS")
        row = rows(geometry.read(geometry.copper))[geometry.copper]
        self.assertEqual(row.locks, (brief.Lock("copper", None, "CHANGED", event_binding="PARTIAL"),))
        scene = Scene(change="swap")
        edit, other = scene.inputs.contract.intent.allowed
        signal = replace(SIGNAL_A, voltage_mv=1800)
        proposal = replace(scene.inputs.after, signals={"a": signal, "b": SIGNAL_B})
        scene.repin_after(proposal, (replace(edit, after=replace(edit.after, signal=signal)), other))
        self.assertIn("external_net_signal", scene.inspect()["blockers"])
        checked = rows(scene.read(scene.part, "net/a", "net/b"))
        self.assertEqual(checked["net/a"].locks, (brief.Lock("net", None, "VIOLATION", violations=(
            "external_net_signal",), event_binding="PARTIAL"),))
        self.assertTrue(checked["net/b"].locks[0].approved_edit)
        self.assertEqual(checked[scene.part].locks[0].violations, ("pin_contract_after",))

    def test_authorized_other_event_row_does_not_validate_ungranted_lock_target(self):
        scene = Scene()
        scene.access = replace(scene.access, event=replace(scene.access.event, targets=(scene.rule,),
                               visible=(scene.rule,), change_scope=()))
        s = rows(scene.read(scene.placement, scene.rule))
        self.assertIsNone(s[scene.placement].impact)
        self.assertEqual(s[scene.placement].locks, (brief.Lock("pose", None, "CHANGED"),))
        self.assertEqual(s[scene.rule].impact.observation, "RECHECK")

    def test_hidden_bridge_and_unrelated_object_change_do_not_leak_shape_or_bytes(self):
        def narrowed(scene):
            visible = (scene.rule, scene.placement)
            scene.access = replace(scene.access, event=replace(scene.access.event, targets=visible, visible=visible),
                                   lock=replace(scene.access.lock, targets=visible))
            return scene.read(scene.placement, scene.rule, scene.copper, scene.other)
        normal, other = Scene(), Scene(hidden=True)
        x, y = narrowed(normal), narrowed(other)
        self.assertEqual(canonical(asdict(x)), canonical(asdict(y)))
        self.assertIn(other.other, other.real_impact.changed_ids)
        self.assertNotIn(normal.other, normal.real_impact.changed_ids)
        s = rows(y)
        self.assertEqual(set(s), {other.rule, other.placement})
        self.assertEqual((s[other.rule].impact.observation, s[other.rule].impact.edges), ("RECHECK", ()))
        self.assertEqual(s[other.rule].impact.basis, "relationship_unavailable")
        self.assertNotIn(other.copper, canonical(asdict(y)))

    def test_foreign_branch_exact_revision_names_cannot_share_lock_facts(self):
        scene, alt = Scene(), Scene(other_root=True)
        self.assertEqual((scene.scope.parent_revision, scene.scope.revision),
                         (alt.scope.parent_revision, alt.scope.revision))
        self.assertEqual(scene.placement, alt.placement)
        self.assertEqual(alt.inspect()["status"], "PASS")
        # Even if someone puts two independently pinned and otherwise valid
        # preflights under one scope, the actual native identity heads differ.
        scene.inputs, scene.permit = alt.inputs, alt.permit
        scene.access = replace(scene.access, write_permit=alt.permit, lock=replace(
            scene.access.lock, inputs_hash=alt.inputs.fingerprint()))
        row = rows(scene.read(scene.placement))[scene.placement]
        self.assertEqual(row.impact.change, "CHANGED")
        self.assertIsNone(row.locks)
        self.assertFalse(scene.read(scene.placement, scope=replace(scene.scope, domain="logical")).rows)
        self.assertFalse(scene.read(scene.placement, scope=replace(scene.scope, mode="run")).rows)
        self.assertFalse(scene.read(scene.placement, scope=replace(scene.scope, revision="r3")).rows)

    def test_selective_revocation_and_corrupt_snapshot_do_not_drop_other_proof(self):
        scene = Scene(whitelist=False)
        original = scene.access
        scene.access = replace(original, event=None)
        outcome = rows(scene.read(scene.placement))[scene.placement]
        self.assertEqual(scene.opened, ["locks"])
        self.assertIsNone(outcome.impact)
        self.assertEqual(outcome.locks[0].state, "VIOLATION")
        scene.access = original
        scene.opened.clear()
        scene.after_event = lambda: setattr(scene, "access", replace(scene.access, lock=None))
        outcome = rows(scene.read(scene.placement))[scene.placement]
        self.assertEqual(scene.opened, ["event"])
        self.assertIsNone(outcome.locks)
        self.assertEqual(outcome.impact.observation, "RECHECK")
        scene.after_event = lambda: None
        scene.access = original
        scene.after_locks = lambda: setattr(scene, "access", replace(scene.access, event=None))
        outcome = rows(scene.read(scene.placement))[scene.placement]
        self.assertIsNone(outcome.impact)
        self.assertEqual(outcome.locks[0].state, "VIOLATION")
        scene.after_locks = lambda: None
        scene.access = original
        scene.log = events.EventLog(scene.event.before)
        outcome = rows(scene.read(scene.placement))[scene.placement]
        self.assertEqual(outcome.impact, brief.Impact("UNKNOWN", "UNKNOWN"))
        self.assertEqual(outcome.locks[0].state, "VIOLATION")
        self.assertEqual(scene.read(scene.placement, reader="no right"), brief.Brief())


    def test_current_capture_authority_is_checked_after_actual_trace_and_before_open(self):
        for loss in ("capture-only", "event", "lock", "unchanged"):
            with self.subTest(loss=loss):
                scene = Scene(change="trace-layer")
                scene.permit_captures()
                approved = scene.access
                explain = impact_trace.explain
                computed = []

                def after_real_trace(*args, **kwargs):
                    proof = explain(*args, **kwargs)
                    computed.append(proof.rows[0].outcome)
                    if loss == "capture-only":
                        scene.access = replace(approved, event=replace(approved.event, trace_captures=False))
                    elif loss in ("event", "lock"):
                        scene.access = replace(approved, **{loss: None})
                    return proof

                with patch.object(impact_trace, "explain", side_effect=after_real_trace):
                    result = scene.read(scene.copper)
                self.assertEqual(computed, ["changed"])
                row = rows(result)[scene.copper]
                self.assertEqual(scene.opened, ["event", "locks"] + (["captures"] if loss == "unchanged" else []))
                self.assertEqual(row.impact.change if row.impact else None, None if loss == "event" else "CHANGED")
                expected = (None if loss == "lock" else
                            (brief.Lock("copper", None, "CHANGED", True, event_binding="MATCHED"),)
                            if loss == "unchanged" else (brief.Lock("copper", None, "CHANGED"),))
                self.assertEqual(row.locks, expected)
                self.assertFalse(result.authorizes_execution)

    def test_genuine_lock_analysis_does_not_release_revoked_rows_or_replacement_permits(self):
        changes = {
            "read withdrawn": lambda a: replace(a, lock=None),
            "write withdrawn": lambda a: replace(a, write_permit=None),
            "write revoked": lambda a: replace(a, write_permit=replace(a.write_permit, revoked=True)),
            "write expired": lambda a: replace(a, now=a.write_permit.expires_at),
            "write replaced": lambda a: replace(a, write_permit=replace(a.write_permit, expires_at=21)),
            "write timestamp float": lambda a: replace(a, write_permit=replace(a.write_permit, granted_at=10.0)),
            "write parent bool": lambda a: replace(a, write_permit=replace(
                a.write_permit, parent=replace(a.write_permit.parent, generation=True))),
            "still legal": lambda a: replace(a, now=12),
        }
        for name, operation in changes.items():
            with self.subTest(change=name):
                scene = Scene()
                preflight = locks.preflight
                computed = []

                def after_real_preflight(*args, **kwargs):
                    checked = preflight(*args, **kwargs)
                    computed.append((checked["status"], checked["permit_status"],
                                     checked["scope_hash"] == scene.permit.scope_hash))
                    scene.access = operation(scene.access)
                    return checked

                with patch.object(locks, "preflight", side_effect=after_real_preflight):
                    result = scene.read(scene.placement)
                self.assertEqual(computed, [("PASS", "CURRENT", True)])
                row = rows(result)[scene.placement]
                self.assertEqual((row.impact.change, row.impact.observation), ("CHANGED", "RECHECK"))
                self.assertEqual(row.locks, None if name == "read withdrawn" else (
                    brief.Lock("pose", None, "CHANGED", name == "still legal", event_binding="MATCHED"),))
                self.assertFalse(result.authorizes_execution)

    def test_last_projection_loses_only_the_relevant_arm_and_keeps_local_lock_evidence(self):
        # The actual lock relation contradicts the native event. Its UNKNOWN/MISMATCH
        # result cannot be retained after the very event right is revoked.
        scene = Scene()
        other_pose = replace(MOVED, x_nm=6100)
        d = scene.inputs
        scene.repin_after(replace(d.after, poses=d.after.poses | {A: other_pose}),
                          (replace(d.contract.intent.allowed[0], after=other_pose),))
        self.assertEqual(scene.inspect()["status"], "PASS")
        real = brief._binding
        compared = []

        def after_real_projection(*args, **kwargs):
            status = real(*args, **kwargs)
            compared.append(status)
            scene.access = replace(scene.access, event=None)
            return status

        with patch.object(brief, "_binding", side_effect=after_real_projection):
            report = scene.read(scene.placement)
        self.assertEqual(compared, ["MISMATCH"])
        self.assertEqual(report, brief.Brief((brief.Row(scene.placement, None,
                                                       (brief.Lock("pose", None, "CHANGED"),)),)))

        # Revocation at native-capture verification, after the raw loader has
        # legitimately returned, still precludes a release based on that capture.
        trace = Scene(change="trace-layer")
        trace.permit_captures()
        real_pair = brief._trace_pair
        checked = []

        def after_real_capture_comparison(*args, **kwargs):
            value = real_pair(*args, **kwargs)
            checked.append(value == trace.captures)
            trace.access = replace(trace.access, event=replace(trace.access.event, trace_captures=False))
            return value

        with patch.object(brief, "_trace_pair", side_effect=after_real_capture_comparison):
            result = rows(trace.read(trace.copper))[trace.copper]
        self.assertEqual(checked, [True])
        self.assertEqual(trace.opened, ["event", "locks", "captures"])
        self.assertEqual(result.impact.change, "CHANGED")
        self.assertEqual(result.locks, (brief.Lock("copper", None, "CHANGED"),))

    def test_exact_live_types_and_observed_withdrawal_cannot_reuse_or_reacquire_a_grant(self):
        for malformed in (True, 1.0, Decimal(1)):
            with self.subTest(equal_but_malformed=type(malformed)):
                scene = Scene(change="trace-layer")
                scene.permit_captures()
                scene.access = replace(scene.access, event=replace(scene.access.event, edge_limit=1))
                legal = scene.access
                explain = impact_trace.explain
                revoked = []

                def after_real_trace(*args, **kwargs):
                    result = explain(*args, **kwargs)
                    revoked.append("changed")
                    return result

                def resolve():
                    if revoked == ["changed"]:
                        revoked.append("observed malformed permission")
                        return replace(legal, event=replace(legal.event, edge_limit=malformed))
                    return legal  # A later restored right does not revive the old operation.

                with patch.object(impact_trace, "explain", side_effect=after_real_trace):
                    result = brief.read(brief.Query(scene.scope, legal.reader, (scene.copper,)), current=resolve,
                                        load_event=scene.event_source, load_locks=scene.lock_source,
                                        load_captures=scene.capture_source)
                self.assertEqual(revoked, ["changed", "observed malformed permission"])
                self.assertEqual(scene.opened, ["event", "locks"])
                self.assertEqual(result, brief.Brief((brief.Row(scene.copper, None,
                                                               (brief.Lock("copper", None, "CHANGED"),)),)))

        scene = Scene()
        original, preflight = scene.access, locks.preflight
        lost = []

        def after_real_preflight(*args, **kwargs):
            self.assertEqual((actual := preflight(*args, **kwargs))["permit_status"], "CURRENT")
            lost.append("ready to withdraw")
            return actual

        def resolve():
            if lost == ["ready to withdraw"]:
                lost.append("seen")
                return replace(original, lock=None)
            return original

        with patch.object(locks, "preflight", side_effect=after_real_preflight):
            result = brief.read(brief.Query(scene.scope, original.reader, (scene.placement,)), current=resolve,
                                load_event=scene.event_source, load_locks=scene.lock_source)
        self.assertEqual(lost, ["ready to withdraw", "seen"])
        self.assertEqual(rows(result)[scene.placement].impact.change, "CHANGED")
        self.assertIsNone(rows(result)[scene.placement].locks)


    def test_event_withdrawn_at_real_identity_comparison_cannot_suppress_the_local_lock(self):
        for separate_root in (False, True):
            with self.subTest(separate_root=separate_root):
                scene = Scene()
                other = Scene(other_root=separate_root)
                self.assertEqual(scene.placement, other.placement)
                self.assertEqual(scene.scope.revision, other.scope.revision)
                self.assertEqual(scene.scope.parent_revision, other.scope.parent_revision)
                self.assertEqual(scene.log.checkpoint != other.log.checkpoint, separate_root)
                scene.inputs, scene.permit = other.inputs, other.permit
                granted = replace(scene.access, write_permit=other.permit, lock=replace(
                    scene.access.lock, inputs_hash=other.inputs.fingerprint()))
                scene.access = granted
                self.assertEqual(scene.inspect()["status"], "PASS")
                intact = rows(scene.read(scene.placement))[scene.placement]
                self.assertEqual(intact.impact.change, "CHANGED")
                self.assertEqual(intact.locks, None if separate_root else (
                    brief.Lock("pose", None, "CHANGED", True, event_binding="MATCHED"),))

                withdrawn = replace(granted, event=None)
                scene.access = withdrawn
                no_event = rows(scene.read(scene.placement))[scene.placement]
                self.assertEqual(no_event, brief.Row(scene.placement, None, (brief.Lock("pose", None, "CHANGED"),)))
                scene.access = granted
                real = identity_history.History.advance
                checked = []

                def after_real_identity(book, candidate, **kwargs):
                    successor, outcome = real(book, candidate, **kwargs)
                    self.assertTrue(outcome["recorded"])
                    checked.append((book.head, successor.head))
                    scene.access = withdrawn
                    return successor, outcome

                with patch.object(identity_history.History, "advance", after_real_identity):
                    report = scene.read(scene.placement)
                self.assertTrue(checked)
                self.assertEqual(checked[0][0], other.inputs.history.head)
                self.assertEqual(rows(report)[scene.placement], no_event)
                self.assertFalse(report.authorizes_execution)
                self.assertNotIn(granted.event.event_hash, canonical(asdict(report)))
                self.assertNotIn(granted.event.checkpoint, canonical(asdict(report)))


    def test_different_pins_are_not_lock_revocation_and_cannot_release_a_join(self):
        for allowed in (True, False):
            with self.subTest(allowed=allowed):
                scene, local = Scene(other_root=True), Scene(whitelist=allowed)
                for source_scene in (scene, local):
                    book = events.EventLog.loads(source_scene.log.dumps(), expected=source_scene.log.checkpoint)
                    self.assertEqual(book.head("native"), source_scene.event.after)
                self.assertEqual(scene.placement, local.placement)
                self.assertNotEqual(scene.access.event.event_hash, local.access.lock.event_hash)
                self.assertNotEqual(scene.inputs.history.head, local.inputs.history.head)
                scene.inputs = local.inputs
                grant = replace(scene.access, lock=local.access.lock, write_permit=local.permit)
                scene.access = replace(grant, event=None)
                baseline = scene.read(scene.placement)
                expected = brief.Lock("pose", None, "CHANGED" if allowed else "VIOLATION", violations=(
                    () if allowed else ("outside_lock_scope", "outside_write_window")))
                self.assertEqual(baseline, brief.Brief((brief.Row(scene.placement, None, (expected,)),)))
                self.assertEqual(scene.opened, ["locks"])
                scene.access = grant
                active = rows(scene.read(scene.placement))[scene.placement]
                self.assertEqual(active.impact.change, "CHANGED")
                self.assertIsNone(active.locks)
                scene.opened.clear()
                archive, history = scene.log.dumps(), scene.inputs.history.dumps()
                observed = []

                def withdraw_after_real_trace(*args, **kwargs):
                    actual = explain(*args, **kwargs)
                    observed.append(actual.rows[0].outcome)
                    scene.access = replace(grant, event=None)
                    return actual

                def observe_current_preflight(*args, **kwargs):
                    self.assertIsNone(scene.access.event)
                    self.assertEqual(scene.access.lock, local.access.lock)
                    actual = check(*args, **kwargs)
                    observed.append(actual["status"])
                    return actual

                explain, check = impact_trace.explain, locks.preflight
                with patch.object(impact_trace, "explain", side_effect=withdraw_after_real_trace), patch.object(
                        locks, "preflight", side_effect=observe_current_preflight):
                    report = scene.read(scene.placement)
                self.assertEqual(observed, ["changed", "PASS" if allowed else "FAIL"])
                self.assertEqual(canonical(asdict(report)), canonical(asdict(baseline)))
                self.assertEqual(scene.opened, ["event", "locks"])
                self.assertEqual((scene.log.dumps(), scene.inputs.history.dumps()), (archive, history))

    def test_same_pin_different_real_roots_and_delayed_withdrawal_need_independent_lock_authority(self):
        for loss in ("event", "both", "other lock pin"):
            with self.subTest(loss=loss):
                scene, local = Scene(), Scene(other_root=True)
                self.assertNotEqual(scene.inputs.history.head, local.inputs.history.head)
                self.assertNotEqual(scene.scope.event_id, local.scope.event_id)
                self.assertEqual(replace(scene.scope, event_id=local.scope.event_id), local.scope)
                scene.inputs = local.inputs
                grant = replace(scene.access, lock=replace(local.access.lock, event_hash=scene.access.event.event_hash),
                                write_permit=local.permit)
                scene.access = grant
                real = identity_history.History.advance
                computed, reads = [], []

                def after_real_advance(book, candidate, **kwargs):
                    successor, outcome = real(book, candidate, **kwargs)
                    self.assertTrue(outcome["recorded"])
                    computed.append((book.head, successor.head))
                    return successor, outcome

                def current():
                    if computed:
                        reads.append(scene.access.event is not None)
                        if len(reads) == 2:
                            lock = (None if loss == "both" else replace(grant.lock, epoch="replacement")
                                    if loss == "other lock pin" else grant.lock)
                            scene.access = replace(grant, event=None, lock=lock)
                    return scene.access

                with patch.object(identity_history.History, "advance", after_real_advance):
                    report = brief.read(brief.Query(scene.scope, grant.reader, (scene.placement,)), current=current,
                                        load_event=scene.event_source, load_locks=scene.lock_source)
                self.assertEqual(reads[:2], [True, True])
                self.assertIsNone(scene.access.event)
                self.assertEqual(computed[0][0], local.inputs.history.head)
                self.assertEqual(scene.opened, ["event", "locks"])
                self.assertEqual(report, brief.Brief((brief.Row(scene.placement, None,
                                                               (brief.Lock("pose", None, "CHANGED"),)),))
                                 if loss == "event" else brief.Brief())

    def test_different_source_does_not_open_captures_or_hide_a_disjoint_lock_target(self):
        scene, local = Scene(change="trace-layer"), Scene(change="trace-layer", other_root=True)
        scene.permit_captures()
        scene.inputs = local.inputs
        self.assertNotEqual(scene.access.event.event_hash, local.access.lock.event_hash)
        scene.access = replace(scene.access, write_permit=local.permit, lock=local.access.lock)
        report = rows(scene.read(scene.copper, scene.placement))
        self.assertEqual(report[scene.copper].impact.change, "CHANGED")
        self.assertIsNone(report[scene.copper].locks)
        self.assertEqual(scene.opened, ["event", "locks"])
        scene.opened.clear()
        event = replace(scene.access.event, targets=(scene.copper,), visible=(scene.copper,))
        scene.access = replace(scene.access, event=event)
        report = rows(scene.read(scene.copper, scene.placement))
        self.assertEqual(report[scene.placement], brief.Row(scene.placement, None,
                                                           (brief.Lock("pose", None, "UNCHANGED"),)))
        self.assertIsNone(report[scene.copper].locks)
        self.assertEqual(scene.opened, ["event", "locks"])

    def test_unproven_lock_pin_does_not_become_local_evidence_after_event_withdrawal(self):
        scene, local = Scene(), Scene(other_root=True)
        # Keep the original lock grant. Loading a genuine view from another
        # native branch is not evidence for its independently pinned input.
        scene.inputs = local.inputs
        real = impact_trace.explain
        verified = []

        def after_real_trace(*args, **kwargs):
            answer = real(*args, **kwargs)
            verified.append(answer.rows[0].outcome)
            scene.access = replace(scene.access, event=None)
            return answer

        with patch.object(impact_trace, "explain", side_effect=after_real_trace):
            result = scene.read(scene.placement)
        self.assertEqual(verified, ["changed"])
        self.assertEqual(scene.opened, ["event", "locks"])
        self.assertEqual(result, brief.Brief((brief.Row(scene.placement),)))


    def test_unavailable_or_wrong_event_evidence_cannot_erase_an_independently_proved_lock(self):
        for allowed in (True, False):
            with self.subTest(allowed=allowed):
                scene, local = Scene(other_root=True), Scene(whitelist=allowed)
                self.assertEqual(scene.placement, local.placement)
                self.assertNotEqual(scene.access.event.event_hash, local.access.lock.event_hash)
                self.assertNotEqual(scene.inputs.history.head, local.inputs.history.head)
                scene.inputs = local.inputs
                grant = replace(scene.access, lock=local.access.lock, write_permit=local.permit)
                scene.access = replace(grant, event=None)
                baseline = rows(scene.read(scene.placement))[scene.placement]
                self.assertIsNotNone(baseline.locks)
                self.assertEqual(baseline.locks[0].state, "CHANGED" if allowed else "VIOLATION")
                self.assertIsNone(baseline.locks[0].approved_edit)
                real = events.EventLog.loads(scene.log.dumps(), expected=grant.event.checkpoint)
                incomplete = events.EventLog(scene.event.before)
                incomplete = events.EventLog.loads(incomplete.dumps(), expected=incomplete.checkpoint)
                self.assertEqual(incomplete.events, ())
                other_pin = replace(grant.event, event_hash="a" * 64)
                variants = (
                    (incomplete, grant.event),  # Real archive cannot prove the requested sequence or record.
                    (incomplete, other_pin),    # Another unavailable pin cannot change authorized output.
                    (real, other_pin),          # Even a correct archive is not proof of the wrong exact event pin.
                )
                expected = replace(baseline, impact=brief.Impact("UNKNOWN", "UNKNOWN"))
                for archive, right in variants:
                    scene.opened.clear()
                    scene.log = archive
                    scene.access = replace(grant, event=right)
                    bytes_before, history_before = archive.dumps(), scene.inputs.history.dumps()
                    report = scene.read(scene.placement)
                    self.assertEqual(report, brief.Brief((expected,)))
                    self.assertEqual(scene.opened, ["event", "locks"])
                    self.assertEqual((archive.dumps(), scene.inputs.history.dumps()), (bytes_before, history_before))
                    reply = canonical(asdict(report))
                    self.assertNotIn(right.event_hash, reply)
                    self.assertNotIn(right.checkpoint, reply)

    def test_same_native_evidence_on_different_exact_events_does_not_transfer_the_permit(self):
        for edit, key in (("move", "placement"), ("trace-layer", "copper")):
            with self.subTest(edit=edit):
                scene = Scene(change=edit)
                scene.permit_captures()
                target = getattr(scene, key)
                current, gate = scene.access, scene.inspect()
                self.assertEqual((gate["status"], gate["permit_status"]), ("PASS", "CURRENT"))
                prior = scene.event
                h1, d = scene.inputs.history, scene.inputs.candidate
                h2, verified = h1.advance(d)
                self.assertTrue(verified["recorded"])
                left, right = (NativeReadback(book, book.head, capture, capture.fingerprint())
                               for book, capture in ((h1, scene.captures.before), (h2, scene.captures.after)))
                second = events.EventLog(left.snapshot())
                alternate, _ = record_commit(second, left, right, kind="native_readback",
                                             operation_id="separate-operation", cause_id="separate-cause",
                                             sequence=1, parent_event_id=None)
                scene.log = events.EventLog.loads(second.dumps(), expected=second.checkpoint)
                self.assertEqual((alternate.before, alternate.after), (prior.before, prior.after))
                self.assertNotEqual(alternate.event_id, prior.event_id)
                scene.scope = replace(scene.scope, event_id=alternate.event_id)
                alternate_sha = sha256(alternate.dumps().encode("utf-8")).hexdigest()
                self.assertNotEqual(alternate_sha, current.lock.event_hash)
                new_event = replace(current.event, event_hash=alternate_sha, checkpoint=scene.log.checkpoint)
                scene.access = replace(current, scope=scene.scope, event=new_event)
                fact = rows(scene.read(target))[target]
                self.assertEqual(fact.impact.change, "CHANGED")
                self.assertEqual(fact.locks, (brief.Lock("pose" if edit == "move" else "copper", None, "CHANGED"),))
                self.assertEqual(scene.opened, ["event", "locks"])

                scene.opened.clear()
                scene.access = replace(scene.access, lock=replace(current.lock, event_hash=alternate_sha))
                same = rows(scene.read(target))[target]
                self.assertEqual(same.locks[0].event_binding, "MATCHED")
                self.assertTrue(same.locks[0].approved_edit)
                self.assertEqual(scene.opened, ["event", "locks"] + (["captures"] if key == "copper" else []))

    def test_verified_graph_without_comparable_identity_fact_is_not_a_conflict_or_an_approval(self):
        for stamped in ("absent", "explicit missing", "unqualified digest"):
            with self.subTest(stamped=stamped):
                scene = Scene()
                # The intact before snapshot and all placement facts come from
                # real native readback, but the archived after identity is incomplete.
                after = scene.event.after
                token = after.index()["identity-head"]
                facts = tuple(f for f in after.facts if f != token)
                if stamped == "explicit missing":
                    facts += (replace(token, value_ref="missing"),)
                elif stamped == "unqualified digest":
                    facts += (replace(token, depends_on=None),)
                event = replace(scene.event, after=replace(after, facts=facts))
                log = events.EventLog(event.before)
                self.assertIn(scene.placement, log.append(event).changed_ids)
                scene.log = events.EventLog.loads(log.dumps(), expected=log.checkpoint)
                exact_sha = sha256(event.dumps().encode("utf-8")).hexdigest()
                scene.access = replace(scene.access, event=replace(scene.access.event, event_hash=exact_sha,
                                       checkpoint=scene.log.checkpoint),
                                       lock=replace(scene.access.lock, event_hash=exact_sha))
                self.assertNotEqual(event.after, after)
                self.assertEqual(scene.inspect()["status"], "PASS")
                observed = rows(scene.read(scene.placement))[scene.placement]
                self.assertEqual(observed.impact.change, "CHANGED")
                self.assertEqual(observed.locks, (brief.Lock("pose", None, "CHANGED"),))


if __name__ == "__main__":
    unittest.main()
