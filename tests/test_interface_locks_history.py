"""R02-01：合成的跨版接口锁预检；没有 EDA 或现场写路径。"""
from dataclasses import replace
import json
import unittest

from forgepcb.boundary import Boundary, Fact, Operation
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Migration, Revision
from forgepcb.interface_locks import (Binding, Copper, Device, Edit, InterfaceView, Intent, LockSet,
                                     Net, PinLock, Pose, Signal, WritePermit, preflight)


PATH = ("main",)
KEY = PATH, "jack"
A, B = (*KEY, "01"), (*KEY, "1")


def part_view(view, **changes):
    part = replace(view.logical.components[0], **changes)
    key = part.instance, part.native_id
    return replace(view, logical=replace(view.logical, components=(part,)),
                   poses={key: next(iter(view.poses.values()))},
                   devices={key: next(iter(view.devices.values()))},
                   external={(*key, k[2]): v for k, v in view.external.items()})


class HistoryLockTests(unittest.TestCase):
    def setUp(self):
        port = Component(*KEY, "s", "J7", "pair", {"01": Pin("a"), "1": Pin("b")})
        logical = Snapshot("p", {"s": "图"}, {"a": "IO", "b": "IO"}, (port,))
        self.a = Signal("request", "in", 3300, "high_z", "D", "v1")
        self.b = Signal("reply", "out", 3300, "low", "D", "v1")
        self.track = Copper("a", "window", "top", "trace", "none", "pads1")
        self.pose = Pose(1, 2, 90000, "front")
        self.device = Device("P", "pair", "map", "fit")
        self.old = InterfaceView(logical, "r1", "boot", "origin:1", {KEY: self.pose},
                                 {KEY: self.device}, {"a": self.a, "b": self.b},
                                 {"t": self.track, "u": self.track}, {A: self.a, B: self.b})
        self.new = replace(self.old, revision="r2", source="proposal:2")
        self.history = History.bootstrap(Revision("r1", 1, None, logical))
        self.head = self.history.head
        self.pid = self.history.bindings(self.head)[0]["persistent_id"]
        self.x, self.y = (PATH, self.pid, "01"), (PATH, self.pid, "1")
        intent = Intent("p", "r1", "boot", "task", "cable",
                        {self.x: PinLock("a", self.a), self.y: PinLock("b", self.b)}, ())
        self.base = LockSet(self.head, self.old.fingerprint(), intent)
        self.fact = Fact("permissions", "write", "allowed", "confirmed", "approval",
                         "owner", ("boot",), "change", "before_write")
        self.limits = Boundary("p", "r1", (self.fact,))
        self.rename = part_view(self.new, ref="J9")
        self.edit = Edit("ref", self.pid, "J7", "J9", PATH)

    def locks(self, *edits):
        return replace(self.base, intent=replace(self.base.intent, allowed=edits))

    def permit(self, locks, after, proofs=()):
        return WritePermit(locks.parent, "boot", Operation.WRITE,
                           locks.scope_hash(after, trusted_migrations=proofs),
                           "approval", "owner", 10, 20, False)

    def review(self, after, locks, **override):
        args = dict(before=self.old, history=self.history, limits=self.limits,
                    candidate=Revision("r2", 2, self.head, after.logical), now=10)
        args.update(override)
        prior = args["history"].dumps()
        result = preflight(after=after, locks=locks, **args)
        self.assertEqual(args["history"].dumps(), prior)
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["authorizes_execution"])
        self.assertEqual(result["physical_verification"], "UNKNOWN")
        json.dumps(result, allow_nan=False)
        return result

    def approved(self, after, *edits, **override):
        locks = self.locks(*edits)
        permit = self.permit(locks, after, override.get("trusted_migrations", ()))
        return self.review(after, locks, permit=permit, **override)

    def test_display_only_still_requires_exact_authority(self):
        limits = replace(self.limits, facts=())
        result = self.review(self.new, self.base, limits=limits)
        self.assertEqual((result["status"], result["permission"]), ("PASS", "HOLD"))
        self.assertEqual(result["pins"][0]["persistent_id"], self.pid)
        proposal = replace(self.rename, logical=replace(
            self.rename.logical, pages={"s": "new"}, nets={"a": "", "b": "IO"}))
        edits = (self.edit, Edit("net_name", "a", "IO", ""), Edit("page_name", "s", "图", "new"))
        result = self.approved(proposal, *edits)
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["electrical_change"])
        self.assertEqual(result["identity"]["endpoint_changes"], [])
        self.assertIn("outside_whitelist", self.approved(proposal, self.edit)["blockers"])
        self.assertIn("missing_permit", self.review(proposal, self.locks(*edits))["blockers"])
        for wrong in (replace(self.edit, object_id="jack"), replace(self.edit, instance=("other",))):
            self.assertNotEqual(self.approved(self.rename, wrong)["status"], "PASS")

    def test_write_fact_and_live_scope_both_required(self):
        locks = self.locks(self.edit)
        grant = self.permit(locks, self.rename)
        for field, value in (("revoked", True), ("granted_at", 11), ("expires_at", 10),
                             ("parent", replace(self.head, digest="0"*64)), ("source", "other"),
                             ("decider", "other"), ("operation", Operation.REUSE),
                             ("operation", Operation.PUBLISH), ("mode", "run"), ("scope_hash", "bad")):
            result = self.review(self.rename, locks, permit=replace(grant, **{field: value}))
            self.assertEqual(result["status"], "FAIL", field)
        with self.assertRaises(ValueError):
            self.review(self.rename, locks, permit=grant, now=True)
        for fact in (replace(self.fact, state="proposed"), replace(self.fact, value="forbidden"),
                     replace(self.fact, key="publish"), replace(self.fact, modes=("run",)),
                     replace(self.fact, source="different")):
            result = self.review(self.rename, locks, permit=grant,
                                 limits=replace(self.limits, facts=(fact,)))
            self.assertNotEqual(result["status"], "PASS")
        for intent in (replace(locks.intent, source="new"), replace(locks.intent, interface_source="new"),
                       replace(locks.intent, allowed=(self.edit, Edit("page_name", "s", "图", "new")))):
            result = self.review(self.rename, replace(locks, intent=intent), permit=grant)
            self.assertIn("permit_scope", result["blockers"])
        self.assertIn("permit_scope", self.review(replace(self.rename, source="other"),
                                                  locks, permit=grant)["blockers"])

    def test_stationary_same_count_swap_despite_exact_net_permission(self):
        swapped = part_view(self.new, pins={"01": Pin("b"), "1": Pin("a")})
        edits = (Edit("net", "a", Net(self.a, (self.x,)), Net(self.a, (self.y,))),
                 Edit("net", "b", Net(self.b, (self.y,)), Net(self.b, (self.x,))))
        result = self.approved(swapped, *edits)
        self.assertEqual(result["blockers"], ["pinout"])
        self.assertTrue(all(c["whitelisted"] for c in result["changes"]))
        self.assertEqual([p["status"] for p in result["pins"]], ["FAIL", "FAIL"])
        self.assertEqual([p["pin"] for p in result["pins"]], ["01", "1"])

    def test_external_per_pin_and_net_are_separate_observations(self):
        for key, value in (("role", "other"), ("direction", "out"), ("voltage_mv", 1800),
                           ("power_domain", "D2"), ("reset", "low"), ("compatibility", "v2")):
            changed = replace(self.a, **{key: value})
            result = self.approved(replace(self.new, external={A: changed, B: self.b}))
            self.assertEqual(result["blockers"], ["pinout"])
            self.assertTrue(result["electrical_change"])
            result = self.approved(replace(self.new, signals={"a": changed, "b": self.b}),
                                   Edit("net", "a", Net(self.a, (self.x,)), Net(changed, (self.x,))))
            self.assertIn("external_net_signal", result["blockers"])
        self.assertIn("external_coverage", self.approved(replace(self.new, external={A: self.a}))["blockers"])
        # 两个物理针共用一条网，但逐针契约不同，即使没有网级变化也可检出。
        shared = part_view(self.old, pins={"01": Pin("a"), "1": Pin("a")})
        history = History.bootstrap(Revision("r1", 1, None, shared.logical))
        intent = replace(self.base.intent, pinout={self.x: PinLock("a", self.a), self.y: PinLock("a", self.b)})
        locks = LockSet(history.head, shared.fingerprint(), intent)
        for external, expected in ((shared.external, "PASS"), ({A: self.b, B: self.a}, "FAIL")):
            after = replace(shared, revision="r2", external=external)
            result = self.review(after, locks, before=shared, history=history,
                                 candidate=Revision("r2", 2, history.head, after.logical))
            self.assertEqual(result["status"], expected)

    def test_independent_pose_package_and_copper_locks(self):
        moved = replace(self.pose, face="back")
        part = replace(self.device, package="triple", pin_map="map-2")
        copper = replace(self.track, geometry="new")
        proposal = replace(part_view(self.new, package="triple"), devices={KEY: part}, poses={KEY: moved},
                           copper={"t": copper, "u": self.track})
        edits = (Edit("pose", self.pid, self.pose, moved, PATH),
                 Edit("device", self.pid, self.device, part, PATH), Edit("copper", "t", self.track, copper))
        self.assertEqual(self.approved(proposal, *edits)["status"], "PASS")
        for i in range(len(edits)):
            result = self.approved(proposal, *edits[:i], *edits[i+1:])
            self.assertEqual(result["blockers"], ["outside_whitelist"])
        for field in ("layer", "region", "hole", "connectivity", "net_id", "geometry"):
            actual = replace(copper, **{field: "b"})
            other = replace(proposal, copper={"t": actual, "u": self.track})
            self.assertEqual(self.approved(other, *edits)["status"], "FAIL", field)
        self.assertNotEqual(self.approved(replace(proposal, copper={"u": copper}), *edits)["status"], "PASS")

    def test_checked_copper_does_not_expand_write_scope(self):
        checked = replace(self.fact, group="mechanical", key="compare:u")
        limits = replace(self.limits, facts=(self.fact, checked))
        next_track = replace(self.track, geometry="revised")
        edit = Edit("copper", "t", self.track, next_track)
        proposal = replace(self.new, copper={"t": next_track, "u": next_track})
        result = self.approved(proposal, edit, limits=limits, require=(("mechanical", "compare:u"),))
        self.assertEqual(result["permission"], "COMPARABLE")
        self.assertEqual(result["blockers"], ["outside_whitelist"])
        self.assertEqual([(c["object_id"], c["whitelisted"]) for c in result["changes"]],
                         [("t", True), ("u", False)])
        result = self.approved(self.rename, self.edit, require=(("mechanical", "compare:u"),))
        self.assertIn("write_unconfirmed", result["blockers"])

    def test_stale_fork_and_missing_facts(self):
        for args in (dict(limits=replace(self.limits, project_id="wrong")),
                     dict(limits=replace(self.limits, revision="past")),
                     dict(before=replace(self.old, mode="run")), dict(before=replace(self.old, copper={})),
                     dict(candidate=Revision("r2", 2, self.head, self.new.logical)),
                     dict(candidate=Revision("r2", 3, self.head, self.rename.logical)),
                     dict(candidate=Revision("r2", 2, replace(self.head, digest="a"*64), self.rename.logical))):
            self.assertNotEqual(self.approved(self.rename, self.edit, **args)["status"], "PASS")
        fork = part_view(self.old, ref="J99")
        locks = replace(self.base, baseline_hash=fork.fingerprint())
        self.assertEqual(self.review(self.new, locks, before=fork)["status"], "STALE")
        for proposed in (replace(self.new, devices={}), replace(self.new, poses={}),
                         part_view(self.new, pins={"1": Pin("b"), "01": Pin(None, "unresolved")})):
            self.assertNotEqual(self.approved(proposed)["status"], "PASS")

    def test_untrusted_replacement_or_self_claimed_alias_cannot_rebind(self):
        for proposed in (part_view(self.new, native_id="new"),
                         part_view(self.new, native_id="new", aliases=("jack",)),
                         part_view(self.new, aliases=("fake",))):
            result = self.approved(proposed)
            self.assertFalse(result["identity"]["recorded"])
            self.assertEqual(result["blockers"], ["identity"])

    def test_cold_chain_and_recycled_native_need_evidence_and_fresh_approval(self):
        migrated = part_view(self.new, native_id="new")
        rev = Revision("r2", 2, self.head, migrated.logical)
        proof = Migration(self.head, rev.fingerprint(), PATH, "jack", "new", "receipt:2")
        edit = Edit("binding", self.pid, Binding("jack", ()), Binding("new", ()), PATH)
        self.assertIn("outside_whitelist", self.approved(migrated, trusted_migrations=(proof,))["blockers"])
        locks = self.locks(edit)
        grant = self.permit(locks, migrated, (proof,))
        result = self.review(migrated, locks, trusted_migrations=(proof,), permit=grant)
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["electrical_change"])
        h2, _ = self.history.advance(rev, trusted_migrations=(proof,))
        history = History.loads(h2.dumps(), expected=h2.head)
        recycled = replace(self.old, revision="r3", source="proposal:3")
        r3 = Revision("r3", 3, h2.head, recycled.logical)
        current = LockSet(h2.head, migrated.fingerprint(),
                          replace(locks.intent, parent_revision="r2",
                                  allowed=(replace(edit, before=edit.after, after=edit.before),)))
        args = dict(history=history, before=migrated, candidate=r3,
                    limits=replace(self.limits, revision="r2"))
        self.assertEqual(self.review(recycled, locks, permit=grant, **args)["status"], "STALE")
        result = self.review(recycled, current, permit=self.permit(current, recycled), **args)
        self.assertEqual(result["blockers"], ["identity"])
        self.assertEqual(result["identity"]["ambiguities"][0]["basis"], "historical_native_reuse")
        proofs = (Migration(h2.head, r3.fingerprint(), PATH, "new", "jack", "receipt:3"),)
        result = self.review(recycled, current, trusted_migrations=proofs, permit=grant, **args)
        self.assertIn("permit_scope", result["blockers"])
        result = self.review(recycled, current, trusted_migrations=proofs,
                             permit=self.permit(current, recycled, proofs), **args)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["identity"]["mappings"][0]["persistent_id"], self.pid)

    def test_previously_attested_alias_still_needs_exact_binding_edit(self):
        parent = part_view(self.old, aliases=("spare",))
        h = History.bootstrap(Revision("r1", 1, None, parent.logical))
        after = part_view(self.new, native_id="spare", aliases=("jack",))
        args = dict(history=h, before=parent, candidate=Revision("r2", 2, h.head, after.logical))
        locks = LockSet(h.head, parent.fingerprint(), self.base.intent)
        result = self.review(after, locks, permit=self.permit(locks, after), **args)
        self.assertEqual(result["identity"]["mappings"][0]["basis"], "recorded_alias")
        self.assertIn("outside_whitelist", result["blockers"])
        change = Edit("binding", self.pid, Binding("jack", ("spare",)), Binding("spare", ("jack",)), PATH)
        fresh = replace(locks, intent=replace(locks.intent, allowed=(change,)))
        positive = self.review(after, fresh, permit=self.permit(fresh, after), **args)
        self.assertEqual(positive["status"], "PASS")
        self.assertEqual(positive["permit_status"], "CURRENT")
        self.assertEqual(positive["changes"][0]["object_id"], self.pid)

    def test_permit_cannot_follow_native_id_reassigned_to_other_persistent_object(self):
        first = self.old.logical.components[0]
        second = replace(first, native_id="other", ref="J9")
        key = PATH, "other"
        parent = replace(self.old, logical=replace(self.old.logical, components=(first, second)),
                         poses={KEY: self.pose, key: self.pose}, devices={KEY: self.device, key: self.device})
        h = History.bootstrap(Revision("r1", 1, None, parent.logical))
        # 新 jack 是旧 other，外部接口应跟随旧 jack 到 new。
        replacement = replace(second, native_id="jack", ref="J10")
        migrated = replace(first, native_id="new")
        logical = replace(parent.logical, components=(replacement, migrated))
        child = Revision("r2", 2, h.head, logical)
        proofs = tuple(Migration(h.head, child.fingerprint(), PATH, a, b, "receipt:"+b)
                       for a, b in (("jack", "new"), ("other", "jack")))
        other = h.bindings(h.head)[1]["persistent_id"]
        edits = (Edit("binding", self.pid, Binding("jack", ()), Binding("new", ()), PATH),
                 Edit("binding", other, Binding("other", ()), Binding("jack", ()), PATH),
                 Edit("ref", self.pid, "J7", "J10", PATH))
        locks = LockSet(h.head, parent.fingerprint(), self.locks(*edits).intent)
        after = replace(self.new, logical=logical, poses={KEY: self.pose, (PATH, "new"): self.pose},
                        devices={KEY: self.device, (PATH, "new"): self.device},
                        external={(PATH, "new", "01"): self.a, (PATH, "new", "1"): self.b})
        args = dict(history=h, before=parent, candidate=child, trusted_migrations=proofs)
        result = self.review(after, locks, permit=self.permit(locks, after, proofs), **args)
        self.assertEqual(result["blockers"], ["outside_whitelist"])
        self.assertEqual([c["object_id"] for c in result["changes"] if not c["whitelisted"]], [other])
        fresh = replace(locks, intent=self.locks(*edits[:2], Edit("ref", other, "J9", "J10", PATH)).intent)
        positive = self.review(after, fresh, permit=self.permit(fresh, after, proofs), **args)
        self.assertEqual(positive["status"], "PASS")
