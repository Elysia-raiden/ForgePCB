"""Z08: 真预留、R02、R03b、P02/P03 入口；不触碰板文件。"""
from copy import deepcopy
from dataclasses import replace
import unittest
from unittest.mock import patch

from forgepcb import events, grid, knowledge as k, workflow as w
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PhysicalReadback, Placed, PadEnd, Trace
from forgepcb.identity_history import Revision
from forgepcb.knowledge_store import Archive, Current
from forgepcb.project import digest
from forgepcb.receipts import CheckResult
from forgepcb.task_context_access import Version
from forgepcb.task_context import Capture, Task as ReadTask
import test_interface_locks_history as r02
from test_task_context import access, approved_access, fixture, keys_for, prepared, source


V = Version("demo", "r1", digest("actual"), "run")
RULE = source("hard-contract")
NEED = w.Need("return_path", "cross-domain", RULE)


def pad(pin, net, x, y, layer):
    return dict(num=pin, net=net, boardAt=[x, y], width=20, height=20, layer=layer,
                hole=None, shape="rect")


def reservation(via=False, *, obstacle=True):
    part = dict(instance=("root",), native_id="port", pads=[pad("01", "A", 80, 100, 1)])
    bottom = dict(instance=("root",), native_id="other",
                  pads=[pad("1", "B", 150 if obstacle else 230, 100, 2)])
    endpoint = grid.EscapeEndpoint("01", "A", 1, (80, 100), (1, 0), 7, (150, 100), via)
    plan = grid.EscapePlan(("root",), "port", (endpoint,))
    return w.Reservation(V, dict(width=300, height=210, layers=2), (part, bottom),
                         {"A": 8, "B": 8}, grid.Rules(), plan, source("small-pad-window"), True)


def task(*, row=None, version=V, action="review", needs=(), **changes):
    fields = dict(id="r", version=version, stage="pcb-routing", domain="interface-io",
                  goal="保留端部合法通道", action=action, allowed=(row.object_id,) if row else ("rail",),
                  protected=(), proposal=row.fingerprint if row else digest("proposal"),
                  needs=needs, basis=RULE, budget_bytes=4500, specialists=("assembly",),
                  global_tags=("original-goal",))
    return w.Task(**(fields | changes))


def skills(t):
    refs = tuple(w.Skill(kind, name, "1.0", digest([kind, name])) for kind, name in (
        ("behavior", "engineering"), ("stage", t.stage), ("domain", t.domain),
        ("specialist", "assembly"), ("global", "original-goal"), ("domain", "unrelated")))
    return w.SkillAccess(t.version, refs, refs, 1, 100)


def native_for(locks_fixture, *, pose=None, traces=()):
    row = PhysicalReadback(locks_fixture.head, source("physical"), None, None,
                           (Placed(locks_fixture.pid, pose or locks_fixture.pose),), traces)
    return NativeReadback(locks_fixture.history, locks_fixture.head, row, row.fingerprint())

def card(t, **changes):
    return w.card(t, **(dict(current=t.version, now=10, actor="operator") | changes))


def receipt(t, n=NEED, **changes):
    return CheckResult(**(dict(revision=t.version.revision, check_id=n.check, scope=n.scope,
                              execution="COMPLETED", verdict="PASS", evidence=("local:evidence",),
                              input_hash=t.check_input(n)) | changes))


class WorkflowTests(unittest.TestCase):
    def test_z08_corridor_is_not_required_drill(self):
        for required, obstructed, accepted in ((False, True, True), (True, True, False), (True, False, True)):
            candidate = reservation(required, obstacle=obstructed)
            t = task(row=candidate, action="reserve")
            before = deepcopy(candidate)
            with patch("forgepcb.workflow.escape.add_reservations", wraps=w.escape.add_reservations) as oracle:
                got = card(t, reservation=candidate, skills=skills(t))
            self.assertEqual(candidate, before)
            self.assertEqual(oracle.call_count, 1)
            self.assertEqual(got["status"], "READY" if accepted else "HOLD")
            self.assertEqual(got["next_action"], "continue_readonly" if accepted else "revise_proposal")
            self.assertFalse(got["write_authorized"])
            self.assertEqual(got["differences"][0]["actual_copper"], "UNKNOWN")
            if accepted:
                diff = got["differences"][0]
                self.assertEqual((diff["corridors"], diff["required_via_locations"]), (1, int(required)))
                self.assertEqual(diff["source"]["reference"], "small-pad-window")

    def test_gates_independent_of_five_skill_classes_versions_and_permissions(self):
        candidate = reservation()
        t = task(row=candidate, action="reserve", needs=(NEED,))
        pack = skills(t)
        for enabled in (pack, replace(pack, expires=10), replace(pack, withdrawn=True), None,
                        replace(pack, available=tuple(replace(s, version="2") for s in pack.available))):
            with self.subTest(enabled=enabled):
                held = card(t, reservation=candidate, skills=enabled)
                self.assertEqual(held["status"], "HOLD")
                self.assertEqual(held["blockers"][0]["check"], "return_path")
                self.assertEqual(held["differences"][0]["verdict"], "PASS")
                ok = card(t, reservation=candidate, skills=enabled, receipts=(receipt(t),))
                self.assertEqual(ok["status"], "READY")
                self.assertEqual(ok["hard_limit_source"], held["hard_limit_source"])
                self.assertEqual(tuple(x["kind"] for x in ok["skill_refs"]), w.CLASSES if enabled is pack else ())
                self.assertEqual(ok["specialists"], ("assembly",))
                self.assertEqual(ok["global_tags"], ("original-goal",))
                self.assertNotIn("unrelated", repr(ok))
        for invalid in (replace(receipt(t), gap="missing coverage"), replace(receipt(t), revision="earlier"),
                        replace(receipt(t), input_hash=digest("missing")), replace(receipt(t), scope="foreign")):
            self.assertEqual(card(t, reservation=candidate, receipts=(invalid,))["status"], "HOLD")
        wrong = replace(candidate, observed=replace(V, fingerprint=digest("new")))
        self.assertEqual(card(t, reservation=wrong)["differences"][0]["verdict"], "UNKNOWN")
        self.assertEqual(card(t, reservation=candidate, current=wrong.observed)["status"], "HOLD")

    def test_real_r02_live_lock_change_asks_user_only_for_that_action(self):
        fixture = r02.HistoryLockTests()
        fixture.setUp()
        native = native_for(fixture)
        old_version = Version("p", "r1", native.snapshot().fingerprint, "boot")
        old, new = fixture.old, fixture.new
        # Permit for the exact candidate still cannot waive changed external meaning.
        changed = replace(new, external={r02.A: replace(fixture.a, voltage_mv=1800), r02.B: fixture.b})
        specs = ((changed, fixture.base, "HOLD", "ask_user"),
                 (new, fixture.base, "READY", "continue_readonly"),
                 (fixture.rename, fixture.locks(fixture.edit), "READY", "continue_readonly"))
        prior = fixture.history.dumps()
        for after, lockset, expected, action in specs:
            candidate = Revision("r2", 2, fixture.head, after.logical)
            change = w.Change(old_version, old, after, lockset, fixture.limits, fixture.history,
                              candidate, native, fixture.permit(lockset, after))
            t = task(version=old_version, action="change", allowed=(fixture.pid,), proposal=change.fingerprint)
            reports = card(t, change=change)
            self.assertEqual((reports["status"], reports["next_action"]), (expected, action))
            self.assertEqual(reports["differences"][0]["source"], "cable")
            if action == "ask_user":
                self.assertEqual(reports["differences"][0]["pins"][0]["pin"], "01")
            if after == fixture.rename:
                self.assertEqual(reports["differences"][0]["permit_status"], "CURRENT")
                denied = card(t, change=replace(change, permit=None))
                self.assertEqual(denied["status"], "HOLD")
                self.assertIn("missing_permit", denied["differences"][0]["blockers"])
            self.assertFalse(reports["write_authorized"])
        self.assertEqual(prior, fixture.history.dumps())
        self.assertEqual(card(task())["next_action"], "continue_readonly")

    def test_sealed_p02_same_identity_stale_r02_pose_and_exact_control(self):
        f = r02.HistoryLockTests()
        f.setUp()
        pose40 = replace(f.pose, x_nm=40000)
        pose50 = replace(f.pose, x_nm=50000)
        native = native_for(f, pose=pose50)
        capture = Capture(native, "board", "public")
        _, version, stamp = capture.prepare("boot")
        pkey = "placement/" + f.pid
        query = ReadTask(version, "inspect", "read", (pkey,))
        grant = access(version, query.selector, (pkey, "component/" + f.pid))
        data = w.Read(query, capture, stamp, approved_access(query, capture, version, stamp, grant))
        self.assertEqual(w.read_context(data, version, now=10)["status"], "CONTEXT")
        for pose, verdict in ((pose40, "HOLD"), (pose50, "READY")):
            before = replace(f.old, poses={r02.KEY: pose})
            after = replace(f.rename, poses={r02.KEY: pose})
            lockset = replace(f.locks(f.edit), baseline_hash=before.fingerprint())
            candidate = Revision("r2", 2, f.head, after.logical)
            permit = f.permit(lockset, after)
            pre = r02.preflight(before, after, lockset, f.limits, history=f.history,
                                candidate=candidate, now=10, permit=permit)
            self.assertEqual(pre["status"], "PASS")  # 同身份、R02 局部一致不能冒充当前原生位姿
            change = w.Change(version, before, after, lockset, f.limits, f.history, candidate, native, permit)
            work = task(version=version, action="change", allowed=(f.pid, pkey), proposal=change.fingerprint)
            got = card(work, read=data, change=change)
            self.assertEqual(got["status"], verdict)
            self.assertFalse(got["write_authorized"])
            if verdict == "HOLD":
                self.assertIn("native_pose_mismatch", got["differences"][0]["blockers"])
                missing = replace(change, readback=native_for(f, pose=pose40))
                self.assertEqual(card(work, read=data, change=missing)["status"], "HOLD")
        independent = task(version=version, allowed=(pkey,), context_required=True)
        self.assertEqual(card(independent, read=data)["status"], "READY")

    def test_r02_native_footprint_and_copper_where_supported(self):
        f = r02.HistoryLockTests()
        f.setUp()
        trace = Trace("t", "a", "top", 200, ((0, 0), (100, 0)), (PadEnd(f.pid, "01"),), ())
        locked = w.trace_lock(trace, region="window")
        native = native_for(f, traces=(trace,))
        v = Version("p", "r1", native.snapshot().fingerprint, "boot")
        for device, copper, reason in (
                (f.device, locked, None),
                (replace(f.device, package="wrong"), locked, "native_package_mismatch"),
                (f.device, replace(locked, geometry=digest("old copper")), "native_copper_mismatch")):
            before = replace(f.old, devices={r02.KEY: device}, copper={"t": copper})
            after = replace(f.new, devices=before.devices, copper=before.copper)
            lockset = replace(f.base, baseline_hash=before.fingerprint())
            change = w.Change(v, before, after, lockset, f.limits, f.history,
                              Revision("r2", 2, f.head, after.logical), native)
            got = card(task(version=v, action="change", proposal=change.fingerprint), change=change)
            self.assertEqual(got["status"], "HOLD" if reason else "READY")
            if reason:
                self.assertIn(reason, got["differences"][0]["blockers"])
            self.assertFalse(got["write_authorized"])

    def test_p02_p03_bound_read_tracks_full_gaps_and_budget(self):
        capture, *ids = fixture()
        query, v, stamp = prepared(capture)
        grants = access(v, query.selector, keys_for(capture, *ids))
        frame = dict(coordinate_ref="board-top", units="nm",
                     axes=dict(x="right", y="down", layers="top_to_bottom"),
                     layer_order=["top", "core", "ref"])
        data = w.Read(query, capture, stamp, approved_access(query, capture, v, stamp, grants), frame)
        selected = w.read_context(data, v, now=10)
        self.assertEqual(selected["status"], "CONTEXT")
        self.assertGreater(selected["counts"]["omitted"], 0)
        self.assertEqual(selected["representation"]["frame"]["units"], "nm")
        t = task(version=v, action="review", allowed=query.objects, context_required=True)
        read_task = replace(query, action="read")
        read_scope = access(v, read_task.selector, keys_for(capture, *ids))
        result = card(t, read=replace(data, task=read_task,
                                     access=approved_access(read_task, capture, v, stamp, read_scope)))
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["evidence_refs"][0]["check"], "p02/p03")
        self.assertNotIn("representation", repr(result))
        next_page = w.read_context(data, v, now=10, cursor=selected["cursor"])
        self.assertEqual(next_page["selection_digest"], selected["selection_digest"])
        restricted_scope = access(v, query.selector, query.objects)
        restricted = replace(data, access=approved_access(query, capture, v, stamp, restricted_scope))
        self.assertEqual(w.read_context(restricted, v, now=10)["status"], "UNKNOWN")
        for wrong in (replace(data, stamp=digest("other-capture")),
                      replace(data, access=replace(data.access, withdrawn=True)),
                      replace(data, access=grants)):
            self.assertEqual(w.read_context(wrong, v, now=10)["status"], "DENIED")
        self.assertEqual(card(t, read=data, actor="other")["status"], "HOLD")

    def test_r03b_advisory_only_and_denied_evidence_cannot_pass(self):
        snapshot = events.Snapshot("demo", "r1", "logical", (events.Fact("rail", "1", ()),))
        version = replace(V, fingerprint=snapshot.fingerprint)
        log = events.EventLog(snapshot)
        ctx = k.Context("demo", "r1", "local", "run", "p1", "D-A", "fit")
        manual = source("synthetic-private")
        good = k.Record("fact", "rail", ctx, manual, "p.1", k.Fact("fact", "data:1"))
        tip = k.Record("tip", "rail", ctx, manual, "p.2", k.Fact("experience", "try:guard"))
        prior = k.Record("no", "rail", ctx, manual, "p.3",
                         k.Decision("rejected", "once failed", "old topology", "recheck"))
        db = Archive()
        for item in (good, tip, prior):
            db = db.add(item, log=log, domain="logical", roots=("rail",))
        proofs = {r.fingerprint: k.Evidence(r.source, r.locator, 1, 60, False) for r in (good, tip, prior)}
        grants = k.Access("operator", ctx, tuple(proofs), 1, 60)
        view = Current(db.checkpoint, log, log.checkpoint, "logical", "operator", 10, proofs, (grants,))
        advice = w.Knowledge(db, ctx, ("rail",), view)
        t = task(version=version, knowledge_required=True, needs=(NEED,))
        report = card(t, advice=advice)
        self.assertEqual(report["status"], "HOLD")  # 经验/旧否决也不能让独立检查变 PASS
        self.assertTrue(all(x["authority"] == "advisory" for x in report["evidence_refs"]))
        self.assertEqual(report["evidence_refs"][0]["action"], "REEVALUATE")
        self.assertEqual(card(t, advice=advice, receipts=(receipt(t),))["status"], "READY")
        for g in ((), (replace(grants, expires_at=10),)):
            denied = card(t, advice=replace(advice, current=replace(view, grants=g)), receipts=(receipt(t),))
            self.assertEqual(denied["status"], "HOLD")
            self.assertNotIn(manual.reference, repr(denied))
        wrong = replace(advice, current=replace(view, evidence=proofs | {
            good.fingerprint: replace(proofs[good.fingerprint], withdrawn=True)}))
        self.assertEqual(card(t, advice=wrong, receipts=(receipt(t),))["status"], "HOLD")
