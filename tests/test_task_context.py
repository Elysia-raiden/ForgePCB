"""Z04：仅合成软件事实，必要清单独立指定而不调用选择实现。"""
from dataclasses import asdict, replace
from hashlib import sha256
import unittest

from forgepcb import context_budget as cb, events
from forgepcb.event_inputs import NativeReadback, record_commit
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Intent, LockSet, PinLock, Pose, Signal
from forgepcb.placement_review import Rect
from forgepcb.project import canonical
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask
from forgepcb.task_context import (Capture, Origin, RelationFact, RouteContext, Task, Window,
                                   pin_key, select, selection_input)
from forgepcb.task_context_access import Access, SelectionApproval
from forgepcb.task_context_original import Location, OriginalRequest


def source(key, rev="r1"):
    return Source(key, rev, sha256(key.encode()).hexdigest())


def fixture():
    parts = (
        Component(("root", "left"), "item", "page", "R1", "S",
                  {"01": Pin("signal"), "1": Pin("ground")}),
        Component(("root", "right"), "item", "page", "R1", "S",
                  {"01": Pin("signal"), "1": Pin("ground")}),
        Component(("ground_load",), "g", "page", "R3", "S", {"1": Pin("ground")}),
    )
    logical = Snapshot("project", {"page": "sheet"}, {"signal": "", "ground": ""}, parts)
    h = History.bootstrap(Revision("r1", 1, None, logical))
    ids = {tuple(r["instance"]): r["persistent_id"] for r in h.bindings(h.head)}
    left, right, ground = ids["root", "left"], ids["root", "right"], ids["ground_load",]
    top = Layer("top", "copper", Interval(10, 10), source("copper"))
    core = Layer("core", "dielectric", Interval(10, 10), source("core"), Interval(10, 10))
    stack = PhysicalStack((top, core, replace(top, layer_id="ref")), Mask(source("mask"), False))
    traces = (
        Trace("local", "signal", "top", 2, ((0, 5), (20, 5)), (PadEnd(left, "01"),), ("ref",)),
        Trace("later", "signal", "top", 2, ((40, 5), (60, 5)), (), ("ref",)),
        Trace("neighbor", "ground", "top", 2, ((0, 8), (20, 8)), (PadEnd(left, "1"),), ("ref",)),
        Trace("irrelevant", "ground", "top", 2, ((0, 99), (40, 99)), (PadEnd(ground, "1"),), ("ref",)),
        # Bounds cover the window, but no segment reaches it.
        Trace("around", "ground", "top", 2, ((-20, 5), (-20, 20), (30, 20), (30, 5)), (), ("ref",)),
    )
    physical = PhysicalReadback(h.head, source("readback"), None, stack, (
        Placed(left, Pose(0, 5, 0, "front")), Placed(right, Pose(90, 5, 0, "front")),
        Placed(ground, Pose(30, 99, 0, "front"))), traces)
    native = NativeReadback(h, h.head, physical, physical.fingerprint())
    catch = source("independent-route-declarations")
    contexts = (
        RouteContext("copper/local", "run", catch, ("copper/later",), (), (), (PadEnd(right, "01"),)),
        RouteContext("copper/later", "run", catch, (), ("corridor/neck",), ("return/reference",), ()),
        RouteContext("copper/neighbor", "run", catch, ("copper/irrelevant",), (), (), (PadEnd(ground, "1"),)),
    )
    relations = (
        RelationFact("corridor/neck", catch, "N-42", ("constraint/share",), ("top",), Rect(30, 3, 38, 7)),
        RelationFact("return/reference", catch, "REF-19", (), ("ref",), Rect(31, 3, 56, 7)),
        RelationFact("constraint/share", catch, "NO-RESERVE", (), ()),
    )
    lock = PinLock("signal", Signal("port", "input", 3300, "reset-low", "domain", "compatible"))
    intent = Intent("project", "r1", "run", "owner", "pin-contract", {(("root", "right"), right, "01"): lock}, ())
    locks = LockSet(h.head, source("baseline").sha256, intent)
    cap = Capture(native, "board-top", "public", contexts, relations, locks=locks)
    return cap, left, right, ground


TARGET = cb.Target("parser", "local_parser", "operator", "p02", "1")


def access(version, selector, objects, *, bytes_=32768):
    return Access(cb.Grant(version.scope(selector), TARGET, tuple(sorted(objects)), tuple(sorted(objects)),
                           ("public",), max_bytes=bytes_, max_cost_micros=0), 1, 100, False)


def prepared(cap, *, goal="route", objects=("copper/local",), window=None, event=None, mode="run"):
    _, version, stamp = cap.prepare(mode)
    task = Task(version, goal, "propose", objects, window, event)
    return task, version, stamp


def approved_access(task, capture, current, expected_capture, scope, *, issuance="fixture-review"):
    """本测试的可信审核方；普通读取及分页不允许调用它来更新签发。"""
    selected = selection_input(task, capture=capture, current=current, expected_capture=expected_capture,
                               access=scope, now=2)
    approval = SelectionApproval("fixture-authority", issuance, scope.grant_fingerprint,
                                 selected, scope.starts, scope.expires, False)
    return replace(scope, approval=approval, authorization_sha256=approval.fingerprint)


def report_all(task, capture, current, expected_capture, auth, *, limit=5):
    issued = auth if auth.approval is not None else approved_access(task, capture, current,
                                                                  expected_capture, auth)

    def query(cursor=None):
        return select(task, capture=capture, current=current, expected_capture=expected_capture,
                      access=issued, now=2, limit=limit, cursor=cursor)
    start = query()
    result, cursor = list(start["entries"]), start.get("next_cursor")
    while cursor is not None:
        page = query(cursor)
        result.extend(page["entries"])
        cursor = page.get("next_cursor")
    return start, result


def keys_for(cap, left, right, ground):
    s = set(cap.readback.snapshot().index())
    return s | {"corridor/neck", "return/reference", "constraint/share", pin_key(left, "01"),
                pin_key(left, "1"), pin_key(right, "01"), pin_key(right, "1"),
                "lock/" + pin_key(right, "01"), pin_key(ground, "1")}


class TaskContextTests(unittest.TestCase):
    def test_independent_necessary_set_and_unrelated_net_minimum(self):
        cap, a, b, g = fixture()
        task, version, stamp = prepared(cap, window=Window("board-top", ("top",), Rect(-1, 1, 11, 10)))
        auth = access(version, task.selector, keys_for(cap, a, b, g))
        first, rows = report_all(task, cap, version, stamp, auth)
        expected = {"copper/local", "copper/later", "copper/neighbor", "corridor/neck",
                    "constraint/share", "return/reference", "net/signal", "layer/top", "layer/core",
                    "layer/ref", "solder-mask"} | {
                       prefix + pid for pid in (a, b) for prefix in ("component/", "placement/")} | {
                           pin_key(a, "01"), pin_key(b, "01"), "lock/" + pin_key(b, "01")}
        facts = {r["object_id"]: r for r in rows}
        self.assertEqual(set(facts), expected)
        self.assertEqual(first["counts"], dict(facts=len(expected), gaps=0, reasons={},
                                              omitted=len(expected)-5))
        self.assertEqual(first["status"], "CONTEXT")
        self.assertFalse(first["write_authorized"])
        self.assertEqual(facts[pin_key(b, "01")]["data"]["pin"], "01")
        self.assertIn("remote_terminal", facts[pin_key(b, "01")]["reasons"])
        self.assertIn("shared_corridor", facts["corridor/neck"]["reasons"])
        shared = next(r for r in facts["copper/later"]["links"] if r["key"] == "corridor/neck")
        self.assertEqual(shared["source"]["reference"], "independent-route-declarations")
        self.assertTrue(facts["lock/" + pin_key(b, "01")]["data"]["binding_matches"])
        self.assertEqual(facts["copper/neighbor"]["reasons"], ["window"])
        self.assertNotIn(pin_key(a, "1"), facts)
        self.assertNotIn("copper/irrelevant", canonical(rows))

    def test_reverse_only_window_external_occupancy_survives_paging_and_forward_duplicate(self):
        cap, a, b, g = fixture()
        corridor = cap.relations[0]
        reserve = "constraint/occupied-window-external"
        elsewhere = "constraint/unrelated-chain"
        room = RelationFact(reserve, source("reservation-registry"), "record:205",
                            (corridor.key, elsewhere), ("top",), Rect(35, 4, 39, 6))
        # A dependency of the occupation is not a new reason to traverse more of the board.
        unrelated = RelationFact(elsewhere, source("different-scope"), "record:10",
                                 ("copper/irrelevant",), ("top",), room.bounds)
        registered = (*cap.relations, room, unrelated)
        reverse_only = replace(cap, relations=registered)
        both = replace(cap, relations=(
            replace(corridor, depends_on=(*corridor.depends_on, reserve)), *registered[1:]))
        forward_only = replace(both, relations=tuple(
            replace(row, depends_on=(elsewhere,)) if row.key == reserve else row for row in both.relations))
        window = Window("board-top", ("top",), Rect(-1, 1, 11, 10))
        task, v, stamp = prepared(reverse_only, window=window)
        auth = approved_access(task, reverse_only, v, stamp,
                               access(v, task.selector, keys_for(cap, a, b, g) | {reserve, elsewhere}))
        page, entries = report_all(task, reverse_only, v, stamp, auth, limit=2)
        self.assertEqual(page["status"], "CONTEXT")
        by_key = {row["object_id"]: row for row in entries}
        self.assertIn(reserve, by_key)
        self.assertNotIn(elsewhere, by_key)
        self.assertNotIn("copper/irrelevant", by_key)
        self.assertEqual(by_key[reserve]["locator"], "record:205")
        self.assertEqual(by_key[reserve]["source"], asdict(room.source))
        self.assertEqual(by_key[reserve]["reasons"], ["corridor_occupancy"])
        link = next(item for item in by_key[corridor.key]["links"] if item["key"] == reserve)
        self.assertEqual(link, dict(relation="corridor_occupancy", key=reserve, source=asdict(room.source)))
        self.assertEqual(sum(row["object_id"] == reserve for row in entries), 1)
        for snapshot in (both, replace(both, relations=tuple(reversed(both.relations))),
                         replace(reverse_only, routes=tuple(reversed(reverse_only.routes)))):
            _, _, updated = prepared(snapshot, window=window)
            new, rows = report_all(task, snapshot, v, updated, auth, limit=50)
            self.assertEqual(rows, entries)
            self.assertEqual(new["dependency_digest"], page["dependency_digest"])
            self.assertNotEqual(select(task, capture=snapshot, current=v, expected_capture=updated,
                                       access=auth, now=2, limit=2, cursor=page["next_cursor"])["status"],
                                "DENIED")
        _, _, forward_stamp = prepared(forward_only, window=window)
        renewed = approved_access(task, forward_only, v, forward_stamp, auth, issuance="forward")
        forward, forward_rows = report_all(task, forward_only, v, forward_stamp, renewed, limit=5)
        self.assertEqual(forward["status"], "CONTEXT")
        self.assertEqual({row["object_id"] for row in forward_rows}, set(by_key))
        forward_link = next(item for row in forward_rows if row["object_id"] == corridor.key
                            for item in row["links"] if item["key"] == reserve)
        self.assertEqual(forward_link["source"], asdict(corridor.source))
        self.assertNotEqual(forward["dependency_digest"], page["dependency_digest"])

    def test_occupancy_scope_withdrawal_and_relation_changes_invalidate_pages_without_leak(self):
        cap, a, b, g = fixture()
        corridor = cap.relations[0]
        occupy = "constraint/OCCUPANCY_HIDDEN_KEY"
        other = "corridor/not-selected"
        hidden_source = source("OCCUPANCY_HIDDEN_SOURCE")
        secret = RelationFact(occupy, hidden_source, "OCCUPANCY_HIDDEN_LOCATOR",
                              (corridor.key,), ("top",), Rect(36, 4, 40, 6), mode="run")
        cap = replace(cap, relations=(*cap.relations, secret,
                                     replace(corridor, key=other, depends_on=())))
        window = Window("board-top", ("top",), Rect(-1, 1, 11, 10))
        task, v, stamp = prepared(cap, window=window)
        permitted = keys_for(cap, a, b, g) | {occupy, other}
        auth = approved_access(task, cap, v, stamp, access(v, task.selector, permitted))
        common = dict(current=v, now=2, limit=1)
        page, rows = report_all(task, cap, v, stamp, auth, limit=1)
        self.assertEqual(page["status"], "CONTEXT")
        self.assertTrue(any(row["object_id"] == occupy for row in rows))
        reduced = replace(auth, grant=replace(auth.grant,
                                             facts=tuple(x for x in auth.grant.facts if x != occupy)))
        denied = select(task, capture=cap, expected_capture=stamp, access=reduced, **common)
        self.assertEqual((denied["reason"], denied["entries"]), ("selection_authorization_scope", []))
        restricted = approved_access(task, cap, v, stamp, reduced, issuance="reduced")
        blocked, partial = report_all(task, cap, v, stamp, restricted, limit=1)
        self.assertEqual((blocked["status"], blocked["counts"]["reasons"]),
                         ("UNKNOWN", {"read_scope_gap": 1}))
        self.assertEqual([row for row in partial if row["kind"] == "gap"], [
            dict(kind="gap", reason="read_scope_gap", object_id=corridor.key, ref=None, count=1)])
        self.assertNotIn("OCCUPANCY_HIDDEN", canonical(partial))
        self.assertNotIn("OCCUPANCY_HIDDEN", canonical(blocked))
        self.assertEqual(select(task, capture=cap, expected_capture=stamp, access=restricted,
                                cursor=page["next_cursor"], **common)["reason"], "cursor_binding")
        # The occupation alone does not authorize discovery of the other endpoint.
        without_corridor = access(v, task.selector, permitted - {corridor.key})
        no_corridor, uncovered = report_all(task, cap, v, stamp, without_corridor)
        self.assertEqual(no_corridor["status"], "UNKNOWN")
        self.assertEqual([row for row in uncovered if row["kind"] == "gap"], [
            dict(kind="gap", reason="read_scope_gap", object_id="copper/later", ref=None, count=1)])
        self.assertNotIn(corridor.key, canonical(uncovered))
        self.assertNotIn("OCCUPANCY_HIDDEN", canonical(uncovered))
        cancelled = select(task, capture=cap, expected_capture=stamp,
                           access=replace(auth, withdrawn=True), **common)
        self.assertEqual((cancelled["reason"], cancelled["entries"]), ("inactive_read_grant", []))

        # The exact same object now shares a different registered throat. Its coordinates do not move.
        moved = replace(cap, relations=tuple(replace(row, depends_on=(other,)) if row.key == occupy
                                             else row for row in cap.relations))
        _, same, moved_stamp = prepared(moved, window=window)
        self.assertEqual(same, v)
        self.assertEqual(select(task, capture=moved, expected_capture=moved_stamp, access=auth,
                                **common)["reason"], "selection_authorization_stale")
        fresh = approved_access(task, moved, v, moved_stamp, auth, issuance="moved")
        current, rows = report_all(task, moved, v, moved_stamp, fresh, limit=1)
        self.assertEqual(current["status"], "CONTEXT")
        self.assertNotIn(occupy, {row["object_id"] for row in rows})
        self.assertNotEqual(current["dependency_digest"], page["dependency_digest"])
        self.assertEqual(select(task, capture=moved, expected_capture=moved_stamp, access=fresh,
                                cursor=page["next_cursor"], **common)["reason"], "cursor_binding")
        self.assertEqual(select(task, capture=moved, expected_capture=stamp,
                                access=auth, **common)["reason"], "capture_binding")

        unknown = replace(cap, relations=tuple(replace(row, depends_on=None) if row.key == corridor.key
                                               else row for row in cap.relations))
        _, _, unknown_stamp = prepared(unknown, window=window)
        missing, rows = report_all(task, unknown, v, unknown_stamp,
                                   approved_access(task, unknown, v, unknown_stamp, auth, issuance="gap"))
        self.assertEqual((missing["status"], missing["counts"]["reasons"]),
                         ("UNKNOWN", {"dependencies_unknown": 1}))
        self.assertIn(occupy, {row["object_id"] for row in rows})

    def test_same_display_nearby_or_other_mode_never_activates_occupancy(self):
        cap, a, b, g = fixture()
        corridor = cap.relations[0]
        same_display = replace(corridor, key="corridor/other-neck", depends_on=())
        tag = RelationFact("constraint/neck-01", source("fixture:reservation"), "same-label",
                           (corridor.key,), ("top",), Rect(31, 3, 37, 7), mode="run")
        wrong = replace(tag, key="constraint/neck-1", depends_on=(same_display.key,))
        another_mode = replace(tag, key="constraint/standby", mode="standby")
        wide = tuple(replace(wrong, key=f"constraint/ground-bucket-{i:04d}") for i in range(192))
        window = Window("board-top", ("top",), Rect(-1, 1, 11, 10))
        start = replace(cap, relations=(*cap.relations, tag))
        task, v, stamp = prepared(start, window=window)
        permissible = keys_for(cap, a, b, g) | {
            tag.key, wrong.key, same_display.key, another_mode.key, *(row.key for row in wide)}
        reader = access(v, task.selector, permissible)
        normal, before = report_all(task, start, v, stamp, reader)
        self.assertEqual(normal["status"], "CONTEXT")
        self.assertIn(tag.key, {row["object_id"] for row in before})
        # Add many registered reservations at identical coordinates but different selectors.
        noisy = replace(start, relations=(*start.relations, same_display, wrong, another_mode, *wide))
        _, same_version, updated = prepared(noisy, window=window)
        self.assertEqual(same_version, v)
        self.assertNotEqual(updated, stamp)
        view, after = report_all(task, noisy, v, updated, reader)
        self.assertEqual(view["status"], "CONTEXT")
        self.assertEqual(view["dependency_digest"], normal["dependency_digest"])
        self.assertEqual(after, before)
        self.assertNotIn(wrong.key, {row["object_id"] for row in after})
        self.assertNotIn(another_mode.key, canonical(after))

        # 01/1 and same refdes remain distinct when route anchoring starts from a pin.
        for pin, wanted in (("01", True), ("1", False)):
            pin_task, _, check = prepared(noisy, window=window, objects=(pin_key(a, pin),))
            _, observed = report_all(pin_task, noisy, v, check, access(v, pin_task.selector, permissible))
            self.assertEqual(any(row["object_id"] == tag.key for row in observed), wanted)

    def test_unknown_active_occupancy_registry_returns_only_unlocated_gap(self):
        cap, a, b, g = fixture()
        secret = RelationFact("constraint/WITHHELD_REGISTRY_KEY", source("WITHHELD_REGISTRY_SOURCE"),
                              "WITHHELD_REGISTRY_LOCATOR", None, ("top",), Rect(31, 3, 36, 7), mode="run")
        another = replace(secret, key="constraint/WITHHELD_REGISTRY_OTHER")
        cap = replace(cap, relations=(*cap.relations, secret, another))
        task, v, stamp = prepared(cap)
        auth = access(v, task.selector, keys_for(cap, a, b, g))
        first, rows = report_all(task, cap, v, stamp, auth)
        self.assertEqual(first["status"], "UNKNOWN")
        self.assertEqual([row for row in rows if row["kind"] == "gap"], [
            dict(kind="gap", reason="corridor_registry_incomplete", object_id=None, ref=None, count=1)])
        self.assertNotIn("WITHHELD_REGISTRY", canonical(rows))
        for unrelated_edit in (dict(mode="standby"), dict(depends_on=()), dict(layers=("ref",))):
            inactive = replace(cap, relations=tuple(replace(row, **unrelated_edit)
                               if row in (secret, another) else row for row in cap.relations))
            _, _, other_stamp = prepared(inactive)
            unrelated, entries = report_all(task, inactive, v, other_stamp, auth)
            self.assertEqual(unrelated["status"], "CONTEXT")
            self.assertNotEqual(first["dependency_digest"], unrelated["dependency_digest"])
            self.assertNotIn("WITHHELD_REGISTRY", canonical(entries))

    def test_forward_corridor_refers_to_unregistered_constraint_reports_a_gap(self):
        cap, a, b, g = fixture()
        corridor = cap.relations[0]
        missing = "constraint/not-in-current-capture"
        cap = replace(cap, relations=(replace(corridor, depends_on=(missing,)), *cap.relations[1:]))
        task, v, stamp = prepared(cap)
        auth = access(v, task.selector, keys_for(cap, a, b, g) | {missing})
        first, rows = report_all(task, cap, v, stamp, auth)
        self.assertEqual(first["status"], "UNKNOWN")
        self.assertEqual([row for row in rows if row["kind"] == "gap"], [
            dict(kind="gap", reason="missing_fact", object_id=corridor.key, ref=missing, count=1)])
        self.assertTrue(all(row["object_id"] != missing for row in rows))

    def test_string_pin_seed_and_downstream_net_mismatch(self):
        cap, a, b, g = fixture()
        task, v, stamp = prepared(cap, objects=(pin_key(a, "01"),))
        auth = access(v, task.selector, keys_for(cap, a, b, g))
        _, rows = report_all(task, cap, v, stamp, auth)
        selected = {r["object_id"] for r in rows}
        self.assertIn("copper/local", selected)
        self.assertIn("copper/later", selected)
        self.assertIn(pin_key(b, "01"), selected)
        self.assertNotIn(pin_key(a, "1"), selected)
        self.assertNotIn("copper/neighbor", selected)

        forged = replace(cap.routes[0], downstream=("copper/irrelevant",))
        cap = replace(cap, routes=(forged, *cap.routes[1:]))
        task, v, stamp = prepared(cap, objects=(pin_key(a, "01"),))
        first, rows = report_all(task, cap, v, stamp, auth)
        self.assertEqual(first["status"], "UNKNOWN")
        self.assertNotIn("copper/irrelevant", {r["object_id"] for r in rows})
        self.assertEqual(first["counts"]["reasons"]["downstream_net_mismatch"], 1)

    def test_window_pin_reverse_lookup_uses_proven_declaration_not_net_fanout(self):
        cap, a, b, g = fixture()
        h = cap.readback.history
        obs = cap.readback.observation()["snapshot"]
        # The third part also touches the target net but is not in the declared route.
        changed = tuple(Component(tuple(c["instance"]), c["native_id"], c["page_id"], c["ref"],
                                  c["package"], {k: Pin(**p) for k, p in c["pins"].items()})
                        for c in obs["components"])
        changed = tuple(replace(c, pins={"1": Pin("signal"), "2": Pin("ground")})
                        if c.instance == ("ground_load",) else c for c in changed)
        amended = Snapshot("project", obs["pages"], obs["nets"], changed)
        new_h, proof = h.advance(Revision("r2", 2, h.head, amended))
        self.assertTrue(proof["recorded"])
        original = cap.readback.physical
        traces = tuple(replace(t, terminals=()) if t.copper_id == "local" else
                       replace(t, terminals=(PadEnd(g, "2"),)) if t.copper_id == "irrelevant" else t
                       for t in original.traces)
        traces += (Trace("unrelated_same_net", "signal", "top", 2,
                         ((90, 90), (110, 90)), (PadEnd(g, "1"),), ("ref",)),)
        physical = replace(original, identity=new_h.head, source=source("r2-readback", "r2"),
                           traces=traces, parent_sha256=cap.readback.expected_physical_sha256)
        native = NativeReadback(new_h, new_h.head, physical, physical.fingerprint())
        declarations = tuple(replace(r, source=source("r2-route", "r2"),
                                     terminals=(PadEnd(a, "01"), PadEnd(b, "01")))
                             if r.copper == "copper/local" else
                             replace(r, source=source("r2-route", "r2"),
                                     terminals=(PadEnd(g, "2"),)) if r.copper == "copper/neighbor"
                             else replace(r, source=source("r2-route", "r2"))
                             for r in cap.routes)
        relations = tuple(replace(row, source=source("r2-route", "r2")) for row in cap.relations)
        locks = replace(cap.locks, parent=new_h.head,
                        intent=replace(cap.locks.intent, parent_revision="r2"))
        cap = replace(cap, readback=native, routes=declarations, relations=relations, locks=locks)
        scope = Window("board-top", ("top",), Rect(-1, 1, 11, 10))
        task, v, stamp = prepared(cap, window=scope, objects=(pin_key(a, "01"),))
        permitted = keys_for(cap, a, b, g) | {pin_key(g, "2")}
        acl = access(v, task.selector, permitted)
        first, rows = report_all(task, cap, v, stamp, acl)
        actual = {row["object_id"]: row for row in rows}
        self.assertEqual(first["status"], "CONTEXT")
        for key in ("copper/local", "copper/later", "corridor/neck", "return/reference",
                    pin_key(b, "01"), "lock/" + pin_key(b, "01")):
            self.assertIn(key, actual)
        self.assertIn("declared_terminal", actual["copper/local"]["reasons"])
        link = next(e for e in actual[pin_key(a, "01")]["links"] if e["key"] == "copper/local")
        self.assertEqual(link["source"]["reference"], "r2-route")
        self.assertNotIn(pin_key(g, "1"), actual)
        self.assertNotIn("copper/unrelated_same_net", actual)
        self.assertNotIn("copper/irrelevant", actual)

        # Same net alone does not prove the seed's branch. Neither does an exact pin on another net.
        for malformed in ((PadEnd(b, "01"),), (PadEnd(a, "1"), PadEnd(b, "01")), None):
            altered = replace(cap, routes=(replace(cap.routes[0], terminals=malformed), *cap.routes[1:]))
            _, _, altered_stamp = prepared(altered, window=scope, objects=(pin_key(a, "01"),))
            unknown, entries = report_all(task, altered, v, altered_stamp, acl)
            self.assertEqual(unknown["status"], "UNKNOWN")
            self.assertEqual(unknown["counts"]["reasons"]["route_anchor_unknown"], 1)
            self.assertNotIn("corridor/neck", {row["object_id"] for row in entries})

        restricted = access(v, task.selector, permitted - {"copper/local", pin_key(b, "01")})
        hidden, details = report_all(task, cap, v, stamp, restricted)
        self.assertEqual(hidden["status"], "UNKNOWN")
        self.assertIn("read_scope_gap", hidden["counts"]["reasons"])
        self.assertNotIn("copper/local", canonical(details))
        self.assertNotIn(pin_key(b, "01"), canonical(details))

    def test_window_only_returns_local_geometry_not_a_large_network(self):
        cap, a, b, g = fixture()
        grounds = tuple(Trace("ground-load-" + str(i), "ground", "top", 2,
                              ((50, 100 + i*3), (100, 100 + i*3)), (PadEnd(g, "1"),), ("ref",))
                        for i in range(256))
        physical = replace(cap.readback.physical, traces=(*cap.readback.physical.traces, *grounds))
        native = replace(cap.readback, physical=physical, expected_physical_sha256=physical.fingerprint())
        ground_routes = tuple("copper/" + t.copper_id for t in grounds)
        links = (*cap.routes[:2], replace(cap.routes[2], downstream=ground_routes))
        cap = replace(cap, readback=native, routes=links)
        scope = Window("board-top", ("top",), Rect(-1, 1, 11, 10))
        task, v, stamp = prepared(cap, window=scope, objects=())
        permitted = keys_for(cap, a, b, g)
        acl = access(v, task.selector, permitted, bytes_=4096)
        first, rows = report_all(task, cap, v, stamp, acl)
        self.assertEqual(first["status"], "UNKNOWN")
        self.assertEqual(first["counts"]["reasons"], {"route_target_required": 1})
        self.assertEqual({r["object_id"] for r in rows if r["kind"] == "fact"},
                         {"copper/local", "copper/neighbor", "layer/top"})
        self.assertIsNone(first["next_cursor"])
        self.assertEqual(len(first["dependency_digest"]), 64)

        signal = replace(task, objects=("net/signal",))
        explicit = access(v, signal.selector, permitted)
        ok, rows = report_all(signal, cap, v, stamp, explicit)
        actual = {r["object_id"] for r in rows}
        self.assertEqual(ok["status"], "CONTEXT")
        self.assertTrue({"copper/local", "copper/later", "corridor/neck", "return/reference",
                         pin_key(b, "01")} <= actual)
        self.assertNotIn(pin_key(g, "1"), actual)
        self.assertTrue(set(ground_routes).isdisjoint(actual))

    def test_whole_dependency_digest_follows_selected_throat_not_pagination_or_unrelated_graph(self):
        cap, a, b, g = fixture()
        scope = Window("board-top", ("top",), Rect(-1, 1, 11, 10))
        task, v, stamp = prepared(cap, window=scope)
        permitted = keys_for(cap, a, b, g) | {"constraint/widened"}
        acl = approved_access(task, cap, v, stamp, access(v, task.selector, permitted))
        common = dict(current=v, access=acl, now=2)
        all_rows = select(task, capture=cap, expected_capture=stamp, limit=50, **common)
        first = select(task, capture=cap, expected_capture=stamp, limit=1, **common)
        self.assertIsNone(all_rows["next_cursor"])
        self.assertEqual(all_rows["dependency_digest"], first["dependency_digest"])
        self.assertTrue(first["next_cursor"])

        current_neck = cap.relations[0]
        different = replace(cap, relations=(replace(current_neck, depends_on=("constraint/widened",)),
                                            *cap.relations[1:],
                                            replace(cap.relations[2], key="constraint/widened")))
        _, same_native, changed_stamp = prepared(different, window=scope)
        self.assertEqual(same_native, v)
        deny = select(task, capture=different, expected_capture=changed_stamp, limit=1, **common)
        self.assertEqual((deny["reason"], deny["entries"]), ("selection_authorization_stale", []))
        fresh = approved_access(task, different, v, changed_stamp, acl, issuance="new-throat")
        changed = common | {"access": fresh}
        got = select(task, capture=different, expected_capture=changed_stamp, limit=1, **changed)
        self.assertEqual(got["entries"], first["entries"])
        self.assertNotEqual(got["dependency_digest"], first["dependency_digest"])
        self.assertEqual(select(task, capture=different, expected_capture=changed_stamp, limit=1,
                                cursor=first["next_cursor"], **changed)["reason"], "cursor_binding")

        irrelevant = replace(cap, routes=(*cap.routes[:2], replace(cap.routes[2], downstream=())))
        _, same_native, irrelevant_stamp = prepared(irrelevant, window=scope)
        self.assertEqual(same_native, v)
        self.assertNotEqual(irrelevant_stamp, stamp)
        unrelated_page = select(task, capture=irrelevant, expected_capture=irrelevant_stamp, limit=1,
                                cursor=first["next_cursor"], **common)
        self.assertEqual(unrelated_page["dependency_digest"], first["dependency_digest"])
        self.assertEqual(unrelated_page["status"], "CONTEXT")
        self.assertEqual(select(task, capture=irrelevant, expected_capture=stamp, limit=1,
                                **common)["reason"], "capture_binding")

    def test_missing_unknown_filtered_dependencies_and_no_scope_expansion(self):
        cap, a, b, g = fixture()
        selected = replace(cap.routes[0], downstream=("copper/missing",), corridors=None,
                           terminals=(PadEnd(b, "1"),))
        cap = replace(cap, routes=(selected, *cap.routes[1:]))
        task, version, stamp = prepared(cap)
        permitted = (keys_for(cap, a, b, g) | {"copper/missing"}) - {
            "placement/" + a, "layer/ref"}
        auth = access(version, task.selector, permitted)
        first, rows = report_all(task, cap, version, stamp, auth)
        reasons = first["counts"]["reasons"]
        self.assertEqual(first["status"], "UNKNOWN")
        self.assertFalse(first["write_authorized"])
        self.assertEqual(reasons["missing_fact"], 1)
        self.assertEqual(reasons["shared_corridor_unknown"], 1)
        self.assertEqual(reasons["terminal_binding_mismatch"], 1)
        self.assertGreater(reasons["read_scope_gap"], 0)
        self.assertEqual(reasons["read_scope_gap"],
                         sum(r["count"] for r in rows if r.get("reason") == "read_scope_gap"))
        self.assertNotIn("placement/" + a, canonical(rows))
        self.assertNotIn("layer/ref", canonical(rows))
        missing = next(r for r in rows if r.get("ref") == "copper/missing")
        self.assertEqual(missing["object_id"], "copper/local")
        self.assertEqual(missing["reason"], "missing_fact")

    def test_direct_origin_reference_and_scope_budget_cursor_rejection(self):
        cap, a, b, g = fixture()
        task, v, _ = prepared(cap)
        origin = OriginalRequest(v, "fileA", "board", source("raw").sha256, Location("key", "sheet", 1, 9))
        cap = replace(cap, origins=(Origin("copper/local", origin),))
        task, v, stamp = prepared(cap)
        auth = approved_access(task, cap, v, stamp, access(v, task.selector, keys_for(cap, a, b, g)))
        common = dict(capture=cap, current=v, expected_capture=stamp, access=auth, now=2, limit=1)
        start = select(task, **common)
        self.assertEqual(start["entries"][0]["original"], asdict(origin))
        self.assertTrue(start["next_cursor"])
        self.assertEqual(select(task, cursor=start["next_cursor"], **(common | {"limit": 2}))["reason"],
                         "cursor_binding")
        tighter = replace(auth, grant=replace(auth.grant, max_bytes=8))
        self.assertEqual(select(task, **(common | {"access": tighter}))["reason"], "selection_authorization_scope")
        tight = approved_access(task, cap, v, stamp, tighter, issuance="tight")
        self.assertEqual(select(task, **(common | {"access": tight}))["reason"], "read_budget")
        self.assertEqual(select(task, **(common | {"expected_capture": "a"*64}))["reason"],
                         "capture_binding")
        self.assertEqual(select(task, **(common | {"access": replace(auth, withdrawn=True)}))["reason"],
                         "inactive_read_grant")
        self.assertEqual(select(task, **(common | {"current": replace(v, mode="other")}))["reason"],
                         "current_version")
        outside = replace(task, window=Window("unrelated-frame", ("top",), Rect(0, 0, 10, 10)))
        other = access(v, outside.selector, keys_for(cap, a, b, g))
        self.assertEqual(select(outside, **(common | {"access": other}))["reason"], "coordinate_frame")
        changed = replace(task, action="read")
        self.assertEqual(select(changed, **common)["reason"], "read_scope")

    def test_real_r04a_capture_and_event_impact_path(self):
        cap, a, b, g = fixture()
        old = cap.readback
        observation = old.observation()["snapshot"]
        comps = tuple(Component(tuple(c["instance"]), c["native_id"], c["page_id"], c["ref"],
                                c["package"], {k: Pin(**p) for k, p in c["pins"].items()})
                      for c in observation["components"])
        logical = Snapshot("project", observation["pages"], observation["nets"], comps)
        newh, summary = old.history.advance(Revision("r2", 2, old.expected, logical))
        self.assertTrue(summary["recorded"])
        edited = tuple(replace(t, width_nm=t.width_nm + 1) if t.copper_id == "local" else t
                       for t in old.physical.traces)
        newer = replace(old.physical, identity=newh.head, source=source("readback2", "r2"),
                        parent_sha256=old.expected_physical_sha256, traces=edited)
        after = NativeReadback(newh, newh.head, newer, newer.fingerprint())
        log = events.EventLog(old.snapshot())
        event, delta = record_commit(log, old, after, kind="native_readback", operation_id="change",
                                     cause_id="tune", sequence=1, parent_event_id=None)
        self.assertIn("rule-input/local", delta.observe_ids)
        cap = Capture(after, "board-top", "public", event_log=log)
        task, v, stamp = prepared(cap, goal="impact", event=event.event_id)
        with self.assertRaises(ValueError):
            Task(v, "route", "check", ("copper/local",), event_id=event.event_id)
        auth = access(v, task.selector, keys_for(cap, a, b, g))
        _, rows = report_all(task, cap, v, stamp, auth)
        reread = next(row for row in rows if row["object_id"] == "rule-input/local")
        self.assertEqual(reread["reasons"], ["event_impact"])
        self.assertNotIn("rule-input/irrelevant", canonical(rows))
        self.assertEqual(v.parent_identity_sha256, old.expected.digest)
        wrong_task = replace(task, event_id="missing")
        wrong_auth = access(v, wrong_task.selector, keys_for(cap, a, b, g))
        self.assertEqual(select(wrong_task, capture=cap, current=v, expected_capture=stamp,
                                access=wrong_auth, now=2)["reason"], "event_not_current")
