from dataclasses import asdict, replace
import json
import subprocess
import sys
import unittest

from forgepcb.identity import Component, Pin, Snapshot, compare
from forgepcb.identity_history import Head, History, Migration, Revision


PATH = ("root", "unit")


def part(native_id, net="n1", *, ref="U1", instance=PATH, aliases=()):
    return Component(instance, native_id, "old_page", ref, "TSSOP",
                     {"01": Pin(net), "1": Pin(None, "intentional_nc")}, aliases)


def snap(*parts):
    return Snapshot("demo", {"old_page": "相同页名", "same_page": "相同页名"},
                    {"n1": "", "n2": ""}, parts)


def root(snapshot):
    return History.bootstrap(Revision("v1", 1, None, snapshot))


def child(history, snapshot, *, version=None):
    generation = history.head.generation + 1
    return Revision(version or f"v{generation}", generation, history.head, snapshot)


def proof(revision, before, after, *, instance=PATH, aliases=()):
    return Migration(revision.parent, revision.fingerprint(), instance, before, after,
                     "独立原生迁移回执", aliases)


def bindings(history):
    return {(tuple(row["instance"]), row["native_id"]): row["persistent_id"]
            for row in history.bindings(history.head)}


class IdentityHistoryTests(unittest.TestCase):
    def assert_blocked(self, state, revision, proofs=(), *, blocker):
        payload, head = state.dumps(), state.head
        result, report = state.advance(revision, trusted_migrations=proofs)
        self.assertIs(result, state)
        self.assertEqual(result.dumps(), payload)
        self.assertEqual(result.head, head)
        self.assertIn(blocker, report["blockers"])
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["mappings"], [])
        self.assertFalse(report["recorded"])
        self.assertFalse(report["write_authorized"])
        return report

    def test_three_revisions_scope_and_cold_reload_in_fresh_process(self):
        other_path = ("root", "other")
        old = part("start", aliases=("prechecked",))
        other = part("start", instance=other_path, aliases=("prechecked",))
        s = snap(old, other)
        h1 = root(s)
        original = bindings(h1)
        moved = replace(old, native_id="prechecked", aliases=("start",),
                        page_id="new_page", ref="U99", pins=dict(reversed(old.pins.items())))
        renamed = replace(s, components=(other, moved),
                          pages=s.pages | {"new_page": "新增", "same_page": "背面"},
                          nets={"n2": "数据", "n1": "新网名"})
        v2 = child(h1, renamed)
        h2, report = h1.advance(v2)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["recorded"])
        self.assertFalse(report["write_authorized"])
        self.assertEqual({row["basis"] for row in report["mappings"]},
                         {"native_id", "recorded_alias"})
        self.assertEqual({row["kind"] for row in report["name_changes"]}, {"ref", "page", "net"})
        self.assertEqual(report["page_changes"][0]["after"], "new_page")
        self.assertEqual(report["added_pages"], ["new_page"])
        self.assertEqual(report["endpoint_changes"], [])
        self.assertEqual(bindings(h2)[(PATH, "prechecked")], original[(PATH, "start")])
        reordered = replace(renamed, pages=dict(reversed(renamed.pages.items())),
                            components=(moved, other))
        self.assertEqual(h1.advance(child(h1, reordered))[0].dumps(), h2.dumps())
        v3 = child(h2, replace(renamed, components=(replace(moved, native_id="next",
                                                           aliases=("prechecked",)), other)))
        h3, diff = h2.advance(v3, trusted_migrations=(proof(v3, "prechecked", "next"),))
        self.assertEqual(diff["status"], "PASS")
        self.assertEqual({row["basis"] for row in diff["mappings"]}, {"native_id", "trusted_migration"})
        self.assertEqual(bindings(h3)[(PATH, "next")], original[(PATH, "start")])
        self.assertEqual(bindings(h3)[(other_path, "start")], original[(other_path, "start")])
        with self.assertRaises(ValueError):
            h3.bindings(h1.head)
        program = """
import json, sys
from dataclasses import replace
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import Head, History, Revision
archive, checkpoint = json.load(sys.stdin)
checkpoint = Head(**checkpoint)
h = History.loads(archive, expected=checkpoint)
pins = {"01": Pin("n1"), "1": Pin(None, "intentional_nc")}
parts = (Component(("root", "unit"), "next", "p", "U123", "TSSOP", pins, ("prechecked",)),
         Component(("root", "other"), "start", "p", "U9", "TSSOP", pins, ("prechecked",)))
s = Snapshot("demo", {"p": "第四版"}, {"n1": "", "n2": ""}, parts)
v4 = Revision("v4", 4, checkpoint, s)
n, r = h.advance(v4)
print(json.dumps([h.dumps() == archive, n.bindings(n.head), r["status"], r["recorded"]]))
"""
        process = subprocess.run([sys.executable, "-c", program], check=True, capture_output=True,
                                 input=json.dumps([h3.dumps(), asdict(h3.head)]), text=True)
        equal, actual, status, recorded = json.loads(process.stdout)
        self.assertTrue(equal)
        self.assertEqual(actual, h3.bindings(h3.head))
        self.assertEqual((status, recorded), ("PASS", True))

    def test_recycled_native_ids_require_both_proven_edges_and_exact_parent(self):
        a, b = part("old1", "n1"), part("old2", "n2", ref="U2")
        h1 = root(snap(a, b))
        ids = bindings(h1)
        mid1, mid2 = replace(a, native_id="mid1", aliases=("old1",)), replace(
            b, native_id="mid2", aliases=("old2",))
        v2 = child(h1, snap(mid1, mid2))
        h2, r2 = h1.advance(v2, trusted_migrations=(proof(v2, "old1", "mid1"),
                                                    proof(v2, "old2", "mid2")))
        self.assertTrue(r2["recorded"])
        h2 = History.loads(h2.dumps(), expected=h2.head)
        final1, final2 = replace(mid1, native_id="old2", aliases=("mid1",)), replace(
            mid2, native_id="old1", aliases=("mid2",))
        v3 = child(h2, snap(final1, final2))
        m1, m2 = proof(v3, "mid1", "old2"), proof(v3, "mid2", "old1")
        self.assert_blocked(h1, v3, (m1, m2), blocker="current_parent_required")
        self.assert_blocked(h1, replace(v3, parent=h1.head), blocker="current_parent_required")
        for evidence in ((), (m1,), (m2,)):
            r = self.assert_blocked(h2, v3, evidence, blocker="ambiguous_identity")
            self.assertIn("historical_native_reuse", {i["basis"] for i in r["ambiguities"]})
        h3, report = h2.advance(v3, trusted_migrations=(m1, m2))
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["recorded"])
        self.assertFalse(report["write_authorized"])
        self.assertEqual(report["endpoint_changes"], [])
        swapped = {(PATH, "old2"): ids[(PATH, "old1")], (PATH, "old1"): ids[(PATH, "old2")]}
        self.assertEqual(bindings(h3), swapped)
        self.assertEqual(bindings(History.loads(h3.dumps(), expected=h3.head)), swapped)
        h3 = History.loads(h3.dumps(), expected=h3.head)
        unchanged, unchanged_report = h3.advance(child(h3, v3.snapshot))
        self.assertEqual((unchanged_report["status"], unchanged_report["recorded"]), ("PASS", True))
        self.assertEqual(bindings(unchanged), swapped)

        renamed = replace(final1, ref="U99")
        v4 = child(h3, snap(renamed, final2))
        h4, rename_report = h3.advance(v4)
        self.assertTrue(rename_report["recorded"])
        self.assertEqual(rename_report["status"], "PASS")
        self.assertFalse(rename_report["write_authorized"])
        self.assertEqual({m["basis"] for m in rename_report["mappings"]}, {"native_id"})
        self.assertEqual([(change["kind"], change["before"], change["after"], change["persistent_id"])
                          for change in rename_report["name_changes"]],
                         [("ref", a.ref, "U99", ids[(PATH, "old1")])])
        self.assertEqual(bindings(h4), swapped)

        program = """
import json, sys
from dataclasses import asdict, replace
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import Head, History, Revision
archive, checkpoint = json.load(sys.stdin)
checkpoint = Head(**checkpoint)
h = History.loads(archive, expected=checkpoint)
path = ("root", "unit")
a = Component(path, "old2", "old_page", "U99", "TSSOP",
              {"01": Pin("n1"), "1": Pin(None, "intentional_nc")}, ("mid1",))
b = Component(path, "old1", "old_page", "U2", "TSSOP",
              {"01": Pin("n2"), "1": Pin(None, "intentional_nc")}, ("mid2",))
def v4(first):
    return Revision("v4", 4, checkpoint, Snapshot(
        "demo", {"old_page": "相同页名", "same_page": "相同页名"},
        {"n1": "", "n2": ""}, (first, b)))
next_state, report = h.advance(v4(a))
changed_state, changed = h.advance(v4(replace(a, pins=a.pins | {"01": Pin("n2")})))
print(json.dumps([next_state.dumps(), asdict(next_state.head), report,
                  changed_state.bindings(changed_state.head), changed]))
"""
        process = subprocess.run([sys.executable, "-c", program], check=True, capture_output=True,
                                 input=json.dumps([h3.dumps(), asdict(h3.head)]), text=True)
        archive, checkpoint, cold_report, changed_bindings, changed_report = json.loads(process.stdout)
        self.assertEqual(cold_report, rename_report)
        self.assertEqual(History.loads(archive, expected=Head(**checkpoint)).dumps(), h4.dumps())
        self.assertEqual(changed_bindings, h4.bindings(h4.head))
        self.assertEqual(changed_report["status"], "FAIL")
        self.assertTrue(changed_report["recorded"])
        self.assertFalse(changed_report["write_authorized"])
        self.assertEqual([(c["native_id"], c["pin"], c["persistent_id"],
                           c["before"]["net_id"], c["after"]["net_id"])
                          for c in changed_report["endpoint_changes"]],
                         [("old2", "01", ids[(PATH, "old1")], "n1", "n2")])

        reuse = child(h4, snap(replace(renamed, native_id="mid2", aliases=()),
                               replace(final2, native_id="mid1", aliases=())))
        redone = self.assert_blocked(h4, reuse, blocker="ambiguous_identity")
        self.assertEqual({issue["native_id"] for issue in redone["ambiguities"]
                          if issue["basis"] == "historical_native_reuse"}, {"mid1", "mid2"})

    def test_migration_conflicts_report_all_sources_and_edges_in_both_directions(self):
        a, b = part("mid1", "n1"), part("mid2", "n2")
        h = root(snap(a, b))
        candidate = child(h, snap(replace(a, native_id="bad1"), replace(b, native_id="bad2")))
        first = replace(proof(candidate, "mid1", "bad1"), source="source-alpha")
        second = replace(proof(candidate, "mid1", "bad2"), source="source-beta")
        third = replace(proof(candidate, "mid2", "bad1"), source="source-gamma")
        for claims, expected in (
            ((first, second), [("before", "mid1", "one_to_many", ["bad1", "bad2"],
                                [("mid1", "bad1", "source-alpha"), ("mid1", "bad2", "source-beta")])]),
            ((first, third), [("after", "bad1", "many_to_one", ["mid1", "mid2"],
                               [("mid1", "bad1", "source-alpha"), ("mid2", "bad1", "source-gamma")])]),
            ((first, second, third), [
                ("before", "mid1", "one_to_many", ["bad1", "bad2"],
                 [("mid1", "bad1", "source-alpha"), ("mid1", "bad2", "source-beta")]),
                ("after", "bad1", "many_to_one", ["mid1", "mid2"],
                 [("mid1", "bad1", "source-alpha"), ("mid2", "bad1", "source-gamma")])]),
        ):
            with self.subTest(claims=claims):
                report = self.assert_blocked(h, candidate, claims, blocker="ambiguous_identity")
                reversed_report = self.assert_blocked(h, candidate, claims[::-1],
                                                      blocker="ambiguous_identity")
                self.assertEqual(report, reversed_report)
                rows = report["ambiguities"]
                self.assertEqual([row["instance"] for row in rows], [list(PATH)] * len(rows))
                self.assertEqual({row["basis"] for row in rows}, {"conflicting_migrations"})
                self.assertEqual([(r["side"], r["native_id"], r["conflict"], r["candidates"],
                                   [(e["before_id"], e["after_id"], e["source"]) for e in r["edges"]])
                                  for r in rows], expected)
        duplicate = replace(first, source="source-delta")
        r = self.assert_blocked(h, candidate, (duplicate, first), blocker="ambiguous_identity")
        self.assertEqual(len(r["ambiguities"]), 1)
        self.assertEqual(r["ambiguities"][0]["conflict"], "duplicate_edge")
        self.assertEqual([edge["source"] for edge in r["ambiguities"][0]["edges"]],
                         ["source-alpha", "source-delta"])
        valid = (first, proof(candidate, "mid2", "bad2"))
        h2, report = h.advance(candidate, trusted_migrations=valid)
        reversed_h2, reversed_report = h.advance(candidate, trusted_migrations=valid[::-1])
        self.assertEqual(h2.dumps(), reversed_h2.dumps())
        self.assertEqual(report, reversed_report)
        self.assertTrue(report["recorded"])
        self.assertEqual(report["status"], "PASS")
        self.assertFalse(report["write_authorized"])
        self.assertEqual(bindings(History.loads(h2.dumps(), expected=h2.head)),
                         {(PATH, "bad1"): bindings(h)[(PATH, "mid1")],
                          (PATH, "bad2"): bindings(h)[(PATH, "mid2")]})

    def test_anonymous_net_exchange_is_not_reverse_identity_evidence(self):
        a, b = part("a", "n1"), part("b", "n2", ref="U2")
        before = snap(a, b)
        h = root(before)
        after = snap(replace(a, native_id="next_a", ref="U22", pins=a.pins | {"01": Pin("n2")}),
                     replace(b, native_id="next_b", ref="U11", pins=b.pins | {"01": Pin("n1")}))
        v = child(h, after)
        # 旧只读接口仍能按封装和完整端点比较等价，不能作为持久认领使用。
        self.assertEqual(compare(before, after)["status"], "PASS")
        result = self.assert_blocked(h, v, blocker="identity_anchor_required")
        self.assertEqual([(r["native_id"], r["after_ids"]) for r in result["candidates"]],
                         [("a", ["next_b"]), ("b", ["next_a"])])
        self.assertTrue(all(c["unique"] for c in result["candidates"]))
        h2, diff = h.advance(v, trusted_migrations=(proof(v, "a", "next_a"),
                                                     proof(v, "b", "next_b")))
        self.assertEqual(diff["status"], "FAIL")
        self.assertTrue(diff["recorded"])
        self.assertFalse(diff["write_authorized"])
        self.assertEqual([(r["native_id"], r["pin"], r["before"]["net_id"], r["after"]["net_id"])
                          for r in diff["endpoint_changes"]],
                         [("a", "01", "n1", "n2"), ("b", "01", "n2", "n1")])
        self.assertEqual(bindings(h2)[(PATH, "next_a")], bindings(h)[(PATH, "a")])

    def test_same_pin_count_but_01_and_1_swap_is_detected(self):
        a = replace(part("a"), pins={"01": Pin("n1"), "1": Pin("n2")})
        h = root(snap(a))
        new = replace(a, pins={"01": Pin("n2"), "1": Pin("n1")})
        intermediate, delta = h.advance(child(h, snap(new)))
        self.assertEqual(delta["status"], "FAIL")
        self.assertEqual([c["pin"] for c in delta["endpoint_changes"]], ["01", "1"])
        resumed = History.loads(intermediate.dumps(), expected=intermediate.head)
        self.assertEqual(bindings(resumed), bindings(h))
        _, stable = resumed.advance(child(resumed, snap(new)))
        self.assertEqual((stable["status"], stable["endpoint_changes"]), ("PASS", []))

    def test_old_alias_conflict_and_untrusted_alias_cannot_pollute_history(self):
        a, b = part("a", aliases=("a_saved",)), part("b", "n2")
        h = root(snap(a, b))
        candidate = child(h, snap(replace(a, native_id="move", aliases=("a",)), b))
        self.assert_blocked(h, candidate, blocker="identity_anchor_required")
        conflict = child(h, snap(replace(a, aliases=()), replace(b, aliases=("a_saved",))))
        p = proof(conflict, "b", "b", aliases=("a_saved",))
        r = self.assert_blocked(h, conflict, (p,), blocker="ambiguous_identity")
        self.assertEqual(r["ambiguities"][0]["basis"], "unproved_or_conflicting_alias")
        forgery = child(h, snap(a, replace(b, aliases=("forged",))))
        self.assert_blocked(h, forgery, blocker="ambiguous_identity")
        wrong_scope = proof(candidate, "a", "move", instance=("root", "other"))
        self.assert_blocked(h, candidate, (wrong_scope,), blocker="ambiguous_identity")
        p = proof(candidate, "a", "move")
        self.assert_blocked(h, candidate, (p, p), blocker="ambiguous_identity")
        verified, r = h.advance(candidate, trusted_migrations=(p,))
        self.assertTrue(r["recorded"])
        self.assertEqual(bindings(verified)[(PATH, "move")], bindings(h)[(PATH, "a")])

    def test_new_verified_alias_can_be_used_but_not_from_candidate_claim_alone(self):
        a = part("a")
        h = root(snap(a))
        v2 = child(h, snap(replace(a, aliases=("registered",))))
        self.assert_blocked(h, v2, blocker="ambiguous_identity")
        h2, r = h.advance(v2, trusted_migrations=(proof(v2, "a", "a", aliases=("registered",)),))
        self.assertTrue(r["recorded"])
        v3 = child(h2, snap(replace(a, native_id="b", aliases=("registered",))))
        self.assert_blocked(h2, v3, blocker="identity_anchor_required")
        h3, r3 = h2.advance(child(h2, snap(replace(a, native_id="registered", aliases=("a",)))))
        self.assertEqual(r3["mappings"][0]["claims"], ["registered"])
        self.assertEqual(bindings(h3)[(PATH, "registered")], bindings(h)[(PATH, "a")])

    def test_duplicates_incomplete_facts_multiple_candidates_and_clean_retry(self):
        a, b = part("a"), part("b", ref="U2")
        h = root(snap(a, b))
        for snapshot in (snap(a, replace(b, native_id="a")),
                         snap(a, replace(b, aliases=("a",))),
                         snap(a, replace(b, pins={"01": Pin(None, "unresolved")})),
                         snap(a, replace(b, pins={}))):
            with self.subTest(snapshot=snapshot):
                self.assert_blocked(h, child(h, snapshot), blocker="incomplete_or_duplicate_facts")
                with self.assertRaises(ValueError):
                    root(snapshot)
        ambiguous = child(h, snap(replace(a, native_id="c"), replace(b, native_id="d")))
        r = self.assert_blocked(h, ambiguous, blocker="ambiguous_identity")
        self.assertEqual([c["after_ids"] for c in r["candidates"]], [["c", "d"]] * 2)
        self.assertFalse(any(c["unique"] for c in r["candidates"]))
        self.assertEqual({a["side"] for a in r["ambiguities"]}, {"before", "after"})
        h2, accepted = h.advance(child(h, snap(b, a)))
        self.assertTrue(accepted["recorded"])
        self.assertEqual(bindings(h2), bindings(h))
        self.assertNotEqual(bindings(root(replace(snap(a, b), project_id="other"))), bindings(h))

    def test_project_version_parent_and_evidence_fingerprint_are_bound(self):
        a = part("a")
        h = root(snap(a))
        v = child(h, snap(replace(a, native_id="b")))
        p = proof(v, "a", "b")
        self.assert_blocked(h, replace(v, snapshot=replace(v.snapshot, project_id="other")),
                            blocker="project_mismatch")
        for parent in (None, replace(h.head, project_id="other"),
                       replace(h.head, digest="a" * 64)):
            self.assert_blocked(h, replace(v, parent=parent), blocker="current_parent_required")
        self.assert_blocked(h, replace(v, version=h.head.version), blocker="version_already_recorded")
        self.assert_blocked(h, replace(v, snapshot=replace(v.snapshot, nets={"n1": "新名", "n2": ""})),
                            (p,), blocker="ambiguous_identity")
        self.assert_blocked(h, v, (replace(p, parent=replace(h.head, digest="a" * 64)),),
                            blocker="ambiguous_identity")
        for generation in (True, 0, "2"):
            with self.assertRaises(ValueError):
                h.advance(replace(v, generation=generation))
        h2, r = h.advance(v, trusted_migrations=(p,))
        self.assertTrue(r["recorded"])
        self.assert_blocked(h2, child(h2, v.snapshot, version=h.head.version),
                            blocker="version_already_recorded")

    def test_strict_archive_replay_with_independent_checkpoint(self):
        a = part("a", aliases=("a_saved",))
        h1 = root(snap(a))
        h2, _ = h1.advance(child(h1, snap(replace(a, native_id="a_saved", aliases=("a",)))))
        for checkpoint in (h1.head, replace(h2.head, project_id="other"),
                           replace(h2.head, digest="a" * 64)):
            with self.assertRaises(ValueError):
                History.loads(h2.dumps(), expected=checkpoint)
        with self.assertRaises(ValueError):
            History.loads(h2.dumps(), expected=None)
        archive = json.loads(h2.dumps())
        for value in (2, True, "1"):
            with self.assertRaises(ValueError):
                History.loads(json.dumps(archive | {"format": value}), expected=h2.head)
        with self.assertRaises(ValueError):
            History.loads(h2.dumps().replace('"format":1', '"format":1,"format":1'),
                          expected=h2.head)
        with self.assertRaises(ValueError):
            History.loads(json.dumps(archive | {"records": archive["records"][::-1]}),
                          expected=h2.head)
        archive["records"][0]["observation"]["snapshot"]["pages"]["old_page"] = "篡改"
        with self.assertRaises(ValueError):
            History.loads(json.dumps(archive), expected=h2.head)
        # 输入后的调用端变动和输出报告不能反向污染已经接受的私有记录。
        mutable = snap(a)
        recorded = root(mutable)
        saved = recorded.dumps()
        mutable.pages.clear()
        output = recorded.bindings(recorded.head)
        output[0]["instance"].clear()
        self.assertEqual(recorded.dumps(), saved)
        self.assertEqual(recorded.bindings(recorded.head)[0]["instance"], list(PATH))
