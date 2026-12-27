"""用合成身份账本和原生捕获验证固定铜的端点复查交接。"""
import unittest
from dataclasses import replace

from forgepcb import rule_inputs
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PadEnd, PhysicalReadback, PhysicalStack, Placed, Trace
from forgepcb.events import EventLog
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.native_endpoint_pose_dependency_recheck import prepare_placed_endpoint_recheck
from forgepcb.project import digest
from forgepcb.receipts import CheckResult
from forgepcb.rules import Interval, Rule, Selector
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask


MODE = "bench"
RULES = (Rule("fixed-lines", "1", "synthetic-spec", Selector(roles=("trace",)),
              (MODE,), "native", "width", "nm", Interval(50, 200), "trace.check", "1"),)
# 先按已知的两段铜、整段片段与规则身份确定各自 scope，不从待测返回值挑选。
SCOPE_A = "rules:" + digest(["fixed-lines", "native", MODE, "copper/a", "whole"])
SCOPE_B = "rules:" + digest(["fixed-lines", "native", MODE, "copper/b", "whole"])


def design(ref):
    # 同一张子图的两个实例，连原生短名也一致，只有实例路径能区分原生身份。
    return Snapshot("synthetic", {"sheet": "Sheet"}, {"n": "Common"}, (
        Component(("left",), "uid", "sheet", ref, "P", {"1": Pin("n")}),
        Component(("right",), "uid", "sheet", "U1", "P", {"1": Pin("n")}),
    ))


def hashes(plan):
    return {row["scope"]: row["input_hash"] for row in plan["activations"]}


def gap_reasons(full):
    return {g["scope"]: g["reason"] for g in full["gaps"]}


def unknown_receipts(revision, inputs):
    """合成未得出结论的检查回执，只核实归属与证据缺口。"""
    return tuple(CheckResult(revision, "trace.check", scope, "COMPLETED", "UNKNOWN",
                             input_hash=inputs[scope]) for scope in (SCOPE_A, SCOPE_B))


def recapture(data, **changes):
    physical = replace(data.physical, **changes)
    return replace(data, physical=physical, expected_physical_sha256=physical.fingerprint())


class PlacedEndpointRecheckTest(unittest.TestCase):
    def setUp(self):
        history = History.bootstrap(Revision("v1", 1, None, design("U1")))
        ids = {(tuple(row["instance"]), row["native_id"]): row["persistent_id"]
               for row in history.bindings(history.head)}
        self.target, self.other = ids[("left",), "uid"], ids[("right",), "uid"]
        self.assertNotEqual(self.target, self.other)
        material = Source("synthetic-material", "1", digest("material"))
        copper = Interval(35000, 35000)
        self.stack = PhysicalStack((
            Layer("top", "copper", copper, material),
            Layer("core", "dielectric", Interval(500000, 500000), material,
                  Interval(4000000, 4000000)),
            Layer("bottom", "copper", copper, material),
        ), Mask(material, False))
        self.traces = (
            Trace("a", "n", "top", 100, ((0, 0), (1000, 0)),
                  (PadEnd(self.target, "1"),), ("bottom",)),
            Trace("b", "n", "top", 100, ((0, 500), (1000, 500)),
                  (PadEnd(self.other, "1"),), ("bottom",)),
        )
        self.initial = self.capture(history, None, 0)
        self.log = EventLog(self.initial.snapshot())
        self.original = hashes(rule_inputs.stage_full(self.initial, RULES, mode=MODE))
        self.assertEqual(set(self.original), {SCOPE_A, SCOPE_B})

    def capture(self, history, parent_sha, x_nm):
        head = history.head
        source = Source("synthetic-readback", head.version, digest(["capture", head.version]))
        placements = (Placed(self.target, Pose(x_nm, 0, 0, "front")),
                      Placed(self.other, Pose(0, 500, 0, "front")))
        physical = PhysicalReadback(head, source, parent_sha, self.stack, placements, self.traces)
        return NativeReadback(history, head, physical, physical.fingerprint())

    def advance(self, prior, version, x_nm, ref="U1"):
        revision = Revision(version, prior.expected.generation + 1, prior.expected, design(ref))
        history, report = prior.history.advance(revision)
        self.assertTrue(report["recorded"], report)
        return self.capture(history, prior.expected_physical_sha256, x_nm)

    def prepare(self, before, after, *, sequence=1, parent=None, receipts=(), target=None,
                rules=RULES):
        return prepare_placed_endpoint_recheck(
            self.log, before, after, rules, mode=MODE,
            target_persistent_id=self.target if target is None else target,
            operation_id=f"read-{sequence}", cause_id="fixture", sequence=sequence,
            parent_event_id=parent, receipts=receipts)

    def test_move_changes_only_target_despite_same_ref_pin_net_and_local_uid(self):
        moved = self.advance(self.initial, "v2", 250)
        self.assertEqual(self.initial.physical.traces, moved.physical.traces)
        placement = "placement/" + self.target
        expected_changed = {"identity-head", "physical-readback", placement}
        expected_observed = expected_changed | {"copper/a", "rule-input/a"}
        result = self.prepare(self.initial, moved)
        self.assertTrue(result["pose_changed"])
        self.assertEqual(self.log.events[0].record(), result["event"])
        self.assertEqual(result["event"]["kind"], "native_readback")
        self.assertEqual(set(result["event"]["changed_ids"]), expected_changed)
        plan, full = result["committed"], result["stage_full"]
        self.assertEqual(plan["entry"], "COMMITTED")
        self.assertFalse(plan["full_recheck"])
        self.assertEqual(set(plan["observe_ids"]), expected_observed)
        for field in ("invalidated", "reconsider"):
            self.assertEqual([r["scope"] for r in plan[field]], [SCOPE_A])
        current = hashes(full)
        self.assertNotEqual(current[SCOPE_A], self.original[SCOPE_A])
        self.assertEqual(current[SCOPE_B], self.original[SCOPE_B])
        self.assertEqual(result["dependency_changes"], (dict(
            target_persistent_id=self.target,
            check_id="trace.check", scope=SCOPE_A, rule_id="fixed-lines", object_id="copper/a",
            before_revision="v1", after_revision="v2",
            fragment_id="whole", before_endpoints=(("copper/a", ("1",)),),
            after_endpoints=(("copper/a", ("1",)),), before_input_hash=self.original[SCOPE_A],
            after_input_hash=current[SCOPE_A]),))
        self.assertEqual(full["entry"], "STAGE_FULL")
        self.assertEqual(full["drift"], [])
        self.assertEqual(full["gate"], "BLOCKED")
        self.assertEqual(gap_reasons(full),
                         {SCOPE_A: "missing_receipt", SCOPE_B: "missing_receipt"})
        self.assertNotIn("verdict", result)
        self.assertNotIn("verdict", result["dependency_changes"][0])
        self.assertEqual({r["verdict"] for r in full["activations"]}, {"NOT_REQUESTED"})

    def test_moving_other_instance_does_not_invalidate_target(self):
        right_moved = recapture(self.advance(self.initial, "v2", 0), placements=(
            Placed(self.target, Pose(0, 0, 0, "front")),
            Placed(self.other, Pose(250, 500, 0, "front")),
        ))
        left = self.prepare(self.initial, right_moved)
        self.assertFalse(left["pose_changed"])
        self.assertEqual(left["dependency_changes"], ())
        self.assertEqual([r["scope"] for r in left["committed"]["reconsider"]], [SCOPE_B])
        # 对同一条已登记事件改查右侧持久件，位置变化和依据差只能归给 B。
        right = self.prepare(self.initial, right_moved, target=self.other)
        self.assertEqual(len(self.log.events), 1)
        self.assertTrue(right["pose_changed"])
        change, = right["dependency_changes"]
        self.assertEqual(change["scope"], SCOPE_B)
        self.assertEqual(change["after_endpoints"], (("copper/b", ("1",)),))

    def test_ref_pin_and_native_short_name_cannot_replace_persistent_id(self):
        moved = self.advance(self.initial, "v2", 250)
        for target in ("U1", "1", "uid", "U1.1"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.prepare(self.initial, moved, target=target)
        self.assertEqual(self.log.events, ())

    def test_handed_off_rows_distinguish_same_pin_on_shared_copper(self):
        # 同一条线两端都叫 U1.1。两端同时移动时，该线的前后摘要对两次查询相同。
        a, b = self.traces
        self.traces = (replace(a, terminals=(PadEnd(self.target, "1"), PadEnd(self.other, "1"))), b)
        prior = recapture(self.initial, traces=self.traces)
        self.log = EventLog(prior.snapshot())
        moved = recapture(self.advance(prior, "v2", 250), placements=(
            Placed(self.target, Pose(250, 0, 0, "front")),
            Placed(self.other, Pose(250, 500, 0, "front")),
        ))
        left = self.prepare(prior, moved)["dependency_changes"]
        right = self.prepare(prior, moved, target=self.other)["dependency_changes"]
        self.assertEqual({r["scope"] for r in left}, {SCOPE_A})
        self.assertEqual({r["scope"] for r in right}, {SCOPE_A, SCOPE_B})
        right_a = next(r for r in right if r["scope"] == SCOPE_A)
        self.assertEqual(left[0]["after_input_hash"], right_a["after_input_hash"])
        self.assertNotEqual(left[0], right_a)
        self.assertEqual(left[0]["target_persistent_id"], self.target)
        self.assertEqual(right_a["target_persistent_id"], self.other)

    def test_only_explicit_cross_trace_dependency_adds_a_scope_on_b(self):
        cross = replace(RULES[0], rule_id="pair",
                        selector=Selector(roles=("trace",), objects=("copper/b",)),
                        required_inputs=("rule-input/a",))
        pair_scope = "rules:" + digest(["pair", "native", MODE, "copper/b", "whole"])
        moved = self.advance(self.initial, "v2", 250)
        result = self.prepare(self.initial, moved, rules=(*RULES, cross))
        changes = {r["scope"]: r for r in result["dependency_changes"]}
        self.assertEqual(set(changes), {SCOPE_A, pair_scope})
        self.assertEqual(changes[pair_scope]["object_id"], "copper/b")
        self.assertEqual(changes[pair_scope]["after_endpoints"], (("copper/a", ("1",)),))
        self.assertEqual({g["scope"] for g in result["stage_full"]["gaps"]},
                         {SCOPE_A, SCOPE_B, pair_scope})

    def test_no_trace_uses_target_despite_same_net_and_matching_pin(self):
        a, b = self.traces
        self.traces = (replace(a, terminals=b.terminals), b)
        prior = recapture(self.initial, traces=self.traces)
        self.log = EventLog(prior.snapshot())
        result = self.prepare(prior, self.advance(prior, "v2", 250))
        self.assertTrue(result["pose_changed"])
        self.assertFalse(result["committed"]["full_recheck"])
        self.assertEqual(result["committed"]["reconsider"], [])
        self.assertEqual(result["dependency_changes"], ())
        self.assertEqual({g["scope"] for g in result["stage_full"]["gaps"]}, {SCOPE_A, SCOPE_B})

    def test_unknown_terminals_require_full_review_without_endpoint_attribution(self):
        a, b = self.traces
        moved = recapture(self.advance(self.initial, "v2", 250),
                          traces=(replace(a, terminals=None), b))
        result = self.prepare(self.initial, moved)
        self.assertTrue(result["pose_changed"])
        self.assertTrue(result["committed"]["full_recheck"])
        self.assertEqual(result["dependency_changes"], ())
        self.assertEqual(result["stage_full"]["gate"], "BLOCKED")
        self.assertEqual(gap_reasons(result["stage_full"]),
                         {SCOPE_A: "waiting_for_inputs", SCOPE_B: "waiting_for_inputs"})

    def test_missing_pose_is_not_evidence_of_motion(self):
        moved = recapture(self.advance(self.initial, "v2", 250),
                          placements=(Placed(self.other, Pose(0, 500, 0, "front")),))
        result = self.prepare(self.initial, moved)
        self.assertIsNone(result["pose_changed"])
        self.assertTrue(result["committed"]["full_recheck"])
        self.assertEqual(result["dependency_changes"], ())
        self.assertEqual(result["stage_full"]["gate"], "BLOCKED")

    def test_invalid_terminal_cannot_be_resolved_by_display_name_or_pin(self):
        moved = self.advance(self.initial, "v2", 250)
        a, b = self.traces
        for end in (PadEnd("U1", "1"), PadEnd("uid", "1"), PadEnd(self.target, "01")):
            bad = recapture(moved, traces=(replace(a, terminals=(end,)), b))
            with self.subTest(end=end), self.assertRaisesRegex(ValueError, "线铜端点"):
                self.prepare(self.initial, bad)
        self.assertEqual(self.log.events, ())

    def test_reject_skipped_identity_and_branched_physical_parent(self):
        moved = self.advance(self.initial, "v2", 250)
        later = self.advance(moved, "v3", 500)
        branch = recapture(moved, parent_sha256=digest("another-capture"))
        with self.assertRaisesRegex(ValueError, "非相邻身份版"):
            self.prepare(self.initial, later)
        with self.assertRaisesRegex(ValueError, "非相邻物理捕获版"):
            self.prepare(self.initial, branch)
        self.assertEqual(self.log.events, ())

    def test_mismatched_independent_checkpoints_do_not_advance_log(self):
        moved = self.advance(self.initial, "v2", 250)
        for bad in (replace(moved, expected=self.initial.expected),
                    replace(moved, expected_physical_sha256=self.initial.expected_physical_sha256)):
            with self.assertRaises(ValueError):
                self.prepare(self.initial, bad)
        self.assertEqual(self.log.events, ())

    def test_same_uid_ref_change_adds_no_dependency(self):
        renamed = self.advance(self.initial, "v2", 0, ref="U91")
        result = self.prepare(self.initial, renamed)
        self.assertEqual(set(result["event"]["changed_ids"]),
                         {"identity-head", "physical-readback", "symbol/" + self.target})
        self.assertFalse(result["pose_changed"])
        self.assertEqual(result["dependency_changes"], ())
        self.assertEqual(result["committed"]["reconsider"], [])
        self.assertEqual(result["committed"]["invalidated"], [])
        self.assertEqual(hashes(result["stage_full"]), self.original)

    def test_return_to_original_pose_still_needs_current_receipts(self):
        moved = self.advance(self.initial, "v2", 250)
        restored = self.advance(moved, "v3", 0)
        old = CheckResult("v1", "trace.check", SCOPE_A, "COMPLETED", "UNKNOWN",
                          gap="synthetic-unmeasured", input_hash=self.original[SCOPE_A])
        first = self.prepare(self.initial, moved)
        result = self.prepare(moved, restored, sequence=2, parent=first["event"]["event_id"],
                              receipts=(old,))
        self.assertEqual(result["event"]["parent_revision"], "v2")
        self.assertEqual(result["event"]["revision"], "v3")
        change, = result["dependency_changes"]
        self.assertEqual(change["scope"], SCOPE_A)
        self.assertEqual(change["before_input_hash"], hashes(first["stage_full"])[SCOPE_A])
        self.assertEqual(change["after_input_hash"], self.original[SCOPE_A])
        full = result["stage_full"]
        self.assertEqual(hashes(full), self.original)
        self.assertEqual(full["gate"], "BLOCKED")
        self.assertEqual(gap_reasons(full),
                         {SCOPE_A: "stale_receipt", SCOPE_B: "missing_receipt"})

    def test_fixed_vertices_move_and_restore_bind_both_receipts_to_each_revision(self):
        moved = self.advance(self.initial, "v2", 250)
        restored = self.advance(moved, "v3", 0)
        vertices = {"a": ((0, 0), (1000, 0)), "b": ((0, 500), (1000, 500))}
        for data, x_nm in ((self.initial, 0), (moved, 250), (restored, 0)):
            self.assertEqual({t.copper_id: t.vertices_nm for t in data.physical.traces}, vertices)
            self.assertEqual({p.component_id: p.pose for p in data.physical.placements},
                             {self.target: Pose(x_nm, 0, 0, "front"),
                              self.other: Pose(0, 500, 0, "front")})

        # 先独立全量编译移位版。恢复版预期按原位输入确定，不取自待测交接。
        shifted = hashes(rule_inputs.stage_full(moved, RULES, mode=MODE))
        self.assertNotEqual(shifted[SCOPE_A], self.original[SCOPE_A])
        self.assertEqual(shifted[SCOPE_B], self.original[SCOPE_B])
        inputs = {"v1": self.original, "v2": shifted, "v3": self.original}
        receipts = {rev: unknown_receipts(rev, rows) for rev, rows in inputs.items()}
        current = {SCOPE_A: "receipt_unknown", SCOPE_B: "receipt_unknown"}
        stale = {SCOPE_A: "stale_receipt", SCOPE_B: "stale_receipt"}
        baseline = rule_inputs.stage_full(self.initial, RULES, mode=MODE, receipts=receipts["v1"])
        self.assertEqual(gap_reasons(baseline), current)
        self.assertEqual(baseline["gate"], "BLOCKED")

        parent = None
        for seq, before, after, old_revs in (
                (1, self.initial, moved, ("v1",)),
                (2, moved, restored, ("v1", "v2"))):
            prior, revision = before.expected.version, after.expected.version
            # 旧回执与唯一的当版回执并存时只评估当版。
            combined = tuple(r for rev in (*old_revs, revision) for r in receipts[rev])
            result = self.prepare(before, after, sequence=seq, parent=parent, receipts=combined)
            self.assertEqual(set(result["event"]["changed_ids"]),
                             {"identity-head", "physical-readback", "placement/" + self.target})
            change, = result["dependency_changes"]
            self.assertEqual(change["scope"], SCOPE_A)
            self.assertEqual((change["before_revision"], change["after_revision"]), (prior, revision))
            self.assertEqual(change["before_input_hash"], inputs[prior][SCOPE_A])
            self.assertEqual(change["after_input_hash"], inputs[revision][SCOPE_A])
            full = result["stage_full"]
            self.assertEqual(hashes(full), inputs[revision])
            self.assertEqual(gap_reasons(full), current)
            self.assertEqual(full["drift"], [])
            self.assertEqual(full["gate"], "BLOCKED")

            # 重投同一事件，仅给旧版回执，逐版核实证据缺口与依据差互不影响。
            for old in old_revs:
                with self.subTest(revision=revision, supplied=old):
                    past = self.prepare(before, after, sequence=seq, parent=parent,
                                        receipts=receipts[old])
                    self.assertEqual(past["dependency_changes"], result["dependency_changes"])
                    self.assertEqual(gap_reasons(past["stage_full"]), stale)
                    self.assertEqual(past["stage_full"]["gate"], "BLOCKED")
            self.assertEqual(len(self.log.events), seq)
            parent = result["event"]["event_id"]

    def test_restore_rejects_wrong_digest_and_ambiguous_current_receipts(self):
        moved = self.advance(self.initial, "v2", 250)
        restored = self.advance(moved, "v3", 0)
        shifted = hashes(rule_inputs.stage_full(moved, RULES, mode=MODE))
        a, b = unknown_receipts("v3", self.original)
        wrong_a = replace(a, input_hash=shifted[SCOPE_A])
        first = self.prepare(self.initial, moved)
        result = self.prepare(moved, restored, sequence=2, parent=first["event"]["event_id"],
                              receipts=(wrong_a, b, b))
        self.assertEqual(gap_reasons(result["stage_full"]),
                         {SCOPE_A: "stale_receipt", SCOPE_B: "ambiguous_receipt"})
        self.assertEqual(result["stage_full"]["gate"], "BLOCKED")
        self.assertEqual([r["scope"] for r in result["dependency_changes"]], [SCOPE_A])
