"""合成事实与模拟任务；不运行仿真器，不读写 EDA 工程。"""
from dataclasses import replace
import unittest

from forgepcb.events import Binding, EngineeringEvent, EventLog, Fact, Snapshot, impact
from forgepcb.receipts import CheckResult


ACTIVE = dict(applicable=True, cancelled=False)


def circuit(revision, *, title="A", inductance="10uH", library="v1", model="v1", stack="v1"):
    return Snapshot("demo", revision, "logical", (
        Fact("title", title, ()), Fact("library", library, ()), Fact("model", model, ()),
        Fact("stack", stack, ()), Fact("inductor", inductance, ("library",)),
        Fact("circuit", "feedback", ("inductor",)), Fact("sim", "dc", ("model", "circuit")),
        Fact("copper", "geometry", ("stack",)), Fact("drawing", "sheet", ("title", "circuit")),
        Fact("physical", "channel", ("copper", "sim"))))


def binding(snapshot, gen=1, root="sim"):
    return Binding(snapshot, "check", "cold", "solver:1", (root,), gen)


def check(job):
    return CheckResult(job.snapshot.revision, job.check_id, job.scope, "COMPLETED", "PASS",
                       ("synthetic:1",), input_hash=job.dependency_digest)


class EventTests(unittest.TestCase):
    def setUp(self):
        self.a = circuit("R12")
        self.b = circuit("R13", title="B")
        self.c = circuit("R14", title="B", inductance="22uH")
        self.first = EngineeringEvent("E1", "O1", 1, "rename", self.a, self.b)
        self.second = EngineeringEvent("E2", "O2", 2, "tune", self.b, self.c, "E1")
        self.log = EventLog(self.a)

    def test_sequence_and_idempotent_replay(self):
        self.assertEqual(self.log.append(self.first).observe_ids, ("drawing", "title"))
        self.assertIsNone(self.log.append(self.first))
        expected = self.log.append(self.second)
        self.assertIsNone(self.log.append(self.first))
        replay = EventLog(self.a)
        replay.append(self.first)
        self.assertEqual(replay.append(self.second), expected)
        self.assertEqual(replay.head("logical"), self.c)
        self.assertEqual(expected.changed_ids, ("inductor",))
        record = self.second.record()
        self.assertEqual(record["before_refs"], (("inductor", "10uH", ("library",)),))
        self.assertEqual(record["after_refs"], (("inductor", "22uH", ("library",)),))
        self.assertEqual(record["parent_hash"], self.first.record()["snapshot_hash"])
        self.assertEqual(record["kind"], "logic_committed")

    def test_reject_drift_reused_ids_and_forks_without_advancing(self):
        self.log.append(self.first)
        for event in (replace(self.first, cause_id="other"), replace(self.second, operation_id="O1"),
                      replace(self.second, sequence=1), replace(self.second, parent_event_id=None),
                      replace(self.second, before=circuit("R13", title="forged")),
                      replace(self.second, after=self.a)):
            with self.subTest(event=event.event_id), self.assertRaises(ValueError):
                self.log.append(event)
        self.assertEqual(self.log.head("logical"), self.b)
        self.log.append(self.second)

    def test_gap_stops_receiving_until_reconciled(self):
        with self.assertRaisesRegex(ValueError, "缺口"):
            self.log.append(self.second)
        self.assertEqual(self.log.head("logical"), self.a)
        with self.assertRaisesRegex(ValueError, "对账"):
            self.log.append(self.first)
        job = binding(self.a)
        self.assertEqual(self.log.receive(job, job, check(job), **ACTIVE).reason, "sequence_gap")

    def test_logical_and_native_are_separate_even_with_identical_ids(self):
        native = replace(self.a, snapshot_kind="native")
        readback = replace(self.b, snapshot_kind="native")
        self.assertNotEqual(native.fingerprint, self.a.fingerprint)
        self.assertNotEqual(binding(native).dependency_digest, binding(self.a).dependency_digest)
        for bad in (native, replace(self.b, project_id="other")):
            with self.assertRaises(ValueError):
                impact(self.a, bad)
        log = EventLog(self.a, native)
        log.append(self.first)
        self.assertEqual(log.head("native"), native)
        event = replace(self.second, before=native, after=readback)
        log.append(event)
        self.assertEqual(event.record()["kind"], "native_readback")
        self.assertEqual(log.head("logical"), self.b)
        self.assertEqual(log.head("native"), readback)

    def test_order_is_not_semantic_and_bad_identity_is_rejected(self):
        facts = tuple(replace(f, depends_on=f.depends_on[::-1]) for f in reversed(self.a.facts))
        reordered = replace(self.a, facts=facts)
        self.assertEqual(reordered.fingerprint, self.a.fingerprint)
        self.assertEqual(binding(reordered).dependency_digest, binding(self.a).dependency_digest)
        with self.assertRaises(ValueError):
            replace(self.first, after=replace(reordered, revision="R13"))
        for facts in ((), self.a.facts + self.a.facts, list(self.a.facts)):
            with self.assertRaises(ValueError):
                replace(self.a, facts=facts)
        with self.assertRaises(ValueError):
            Fact("id", "1", ("dup", "dup"))
        with self.assertRaises(ValueError):
            replace(self.first, sequence=True)
        with self.assertRaises(ValueError):
            binding(self.a, gen=False)

    def test_deletions_relations_and_cycles_do_not_expand_permission(self):
        old = Snapshot("p", "1", "native", (Fact("A", "1", ()), Fact("B", "1", ("A", "C")),
                                            Fact("C", "1", ("B",)), Fact("D", "1", ())))
        new = replace(old, revision="2", facts=(Fact("B", "1", ("C",)), Fact("C", "1", ("B",)),
                                               Fact("D", "1", ()), Fact("E", "1", ("C",))))
        delta = impact(old, new, whitelist=("A", "E"))
        self.assertEqual(delta.changed_ids, ("A", "B", "E"))
        self.assertEqual(delta.observe_ids, ("A", "B", "C", "E"))
        self.assertEqual(delta.outside_whitelist, ("B",))
        self.assertEqual(impact(old, new).outside_whitelist, delta.changed_ids)
        self.assertNotEqual(binding(old, root="C").dependency_digest, binding(new, root="C").dependency_digest)
        record = EngineeringEvent("e", "op", 1, "edit", old, new).record()
        self.assertEqual([f[0] for f in record["before_refs"]], ["A", "B"])
        self.assertEqual([f[0] for f in record["after_refs"]], ["B", "E"])

    def test_unknown_and_dangling_edges_require_full_review(self):
        for dependencies in (None, ("absent",)):
            unknown = replace(self.a, facts=self.a.facts + (Fact("extra", "v1", dependencies),))
            self.assertIsNone(binding(unknown).dependency_digest)
            for left, right in ((unknown, self.b), (self.b, unknown)):
                delta = impact(left, right, whitelist=("title",))
                self.assertTrue(delta.full_recheck)
                self.assertEqual(delta.observe_ids, tuple(sorted(unknown.index())))
                self.assertEqual(delta.outside_whitelist, ("extra",))
        self.assertIsNone(binding(self.a, root="missing").dependency_digest)

    def test_incremental_vs_full_rehash_by_object(self):
        for key in ("stack", "library", "model", "inductance", "title"):
            other = circuit("R13", **{key: "new"})
            with self.subTest(key=key):
                full = {root for root in self.a.index()
                        if binding(self.a, root=root).dependency_digest
                        != binding(other, root=root).dependency_digest}
                self.assertEqual(set(impact(self.a, other).observe_ids), full)

    def test_only_already_accepted_evidence_can_be_referenced(self):
        a, b, c = binding(self.a), binding(self.b, 2), binding(self.c, 3)
        original = check(a)
        accepted = self.log.receive(a, a, original, **ACTIVE)
        self.assertEqual(accepted.state, "CURRENT")
        self.log.append(self.first)
        late = self.log.receive(a, b, original, **ACTIVE)
        self.assertEqual(late.state, "STALE")
        self.assertEqual(self.log.reference(late, b, **ACTIVE).state, "STALE")
        ref = self.log.reference(accepted, b, **ACTIVE)
        self.assertEqual(ref.state, "REFERENCE")
        self.assertEqual(ref.binding.snapshot.revision, "R13")
        self.assertEqual(ref.result.revision, "R12")
        for changed in (replace(b, scope="warm"), replace(b, checker_version="v2"),
                        replace(b, generation=1), replace(b, roots=("physical",))):
            self.assertEqual(self.log.reference(accepted, changed, **ACTIVE).state, "STALE")
        self.log.append(self.second)
        self.assertEqual(self.log.reference(accepted, c, **ACTIVE).state, "STALE")
        self.assertEqual(self.log.receive(a, c, original, **ACTIVE).state, "STALE")
        self.assertEqual(self.log.receive(a, a, original, **ACTIVE).reason, "parent_drift")

    def test_reverting_a_change_does_not_resurrect_evidence(self):
        a = binding(self.a)
        accepted = self.log.receive(a, a, check(a), **ACTIVE)
        self.log.append(self.first)
        self.log.append(self.second)
        reverted = replace(self.b, revision="R15")
        self.log.append(EngineeringEvent("E3", "O3", 3, "revert", self.c, reverted, "E2"))
        d = binding(reverted, 4)
        self.assertEqual(a.dependency_digest, d.dependency_digest)
        self.assertEqual(self.log.reference(accepted, d, **ACTIVE).reason, "dependency_changed")

    def test_generation_cancellation_and_wrong_inputs(self):
        a = binding(self.a)
        result = check(a)
        for flags in (dict(applicable=False), dict(cancelled=True)):
            self.assertEqual(self.log.receive(a, a, result, **(ACTIVE | flags)).state, "STALE")
        changed = replace(a, generation=2)
        self.assertEqual(self.log.receive(a, changed, result, **ACTIVE).reason, "generation_changed")
        for wrong in (dict(input_hash="old"), dict(scope="warm"), dict(check_id="wrong"),
                      dict(revision="R10"), dict(verdict="STALE")):
            with self.subTest(wrong=wrong):
                decision = self.log.receive(a, a, replace(result, **wrong), **ACTIVE)
                self.assertEqual(decision.state, "STALE")


if __name__ == "__main__":
    unittest.main()
