"""Z09：同一可复核工作集、两种顺序、真实本地进程冷接续。"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys
import unittest

from forgepcb import events, workflow as w, workflow_journal as j
from forgepcb.project import canonical, digest
from forgepcb.task_context_access import Version
from test_workflow import RULE, card, receipt, task


RAW = {"logical/clock": b"clock-10", "native/left": b"slot-L", "native/right": b"slot-R",
       "mechanical/enclosure": b"case"}
SHARED = "logical/clock"


def observation(sequence=7, *, raw=RAW, **changes):
    return j.Observation(**(dict(project="p", revision="r1", fingerprint=digest("readback"),
                                 sequence=sequence, inputs=tuple(
        (name, sha256(value).hexdigest() if value is not None else None)
        for name, value in raw.items())) | changes))


def declared(id_, cluster, domain, goal, locked, reads, checks, after=()):
    needs = tuple(w.Need(check, domain + "/" + id_, RULE, "test-observer") for check in checks)
    return j.Step(id_, cluster, domain, goal, locked, reads, needs,
                  "run", "pcb-routing", (domain + "/" + id_,), digest("proposal/" + id_), after)


def plan():
    return j.Plan("p", (
        declared("0-share", "00-plan", "logical", "固定共享时钟", ("clock",), (SHARED,), ("clock-source",)),
        declared("1-a", "left", "logical", "左端选型", ("left-pin",), (SHARED, "native/left"), ("pinout",)),
        declared("2-a", "left", "native", "左端走线初验", ("left-pin",), (SHARED, "native/left"),
                 ("physical-clearance", "clock-timing"), ("1-a",)),
        declared("1-b", "right", "logical", "右端选型", ("right-pin",), (SHARED, "native/right"), ("pinout",)),
        declared("2-b", "right", "native", "右端跨域初验", ("right-pin",), (SHARED, "native/right"),
                 ("physical-clearance", "clock-timing"), ("1-b",)),
        declared("3-final", "merge", "mixed", "汇合", (), (SHARED, "mechanical/enclosure"),
                 ("assembly", "mechanical"), ("2-a", "2-b")),
        declared("4-unrelated", "z-other", "mechanical", "独立限高", ("case",), ("mechanical/enclosure",), ("height",)),
    ), ((SHARED, "0-share"),))


def process(log, step, current, *, missing=(), old=None):
    t = log.task(step.id, current=current)
    evidence = tuple(receipt(t, n, **({"revision": old} if old else {})) for n in t.needs
                     if n.check not in missing)
    return log.record(t, current=current, now=10, actor="operator", receipts=evidence)


def needed(row):
    return tuple(check["check"] for check in row["needed_checks"])


def state(log, current):
    return {row["task"]: row for row in log.status(current=current)["tasks"]}


class JournalTests(unittest.TestCase):
    def test_z09_same_coverage_measured_reads_and_ordered_shared_plan(self):
        steps = plan()
        current = observation()
        reads, verdicts = [], []

        def get(version, key, stamp):
            self.assertEqual(version, "r1")
            reads.append((key, stamp))
            return RAW[key]

        def check(step, kind, data):
            self.assertEqual(data.keys(), set(step.reads))
            self.assertEqual(data, {k: RAW[k] for k in step.reads})
            verdicts.append((step.id, kind.check, kind.scope, kind.role))
            return "FAIL" if kind.check == "mechanical" else "PASS"

        results = j.compare(steps, current, get, check)
        first, second = results["grouped"], results["interleaved"]
        self.assertEqual(first["order"], ("0-share", "1-a", "2-a", "1-b", "2-b", "3-final", "4-unrelated"))
        self.assertNotEqual(first["order"], second["order"])
        self.assertEqual(first["coverage"], second["coverage"])
        expected = sorted((step.id, k.check, k.scope, k.role) for step in steps.steps for k in step.checks)
        self.assertEqual(sorted(verdicts), sorted(expected + expected))
        self.assertIn(("3-final", "mechanical", "mixed/3-final", "test-observer", "FAIL"), first["coverage"])
        self.assertEqual(len(reads), len(first["reads"]) + len(second["reads"]))
        self.assertEqual((first["repeated_reads"], second["repeated_reads"]), (4, 8))
        self.assertLess(first["repeated_bytes"], second["repeated_bytes"])
        with self.assertRaises(ValueError):
            j.compare(steps, current, lambda *x: b"wrong sample", check)

    def test_cold_restart_input_drift_preserves_history_and_rechecks_cross_domain(self):
        p = plan()
        s = observation()
        log = j.Journal(p, s)
        by_id = {step.id: step for step in p.steps}
        for step in p.schedule("grouped"):
            if step != "3-final":
                process(log, by_id[step], s, missing=("clock-timing",) if step == "2-b" else ())
        with self.assertRaisesRegex(ValueError, "未就绪"):
            process(log, by_id["3-final"], s)
        before = state(log, s)
        self.assertEqual(before["2-a"]["state"], "PROCESSED")
        self.assertEqual(needed(before["2-b"]), ("clock-timing",))
        self.assertEqual(before["3-final"]["state"], "HOLD")
        txt = log.dumps()
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            path.write_text(txt, encoding="utf-8")
            program = """
import json, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_workflow_journal import j, observation
row = j.Journal.loads(Path(sys.argv[1]).read_text(encoding="utf-8"),
                      expected=sys.argv[2], current=observation())
print(json.dumps(row.status(current=observation())))
"""
            out = subprocess.run([sys.executable, "-B", "-c", program, str(path), log.checkpoint],
                                 capture_output=True, check=True, text=True)
            self.assertEqual(json.loads(out.stdout), json.loads(canonical(log.status(current=s))))
        resumed = j.Journal.loads(txt, expected=log.checkpoint, current=s)
        late = replace(s, sequence=8, revision="r2", fingerprint=digest("new"))
        unavailable = observation(8, raw=RAW | {SHARED: None}, revision="r2", fingerprint=late.fingerprint)
        with self.assertRaises(ValueError):
            resumed.observe(unavailable, parent=digest("fork"))
        diff = resumed.observe(unavailable, parent=s.checkpoint)
        self.assertEqual(diff["changed"], (SHARED,))
        self.assertEqual(diff["affected"], ("0-share", "1-a", "1-b", "2-a", "2-b", "3-final"))
        self.assertIsNone(resumed.observe(unavailable, parent=s.checkpoint))
        with self.assertRaises(ValueError):
            resumed.status(current=s)
        with self.assertRaises(ValueError):
            j.Journal.loads(txt, expected=log.checkpoint, current=unavailable)
        report = state(resumed, unavailable)
        self.assertEqual(report["2-a"]["locked"], ("left-pin",))
        self.assertEqual(report["2-a"]["goal"], "左端走线初验")
        self.assertEqual(report["2-a"]["missing_inputs"], (SHARED,))
        self.assertEqual(needed(report["2-a"]), ("clock-timing", "physical-clearance"))
        self.assertEqual(report["4-unrelated"]["state"], "PROCESSED")
        new = observation(9, raw=RAW | {SHARED: b"clock-11"}, revision="r3", fingerprint=digest("newer"))
        resumed.observe(new, parent=unavailable.checkpoint)
        for id_ in ("0-share", "1-a", "1-b", "2-a"):
            process(resumed, by_id[id_], new)
        process(resumed, by_id["2-b"], new, old="r1")
        self.assertEqual(needed(state(resumed, new)["2-b"]), ("clock-timing", "physical-clearance"))
        self.assertEqual(state(resumed, new)["3-final"]["state"], "HOLD")
        process(resumed, by_id["2-b"], new)
        process(resumed, by_id["3-final"], new)
        self.assertEqual(state(resumed, new)["3-final"]["state"], "PROCESSED")
        initial = json.loads(txt)["records"]
        self.assertEqual(json.loads(resumed.dumps())["records"][:len(initial)], initial)
        restored = j.Journal.loads(resumed.dumps(), expected=resumed.checkpoint, current=new)
        self.assertEqual(restored.status(current=new), resumed.status(current=new))

    def test_invalid_history_sequence_malformed_and_unexplained_drift(self):
        p, first = plan(), observation()
        log = j.Journal(p, first)
        with self.assertRaises(ValueError):
            log.observe(replace(first, sequence=9), parent=first.checkpoint)
        with self.assertRaises(ValueError):
            log.observe(replace(first, sequence=8, project="foreign"), parent=first.checkpoint)
        with self.assertRaises(ValueError):
            log.observe(replace(first, sequence=8, inputs=first.inputs[1:]), parent=first.checkpoint)
        next_ = replace(first, sequence=8, fingerprint=digest("unexplained"))
        self.assertEqual(log.observe(next_, parent=first.checkpoint)["affected"],
                         tuple(s.id for s in p.steps))
        edited = json.loads(log.dumps())
        edited["records"][0]["difference"]["affected"] = []
        payload = canonical(edited)
        # Even when an untrusted file updates its hash, replay rejects a forged derived summary.
        with self.assertRaises(ValueError):
            j.Journal.loads(payload, expected=sha256(payload.encode()).hexdigest(), current=next_)
        for old in (first, replace(next_, sequence=9)):
            with self.assertRaises(ValueError):
                j.Journal.loads(log.dumps(), expected=log.checkpoint, current=old)
        with self.assertRaises(ValueError):
            replace(p, steps=(replace(p.steps[0], after=("2-a",)), *p.steps[1:]))

    def test_r04a_projection_and_new_epoch_reject_rewrapped_old_proof(self):
        logical = events.Snapshot("p", "r1", "logical", (events.Fact("clock", "first", ()),))
        native = events.Snapshot("p", "n1", "native", (events.Fact("left", "first", ()),))
        log = events.EventLog(logical, native)
        roots = ("logical/clock", "native/left", "native/missing")
        prior = j.Observation.from_events(log, expected=log.checkpoint, primary="native", roots=roots)
        revised = replace(logical, revision="r2", facts=(events.Fact("clock", "second", ()),))
        log.append(events.EngineeringEvent("e", "op", 1, "change", logical, revised))
        nxt = j.Observation.from_events(log, expected=log.checkpoint, primary="native", roots=roots)
        self.assertEqual((prior.revision, nxt.revision, prior.fingerprint, nxt.fingerprint),
                         ("n1", "n1", native.fingerprint, native.fingerprint))
        self.assertEqual((prior.sequence, nxt.sequence), (0, 1))
        self.assertNotEqual(dict(prior.inputs)[SHARED], dict(nxt.inputs)[SHARED])
        self.assertEqual(dict(prior.inputs)["native/left"], dict(nxt.inputs)["native/left"])
        self.assertIsNone(dict(nxt.inputs)["native/missing"])
        v = Version("p", "n1", native.fingerprint, "run")
        n = w.Need("clock-timing", "native/left", RULE)
        t = task(version=v, needs=(n,), anchor=prior.checkpoint)
        old = receipt(t, n)
        changed = replace(t, anchor=nxt.checkpoint)
        report = card(changed, receipts=(old,))
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["required_checks"][0]["reason"], "stale_or_wrong_binding")
        fresh = card(changed, receipts=(receipt(changed, n),))
        self.assertEqual(fresh["status"], "READY")

    def test_wrong_verified_scope_mode_role_and_generation_remain_unprocessed(self):
        step = declared("indicator", "local", "logical", "验证时序", ("pin/A",),
                        (SHARED,), ("timing",))
        p = j.Plan("p", (step,), ())
        obs = observation()
        journal = j.Journal(p, obs)
        actual = journal.task("indicator", current=obs)
        trusted = actual.needs[0]
        wrong_scope = replace(trusted, scope="logical/logic/sensor/symbol")
        exact_scope = replace(trusted, scope="logical/logic/indicator/symbol")
        step = replace(step, checks=(exact_scope,))
        journal = j.Journal(replace(p, steps=(step,)), obs)
        actual = journal.task("indicator", current=obs)
        alternatives = (
            replace(actual, needs=(wrong_scope,)),
            replace(actual, version=replace(actual.version, mode="sleep")),
            replace(actual, needs=(replace(exact_scope, role="diagnostic"),)),
            replace(actual, generation=actual.generation + 1),
            replace(actual, allowed=("logical/logic/sensor/symbol",)),
        )
        for foreign in alternatives:
            other_receipt = receipt(foreign, foreign.needs[0])
            valid_elsewhere = card(foreign, receipts=(other_receipt,))
            self.assertEqual(valid_elsewhere["status"], "READY")
            with self.assertRaises(ValueError):
                journal.record(foreign, current=obs, now=10, actor="operator", receipts=(other_receipt,))
            bad = journal.record(actual, current=obs, now=10, actor="operator", receipts=(other_receipt,))
            self.assertEqual(bad["status"], "HOLD")
            self.assertEqual(state(journal, obs)["indicator"]["needed_checks"],
                             (dict(check="timing", scope=exact_scope.scope, role=exact_scope.role,
                                   input_hash=actual.check_input(exact_scope)),))
        checked = receipt(actual, exact_scope)
        self.assertEqual(journal.record(actual, current=obs, now=10, actor="operator",
                                        receipts=(checked,))["status"], "READY")
        self.assertEqual(state(journal, obs)["indicator"]["state"], "PROCESSED")
        resumed = j.Journal.loads(journal.dumps(), expected=journal.checkpoint, current=obs)
        self.assertEqual(state(resumed, obs), state(journal, obs))
        altered = json.loads(journal.dumps())
        altered["records"][-1]["receipts"][0]["input_hash"] = digest("rewrapped-input")
        fake = canonical(altered)
        with self.assertRaises(ValueError):
            j.Journal.loads(fake, expected=sha256(fake.encode()).hexdigest(), current=obs)

    def test_candidate_and_role_receipt_input_changes_on_observation_advance(self):
        p, start = plan(), observation()
        log = j.Journal(p, start)
        target = log.task("4-unrelated", current=start)
        proof = receipt(target, target.needs[0])
        log.record(target, current=start, now=10, actor="operator", receipts=(proof,))
        changed = replace(start, sequence=8, proposals=((target.id, digest("changed-pose")),))
        diff = log.observe(changed, parent=start.checkpoint)
        self.assertEqual(diff["changed_proposals"], (target.id,))
        self.assertEqual(diff["affected"], (target.id,))
        now = log.task(target.id, current=changed)
        self.assertEqual(log.record(now, current=changed, now=10, actor="operator",
                                    receipts=(proof,))["status"], "HOLD")
        self.assertEqual(needed(state(log, changed)[target.id]), ("height",))
        self.assertEqual(log.record(now, current=changed, now=10, actor="operator",
                                    receipts=(receipt(now, now.needs[0]),))["status"], "READY")

    def test_same_revision_input_change_and_late_results(self):
        p, first = plan(), observation()
        log = j.Journal(p, first)
        target = next(s for s in p.steps if s.id == "4-unrelated")
        process(log, target, first)
        current = observation(8, raw=RAW | {"mechanical/enclosure": b"revised"})
        diff = log.observe(current, parent=first.checkpoint)
        self.assertEqual(diff["affected"], ("3-final", "4-unrelated"))
        self.assertEqual(needed(state(log, current)["4-unrelated"]), ("height",))
        with self.assertRaises(ValueError):
            log.record(target.task(first), current=current, now=10, actor="operator")
