"""R09a 纯内存合成测试，不调用仿真程序、EDA 或物理设备。"""
from dataclasses import replace
import unittest

from forgepcb import circuit_evidence as c
from forgepcb.events import Binding, EngineeringEvent, Fact, Snapshot
from forgepcb.source_checks import Source
from forgepcb.verification_queue import Request, VerificationQueue


NETLIST = Source("synthetic-extract", "n1", "a" * 64)
PLAN = Source("synthetic-contract", "p1", "b" * 64)
IDEAL = Source("synthetic-models", "m1", "c" * 64)
SAMPLES = Source("synthetic-observation", "stub-1", "d" * 64)
MODELS = tuple(c.Model(id, kind, ("p", "n"), 1, maximum, ("run",), IDEAL, id)
               for id, kind, maximum in (("r", "resistor", 1000), ("c", "capacitor", 100),
                                         ("v", "source", 5000), ("l", "load", 100)))
PARTS = (c.Part("src", "v", 2000, "mV", (("p", "top"), ("n", "gnd"))),
         c.Part("fb", "r", 100, "ohm", (("p", "top"), ("n", "out"))),
         c.Part("store", "c", 20, "nF", (("p", "out"), ("n", "gnd"))),
         c.Part("sink", "l", 10, "uA", (("p", "out"), ("n", "gnd"))))
CIRCUIT = c.Circuit("feedback", "gnd", PARTS, NETLIST, "sheet.1", True)
CASE = c.Case("base", CIRCUIT.id, "run", "nominal",
              (("src","p","top"), ("src","n","gnd"), ("fb","p","top"), ("fb","n","out"),
               ("store","p","out"), ("store","n","gnd"), ("sink","p","out"), ("sink","n","gnd")),
              (), "src", "out", (("gnd",0), ("out",0), ("top",0)),
              100, 50, 5, 10, 100, 900, PLAN, "case.1")
CORNER = replace(CASE, id="hot-load", corner="high_load", overrides=(("sink", 90, "uA"),), locator="case.2")


def snapshot(revision="r1", circuit=CIRCUIT, models=MODELS, cases=(CASE,CORNER), label="title"):
    return Snapshot("demo", revision, "logical",
                    c.logical_facts((circuit,), models, cases) + (Fact("drawing-label", label, ()),))


def prepare(view=None, circuit=CIRCUIT, models=MODELS, case=CASE, **opts):
    if view is None:
        view = snapshot(circuit=circuit, models=models, cases=(case,))
    settings = dict(generation=1, solver_version="stub-1", max_points=100,
                    owner="logic", needed_by="selection_review")
    return c.prepare(view, circuit, models, case, **(settings | opts))


def stub(prepared, **changes):
    """预造方波，与电路求解无关。高低交替仅用于检查证据接口。"""
    case = prepared.case
    bound = prepared.request.binding
    samples = tuple((at, 1200 if at % 100 in (50,60,70,80,90) else 0)
                    for at in range(0, case.period_us * case.cycles + 1, 10))
    options = dict(descriptor_hash=prepared.request.input_hash, snapshot_hash=bound.snapshot.fingerprint,
                   generation=bound.generation, solver_version=prepared.solver_version, time_unit="us",
                   voltage_unit="mV", measured_net=case.measure, reference_net=prepared.circuit.reference,
                   source=SAMPLES, locator="buffer.1", converged=True, samples=samples)
    return c.Waveform(**(options | changes))


def event(seq, before, after):
    return EngineeringEvent(f"event{seq}", f"op{seq}", seq, "change", before, after,
                            f"event{seq-1}" if seq > 1 else None)


class CircuitEvidenceTests(unittest.TestCase):
    def test_t07_normal_five_cycles_and_explicit_corner(self):
        nominal, corner = prepare(), prepare(case=CORNER)
        self.assertEqual(nominal.request.wait_reason, "")
        self.assertNotEqual(nominal.request.input_hash, corner.request.input_hash)
        for row, peak in ((nominal,10), (corner,90)):
            self.assertEqual(dict(row.descriptor["units"]), {"time":"us", "voltage":"mV"})
            sink = next(x for x in row.descriptor["parts"] if x["id"] == "sink")
            self.assertEqual((sink["value"], sink["unit"]), (peak, "uA"))
            report = c.observe(row, stub(row))
            self.assertEqual(report["receipt"].verdict,"PASS")
            self.assertEqual(report["cycles"], ((1,1),)*5)
            self.assertEqual(report["hardware"], "UNKNOWN")

    def test_t07_wrong_endpoint_is_not_queued(self):
        wrong = replace(CIRCUIT, parts=tuple(replace(p, pins=(("p","gnd"),("n","top")))
                                             if p.id == "src" else p for p in PARTS))
        row = prepare(circuit=wrong)
        self.assertIn("connection:src/p", row.request.missing)
        self.assertIn("connection:src/n", row.request.missing)
        self.assertEqual(c.observe(row, stub(row))["receipt"].verdict, "UNKNOWN")
        pred = replace(CASE, source=NETLIST)
        self.assertIn("non_independent_connections", prepare(case=pred).request.missing)

    def test_t07_missing_model_and_inapplicable_units_or_mode(self):
        missing = prepare(models=MODELS[:-1])
        self.assertIn("model:sink", missing.request.missing)
        self.assertEqual(missing.request.wait_reason, "waiting_for_inputs")
        for case in (replace(CASE, mode="unsupported"), replace(CASE, overrides=(("fb",1,"kohm"),)),
                     replace(CASE, overrides=(("fb",1001,"ohm"),))):
            row = prepare(case=case)
            self.assertIn("model_domain:fb", row.request.missing)
        withdrawn = tuple(replace(m,state="withdrawn") if m.id=="r" else m for m in MODELS)
        self.assertIn("model:fb", prepare(models=withdrawn).request.missing)

    def test_t07_nonconverged_missing_wrong_probe_and_truncated_wave(self):
        row = prepare()
        good = stub(row)
        for wave, gap in [(None, "waveform_missing"),
                          (replace(good, converged=False), "not_converged"),
                          (replace(good, samples=good.samples[:-1]), "insufficient_or_unordered_samples"),
                          (replace(good, samples=good.samples[:3]+good.samples[5:]),
                           "insufficient_or_unordered_samples"),
                          (replace(good, voltage_unit="V"), "units_mismatch"),
                          (replace(good, samples=((0, 6001),) + good.samples[1:]),
                           "waveform_outside_supported_domain"),
                          (replace(good, measured_net="top"), "probe_binding_mismatch"),
                          (replace(good, source=PLAN), "non_independent_observation")]:
            with self.subTest(gap=gap):
                report = c.observe(row, wave)
                self.assertEqual((report["receipt"].verdict,report["gap"]), ("UNKNOWN",gap))
        self.assertEqual(c.observe(row, replace(good, converged=False))["receipt"].execution, "ERROR")

    def test_complete_wave_can_show_missing_period(self):
        row = prepare()
        good = stub(row)
        quiet = replace(good, samples=tuple((t, v if t < 200 or t >= 300 else 0) for t,v in good.samples))
        report = c.observe(row, quiet)
        self.assertEqual(report["receipt"].verdict, "FAIL")
        self.assertEqual(report["receipt"].findings[0].observed, '{"cycles":[3]}')

    def test_y09_submit_merge_reference_and_invalidate_in_queue(self):
        first = snapshot()
        q = VerificationQueue(first,"logic-only")
        row = prepare(first)
        task = q.request(row.request)
        self.assertEqual(task.state, "QUEUED")
        self.assertEqual(q.request(row.request).merged, 1)
        self.assertEqual(q.claim().job_id,task.job_id)
        initial = c.observe(row, stub(row))["receipt"]
        self.assertEqual(q.finish(task.job_id,initial), "ACCEPTED")

        label_only = snapshot("r2", label="unrelated text")
        change = q.committed(event(1,first,label_only))
        self.assertEqual(change.changed_ids, ("drawing-label",))
        next_row = prepare(label_only,generation=q.generation)
        self.assertEqual(next_row.request.input_hash,row.request.input_hash)
        self.assertEqual(c.observe(next_row,stub(row))["receipt"].verdict,"STALE")
        new_task = q.request(next_row.request)
        self.assertTrue(q.reference(task.job_id,new_task.job_id))

        updated = replace(CIRCUIT, parts=tuple(replace(p,value=101) if p.id=="fb" else p for p in PARTS))
        changed = snapshot("r3",circuit=updated,label="unrelated text")
        q.committed(event(2,label_only,changed))
        next_row = prepare(changed,circuit=updated,generation=q.generation)
        self.assertNotEqual(next_row.request.input_hash,row.request.input_hash)
        new_task = q.request(next_row.request)
        self.assertFalse(q.reference(task.job_id,new_task.job_id))
        self.assertEqual(q.claim().job_id,new_task.job_id)
        self.assertEqual(q.finish(new_task.job_id,initial), "input_mismatch")

        removed = snapshot("r4",circuit=updated,models=MODELS[:-1],label="unrelated text")
        q.committed(event(3,changed,removed))
        waiting = prepare(removed,circuit=updated,models=MODELS[:-1],generation=q.generation)
        self.assertIn("model:sink",waiting.request.missing)
        self.assertEqual(q.request(waiting.request).state,"WAITING")
        self.assertIsNone(q.claim())
        unrelated = Request(Binding(removed, "drawing", "labels","test",("drawing-label",),q.generation),
                            1,0,0,"documentation","release")
        other = q.request(unrelated)
        self.assertEqual(q.claim().job_id,other.job_id)

    def test_no_reuse_with_uncommitted_mutation_solver_change_or_stale_snapshot(self):
        view = snapshot()
        row = prepare(view)
        wrong = replace(CASE, initial_mv=(("gnd",0),("top",0),("out",1)))
        uncommitted = prepare(view,case=wrong)
        self.assertIn("snapshot:case/feedback/base",uncommitted.request.missing)
        self.assertEqual(c.observe(uncommitted,stub(uncommitted))["receipt"].verdict,"UNKNOWN")
        for opts in (dict(solver_version="stub-2"),dict(max_points=98),dict(generation=2)):
            fresh = prepare(view,**opts)
            self.assertEqual(c.observe(fresh,stub(row))["receipt"].verdict,"STALE")
        self.assertIn("sample_budget",prepare(max_points=10).request.missing)
