"""独立合成 RC 正反例；真实运行仅在调用者提供现有可信本机 DLL 时启用。"""
from dataclasses import replace
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import circuit_evidence as c
from forgepcb.circuit_spice import VERSION, _packet, _samples, execute
from forgepcb._circuit_spice_worker import _unique_object, deck
from forgepcb.events import Fact, Snapshot
from forgepcb.project import digest
from forgepcb.source_checks import Source


def source(text):
    return Source(text, "r1", sha256(text.encode()).hexdigest())


def build(cap=10, *, title="control", revision="r1", missing=False, label="sense", corner=None):
    mode = "bench"
    models = tuple(c.Model(k, family, ("p", "n"), 1, limit, (mode,), source("parameter-"+k), "/1")
                   for k,family,limit in (("d", "source", 3000), ("r", "resistor", 200),
                                          ("c", "capacitor", 2000)) if not (missing and k=="c"))
    parts = (
        c.Part("pulse", "d", 2000, "mV", (("p", "top"), ("n", "ground"))),
        c.Part("series", "r", 100, "ohm", (("p", "top"), ("n", label))),
        c.Part("cap", "c", cap, "nF", (("p", label), ("n", "ground"))),
    )
    circuit = c.Circuit("test-loop", "ground", parts, source("logical-netlist"), "/loop", True)
    case = c.Case("startup", circuit.id, mode, "declared", (
                           ("pulse", "p", "top"), ("pulse", "n", "ground"),
                           ("series", "p", "top"), ("series", "n", label),
                           ("cap", "p", label), ("cap", "n", "ground")),
                  corner or (), "pulse", label, (("ground", 0), ("top", 0), (label, 0)),
                  100, 40, 5, 2, 180, 1520, source("independent-transient-contract"), "/startup")
    snap = Snapshot("synthetic-si2", revision, "logical",
                    c.logical_facts((circuit,), models, (case,)) + (Fact("title", title, ()),))
    return c.prepare(snap, circuit, models, case, generation=1, solver_version=VERSION, max_points=400,
                     owner="local-only", needed_by="read-only-review")


class ContractTests(unittest.TestCase):
    def test_numeric_deck_does_not_interpolate_project_aliases_into_spice(self):
        label = "name\u4e2d;not-a-deck"
        p = build(label=label)
        self.assertFalse(p.request.wait_reason)
        packet = _packet(p)
        lines, probe = deck(packet)
        self.assertNotIn(label, "\n".join(lines))
        self.assertRegex(probe, r"^v\(n[1-9][0-9]*\)$")
        self.assertIn("R2 n2 n1 100", lines)
        self.assertIn(".tran 2u 500u 0 2u", lines)

    def test_waiting_input_never_starts_worker(self):
        with patch("forgepcb.circuit_spice.subprocess.run", side_effect=AssertionError("must not run")):
            result = execute(build(missing=True), library=None, library_sha256=None)
        self.assertEqual(result["receipt"].verdict, "UNKNOWN")
        self.assertIn("model:cap", result["receipt"].gap)
        self.assertIsNone(result["artifact"])

    def test_wrong_library_pin_and_false_prepared_do_not_start_worker(self):
        file = Path(__file__).resolve()  # existing bytes, never loaded as a library
        p = build()
        with patch("forgepcb.circuit_spice.subprocess.run", side_effect=AssertionError("must not run")):
            self.assertEqual(execute(p, library=file, library_sha256="0"*64)["receipt"].gap,
                             "solver_library_identity_changed")
            changed = replace(p, parts=tuple(replace(v, value=222) if v.id=="series" else v for v in p.parts))
            self.assertEqual(execute(changed, library=file, library_sha256=sha256(file.read_bytes()).hexdigest())
                             ["receipt"].gap, "unsupported_or_unbound_rc_input")

    def test_near_threshold_rounding_and_extrapolation_do_not_create_a_result(self):
        c0 = replace(build().case, cycles=5, period_us=4, pulse_high_us=2, max_step_us=1)
        grid = [i/1e6 for i in range(21)]
        with self.assertRaises(ValueError):
            _samples(c0, 30, grid, [0.1801] * len(grid))
        with self.assertRaises(ValueError):
            _samples(c0, 30, grid[1:], [0.] * (len(grid)-1))

    def test_projection_never_invents_an_integer_time_sample(self):
        case = replace(build().case, cycles=5, period_us=8, pulse_high_us=2, max_step_us=2)
        times = [0., 1.5e-6, *(i/1e6 for i in range(3, 40, 2)), 40e-6]
        got = _samples(case, 25, times, [0., 1.76, *([1.82] * (len(times)-2))])
        self.assertEqual(got[1], (2, 1760))  # Actual value at 1.5 us, not an interpolation at 2 us.
        self.assertNotIn(1, dict(got))
        with self.assertRaisesRegex(ValueError, "incomplete wave"):
            _samples(case, 25, times[:2] + times[3:], [0.] * (len(times)-1))
        with self.assertRaisesRegex(ValueError, "budget"):
            _samples(case, len(got)-1, times, [0.] * len(times))

    def test_raw_voltage_excursion_and_conflicting_subtick_evidence_are_not_hidden(self):
        case = replace(build().case, cycles=5, period_us=4, pulse_high_us=2, max_step_us=1)
        grid = [0., 0.25e-6, *(i/1e6 for i in range(1, 21))]
        grounded = [-math.ulp(6.0)] + [0.] * (len(grid)-1)
        self.assertEqual(_samples(case, 30, grid, grounded)[0], (0, 0))
        self.assertLess(grounded[0], 0)  # The raw waveform stays intact.
        for subtime, reason in ((-1e-9, "voltage domain"), (6.0000001, "voltage domain"),
                                (0.1801, "threshold classification"), (2., "one time bucket")):
            with self.subTest(subtime=subtime), self.assertRaisesRegex(ValueError, reason):
                _samples(case, 30, grid, [0., subtime, *([0.] * (len(grid)-2))])

    def test_duplicate_even_if_equal_or_escaped_is_not_a_numeric_packet(self):
        for raw in (r'{"probe":1,"probe":1}', r'{"probe":1,"pr\u006fbe":2}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "duplicate"):
                json.loads(raw, object_pairs_hook=_unique_object)

    def test_signed_numeric_packet_checks_out_before_spice(self):
        p = _packet(build())
        for changed in (p | {"probe": "v(right)"}, p | {"nodes": True}, p | {"high": p["period"]}):
            with self.subTest(fields=changed.keys()):
                with self.assertRaises(ValueError):
                    deck(changed)

    def test_timeout_and_wrong_deck_do_not_pass(self):
        import subprocess
        f = Path(__file__).resolve()
        pin=sha256(f.read_bytes()).hexdigest()
        with patch("forgepcb.circuit_spice.subprocess.run", side_effect=subprocess.TimeoutExpired([],1)):
            result=execute(build(),library=f,library_sha256=pin)
        self.assertEqual((result["receipt"].execution,result["receipt"].verdict,result["receipt"].gap),
                         ("ERROR","UNKNOWN","solver_timeout"))
        reply = subprocess.CompletedProcess([],0,stdout=b'{"time_s":[],"voltage_v":[],"deck":["different"],"notices":[]}')
        with patch("forgepcb.circuit_spice.subprocess.run",return_value=reply):
            result=execute(build(),library=f,library_sha256=pin)
        self.assertEqual(result["receipt"].gap,"solver_worker_output_invalid")
        self.assertIsNone(result["artifact"])


@unittest.skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit local ngspice DLL not configured")
class NgspiceTests(unittest.TestCase):
    def run_local(self,p):
        file = Path(os.environ["FORGEPCB_NGSPICE"])
        return execute(p,library=file,library_sha256=sha256(file.read_bytes()).hexdigest())

    def test_real_fast_slow_restore_and_probe_provenance(self):
        base,slow,again=build(),build(1500,revision="r2"),build(revision="r3",title="changed only for display")
        results=[self.run_local(p) for p in (base,slow,again)]
        self.assertEqual([r["receipt"].verdict for r in results], ["PASS","FAIL","PASS"],
                         [(r["receipt"].verdict,r["receipt"].gap) for r in results])
        self.assertEqual(len({r["artifact"]["run"] for r in results}),3)
        self.assertEqual(base.request.input_hash,again.request.input_hash)
        self.assertNotEqual(base.request.input_hash,slow.request.input_hash)
        self.assertEqual(results[0]["artifact"]["raw"]["voltage_v"],results[2]["artifact"]["raw"]["voltage_v"])
        for p,r in zip((base,slow,again),results,strict=True):
            a=r["artifact"]
            self.assertEqual(r["report"]["observation"]["sha256"],digest(a))
            self.assertEqual(a["input_hash"],p.request.input_hash)
            self.assertEqual(a["snapshot_sha256"],p.request.binding.snapshot.fingerprint)
            self.assertEqual(r["receipt"].revision,p.request.binding.snapshot.revision)
        # Independent RC feasibility check at near the center of a high plateau, from raw points.
        # Fast tau=100 ohm*10 nF=1 us and source=2 V; after ~20 us it should exceed 1.99 V.
        for i,limit in ((0,1.99),(1,1.52)):
            raw=results[i]["artifact"]["raw"]
            nearest=min(zip(raw["time_s"],raw["voltage_v"]),key=lambda row:abs(row[0]-50e-6))[1]
            if i==0:self.assertGreater(nearest,limit)
            else:self.assertLess(nearest,limit)
