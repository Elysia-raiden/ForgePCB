"""Product CLI regression: explain a real bound but inconclusive ngspice result."""
from dataclasses import asdict, replace
import json
import os
import subprocess
import sys
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb.project import digest
import test_circuit_execution as fixture


GAP = "waveform_not_sufficient_or_quantization_ambiguous"


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class CircuitEvidenceGuidanceTests(TestCase):
    def scenario(self, step):
        f = fixture.CircuitExecutionTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        build = fixture.build

        def configure(*args, **kwargs):
            original = build(*args, **kwargs)
            # Synthetic provenance and identities from the existing fixture;
            # independently choose the frozen acquisition profile (tau 100 µs,
            # 5 cycles, 2 ms period, 50% pulse). Do not mock the solver.
            circuit = replace(original.circuit, parts=tuple(
                replace(part, value=1000 if part.id == "cap" else 3000)
                if part.id in ("cap", "pulse") else part for part in original.circuit.parts))
            case = replace(original.case, period_us=2000, pulse_high_us=1000,
                           max_step_us=step, low_mv=500, high_mv=2500)
            return replace(original, circuit=circuit, case=case)

        f.solver = replace(f.solver, max_points=10000)
        with patch.object(fixture, "build", side_effect=configure):
            f.start()
        pin = f.edit("v1-acquisition", 100, required_mv=1500)
        local = f.root / "local.json"
        fixture._write(local, {
            "format": "forgepcb.circuit-local/1",
            "scene": "independent V1 RC acquisition",
            "model_root": str(f.runtime_root),
            "models": [dict(model_id=m, reference="parameter-" + m, revision="r1",
                            path=m + ".original") for m in ("c", "d", "r")],
            "capability": dict(project="demo", domain="logical", mode="run", check_id=fixture.VALIDATOR,
                               scope="rules:" + digest(["early-circuit-plan", "logical", "run",
                                                        fixture.CASE, "case"]),
                               checker_version="r09a:1", owner="fixture-owner",
                               model_ids=["c", "d", "r"], serial=1, state="available"),
            "solver": dict(library=str(f.solver.library), sha256=f.solver.sha256,
                           max_points=f.solver.max_points),
            "budget": asdict(f.ledger.budget),
        })

        def cli(action, *args):
            child = subprocess.run(
                [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "circuit", action,
                 "--db", str(f.db), "--origin", str(f.origin), "--pin", pin, "--local", str(local),
                 "--ledger", str(f.root / "shared.sqlite"), "--artifacts", str(f.outputs), *args],
                cwd=fixture.ROOT, capture_output=True, encoding="utf-8", timeout=25)
            self.assertTrue(child.stdout.strip(), (child.returncode, child.stderr))
            self.assertEqual(child.stderr, "")
            return child.returncode, json.loads(child.stdout)

        return f, cli

    def test_accepted_combined_gap_and_four_microsecond_control(self):
        f, cli = self.scenario(5)
        code, run = cli("run", "--authorize-run")
        self.assertEqual((code, run["state"], run["verdict"]), (1, "ACCEPTED", "UNKNOWN"), run)
        self.assertEqual(run["settlement"]["gap"], GAP)
        job = run["job_id"]
        filename = f.outputs / run["evidence"]["evidence_file"]
        original = filename.read_bytes()
        solver = json.loads(original)["evidence"]["solver"]
        self.assertTrue(solver["verified"])
        self.assertIsNone(solver["report"].get("observation"))
        self.assertGreater(len(solver["artifact"]["raw"]["time_s"]), 1)

        control, control_cli = self.scenario(4)
        code, adequate = control_cli("run", "--authorize-run")
        self.assertEqual((code, adequate["state"], adequate["verdict"]), (0, "ACCEPTED", "PASS"),
                         adequate)
        code, adequate_read = control_cli("evidence", "--job-id", adequate["job_id"])
        self.assertEqual((code, adequate_read["state"], adequate_read["verdict"]),
                         (0, "ACCEPTED", "PASS"), adequate_read)
        self.assertEqual(adequate_read["problems"], [])

        # The correct artifact can be inspected without runtime originals.
        f.runtime_root.rename(f.root / "offline-runtime")
        files = [f.db, f.origin, f.root / "shared.sqlite", *sorted(f.outputs.iterdir())]
        def snapshot():
            return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in files}

        before = snapshot()
        code, read = cli("evidence", "--job-id", job)
        self.assertEqual((code, read["state"], read["verdict"]), (1, "ACCEPTED", "UNKNOWN"))
        self.assertEqual(read["settlement"]["gap"], GAP)
        self.assertEqual(read["evidence"]["queue"]["gap"], GAP)
        self.assertEqual(read["evidence"]["solver"]["gap"], GAP)
        self.assertEqual(read["evidence"]["waveform"]["run_id"], solver["artifact"]["run"])
        self.assertEqual(read["evidence"]["findings"], [])
        self.assertNotIn("time_s", json.dumps(read))
        self.assertNotIn("voltage_v", json.dumps(read))
        self.assertEqual(snapshot(), before)

        other = control.outputs / adequate["evidence"]["evidence_file"]
        filename.write_bytes(other.read_bytes())
        code, wrong = cli("evidence", "--job-id", job)
        self.assertEqual((code, wrong["state"], wrong["verdict"]), (1, "MISMATCH", "UNKNOWN"))
        self.assertIsNone(wrong["evidence"])
        self.assertEqual([problem["code"] for problem in wrong["problems"]], ["evidence_mismatch"])
        filename.write_bytes(original)
        self.assertEqual(cli("evidence", "--job-id", job), (1, read))
        problem, = read["problems"]
        self.assertEqual(problem["code"], "evidence_unknown")
        self.assertIn("Effective waveform coverage may be insufficient", problem["message"])
        self.assertIn("voltage quantization may make threshold classification ambiguous", problem["message"])
