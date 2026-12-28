"""R I3a: exercise the actual published result, not a stand-in for the producer."""
from dataclasses import replace
import json
import os
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

import a07_product_replay_fixture as fixture
from forgepcb.project import digest


class MismatchingPacket(fixture.A07Replay):
    altered_case = None

    def _claimed_trace(self, original):
        if original.case.id != self.altered_case:
            return original
        return replace(original, changes=tuple((ts + 200 if name == "reset_n" else ts, name, value)
                                                for ts, name, value in original.changes))


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "requires independently pinned local ngspice")
class IntegratedI3a(TestCase):
    def test_registered_trace_not_erased_by_self_consistent_packet(self):
        captures = []
        for profile, altered, verdict, expected in (
                ("300", None, "FAIL", "BLOCKED"), ("300", "nominal", "UNKNOWN", "BLOCKED"),
                ("300", "corner", "FAIL", "BLOCKED"), ("500", None, "PASS", "READY")):
            with TemporaryDirectory() as tmp, self.subTest(profile=profile, altered=altered):
                f = MismatchingPacket(self, Path(tmp))
                f.altered_case = altered
                initial = f.boot()
                head, files = f.approve(initial, dict(f.original["complete_phases"][1], timing=profile))
                f.open(head)
                _, attested = f.issue_timing(head, files, verdict)
                with f.read() as ws:
                    state = ws.recover(expected=head["pin"])
                    material = dict(state["task"].sources)
                packet = json.loads(files.packet.read_bytes())
                nominal, = [row for k, row in packet["circuit_reviews"] if k[-1] == "nominal"]
                original, = [json.loads(text)["trace"] for source, text in material.items()
                             if source.sha256 == nominal["source"]["sha256"]
                             and source.reference == nominal["source"]["reference"]]
                captures.append(nominal["source"])
                self.assertEqual(original["changes"][-1], [3300 if profile == "300" else 3500, "reset_n", True])
                jobs = {case: f.run(head, case, "PASS") for case in f.cases}
                cut = f.publish(head)["trusted_cut"]
                seal = f.seal(head)
                before = f.ledger.audit()
                report = f.full(head, seal, files, jobs, cut=cut, code=(0, 1))
                self.assertEqual(f.ledger.audit(), before)
                self.assertEqual(report["current_full_rule_stage"]["gate"], expected)
                self.assertFalse(report["authorizes_release"])
                self.assertFalse(report["authorizes_dispatch"])
                if altered == "corner":
                    self.assertEqual(len(attested.result.findings), 1)
                print(f"timing {profile=} {altered=} admitted={attested.result.verdict} gate={expected}", flush=True)
        self.assertEqual(captures[0], captures[1])

    def test_bound_worker_error_does_not_hide_verified_peer_failure(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = fixture.A07Replay(self, root)
            a, b = f.cases
            initial = f.boot()
            head, files = f.approve(initial, f.original["complete_phases"][0])
            f.open(head)
            f.issue_timing(head, files, "PASS")
            fail = f.run(head, a, "FAIL")
            original = f.publish(head)["trusted_cut"]
            broken = root / "deployment-without-worker"
            copytree(fixture.ROOT / "forgepcb", broken / "forgepcb")
            (broken / "forgepcb" / "_spice.py").unlink()
            with patch.object(fixture, "ROOT", broken):
                err = f.run(head, b, "UNKNOWN")
            self.assertEqual((err["state"], err["verdict"]), ("ACCEPTED", "UNKNOWN"))
            fact = json.loads((f.artifacts / (digest(err["job_id"]) + ".json")).read_bytes())
            self.assertEqual((fact["queue_receipt"]["execution"], fact["evidence"]["solver"]["artifact"],
                              fact["evidence"]["solver"]["receipt"]["gap"]), ("ERROR", None, "solver_worker_failed"))
            history = f.publish(head)
            fresh = history["trusted_cut"]
            seal = f.seal(head)
            self.assertNotEqual(fresh, original)
            self.assertEqual([row["scope"] for row in history["open_findings"]], [fixture.scope(a)])
            previous = f.full(head, seal, files, {a: fail, b: err}, cut=original)
            self.assertNotEqual(previous["current_full_rule_stage"]["gate"], "READY")
            before = f.ledger.audit()
            report = f.full(head, seal, files, {a: fail, b: err}, cut=fresh)
            self.assertEqual(f.ledger.audit(), before)
            self.assertEqual((report["review_eligibility"]["state"], report["authorizes_release"]), ("HOLD", False))
            full = report["current_full_rule_stage"]
            self.assertEqual(full["gate"], "BLOCKED")
            scope_rows = {row["scope"]: row for row in full["rc"]}
            self.assertNotIn("execution_errors", scope_rows[fixture.scope(a)])
            error, = scope_rows[fixture.scope(b)]["execution_errors"]
            self.assertEqual((error["job_id"], error["reason"], error["waveform"]),
                             (err["job_id"], "solver_worker_failed", "MISSING"))
            gaps = {row["scope"]: row["reason"] for row in full["stage"]["gaps"]}
            self.assertEqual((gaps[fixture.scope(a)], gaps[fixture.scope(b)]), ("receipt_fail", "receipt_unknown"))
            print("V2: independent publisher retained a new cut; peer receipt_fail + bound error / no waveform",
                  flush=True)

            recovered_head, recovered_files = f.approve(head, f.original["complete_phases"][1])
            f.open(recovered_head)
            f.issue_timing(recovered_head, recovered_files, "PASS")
            recovered_jobs = {case: f.run(recovered_head, case, "PASS") for case in f.cases}
            self.assertNotIn(err["job_id"], {job["job_id"] for job in recovered_jobs.values()})
            new_history = f.publish(recovered_head)
            self.assertEqual([row["scope"] for row in new_history["open_findings"]], [fixture.scope(a)])
            new_seal = f.seal(recovered_head)
            ledger = f.ledger.audit()
            recovered = f.full(recovered_head, new_seal, recovered_files, recovered_jobs,
                               cut=new_history["trusted_cut"], code=(0, 1))
            self.assertEqual(f.ledger.audit(), ledger)
            recovered_stage = recovered["current_full_rule_stage"]
            self.assertEqual(recovered_stage["gate"], "READY")
            self.assertTrue(all("execution_errors" not in mark for mark in recovered_stage["rc"]))
            self.assertFalse(recovered["authorizes_release"])
            print("V2: fresh independent runs restore current gate; historical peer violation remains", flush=True)
