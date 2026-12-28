from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

import a07_product_replay_fixture as fixture
from forgepcb import circuit_full_check as full
from forgepcb.__main__ import main


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "requires known local ngspice")
class CombinedReleaseGate(TestCase):
    def test_current_error_and_source_are_withdrawn_together(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            f = fixture.A07Replay(self, work)
            first, other = f.cases
            first_scope, other_scope = fixture.scope(first), fixture.scope(other)
            initial = f.boot()
            head, timing = f.approve(initial, f.original["complete_phases"][0])
            f.open(head)
            f.issue_timing(head, timing, "PASS")
            peer = f.run(head, other, "FAIL")
            # Keep a genuine settled diagnostic with no waveform, not a
            # fabricated receipt or an unrelated scope.
            from shutil import copytree
            broken = work / "local-fixture-without-worker"
            copytree(fixture.ROOT / "forgepcb", broken / "forgepcb")
            (broken / "forgepcb" / "_spice.py").unlink()
            with patch.object(fixture, "ROOT", broken):
                broken_run = f.run(head, first, "UNKNOWN")
            history = f.publish(head)
            seal = f.seal(head)
            jobs = {first: broken_run, other: peer}
            flags = {}
            cli = f.cli
            def remember(family, action, *items, **kwargs):
                if (family, action) == ("circuit", "full-check"):
                    flags["args"] = tuple(map(str, items))
                return cli(family, action, *items, **kwargs)
            before = f.ledger.audit()
            with patch.object(f, "cli", side_effect=remember):
                normal = f.full(head, seal, timing, jobs, cut=history["trusted_cut"])
            self.assertEqual(f.ledger.audit(), before)
            def rows(report):
                self.assertEqual(report["current_full_rule_stage"]["gate"], "BLOCKED")
                self.assertFalse(report["authorizes_release"])
                return {x["scope"]:x for x in report["current_full_rule_stage"]["rc"]}
            original = rows(normal)
            self.assertEqual(original[first_scope]["execution_errors"][0]["job_id"], broken_run["job_id"])
            self.assertEqual(original[first_scope]["current_reference"]["source_job_ids"], [broken_run["job_id"]])
            window = f.trusted / (first + "-validity.json")
            raw = window.read_bytes()
            recheck = full._current_reference_jobs
            def withdraw(*argv):
                window.write_bytes(b"withdrawn")
                try:
                    return recheck(*argv)
                finally:
                    window.write_bytes(raw)
            wire=StringIO()
            argv = ["circuit","full-check","--db",str(f.db),"--origin",str(f.origin_file),*flags["args"]]
            with patch.object(full, "_current_reference_jobs", side_effect=withdraw), redirect_stdout(wire):
                self.assertEqual(main(argv),1)
            changed = rows(json.loads(wire.getvalue()))
            self.assertEqual(changed[first_scope]["current_reference"]["source_job_ids"], [])
            self.assertEqual(changed[other_scope]["current_reference"]["source_job_ids"], [peer["job_id"]])
            self.assertEqual(f.ledger.audit(), before)
            restored = rows(cli("circuit","full-check",*flags["args"],code=1))
            self.assertEqual(restored[first_scope]["current_reference"]["source_job_ids"], [broken_run["job_id"]])
            self.assertEqual(restored[first_scope]["execution_errors"][0]["job_id"], broken_run["job_id"])
            print("combined: current ref withdrawn alone, unaffected peer ref kept, recovery same job, budget unchanged; "
                  "withdrawn diagnostic count=" + str(len(changed[first_scope].get("execution_errors", []))),flush=True)
            self.assertFalse(changed[first_scope].get("execution_errors"),
                             "terminally withdrawn scope must not retain public current error provenance")

            # Cross the terminal sequence in both orders, without substituting
            # a receipt. Change only one real external validity witness after
            # the first scope has been read by the actual production reader.
            from forgepcb import circuit_current_receipts as current
            read_current = current.read_current_rc
            case_by_scope = {first_scope: first, other_scope: other}
            jobs_by_scope = {first_scope: broken_run["job_id"], other_scope: peer["job_id"]}
            for order, removed in (
                    ((first_scope, other_scope), first_scope),
                    ((other_scope, first_scope), first_scope),
                    ((other_scope, first_scope), other_scope)):
                with self.subTest(order=order, removed=removed):
                    held_path = f.trusted / (case_by_scope[removed] + "-validity.json")
                    held_bytes = held_path.read_bytes()
                    visited = []

                    def move_after_first(*v, **kw):
                        if len(visited) == 1:
                            held_path.write_bytes(b"withdrawn during terminal set read")
                        answer = read_current(*v, **kw)
                        visited.append(kw["target"].scope)
                        return answer

                    def cross_order(args, workspace, origin, provisional):
                        by_scope = {x[0].scope: x for x in provisional["_review_rc_references"]}
                        crossed = provisional | {"_review_rc_references": tuple(by_scope[k] for k in order)}
                        with patch.object(current, "read_current_rc", side_effect=move_after_first):
                            return recheck(args, workspace, origin, crossed)

                    stream = StringIO()
                    try:
                        with patch.object(full, "_current_reference_jobs", side_effect=cross_order), redirect_stdout(stream):
                            self.assertEqual(main(argv), 1)
                    finally:
                        held_path.write_bytes(held_bytes)
                    self.assertEqual(tuple(visited), order)
                    terminal = rows(json.loads(stream.getvalue()))
                    neighbor = next(k for k in order if k != removed)
                    self.assertEqual(terminal[removed]["current_reference"],
                                     dict(state="UNKNOWN", source_job_ids=[]))
                    self.assertEqual(terminal[removed]["state"], "HOLD")
                    self.assertFalse(terminal[removed].get("execution_errors"))
                    self.assertEqual(terminal[neighbor]["current_reference"]["source_job_ids"],
                                     [jobs_by_scope[neighbor]])
                    if neighbor == first_scope:
                        self.assertEqual(terminal[neighbor]["execution_errors"],
                                         original[first_scope]["execution_errors"])
                    else:
                        self.assertFalse(terminal[neighbor].get("execution_errors"))
                    resumed = rows(cli("circuit", "full-check", *flags["args"], code=1))
                    self.assertEqual(resumed[first_scope]["execution_errors"],
                                     original[first_scope]["execution_errors"])
                    self.assertEqual({key: mark["current_reference"]["source_job_ids"]
                                      for key, mark in resumed.items()},
                                     {key: [job] for key, job in jobs_by_scope.items()})
                    self.assertEqual(f.ledger.audit(), before)
