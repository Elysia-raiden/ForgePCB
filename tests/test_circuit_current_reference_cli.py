"""Real CLI run vs. a current verified reference in a read-only full check."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_full_check as full
from forgepcb.__main__ import main
from a07_product_replay_fixture import A07Replay, scope


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "an independently pinned real ngspice library is required")
class CurrentReferenceCliTests(TestCase):
    def test_direct_reference_is_read_only_and_disappears_after_terminal_window_loss(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        f = A07Replay(self, Path(scratch.name))
        initial = f.boot()
        head, files = f.approve(initial, f.original["complete_phases"][0])
        f.open(head)
        f.issue_timing(head, files, "PASS")
        jobs = {}
        for case in f.cases:
            run = f.run(head, case, "FAIL")
            self.assertEqual((run["execution_state"], run["state"]), ("ACCEPTED", "ACCEPTED"))
            self.assertIsNotNone(run["job_id"])
            jobs[case] = run
        history = f.publish(head)
        seal = f.seal(head)
        before = f.storage(), f.ledger.audit(), f.controller.notices(), f.frontier_store.read_bytes()
        self.assertEqual(before[1]["calls"], 2)
        args = {}
        cli = f.cli

        def capture(family, action, *flags, **kwargs):
            if (family, action) == ("circuit", "full-check"):
                args["flags"] = tuple(map(str, flags))
            return cli(family, action, *flags, **kwargs)

        with patch.object(f, "cli", side_effect=capture):
            answer = f.full(head, seal, files, jobs, cut=history["trusted_cut"])

        def rows(report):
            self.assertEqual(report["state"], "HOLD")
            self.assertFalse(report["authorizes_dispatch"])
            self.assertFalse(report["authorizes_release"])
            stage = report["current_full_rule_stage"]
            self.assertEqual(stage["gate"], "BLOCKED")  # Actual FAILs remain failures.
            return {item["scope"]: item for item in stage["rc"]}

        def reference(row, ids):
            self.assertEqual(row.get("execution"), "NOT_RUN")
            self.assertEqual(row["current_reference"],
                             dict(state="DIRECT_REFERENCE" if ids else "UNKNOWN", source_job_ids=ids))

        first, other = f.cases
        a, b = scope(first), scope(other)
        initial_rows = rows(answer)
        reference(initial_rows[a], [jobs[first]["job_id"]])
        reference(initial_rows[b], [jobs[other]["job_id"]])
        self.assertEqual((f.storage(), f.ledger.audit(), f.controller.notices(),
                          f.frontier_store.read_bytes()), before)

        window = f.trusted / (first + "-validity.json")
        raw = window.read_bytes()
        # Lose only one independent validity witness during terminal delivery.
        # No report, purchase, solver output or authority is fabricated.
        recheck = full._current_reference_jobs
        saw_verified_projection = []

        def withdraw(*values):
            provisional = values[-1]
            saw_verified_projection.extend(row["scope"] for row in provisional["rc"]
                                           if row["state"] == "VERIFIED_CURRENT")
            window.write_bytes(b"withdrawn")
            try:
                return recheck(*values)
            finally:
                window.write_bytes(raw)

        wire = StringIO()
        argv = ["circuit", "full-check", "--db", str(f.db), "--origin", str(f.origin_file), *args["flags"]]
        with patch.object(full, "_current_reference_jobs", side_effect=withdraw), redirect_stdout(wire):
            self.assertEqual(main(argv), 1)
        self.assertEqual(set(saw_verified_projection), {a, b})
        after = rows(json.loads(wire.getvalue()))
        reference(after[a], [])
        reference(after[b], [jobs[other]["job_id"]])
        self.assertEqual((f.storage(), f.ledger.audit(), f.controller.notices(),
                          f.frontier_store.read_bytes()), before)

        expired = list(args["flags"])
        tick = expired.index("--verifier-tick") + 1
        expired[tick] = str(int(expired[tick]) + 5)
        expired_rows = rows(cli("circuit", "full-check", *expired, code=1))
        reference(expired_rows[a], [])
        reference(expired_rows[b], [])
        self.assertEqual((f.storage(), f.ledger.audit(), f.controller.notices(),
                          f.frontier_store.read_bytes()), before)


        # K regression: the first terminal reader has approved its scope.
        # Withdraw just that validity file on entry to the second terminal
        # reader, keeping the other true origin, ledger and Workspace intact.
        from forgepcb import circuit_current_receipts as current_rc

        original_read = current_rc.read_current_rc
        terminal_reads = []
        revoked = {}

        def terminal_peer(*values, **kwargs):
            if len(terminal_reads) == 1:
                first_scope = terminal_reads[0][0]
                case = next(name for name in f.cases if scope(name) == first_scope)
                victim = f.trusted / (case + "-validity.json")
                revoked[victim] = victim.read_bytes()
                victim.write_bytes(b"withdrawn after first terminal receipt")
            result = original_read(*values, **kwargs)
            terminal_reads.append((kwargs["target"].scope, result["state"]))
            return result

        def terminal_with_peer(*values):
            with patch.object(current_rc, "read_current_rc", side_effect=terminal_peer):
                return recheck(*values)

        wire = StringIO()
        try:
            with patch.object(full, "_current_reference_jobs", side_effect=terminal_with_peer), redirect_stdout(wire):
                self.assertEqual(main(argv), 1)
        finally:
            for victim, data in revoked.items():
                victim.write_bytes(data)
        self.assertEqual(len(terminal_reads), 2)
        lost, peer = (entry[0] for entry in terminal_reads)
        self.assertEqual(set((lost, peer)), {a, b})
        self.assertEqual([state for _, state in terminal_reads], ["VERIFIED_CURRENT"] * 2)
        shown = rows(json.loads(wire.getvalue()))
        reference(shown[lost], [])
        self.assertEqual(shown[lost]["state"], "HOLD")
        self.assertEqual(shown[lost]["reason"], "rc_reference_publication_unverified")
        peer_case = next(name for name in f.cases if scope(name) == peer)
        reference(shown[peer], [jobs[peer_case]["job_id"]])
        self.assertEqual((f.storage(), f.ledger.audit(), f.controller.notices(),
                          f.frontier_store.read_bytes()), before)

        recovered = rows(cli("circuit", "full-check", *args["flags"], code=1))
        reference(recovered[a], [jobs[first]["job_id"]])
        reference(recovered[b], [jobs[other]["job_id"]])
        self.assertEqual((f.storage(), f.ledger.audit(), f.controller.notices(),
                          f.frontier_store.read_bytes()), before)
