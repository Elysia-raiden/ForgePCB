"""Exercise the pinned read/Gate bridge; explicitly publish via real config CLI."""

from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from unittest import TestCase

from forgepcb import check_plan, rule_inputs, rules, timing_obligation as timing
from forgepcb.configuration_verification import PLAN_REFERENCE
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical
from forgepcb.transaction_inputs import encode
from forgepcb.transactions import Workspace
import test_timing_obligation_workspace as original


def _document(evidence):
    return dict(format=timing.EVIDENCE_FORMAT, delay=asdict(evidence["delay"]),
                cases=list(map(asdict, evidence["cases"])), traces=list(map(asdict, evidence["traces"])),
                requirement_review=asdict(evidence["requirement_review"]),
                circuit_reviews=[[key, asdict(value)] for key, value in sorted(evidence["circuit_reviews"].items())],
                complete=evidence["complete"])


class TimingLinkTests(TestCase):
    def _build(self, **options):
        fixture = original.TimingObligationWorkspaceTests()
        self.addCleanup(fixture.doCleanups)
        self.scenario = fixture._build(**options)
        self.root, self.db, origin, *_ = self.scenario
        self.origin = self.root / "origin.txt"
        self.origin.write_text(origin + "\n", encoding="ascii", newline="\n")
        self.ledger = Ledger.create(self.root / "ledger.sqlite", Budget("a03-project", "manual-read", 2, 1024, 0, 20))

    def _workspace(self, conn):
        return Workspace(conn, self.origin.read_text(encoding="ascii").strip())

    def _publish(self, pin, *, profile=None, withdrawn=False, wrong_generation=False):
        """A separate task publisher works from the fixed original, never a read result."""
        content = original.ORIGINALS.read_bytes()
        self.assertEqual(sha256(content).hexdigest(), original.ORIGINALS_SHA256)
        authored = json.loads(content)
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            state = self._workspace(db).recover(expected=pin)
        task = state["task"]
        generation = task.generation + 1
        logical, catalog = state["inputs"]["logical"], self.scenario[-2]
        raw_plan, = [text for source, text in task.sources if source.reference == PLAN_REFERENCE]
        plan = json.loads(raw_plan) | dict(generation=generation)
        plan_source, plan_text = original._original(PLAN_REFERENCE, generation, canonical(plan))
        sources = tuple(pair for pair in task.sources if pair[0].reference not in (PLAN_REFERENCE, timing.ANCHOR_REFERENCE))
        added, anchor_source, presented = (), None, None
        if profile is not None:
            checked = rules.precheck(rule_inputs.project(logical, rules=catalog), catalog)
            row, = checked["activations"]
            target = check_plan.activation_key(checked, row, generation=generation - int(wrong_generation))
            requirement, = [source for source, _ in task.sources if source.reference == "a02:original-threshold"]
            presented, digest = original._prepare_evidence(authored, logical, target, profile,
                                                            requirement, withdrawn=withdrawn)
            anchor = dict(format=timing.ANCHOR_FORMAT, project_id=logical.project_id,
                          revision=logical.revision, domain="logical", target=asdict(target),
                          plan_source=asdict(plan_source), originals_sha256=digest, work_limit=100)
            anchor_source, original_text = original._original(timing.ANCHOR_REFERENCE, generation, canonical(anchor))
            added = ((anchor_source, original_text),) + original._registered_capture_sources(authored, profile)
            sources = tuple(pair for pair in sources if not pair[0].reference.startswith("a02:trace:"))
        update = replace(task, generation=generation, sources=sources + ((plan_source, plan_text),) + added)
        authored_task = self.root / f"task-{generation}.json"
        authored_task.write_bytes(canonical(encode(update)).encode("utf-8"))
        response = subprocess.run(
            [sys.executable, "-m", "forgepcb", "config", "replace-task", "--db", str(self.db),
             "--origin", str(self.origin), "--pin", pin, "--task", str(authored_task)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(response.stdout), {"state": "REBOUND"})
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            head = self._workspace(db).recover()
        self.assertNotEqual(head["pin"], pin)
        self.assertEqual((head["task"].generation, head["events"], head["inputs"]),
                         (generation, state["events"], state["inputs"]))
        return head["pin"], anchor_source, presented

    def _read(self, pin, source, evidence, *, repeat=1):
        packet = canonical(_document(evidence)).encode("utf-8")
        inputs = timing.decode_evidence(packet)
        self.assertEqual(inputs, evidence)

        def fingerprint():
            return {p.relative_to(self.root): (sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
                    for p in self.root.rglob("*") if p.is_file()}

        files, ledger = fingerprint(), self.ledger.audit()
        self.assertEqual((ledger["rows"], ledger["calls"], ledger["held_micros"]), ([], 0, 0))
        observed = []
        active = True

        def audit(event, arguments):
            if active and event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork"):
                observed.append(event)

        sys.addaudithook(audit)
        try:
            output = []
            for _ in range(repeat):
                with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
                    output.append(timing.read(self._workspace(db), expected_pin=pin, anchor_source=source, **inputs))
        finally:
            active = False
        self.assertEqual((fingerprint(), self.ledger.audit(), observed), (files, ledger, []))
        self.assertTrue(all(value == output[0] for value in output))
        return output[0]

    def test_pinned_300_to_500_cold_history_replacement_and_withdrawal(self):
        self._build(profile="300")
        _, _, _, first_pin, first_source, _, failure = self.scenario
        failed = self._read(first_pin, first_source, failure, repeat=2)
        self.assertEqual((failed["status"], failed["gate"]), ("FAIL", "BLOCKED"))
        self.assertEqual(failed["stage"]["gaps"][0]["reason"], "receipt_fail")
        finding, = failed["receipt"].findings
        self.assertEqual(finding.margin, -200)
        self.assertFalse(failed["authorizes_dispatch"] or failed["authorizes_engineering_release"])

        pin, new_source, passed = self._publish(first_pin, profile="500")
        current = self._read(pin, new_source, passed, repeat=3)
        self.assertEqual((current["status"], current["stage"]["entry"], current["gate"]), ("PASS", "STAGE_FULL", "READY"))
        self.assertEqual({(row["delay_us"], row["margin_us"]) for row in current["formal"]["comparisons"]}, {(500, 0)})
        self.assertEqual(current["receipt"].rechecked, ())
        self.assertEqual(current["anchor"]["history"], [
            dict(generation=3, sources=(asdict(first_source),)), dict(generation=5, sources=(asdict(new_source),))])
        outdated = self._read(pin, first_source, failure)
        self.assertEqual((outdated["status"], outdated["reason"], outdated["gate"], outdated["anchor"]["status"]),
                         ("UNKNOWN", "timing_anchor_not_uniquely_registered", "BLOCKED", "REPLACED"))
        self.assertEqual(outdated["stage"]["gaps"][0]["reason"], "missing_receipt")
        old_pin = self._read(first_pin, first_source, failure)
        self.assertEqual((old_pin["status"], old_pin["gate"], old_pin["anchor"]), ("UNKNOWN", "UNKNOWN", None))

        pin, _, _ = self._publish(pin)
        gone = self._read(pin, new_source, passed)
        self.assertEqual((gone["status"], gone["gate"], gone["anchor"]["status"]), ("UNKNOWN", "BLOCKED", "WITHDRAWN"))
        self.assertEqual(gone["anchor"]["history"][-1], dict(generation=6, sources=()))
        wrong_pin, wrong_source, wrong_age = self._publish(pin, profile="500", wrong_generation=True)
        wrong = self._read(wrong_pin, wrong_source, wrong_age)
        self.assertEqual((wrong["status"], wrong["gate"], wrong["reason"]),
                         ("UNKNOWN", "BLOCKED", "timing_anchor_scope_mismatch"))

    def test_current_missing_case_and_revoked_review_remain_visible_at_gate(self):
        self._build()
        _, _, _, pin, source, _, valid = self.scenario
        unbound = self._read(pin, source, valid | dict(traces=valid["traces"][1:]))
        self.assertEqual((unbound["status"], unbound["gate"], unbound["reason"]),
                         ("UNKNOWN", "BLOCKED", "review_originals_mismatch"))
        pin, source, missing = self._publish(pin, profile="missing")
        missing = self._read(pin, source, missing)
        self.assertIn(("run", "corner", None, "missing_trace"), missing["formal"]["coverage"])
        self.assertEqual((missing["status"], missing["gate"], missing["stage"]["gaps"][0]["reason"]),
                         ("UNKNOWN", "BLOCKED", "receipt_coverage_incomplete"))
        pin, source, revoked = self._publish(pin, profile="500", withdrawn=True)
        revoked = self._read(pin, source, revoked)
        self.assertIn(("run", "nominal", "a02-stable-rail-to-reset", "incomplete_review"), revoked["formal"]["coverage"])
        self.assertEqual((revoked["status"], revoked["gate"], revoked["stage"]["gaps"][0]["reason"]),
                         ("UNKNOWN", "BLOCKED", "receipt_coverage_incomplete"))

    def test_evidence_bytes_cannot_supply_authority_report_or_duplicate_review(self):
        self._build()
        _, _, _, pin, source, _, data = self.scenario
        doc = _document(data)
        good = canonical(doc).encode("utf-8")
        self.assertEqual(timing.decode_evidence(good), data)
        for payload in (good + b"\n", b"\xef\xbb\xbf" + good, b"\xff", b" " * 1_048_577,
                        canonical(doc | dict(expected_pin=pin)).encode("utf-8"),
                        canonical(doc | dict(anchor_source=asdict(source))).encode("utf-8"),
                        canonical(doc | dict(status="PASS")).encode("utf-8"),
                        canonical(doc | dict(circuit_reviews=doc["circuit_reviews"] * 2)).encode("utf-8"),
                        canonical(doc | dict(complete=1)).encode("utf-8")):
            with self.assertRaisesRegex(ValueError, "invalid timing evidence document"):
                timing.decode_evidence(payload)
