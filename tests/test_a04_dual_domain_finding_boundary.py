"""Same-Workspace synthetic dual-domain findings, below formal cold admission."""

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import circuit_finding_issuer as issuer, circuit_frontier_audit as frontier
from forgepcb.circuit_session import _open_ledger
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult, Finding, Usage
from forgepcb.rules import Interval, Rule, Selector
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, input_digest, review_text
from forgepcb.transactions import Workspace
from test_event_inputs import design, native_root
from test_transaction_workspace import TASK
from test_verification_service import start


ORIGINAL = Path(__file__).with_name("fixtures") / "a04_dual_finding_originals.json"
ORIGINAL_SHA256 = "a586804fe573fb04bb4f3e048ab645b2bb42cc1f47c12807e29f5d8fd3efa078"
NATIVE_PUBLISHER_BOUNDARY = "A04_NATIVE_FINDING_ADMISSION_AND_COLD_HISTORY_UNAVAILABLE"
CHECK = "fixture.operating-limit"
COLD_FRONTIER = """
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
from forgepcb import circuit_frontier_audit as frontier
from forgepcb.project import canonical
from forgepcb.transactions import Workspace

db, origin, pin, archive_sha = sys.argv[1:]
with closing(sqlite3.connect(Path(db).as_uri() + '?mode=ro', uri=True)) as conn:
    workspace = Workspace(conn, origin)
    before = workspace.recover(expected=pin)
    authority = frontier.Authority(origin, pin, archive_sha)
    result = frontier.audit_workspace(workspace, expected_pin=pin,
            evidence=frontier.Evidence(authority, sys.stdin.buffer.read()))
    after = workspace.recover(expected=pin)
    print(canonical(dict(status=result['status'], reason=result['reason'], frontier=result['frontier'],
                         same_tail=(before['pin'], before['checkpoint']) == (after['pin'], after['checkpoint']))))
"""


class DualFindingBoundaryTests(TestCase):
    def test_native_and_logical_same_label_recheck_independently_with_no_native_cold_issuer(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        raw = ORIGINAL.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), ORIGINAL_SHA256)
        fixture = json.loads(raw)
        self.assertEqual(canonical(fixture).encode(), raw)
        logical_limit, native_limit = fixture["logical"], fixture["native"]
        load, trace = logical_limit["object"], native_limit["object"]
        mode, label = fixture["mode"], fixture["display_name"]
        self.assertEqual(fixture["fixture"], "forgepcb.a04-dual-finding-originals/1")
        catalog = (
            Rule("logical-load-boundary", "1", "fixture:a04-dual", Selector(roles=("channel",)), (mode,),
                 "logical", "load_violations", "count", Interval(0, 0), CHECK, "1", (load, "model/r")),
            Rule("native-width-boundary", "1", "fixture:a04-dual", Selector(objects=(trace,)), (mode,),
                 "native", "width", "nm", Interval(native_limit["min_nm"], None), CHECK, "1"),
        )
        logical = design(value=logical_limit["original_ohm"])
        repaired = design("2", value=logical_limit["repair_ohm"])
        _, native, _ = native_root()
        original_trace, = (item for item in native.physical.traces if "copper/" + item.copper_id == trace)
        self.assertEqual(original_trace.width_nm, native_limit["original_nm"])
        manifest = Source("fixture:a04-dual", "1", ORIGINAL_SHA256)
        logical_objects = ("circuit/test", "drawing", load)
        task = replace(TASK, requirements=(("D1", "synthetic independent logical repair"),),
                       rules=tuple(("logical", key) for key in logical_objects) + (("native", trace),),
                       sources=TASK.sources + ((manifest, raw.decode()),))
        approval_text = review_text(task, logical, repaired, operation_id="dual-logical-repair",
                                    requirement_id="D1", rationale="restore logical load",
                                    whitelist=logical_objects)
        approval_source = Source("fixture:a04-dual-logical-repair", "1", sha256(approval_text.encode()).hexdigest())
        task = replace(task, sources=task.sources + ((approval_source, approval_text),))
        db_file = root / "workspace.sqlite"
        conn = sqlite3.connect(db_file)
        self.addCleanup(conn.close)
        workspace = Workspace.create(conn, task, logical=logical, native=native)
        state = workspace.recover()
        approval = Approval(state["pin"], input_digest(repaired), "dual-logical-repair", "D1",
                            "restore logical load", approval_source, logical_objects)
        pool = Budget("demo", "orthogonal-test-verifiers", 6, 30_000, 0, 30)
        ledger_file = root / "independent-verifier-ledger.sqlite"
        ledger = Ledger.create(ledger_file, pool)
        service = start(workspace, ledger, catalog=catalog, expected=state["pin"])
        measured = {}

        def actual_result(payload, *, rechecked=()):
            envelope = json.loads(payload)
            domain = envelope["domain"]
            if domain == "logical":
                obj, unit = load, "count"
                part = envelope["parts"][obj]
                self.assertEqual(part["unit"], "ohm")
                observed = part["value"]
                margin = -int(observed > logical_limit["max_ohm"])
            elif domain == "native":
                obj, unit = trace, "nm"
                observed = envelope["widths_nm"][obj]
                margin = observed - native_limit["min_nm"]
            else:
                self.fail("unexpected verification domain")
            self.assertEqual(envelope["check_id"], CHECK)
            measured[domain] = observed
            findings = (Finding(label, (obj,), mode, "outside scoped requirement", "blocking",
                                margin=margin, unit=unit, expected_ref=manifest.reference,
                                observed=str(observed)),) if margin < 0 else ()
            return CheckResult(envelope["revision"], CHECK, envelope["scope"], "COMPLETED",
                               "FAIL" if findings else "PASS", ("fixture:a04-dual",), findings,
                               usage=Usage(cost_micros=1), input_hash=envelope["input_hash"], rechecked=rechecked)

        observed = {}
        for _ in range(2):
            job, payload = service.claim()
            result = actual_result(payload)
            domain = json.loads(payload)["domain"]
            self.assertEqual(service.finish(job, result), "ACCEPTED")
            observed[domain] = job, result
        self.assertIsNone(service.claim())
        self.assertEqual(measured, {"logical": 70, "native": 4})
        self.assertEqual(set(observed), {"logical", "native"})
        logical_job, logical_failure = observed["logical"]
        native_job, native_failure = observed["native"]
        electrical, = logical_failure.findings
        physical, = native_failure.findings
        self.assertEqual((electrical.rule, physical.rule, electrical.cause, physical.cause),
                         (label, label, "outside scoped requirement", "outside scoped requirement"))
        self.assertEqual((electrical.objects, physical.objects, electrical.margin, physical.margin),
                         ((load,), (trace,), -1, -1))
        self.assertNotEqual(electrical.finding_id, physical.finding_id)
        self.assertNotEqual(logical_failure.scope, native_failure.scope)
        before_repair = service.barrier()
        self.assertEqual({k: report["open_blocking"] for k, report in before_repair["domains"].items()},
                         {"logical": 1, "native": 1})
        self.assertEqual({(item["domain"], item["finding_id"]) for item in service.notifications},
                         {("logical", electrical.finding_id), ("native", physical.finding_id)})

        commit = workspace.commit_logical(repaired, approval)
        self.assertEqual(commit["state"], "COMMITTED")
        current = workspace.recover()
        self.assertEqual(input_digest(current["inputs"]["native"]), input_digest(native))
        self.assertNotEqual(current["pin"], state["pin"])
        self.assertEqual([event.after.snapshot_kind for event in current["events"]], ["logical"])
        new_job, payload = service.claim()
        self.assertEqual(json.loads(payload)["domain"], "logical")
        fixed = actual_result(payload, rechecked=(electrical.finding_id,))
        self.assertEqual((fixed.verdict, fixed.scope), ("PASS", logical_failure.scope))

        # An actual native queue finding and an actual logical repair do not
        # authorize that association in the independently isolated D2 store.
        # The generic service's rows are NOT imported into the D2 RC ledger.
        d2_budget = Budget("demo", "independent-rc-issuer", 2, 4096, 0, 20)
        d2_ledger_file = root / "d2-ledger.sqlite"
        d2_ledger = Ledger.create(d2_ledger_file, d2_budget)
        control, artifacts, indexes = root / "d2-control.sqlite", root / "artifacts", root / "indexes"
        artifacts.mkdir()
        indexes.mkdir()
        controller = issuer.CircuitFindingController.create(control, artifacts, indexes,
                                                              origin=workspace.origin, ledger=d2_ledger)
        grant = issuer.RecheckGrant("wrong-domain-native-recheck", workspace.origin, current["pin"], "native",
                                    CHECK, native_failure.scope, (trace,), native_job, physical.finding_id,
                                    commit["event"]["event_id"], new_job)
        authority_before = (control.read_bytes(), d2_ledger.audit(), ledger.audit())
        self.assertEqual(controller.authorize_recheck(workspace, grant),
                         {"state": "HOLD", "reason": "issue_recheck_scope_unverified"})
        self.assertEqual((control.read_bytes(), d2_ledger.audit(), ledger.audit()), authority_before)
        self.assertEqual(service.barrier()["domains"]["native"]["open_blocking"], 1)

        self.assertEqual(service.finish(new_job, fixed), "ACCEPTED")
        self.assertEqual(measured["logical"], 50)
        after = service.barrier()
        self.assertEqual((after["state"], after["domains"]["logical"]["open_blocking"],
                          after["domains"]["logical"]["rule_gate"], after["domains"]["native"]["open_blocking"],
                          after["domains"]["native"]["rule_gate"]), ("BLOCKED", 0, "READY", 1, "BLOCKED"))
        self.assertEqual(ledger.audit()["calls"], 3)
        self.assertNotEqual(new_job, logical_job)

        # Exact fixture authority over an empty circuit trace cannot turn the
        # actual dual-domain tail into a valid D1 single-domain frontier.
        cold_payload = canonical(dict(format=frontier.FORMAT, origin=workspace.origin,
            workspace_pin=current["pin"], checkpoint=current["checkpoint"], start_generation=1, cuts=[])).encode()
        independent_sha = sha256(cold_payload).hexdigest()
        before = (db_file.read_bytes(), ledger.audit())
        child = subprocess.run([sys.executable, "-B", "-c", COLD_FRONTIER, str(db_file), workspace.origin,
                                current["pin"], independent_sha], input=cold_payload, capture_output=True,
                               check=True, cwd=Path(__file__).resolve().parents[1], timeout=20)
        self.assertEqual(child.stderr, b"")
        self.assertEqual(json.loads(child.stdout), dict(status="HOLD", reason="mixed_domain_history_unsupported",
                                                       frontier=None, same_tail=True), NATIVE_PUBLISHER_BOUNDARY)
        # The original shared CLI must not present an empty finding list
        # after a logical-only reader cannot audit this complete mixed tail.
        origin_file = root / "fixed-origin.txt"
        origin_file.write_bytes((workspace.origin + "\n").encode("ascii"))
        formal = subprocess.run(
            [sys.executable, "-B", "-m", "forgepcb", "circuit", "full-check",
             "--db", str(db_file), "--origin", str(origin_file), "--pin", current["pin"],
             "--local", str(root / "unused-for-mixed-tail.json"), "--ledger", str(ledger_file),
             "--artifacts", str(root)],
            capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=20)
        self.assertEqual((formal.returncode, formal.stderr), (1, b""), formal)
        reply = json.loads(formal.stdout)
        self.assertEqual((reply["state"], reply["reason"], reply["authorizes_release"]),
                         ("HOLD", "mixed_domain_history_unsupported", False), reply)
        self.assertNotIn("parts", reply)
        with closing(sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)) as cold_db:
            cold = Workspace(cold_db, workspace.origin)
            restored = cold.recover(expected=current["pin"])["inputs"]
            self.assertEqual({k: input_digest(v) for k, v in restored.items()},
                             {k: input_digest(v) for k, v in current["inputs"].items()})
            self.assertEqual(cold.recover(expected=current["pin"])["checkpoint"], current["checkpoint"])
            readonly, _ = _open_ledger(ledger_file, pool, write=False, create=False, allow_missing=False)
            restarted = start(cold, readonly, catalog=catalog, expected=current["pin"])
            pending = restarted.barrier()
            self.assertEqual({key: [gap["reason"] for gap in part["gaps"]]
                              for key, part in pending["domains"].items()},
                             {"logical": ["missing_receipt"], "native": ["missing_receipt"]})
            self.assertEqual(pending["state"], "BLOCKED")
            self.assertEqual(restarted.notifications, ())  # no claim of empty durable history
        self.assertEqual((db_file.read_bytes(), ledger.audit()), before)
