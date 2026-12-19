"""Single-workspace SI2 trajectory through real CLI subprocesses only."""

from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
import os
import secrets
from unittest import skipUnless

from forgepcb.receipts import Finding

import test_circuit_cli as rc
from circuit_cli_fixture import read_json
from test_logical_cli import CASE, VALIDATOR


PROBE_PHASE = "FORGEPCB_SI2_OBSERVER_PHASE"
PHASES = ("S0-config", "S1-fast", "S2-slow", "S3-title", "S4-missing",
          "S5-disabled", "S6-restore", "S7-cold")


@contextmanager
def _observer_phase(label):
    # Label an optional passive parent-side observer; product CLI ignores it.
    old = os.environ.get(PROBE_PHASE)
    os.environ[PROBE_PHASE] = label
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(PROBE_PHASE, None)
        else:
            os.environ[PROBE_PHASE] = old


def _response(report):
    return {key: report[key] for key in
            ("state", "verdict", "reason", "job_id", "prior_job_id", "prior_revision") if key in report}


def _budget_row(row):
    # Preserve each actual ledger field used in the proof, not an estimate
    # calculated from tester-supplied counts or mechanical fixture values.
    return {key: row[key] for key in ("operation", "role", "state", "actual", "upper_bound",
                                      "input_hash", "page_hash", "response_hash")}


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "independently pinned local ngspice required")
class Si2SingleWorkspaceTimelineTests(rc._CircuitCliCase):
    _ledger_rows = rc.CircuitCliNativeTests._ledger_rows
    _cold_audit = rc.CircuitCliNativeTests._cold_audit

    def _checkpoint(self):
        return self._ledger_rows(), self.fx.execution_snapshot()

    def _unchanged(self, before):
        rows, files = before
        self.assertEqual(self._ledger_rows(), rows)
        self.assertEqual(self.fx.execution_snapshot(), files)

    def _retry_storage_witness(self, salt):
        files = [("workspace", self.fx.db), ("origin", self.fx.origin)]
        files.extend(("ledger" if name == self.fx.ledger.name else
                      "ledger_sidecar" if name.startswith(self.fx.ledger.name + "-") else
                      "attempt" if name.startswith("forgepcb-circuit-") else
                      "settlement" if name.endswith(".settlement.json") else "execution_archive",
                      self.fx.work / name)
                     for name in sorted(self.fx.execution_snapshot()))
        serial = Counter()
        identities, exported = {}, {}
        for role, file in files:
            serial[role] += 1
            file_id = f"{role}:{serial[role]:02d}"
            before = file.stat()
            digest = sha256(file.read_bytes()).hexdigest()
            after = file.stat()
            # Include actual device/inode numbers in equality checks; only
            # release per-rehearsal opaque tokens, never raw filesystem IDs.
            actual = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            self.assertEqual(actual, (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns))
            identities[file_id] = actual
            identity_token = sha256(salt + f"{before.st_dev}:{before.st_ino}".encode("ascii")).hexdigest()
            exported[file_id] = dict(inode_token=identity_token, sha256=digest, bytes=before.st_size)
        self.assertEqual(serial["ledger"], 1)
        self.assertEqual((serial["execution_archive"], serial["settlement"], serial["attempt"]), (3, 3, 3))
        return identities, exported

    def _stage(self, label, perform, *, launches=0):
        self.assertEqual(label, PHASES[len(self.timeline)])
        before = self._ledger_rows()
        with _observer_phase(label):
            head, record = perform()
        after = self._ledger_rows()
        self.assertEqual(after[:len(before)], before)
        new = after[len(before):]
        self.assertEqual(len(new), launches)
        self.assertTrue(all(row["state"] == "RETURNED" and row["role"] == "verification" for row in new))
        anchored = self.fx.origin.read_bytes()
        if self.timeline:
            self.assertEqual(anchored, self.origin_bytes)
        else:
            self.origin_bytes = anchored
        self.timeline.append(dict(
            phase=label, revision=head["revision"], task_generation=head["generation"],
            configured_execution=head["configuration"]["checks"][VALIDATOR]["execution"],
            ledger_row_count_before=len(before), ledger_row_count_after=len(after),
            new_ledger_rows=[_budget_row(row) for row in new], **record))
        return head

    def _measure(self, head, expected, *, create=False):
        pin = head["pin"]
        ready = self.fx.circuit("status", pin)
        flags = ["--authorize-run"]
        if create:
            self.assertEqual((ready["state"], ready["verdict"]), ("LEDGER_REQUIRED", "UNKNOWN"))
            self.assertFalse(self.fx.ledger.exists())
            flags.append("--create-ledger")
        else:
            self.assertEqual((ready["state"], ready["verdict"]), ("READY", "UNKNOWN"))
        actual = self.fx.circuit("run", pin, *flags, code=(0, 1))
        self.assertEqual((actual["state"], actual["verdict"], actual["execution_state"]),
                         ("ACCEPTED", expected, "ACCEPTED"), actual)
        self.assertEqual((actual["pin"], actual["generation"]), (pin, head["generation"]))
        job = actual["job_id"]
        self.assertRegex(job, r"^[a-f0-9]{64}$")
        evidence = self._cold_audit(head, job, expected, required_mv=1500)
        status_after = self.fx.circuit("status", pin)
        returned = self._ledger_rows()[-1]
        self.assertEqual((returned["operation"], returned["input_hash"], returned["response_hash"]),
                         (rc._digest(job), evidence["queue"]["input_hash"], actual["settlement"]["response_hash"]))
        current = dict(classification="current", job_id=job, reported_verdict=expected,
                       original_revision=head["revision"], rule_scope=evidence["queue"]["scope"],
                       rule_input_hash=evidence["queue"]["input_hash"],
                       case_scope=evidence["solver"]["scope"], case_input_hash=evidence["solver"]["input_hash"],
                       waveform_run_id=evidence["waveform"]["run_id"],
                       finding_ids=[item["finding_id"] for item in evidence["findings"]])
        return dict(status_before=_response(ready), run=_response(actual), current=current,
                    budget=status_after["budget"]), evidence

    def _old_failure(self, live, old, failed):
        report = self.fx.circuit("evidence", live["pin"], "--job-id", failed["job_id"], code=1)
        self.assertEqual((report["state"], report["verdict"], report["job_id"]),
                         ("STALE", "UNKNOWN", failed["job_id"]), report)
        historic = report["evidence"]
        self.assertEqual((historic["workspace_pin"], historic["task_generation"],
                          historic["queue"]["reported_verdict"], historic["solver"]["reported_verdict"]),
                         (old["pin"], old["generation"], "FAIL", "FAIL"))
        self.assertEqual((historic["queue"]["scope"], historic["queue"]["input_hash"],
                          historic["waveform"]["run_id"], historic["findings"]),
                         (failed["rule_scope"], failed["rule_input_hash"], failed["waveform_run_id"], []))
        self.assertIn("stale_workspace_binding", {item["code"] for item in report["problems"]})
        # Stale readback deliberately does not publish effective current
        # Findings. Verify the *historic* ID against its authenticated original.
        old_archive = read_json(self.fx.artifacts / historic["evidence_file"])
        (original,) = old_archive["queue_receipt"]["findings"]
        finding = Finding(**original)
        self.assertEqual([finding.finding_id], failed["finding_ids"])
        (old_row,) = [row for row in self._ledger_rows() if row["operation"] == rc._digest(failed["job_id"])]
        self.assertEqual(rc._digest(old_archive["queue_receipt"]), old_row["response_hash"])
        self.assertEqual(rc._digest(old_archive["evidence"]), historic["queue"]["output_hash"])
        return dict(classification="historical_only", cold=_response(report),
                    original_revision=old["revision"], archived_locator=historic["evidence_file"],
                    historic_finding_id=finding.finding_id, objects=list(finding.objects),
                    historic_rule_verdict=historic["queue"]["reported_verdict"],
                    counted_current_findings=len(historic["findings"]))

    def _expect_no_claim(self, head):
        result = self.fx.circuit("run", head["pin"], "--authorize-run", code=1)
        self.assertEqual((result["state"], result["verdict"], result["job_id"]),
                         ("NO_CLAIM", "UNKNOWN", None), result)
        return result

    def test_config_fast_slow_title_missing_disabled_restored_and_cold(self):
        self.timeline = []

        def configure():
            head = self.fx.configure(allow_title=True)
            self.fx.trusted_local()
            status = self.fx.circuit("status", head["pin"])
            self.assertEqual((status["state"], status["verdict"], status["jobs"]),
                             ("BLOCKED", "UNKNOWN", []), status)
            self.assertFalse(self.fx.ledger.exists())
            return head, dict(status=_response(status), budget=status.get("budget"))

        configured = self._stage("S0-config", configure)

        def fast():
            head = self.fx.edit(configured, "single-chain-fast", 1, required_mv=1500)
            outcome, _ = self._measure(head, "PASS", create=True)
            return head, outcome

        fast_head = self._stage("S1-fast", fast, launches=1)
        first = self.timeline[-1]["current"]

        def slow():
            head = self.fx.edit(fast_head, "single-chain-slow", 100, required_mv=1500)
            outcome, _ = self._measure(head, "FAIL")
            return head, outcome

        slow_head = self._stage("S2-slow", slow, launches=1)
        failed = self.timeline[-1]["current"]
        self.assertNotEqual(first["job_id"], failed["job_id"])
        (finding_id,) = failed["finding_ids"]
        self.assertRegex(finding_id, r"^[a-f0-9]{64}$")

        def title():
            before = self._checkpoint()
            value = "同链合成图签，电气输入不变"
            head = self.fx.edit_title(slow_head, "single-chain-caption", value, required_mv=1500)
            shown = self.fx.config("show", "--pin", head["pin"], "--include-logical")
            self.assertEqual((shown["logical"]["title"], shown["events"][-1]["changed_ids"]), (value, ["title"]))
            self.assertEqual(head["verification_plan"]["auto_candidates"],
                             slow_head["verification_plan"]["auto_candidates"])
            status = self.fx.circuit("status", head["pin"])
            attempt = self.fx.circuit("run", head["pin"], "--authorize-run", code=1)
            for reply in (status, attempt):
                self.assertEqual((reply["state"], reply["verdict"], reply["job_id"], reply["prior_job_id"]),
                                 ("UNCHANGED_INPUT", "UNKNOWN", None, failed["job_id"]), reply)
            history = self._old_failure(head, slow_head, failed)
            self._unchanged(before)
            return head, dict(status=_response(status), run=_response(attempt), history=history,
                              budget=status["budget"])

        caption = self._stage("S3-title", title)
        model = self.fx.model_root / "c.original"
        parked = self.fx.root / "independently-held-c.original"
        original = model.read_bytes()
        model_sha = sha256(original).hexdigest()
        (declared,) = [item for item in self.fx.models if item.id == "c"]
        self.assertEqual(model_sha, declared.source.sha256)
        local_control = self.fx.local.read_bytes()

        def missing():
            before = self._checkpoint()
            model.rename(parked)
            self.assertFalse(model.exists())
            self.assertEqual(self.fx.local.read_bytes(), local_control)
            status = self.fx.circuit("status", caption["pin"])
            (job,) = status["jobs"]
            self.assertEqual((status["state"], status["verdict"], job["state"], job["runtime_gaps"]),
                             ("BLOCKED", "UNKNOWN", "WAITING", [["model/c", "runtime_missing"]]), status)
            attempt = self._expect_no_claim(caption)
            history = self._old_failure(caption, slow_head, failed)
            self._unchanged(before)
            return caption, dict(status=_response(status), run=_response(attempt), history=history,
                                 runtime_gaps=job["runtime_gaps"], budget=status["budget"])

        self._stage("S4-missing", missing)

        def disabled():
            before = self._checkpoint()
            closed = self.fx.reconfigure_execution(caption, "single-chain-confirm-disabled", "DISABLED")
            head = self.fx.edit_title(closed, "single-chain-disabled-head",
                                      "同链合成图签，已审核停用可选电路", required_mv=1500)
            plan = head["verification_plan"]
            self.assertEqual((plan["status"], plan["auto_candidates"]), ("PLANNED", []))
            (exclusion,) = [row for row in plan["exclusions"] if row["target"]["check_id"] == VALIDATOR]
            self.assertEqual((exclusion["reason"], exclusion["hard"]), ("disabled", False))
            results = []
            for present in (False, True):
                if present:
                    # Prove that policy, not just a missing file, blocks auto.
                    parked.rename(model)
                    self.assertEqual(model.read_bytes(), original)
                self.assertEqual(model.exists(), present)
                self.assertEqual(self.fx.local.read_bytes(), local_control)
                status = self.fx.circuit("status", head["pin"])
                self.assertEqual((status["state"], status["verdict"], status["jobs"], status["solver_verified"]),
                                 ("BLOCKED", "UNKNOWN", [], True), status)
                results.append(dict(original_present=present, status=_response(status),
                                    run=_response(self._expect_no_claim(head))))
            history = self._old_failure(head, slow_head, failed)
            self._unchanged(before)
            return head, dict(policy_exclusion=exclusion["reason"], checks=results, history=history,
                              budget=status["budget"])

        off = self._stage("S5-disabled", disabled)

        def recovery():
            self.assertEqual(sha256(model.read_bytes()).hexdigest(), model_sha)
            self.assertEqual(self.fx.local.read_bytes(), local_control)
            reopened = self.fx.reconfigure_execution(off, "single-chain-confirm-auto", "AUTO")
            head = self.fx.edit(reopened, "single-chain-new-electrical", 2, required_mv=1500)
            (candidate,) = head["verification_plan"]["auto_candidates"]
            self.assertNotIn(candidate["input_hash"], {first["rule_input_hash"], failed["rule_input_hash"]})
            result, _ = self._measure(head, "PASS")
            repair = result["current"]
            self.assertNotIn(repair["job_id"], {first["job_id"], failed["job_id"]})
            self.assertNotIn(repair["waveform_run_id"], {first["waveform_run_id"], failed["waveform_run_id"]})
            return head, result

        repair_head = self._stage("S6-restore", recovery, launches=1)
        repaired = self.timeline[-1]["current"]

        def cold():
            pin = repair_head["pin"]
            before = self._checkpoint()
            shown = self.fx.config("show", "--pin", pin, "--include-logical")
            (circuit,) = shown["logical"]["circuits"]
            (load,) = [part for part in circuit["parts"] if part["id"] == "load"]
            self.assertEqual((load["value"], load["unit"]), (2, "ohm"))
            (candidate,) = shown["verification_plan"]["auto_candidates"]
            self.assertEqual((shown["revision"], shown["generation"], candidate["input_hash"]),
                             (repair_head["revision"], repair_head["generation"], repaired["rule_input_hash"]))
            status = self.fx.circuit("status", pin)
            latest = self._cold_audit(repair_head, repaired["job_id"], "PASS", required_mv=1500)
            self.assertEqual(status["budget"]["calls"], len(before[0]))
            self.assertEqual((latest["queue"]["input_hash"], latest["waveform"]["run_id"]),
                             (repaired["rule_input_hash"], repaired["waveform_run_id"]))

            salt = secrets.token_bytes(16)
            ids_before, storage_before = self._retry_storage_witness(salt)
            # A genuinely new CLI process explicitly asks to run the exact
            # same approved 2-ohm input. This is not merely a cold query.
            retry = self.fx.circuit("run", pin, "--authorize-run", code=(0, 1))
            ids_after, storage_after = self._retry_storage_witness(salt)
            self.assertEqual(ids_after, ids_before)
            self.assertEqual(storage_after, storage_before)
            self._unchanged(before)
            self.assertEqual((retry["state"], retry["verdict"], retry["job_id"],
                              retry["pin"], retry["generation"]),
                             ("ALREADY_ATTEMPTED", "UNKNOWN", repaired["job_id"],
                              pin, repair_head["generation"]), retry)
            (retry_job,) = retry["jobs"]
            self.assertEqual(retry_job["input_hash"], repaired["rule_input_hash"], retry)
            post = self.fx.circuit("status", pin)
            self.assertEqual(post["budget"], status["budget"])
            historic = self._old_failure(repair_head, slow_head, failed)
            self.assertEqual(historic["historic_finding_id"], finding_id)
            self._unchanged(before)
            after = self._ledger_rows()
            return repair_head, dict(status=_response(status), retry=_response(retry), current=repaired,
                                     history=historic, budget=post["budget"], retry_binding=dict(
                                         load_ohm=load["value"], rule_input_hash=retry_job["input_hash"],
                                         task_generation=retry["generation"]),
                                     retry_storage_before=storage_before, retry_storage_after=storage_after,
                                     retry_new_reservations=len(after)-len(before[0]),
                                     retry_new_settlements=sum(row["state"]=="RETURNED" for row in after)
                                     - sum(row["state"]=="RETURNED" for row in before[0]))

        self._stage("S7-cold", cold)
        self.assertEqual(tuple(row["phase"] for row in self.timeline), PHASES)
        self.assertEqual(len(self._ledger_rows()), 3)
        self.evidence = dict(phases=self.timeline, fixed_fixture=dict(resistance_ohm=[1, 100, 2],
                             capacitance_nf=1500, rule_minimum_mv=1500, original_c_sha256=model_sha),
                             historical_finding_closed_by_this_trace=False)
