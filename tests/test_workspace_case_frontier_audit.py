"""Real Workspace boundary tests; native solver is not used by this audit."""
from contextlib import closing
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import circuit_frontier_audit as audit, rule_inputs
from forgepcb.circuit_evidence import CHECK_ID
from forgepcb.configuration_verification import dispatch_inputs, PLAN_REFERENCE
from forgepcb.events import EventLog
from forgepcb.project import canonical, digest
from forgepcb.transaction_inputs import Approval, input_digest, review_text
from forgepcb.transactions import Workspace
import test_configuration_rebinding as rebinding_fixture
from test_configuration_rebinding import original
from test_coverage_replay import accepted, plan


CASE = "case/test/dc"


def scope(rule_id):
    return "rules:" + digest([rule_id, "logical", "run", CASE, "case"])


class _Fixture:
    setUp = rebinding_fixture.ConfigurationRebindingTests.setUp
    confirm = rebinding_fixture.ConfigurationRebindingTests.confirm
    register = rebinding_fixture.ConfigurationRebindingTests.register
    planning_original = rebinding_fixture.ConfigurationRebindingTests.planning_original
    initial_original = rebinding_fixture.ConfigurationRebindingTests.initial_original

    def __init__(self, test):
        self.addCleanup = test.addCleanup
        self.assertEqual = test.assertEqual

    def open_workspace(self, area, task):
        prior = self.policy
        policy = json.loads(dict(task.sources)[prior])
        policy["checks"][CHECK_ID]["required"] = True
        policy["checks"]["timing"]["required"] = False
        self.policy, text = original(prior.reference, "case-frontier-policy", canonical(policy))
        rebinding_fixture.ConfigurationRebindingTests.open_workspace(self, area, replace(
            task, sources=tuple(row for row in task.sources if row[0] != prior) + ((self.policy, text),),
            locks=(), rules=tuple(sorted(set(task.rules) | {("logical", "title")}))))

    def catalog_document(self, state, rule_id, *, generation=None, no_case=False, revision=None):
        doc = self.planning_original(state, generation=generation)
        if revision is not None:
            doc["revision"] = revision
        circuit, channel = doc["rules"]
        rows = [channel | {"hard": False}]
        for name in (rule_id, "kept-floor"):
            rule = circuit | dict(rule_id=name, hard=True, require_match=not no_case,
                                  interval={"lower": None, "upper": 500 if name == "kept-floor" else 450})
            if no_case:
                rule["selector"] = rule["selector"] | {"objects": ("case/test/absent",)}
            rows.append(rule)
        doc["rules"] = sorted(rows, key=lambda row: row["rule_id"])
        doc["catalog_sha256"] = digest([doc["rules"], []])
        return doc

    def caption(self, state, *, no_case=False):
        before = state["inputs"]["logical"]
        revision = "approved-case-caption"
        target = replace(before, title="Changed caption", revision=revision, stackup=replace(
            before.stackup, scope=replace(before.stackup.scope, revision=revision)))
        task = replace(state["task"], generation=state["task"].generation + 1)
        doc = self.catalog_document(state, "fresh-floor", generation=task.generation + 1,
                                    no_case=no_case, revision=revision)
        source, content = original(PLAN_REFERENCE, "following-committed-plan", canonical(doc))
        operation, requirement, rationale = "case-frontier-caption", "configuration", "isolated caption approval"
        review = review_text(task, before, target, operation_id=operation, requirement_id=requirement,
                             rationale=rationale, whitelist=("title",))
        proof, text = original("fixture:case-frontier-caption-review", "1", review)
        task = replace(task, sources=tuple(row for row in task.sources if row[0].reference != PLAN_REFERENCE)
                       + ((source, content), (proof, text)))
        self.assertEqual(self.ws.replace_task(task, expected=state["pin"]), {"state": "REBOUND"})
        registration = self.ws.recover()
        approval = Approval(registration["pin"], input_digest(target), operation, requirement,
                            rationale, proof, ("title",))
        self.assertEqual(self.ws.commit_logical(target, approval)["state"], "COMMITTED")
        return registration, self.ws.recover()


class WorkspaceCaseFrontierTests(TestCase):
    def make(self, *, no_case=False):
        fixture = _Fixture(self)
        fixture.setUp()
        fixture.confirm()
        fixture.register(fixture.catalog_document(fixture.ws.recover(), "retired-floor"))
        start = fixture.ws.recover()
        registration, current = fixture.caption(start, no_case=no_case)
        prior_data, data = start["inputs"]["logical"], current["inputs"]["logical"]
        start_report, prior_catalog, _ = dispatch_inputs(start)
        current_report, catalog, _ = dispatch_inputs(current)
        self.assertEqual((start_report["status"], current_report["status"]), ("PLANNED", "PLANNED"))
        log = EventLog.loads(current["event_log"], expected=current["checkpoint"])
        event = log.events[-1]
        inc = rule_inputs.committed(log, event, prior_data, data, catalog, previous_rules=prior_catalog)

        def cut(state, tick, catalog, *, delta=None, ids=()):
            generation = state["task"].generation
            original_data = state["inputs"]["logical"]
            pin = state["pin"]
            records = []
            if catalog is not None:
                source = plan(rule_inputs.project(original_data, rules=catalog), catalog, generation=generation)
                for rule_id in ids:
                    label = digest([pin, rule_id])
                    entry = accepted(source, (rule_id, CASE), tick + 1, label)
                    records.append(dict(record_id=label, workspace_pin=pin, generation=generation,
                                        accepted_at=tick + 1, result=asdict(entry.result)))
            return dict(generation=generation, workspace_pin=pin, sequence=len(state["events"]), tick=tick,
                        through_tick=tick+2, incremental=delta, receipts=records,
                        catalog_sha256=None if catalog is None else rule_inputs.precheck(original_data, catalog)["catalog_hash"])

        bundle = dict(format=audit.FORMAT, origin=current["origin"], workspace_pin=current["pin"],
                      checkpoint=current["checkpoint"], start_generation=start["task"].generation, cuts=[
                          cut(start, 10, prior_catalog, ids=("retired-floor", "kept-floor")),
                          cut(registration, 20, None),
                          cut(current, 30, catalog, delta=inc,
                              ids=() if no_case else ("fresh-floor", "kept-floor"))])
        return fixture, start, current, prior_catalog, json.loads(canonical(bundle))

    def run_cold(self, fixture, state, bundle, *, authority=None, db=None):
        database = fixture.db if db is None else db
        before = database.read_bytes()
        payload = canonical(bundle).encode()
        if authority is None:
            # The synthetic holder independently freezes this exact variant.
            authority = audit.Authority(state["origin"], state["pin"], sha256(payload).hexdigest())
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            result = audit.audit_workspace(Workspace(connection, state["origin"]), expected_pin=state["pin"],
                                           evidence=audit.Evidence(authority, payload))
        self.assertEqual(database.read_bytes(), before)
        self.assertEqual((result["verdict"], result["authorizes_dispatch"], result["authorizes_release"]),
                         ("UNKNOWN", False, False))
        return result

    def test_real_cold_commits_use_each_catalog_and_show_precommit_registration(self):
        fixture, start, current, _, bundle = self.make()
        one = self.run_cold(fixture, current, bundle)
        self.assertEqual(one, self.run_cold(fixture, current, bundle))
        self.assertEqual((one["status"], one["frontier"]["workspace_pin"]), ("VERIFIED_HISTORY", current["pin"]))
        self.assertEqual([row["generation"] for row in one["not_audited_before"]], [1, 2])
        baseline, registration, last = one["cuts"]
        self.assertEqual((baseline["generation"], registration["generation"], last["generation"]), (3, 4, 5))
        self.assertEqual(registration["status"], "REGISTERED_NOT_CHECKED")
        for row, expected in ((baseline, {"retired-floor", "kept-floor"}),
                              (last, {"fresh-floor", "kept-floor"})):
            self.assertEqual({(item["scope"], item["object_id"]) for item in row["required"]},
                             {(scope(name), CASE) for name in expected})
            self.assertEqual({item["scope"] for item in row["covered"]}, {scope(name) for name in expected})
            self.assertIsNone(row["worst_margin_by_unit"])
        self.assertEqual(next(row["input_hash"] for row in baseline["required"] if row["scope"] == scope("kept-floor")),
                         next(row["input_hash"] for row in last["required"] if row["scope"] == scope("kept-floor")))

    def test_fixed_authority_and_real_transaction_gap_do_not_report_coverage(self):
        fixture, _, current, _, bundle = self.make()
        grant = audit.Authority(current["origin"], current["pin"], sha256(canonical(bundle).encode()).hexdigest())
        changed = deepcopy(bundle)
        changed["cuts"][-1]["through_tick"] += 1
        unauthenticated = self.run_cold(fixture, current, changed, authority=grant)
        self.assertEqual((unauthenticated["reason"], unauthenticated["cuts"]), ("archive_mismatch", []))
        fork = fixture.db.parent / "corrupt-copy.sqlite"
        fork.write_bytes(fixture.db.read_bytes())
        with closing(sqlite3.connect(fork)) as connection, connection:
            row, = [i for i, entry in enumerate(current["evidence"], 1)
                    if entry.get("action") == "configuration"]
            connection.execute("DELETE FROM forge_transactions WHERE seq=?", (row,))
        broken = self.run_cold(fixture, current, bundle, authority=grant, db=fork)
        self.assertEqual((broken["reason"], broken["frontier"]), ("workspace_history_unverified", None))

    def test_omitted_generation_and_same_count_stale_activation_stop_before_last_cut(self):
        fixture, start, current, old_catalog, bundle = self.make()
        missed = deepcopy(bundle)
        missed["cuts"].pop(1)
        skipped = self.run_cold(fixture, current, missed)
        self.assertEqual((skipped["first_stop"]["generation"], skipped["reason"]), (4, "cut_binding_mismatch"))
        stale = deepcopy(bundle)
        old, = (row for row in rule_inputs.precheck(start["inputs"]["logical"], old_catalog)["activations"]
                if row["scope"] == scope("retired-floor"))
        acts = stale["cuts"][-1]["incremental"]["activations"]
        stale["cuts"][-1]["incremental"]["activations"] = [
            old if row["scope"] == scope("fresh-floor") else row for row in acts]
        stopped = self.run_cold(fixture, current, stale)
        self.assertEqual((stopped["reason"], stopped["frontier"]["generation"]), ("full_incremental_disagree", 3))
        self.assertEqual({(row["reason"], row["scope"]) for row in stopped["cuts"][-1]["differences"]}, {
            ("missing_activation", scope("fresh-floor")), ("extra_activation", scope("retired-floor"))})

    def test_missing_incremental_and_wrong_generation_cannot_be_backfilled(self):
        fixture, _, current, _, bundle = self.make()
        absent = deepcopy(bundle)
        absent["cuts"][-1]["incremental"] = None
        rejected = self.run_cold(fixture, current, absent)
        self.assertEqual((rejected["reason"], len(rejected["cuts"][-1]["covered"])),
                         ("incremental_evidence_missing", 2))
        for kind in ("old_generation", "wrong_scope", "late"):
            with self.subTest(kind=kind):
                changed = deepcopy(bundle)
                cut = changed["cuts"][-1]
                disposed = next(r for r in cut["receipts"] if r["result"]["scope"] == scope("fresh-floor"))
                if kind == "old_generation":
                    disposed["generation"] -= 1
                elif kind == "wrong_scope":
                    disposed["result"]["scope"] = scope("kept-floor")
                else:
                    disposed["accepted_at"] = cut["through_tick"] + 1
                value = self.run_cold(fixture, current, changed)
                last = value["cuts"][-1]
                self.assertEqual((value["status"], value["frontier"]["generation"]), ("HOLD", 3))
                self.assertEqual([(gap["reason"], gap["scope"]) for gap in last["gaps"]],
                                 [("missing_receipt", scope("fresh-floor"))])
                self.assertIsNone(last["worst_margin_by_unit"])

    def test_an_empty_hard_case_inventory_cannot_pass(self):
        fixture, _, current, _, bundle = self.make(no_case=True)
        value = self.run_cold(fixture, current, bundle)
        self.assertEqual((value["reason"], value["frontier"]["generation"]), ("no_required_circuit_coverage", 3))
        self.assertEqual(value["cuts"][-1]["required"], [])

    def make_margin(self, margins):
        from forgepcb.receipts import CheckResult, Finding
        from forgepcb.verification_queue import VerificationQueue, from_activation

        fixture, _, current, _, bundle = self.make()
        logical = current["inputs"]["logical"]
        _, catalog, _ = dispatch_inputs(current)
        compiled = rule_inputs.precheck(logical, catalog)
        snapshot, generation = logical.snapshot(), current["task"].generation
        cut = bundle["cuts"][-1]
        queue = VerificationQueue(snapshot, "synthetic margin witness", generation=generation)
        for record, margin in zip(cut["receipts"], margins, strict=True):
            activation, = (row for row in compiled["activations"] if row["scope"] == record["result"]["scope"])
            request = from_activation(snapshot, generation, compiled, activation, owner="synthetic margin worker",
                                      priority=0, budget_micros=0, estimate_micros=0)
            queue.request(request)
            job = queue.claim()
            finding = Finding(activation["rule_id"], (CASE,), "run", "synthetic margin", "blocking",
                              margin=margin, unit="us")
            receipt = CheckResult(snapshot.revision, *job.request.key, "COMPLETED", "FAIL",
                                  ("retained synthetic margin observation",), (finding,),
                                  input_hash=job.request.input_hash)
            self.assertEqual(queue.finish(job.job_id, receipt), "ACCEPTED")
            record["result"] = asdict(receipt)
        return fixture, current, bundle

    def test_complete_historical_failure_is_not_a_gap_and_later_same_scope_pass_does_not_close_it(self):
        from forgepcb.receipts import CheckResult, Finding
        from forgepcb.verification_queue import VerificationQueue, from_activation

        fixture, start, current, old_catalog, bundle = self.make()
        logical = start["inputs"]["logical"]
        plan = rule_inputs.precheck(logical, old_catalog)
        kept, = [row for row in plan["activations"] if row["scope"] == scope("kept-floor")]
        snapshot, generation = logical.snapshot(), start["task"].generation
        queue = VerificationQueue(snapshot, "synthetic independent old measurement", generation=generation)
        request = from_activation(snapshot, generation, plan, kept, owner="synthetic old worker",
                                  priority=0, budget_micros=0, estimate_micros=0)
        queue.request(request)
        job = queue.claim()
        failure = Finding(kept["rule_id"], (CASE,), "run", "measured old deficit", "blocking",
                          margin=-7, unit="us")
        original = CheckResult(snapshot.revision, *job.request.key, "COMPLETED", "FAIL",
                               ("independent:archived-old-measurement",), (failure,),
                               input_hash=job.request.input_hash)
        self.assertEqual(queue.finish(job.job_id, original), "ACCEPTED")
        changed = deepcopy(bundle)
        retained, = [row for row in changed["cuts"][0]["receipts"] if row["result"]["scope"] == kept["scope"]]
        retained["result"] = asdict(original)
        result = self.run_cold(fixture, current, changed)
        self.assertEqual((result["status"], result["history_evidence_status"], result["first_evidence_gap"]),
                         ("HOLD", "COMPLETE_WITH_FAILURES", None))
        self.assertEqual(result["first_stop"]["generation"], 3)
        self.assertEqual(result["first_verified_failure"]["finding_id"], failure.finding_id)
        self.assertEqual(result["verified_through"]["workspace_pin"], current["pin"])
        self.assertIsNone(result["frontier"])
        self.assertEqual([row["evidence_status"] for row in result["cuts"] if row["kind"] != "registration"],
                         ["VERIFIED_FAILURE", "VERIFIED_PASS"])
        later, = result["later_observations"]
        self.assertEqual((later["finding_id"], later["same_input"], later["closure_verified"]),
                         (failure.finding_id, True, False))
        self.assertEqual(result["verified_rechecks"], [])
        self.assertIsNone(result["worst_margin_by_unit"])  # Other required margins weren't supplied.
        self.assertEqual(result["verified_margins_by_unit"], {"us": -7})

        incomplete = deepcopy(changed)
        tail = incomplete["cuts"][-1]
        tail["receipts"] = [row for row in tail["receipts"] if row["result"]["scope"] != kept["scope"]]
        held = self.run_cold(fixture, current, incomplete)
        self.assertEqual((held["history_evidence_status"], held["first_evidence_gap"]["generation"]),
                         ("INCOMPLETE", 5))
        self.assertEqual(held["first_verified_failure"], result["first_verified_failure"])
        self.assertEqual(held["verified_failures"], result["verified_failures"])
        self.assertEqual(held["later_observations"], [])

    def test_margin_only_uses_complete_same_cut_evidence_in_its_rule_unit(self):
        fixture, current, bundle = self.make_margin((-12, -5))
        full = self.run_cold(fixture, current, bundle)["cuts"][-1]
        partial = deepcopy(bundle)
        partial["cuts"][-1]["receipts"].pop()
        known = self.run_cold(fixture, current, partial)["cuts"][-1]
        self.assertEqual((full["status"], full["worst_margin_by_unit"]), ("BLOCKED", {"us": -12}))
        self.assertEqual((known["verified_margins_by_unit"], known["worst_margin_by_unit"]),
                         ({"us": -12}, None))

    def test_single_wrong_finding_mode_rejects_its_scope_and_negative_margin(self):
        fixture, current, bundle = self.make_margin((-99, -5))
        control = self.run_cold(fixture, current, bundle)["cuts"][-1]
        self.assertEqual(control["worst_margin_by_unit"], {"us": -99})
        changed = deepcopy(bundle)
        original_finding = bundle["cuts"][-1]["receipts"][0]["result"]["findings"][0]
        finding = changed["cuts"][-1]["receipts"][0]["result"]["findings"][0]
        finding["mode"] = "sleep"
        self.assertEqual({key for key in original_finding if original_finding[key] != finding[key]}, {"mode"})
        outcome = self.run_cold(fixture, current, changed)
        last = outcome["cuts"][-1]
        self.assertEqual((outcome["status"], outcome["frontier"]["generation"]), ("HOLD", 3))
        self.assertEqual(outcome["first_stop"]["reason"], "receipt_finding_mode_mismatch")
        self.assertEqual(last["covered"], [dict(check_id=CHECK_ID, scope=scope("kept-floor"), verdict="FAIL")])
        self.assertIn(dict(reason="receipt_finding_mode_mismatch", check_id=CHECK_ID,
                           scope=scope("fresh-floor"), object_id=CASE, expected_mode="run"), last["gaps"])
        self.assertEqual(last["verified_margins_by_unit"], {"us": -5})
        self.assertIsNone(last["worst_margin_by_unit"])

    def test_malformed_last_cut_still_rechecks_tail_and_never_publishes_partial_cut(self):
        fixture, _, current, _, bundle = self.make()
        bad = deepcopy(bundle)
        del bad["cuts"][-1]["tick"]  # Parser failure, not a normal negative verdict.
        raw = canonical(bad).encode()
        grant = audit.Authority(current["origin"], current["pin"], sha256(raw).hexdigest())
        archive = audit.Evidence(grant, raw)

        with closing(sqlite3.connect(fixture.db.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            workspace = Workspace(connection, current["origin"])
            enter = workspace.recover
            with patch.object(workspace, "recover", wraps=enter) as recovery:
                stable = audit.audit_workspace(workspace, expected_pin=current["pin"], evidence=archive)
            self.assertEqual([call.kwargs for call in recovery.call_args_list],
                             [{"expected": current["pin"]}, {"expected": current["pin"]}])
            self.assertEqual((stable["status"], stable["reason"], stable["frontier"]["generation"]),
                             ("HOLD", "cut_evidence_invalid", 3))
            self.assertEqual(stable["first_stop"], dict(generation=5, sequence=2,
                             reason="cut_evidence_invalid", status="UNVERIFIED"))
            self.assertIsNone(stable["cuts"][-1]["required"])
            self.assertEqual(stable["cuts"][-1]["covered"], [])

            reads = []

            def move_on_guard(*, expected):
                reads.append(expected)
                if len(reads) == 2:
                    self.assertEqual(fixture.ws.replace_task(
                        replace(current["task"], generation=current["task"].generation + 1),
                        expected=current["pin"]), {"state": "REBOUND"})
                return enter(expected=expected)

            with patch.object(workspace, "recover", side_effect=move_on_guard):
                moved = audit.audit_workspace(workspace, expected_pin=current["pin"], evidence=archive)
        self.assertEqual(reads, [current["pin"], current["pin"]])
        self.assertEqual((moved["status"], moved["verdict"], moved["reason"]),
                         ("HOLD", "UNKNOWN", "workspace_cut_moved"))
        self.assertEqual(moved["first_stop"], dict(generation=None, sequence=None,
                         status="UNVERIFIED", reason="workspace_cut_moved"))
        self.assertEqual((moved["cuts"], moved["frontier"], moved["not_audited_before"]), ([], None, []))
        self.assertFalse(moved["authorizes_dispatch"] or moved["authorizes_release"])
