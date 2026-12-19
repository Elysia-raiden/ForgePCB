"""S02: independently approved title changes and bounded historical dispatch fences."""
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb.circuit_cli import command
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_session import load_local
from forgepcb.context_ledger import Ledger
from forgepcb.verification_service import ContinuousVerification

from circuit_cli_fixture import read_json, write_input
from circuit_title_fixture import CircuitTitleFixture as CircuitCliFixture
import test_circuit_cli as cli_tests
from test_logical_cli import CASE, VALIDATOR, prepare_approval, prepare_review


class CircuitTitleMarkerEncodingTests(TestCase):
    def test_crlf_marker_is_not_a_valid_locator_and_remains_for_reconciliation(self):
        from forgepcb.circuit_cli import _already_attempted

        with TemporaryDirectory() as scratch:
            marker = Path(scratch) / "forgepcb-circuit-crlf.attempt"
            raw = b"1" * 64 + b"\r\n"
            marker.write_bytes(raw)
            self.assertEqual(marker.read_bytes(), raw)
            self.assertEqual(_already_attempted(marker),
                             dict(state="ALREADY_ATTEMPTED", verdict="UNKNOWN", job_id=None,
                                  reason="reconcile_existing_attempt", attempt_file=marker.name))
            self.assertEqual(marker.read_bytes(), raw)


class CircuitTitlePlanContinuityTests(TestCase):
    def test_latest_scope_transition_hides_older_same_scope_accepted_boundary(self):
        from forgepcb.circuit_reuse import _matching_plan_prefix

        current = dict(check_id="validator", scope="S", input_hash="unchanged")
        accepted = ("trusted-before-transition", 4)
        latest = ("trusted-after-transition", 5)
        verified = {latest: ({}, None), accepted: ({}, current)}
        self.assertEqual(_matching_plan_prefix(verified, current), (set(), True))

    def test_same_scope_changed_input_breaks_continuity_even_after_restore(self):
        from forgepcb.circuit_reuse import _matching_plan_prefix

        current = dict(check_id="validator", scope="S", input_hash="original")
        accepted = ("trusted-before-change", 4)
        changed = ("trusted-changed-input", 5)
        restored = ("trusted-restored-input", 6)
        verified = {restored: ({}, current), changed: ({}, current | {"input_hash": "different"}),
                    accepted: ({}, current)}
        self.assertEqual(_matching_plan_prefix(verified, current), ({restored}, True))


    def test_outer_scan_never_confuses_matching_prefix_with_unbroken_history(self):
        from forgepcb.circuit_reuse import historical_attempt

        wanted = dict(check_id="validator", scope="S", input_hash="original")
        changed_input = wanted | {"input_hash": "changed"}
        changed_scope = wanted | {"scope": "S-prime"}

        def plan(candidate):
            return (dict(status="UNKNOWN") if candidate is None else
                    dict(status="PLANNED", auto_candidates=[candidate]))

        def contexts(candidates):
            return [dict(pin=f"trusted-{i}", task=SimpleNamespace(generation=i + 1),
                         plan=plan(candidate)) for i, candidate in enumerate(candidates)]

        report = dict(jobs=[SimpleNamespace(request=SimpleNamespace(key=("validator", "S")))],
                      verification_plan=plan(wanted), blockers=[])
        for label, newest_to_oldest, marker_at_b, expected_revision in (
            ("unplanned title", (None,), False, "A"),
            ("unchanged title", (wanted,), False, "A"),
            ("verified input round trip", (wanted, changed_input, wanted), False, None),
            ("verified scope round trip", (wanted, changed_scope, wanted), False, None),
            ("empty marker after round trip", (wanted, changed_input, wanted), True, "B"),
        ):
            with self.subTest(label=label):
                seen = []

                def locator(revision):
                    seen.append(revision)
                    if revision == "A" or marker_at_b:
                        return dict(job_id=None, attempt_file=f"attempt-{revision}")
                    return None

                groups = [("B", contexts(newest_to_oldest)), ("A", contexts((wanted,)))]
                with (patch("forgepcb.circuit_reuse._ancestor_groups", return_value=groups),
                      patch("forgepcb.circuit_reuse.read_plan", side_effect=lambda ctx: ctx["plan"])):
                    live = SimpleNamespace(revision="current")
                    result = historical_attempt(SimpleNamespace(state={"inputs": {"logical": live}}),
                                                report, Path("."), locator)
                if expected_revision is None:
                    self.assertIsNone(result)
                    self.assertEqual(seen, ["B"])
                else:
                    self.assertEqual((result["state"], result["prior_revision"]),
                                     ("INCOMPLETE", expected_revision))
                    self.assertEqual(seen[-1], expected_revision)


    def test_live_and_intermediate_groups_share_plan_transition_boundaries(self):
        from forgepcb.circuit_reuse import historical_attempt

        wanted = dict(check_id="validator", scope="S", input_hash="original")
        changed_input = wanted | {"input_hash": "changed"}
        changed_scope = wanted | {"scope": "S-prime"}

        def plan(candidate):
            return (dict(status="UNKNOWN") if candidate is None else
                    dict(status="PLANNED", auto_candidates=[candidate]))

        def contexts(candidates):
            return [dict(pin=f"trusted-{i}", task=SimpleNamespace(generation=i + 1),
                         plan=plan(candidate)) for i, candidate in enumerate(candidates)]

        report = dict(jobs=[SimpleNamespace(request=SimpleNamespace(key=("validator", "S")))],
                      verification_plan=plan(wanted), blockers=[])
        for is_live in (False, True):
            for label, candidates, marker, expected in (
                ("matching plan", (wanted,), False, "A"),
                ("no admitted plan", (None,), False, "A"),
                ("verified input change", (changed_input, wanted), False, None),
                ("verified input round trip", (wanted, changed_input, wanted), False, None),
                ("verified scope round trip", (wanted, changed_scope, wanted), False, None),
                ("empty marker remains uncertain", (wanted, changed_input, wanted), True, "B"),
            ):
                if is_live and marker:
                    continue  # The command handles the existing current marker before the lineage.
                with self.subTest(is_live=is_live, label=label):
                    live = SimpleNamespace(revision="B" if is_live else "C")
                    state = {"inputs": {"logical": live}}
                    seen = []

                    def locator(revision):
                        seen.append(revision)
                        if revision == "A" or (revision == "B" and marker):
                            return dict(job_id=None, attempt_file=f"attempt-{revision}")
                        return None

                    groups = [("B", contexts(candidates)), ("A", contexts((wanted,)))]
                    if not is_live:
                        groups.insert(0, ("C", contexts((wanted,))))
                    with (patch("forgepcb.circuit_reuse._ancestor_groups", return_value=groups),
                          patch("forgepcb.circuit_reuse.read_plan", side_effect=lambda ctx: ctx["plan"])):
                        result = historical_attempt(SimpleNamespace(state=state), report, Path("."), locator)
                    if expected is None:
                        self.assertIsNone(result)
                        self.assertNotIn("A", seen)
                    else:
                        self.assertEqual((result["state"], result["prior_revision"]),
                                         ("INCOMPLETE", expected))
                    self.assertNotIn(live.revision, seen)


    def test_unresolved_scan_is_independent_of_reference_lineage(self):
        from forgepcb.circuit_reuse import unresolved_attempt

        current = dict(check_id="validator", scope="S", input_hash="original",
                       owner="worker", roots=["case/demo"], estimate_micros=3)
        report = dict(jobs=[SimpleNamespace(request=SimpleNamespace(key=("validator", "S")))],
                      verification_plan=dict(status="PLANNED", auto_candidates=[current]), blockers=[])
        for label, historical, located, settled, expected in (
            ("empty marker, same input", current, True, None, "INCOMPLETE"),
            ("different estimate is not a different input", current | {"estimate_micros": 4},
             True, None, "INCOMPLETE"),
            ("eligible input independently different", current | {"input_hash": "different"},
             True, None, None),
            ("eligible check owner independently different", current | {"owner": "other"},
             True, None, None),
            ("no proof which historical input ran", None, True, None, "INCOMPLETE"),
            ("genuine accepted archive", current, True, ("old-boundary", {}), None),
            ("no historical marker", current, False, None, None),
        ):
            with self.subTest(label=label):
                session = SimpleNamespace(state={})
                plans = {} if historical is None else {"old": ({}, historical)}
                attempt = (dict(job_id=None, attempt_file="trusted-marker") if settled is None else
                           dict(job_id="1" * 64, attempt_file="trusted-marker"))
                with (patch("forgepcb.circuit_reuse._ancestor_groups",
                            return_value=iter([("live-title", [])])),
                      patch("forgepcb.circuit_reuse._all_prior_groups",
                            return_value=iter([("older-settlement-revision", [])])),
                      patch("forgepcb.circuit_reuse._eligible_contexts", return_value=plans),
                      patch("forgepcb.circuit_reuse._accepted_archive", return_value=settled)):
                    outcome = unresolved_attempt(session, report, Path("."),
                                                 lambda revision: attempt if located else None)
                self.assertEqual(outcome and outcome["state"], expected)


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "explicit trusted local ngspice path and independent SHA-256 not supplied")
class CircuitTitleReuseTests(cli_tests._CircuitCliCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.fx = CircuitCliFixture(self, Path(scratch.name))

    def baseline(self):
        confirmed = self.fx.configure(allow_title=True)
        self.fx.trusted_local()
        electrical = self.fx.edit(confirmed, "baseline-electrical", 1, required_mv=1500)
        result = self.fx.circuit("run", electrical["pin"], "--authorize-run", "--create-ledger")
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"))
        return electrical, result["job_id"]

    def test_two_cold_title_saves_do_not_recompute_but_actual_parameter_change_does(self):
        electrical, first = self.baseline()
        for number in (1, 2):
            display = self.fx.edit_title(electrical, f"title-{number}", f"限定图签 {number}",
                                         required_mv=1500)
            before = self.fx.snapshot()
            status = self.fx.circuit("status", display["pin"])
            attempt = self.fx.circuit("run", display["pin"], "--authorize-run", code=1)
            for read in (status, attempt):
                self.assertEqual((read["state"], read["verdict"], read["job_id"], read["prior_job_id"]),
                                 ("UNCHANGED_INPUT", "UNKNOWN", None, first), read)
            old = self.fx.circuit("evidence", display["pin"], "--job-id", first, code=1)
            self.assertEqual((old["state"], old["verdict"]), ("STALE", "UNKNOWN"))
            self.assertEqual(status["budget"]["calls"], 1)
            self.assertEqual(self.fx.snapshot(), before)
            electrical = display

        changed = self.fx.edit(electrical, "true-parameter-edit", 100, required_mv=1500)
        self.assertNotEqual(changed["verification_plan"]["auto_candidates"][0]["input_hash"],
                            electrical["verification_plan"]["auto_candidates"][0]["input_hash"])
        result = self.fx.circuit("run", changed["pin"], "--authorize-run", code=1)
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "FAIL"), result)
        self.assertNotEqual(result["job_id"], first)
        self.assertEqual(self.fx.circuit("status", changed["pin"])["budget"]["calls"], 2)

    def test_incomplete_historical_attempt_is_reconciled_not_repeated_or_referenced(self):
        electrical, first = self.baseline()
        display = self.fx.edit_title(electrical, "title-missing-proof", "图签校正", required_mv=1500)
        old = self.fx.circuit("evidence", display["pin"], "--job-id", first, code=1)
        settlement = self.fx.artifacts / old["settlement"]["settlement_file"]
        marker, = self.fx.work.glob("forgepcb-circuit-*.attempt")
        marker_backup, proof = marker.read_bytes(), settlement.read_bytes()
        for missing in ("settlement", "job_id"):
            with self.subTest(missing=missing):
                if missing == "settlement":
                    settlement.unlink()
                else:
                    marker.write_bytes(b"")
                before = self.fx.snapshot()
                status = self.fx.circuit("status", display["pin"])
                result = self.fx.circuit("run", display["pin"], "--authorize-run", code=1)
                for read in (status, result):
                    self.assertEqual((read["state"], read["verdict"], read["reason"]),
                                     ("INCOMPLETE", "UNKNOWN", "reconcile_historical_attempt"), read)
                self.assertEqual(status["budget"]["calls"], 1)
                self.assertEqual(self.fx.snapshot(), before)
                if missing == "settlement":
                    settlement.write_bytes(proof)
                else:
                    marker.write_bytes(marker_backup)

    def test_real_solver_late_queue_receipt_cannot_be_promoted_on_cold_title_restart(self):
        confirmed = self.fx.configure(allow_title=True)
        self.fx.trusted_local()
        original = self.fx.edit(confirmed, "electrical-before-late", 1, required_mv=1500)
        after = {}
        finish = ContinuousVerification.finish

        def save_new_title_then_finish(service, job_id, result):
            self.assertEqual((result.verdict, result.execution), ("PASS", "COMPLETED"))
            after.update(self.fx.edit_title(original, "title-before-late-settlement",
                                           "结果返回前更新图签", required_mv=1500))
            return finish(service, job_id, result)

        args = SimpleNamespace(circuit_action="run", authorize_run=True, create_ledger=True,
                               db=self.fx.db, origin=self.fx.origin, pin=original["pin"],
                               local=self.fx.local, ledger=self.fx.ledger, artifacts=self.fx.artifacts)
        with patch.object(ContinuousVerification, "finish", save_new_title_then_finish):
            original_run = command(args)
        self.assertEqual((original_run["state"], original_run["verdict"], original_run["execution_state"]),
                         ("INCOMPLETE", "UNKNOWN", "reconciliation_required"), original_run)
        before = self.fx.snapshot()
        current = self.fx.circuit("run", after["pin"], "--authorize-run", code=1)
        self.assertEqual((current["state"], current["verdict"], current["reason"], current["prior_job_id"]),
                         ("INCOMPLETE", "UNKNOWN", "reconcile_historical_attempt", original_run["job_id"]),
                         current)
        self.assertEqual(self.fx.circuit("status", after["pin"])["budget"]["calls"], 1)
        self.assertEqual(self.fx.snapshot(), before)

    def register_plan_at_existing_revision(self, head, pair, *, rule_id=None, lower_mv=None):
        task = read_json(self.fx.task)
        key, text = pair
        plan = json.loads(text)
        generation = head["generation"] + 1
        plan.update(revision=head["revision"], generation=generation)
        (rule,) = [row for row in plan["rules"] if row["validator"] == VALIDATOR]
        if rule_id is not None:
            rule["rule_id"] = rule_id
        if lower_mv is not None:
            rule["interval"]["lower"] = lower_mv
        plan["catalog_sha256"] = cli_tests._digest([plan["rules"], []])
        raw = json.dumps(plan, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        source = key | {"revision": f"late-plan-{generation}",
                        "sha256": sha256(raw.encode("utf8")).hexdigest()}
        task["generation"] = generation
        task["sources"] = [row for row in task["sources"]
                           if row[0]["reference"] != "forgepcb.configuration-plan"] + [[source, raw]]
        original = self.fx.root / f"late-plan-task-{generation}.json"
        write_input(original, task)
        self.fx.config("replace-task", "--task", original, "--pin", head["pin"])
        self.fx.task = original
        rebound = self.fx.config("show")
        self.assertEqual((rebound["revision"], rebound["generation"], rebound["events"]),
                         (head["revision"], generation, head["events"]))
        self.assertNotEqual(rebound["pin"], head["pin"])
        self.assertEqual(rebound["verification_plan"]["status"], "PLANNED")
        return rebound

    def approve_before_plan_exists(self, confirmed):
        before = self.fx.root / "logical-before-independent-plan.json"
        write_input(before, self.fx.config("show", "--pin", confirmed["pin"], "--include-logical"))
        review = self.fx.root / "logical-before-plan"
        _, template = prepare_review(self.fx.task, before, review, operation="electrical-before-plan",
                                     resistance=1)
        task_path = review / "task.json"
        task = read_json(task_path)
        (pair,) = [row for row in task["sources"] if row[0]["reference"] == "forgepcb.configuration-plan"]
        task["sources"].remove(pair)
        write_input(task_path, task)
        self.fx.config("replace-task", "--task", task_path, "--pin", confirmed["pin"])
        parent = self.fx.config("show")
        approval = review / "approval.json"
        prepare_approval(template, parent["pin"], approval)
        self.fx.config("commit-logical", "--target", review / "target.json", "--approval", approval,
                       "--pin", parent["pin"])
        self.fx.task = task_path
        head = self.fx.config("show")
        self.assertEqual(head["verification_plan"]["reason"], "planning_source_missing")
        self.assertFalse(self.fx.ledger.exists())
        return head, pair

    def test_unplanned_commit_then_same_revision_plan_title_and_accepted_or_empty_marker(self):
        for empty in (False, True):
            with self.subTest(empty=empty), TemporaryDirectory() as root:
                self.fx = CircuitCliFixture(self, Path(root))
                confirmed = self.fx.configure(allow_title=True)
                head, pair = self.approve_before_plan_exists(confirmed)
                original = self.register_plan_at_existing_revision(head, pair)
                self.fx.trusted_local()
                old = self.fx.circuit("run", original["pin"], "--authorize-run", "--create-ledger")
                self.assertEqual((old["state"], old["verdict"]), ("ACCEPTED", "PASS"))
                title = self.fx.edit_title(original, "same-revision-late-plan-title",
                                           "后注册计划下的图签", required_mv=20)
                if empty:
                    (marker,) = self.fx.work.glob("forgepcb-circuit-*.attempt")
                    marker.write_bytes(b"")
                before = self.fx.snapshot()
                status = self.fx.circuit("status", title["pin"])
                run = self.fx.circuit("run", title["pin"], "--authorize-run", code=(0, 1))
                expected = "INCOMPLETE" if empty else "UNCHANGED_INPUT"
                current_calls = self.fx.circuit("status", title["pin"])["budget"]["calls"]
                self.assertEqual(current_calls, 1, (status["state"], run["state"], empty))
                for read in (status, run):
                    self.assertEqual((read["state"], read["verdict"], read.get("job_id"), read.get("prior_job_id")),
                                     (expected, "UNKNOWN", None, None if empty else old["job_id"]), read)
                self.assertEqual(status["budget"]["calls"], 1)
                self.assertEqual(self.fx.snapshot(), before)

    def test_current_missing_original_waits_then_same_scope_references_and_new_scope_runs(self):
        original, first = self.baseline()
        title = self.fx.edit_title(original, "title-before-runtime-gap", "检查现场图签", required_mv=1500)
        missing = self.fx.model_root / "c.original"
        payload = missing.read_bytes()
        missing.unlink()
        before = self.fx.snapshot()
        status = self.fx.circuit("status", title["pin"])
        (job,) = status["jobs"]
        self.assertEqual((status["state"], job["state"]), ("BLOCKED", "WAITING"))
        self.assertIn(["model/c", "runtime_missing"], job["runtime_gaps"])
        result = self.fx.circuit("run", title["pin"], "--authorize-run", code=1)
        self.assertEqual((result["state"], result["verdict"]), ("NO_CLAIM", "UNKNOWN"))
        self.assertEqual(self.fx.snapshot(), before)

        missing.write_bytes(payload)
        before = self.fx.snapshot()
        no_repeat = self.fx.circuit("run", title["pin"], "--authorize-run", code=1)
        self.assertEqual((no_repeat["state"], no_repeat["verdict"], no_repeat["prior_job_id"]),
                         ("UNCHANGED_INPUT", "UNKNOWN", first))
        self.assertEqual(self.fx.snapshot(), before)

        (plan,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        rule_id = "independent-scope-change"
        latest = self.register_plan_at_existing_revision(title, plan, rule_id=rule_id)
        scope = "rules:" + cli_tests._digest([rule_id, "logical", "run", CASE, "case"])
        self.assertEqual(latest["verification_plan"]["auto_candidates"][0]["scope"], scope)
        self.assertNotEqual(scope, title["verification_plan"]["auto_candidates"][0]["scope"])
        local = read_json(self.fx.local)
        local["capability"]["scope"] = scope
        write_input(self.fx.local, local)
        result = self.fx.circuit("run", latest["pin"], "--authorize-run")
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"))
        self.assertNotEqual(result["job_id"], first)
        self.assertEqual(self.fx.circuit("status", latest["pin"])["budget"]["calls"], 2)

    def title_commit_without_plan(self, prior):
        def commit_without_plan(head, operation, export, review, template, **_):
            task = review / "task.json"
            authored = read_json(task)
            authored["sources"] = [row for row in authored["sources"]
                                   if row[0]["reference"] != "forgepcb.configuration-plan"]
            write_input(task, authored)
            self.fx.config("replace-task", "--task", task, "--pin", head["pin"])
            parent = self.fx.config("show")
            approval = review / "approval.json"
            prepare_approval(template, parent["pin"], approval)
            self.fx.config("commit-logical", "--target", review / "target.json", "--approval", approval,
                           "--pin", parent["pin"])
            self.fx.task = task
            return self.fx.config("show")

        with patch.object(self.fx, "_replace_and_commit", side_effect=commit_without_plan):
            result = self.fx.edit_title(prior, "intermediate-title-without-plan",
                                        "图签 B：无规划源", required_mv=1500)
        self.assertEqual(result["events"][-1]["changed_ids"], ["title"])
        self.assertEqual(result["verification_plan"]["reason"], "planning_source_missing")
        return result

    def reauthor_title_with_plan_template(self, prior, pair, operation):
        # This is external authoring input only. The actual intermediate task
        # in the trusted workspace is not amended or registered retroactively.
        doc = read_json(self.fx.task)
        doc["sources"] = [row for row in doc["sources"]
                          if row[0]["reference"] != "forgepcb.configuration-plan"] + [pair]
        template = self.fx.root / f"{operation}-authoring-template.json"
        write_input(template, doc)
        self.fx.task = template
        return self.fx.edit_title(prior, operation, "图签 C：恢复范围", required_mv=1500)

    def test_transparent_unplanned_title_group_does_not_hide_accepted_ancestor(self):
        baseline, prior_job = self.baseline()
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        mid = self.title_commit_without_plan(baseline)
        final = self.reauthor_title_with_plan_template(mid, pair, "title-restore-previous-plan")
        self.assertEqual(final["verification_plan"]["auto_candidates"],
                         baseline["verification_plan"]["auto_candidates"])
        before = self.fx.snapshot()
        result = self.fx.circuit("run", final["pin"], "--authorize-run", code=(0, 1))
        after = self.fx.circuit("status", final["pin"])
        self.assertEqual(after["budget"]["calls"], 1, (result["state"], result["verdict"]))
        self.assertEqual((result["state"], result["verdict"], result.get("prior_job_id")),
                         ("UNCHANGED_INPUT", "UNKNOWN", prior_job))
        old = self.fx.circuit("evidence", final["pin"], "--job-id", prior_job, code=1)
        self.assertEqual((old["state"], old["verdict"]), ("STALE", "UNKNOWN"))
        self.assertEqual(self.fx.snapshot(), before)

    def test_verified_intermediate_scope_change_is_not_transparent(self):
        baseline, prior_job = self.baseline()
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        changed_title = self.fx.edit_title(baseline, "intermediate-title-scope-change",
                                           "图签 B：新范围", required_mv=1500)
        mid = self.register_plan_at_existing_revision(changed_title, pair, rule_id="intermediate-new-scope")
        self.assertNotEqual(mid["verification_plan"]["auto_candidates"][0]["scope"],
                            baseline["verification_plan"]["auto_candidates"][0]["scope"])
        final = self.reauthor_title_with_plan_template(mid, pair, "title-restore-scope-after-real-change")
        self.assertEqual(final["verification_plan"]["auto_candidates"],
                         baseline["verification_plan"]["auto_candidates"])
        result = self.fx.circuit("run", final["pin"], "--authorize-run")
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"), result)
        self.assertNotEqual(result["job_id"], prior_job)
        self.assertEqual(self.fx.circuit("status", final["pin"])["budget"]["calls"], 2)

    def accepted_intermediate_title(self):
        confirmed = self.fx.configure(allow_title=True)
        self.fx.trusted_local()
        seed = self.fx.edit(confirmed, "unrun-before-intermediate-title", 1, required_mv=1500)
        intermediate = self.fx.edit_title(seed, "intermediate-title-first-run",
                                          "图签 B：已执行", required_mv=1500)
        run = self.fx.circuit("run", intermediate["pin"], "--authorize-run", "--create-ledger")
        self.assertEqual((run["state"], run["verdict"]), ("ACCEPTED", "PASS"))
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        return intermediate, pair, run["job_id"]

    def test_existing_marker_cannot_bridge_later_same_revision_scope_transition(self):
        for empty in (False, True):
            with self.subTest(empty=empty), TemporaryDirectory() as root:
                self.fx = CircuitCliFixture(self, Path(root))
                intermediate, pair, old_job = self.accepted_intermediate_title()
                changed = self.register_plan_at_existing_revision(intermediate, pair,
                                                                  rule_id="later-scope")
                final = self.reauthor_title_with_plan_template(changed, pair, "restored-scope-title")
                self.assertEqual(final["verification_plan"]["auto_candidates"],
                                 intermediate["verification_plan"]["auto_candidates"])
                if empty:
                    (marker,) = self.fx.work.glob("forgepcb-circuit-*.attempt")
                    marker.write_bytes(b"")
                before = self.fx.snapshot()
                actual = self.fx.circuit("run", final["pin"], "--authorize-run", code=(0, 1))
                count = self.fx.circuit("status", final["pin"])["budget"]["calls"]
                if empty:
                    self.assertEqual((actual["state"], actual["verdict"], count),
                                     ("INCOMPLETE", "UNKNOWN", 1), actual)
                    self.assertEqual(self.fx.snapshot(), before)
                else:
                    self.assertEqual((actual["state"], actual["verdict"], count),
                                     ("ACCEPTED", "PASS", 2), actual)
                    self.assertNotEqual(actual["job_id"], old_job)

    def test_same_scope_input_round_trip_does_not_reuse_pre_transition_marker(self):
        intermediate, pair, old_job = self.accepted_intermediate_title()
        changed = self.register_plan_at_existing_revision(intermediate, pair, lower_mv=1400)
        (before,), (after,) = (intermediate["verification_plan"]["auto_candidates"],
                               changed["verification_plan"]["auto_candidates"])
        self.assertEqual(before["scope"], after["scope"])
        self.assertNotEqual(before["input_hash"], after["input_hash"])
        restored = self.register_plan_at_existing_revision(changed, pair)
        self.assertEqual(restored["verification_plan"]["auto_candidates"],
                         intermediate["verification_plan"]["auto_candidates"])
        final = self.reauthor_title_with_plan_template(restored, pair, "title-after-rule-input-round-trip")
        result = self.fx.circuit("run", final["pin"], "--authorize-run", code=(0, 1))
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"), result)
        self.assertNotEqual(result["job_id"], old_job)
        self.assertEqual(self.fx.circuit("status", final["pin"])["budget"]["calls"], 2)

    def test_no_intermediate_marker_does_not_bridge_verified_same_scope_input_round_trip(self):
        baseline, old_job = self.baseline()
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        mid = self.fx.edit_title(baseline, "unrun-intermediate-title", "图签 B 不运行", required_mv=1500)
        changed = self.register_plan_at_existing_revision(mid, pair, lower_mv=1400)
        self.assertNotEqual(changed["verification_plan"]["auto_candidates"],
                            mid["verification_plan"]["auto_candidates"])
        restored = self.register_plan_at_existing_revision(changed, pair)
        final = self.reauthor_title_with_plan_template(restored, pair, "title-after-unrun-round-trip")
        self.assertEqual(final["verification_plan"]["auto_candidates"],
                         baseline["verification_plan"]["auto_candidates"])
        self.assertEqual(len(list(self.fx.work.glob("forgepcb-circuit-*.attempt"))), 1)
        result = self.fx.circuit("run", final["pin"], "--authorize-run", code=(0, 1))
        self.assertEqual(self.fx.circuit("status", final["pin"])["budget"]["calls"], 2,
                         (result["state"], result["verdict"]))
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"))
        self.assertNotEqual(result["job_id"], old_job)

    def test_actual_acceptance_after_verified_transition_remains_reference_only(self):
        confirmed = self.fx.configure(allow_title=True)
        self.fx.trusted_local()
        seed = self.fx.edit(confirmed, "unrun-before-title-transition", 1, required_mv=1500)
        mid = self.fx.edit_title(seed, "intermediate-title-before-acceptance",
                                 "图签 B 在切换后运行", required_mv=1500)
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        changed = self.register_plan_at_existing_revision(mid, pair, lower_mv=1400)
        restored = self.register_plan_at_existing_revision(changed, pair)
        new = self.fx.circuit("run", restored["pin"], "--authorize-run", "--create-ledger")
        self.assertEqual((new["state"], new["verdict"]), ("ACCEPTED", "PASS"))
        final = self.reauthor_title_with_plan_template(restored, pair, "title-after-accepted-round-trip")
        before = self.fx.snapshot()
        result = self.fx.circuit("run", final["pin"], "--authorize-run", code=1)
        self.assertEqual((result["state"], result["verdict"], result["prior_job_id"]),
                         ("UNCHANGED_INPUT", "UNKNOWN", new["job_id"]))
        self.assertEqual(self.fx.circuit("status", final["pin"])["budget"]["calls"], 1)
        self.assertEqual(self.fx.snapshot(), before)

    def test_verified_plan_round_trip_in_live_title_revision_cuts_older_acceptance(self):
        original, first = self.baseline()
        live = self.fx.edit_title(original, "live-revision-unchanged-title",
                                  "图签 B 当前版规则回摆", required_mv=1500)
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        changed = self.register_plan_at_existing_revision(live, pair, lower_mv=1400)
        (prior,), (other,) = (live["verification_plan"]["auto_candidates"],
                             changed["verification_plan"]["auto_candidates"])
        self.assertEqual(prior["scope"], other["scope"])
        self.assertNotEqual(prior["input_hash"], other["input_hash"])
        restored = self.register_plan_at_existing_revision(changed, pair)
        self.assertEqual(restored["revision"], live["revision"])
        self.assertEqual(restored["verification_plan"]["auto_candidates"],
                         original["verification_plan"]["auto_candidates"])
        self.assertEqual(len(list(self.fx.work.glob("forgepcb-circuit-*.attempt"))), 1)
        fresh = self.fx.circuit("run", restored["pin"], "--authorize-run", code=(0, 1))
        self.assertEqual(self.fx.circuit("status", restored["pin"])["budget"]["calls"], 2,
                         (fresh["state"], fresh["verdict"]))
        self.assertEqual((fresh["state"], fresh["verdict"]), ("ACCEPTED", "PASS"))
        self.assertNotEqual(fresh["job_id"], first)

        # Existing same-revision marker is the unchanged S01 action boundary.
        changed_again = self.register_plan_at_existing_revision(restored, pair, lower_mv=1400)
        restored_again = self.register_plan_at_existing_revision(changed_again, pair)
        self.assertEqual(restored_again["revision"], restored["revision"])
        before = self.fx.snapshot()
        replay = self.fx.circuit("run", restored_again["pin"], "--authorize-run", code=1)
        self.assertEqual((replay["state"], replay["verdict"], replay["job_id"]),
                         ("ALREADY_ATTEMPTED", "UNKNOWN", fresh["job_id"]))
        self.assertEqual(self.fx.circuit("status", restored_again["pin"])["budget"]["calls"], 2)
        self.assertEqual(self.fx.snapshot(), before)

    def interrupted_electrical_attempt(self, phase):
        class SimulatedProcessStop(BaseException):
            pass

        confirmed = self.fx.configure(allow_title=True)
        self.fx.trusted_local()
        original = self.fx.edit(confirmed, f"electrical-before-{phase}", 1, required_mv=1500)
        args = SimpleNamespace(circuit_action="run", authorize_run=True, create_ledger=True,
                               db=self.fx.db, origin=self.fx.origin, pin=original["pin"],
                               local=self.fx.local, ledger=self.fx.ledger, artifacts=self.fx.artifacts)
        if phase == "no_row":
            # Real command and durable attempt marker; stop before entering claim.
            with patch.object(CircuitExecution, "run_one", side_effect=SimulatedProcessStop):
                with self.assertRaises(SimulatedProcessStop):
                    command(args)
        elif phase == "reserved":
            def stop_before_settle(service, jid, receipt):
                self.assertEqual((receipt.execution, receipt.verdict), ("COMPLETED", "PASS"))
                self.assertTrue(receipt.evidence)  # Real ngspice had produced the recorded waveform.
                raise SimulatedProcessStop

            with patch.object(ContinuousVerification, "finish", stop_before_settle):
                with self.assertRaises(SimulatedProcessStop):
                    command(args)
        else:
            old = self.fx.circuit("run", original["pin"], "--authorize-run", "--create-ledger")
            self.assertEqual((old["state"], old["verdict"]), ("ACCEPTED", "PASS"))
            (settlement,) = self.fx.artifacts.glob("*.settlement.json")
            settlement.unlink()  # Synthetic loss of only the signed-for settlement artifact.
        ledger = Ledger(self.fx.ledger, load_local(self.fx.local).budget)
        marker, = self.fx.work.glob("forgepcb-circuit-*.attempt")
        if phase != "missing_settlement":
            self.assertEqual(marker.read_bytes(), b"")
        states = [row["state"] for row in ledger.audit()["rows"]]
        self.assertEqual(states, [] if phase == "no_row" else
                         ["RESERVED" if phase == "reserved" else "RETURNED"])
        return original, ledger

    def test_unresolved_attempt_is_not_crossed_by_verified_same_input_round_trip(self):
        for phase in ("no_row", "reserved", "missing_settlement"):
            with self.subTest(phase=phase), TemporaryDirectory() as root:
                self.fx = CircuitCliFixture(self, Path(root))
                original, ledger = self.interrupted_electrical_attempt(phase)
                title = self.fx.edit_title(original, f"title-after-{phase}", "图签后真实规则切换",
                                           required_mv=1500)
                (pair,) = [row for row in read_json(self.fx.task)["sources"]
                           if row[0]["reference"] == "forgepcb.configuration-plan"]
                changed = self.register_plan_at_existing_revision(title, pair, lower_mv=1400)
                restored = self.register_plan_at_existing_revision(changed, pair)
                self.assertEqual(restored["verification_plan"]["auto_candidates"],
                                 original["verification_plan"]["auto_candidates"])
                before, rows = self.fx.snapshot(), ledger.audit()["rows"]
                attempt = self.fx.circuit("run", restored["pin"], "--authorize-run", code=(0, 1))
                self.assertEqual(len(ledger.audit()["rows"]), len(rows),
                                 (phase, attempt["state"], attempt["verdict"]))
                self.assertEqual((attempt["state"], attempt["verdict"], attempt["reason"]),
                                 ("INCOMPLETE", "UNKNOWN", "reconcile_historical_attempt"))
                self.assertEqual(ledger.audit()["rows"], rows)
                self.assertEqual(self.fx.snapshot(), before)

    def test_genuinely_different_rule_input_runs_while_older_reservation_remains_held(self):
        original, ledger = self.interrupted_electrical_attempt("reserved")
        title = self.fx.edit_title(original, "title-new-rule-input", "图签与真实不同阈值",
                                   required_mv=1500)
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        changed = self.register_plan_at_existing_revision(title, pair, lower_mv=1400)
        (prior,), (new,) = (original["verification_plan"]["auto_candidates"],
                            changed["verification_plan"]["auto_candidates"])
        self.assertEqual(prior["scope"], new["scope"])
        self.assertNotEqual(prior["input_hash"], new["input_hash"])
        (held,) = ledger.audit()["rows"]
        result = self.fx.circuit("run", changed["pin"], "--authorize-run")
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"))
        older, newer = ledger.audit()["rows"]
        self.assertEqual(older, held)
        self.assertEqual((older["state"], newer["state"]), ("RESERVED", "RETURNED"))
        self.assertNotEqual(older["input_hash"], newer["input_hash"])

    def test_authentic_other_scope_job_cannot_satisfy_title_reuse_for_this_scope(self):
        baseline, original_job = self.baseline()
        first_candidate, = baseline["verification_plan"]["auto_candidates"]
        (pair,) = [row for row in read_json(self.fx.task)["sources"]
                   if row[0]["reference"] == "forgepcb.configuration-plan"]
        scope_rule = "independent-authentic-other-scope"
        other_head = self.register_plan_at_existing_revision(baseline, pair, rule_id=scope_rule)
        other_scope = "rules:" + cli_tests._digest([scope_rule, "logical", "run", CASE, "case"])
        local = read_json(self.fx.local)
        local["capability"]["scope"] = other_scope
        write_input(self.fx.local, local)
        other = self.fx.circuit("run", other_head["pin"], "--authorize-run")
        self.assertEqual((other["state"], other["verdict"]), ("ACCEPTED", "PASS"))
        self.assertNotEqual(other["job_id"], original_job)
        self.assertEqual(other["evidence"]["queue"]["scope"], other_scope)

        # Material from the wrong scope remains authentic in its own right.
        # Substitute only the synthetic in-directory locator; do not rewrite
        # the other job, its real ledger row, or its native waveform.
        (marker,) = [p for p in self.fx.work.glob("forgepcb-circuit-*.attempt")
                     if p.read_text(encoding="ascii").strip() == original_job]
        self.assertEqual(marker.read_bytes(), original_job.encode("ascii") + b"\n")
        marker.write_bytes((other["job_id"] + "\n").encode("ascii"))
        self.assertEqual(marker.read_bytes(), other["job_id"].encode("ascii") + b"\n")
        local["capability"]["scope"] = first_candidate["scope"]
        write_input(self.fx.local, local)
        title = self.reauthor_title_with_plan_template(other_head, pair, "title-wrong-scope-locator")
        self.assertEqual(title["verification_plan"]["auto_candidates"], [first_candidate])
        before = self.fx.snapshot()
        result = self.fx.circuit("run", title["pin"], "--authorize-run", code=1)
        self.assertEqual((result["state"], result["verdict"], result["prior_job_id"]),
                         ("INCOMPLETE", "UNKNOWN", other["job_id"]), result)
        prior = self.fx.circuit("evidence", title["pin"], "--job-id", other["job_id"], code=1)
        self.assertEqual((prior["state"], prior["verdict"], prior["evidence"]["queue"]["scope"]),
                         ("STALE", "UNKNOWN", other_scope))
        self.assertEqual(self.fx.circuit("status", title["pin"])["budget"]["calls"], 2)
        self.assertEqual(self.fx.snapshot(), before)
