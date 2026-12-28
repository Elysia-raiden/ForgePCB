"""A02 manual timing proof through the actual read-only Workspace boundary."""

from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, power_timing as timing, rule_inputs, rules, timing_obligation as manual
from forgepcb.configuration_workflow import evaluate as preview_configuration
from forgepcb.context_ledger import Ledger
from forgepcb.event_inputs import LogicalDesign
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, decode, input_digest, review_text
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue

from test_configuration_cli import prepare_fixture


ORIGINALS = Path(__file__).parent / "fixtures" / "a02_manual_timing_originals.json"
ORIGINALS_SHA256 = "1278b1cfb4346ef2dc9d06e69068371760710488c8acdaf0dc283bee7d60d58e"
CHECK = "power.timing"
ANCHOR_REF = "forgepcb.timing-review-anchor"
WHITELIST = ("circuit/test", "drawing", "part/test/load")


def _canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(data):
    return sha256(_canonical(data).encode("utf-8")).hexdigest()


def _original(reference, revision, text):
    return Source(reference, str(revision), sha256(text.encode("utf-8")).hexdigest()), text


def _declared_delay(declared):
    return timing.Delay(declared["rule_id"], declared["mode"],
                        timing.Event("rail", "rail_stable", *declared["rail_band_mv"], declared["hold_us"]),
                        timing.Event("reset_n", "rise"), declared["minimum_us"], None, (("reset_n", False),))


def _requirement_text(declared):
    return _canonical(dict(requirement_original=asdict(_declared_delay(declared)),
                           prose=declared["requirement_original"]))


def _declared_cases(declared):
    return tuple(timing.Case(declared["mode"], key, tuple(sorted(conditions.items())))
                 for key, conditions in sorted(declared["cases"].items()))


def _registered_traces(declared, profile):
    # Use the frozen capture, not the review packet or a result.
    observed = declared["profiles"][profile]
    out = []
    for case in _declared_cases(declared):
        if case.id not in observed:
            continue
        rail, reset = observed[case.id]
        trace = timing.Trace(case, (("rail", 0), ("reset_n", False)),
                             ((rail, "rail", 1800), (reset, "reset_n", True)), 4000)
        material = _original("a02:trace:" + case.id, profile,
                             _canonical(dict(trace=asdict(trace))))
        out.append((trace, material))
    return tuple(out)


def _registered_capture_sources(declared, profile):
    return tuple(material for _, material in _registered_traces(declared, profile))


def _prepare_evidence(declared, logical, activation, profile, requirement, *, withdrawn=False):
    # Always enumerate the independently frozen checklist, not the trace set.
    mode = declared["mode"]
    cases = _declared_cases(declared)
    delay = _declared_delay(declared)
    req = timing.Review(logical.revision, activation.scope, _sha(asdict(delay)), "requirement",
                        "synthetic-policy-reader", requirement, "requirement_original",
                        ("fixture-contract-origin",), True)
    traces, reviews = [], {}
    for trace, (material, _) in _registered_traces(declared, profile):
        case = trace.case
        reviews[case.key] = timing.Review(logical.revision, activation.scope, _sha(asdict(trace)),
                                          "circuit", "synthetic-trace-observer", material, "/trace",
                                          ("fixture-observation-origin",), True,
                                          withdrawn=withdrawn and case.id == "nominal")
        traces.append(trace)
    originals_sha = _sha(["forgepcb.timing-obligation-originals/1", logical.project_id, logical.revision,
                          asdict(activation), _sha(asdict(delay)), list(map(asdict, cases)),
                          [(trace.case.key, _sha(asdict(trace))) for trace in traces], True, asdict(req),
                          [(key, asdict(reviews[key])) for key in sorted(reviews)]])
    return dict(delay=delay, cases=cases, traces=tuple(traces), requirement_review=req,
                circuit_reviews=reviews, complete=True), originals_sha


class TimingObligationWorkspaceTests(TestCase):
    def _build(self, *, profile="500", withdrawn=False, register=True, variant=None):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        fixture_bytes = ORIGINALS.read_bytes()
        self.assertEqual(sha256(fixture_bytes).hexdigest(), ORIGINALS_SHA256)
        declared = json.loads(fixture_bytes)
        inputs = root / "authored-config"
        baseline_policy, library = prepare_fixture(inputs)
        bundle = json.loads((inputs / "bundle.json").read_text())
        task = decode(TaskPackage, bundle["task"])
        before = decode(LogicalDesign, bundle["logical"])
        self.assertEqual(before.project_id, declared["project_id"])
        policy = json.loads(dict(task.sources)[baseline_policy])
        execution = "AUTO" if variant == "auto" else "MANUAL"
        policy["checks"] = {CHECK: dict(required=True, default=execution)}
        policy_source, policy_text = _original(baseline_policy.reference, "a02-manual-1", _canonical(policy))
        task = replace(task, sources=tuple(pair for pair in task.sources if pair[0] != baseline_policy)
                       + ((policy_source, policy_text),))
        draft = json.loads((inputs / "ready.json").read_text())
        draft["checks"] = {CHECK: execution}
        db_file = root / "workspace.sqlite"
        with closing(sqlite3.connect(db_file)) as writer:
            store = Workspace.create(writer, task, logical=before)
            state = store.recover()
            preview = preview_configuration(state["task"], state["inputs"]["logical"], draft)
            self.assertEqual(preview["status"], "READY", preview)
            confirmation = store.confirm_configuration(draft, pin=state["pin"], operation_id="a02-config",
                                                       actor="synthetic-operator",
                                                       preview_digest=preview["preview_digest"])
            self.assertEqual(confirmation["state"], "COMMITTED", confirmation)
            confirmed = store.recover()
            old = confirmed["inputs"]["logical"]
            task_generation = confirmed["task"].generation + 1
            target_generation = task_generation + 1
            revision = "a02-reviewed-logical"
            (circuit,) = old.circuits
            changed = replace(circuit, parts=tuple(replace(part, value=63) if part.id == "load" else part
                                                   for part in circuit.parts))
            target = replace(old, revision=revision, circuits=(changed,),
                             stackup=replace(old.stackup, scope=replace(old.stackup.scope, revision=revision)))
            requirement, requirement_text = _original("a02:original-threshold", "handwritten-1",
                                                         _requirement_text(declared))
            requirement_ref = (f"requirement:{requirement.reference}@{requirement.revision}:"
                               f"requirement_original:{requirement.sha256}")
            catalog = (rules.Rule(declared["rule_id"], "1", requirement_ref,
                                  rules.Selector(objects=(declared["object_id"],)), (declared["mode"],),
                                  "logical", "jitter" if variant == "other_metric" else "edge_delay", "us",
                                  rules.Interval(declared["minimum_us"], None), CHECK, "r09t:edge-delay/1"),)
            # The independently authored full target and catalog determine the
            # prospective activation. No timing response is consulted.
            compiled = rules.precheck(rule_inputs.project(target, rules=catalog), catalog)
            (row,) = compiled["activations"]
            activation = check_plan.activation_key(compiled, row, generation=target_generation)
            evidence, originals_sha = _prepare_evidence(declared, target, activation, profile,
                                                         requirement, withdrawn=withdrawn)
            plan = dict(format="forgepcb.configuration-plan/1", project_id=target.project_id,
                        domain="logical", mode=declared["mode"], generation=target_generation,
                        policy=asdict(policy_source), catalog_sha256=compiled["catalog_hash"],
                        rules=list(map(asdict, catalog)), revision=revision,
                        confirmation_event=confirmation["event"]["event_id"],
                        configuration_sha256=_sha(confirmation["configuration"]),
                        library=asdict(library), locks={"console": "USART2"},
                        execution={CHECK: dict(owner="synthetic-manual", priority=1,
                                              budget_micros=9, estimate_micros=2)},
                        budget=dict(max_calls=1, max_cost_micros=9))
            plan_source, plan_text = _original("forgepcb.configuration-plan", task_generation, _canonical(plan))
            anchor_doc = dict(format="forgepcb.timing-review-anchor/1", project_id=target.project_id,
                              revision=revision, domain="logical", target=asdict(activation),
                              plan_source=asdict(plan_source), originals_sha256=originals_sha, work_limit=100)
            if variant == "native":
                anchor_doc["domain"] = "native"
            elif variant == "foreign_project":
                anchor_doc["project_id"] = "foreign-synthetic"
            elif variant == "different_snapshot":
                anchor_doc["target"]["snapshot_hash"] = "1" * 64
            elif variant == "previous_generation":
                anchor_doc["target"]["generation"] -= 1
            elif variant == "different_plan_source":
                anchor_doc["plan_source"]["sha256"] = "2" * 64
            anchor_source, anchor_text = _original(ANCHOR_REF, task_generation, _canonical(anchor_doc))
            added = ((plan_source, plan_text), (requirement, requirement_text)) + _registered_capture_sources(
                declared, profile)
            if register:
                added += ((anchor_source, anchor_text),)
            pending = replace(confirmed["task"], generation=task_generation,
                              rules=tuple(("logical", obj) for obj in WHITELIST),
                              sources=confirmed["task"].sources + added)
            operation, requirement_id, rationale = "a02-reviewed-electrical", "configuration", "synthetic approved edit"
            decision = review_text(pending, old, target, operation_id=operation, requirement_id=requirement_id,
                                   rationale=rationale, whitelist=WHITELIST)
            review_source, review_original = _original("a02:commit-review", 1, decision)
            pending = replace(pending, sources=pending.sources + ((review_source, review_original),))
            self.assertEqual(store.replace_task(pending, expected=confirmed["pin"]), {"state": "REBOUND"})
            rebound_pin = store.recover()["pin"]
            approval = Approval(rebound_pin, input_digest(target), operation, requirement_id,
                                rationale, review_source, WHITELIST)
            committed = store.commit_logical(target, approval)
            self.assertEqual(committed["state"], "COMMITTED", committed)
            verified = store.recover()
            self.assertEqual((verified["task"].generation, verified["inputs"]["logical"]),
                             (target_generation, target))
            return root, db_file, store.origin, verified["pin"], anchor_source, catalog, evidence

    def _read(self, scenario, *, repeat=1, **overrides):
        root, db_file, origin, pin, source, catalog, evidence = scenario
        before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        output = []
        for _ in range(repeat):
            uri = db_file.as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                workspace = Workspace(db, origin)
                output.append(manual.evaluate(
                    workspace, **(dict(expected_pin=pin, anchor_source=source) | evidence | overrides)))
        self.assertEqual({p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}, before)
        self.assertTrue(all(value == output[0] for value in output))
        return output[0]

    def _gate(self, scenario, result):
        _, db_file, origin, pin, _, catalog, _ = scenario
        with closing(sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)) as db:
            state = Workspace(db, origin).recover(expected=pin)
            receipt = result["receipt"]
            return rule_inputs.stage_full(state["inputs"]["logical"], catalog,
                                          receipts=(receipt,) if receipt is not None else ())

    def test_500_registered_before_approval_passes_while_repeated_reads_do_not_dispatch(self):
        scenario = self._build()
        with (patch.object(VerificationQueue, "request", side_effect=AssertionError("read scheduled a job")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("read claimed a job")),
              patch.object(Ledger, "_reserve", side_effect=AssertionError("read held a budget"))):
            result = self._read(scenario, repeat=3)
        self.assertEqual((result["status"], self._gate(scenario, result)["gate"]), ("PASS", "READY"))
        self.assertEqual({(row["case"], row["delay_us"], row["margin_us"])
                          for row in result["formal"]["comparisons"]}, {("nominal", 500, 0), ("corner", 500, 0)})
        self.assertEqual(result["receipt"].rechecked, ())
        self.assertEqual(result["formal"]["hardware"], "UNKNOWN")

    def test_reachable_300_keeps_native_witness_and_bound_object(self):
        scenario = self._build(profile="300")
        result = self._read(scenario)
        gate = self._gate(scenario, result)
        self.assertEqual((result["status"], gate["gate"], gate["gaps"][0]["reason"]),
                         ("FAIL", "BLOCKED", "receipt_fail"))
        (finding,) = result["receipt"].findings
        nominal = next(row for row in result["formal"]["comparisons"] if row["case"] == "nominal")
        self.assertEqual((finding.objects, finding.margin, nominal["delay_us"], nominal["witness"]["case"]["id"]),
                         (("channel/link", "rail", "reset_n"), -200, 300, "nominal"))

    def test_independent_revocation_and_missing_observation_stay_blocked(self):
        for options, gap in (({"withdrawn": True}, ("run", "nominal", "a02-stable-rail-to-reset", "incomplete_review")),
                             ({"profile": "missing"}, ("run", "corner", None, "missing_trace"))):
            with self.subTest(options=options):
                scenario = self._build(**options)
                result = self._read(scenario)
                gate = self._gate(scenario, result)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertIn(gap, result["formal"]["coverage"])
                self.assertEqual((gate["gate"], gate["gaps"][0]["reason"]),
                                 ("BLOCKED", "receipt_coverage_incomplete"))

    def test_withdrawing_after_registration_does_not_let_input_mint_replacement_anchor(self):
        scenario = self._build()
        evidence = scenario[-1]
        revoked = {key: replace(review, withdrawn=True)
                   for key, review in evidence["circuit_reviews"].items()}
        for altered in (dict(circuit_reviews=revoked), dict(traces=evidence["traces"][1:])):
            result = self._read(scenario, **altered)
            self.assertEqual((result["status"], result["reason"], result["receipt"]),
                             ("UNKNOWN", "review_originals_mismatch", None))
        replacement = Source(ANCHOR_REF, "unregistered", "b" * 64)
        blocked = self._read(scenario, anchor_source=replacement)
        self.assertEqual((blocked["receipt"], blocked["reason"]), (None, "timing_anchor_not_uniquely_registered"))

    def test_does_not_treat_unregistered_original_or_wrong_workspace_boundary_as_a_receipt(self):
        scenario = self._build(register=False)
        result = self._read(scenario)
        self.assertEqual((result["status"], result["reason"], result["receipt"]),
                         ("UNKNOWN", "timing_anchor_not_uniquely_registered", None))
        wrong_tail = self._read(self._build(), expected_pin="e" * 64)
        self.assertEqual((wrong_tail["receipt"], wrong_tail["reason"]), (None, "timing_workspace_binding_unverified"))

    def test_current_task_withdrawal_cannot_fall_back_to_a_historical_anchor(self):
        original = self._build()
        root, db_file, origin, pin, source, catalog, evidence = original
        self.assertEqual(self._read(original)["status"], "PASS")
        with closing(sqlite3.connect(db_file)) as db:
            workspace = Workspace(db, origin)
            current = workspace.recover(expected=pin)
            task = current["task"]
            withdrawn = replace(task, generation=task.generation + 1,
                                sources=tuple(pair for pair in task.sources if pair[0] != source))
            self.assertEqual(workspace.replace_task(withdrawn, expected=pin), {"state": "REBOUND"})
            head = workspace.recover()
            self.assertEqual((head["inputs"], head["events"]), (current["inputs"], current["events"]))
            self.assertNotEqual(head["pin"], pin)
        attempted = self._read((root, db_file, origin, head["pin"], source, catalog, evidence), repeat=2)
        self.assertEqual((attempted["status"], attempted["reason"], attempted["receipt"]),
                         ("UNKNOWN", "timing_anchor_not_uniquely_registered", None))

    def test_foreign_domain_project_snapshot_generation_plan_and_alternate_metric_are_rejected(self):
        for variant, expected in (
                ("native", "timing_anchor_scope_mismatch"),
                ("foreign_project", "timing_anchor_scope_mismatch"),
                ("different_snapshot", "timing_anchor_scope_mismatch"),
                ("previous_generation", "timing_anchor_scope_mismatch"),
                ("different_plan_source", "timing_anchor_plan_mismatch"),
                ("other_metric", "unsupported_timing_metric_or_checker"),
                ("auto", "current_hard_manual_timing_required")):
            with self.subTest(variant=variant):
                result = self._read(self._build(variant=variant))
                self.assertEqual((result["status"], result["reason"], result["receipt"]),
                                 ("UNKNOWN", expected, None))
