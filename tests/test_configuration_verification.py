"""SI1 read-only policy consumption through the on-disk, confirmed project."""
from argparse import Namespace
from copy import deepcopy
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import context_ledger, rules, verification_queue
from forgepcb.configuration_cli import command
from forgepcb.project import digest
from forgepcb.source_checks import Source

from test_configuration_cli import ROOT, prepare_fixture


class PersistedVerificationPlanTests(TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.area = self.root / "workspace"
        self.area.mkdir()
        self.db, self.origin = self.area / "p.sqlite", self.area / "origin"
        self.inputs = self.root / "originals"
        self.policy, _ = prepare_fixture(self.inputs)
        self.bundle = self.inputs / "bundle.json"
        self.draft = self.inputs / "ready.json"

    def invoke(self, action, *extra):
        child = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, extra)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(child.returncode, 0, (child.stdout, child.stderr))
        return json.loads(child.stdout)

    def files(self):
        return {file.name: (file.read_bytes(), file.stat().st_mtime_ns) for file in self.area.iterdir()}

    def original(self, **fields):
        catalog = [asdict(rules.Rule(
            name, "synthetic:1", "synthetic:SI1-channel-spec", rules.Selector(objects=("channel/link",)),
            ("run",), "logical", "width", "nm", rules.Interval(170, None),
            check, "validator:1", required_inputs=("stackup",), hard=hard))
            for name, check, hard in (("channel-advisory", "spice", False), ("channel-safety", "timing", True))]
        return dict(format="forgepcb.configuration-plan/1", project_id="demo", domain="logical",
                    mode="run", generation=2, policy=asdict(self.policy),
                    catalog_sha256=digest([catalog, []]), rules=catalog,
                    execution={check: dict(owner="synthetic-planning-only", priority=1,
                                           budget_micros=11, estimate_micros=7)
                               for check in ("spice", "timing")},
                    budget=dict(max_calls=1, max_cost_micros=9)) | fields

    def register(self, doc):
        bundle = json.loads(self.bundle.read_text(encoding="utf-8"))
        raw = json.dumps(doc)
        anchor = Source("forgepcb.configuration-plan", "registered-" + str(len(bundle["task"]["sources"])),
                        sha256(raw.encode("utf-8")).hexdigest())
        bundle["task"]["sources"].append([asdict(anchor), raw])
        self.bundle.write_text(json.dumps(bundle), encoding="utf-8")
        return asdict(anchor)

    def initialize(self):
        initial = self.invoke("init", "--bundle", self.bundle)
        self.assertIsNone(initial["verification_plan"]["auto_candidates"])
        return initial["pin"]

    def confirm(self, pin, name, *, execution="DISABLED"):
        draft = json.loads(self.draft.read_text(encoding="utf-8"))
        draft["checks"]["spice"] = execution
        trial = self.inputs / (name + ".json")
        trial.write_text(json.dumps(draft), encoding="utf-8")
        before = self.files()
        preview = self.invoke("preview", "--draft", trial)
        self.assertEqual(preview["verification"]["accounting_scope"], "this_preview_only")
        self.assertEqual(preview["verification"]["candidates"], 0)
        self.assertEqual(self.files(), before)
        self.invoke("confirm", "--draft", trial, "--pin", pin, "--preview-digest",
                    preview["preview_digest"], "--operation-id", name, "--actor", "test operator")

    def read_without_effects(self):
        before = self.files()
        with (patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError("request")),
              patch.object(verification_queue.VerificationQueue, "claim", side_effect=AssertionError("claim")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("reserve"))):
            result = command(Namespace(config_action="show", db=self.db, origin=self.origin, pin=None))
        cold = self.invoke("show")
        # CLI JSON converts the planning module's dataclass-free tuples to arrays.
        self.assertEqual(json.loads(json.dumps(result)), cold)
        self.assertEqual(self.files(), before)
        return cold

    def assert_planned(self, shown, source):
        plan = shown["verification_plan"]
        self.assertEqual(plan["status"], "PLANNED")
        self.assertEqual(plan["source"], source | {"locator": ""})
        self.assertEqual({k: plan["binding"][k] for k in ("project_id", "revision", "generation", "domain", "mode")},
                         dict(project_id="demo", revision=shown["revision"], generation=2,
                              domain="logical", mode="run"))
        self.assertEqual(plan["gate"], "BLOCKED")
        self.assertEqual(plan["uncovered_required_checks"], [])
        self.assertEqual([r["target"]["check_id"] for r in plan["obligations"]], ["timing"])
        pending, = plan["manual_pending"]
        self.assertEqual((pending["target"]["check_id"], pending["reason"]), ("timing", "manual_trigger_required"))
        self.assertEqual([g["reason"] for g in plan["coverage_gaps"]], ["missing_receipt"])
        self.assertEqual(plan["manual_candidates"], [])
        self.assertEqual(plan["runtime_accounting"], "NOT_READ")
        self.assertFalse(plan["authorizes_dispatch"])
        self.assertFalse(plan["authorizes_engineering_release"])
        self.assertEqual(plan["effects"], dict(jobs=0, calls=0, reservations=0, spend_micros=0))
        return plan

    def test_disabled_is_excluded_in_real_plan_without_claiming_actual_runtime_ledger(self):
        source = self.register(self.original())
        self.confirm(self.initialize(), "disabled")
        plan = self.assert_planned(self.read_without_effects(), source)
        excluded, = plan["exclusions"]
        self.assertEqual((excluded["target"]["check_id"], excluded["reason"]), ("spice", "disabled"))
        self.assertEqual(plan["auto_candidates"], [])
        self.assertEqual((plan["candidate_budget"]["candidate_calls"],
                          plan["candidate_budget"]["candidate_estimate_micros"]), (0, 0))

    def test_auto_positive_and_same_original_does_not_rebind_itself_on_new_confirmation(self):
        source = self.register(self.original())
        self.confirm(self.initialize(), "auto", execution="AUTO")
        shown = self.read_without_effects()
        plan = self.assert_planned(shown, source)
        candidate, = plan["auto_candidates"]
        self.assertEqual((candidate["check_id"], candidate["roots"], candidate["estimate_micros"]),
                         ("spice", ["channel/link", "stackup"], 7))
        self.assertEqual((plan["candidate_budget"]["candidate_calls"],
                          plan["candidate_budget"]["candidate_estimate_micros"]), (1, 7))
        self.assertEqual(shown["verification"]["candidates"], 0)
        self.confirm(shown["pin"], "generation-three")
        next_plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((next_plan["status"], next_plan["reason"], next_plan["auto_candidates"]),
                         ("UNKNOWN", "planning_scope_mismatch", None))

    def test_missing_original_is_unknown_not_zero_candidates(self):
        self.confirm(self.initialize(), "legacy")
        plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((plan["status"], plan["reason"], plan["candidate_budget"], plan["auto_candidates"]),
                         ("UNKNOWN", "planning_source_missing", None, None))

    def test_disagreed_catalog_does_not_produce_a_plan(self):
        self.register(self.original(catalog_sha256="0" * 64))
        self.confirm(self.initialize(), "bad-catalog", execution="AUTO")
        plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((plan["status"], plan["reason"], plan["auto_candidates"]),
                         ("UNKNOWN", "planning_catalog_mismatch", None))

    def test_hard_rule_cannot_be_changed_to_advisory_in_plan_original(self):
        original = self.original()
        draft_rules = deepcopy(original["rules"])
        draft_rules[1]["hard"] = False
        self.register(original | dict(catalog_sha256=digest([draft_rules, []]), rules=draft_rules))
        self.confirm(self.initialize(), "weaker-catalog", execution="AUTO")
        shown = self.read_without_effects()
        self.assertEqual((shown["verification_plan"]["status"], shown["verification_plan"]["reason"]),
                         ("UNKNOWN", "planning_catalog_policy_mismatch"))
        self.assertEqual(shown["verification"]["obligations"][0]["check_id"], "timing")

    def test_duplicate_source_revisions_are_ambiguous(self):
        self.register(self.original())
        self.register(self.original())
        self.confirm(self.initialize(), "ambiguous", execution="AUTO")
        plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((plan["status"], plan["reason"], plan["auto_candidates"]),
                         ("UNKNOWN", "planning_source_ambiguous", None))

    def test_route_mismatch_is_not_allowed_to_plan_in_logical_scope(self):
        self.register(self.original(domain="native"))
        self.confirm(self.initialize(), "wrong-domain", execution="AUTO")
        plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((plan["status"], plan["reason"], plan["auto_candidates"]),
                         ("UNKNOWN", "planning_scope_mismatch", None))

    def test_missing_estimate_blocks_auto_without_treating_unknown_cost_as_free(self):
        original = self.original()
        original["execution"]["spice"]["estimate_micros"] = None
        self.register(original)
        self.confirm(self.initialize(), "missing-estimate", execution="AUTO")
        plan = self.read_without_effects()["verification_plan"]
        excluded, = plan["exclusions"]
        self.assertEqual((plan["status"], excluded["target"]["check_id"], excluded["reason"]),
                         ("PLANNED", "spice", "missing_estimate"))
        self.assertEqual(plan["auto_candidates"], [])
        self.assertEqual(plan["runtime_accounting"], "NOT_READ")

    def test_older_policy_pin_cannot_bind_current_policy(self):
        original = self.original()
        original["policy"]["revision"] = "previous-policy"
        self.register(original)
        self.confirm(self.initialize(), "wrong-policy", execution="AUTO")
        plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((plan["status"], plan["reason"], plan["auto_candidates"]),
                         ("UNKNOWN", "planning_policy_mismatch", None))

    def test_required_manual_rule_in_other_mode_leaves_policy_gap_even_with_auto_candidate(self):
        original = self.original()
        original["rules"][1]["modes"] = ["sleep"]
        original["catalog_sha256"] = digest([original["rules"], []])
        self.register(original)
        self.confirm(self.initialize(), "wrong-rule-mode", execution="AUTO")
        shown = self.read_without_effects()
        plan = shown["verification_plan"]
        # The catalog genuinely compiles but has no applicable timing activation.
        self.assertEqual((plan["status"], plan["compiler_status"], plan["gate"]),
                         ("PLANNED", "COMPILED", "BLOCKED"))
        self.assertEqual(plan["obligations"], [])
        self.assertEqual(plan["manual_pending"], [])
        gap, = plan["uncovered_required_checks"]
        self.assertEqual(gap, dict(check_id="timing", execution="MANUAL", evidence_status="UNKNOWN",
                                   reason="no_current_applicable_obligation",
                                   source=asdict(self.policy) | {"locator": "/checks/timing"}))
        candidate, = plan["auto_candidates"]
        self.assertEqual(candidate["check_id"], "spice")
        self.assertEqual(plan["candidate_budget"]["candidate_calls"], 1)
        self.assertFalse(plan["authorizes_engineering_release"])

    def test_detected_hard_no_match_survives_independent_policy_coverage_gap(self):
        original = self.original()
        original["rules"][1]["selector"]["objects"] = ["channel/unobserved"]
        original["catalog_sha256"] = digest([original["rules"], []])
        self.register(original)
        self.confirm(self.initialize(), "wrong-rule-object", execution="AUTO")
        plan = self.read_without_effects()["verification_plan"]
        self.assertEqual((plan["status"], plan["compiler_status"], plan["gate"]),
                         ("PLANNED", "FAIL", "BLOCKED"))
        self.assertEqual([(r["rule_id"], r["reason"], r["blocking"]) for r in plan["issues"]],
                         [("channel-safety", "no_match", True)])
        self.assertEqual([r["check_id"] for r in plan["uncovered_required_checks"]], ["timing"])
        self.assertEqual(plan["obligations"], [])
