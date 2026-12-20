"""Real shared-service and CLI behavior on an independently created logical Workspace."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import resources
from forgepcb.configuration_service import ConfigurationService
from forgepcb.configuration_workflow import evaluate
from forgepcb.event_inputs import LogicalDesign
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from forgepcb.transactions import WorkspacePinMismatch
from test_configuration_cli import ROOT, prepare_fixture


def _wire(value):
    return json.loads(canonical(value))


class SharedConfigurationServiceTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.inputs = self.root / "independent originals"
        self.policy, self.library = prepare_fixture(self.inputs)
        self.project = self.root / "测试 # project"
        self.project.mkdir()
        self.db = self.project / "logical.sqlite"
        self.origin = self.root / "independent-origin.txt"
        self.bundle = self._read(self.inputs / "bundle.json")
        self.draft = self._read(self.inputs / "ready.json")

    @staticmethod
    def _read(path):
        return json.loads(path.read_text(encoding="utf-8"))

    def _draft_file(self, name, value):
        path = self.inputs / (name + ".json")
        path.write_text(canonical(value), encoding="utf-8")
        return path

    def _cli(self, action, *args, code=0):
        reply = subprocess.run(
            [sys.executable, "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=25)
        self.assertEqual((reply.returncode, reply.stderr), (code, ""), (reply.stdout, reply.stderr))
        self.assertEqual(len(reply.stdout.splitlines()), 1, reply.stdout)
        return json.loads(reply.stdout)

    def _bytes(self):
        paths = sorted([*self.project.iterdir(), self.origin])
        return tuple((path.name, path.read_bytes(), path.stat().st_mtime_ns) for path in paths)

    def _confirm_cli(self, draft_path, candidate, operation_id, actor, *, code=0):
        return self._cli("confirm", "--draft", draft_path, "--pin", candidate["pin"],
                         "--preview-digest", candidate["preview_digest"], "--operation-id", operation_id,
                         "--actor", actor, code=code)

    def test_persistent_user_lock_model_supplement_stale_confirm_retry_and_cold_query(self):
        initialized = self._cli("init", "--bundle", self.inputs / "bundle.json")
        parent = initialized["pin"]
        service = ConfigurationService.open(self.db, self.origin, expected_pin=parent)
        other_frontend = ConfigurationService.open(self.db, self.origin)
        self.assertEqual(_wire(service.show(expected_pin=parent)), initialized | {"status": "OK"})
        self.assertEqual(set(path.name for path in self.project.iterdir()), {self.db.name})
        clean = self._bytes()

        family = deepcopy(self.draft)
        family["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        old_model = deepcopy(family)
        old_model["requirements"]["ports"]["sensor"]["instances"] = ["I2C2"]
        old_model_source = self._draft_file("previously-legal-model", old_model)
        stale = other_frontend.preview(old_model, expected_pin=parent)
        self.assertEqual(_wire(stale), self._cli("preview", "--draft", old_model_source, "--pin", parent))
        self.assertTrue(stale["can_confirm"])
        self.assertEqual(stale["resource_options"]["selected"]["sensor"], "I2C2")

        user_lock = deepcopy(family)
        user_lock["locks"] = {"sensor": "I2C1"}
        locked_source = self._draft_file("explicit-human-lock", user_lock)
        proposal = service.preview(user_lock, expected_pin=parent)
        self.assertEqual(self._bytes(), clean)
        self.assertTrue(proposal["can_confirm"])
        committed = service.confirm(user_lock, expected_pin=proposal["pin"], preview_digest=proposal["preview_digest"],
                                    actor="独立用户·合成", operation_id="operator-lock-once")
        cold = self._cli("show")
        self.assertEqual((committed["state"], len(cold["events"])), ("COMMITTED", 1))
        self.assertEqual(cold["last_confirmation"]["confirmation"]["actor"], "独立用户·合成")
        self.assertEqual(cold["configuration"]["resource_locks"]["sensor"]["instance"], "I2C1")
        exact = self._bytes()
        self.assertEqual(self._confirm_cli(locked_source, proposal, "operator-lock-once", "独立用户·合成"), _wire(committed))
        self.assertEqual(self._confirm_cli(locked_source, proposal, "operator-lock-once", "另一个说法", code=2)["status"], "ERROR")
        self.assertEqual(self._confirm_cli(old_model_source, stale, "old-model-proposal", "合成模型", code=2)["status"], "ERROR")
        self.assertEqual(self._cli("preview", "--draft", old_model_source, "--pin", parent, code=2)["status"], "ERROR")
        with self.assertRaises(WorkspacePinMismatch):
            other_frontend.preview(old_model, expected_pin=parent)
        with self.assertRaises(WorkspacePinMismatch):
            other_frontend.confirm(old_model, expected_pin=stale["pin"], preview_digest=stale["preview_digest"],
                                   actor="合成模型", operation_id="new-typed-stale-request")
        # Replay the original committed request even though its pin is historical.
        self.assertEqual(service.confirm(user_lock, expected_pin=proposal["pin"], preview_digest=proposal["preview_digest"],
                                         actor="独立用户·合成", operation_id="operator-lock-once"), committed)
        with self.assertRaises(ValueError) as reused:
            other_frontend.confirm(user_lock, expected_pin=proposal["pin"], preview_digest=proposal["preview_digest"],
                                   actor="冒称操作者", operation_id="operator-lock-once")
        self.assertNotIsInstance(reused.exception, WorkspacePinMismatch)
        self.assertEqual(self._bytes(), exact)

        pinned = cold["pin"]
        replacement = deepcopy(family)
        replacement["locks"] = {"sensor": "I2C2"}
        replacement_source = self._draft_file("tries-to-replace-existing-lock", replacement)
        refused = service.preview(replacement, expected_pin=pinned)
        self.assertFalse(refused["can_confirm"])
        diagnostic, = [x for x in refused["conflicts"] if x["code"] == "resource_lock_replacement"]
        self.assertEqual((diagnostic["port"], diagnostic["instance"], diagnostic["expected"]),
                         ("sensor", "I2C2", "I2C1"))
        self.assertEqual(diagnostic["source"], cold["configuration"]["resource_locks"]["sensor"]["source"])
        self.assertEqual(refused["resource_options"]["option_domains"]["sensor"], ["I2C1"])
        self.assertIsNone(refused["resource_options"]["selected"])
        self.assertEqual(self._confirm_cli(replacement_source, refused, "retitle-cannot-authorize", "user", code=2)["status"],
                         "ERROR")
        self.assertEqual(self._bytes(), exact)

        supplement = deepcopy(family)
        supplement["checks"]["spice"] = "AUTO"
        self.assertNotIn("locks", supplement)
        next_source = self._draft_file("model-no-lock-field", supplement)
        next_candidate = other_frontend.preview(supplement, expected_pin=pinned)
        self.assertEqual(_wire(next_candidate), self._cli("preview", "--draft", next_source, "--pin", pinned))
        self.assertTrue(next_candidate["can_confirm"])
        with self.assertRaises(ValueError) as wrong_digest:
            other_frontend.confirm(supplement, expected_pin=pinned, preview_digest="0" * 64,
                                   actor="合成模型", operation_id="same-pin-not-stale")
        self.assertNotIsInstance(wrong_digest.exception, WorkspacePinMismatch)
        self.assertEqual(self._bytes(), exact)
        model = self._confirm_cli(next_source, next_candidate, "legitimate-model-supplement", "合成模型")
        self.assertEqual(model["configuration"]["resource_locks"], cold["configuration"]["resource_locks"])
        self.assertEqual(model["configuration"]["assignment"]["assignments"]["sensor"]["instance"], "I2C1")
        self.assertEqual(model["configuration"]["verification"]["gate"], "BLOCKED")
        self.assertEqual(model["configuration"]["verification"]["calls"], 0)
        new_snapshot = ConfigurationService.open(self.db, self.origin).show()
        self.assertEqual(len(new_snapshot["events"]), 2)
        queried = service.query("port/sensor", expected_pin=new_snapshot["pin"], since_revision=cold["revision"])
        self.assertEqual(_wire(queried), self._cli("query", "--pin", new_snapshot["pin"], "--target", "port/sensor",
                                                 "--since-revision", cold["revision"]))
        self.assertEqual(queried["rows"]["port/sensor"]["resource_lock"]["instance"], "I2C1")

        task = replace(decode(TaskPackage, self.bundle["task"]), generation=new_snapshot["generation"] + 1)
        registered = self._draft_file("re-registration-not-unlock", encode(task))
        self.assertEqual(self._cli("replace-task", "--pin", new_snapshot["pin"], "--task", registered), {"state": "REBOUND"})
        rebound = service.show()
        self.assertEqual(len(rebound["events"]), 2)
        self.assertEqual(rebound["configuration"]["resource_locks"], cold["configuration"]["resource_locks"])
        self.assertEqual(rebound["configuration_status"], "HISTORICAL_CONFIRMATION")
        self.assertEqual(service.preview(family, expected_pin=rebound["pin"])["resource_options"]["selected"]["sensor"],
                         "I2C1")

    def test_double_lock_proves_no_assignment_and_separately_proposed_legal_choice(self):
        separate = self.root / "alternative-authored-inputs"
        policy, library = prepare_fixture(separate, lock="USART1")
        bundle = self._read(separate / "bundle.json")
        initialized = ConfigurationService.initialize(self.db, self.origin, bundle)
        service = ConfigurationService.open(self.db, self.origin, expected_pin=initialized["pin"])
        before = self._bytes()
        candidate = self._read(separate / "ready.json")
        candidate["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        candidate["locks"] = {"sensor": "I2C1"}
        draft_path = self._draft_file("double-lock", candidate)
        denied = service.preview(candidate, expected_pin=initialized["pin"])
        self.assertEqual(_wire(denied), self._cli("preview", "--draft", draft_path, "--pin",
                                                 initialized["pin"], code=1))
        self.assertEqual((denied["status"], denied["can_confirm"]), ("CONFLICT", False))
        self.assertEqual(denied["resource_options"]["state"], "NO_FEASIBLE_ASSIGNMENT")
        self.assertIsNone(denied["resource_options"]["selected"])
        self.assertEqual(denied["resource_options"]["option_domains"]["console"], ["USART1"])
        self.assertEqual(denied["resource_options"]["option_domains"]["sensor"], ["I2C1"])
        pad, = [row for row in denied["conflicts"] if row["code"] == "pad" and row["resource"] == "20"]
        sides = {side["port"]: side for side in pad["sides"]}
        self.assertEqual(set(sides), {"console", "sensor"})
        self.assertEqual(sides["console"]["lock_source"], asdict(policy) | {"locator": "/locks/console"})
        self.assertEqual(sides["sensor"]["lock_source"]["reference"], "forgepcb.configuration-lock-intent")
        self.assertEqual(sides["sensor"]["lock_source"]["locator"], "/locks/sensor")
        self.assertEqual(sides["sensor"]["pin_source"], asdict(library) | {"locator": "/functions/I2C1/SCL"})
        options = denied["resource_options"]
        self.assertEqual(options["conditional_state"], "WITNESSED")
        self.assertEqual(options["conditional_checked_ports"], ["sensor"])
        self.assertEqual(options["conditional_unverified_ports"], [])
        self.assertFalse(options["conditional_exhaustive"])
        self.assertFalse(options["conditional_truncated"])
        diagnostic, = options["conditional_candidates"]
        self.assertEqual(diagnostic, {
            "state": "ACTION_REQUIRED", "action": "REPLACE_PENDING_DRAFT_LOCK_AND_PREVIEW",
            "port": "sensor", "requested_instance": "I2C1", "witnessed_instance": "I2C2",
            "selected": {"console": "USART1", "debug": "SWD", "sensor": "I2C2"},
            "preserved_locks": {"console": "USART1"},
            "pending_lock_source": sides["sensor"]["lock_source"], "can_confirm": False,
        })
        original = evaluate(decode(TaskPackage, bundle["task"]), decode(LogicalDesign, bundle["logical"]), candidate)
        for key in ("status", "configuration", "preview_digest", "conflicts", "verification"):
            self.assertEqual(denied[key], original[key])

        real_solve = resources.solve

        def budget_stops_unlocked_trial(spec, library_document):
            if len(spec["ports"]["sensor"]["instances"]) > 1:
                return real_solve(spec, library_document, budget=0)
            return real_solve(spec, library_document)

        # The original incompatible locks are still solved by the real allocator.
        # An incomplete search of the diagnostic variant cannot certify a replacement.
        with patch.object(resources, "solve", side_effect=budget_stops_unlocked_trial):
            unverified = service.preview(candidate, expected_pin=initialized["pin"])
        self.assertEqual(unverified["preview_digest"], denied["preview_digest"])
        self.assertEqual(unverified["conflicts"], denied["conflicts"])
        self.assertEqual(unverified["resource_options"]["conditional_state"], "NO_VERIFIED_CANDIDATE")
        self.assertEqual(unverified["resource_options"]["conditional_unverified_ports"], ["sensor"])
        self.assertEqual(unverified["resource_options"]["conditional_candidates"], [])
        self.assertFalse(unverified["can_confirm"])

        self.assertEqual(self._confirm_cli(draft_path, denied, "conflict-not-applied", "独立用户", code=2)["status"], "ERROR")
        self.assertEqual(self._bytes(), before)

        other = deepcopy(candidate)
        other["locks"]["sensor"] = "I2C2"  # revise only the proposed, never confirmed, lock
        legal = service.preview(other, expected_pin=initialized["pin"])
        self.assertTrue(legal["can_confirm"])
        self.assertEqual(legal["resource_options"]["selected"],
                         {"console": "USART1", "debug": "SWD", "sensor": "I2C2"})
        self.assertEqual(service.show(expected_pin=initialized["pin"])["events"], [])
        self.assertEqual(self._bytes(), before)

    def test_repeated_policy_locks_in_draft_do_not_make_either_side_editable(self):
        directory = self.root / "two-independent-policy-locks"
        policy, _ = prepare_fixture(directory, lock="USART1")
        bundle = self._read(directory / "bundle.json")
        task = decode(TaskPackage, bundle["task"])
        policy_doc = json.loads(next(content for ref, content in task.sources if ref == policy))
        policy_doc["locks"]["sensor"] = "I2C1"
        policy_raw = canonical(policy_doc)
        amended = Source(policy.reference, "two-hard-locks", sha256(policy_raw.encode("utf-8")).hexdigest())
        task = replace(task, sources=tuple((amended, policy_raw) if ref == policy else (ref, content)
                                           for ref, content in task.sources))
        bundle["task"] = _wire(encode(task))
        initialized = ConfigurationService.initialize(self.db, self.origin, bundle)
        service = ConfigurationService.open(self.db, self.origin, expected_pin=initialized["pin"])
        before = self._bytes()
        draft = self._read(directory / "ready.json")
        draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        draft["locks"] = {"console": "USART1", "sensor": "I2C1"}
        denied = service.preview(draft, expected_pin=initialized["pin"])
        pad, = [row for row in denied["conflicts"] if row["code"] == "pad" and row["resource"] == "20"]
        self.assertEqual({(side["port"], side["lock_source"]["reference"]) for side in pad["sides"]},
                         {("console", "forgepcb.configuration-lock-intent"),
                          ("sensor", "forgepcb.configuration-lock-intent")})
        self.assertEqual(denied["resource_options"]["conditional_state"], "NO_AUTHORIZED_PENDING_LOCK")
        self.assertEqual(denied["resource_options"]["conditional_candidates"], [])
        self.assertEqual(denied["resource_options"]["conditional_checked_ports"], [])
        self.assertFalse(denied["can_confirm"])
        self.assertEqual(service.show(expected_pin=initialized["pin"])["events"], [])
        self.assertEqual(self._bytes(), before)
