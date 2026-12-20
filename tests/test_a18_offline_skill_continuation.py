"""A18: one persistent synthetic Workspace, fresh processes, and exact host records.

Public config CLI, embedded hosted P04, and native registered Skill basis are
different entry points. The child below is a test host, not a public adapter.
It opens no Skill content and cannot select or execute one.
"""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.logical_continuation import Access, read as read_continuation
from forgepcb.logical_skill_basis import FORMAT
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from test_configuration_cli import ROOT, prepare_fixture


_FIRST, _SECOND = "离线前的合成操作者", "离线期间的合成操作者"
_PROJECT, _REQUIREMENT = "demo", "configuration"
_TARGET, _FACT = "port/sensor", "case/test/dc"
_SCOPE = (_TARGET, "title")
_SKILL_SHA = sha256(b"synthetic registered skill, content never loaded").hexdigest()
_UPDATED_GOAL = "新代仅以当前端口资源与范围重评"
_HOST_CHILD = """
from dataclasses import asdict
import json, sys
from pathlib import Path
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access, Cut
from forgepcb.logical_continuation_view import ViewCut
from forgepcb.logical_skill_basis import SkillAuthority, read
from forgepcb.source_checks import Source
from forgepcb.workbench_continuation_entry import read_exact

db, anchor, trust_file, original_dir = map(Path, sys.argv[1:5])
trust = json.loads(trust_file.read_bytes())
prior = Cut(**trust["prior"]) if trust["prior"] is not None else None
show_cut = ViewCut(**trust["window"])
service = ConfigurationService.open(db, anchor, expected_pin=show_cut.pin)

def access(store):
    return Access(store, trust["project"], trust["pin"], tuple(trust["goals"]),
                  tuple(trust["targets"]), tuple(trust["protected"]))

allowed = access if trust["continuation"] else None
display = read_exact(service, show_cut, authorize=allowed, prior=prior)
if allowed is None:
    report = None
else:
    report = service.continuation(authorize=allowed, prior=prior)
retained = Source(**trust["skill_source"]) if trust["skill_source"] is not None else None
reads = []

def enrolled(source):
    if source != retained:
        raise AssertionError("only the separately enrolled original can be loaded")
    reads.append(source.reference)
    return (original_dir / trust["registry_key"]).read_bytes()

with open_circuit_audit_workspace(db, anchor) as store:
    authority = None if retained is None else SkillAuthority(access(store), retained)
    basis = read(store, current_authority=lambda: authority, read_registered=enrolled)
print(json.dumps(dict(view=asdict(display), p04=None if report is None else asdict(report),
                      skill=asdict(basis), registry_reads=reads), ensure_ascii=True))
"""


class A18OfflineSkillContinuationTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.workspace = root / "合成工程 # 冷重开"
        self.active_inputs = root / "inputs"
        self.registry = root / "independent-host"
        self.workspace.mkdir()
        self.registry.mkdir()
        self.db, self.origin = self.workspace / "project.sqlite", self.workspace / "origin.txt"
        prepare_fixture(self.active_inputs)
        self.draft = json.loads((self.active_inputs / "ready.json").read_bytes())
        self.draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1"]
        initial = self.cli("init", "--bundle", self.active_inputs / "bundle.json")
        self.head = initial
        self.submit(self.draft, "first-confirmation", _FIRST)

    def child(self, *arguments, code=0):
        result = subprocess.run([sys.executable, "-X", "utf8", "-B", *map(str, arguments)],
                                cwd=ROOT, encoding="utf-8", capture_output=True, timeout=30)
        self.assertEqual((result.returncode, result.stderr), (code, ""), (result.stdout, result.stderr))
        return json.loads(result.stdout)

    def cli(self, action, *arguments, code=0):
        return self.child("-m", "forgepcb", "config", action, "--db", self.db,
                          "--origin", self.origin, *arguments, code=code)

    def file(self, name, obj, *, folder=None):
        path = (self.active_inputs if folder is None else folder) / (name + ".json")
        path.write_bytes(canonical(obj).encode("utf-8"))
        return path

    def submit(self, draft, name, actor):
        original = self.file(name, draft)
        preview = self.cli("preview", "--draft", original, "--pin", self.head["pin"])
        self.assertTrue(preview["can_confirm"])
        receipt = self.confirm(original, preview, name, actor)
        self.assertEqual(receipt["state"], "COMMITTED")
        self.head = self.cli("show")
        self.assertEqual(self.head["last_confirmation"]["confirmation"]["actor"], actor)
        self.assertEqual(self.head["last_confirmation"]["confirmation"]["operation_id"], name)
        return receipt["event"]["event_id"]

    def confirm(self, original, preview, operation, actor, *, code=0):
        return self.cli("confirm", "--draft", original, "--pin", preview["pin"],
                        "--preview-digest", preview["preview_digest"], "--operation-id", operation,
                        "--actor", actor, code=code)

    def pull(self, *, since=None, page=None, pin=None, code=0):
        args = ["--scope", _TARGET, "--limit", "1", "--pin", pin or self.head["pin"]]
        if since is not None:
            args += ["--since", self.file("since", since)]
        if page is not None:
            args += ["--page", self.file("page", page)]
        return self.cli("changes", *args, code=code)

    def facts(self, *, page=None, code=0):
        args = ["--target", _FACT, "--pin", self.head["pin"], "--limit", "4"]
        if page is not None:
            args += ["--page", canonical(page)]
        return self.cli("facts", *args, code=code)

    def disk(self):
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.workspace.iterdir()}

    def enroll(self, key, *, choice, version, family, reason, target=_TARGET):
        # Separately author the host record against the legitimate current P04
        # cut, before the selected-basis reader/child runs.
        with open_circuit_audit_workspace(self.db, self.origin) as store:
            access = Access(store, _PROJECT, self.head["pin"], (_REQUIREMENT,), _SCOPE, ("title",))
            state = store.recover(expected=access.expected_pin)
            priorless = read_continuation(store, current_authorization=lambda: access)
            self.assertIsNotNone(priorless.cut)
        ref, rev = "host-skill-selection/" + key, "synthetic-" + key
        selection = dict(family=family, skill_id=choice, version=version, skill_sha256=_SKILL_SHA,
                         reason_code=reason, requirement_id=_REQUIREMENT, target=target)
        original = self.file(key, dict(format=FORMAT, registration_reference=ref, registration_revision=rev,
                                       origin=state["origin"], cut=asdict(priorless.cut),
                                       mode=state["task"].mode, selections=[selection]), folder=self.registry)
        return asdict(Source(ref, rev, sha256(original.read_bytes()).hexdigest())), original.name, selection

    def host_child(self, *, retained=None, prior=None, authorized=True):
        source, key, _ = (None, None, None) if retained is None else retained
        independent = self.file("held-grant", dict(
            project=_PROJECT, pin=self.head["pin"], goals=[_REQUIREMENT], targets=_SCOPE,
            protected=["title"], prior=prior, continuation=authorized, skill_source=source, registry_key=key,
            window={k: self.head[k] for k in ("project_id", "pin", "revision", "generation", "event_checkpoint")},
        ), folder=self.registry)
        return self.child("-c", _HOST_CHILD, self.db, self.origin, independent, self.registry)

    def assert_record(self, output, record):
        self.assertEqual(output["skill"], dict(
            state="RECORDED", reason=None, cut=output["p04"]["cut"], registration=record[0],
            selections=[record[2]],
        ))
        self.assertEqual(output["registry_reads"], [record[0]["reference"]])
        self.assertEqual(output["view"]["anchor"]["cut"], output["p04"]["cut"])

    def assert_no_skill(self, output, reason):
        self.assertEqual(output["skill"], dict(
            state="UNVERIFIED", reason=reason, cut=None, registration=None, selections=[],
        ))

    def test_cold_offline_operator_lock_paging_unrelated_edit_and_registered_basis(self):
        baseline = self.pull()
        old_pin = self.head["pin"]
        old = self.enroll("offline", choice="fixture-first-direction", version="1.0",
                          family="development_stage", reason="current_stage")
        first = self.host_child(retained=old)
        self.assert_record(first, old)
        self.assertEqual(first["view"]["state"], "CURRENT")
        self.assertEqual(first["p04"]["resource_locks"][0]["state"], "NO_LOCK_IN_CURRENT_CONFIGURATION")

        # First operator keeps an ordinary valid preflight but disconnects.
        original_proposal = deepcopy(self.draft)
        original_proposal["checks"]["spice"] = "AUTO"
        old_file = self.file("before-disconnect", original_proposal)
        old_preview = self.cli("preview", "--draft", old_file, "--pin", old_pin)
        self.assertTrue(old_preview["can_confirm"])
        changed = deepcopy(self.draft)
        changed["requirements"]["ports"]["sensor"]["instances"] = ["I2C2"]
        assign_event = self.submit(changed, "offline-select-sensor", _SECOND)
        changed["locks"] = {"sensor": "I2C2"}
        lock_event = self.submit(changed, "offline-lock-sensor", _SECOND)

        frozen = self.disk()
        self.assertEqual(set(frozen), {self.db.name, self.origin.name})
        self.assertEqual(self.confirm(old_file, old_preview, "late-original-confirm", _FIRST, code=2)["status"],
                         "ERROR")
        blocked = self.cli("preview", "--draft", old_file, "--pin", self.head["pin"], code=1)
        self.assertFalse(blocked["can_confirm"])
        conflict, = blocked["conflicts"]
        self.assertEqual((conflict["code"], conflict["port"], conflict["instance"]),
                         ("locked_instance_excluded", "sensor", "I2C2"))
        self.assertEqual(self.head["configuration"]["locks"]["console"]["instance"], "USART2")
        self.assertEqual(self.head["configuration"]["resource_locks"]["sensor"]["instance"], "I2C2")

        page1 = self.pull(since=baseline["cursor"])
        self.assertEqual((page1["state"], page1["total_changes"], page1["cursor"]), ("DELTA", 2, None))
        self.assertIsNotNone(page1["next_page"])
        self.assertEqual([row["event_id"] for row in page1["changes"]], [assign_event])
        page2 = self.pull(since=baseline["cursor"], page=page1["next_page"])
        self.assertEqual([row["event_id"] for row in page2["changes"]], [lock_event])
        self.assertIsNone(page2["next_page"])
        self.assertEqual(page2["cursor"]["workspace_pin"], self.head["pin"])
        stale_pin = self.pull(since=baseline["cursor"], pin=old_pin, code=1)
        self.assertEqual((stale_pin["state"], stale_pin["reason"], stale_pin["head"]),
                         ("HOLD", "workspace_pin_mismatch", None))
        fact1 = self.facts()
        self.assertEqual((fact1["cut"]["pin"], fact1["start"], len(fact1["items"])),
                         (self.head["pin"], 0, 4))
        fact2 = self.facts(page=fact1["next_page"])
        self.assertEqual((fact2["cut"], fact2["start"]), (fact1["cut"], 4))
        self.assertTrue(fact2["items"])

        stale = self.host_child(retained=old, prior=first["p04"]["cut"])
        self.assert_no_skill(stale, "registration_cut_mismatch")
        self.assertEqual(stale["view"]["state"], "REASSESS")
        self.assertIn("task_generation_changed", stale["p04"]["reasons"], stale)
        self.assertIn("related_input_changed", stale["p04"]["reasons"], stale)
        resource, = stale["p04"]["resource_locks"]
        self.assertEqual((resource["state"], resource["instance"],
                          resource["source"]["locator"], resource["source"]["confirmation_event"]),
                         ("CURRENT", "I2C2", "/locks/sensor", lock_event))
        fresh = self.enroll("locked", choice="fixture-lock-review", version="2.0",
                            family="specialized_review", reason="focused_review")
        locked_context = self.host_child(retained=fresh, prior=first["p04"]["cut"])
        self.assert_record(locked_context, fresh)
        self.assertEqual(self.disk(), frozen)

        changed["checks"]["spice"] = "AUTO"  # an actual commit outside the granted sensor target
        self.submit(changed, "offline-unrelated-check", _SECOND)
        stable = self.disk()
        no_port_change = self.pull(since=page2["cursor"])
        self.assertEqual((no_port_change["state"], no_port_change["changes"]),
                         ("DELTA", []))
        expired = self.pull(since=baseline["cursor"], page=page1["next_page"], code=1)
        self.assertEqual((expired["state"], expired["reason"], expired["changes"], expired["cursor"]),
                         ("REBUILD", "page_cursor_binding_changed", [], None))
        reconstructed = self.pull(since=baseline["cursor"])
        self.assertEqual(reconstructed["total_changes"], 2)
        rebuilt = self.pull(since=baseline["cursor"], page=reconstructed["next_page"])
        self.assertEqual([row["event_id"] for row in rebuilt["changes"]], [lock_event])
        self.assertEqual(rebuilt["cursor"]["workspace_pin"], self.head["pin"])
        self.assertEqual(self.facts(page=fact1["next_page"], code=1)["gaps"],
                         ["fact_page_scope_or_prefix_mismatch"])
        self.assertEqual(self.facts()["start"], 0)

        # No relevance claim from stale bytes: even an unrelated commit
        # requires a fresh registration for the exact cut. The declared choice
        # can be unchanged when separately reissued by the host.
        stale_basis = self.host_child(retained=fresh, prior=locked_context["p04"]["cut"])
        self.assert_no_skill(stale_basis, "registration_cut_mismatch")
        self.assertEqual(stale_basis["p04"]["resource_locks"], [resource])
        self.assertIn("task_generation_changed", stale_basis["p04"]["reasons"])
        self.assertNotIn("related_input_changed", stale_basis["p04"]["reasons"])
        self.assertTrue(all(row["changed_ids"] == row["events"] == []
                            for row in stale_basis["p04"]["targets"]))
        renewed = self.enroll("after-unrelated", choice="fixture-lock-review", version="2.0",
                              family="specialized_review", reason="focused_review")
        self.assertEqual(renewed[2], fresh[2])
        self.assertNotEqual(renewed[0], fresh[0])
        self.assert_record(self.host_child(retained=renewed), renewed)

        hostless_cli = self.cli("continuation", "--pin", self.head["pin"], code=1)
        self.assertEqual((hostless_cli["status"], hostless_cli["reason"]),
                         ("UNVERIFIED", "current_continuation_unverified"))
        self.assertNotIn("view_anchor", hostless_cli)
        no_host = self.host_child(authorized=False, prior=first["p04"]["cut"])
        self.assert_no_skill(no_host, "authorization_unavailable")
        self.assertIsNone(no_host["p04"])
        self.assertIsNone(no_host["view"]["anchor"])
        self.assertEqual(no_host["registry_reads"], [])
        self.assertEqual(self.disk(), stable)

    def test_new_task_goal_reconstructs_and_requires_new_independent_basis(self):
        baseline = self.pull()
        old = self.enroll("old-goal", choice="fixture-old-goal", version="1.0",
                          family="development_stage", reason="current_stage")
        first = self.host_child(retained=old)
        self.assert_record(first, old)
        with open_circuit_audit_workspace(self.db, self.origin) as store:
            previous_task = store.recover(expected=self.head["pin"])["task"]
        next_task = replace(previous_task, generation=previous_task.generation + 1,
                            requirements=((_REQUIREMENT, _UPDATED_GOAL),))
        original = self.file("second-operator-goal", encode(next_task))
        self.assertEqual(self.cli("replace-task", "--task", original, "--pin", self.head["pin"]),
                         {"state": "REBOUND"})
        self.head = self.cli("show")
        stable = self.disk()
        declined = self.pull(since=baseline["cursor"], code=1)
        self.assertEqual((declined["state"], declined["reason"], declined["cursor"], declined["baseline"]),
                         ("REBUILD", "change_cursor_task_premise_changed", None, None))
        baseline_after = self.pull()
        self.assertEqual((baseline_after["state"], baseline_after["head"]["generation"]),
                         ("BASELINE", next_task.generation))
        self.assertNotEqual(baseline_after["head"]["task_basis"], baseline["head"]["task_basis"])

        result = self.host_child(retained=old, prior=first["p04"]["cut"])
        self.assert_no_skill(result, "registration_cut_mismatch")
        self.assertEqual(result["view"]["state"], "REASSESS")
        self.assertTrue({"task_goal_changed", "task_generation_changed"} <= set(result["p04"]["reasons"]))
        self.assertEqual(result["p04"]["goals"], [dict(requirement_id=_REQUIREMENT, text=_UPDATED_GOAL)])
        still_sensor = self.enroll("stale-sensor", choice="fixture-old-goal", version="1.0",
                                   family="development_stage", reason="current_stage")
        self.assert_no_skill(self.host_child(retained=still_sensor), "selection_scope_unverified")
        approved = self.enroll("new-goal", choice="fixture-new-goal-review", version="2.0",
                               family="specialized_review", reason="focused_review", target="title")
        self.assert_record(self.host_child(retained=approved, prior=first["p04"]["cut"]), approved)
        self.assertEqual(self.disk(), stable)
