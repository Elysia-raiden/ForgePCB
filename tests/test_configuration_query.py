"""SI1 query uses a new process and the real disk Workspace for each request."""

from contextlib import closing
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb.configuration_query import query
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, input_digest, review_text
from forgepcb.transactions import Workspace
from test_configuration_cli import prepare_fixture
from test_event_inputs import design


ROOT = Path(__file__).resolve().parent.parent


class ConfigurationQueryTests(unittest.TestCase):
    def setUp(self):
        sandbox = TemporaryDirectory(dir=ROOT)
        self.addCleanup(sandbox.cleanup)
        root = Path(sandbox.name)
        self.inputs = root / "inputs"
        self.policy, self.library = prepare_fixture(self.inputs)
        self.draft = self.inputs / "ready.json"
        self.work = root / "查询 # workspace"
        self.work.mkdir()
        self.db = self.work / "project.sqlite"
        self.origin = self.work / "origin.txt"
        self.initial = self._call("init", "--bundle", self.inputs / "bundle.json")

    def _call(self, action, *args, code=0):
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(proc.returncode, code, (proc.stdout, proc.stderr))
        self.assertEqual(proc.stderr, "")
        return json.loads(proc.stdout)

    def _files(self):
        return {path.name: (path.read_bytes(), path.stat().st_mtime_ns)
                for path in self.work.iterdir()}

    def _query(self, target, *, head=None, since=None, code=0):
        args = ["--pin", (head or self.initial)["pin"], "--target", target]
        if since is not None:
            args += ["--since-revision", since]
        return self._call("query", *args, code=code)

    def _confirm(self, head, op):
        preview = self._call("preview", "--draft", self.draft)
        confirmed = self._call("confirm", "--draft", self.draft, "--pin", head["pin"],
                               "--preview-digest", preview["preview_digest"],
                               "--operation-id", op, "--actor", "query-test")
        return confirmed, self._call("show")

    def test_cold_port_and_check_return_only_target_and_proved_associations(self):
        before = self._files()
        self.assertEqual(self._query("port/console", code=1)["gaps"], ["configuration_not_confirmed"])
        self._call("preview", "--draft", self.inputs / "conflict.json", code=1)
        self.assertEqual(self._query("port/console", code=1)["gaps"], ["configuration_not_confirmed"])
        self.assertEqual(before, self._files())

        committed, head = self._confirm(self.initial, "cfg-1")
        before = self._files()
        console = self._query("port/console", head=head)
        self.assertEqual((console["revision"], console["pin"], set(console["rows"])),
                         (head["revision"], head["pin"], {"port/console", "mode/run"}))
        row = console["rows"]["port/console"]
        self.assertEqual(row["lock"], {"instance": "USART2", "source":
                         asdict(self.policy) | {"locator": "/locks/console"}})
        self.assertEqual(row["assignment"]["signals"]["TX"]["net"], "CON_TX")
        self.assertIn(asdict(self.library) | {"locator": "/functions/USART2/TX"}, console["sources"])
        self.assertEqual(console["rows"]["mode/run"], {"resource_state": "USART2"})
        self.assertNotIn("coactive_ports", json.dumps(console))
        self.assertNotIn("sensor", json.dumps(console))
        self.assertNotIn("debug", json.dumps(console))
        self.assertIn("cross_port_relations_not_inferred", console["gaps"])
        self.assertIn("native_and_circuit_relations_not_recorded", console["gaps"])
        self.assertNotIn("port/sensor", console["rows"])
        event, = console["comparison"]["events"]
        self.assertEqual(event["event_id"], committed["event"]["event_id"])
        self.assertEqual({d["id"] for d in event["changes"]}, {"mode/run", "port/console"})
        self.assertTrue(all(d["before_sha256"] is None and d["after_sha256"]
                            for d in event["changes"]))

        sensor = self._query("port/sensor", head=head)
        self.assertEqual(sensor["rows"]["pullup/SCL"], 4700)
        self.assertEqual(sensor["rows"]["pullup/SDA"], 4700)
        timing = self._query("check/timing", head=head)
        self.assertEqual(set(timing["rows"]), {"check/timing"})
        timing_row = timing["rows"]["check/timing"]
        self.assertTrue(timing_row["policy"]["required"])
        self.assertEqual(timing_row["policy"]["execution"], "MANUAL")
        self.assertEqual(timing["gaps"], ["manual_evidence_missing"])
        spice = self._query("check/spice", head=head)["rows"]["check/spice"]
        self.assertEqual(spice["policy"]["execution"], "DISABLED")
        self.assertIsNone(spice["obligation"])
        self.assertEqual(self._files(), before)

    def test_scoped_diffs_preserve_transitions_but_skip_unrelated_event(self):
        _, first = self._confirm(self.initial, "cfg-1")
        draft = json.loads(self.draft.read_text(encoding="utf-8"))
        draft["checks"]["spice"] = "AUTO"
        self.draft.write_text(json.dumps(draft), encoding="utf-8")
        second_write, second = self._confirm(first, "cfg-2")
        draft["checks"]["spice"] = "DISABLED"
        self.draft.write_text(json.dumps(draft), encoding="utf-8")
        third_write, third = self._confirm(second, "cfg-3")
        before = self._files()
        console = self._query("port/console", head=third)
        self.assertEqual(console["comparison"], {
            "base_revision": second["revision"], "events": [], "changes": []})
        spice = self._query("check/spice", head=third, since=first["revision"])
        self.assertEqual(spice["comparison"]["changes"], [])
        self.assertEqual([e["event_id"] for e in spice["comparison"]["events"]],
                         [second_write["event"]["event_id"], third_write["event"]["event_id"]])
        self.assertEqual(self._query("check/spice", head=first, code=2)["status"], "ERROR")
        self.assertEqual(self._query("port/console", head=third, since="foreign", code=2)["status"], "ERROR")
        unknown = self._query("port/Console", head=third, code=1)
        self.assertEqual((unknown["rows"], unknown["sources"], unknown["gaps"]),
                         ({}, [], ["target_not_in_current_projection"]))
        self.assertEqual(self._files(), before)

    def test_logical_part_uses_stable_identity_and_declared_dependencies(self):
        before = self._files()
        part = self._query("part/test/load")
        self.assertEqual(set(part["rows"]), {"part/test/load", "model/r"})
        self.assertEqual(part["rows"]["part/test/load"]["value"]["value"], 50)
        self.assertEqual(part["rows"]["part/test/load"]["depends_on"], ["model/r"])
        self.assertEqual({s["reference"] for s in part["sources"]}, {"logic", "r"})
        self.assertIn("target_original_location_not_verified", part["gaps"])
        self.assertNotIn("part/test/src", part["rows"])
        case = self._query("case/test/dc")
        self.assertIn("part/test/src", case["rows"])
        self.assertEqual(self._files(), before)

    def test_port_scope_explicitly_excludes_shared_candidates_and_disjoint_controls(self):
        with closing(sqlite3.connect(self.db)) as db:
            workspace = Workspace(db, self.origin.read_text(encoding="ascii").strip())
            state = workspace.recover()
            task = state["task"]
            policy = json.loads(dict(task.sources)[self.policy])
            policy["locks"] = {}
            policy_text = json.dumps(policy)
            new_policy = Source(self.policy.reference, "unlocked", sha256(policy_text.encode()).hexdigest())
            sources = tuple((source, text) for source, text in task.sources if source != self.policy)
            workspace.replace_task(replace(task, generation=task.generation + 1,
                                           sources=sources + ((new_policy, policy_text),)),
                                   expected=state["pin"])
        head = self._call("show")
        draft = json.loads(self.draft.read_text(encoding="utf-8"))
        requirements = draft["requirements"]
        ports = requirements["ports"]
        del ports["sensor"]
        ports["backup"] = {"instances": ["USART1"], "signals": {"TX": "ALT_TX", "RX": "ALT_RX"},
                           "peer": {"TX": "in", "RX": "out"}}
        requirements["modes"]["run"] = ["console", "backup", "debug"]
        requirements["pullups"] = {}
        self.draft.write_text(json.dumps(draft), encoding="utf-8")

        confirmed, head = self._confirm(head, "shared-resource-query")
        effective = confirmed["configuration"]["effective_requirements"]["ports"]
        self.assertEqual(set(effective["console"]["instances"]) & set(effective["backup"]["instances"]),
                         {"USART1"})
        library = json.loads((ROOT / "examples/control/stm32g030f6p6.json").read_text(encoding="utf-8"))
        functions = library["functions"]

        def candidate_gpios(port):
            return {mux[0] for instance in effective[port]["instances"] for mux in functions[instance].values()}

        self.assertEqual(candidate_gpios("console") & candidate_gpios("backup"), {"PB6", "PB7"})
        self.assertEqual(candidate_gpios("console") & candidate_gpios("debug"), set())
        before = self._files()
        observed = self._query("port/console", head=head)
        self.assertEqual(observed["status"], "OK")
        self.assertEqual(observed["rows"]["port/console"]["assignment"]["instance"], "USART2")
        self.assertIn("cross_port_relations_not_inferred", observed["gaps"])
        self.assertNotIn("backup", json.dumps(observed))
        self.assertNotIn("debug", json.dumps(observed))
        self.assertEqual(self._files(), before)

    def test_task_replacement_does_not_promote_historical_configuration(self):
        _, first = self._confirm(self.initial, "cfg-1")
        with closing(sqlite3.connect(self.db)) as db:
            workspace = Workspace(db, self.origin.read_text(encoding="ascii").strip())
            state = workspace.recover(expected=first["pin"])
            task = state["task"]
            sources = tuple(row for row in task.sources if row[0] != self.policy)
            workspace.replace_task(replace(task, generation=task.generation + 1, sources=sources),
                                   expected=first["pin"])
        active = self._call("show")
        self.assertEqual(active["configuration_status"], "HISTORICAL_CONFIRMATION")
        before = self._files()
        scoped = self._query("port/console", head=active, code=1)
        self.assertEqual((scoped["rows"], scoped["sources"], scoped["comparison"], scoped["gaps"]),
                         ({}, [], None, ["configuration_not_confirmed_for_current_task_revision"]))
        self.assertEqual(self._files(), before)

    def test_approved_logic_edit_reports_actual_target_and_skips_sibling(self):
        after = design("revision-two", value=51)
        ids = ("circuit/test", "part/test/load", "drawing")
        with closing(sqlite3.connect(self.db)) as db:
            workspace = Workspace(db, self.origin.read_text(encoding="ascii").strip())
            state = workspace.recover(expected=self.initial["pin"])
            task = state["task"]
            task = replace(task, generation=task.generation + 1,
                           rules=task.rules + tuple(("logical", key) for key in ids))
            basis = review_text(task, design(), after, operation_id="part-edit",
                                requirement_id="configuration", rationale="approved resistance edit",
                                whitelist=ids)
            source = Source("resistance-review", "2", sha256(basis.encode()).hexdigest())
            task = replace(task, sources=task.sources + ((source, basis),))
            workspace.replace_task(task, expected=state["pin"])
            parent = workspace.recover()
            approved = Approval(parent["pin"], input_digest(after), "part-edit", "configuration",
                                "approved resistance edit", source, ids)
            committed = workspace.commit_logical(after, approved)
        head = self._call("show")
        before = self._files()
        changed = self._query("part/test/load", head=head)
        self.assertEqual(changed["rows"]["part/test/load"]["value"]["value"], 51)
        change, = changed["comparison"]["changes"]
        self.assertEqual(change["id"], "part/test/load")
        self.assertNotEqual(change["before_sha256"], change["after_sha256"])
        self.assertEqual([e["event_id"] for e in changed["comparison"]["events"]],
                         [committed["event"]["event_id"]])
        self.assertEqual(self._query("part/test/src", head=head)["comparison"]["changes"], [])
        self.assertEqual(self._files(), before)

    def test_explicit_lock_reconciles_one_replayed_field_without_leaking_the_draft(self):
        lock_reference = "forgepcb.configuration-lock-intent"

        def confirm(head, draft, operation):
            self.draft.write_text(json.dumps(draft), encoding="utf-8")
            return self._confirm(head, operation)

        def cold(head):
            with closing(sqlite3.connect(f"{self.db.resolve().as_uri()}?mode=ro", uri=True)) as db:
                return Workspace(db, self.origin.read_text(encoding="ascii").strip()).recover(
                    expected=head["pin"])

        draft = json.loads(self.draft.read_text(encoding="utf-8"))
        draft["locks"] = {"console": "USART2", "sensor": "I2C1"}
        confirmed, locked_head = confirm(self.initial, draft, "intent")
        before_query = self._files()
        report = self._query("port/console", head=locked_head)
        self.assertEqual(self._files(), before_query)
        state = cold(locked_head)
        self.assertEqual(report["status"], "OK")
        self.assertEqual(report["rows"]["port/console"]["resource_lock"]["instance"], "USART2")
        local, = [basis for basis in report["sources"] if basis["reference"] == lock_reference]
        self.assertEqual(local, {
            "reference": lock_reference, "revision": self.initial["revision"],
            "sha256": digest(draft), "locator": "/locks/console",
            "basis": "workspace_confirmation", "event_id": confirmed["event"]["event_id"]})
        self.assertIn(asdict(self.library) | {"locator": "/functions/USART2/TX"}, report["sources"])

        ordinary_draft = deepcopy(draft)
        ordinary_draft.pop("locks")
        ordinary_draft["checks"]["spice"] = "AUTO"
        ordinary, inherited_head = confirm(locked_head, ordinary_draft, "ordinary")
        before_query = self._files()
        inherited_report = self._query("port/console", head=inherited_head)
        self.assertEqual(self._files(), before_query)
        self.assertEqual(inherited_report["status"], "OK")
        self.assertEqual(inherited_report["rows"], report["rows"])
        self.assertIn(local, inherited_report["sources"])
        self.assertNotIn("workspace_lock_intent_source_unverified", inherited_report["gaps"])
        self.assertEqual(inherited_report["comparison"]["events"], [])

        restated_draft = deepcopy(draft)
        restated_draft["checks"]["spice"] = "MANUAL"
        restated, restated_head = confirm(inherited_head, restated_draft, "same-lock")
        self.assertNotEqual(restated["event"]["event_id"], local["event_id"])
        before_query = self._files()
        restated_report = self._query("port/console", head=restated_head)
        self.assertEqual(self._files(), before_query)
        self.assertEqual(restated_report["rows"], report["rows"])
        self.assertEqual(restated_report["comparison"]["changes"], [])
        self.assertEqual(restated_report["comparison"]["events"], [])
        restated_local, = [basis for basis in restated_report["sources"] if basis["reference"] == lock_reference]
        self.assertEqual(restated_local, local)
        for scoped in (report, inherited_report, restated_report):
            self.assertNotIn("sensor", json.dumps(scoped))
            self.assertNotIn("I2C1", json.dumps(scoped))

        # Lose either the authoritative transaction or its exact field. The
        # query must not accept the already-present projected lock as proof.
        latest = cold(restated_head)
        no_transaction = latest | {"evidence": tuple(item for item in latest["evidence"]
                                                     if item != state["evidence"][-1])}
        duplicated = latest | {"evidence": (*latest["evidence"], state["evidence"][-1])}
        wrong_field = deepcopy(state["evidence"][-1])
        wrong_field["payload"]["draft"]["locks"]["console"] = "USART1"
        intermediate_index, = [index for index, row in enumerate(latest["versions"]) if
                               row["event"] is not None and row["event"].event_id == ordinary["event"]["event_id"]]
        interrupted = deepcopy(latest["versions"][intermediate_index])
        logical = interrupted["inputs"]["logical"]
        interrupted_config = json.loads(logical.configuration)
        del interrupted_config["resource_locks"]["console"]
        interrupted["inputs"]["logical"] = replace(logical, configuration=canonical(interrupted_config))
        interrupted_state = latest | {"versions": (*latest["versions"][:intermediate_index], interrupted,
                                                   *latest["versions"][intermediate_index + 1:])}
        for unsupported in (no_transaction, duplicated, interrupted_state,
                            state | {"evidence": (*state["evidence"][:-1], wrong_field)}):
            observed = query(unsupported, target="port/console")
            self.assertEqual(observed["status"], "OK")
            self.assertIsNone(observed["rows"]["port/console"]["lock"])
            self.assertIsNone(observed["rows"]["port/console"]["resource_lock"])
            self.assertEqual(observed["rows"]["port/console"]["assignment"]["instance"], "USART2")
            self.assertIn("workspace_lock_intent_source_unverified", observed["gaps"])
            self.assertNotIn(lock_reference, json.dumps(observed["sources"]))
        self.assertEqual(self._files(), before_query)


if __name__ == "__main__":
    unittest.main()
