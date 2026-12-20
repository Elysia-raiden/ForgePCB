"""One independently authored synthetic Workspace across the real A10 mapped and CLI lanes."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from os import environ
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import boundary, configuration_compare, logical_direction_review as direction
from forgepcb.boundary_questions import ActionRequest
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical, digest
from forgepcb.resource_conflicts import PortLock
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from forgepcb.workbench_decisions import milestone_direction_reader
from forgepcb.workbench_gui import Workbench
from test_a10_configuration_seed import prepare_seed_fixture
from test_a10_logical_direction_followup import retained_fixture_authorize
from test_configuration_cli import ROOT


_TARGET = "port/console"
_CUT = ("project_id", "pin", "revision", "generation", "event_checkpoint")
_OPTION = "independently-registered-sensor-alternate"


def _registered(reference, revision, doc):
    raw = canonical(doc)
    return Source(reference, revision, sha256(raw.encode("utf-8")).hexdigest()), raw


def _originals(folder):
    bundle_file, old_draft, old_policy, library = prepare_seed_fixture(folder)
    bundle = json.loads(bundle_file.read_text(encoding="utf-8"))
    task = decode(TaskPackage, bundle["task"])
    sources = dict(task.sources)
    policy_doc = json.loads(sources.pop(old_policy))
    policy_doc["locks"] = {"debug": "SWD"}
    policy, raw = _registered(old_policy.reference, "composed-debug-policy-1", policy_doc)
    sources[policy] = raw
    old_seed, = [source for source in sources if source.reference == "forgepcb.configuration-seed"]
    seed_doc = json.loads(sources.pop(old_seed))
    seed, raw = _registered(old_seed.reference, "composed-editor-seed-1", seed_doc | {"policy": asdict(policy)})
    sources[seed] = raw

    # Freeze both design alternatives independently of preview, committed
    # receipt, rendered facts, and returned advice.
    reference = json.loads(old_draft.read_text(encoding="utf-8"))
    reference["requirements"]["ports"]["console"]["instances"] = ["USART2"]
    reference["requirements"]["ports"]["sensor"]["instances"] = ["I2C1"]
    reference["locks"] = {"console": "USART2"}
    alternate = deepcopy(reference["requirements"])
    alternate["ports"]["sensor"]["instances"] = ["I2C2"]
    objective, raw = _registered(direction.OBJECTIVE_REFERENCE, "composed-pad-reserve-1", dict(
        format=direction.OBJECTIVE_FORMAT, goal_id="configuration",
        port="sensor", pads=["1", "20"], alternative_sha256=digest(alternate)))
    sources[objective] = raw
    bundle["task"] = encode(replace(task, sources=tuple(sources.items())))
    bundle_file.write_text(canonical(bundle), encoding="utf-8")
    return bundle_file, reference, alternate, objective, policy, json.loads(sources[library])


def _retain_direction(path, initial, current, reference, alternate, objective, policy, library):
    project, revision, pin = (current[k] for k in ("project_id", "revision", "pin"))
    requirements = reference["requirements"]
    source = library["source"]
    pinout = Source(source["url"], source["revision"], source["sha256"])
    authored_locks = (
        PortLock("console", "USART2", digest(requirements),
                 Source("forgepcb.configuration-lock-intent", initial["revision"], digest(reference)),
                 "/locks/console"),
        PortLock("debug", "SWD", digest(requirements), policy, "/locks/debug"),
    )
    case = configuration_compare.CaseEvidence(digest(alternate), tuple(
        replace(lock, requirements_sha256=digest(alternate)) for lock in authored_locks))
    actions = tuple(ActionRequest("composed-review-" + mode, boundary.ReviewInterface(
        boundary.ActionScope(project, revision, mode), "sensor")) for mode in ("reset", "run"))
    authority = configuration_compare.ComparisonAuthority(
        project, revision, digest(library), pinout, requirements, digest(requirements), authored_locks,
        actions, (case,))
    limits = boundary.Boundary(project, revision, (boundary.Fact(
        "protection", "exposure:sensor", "internal", "confirmed", "composed:independent-boundary-original",
        "synthetic-boundary-owner", ("reset", "run"), "interface-selection", "before-advice"),))
    basis = direction.Basis(pin, current["generation"], objective, authority, limits,
                            configuration_compare.Candidate(_OPTION, "MODEL", alternate))
    event, = current["events"]  # Actual independent CLI journal read, not a UI locator or prior advice.
    cause = direction.Cause("MILESTONE", "commit/" + event["event_id"], digest(event), pin)
    path.write_text(canonical(dict(project_id=project, pin=pin, basis=asdict(basis),
                                   causes=[asdict(cause)])), encoding="utf-8")


def _host(store, path):
    if not path.is_file():
        return None
    retained = json.loads(path.read_bytes())
    return retained_fixture_authorize(store, retained)


@contextmanager
def _window(root, db, origin, host_file):
    try:
        root.geometry("720x530")
        window = Workbench(root, ConfigurationService.open,
                           direction_reader=milestone_direction_reader(
                               authorize=lambda store: _host(store, host_file)))
        root.update()
        if not window.open_workspace(db, origin):
            raise AssertionError(window.status.get())
        yield window
    finally:
        try:
            root.update_idletasks()
        finally:
            root.destroy()


def _views(window):
    window.tabs.select(window.data_page)
    window.query_target_value.set(_TARGET)
    window.root.update()
    window.fact_button.invoke()
    window.root.update()
    assert window.query_result.winfo_viewable()
    facts = window.query_result.get("1.0", "end-1c")

    window.tabs.select(window.decision_page)
    window.root.update()
    window.decision_view.buttons["direction"].invoke()
    window.root.update()
    assert window.decision_view.detail.winfo_viewable()
    return dict(cut={key: window.snapshot[key] for key in _CUT}, facts=facts,
                direction=window.decision_view.detail.get("1.0", "end-1c"),
                events=window.snapshot["events"])


class A10ComposedWorkspaceTests(TestCase):
    def _call(self, db, origin, action, *args):
        reply = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(db), "--origin", str(origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=35)
        self.assertEqual((reply.returncode, reply.stderr), (0, ""), reply.stdout)
        self.assertEqual(len(reply.stdout.splitlines()), 1, reply.stdout)
        return json.loads(reply.stdout)

    def _mapped(self):
        try:
            import tkinter as tk
            return tk.Tk()
        except (ImportError, RuntimeError) as error:
            message = str(error)
        except tk.TclError as error:
            message = str(error)
        if environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
            self.fail(f"required mapped Tk display unavailable: {message}")
        self.skipTest(f"mapped Tk display unavailable: {message}")

    def _edit(self, window, port, instances, lock):
        window.port.set(port)
        window.port.event_generate("<<ComboboxSelected>>")
        window.root.update()
        window.instances.selection_clear(0, "end")
        for index, instance in enumerate(window.options[port]):
            if instance in instances:
                window.instances.selection_set(index)
        window.instances.event_generate("<<ListboxSelect>>")
        window.lock.set(lock)
        window.lock.event_generate("<<ComboboxSelected>>")
        window.root.update()
        window.apply_button.invoke()
        window.root.update()

    def _disk(self, paths):
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths.iterdir()}

    def test_real_seed_confirm_facts_and_hosted_direction_share_cold_workspace_cut(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            db_dir = root / "独立合成工程"
            db_dir.mkdir()
            db, anchor = db_dir / "logical.sqlite", db_dir / "origin.txt"
            host = root / "retained-host-authority.json"
            bundle_file, reference, alternate, objective, policy, library = _originals(root / "sources")
            self._call(db, anchor, "init", "--bundle", bundle_file)
            initial = self._call(db, anchor, "show")
            unopened = self._disk(db_dir)
            with _window(self._mapped(), db, anchor, host) as window:
                window.tabs.select(window.edit_page)
                window.root.update()
                self.assertIsNone(window.draft)
                self.assertTrue(window.seed_button.instate(("!disabled",)))
                window.seed_button.invoke()
                window.root.update()
                self.assertEqual(window.draft["requirements"]["ports"]["sensor"]["instances"], ["I2C1", "I2C2"])
                self.assertEqual(window.draft["checks"], {})
                self.assertNotIn("locks", window.draft)
                self._edit(window, "console", ("USART1", "USART2"), "USART1")
                self._edit(window, "sensor", ("I2C1", "I2C2"), "I2C1")
                window.preview_button.invoke()
                window.root.update()
                self.assertEqual(window.preview_result["status"], "CONFLICT")
                pad = next(row for row in window.preview_result["conflicts"]
                           if row["code"] == "pad" and row["resource"] == "20")
                self.assertEqual({(side["port"], side["instance"]) for side in pad["sides"]},
                                 {("console", "USART1"), ("sensor", "I2C1")})
                self.assertTrue(window.confirm_button.instate(("disabled",)))
                self.assertEqual(self._disk(db_dir), unopened)

                self._edit(window, "console", ("USART2",), "USART2")
                self._edit(window, "sensor", ("I2C1",), "")
                window.tabs.select(window.feature_page)
                window.root.update()
                window.check.set("spice")
                window.check.event_generate("<<ComboboxSelected>>")
                window.root.update()
                window.policy.set("关闭")
                window.policy.event_generate("<<ComboboxSelected>>")
                window.root.update()
                window.tabs.select(window.edit_page)
                window.root.update()
                window.preview_button.invoke()
                self.assertIsNotNone(window.candidate)
                self.assertEqual(window.candidate.draft, reference)
                window.actor_text.set("合成图形操作者")
                window.confirm_button.invoke()
                window.root.update()
                self.assertIsNone(window.pending)
                self.assertTrue(window.confirm_button.instate(("disabled",)))
                window.confirm_button.invoke()  # No second configured event or adoption.

                current = self._call(db, anchor, "show")
                self.assertEqual(current["pin"], window.snapshot["pin"])
                engineering_event, = current["events"]
                self.assertEqual(engineering_event["changed_ids"], ["configuration"])
                self.assertEqual(engineering_event["parent_revision"], initial["revision"])
                self.assertEqual(current["last_confirmation"]["confirmation"]["actor"], "合成图形操作者")
                self.assertEqual(current["configuration"]["resource_locks"]["console"]["instance"], "USART2")
                self.assertEqual(current["configuration"]["checks"]["spice"]["execution"], "DISABLED")
                stable = self._disk(db_dir)
                _retain_direction(host, initial, current, reference, alternate, objective, policy, library)
                seen = _views(window)

            args = ("--pin", current["pin"], "--target", _TARGET, "--limit", "16")
            topology = self._call(db, anchor, "facts", *args, "--format", "topology")
            text = self._call(db, anchor, "facts", *args, "--format", "text")
            self.assertEqual(topology["status"], "PARTIAL")
            self.assertIsNone(topology["next_page"])
            self.assertEqual((text["cut"], text["selection_sha256"]),
                             (topology["cut"], topology["selection_sha256"]))
            self.assertEqual({key: topology["cut"][key] for key in _CUT}, seen["cut"])
            self.assertIn(text["text"], seen["facts"])
            self.assertTrue(topology["gaps"])  # Selected logical facts, not closed coverage.
            rows = [dict(item["fields"]) for item in topology["items"] if item["kind"] == "endpoint"]
            self.assertEqual({(row["terminal"], row["net"], row["pad"]) for row in rows},
                             {("RX", "CON_RX", "10"), ("TX", "CON_TX", "9")})
            lock, = [dict(row["fields"]) for row in topology["items"] if row["kind"] == "lock"]
            self.assertEqual((lock["instance"], lock["locator"], lock["confirmation_event"], lock["source_sha256"]),
                             ("USART2", "/locks/console", engineering_event["event_id"], digest(reference)))
            for token in ("方向建议：建议重新比较", _OPTION, "空闲目标焊盘：1、20",
                          "commit/" + engineering_event["event_id"], digest(engineering_event), current["pin"],
                          "处理状态：未核", "不授权采用、派发或送审"):
                self.assertIn(token, seen["direction"])
            self.assertEqual(self._disk(db_dir), stable)

            # Fresh process creates a new real Tk window and opens by the same
            # independent anchor. No GUI state or prior advice goes in.
            script = """
import json, sys
from pathlib import Path
import tkinter as tk
sys.path.insert(0, str(Path.cwd() / "tests"))
from test_a10_composed_workspace import _views, _window
db, origin, authorization = map(Path, sys.argv[1:])
with _window(tk.Tk(), db, origin, authorization) as window:
    result = _views(window)
print(json.dumps(result, ensure_ascii=True))
"""
            reopened = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", script, str(db), str(anchor),
                                       str(host)], cwd=ROOT, capture_output=True, encoding="utf-8", timeout=45)
            self.assertEqual((reopened.returncode, reopened.stderr), (0, ""), reopened.stdout)
            self.assertEqual(json.loads(reopened.stdout), json.loads(canonical(seen)))
            self.assertEqual(self._disk(db_dir), stable)
            self.assertEqual(set(stable), {"logical.sqlite", "origin.txt"})
