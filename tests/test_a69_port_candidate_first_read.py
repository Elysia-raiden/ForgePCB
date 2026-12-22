"""Public synthetic tests of the A50 authority boundary for a cold first read."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic_ns
from unittest import TestCase
from unittest.mock import patch

from forgepcb import port_candidate_resume as resume
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_object_facts import FactCut
from forgepcb.port_candidate_dependencies import CandidateScope, read as read_candidate
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transactions import Workspace
from test_a50_port_candidate_resume import ALLOWED_PORTS, CANDIDATE, TARGET, counted, grant, load, write
from test_configuration_cli import ROOT, prepare_fixture


REQUEST = {"target": TARGET, "candidate": CANDIDATE}
EXTERNAL = "test:unbound-external-input"


class FirstFixture:
    def __init__(self, test, *, overlap=True):
        self.test = test
        scratch = TemporaryDirectory()
        test.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.db, self.origin = self.work / "workspace.sqlite", self.work / "origin.txt"
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(("FORGEPCB_", "PYTHON"))}
        self.env.update(TEMP=str(self.work), TMP=str(self.work))
        originals = self.work / "originals"
        _, self.library = prepare_fixture(originals, lock="USART1" if overlap else "USART2")
        bundle = load(originals / "bundle.json")
        draft = load(originals / "ready.json")
        draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        # A legally registered task original is not by itself a target link.
        unbound = "Independent external declaration, not a link to a board endpoint.\n"
        self.external = Source(EXTERNAL, "1", sha256(unbound.encode()).hexdigest())
        bundle["task"]["sources"].append([asdict(self.external), unbound])
        self.bundle = bundle
        self.head = self.cli("init", "--bundle", write(self.work / "bundle.json", bundle))
        self.confirm("initial", draft)
        self.locked = draft | {"locks": {"sensor": "I2C2"}}
        self.lock = self.confirm("first-sensor-lock", self.locked)
        self.confirm("unrelated-check", self.locked | {"checks": {"spice": "AUTO"}})
        self.service = ConfigurationService._locate(self.db, self.origin)

    def raw_cli(self, verb, *args, root=ROOT):
        return subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", verb,
                               "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
                              cwd=root, env=self.env, capture_output=True, timeout=30)

    def cli(self, verb, *args):
        result = self.raw_cli(verb, *args)
        self.test.assertEqual((result.returncode, result.stderr), (0, b""), result.stdout)
        return json.loads(result.stdout)

    def confirm(self, operation, draft):
        path = write(self.work / (operation + ".json"), draft)
        options = ("--pin", self.head["pin"], "--draft", path)
        trial = self.cli("preview", *options)
        self.test.assertIs(trial["can_confirm"], True)
        result = self.cli("confirm", *options, "--operation-id", operation, "--actor", "public fixture operator",
                          "--preview-digest", trial["preview_digest"])
        self.head = self.cli("show")
        self.test.assertEqual((result["state"], result["event"]), ("COMMITTED", self.head["events"][-1]))
        return result["event"]

    def scope(self):
        observed = self.cli("show", "--pin", self.head["pin"])
        self.test.assertEqual(observed, self.head)
        cut = FactCut(observed["project_id"], observed["pin"], observed["revision"], observed["generation"],
                      "run", observed["event_checkpoint"])
        return CandidateScope(self.origin.read_text(encoding="ascii").strip(),
                              cut, TARGET, CANDIDATE, self.library)

    def replace_premise(self):
        task = deepcopy(self.bundle["task"])
        task["generation"] = self.head["generation"] + 1
        task["requirements"][0][1] = "Independent next premise leaves the former configuration historical."
        result = self.cli("replace-task", "--pin", self.head["pin"], "--task",
                          write(self.work / "next-premise.json", task))
        self.test.assertEqual(result["state"], "REBOUND")
        self.head = self.cli("show")
        self.test.assertEqual(self.head["configuration_status"], "HISTORICAL_CONFIRMATION")

    def stable_workspace(self):
        # Compare all transaction artifacts without conflating the synthetic authored inputs.
        return {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.work.iterdir()
                if p.is_file() and p.suffix != ".json"}


def reconstruct_baseline(packet, mode):
    cursor = packet["cursor"]
    return dict(state="BASELINE", status="OK", reason=None, head=cursor | {"mode": mode},
                baseline=packet["baseline"], changes=[], total_changes=0,
                remaining_changes=0, next_page=None, cursor=cursor)


def standalone(fixture, scope):
    call = grant(scope)

    def callback(workspace, proposal):
        if proposal == scope and workspace.origin == scope.workspace_origin:
            return call(workspace).candidate
        return None

    baseline = counted(lambda: fixture.service.changes(expected_pin=scope.cut.pin, scope=(TARGET,),
                                                       since=None, page=None, limit=50))
    candidate = counted(lambda: read_candidate(fixture.service, expected_pin=scope.cut.pin, target=TARGET,
                                               candidate=CANDIDATE, authorize=callback))
    return baseline, candidate


class FirstPacketTests(TestCase):
    def test_complete_first_packet_matches_both_independent_reads_on_each_arm(self):
        for overlap in (True, False):
            with self.subTest(overlap=overlap):
                f = FirstFixture(self, overlap=overlap)
                scope = f.scope()
                pin = scope.cut.pin
                before = f.stable_workspace()
                actual, recoveries, allocations = counted(lambda: resume.read_initial(f.service, REQUEST,
                                                                                      authorize=grant(scope)))
                (native, read_a, history_a), (selected, read_b, history_b) = standalone(f, scope)
                self.assertEqual(set(actual), {"state", "baseline", "selected", "cursor"})
                self.assertEqual(actual["state"], "BASELINE")
                self.assertEqual(reconstruct_baseline(actual, scope.cut.mode), native)
                self.assertEqual(actual["selected"], selected)
                self.assertEqual(f.cli("changes", "--pin", pin, "--scope", TARGET), native)
                self.assertEqual((recoveries, allocations, read_a + read_b, history_a + history_b), (2, 6, 3, 9))
                self.assertEqual(selected["cut"], asdict(scope.cut))
                self.assertEqual(actual["cursor"]["scope"], [TARGET])
                self.assertEqual(actual["cursor"]["generation"], scope.cut.generation)
                self.assertEqual(actual["cursor"]["workspace_pin"], pin)
                lock = selected["target"]["lock"]
                self.assertEqual((lock["instance"], lock["source"]["event_id"], lock["source"]["locator"]),
                                 ("I2C2", f.lock["event_id"], "/locks/sensor"))
                self.assertEqual(selected["target"]["pullups_ohm"], {"SCL": 4700, "SDA": 4700})
                self.assertEqual({key: (val["gpio"], val["pad"])
                                  for key, val in selected["target"]["assignment"]["signals"].items()},
                                 {"SCL": ("PA11", "16"), "SDA": ("PA12", "17")})
                candidate = selected["candidate"]
                self.assertEqual(candidate["instance"], "I2C1")
                self.assertEqual(candidate["source"], asdict(f.library))
                self.assertEqual(candidate["signals"]["SCL"]["function_locator"], "/functions/I2C1/SCL")
                self.assertEqual(candidate["signals"]["SCL"]["pad_locator"], "/pads/20")
                if overlap:
                    self.assertEqual(selected["dependency"]["state"], "DIRECT_OVERLAP")
                    peer, = selected["dependency"]["intersections"]
                    self.assertEqual((peer["object_id"], peer["instance"]), ("port/console", "USART1"))
                    self.assertEqual({(r["candidate_role"], r["role"], r["pin"]["gpio"], r["pin"]["pad"])
                                      for r in peer["pad_matches"]},
                                     {("SCL", "TX", "PB6", "20"), ("SDA", "RX", "PB7", "1")})
                else:
                    self.assertEqual(selected["dependency"],
                                     {"state": "NO_DIRECT_OVERLAP_IN_SCOPE", "mode": "run", "intersections": []})
                self.assertIn("bus_level_and_receiver_limits_unverified", selected["limitations"])
                self.assertIn("native_and_circuit_relations_not_recorded", selected["target"]["public_query_gaps"])
                query = f.cli("query", "--pin", pin, "--target", TARGET)
                facts = f.cli("facts", "--pin", pin, "--target", TARGET)
                self.assertIn("cross_port_relations_not_inferred", query["gaps"])
                for ordinary in (query, facts):
                    self.assertNotIn("port/console", canonical(ordinary))
                    self.assertNotIn(EXTERNAL, canonical(ordinary))
                self.assertNotIn(EXTERNAL, canonical(actual))
                self.assertNotIn("port/debug", canonical(actual))
                self.assertEqual(f.stable_workspace(), before)

    def check_refusal(self, result, reason, state="HOLD"):
        self.assertEqual(result, {"state": state, "reason": reason, "cursor": None})

    def test_invalid_or_retired_permission_discards_entire_packet(self):
        f = FirstFixture(self)
        scope = f.scope()
        allowed = grant(scope)
        before = f.stable_workspace()
        for callback, request, reason in (
            (None, REQUEST, "task_authority_unavailable"),
            (grant(scope, ports=ALLOWED_PORTS - {"console"}), REQUEST, "complete_current_mode_disclosure_not_authorized"),
            (allowed, REQUEST | {"expected_pin": scope.cut.pin}, "task_request_invalid"),
            (allowed, REQUEST | {"target": "port/console"}, "task_selection_not_authorized"),
            (grant(replace(scope, cut=replace(scope.cut, generation=scope.cut.generation - 1))),
             REQUEST, "task_cut_mismatch"),
            (grant(scope, expiry=monotonic_ns() - 1), REQUEST, "task_authority_expired"),
        ):
            with self.subTest(reason=reason):
                self.check_refusal(resume.read_initial(f.service, request, authorize=callback), reason)
        self.check_refusal(resume.read(f.service, REQUEST, authorize=allowed), "task_request_invalid")
        calls = []

        def withdrawn(workspace):
            calls.append(1)
            return allowed(workspace) if len(calls) == 1 else None

        self.check_refusal(resume.read_initial(f.service, REQUEST, authorize=withdrawn), "task_authority_unavailable")
        self.assertEqual(calls, [1, 1])
        retired = Event()
        calls.clear()
        recover = Workspace.recover

        def closes_at_last_recovery(workspace, **kw):
            state = recover(workspace, **kw)
            calls.append(state["pin"])
            if len(calls) == 2:
                retired.set()
            return state

        with patch.object(Workspace, "recover", closes_at_last_recovery):
            result = resume.read_initial(f.service, REQUEST, authorize=grant(scope, retirement=retired))
        self.check_refusal(result, "task_authority_retired")
        self.assertEqual(calls, [scope.cut.pin, scope.cut.pin])
        self.assertEqual(f.stable_workspace(), before)

    def test_first_cursor_continues_then_task_move_rejects_old_reads(self):
        f = FirstFixture(self)
        original = f.scope()
        packet = resume.read_initial(f.service, REQUEST, authorize=grant(original))
        self.assertEqual(packet["state"], "BASELINE")
        request = REQUEST | {"since": packet["cursor"]}
        f.confirm("another-unrelated-check", f.locked)
        current = f.scope()
        permitted = grant(current)
        self.check_refusal(resume.read_initial(f.service, REQUEST, authorize=grant(original)), "task_workspace_pin_mismatch")
        before = f.stable_workspace()
        delta = resume.read(f.service, request, authorize=permitted)
        self.assertEqual((delta["state"], delta["changes"], delta["cursor"]["sequence"]), ("CONTEXT", [], 4))
        native = f.service.changes(expected_pin=current.cut.pin, scope=(TARGET,), since=packet["cursor"], limit=50)
        self.assertEqual((delta["changes"], delta["cursor"]), (native["changes"], native["cursor"]))
        self.assertEqual(delta["selected"]["dependency"], packet["selected"]["dependency"])
        self.assertEqual(f.stable_workspace(), before)
        calls, moved = [], []

        def moves_during_delivery(workspace):
            calls.append(1)
            if len(calls) == 2:
                f.replace_premise()
                moved.append(f.stable_workspace())
            return permitted(workspace)

        self.check_refusal(resume.read_initial(f.service, REQUEST, authorize=moves_during_delivery),
                           "task_workspace_pin_mismatch")
        self.assertEqual(calls, [1, 1])
        current_authority = grant(f.scope())
        self.check_refusal(resume.read(f.service, request, authorize=current_authority),
                           "change_cursor_task_premise_changed", "REBUILD")
        self.check_refusal(resume.read_initial(f.service, REQUEST, authorize=current_authority),
                           "task_current_baseline_unverified")
        self.assertEqual(moved, [f.stable_workspace()])
