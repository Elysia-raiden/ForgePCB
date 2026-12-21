"""A48, fixed synthetic fixtures and cold real Workspace host consumption."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import resources
from forgepcb.circuit_evidence import Part
from forgepcb.configuration_service import ConfigurationService
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.logical_object_facts import FactCut
from forgepcb.port_candidate_dependencies import CandidateAccess, CandidateScope, read
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import LogicalDesign, decode, encode
from forgepcb.transactions import Workspace
from test_configuration_cli import ROOT, prepare_fixture


def put(path, data):
    path.write_text(canonical(data), encoding="utf-8")
    return path


def get(path):
    return json.loads(path.read_bytes())


class Fixture:
    def __init__(self, test, name, variant):
        self.test = test
        capture = os.environ.get("FORGEPCB_A48_TEST_RECORD")
        if capture:
            self.root = Path(capture) / name
            self.root.mkdir(parents=True, exist_ok=False)
        else:
            temp = TemporaryDirectory()
            test.addCleanup(temp.cleanup)
            self.root = Path(temp.name)
        self.inputs, self.outputs = self.root / "public-inputs", self.root / "measure"
        self.outputs.mkdir()
        self.work = self.root / "project"
        self.work.mkdir()
        self.db, self.origin = self.work / "workspace.sqlite", self.work / "origin"
        self.ledger_path = self.work / "unused-verify-budget.sqlite"
        self.ledger = Ledger.create(self.ledger_path, Budget("demo", "A48-synthetic", 2, 10000, 0, 10))
        self.rows = []
        self.phase = "fixture-authoring"
        self.env = {k:v for k,v in os.environ.items() if not k.startswith(("PYTHON", "FORGEPCB_"))}
        self.env.update(TEMP=str(self.root), TMP=str(self.root))
        self.policy, self.library = prepare_fixture(self.inputs, lock="USART1" if variant in ("a47", "alias") else "USART2")
        self.bundle = get(self.inputs / "bundle.json")
        self.draft = get(self.inputs / "ready.json")
        req = self.draft["requirements"]
        req["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        self.peer = "console"
        if variant == "alias":
            self.peer = "telemetry"
            req["ports"][self.peer] = req["ports"].pop("console")
            req["modes"]["run"] = [self.peer if p == "console" else p for p in req["modes"]["run"]]
            old = asdict(self.library)
            (pair,) = [r for r in self.bundle["task"]["sources"] if r[0] == old]
            lib = json.loads(pair[1])
            lib["functions"]["USART1"]["TX"][0] = "PB4"
            lib["functions"]["USART1"]["RX"][0] = "PB8"
            # The same valid structured source, with different formatting and
            # top-level order, demonstrates that offsets/lines aren't the API.
            text = json.dumps(lib, ensure_ascii=False, indent=1, sort_keys=True)
            self.library = replace(self.library, revision="a48-alias", sha256=sha256(text.encode()).hexdigest())
            pair[:] = [asdict(self.library), text]
            self.draft["library"] = asdict(self.library)
            old = asdict(self.policy)
            (pair,) = [r for r in self.bundle["task"]["sources"] if r[0] == old]
            policy = json.loads(pair[1])
            policy["locks"] = {"telemetry":"USART1"}
            policy["library"] = self.draft["library"]
            text = canonical(policy)
            self.policy = replace(self.policy, revision="a48-alias", sha256=sha256(text.encode()).hexdigest())
            pair[:] = [asdict(self.policy), text]
        elif variant == "controller":
            self.peer = "aux_sync"
            req["ports"][self.peer] = dict(instances=["I2C1"], signals={"SCL":"AUX_SCL", "SDA":"AUX_SDA"},
                                           peer={"SCL":"od", "SDA":"od"})
            req["modes"]["run"].append(self.peer)
            req["pullups"].update(AUX_SCL=4700,AUX_SDA=4700)
        elif variant == "inactive":
            req["modes"]["run"].remove("sensor")
            req["modes"]["standby"] = ["sensor"]
        elif variant == "fixed":
            req["fixed"]["20"] = "LOCAL_GUARD"

        if variant == "a47":
            logical = decode(LogicalDesign, self.bundle["logical"])
            seed, = logical.circuits
            parts = tuple(Part(f"load{i:02d}", "r", 50, "ohm", (("p","A48_UNRELATED_BIG"),("n","return")))
                          for i in range(48))
            text = canonical([asdict(p) for p in parts])
            original = Source("a48:irrelevant-bank", "1", sha256(text.encode()).hexdigest())
            bank = replace(seed,id="unrelated_bank",reference="return",parts=parts,source=original,locator="/parts")
            self.bundle["logical"] = encode(replace(logical,circuits=(*logical.circuits,bank)))
            self.bundle["task"]["sources"].append([asdict(original),text])

        first = self.cli("init", "--bundle", put(self.inputs / "authored.json", self.bundle))
        self.head = first
        if variant == "a47":
            self.confirm(self.draft,"configured-unlocked")
            self.old_pin = self.head["pin"]
        self.draft["locks"] = {"sensor":"I2C2"}
        self.lock = self.confirm(self.draft,"first-sensor-lock")
        if variant == "a47":
            self.confirm(self.draft | {"checks":{"spice":"AUTO"}}, "reassert-with-unrelated-change")
        self.phase = "independent-pin"
        fresh = self.cli("show", "--pin", self.head["pin"])
        test.assertEqual(fresh, self.head)
        test.assertEqual(fresh["configuration_status"], "CONFIRMED_CURRENT")
        self.service = ConfigurationService.open(self.db, self.origin, expected_pin=fresh["pin"])
        self.scope = CandidateScope(self.origin.read_text(encoding="ascii").strip(),
            FactCut(fresh["project_id"],fresh["pin"],fresh["revision"],fresh["generation"],"run",fresh["event_checkpoint"]),
            "port/sensor", "I2C1", self.library)
        self.phase = "readonly-control"

    def record(self, label, stdout, stderr=0):
        self.rows.append(dict(label=label, phase=self.phase, stdout=len(stdout), stderr=stderr))
        filename = self.outputs / f"{len(self.rows):03d}-{label}.json"
        filename.write_bytes(stdout)
        put(self.root / "trace.json", self.rows)

    def cli(self, action, *params):
        process = subprocess.run([sys.executable,"-X","utf8","-B","-m","forgepcb","config",action,
            "--db",str(self.db),"--origin",str(self.origin),*map(str,params)], cwd=ROOT, env=self.env,
            capture_output=True, timeout=30)
        self.record(action,process.stdout,len(process.stderr))
        self.test.assertEqual((process.returncode,process.stderr),(0,b""),process.stdout)
        return json.loads(process.stdout)

    def confirm(self, draft, label):
        path = put(self.inputs / (label+".json"), draft)
        args = ("--pin",self.head["pin"],"--draft",path)
        trial = self.cli("preview",*args)
        self.test.assertTrue(trial["can_confirm"],trial)
        receipt = self.cli("confirm",*args,"--preview-digest",trial["preview_digest"],"--operation-id",label,
                           "--actor","independent synthetic A48 operator")
        self.head = self.cli("show")
        self.test.assertEqual((receipt["state"],self.head["events"][-1]),("COMMITTED",receipt["event"]))
        return receipt

    def auth(self, workspace, proposal):
        # Independent fixture owner holds this exact cut/library and selected
        # tuple from confirmed inputs; a proposal does not create a grant.
        if proposal != self.scope or workspace.origin != self.scope.workspace_origin:
            return None
        return CandidateAccess(workspace,self.scope,True,True)

    def read(self, label, *, pin=None, candidate="I2C1", authorize=True):
        lane = self.auth if authorize is True else authorize
        result = read(self.service,expected_pin=pin or self.head["pin"],target="port/sensor",
                      candidate=candidate,authorize=lane)
        self.record(label,(canonical(result)+"\n").encode())
        return result

    def stable(self):
        return ({p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in self.work.iterdir() if p.is_file()},
                self.ledger.audit())

    def rebind(self):
        task = deepcopy(self.bundle["task"])
        task["generation"] = self.head["generation"]+1
        task["requirements"][0][1] = "A48 independent new premise"
        self.phase = "failure-fixture-write"
        moved = self.cli("replace-task","--pin",self.head["pin"],"--task",put(self.inputs/"changed-task.json",task))
        self.test.assertEqual(moved["state"],"REBOUND")
        self.phase = "readonly-control"


class CandidateDependenciesTests(TestCase):
    def denied(self, reply):
        self.assertEqual((reply["state"],reply["candidate"],reply["dependency"]),("PARTIAL",None,{"state":"UNKNOWN"}))
        body = canonical(reply)
        for private in ("port/console", "PB6", "PB7", "/functions/I2C1", "intersections", "USART1"):
            self.assertNotIn(private,body)
        self.assertEqual(reply["target"]["lock"]["instance"],"I2C2")

    def test_a47_first_lock_and_private_direct_occupancy_from_one_candidate(self):
        f = Fixture(self,"a47","a47")
        before = f.stable()
        proof_counts = dict(recoveries=0, history_replay_allocations=0)
        inside_restore = [False]
        recover, solve = Workspace.recover, resources.solve

        def observed_restore(workspace, **options):
            self.assertFalse(inside_restore[0])
            proof_counts["recoveries"] += 1
            inside_restore[0] = True
            try:
                return recover(workspace,**options)
            finally:
                inside_restore[0] = False

        def observed_solve(*args, **kw):
            self.assertTrue(inside_restore[0],"candidate reader must not run a separate resource trial")
            proof_counts["history_replay_allocations"] += 1
            return solve(*args,**kw)

        f.phase = "selected-api"
        with patch.object(Workspace,"recover",observed_restore), patch.object(resources,"solve",observed_solve):
            answer = f.read("verified")
        self.assertEqual(proof_counts["recoveries"],2)
        self.assertGreater(proof_counts["history_replay_allocations"],0)
        put(f.root/"implementation-scope.json",proof_counts)
        self.assertEqual(answer["state"],"VERIFIED")
        self.assertEqual(answer["cut"],asdict(f.scope.cut))
        self.assertEqual(answer["target"]["declared_candidates"],["I2C1","I2C2"])
        self.assertEqual(answer["target"]["effective_candidates"],["I2C2"])
        self.assertEqual(answer["target"]["lock_effect"],"EXCLUDED_BY_CURRENT_LOCK")
        self.assertEqual(answer["target"]["lock"]["source"]["event_id"],f.lock["event"]["event_id"])
        self.assertEqual(answer["target"]["lock"]["source"]["locator"],"/locks/sensor")
        self.assertEqual(answer["target"]["lock"]["source"]["sha256"],digest(f.draft))
        self.assertEqual(answer["target"]["pullups_ohm"],{"SCL":4700,"SDA":4700})
        self.assertIn("board_supply_is_not_bus_level",answer["limitations"])
        self.assertEqual({k:(v["gpio"],v["pad"]) for k,v in answer["target"]["assignment"]["signals"].items()},
                         {"SCL":("PA11","16"),"SDA":("PA12","17")})
        self.assertEqual(answer["dependency"]["state"],"DIRECT_OVERLAP")
        self.assertEqual(answer["candidate"]["source"],asdict(f.library))
        self.assertEqual(answer["candidate"]["signals"]["SCL"]["function_locator"],"/functions/I2C1/SCL")
        self.assertEqual(answer["candidate"]["signals"]["SCL"]["pad_locator"],"/pads/20")
        peer, = answer["dependency"]["intersections"]
        self.assertFalse(peer["same_controller_id"])
        self.assertEqual((peer["object_id"],peer["instance"]),("port/console","USART1"))
        self.assertEqual({(m["candidate_role"],m["role"],m["pin"]["pad"],m["pin"]["gpio"]) for m in peer["pad_matches"]},
                         {("SCL","TX","20","PB6"),("SDA","RX","1","PB7")})
        for irrelevant in ("A48_UNRELATED_BIG","port/debug","/functions/SWD", "high_z_required", "console\":{\"instances"):
            self.assertNotIn(irrelevant,canonical(answer))
        f.phase = "full-cli-comparator"
        full = f.cli("show","--pin",f.head["pin"],"--include-logical")
        bank, = [c for c in full["logical"]["circuits"] if c["id"] == "unrelated_bank"]
        self.assertEqual(sum(p[1] == "A48_UNRELATED_BIG" for part in bank["parts"] for p in part["pins"]),48)
        self.assertEqual(full["configuration"]["requirements"]["supply_mv"],3300)
        self.assertEqual(full["configuration"]["assignment"]["assignments"]["sensor"],answer["target"]["assignment"])
        self.assertEqual([(row["sequence"],row["operation_id"]) for row in full["events"]],
                         [(1,"configured-unlocked"),(2,"first-sensor-lock"),(3,"reassert-with-unrelated-change")])

        f.phase = "readonly-control"
        self.denied(f.read("no-host",authorize=None))
        self.denied(f.read("only-candidate-not-complete-mode",authorize=lambda w,s: CandidateAccess(w,s,True,False)))
        self.denied(f.read("wrong-library",authorize=lambda w,s: CandidateAccess(w,replace(s,library=replace(
            s.library,sha256="0"*64)),True,True)))
        self.denied(f.read("wrong-candidate",authorize=lambda w,s: CandidateAccess(w,replace(s,candidate="I2C2"),True,True)))
        self.denied(f.read("wrong-cut",authorize=lambda w,s: CandidateAccess(w,replace(s,cut=replace(s.cut,pin=f.old_pin)),True,True)))
        self.denied(f.read("never-promote-byte-claim",authorize=lambda w,s: {"allow_bytes":True,"line":25}))
        count = []

        def revoked(w,s):
            count.append(1)
            return f.auth(w,s) if len(count) == 1 else None

        reply = f.read("terminal-revoke",authorize=revoked)
        self.denied(reply)
        self.assertEqual((reply["reason"],len(count)),("candidate_authority_changed",2))
        should_not_authorize = MockNeverCalled(self)
        self.assertEqual(f.read("not-declared",candidate="SPI1",authorize=should_not_authorize)["reason"],"candidate_not_declared")
        self.assertEqual(f.read("same-assigned",candidate="I2C2",authorize=should_not_authorize)["reason"],"candidate_already_assigned")
        self.assertIsNone(f.read("wrong-pin",pin=f.old_pin,authorize=should_not_authorize)["target"])
        self.assertEqual(f.stable(),before)

        # A real competing registration after the final permission observation
        # must invalidate even the formerly public target and not readopt it.
        steps = []

        def moves_workspace(workspace, scope):
            steps.append(1)
            if len(steps) == 2:
                f.rebind()
                steps.append(f.stable())
            return f.auth(workspace,scope)

        raced = f.read("read-after-actual-task-move",authorize=moves_workspace)
        self.assertEqual((raced["state"],raced["reason"],raced["cut"],raced["target"],raced["candidate"]),
                         ("HOLD","workspace_pin_mismatch",None,None,None))
        self.assertEqual(f.stable(),steps[-1])
        current = f.cli("show")
        self.assertEqual(current["events"],full["events"])
        self.assertEqual(current["configuration_status"],"HISTORICAL_CONFIRMATION")
        historical = f.read("current-pin-historical-configuration",pin=current["pin"],authorize=should_not_authorize)
        self.assertEqual((historical["state"],historical["target"],historical["candidate"]),("HOLD",None,None))

    def test_independent_pin_alias_controller_and_no_intersection_controls(self):
        for variant in ("alias", "controller", "disjoint", "inactive", "fixed"):
            with self.subTest(variant=variant):
                f = Fixture(self,variant,variant)
                before = f.stable()
                answer = f.read("scope")
                self.assertEqual(answer["target"]["lock_effect"],"EXCLUDED_BY_CURRENT_LOCK")
                if variant == "inactive":
                    self.assertEqual((answer["reason"],answer["dependency"],answer["candidate"]),
                                     ("target_not_active_in_current_mode",{"state":"UNKNOWN"},None))
                elif variant == "disjoint":
                    self.assertEqual(answer["dependency"],{"state":"NO_DIRECT_OVERLAP_IN_SCOPE","mode":"run","intersections":[]})
                elif variant == "fixed":
                    self.assertEqual(answer["dependency"]["state"],"DIRECT_OVERLAP")
                    self.assertEqual(answer["dependency"]["intersections"],[dict(object_id="fixed-pad/20",pad="20",
                         candidate_role="SCL",declared_net="LOCAL_GUARD",locator="/configuration/requirements/fixed/20")])
                else:
                    self.assertEqual(answer["dependency"]["state"],"DIRECT_OVERLAP")
                    peer,=answer["dependency"]["intersections"]
                    self.assertEqual((peer["object_id"],peer["same_controller_id"]),("port/"+f.peer,variant=="controller"))
                    pads = {row["pin"]["pad"] for row in peer["pad_matches"]}
                    gpios = {row["pin"]["gpio"] for row in peer["pad_matches"]}
                    self.assertEqual(pads,{"1","20"})
                    self.assertEqual(gpios,{"PB4","PB8"} if variant=="alias" else {"PB6","PB7"})
                self.assertEqual(f.stable(),before)


class MockNeverCalled:
    # Avoid raising inside the callback: production correctly catches callback
    # exceptions, so an assertion raised there would not detect an unexpected call.
    def __init__(self, test):
        self.calls = 0
        test.addCleanup(self.check,test)

    def __call__(self, *args):
        self.calls += 1

    def check(self, test):
        test.assertEqual(self.calls,0)
