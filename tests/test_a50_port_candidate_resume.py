"""Hosted task continuation against workspaces created by the public test fixture."""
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

from forgepcb import configuration_changes, port_candidate_resume as resume, resources
from forgepcb.configuration_service import ConfigurationService
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.logical_object_facts import FactCut
from forgepcb.port_candidate_dependencies import CandidateAccess, CandidateScope, read as read_candidate
from forgepcb.project import canonical
from forgepcb.transactions import Workspace
from test_configuration_cli import ROOT, prepare_fixture


TARGET, PEER, CANDIDATE = "port/sensor", "port/console", "I2C1"
ALLOWED_PORTS = frozenset(("console", "debug", "sensor"))  # Independently approved synthetic scope.


def write(path, value):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(canonical(value))
    return path


def load(path):
    return json.loads(path.read_bytes())


class Fixture:
    def __init__(self, test, *, overlay=False):
        self.test = test
        scratch = TemporaryDirectory()
        test.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.work = self.root/"workspace"
        self.work.mkdir()
        self.db, self.origin = self.work/"state.sqlite", self.work/"origin"
        self.ledger = Ledger.create(self.work/"verify-ledger.sqlite", Budget("demo","A50-proof",2,10000,0,10))
        self.env = {k:v for k,v in os.environ.items() if not k.startswith(("FORGEPCB_", "PYTHON"))}
        self.env.update(TEMP=str(self.root), TMP=str(self.root))
        originals = self.root/"declared"
        policy, self.lib = prepare_fixture(originals,lock="USART1")
        bundle = load(originals/"bundle.json")
        self.initial = load(originals/"ready.json")
        self.initial["requirements"]["ports"]["sensor"]["instances"] = ["I2C1","I2C2"]
        if overlay:
            # This peer starts unlocked, so changing its instance is legal.
            row, = [r for r in bundle["task"]["sources"] if r[0] == asdict(policy)]
            source = json.loads(row[1])
            source["locks"] = {}
            text = canonical(source)
            row[:] = [asdict(replace(policy,sha256=sha256(text.encode()).hexdigest())),text]
            self.initial["requirements"]["ports"]["console"]["instances"] = ["USART2"]
        self.lock_input = self.initial | {"locks":{"sensor":"I2C2"}}
        self.unrelated_input = self.lock_input | {"checks":{"spice":"AUTO"}}
        self.bundle = bundle
        self.head = self.cli("init","--bundle",write(self.root/"bundle.json",bundle))

    def cli(self, verb, *args):
        p = subprocess.run([sys.executable,"-X","utf8","-B","-m","forgepcb","config",verb,
                            "--db",str(self.db),"--origin",str(self.origin),*map(str,args)],
                           cwd=ROOT,env=self.env,capture_output=True,timeout=30)
        self.test.assertEqual((p.returncode,p.stderr),(0,b""),p.stdout)
        return json.loads(p.stdout)

    def confirm(self, draft, operation):
        args = ("--pin",self.head["pin"],"--draft",write(self.root/(operation+".json"),draft))
        preview = self.cli("preview",*args)
        self.test.assertIs(preview["can_confirm"],True)
        receipt = self.cli("confirm",*args,"--preview-digest",preview["preview_digest"],"--operation-id",operation,
                           "--actor","independent fixture operator")
        self.head = self.cli("show")
        self.test.assertEqual((receipt["state"],receipt["event"]),("COMMITTED",self.head["events"][-1]))
        return receipt["event"]

    def retain(self):
        initial = self.cli("changes","--pin",self.head["pin"],"--scope",TARGET)
        self.test.assertEqual(initial["state"],"BASELINE")
        return dict(target=TARGET,candidate=CANDIDATE,since=initial["cursor"])

    def verified_scope(self):
        fresh = self.cli("show","--pin",self.head["pin"])
        self.test.assertEqual(fresh,self.head)
        service = ConfigurationService.open(self.db,self.origin,expected_pin=fresh["pin"])
        cut = FactCut(fresh["project_id"],fresh["pin"],fresh["revision"],fresh["generation"],"run",fresh["event_checkpoint"])
        return service,CandidateScope(self.origin.read_text(encoding="ascii").strip(),cut,TARGET,CANDIDATE,self.lib)

    def stable(self):
        return (self.ledger.audit(),{p.name:(p.stat().st_mtime_ns,p.read_bytes()) for p in self.work.iterdir() if p.is_file()})


def grant(scope, *, ports=ALLOWED_PORTS, expiry=None, retirement=None):
    # Fixture owner constructs this from independent operator records, not the
    # queried values. Intentional denial cases change those approved inputs.
    lease_end = monotonic_ns()+120_000_000_000 if expiry is None else expiry
    event = Event() if retirement is None else retirement
    return lambda workspace: resume.ResumeAccess(CandidateAccess(workspace,scope,True,True),ports,lease_end,event)


def counted(call):
    actual_recover, actual_solve = Workspace.recover, resources.solve
    restores = allocations = depth = 0

    def recover(workspace, **params):
        nonlocal restores, depth
        restores += 1
        depth += 1
        try:
            return actual_recover(workspace,**params)
        finally:
            depth -= 1

    def solve(*args, **kw):
        nonlocal allocations
        if not depth:
            raise AssertionError("new candidate allocation rather than confirmation replay")
        allocations += 1
        return actual_solve(*args,**kw)

    with patch.object(Workspace,"recover",recover),patch.object(resources,"solve",solve):
        value = call()
    return value, restores, allocations


class ResumeTests(TestCase):
    def withheld(self, result, code, state="HOLD"):
        self.assertEqual(result,{"state":state,"reason":code,"cursor":None})

    def test_complete_context_matches_standalone_reads_in_two_restores(self):
        f = Fixture(self)
        f.confirm(f.initial,"before-offline")
        request = f.retain()
        locked = f.confirm(f.lock_input,"offline-first-sensor-lock")
        f.confirm(f.unrelated_input,"offline-unrelated-check")
        service, scope = f.verified_scope()
        before = f.stable()
        authorize = grant(scope)
        actual, restores, allocations = counted(lambda: resume.read(service,request,authorize=authorize))
        self.assertEqual((restores,allocations),(2,6))
        self.assertEqual(actual["state"],"CONTEXT")
        self.assertEqual([e["sequence"] for e in actual["changes"]],[2])
        self.assertEqual(actual["cursor"]["sequence"],3)
        self.assertEqual(actual["reasons"],["confirmed_target_changes_since_cursor",
                                            "candidate_direct_occupancy_rechecked_at_new_cut"])
        selected = actual["selected"]
        self.assertTrue(selected["read_only"])
        self.assertEqual(selected["cut"],asdict(scope.cut))
        self.assertEqual(selected["target"]["lock"]["instance"],"I2C2")
        self.assertEqual(selected["target"]["lock"]["source"]["event_id"],locked["event_id"])
        self.assertEqual(selected["target"]["lock"]["source"]["locator"],"/locks/sensor")
        self.assertEqual(selected["candidate"]["instance"], CANDIDATE)
        peer, = selected["dependency"]["intersections"]
        self.assertEqual(peer["object_id"],PEER)
        self.assertEqual({row["pin"]["pad"] for row in peer["pad_matches"]},{"20","1"})
        self.assertIn("bus_level_and_receiver_limits_unverified",selected["limitations"])
        self.assertEqual(actual["next_action"],"keep_confirmed_lock_review_direct_occupancy")

        def authorize_candidate(workspace, proposed):
            if proposed == scope and workspace.origin == scope.workspace_origin:
                return CandidateAccess(workspace,scope,True,True)
            return None

        standalone = service.changes(expected_pin=scope.cut.pin,scope=(TARGET,),since=request["since"],limit=50)
        self.assertEqual((standalone["state"],standalone["next_page"],standalone["remaining_changes"]),("DELTA",None,0))
        self.assertEqual((actual["changes"],actual["cursor"]),(standalone["changes"],standalone["cursor"]))
        standalone_candidate = read_candidate(service,expected_pin=scope.cut.pin,target=TARGET,candidate=CANDIDATE,
                                               authorize=authorize_candidate)
        self.assertEqual(selected,standalone_candidate)
        self.assertEqual(f.stable(),before)

    def test_permission_expiry_partial_pages_and_mid_delivery_commit(self):
        f = Fixture(self)
        f.confirm(f.initial,"start")
        request=f.retain()
        f.confirm(f.lock_input,"lock")
        changed=deepcopy(f.lock_input)
        changed["requirements"]["pullups"]["SCL"]=5600
        f.confirm(changed,"sensor-pullup-changed")
        service, scope=f.verified_scope()
        self.withheld(resume.read(service,request|{"expected_pin":scope.cut.pin},authorize=grant(scope)),
                      "task_request_invalid")
        self.withheld(resume.read(service,request,authorize=grant(scope,ports=frozenset({"sensor"}))),
                      "complete_current_mode_disclosure_not_authorized")
        self.withheld(resume.read(service,request,authorize=grant(scope,expiry=monotonic_ns()-1)),"task_authority_expired")
        public_pull=configuration_changes.pull

        def first_page(state, **kw):
            result=public_pull(state,**(kw|{"limit":1}))
            self.assertEqual((result["state"],result["total_changes"],result["remaining_changes"],result["cursor"]),
                             ("DELTA",2,1,None))
            return result

        with patch.object(configuration_changes,"pull",side_effect=first_page):
            terminal=resume.read(service,request,authorize=grant(scope))
        self.withheld(terminal,"task_delta_requires_more_verified_pages")

        revoke=Event()
        access=grant(scope,retirement=revoke)
        calls=[]
        real_recover=Workspace.recover

        def retire_at_end(workspace, **kw):
            data=real_recover(workspace,**kw)
            calls.append(data["pin"])
            if len(calls)==2:
                revoke.set()
            return data

        before=f.stable()
        with patch.object(Workspace,"recover",retire_at_end):
            retired=resume.read(service,request,authorize=access)
        self.withheld(retired,"task_authority_retired")
        self.assertEqual(calls,[scope.cut.pin,scope.cut.pin])
        calls.clear()
        access=grant(scope)

        def withdrawn(workspace):
            calls.append(1)
            return access(workspace) if len(calls)==1 else None

        self.withheld(resume.read(service,request,authorize=withdrawn),"task_authority_unavailable")
        self.assertEqual(calls,[1,1])
        self.assertEqual(f.stable(),before)

        calls.clear()
        stable_after_writer=[]
        unrelated=changed | {"checks":{"spice":"AUTO"}}

        def competing_writer(workspace):
            calls.append(1)
            if len(calls)==2:
                f.confirm(unrelated,"new-author-independent")
                stable_after_writer.append(f.stable())
            return access(workspace)

        result=resume.read(service,request,authorize=competing_writer)
        self.withheld(result,"task_workspace_pin_mismatch")
        self.assertEqual(f.stable(),stable_after_writer[0])
        self.assertEqual(len(f.head["events"]),4)

        task=deepcopy(f.bundle["task"])
        task["generation"]=f.head["generation"]+1
        task["requirements"][0][1]="Independent new premise; don't reuse the old cursor."
        f.cli("replace-task","--pin",f.head["pin"],"--task",write(f.root/"premise.json",task))
        f.head=f.cli("show")
        service, scope=f.verified_scope()
        self.assertEqual(f.head["configuration_status"],"HISTORICAL_CONFIRMATION")
        self.withheld(resume.read(service,request,authorize=grant(scope)),"change_cursor_task_premise_changed",state="REBUILD")

    def test_empty_target_delta_still_rechecks_changed_window_occupancy(self):
        f=Fixture(self,overlay=True)
        f.confirm(f.lock_input,"initial-locked-sensor")
        request=f.retain()
        service, earlier=f.verified_scope()
        first=resume.read(service,request,authorize=grant(earlier))
        self.assertEqual((first["selected"]["dependency"]["state"],first["changes"]),
                         ("NO_DIRECT_OVERLAP_IN_SCOPE",[]))
        changed=deepcopy(f.lock_input)
        changed["requirements"]["ports"]["console"]["instances"]=["USART1"]
        changed["checks"]["spice"]="AUTO"
        f.confirm(changed,"window-occupant-and-unrelated-check")
        service,current=f.verified_scope()
        before=f.stable()
        self.withheld(resume.read(service,request,authorize=grant(earlier)),"task_workspace_pin_mismatch")
        after=resume.read(service,request,authorize=grant(current))
        self.assertEqual((after["changes"],after["reasons"],after["cursor"]["sequence"]),
                         ([],["candidate_direct_occupancy_rechecked_at_new_cut"],2))
        self.assertEqual(after["selected"]["target"]["lock"],first["selected"]["target"]["lock"])
        peer,=after["selected"]["dependency"]["intersections"]
        self.assertEqual((after["selected"]["dependency"]["state"],peer["object_id"]),("DIRECT_OVERLAP",PEER))
        self.assertEqual({r["pin"]["pad"] for r in peer["pad_matches"]},{"20","1"})
        self.assertEqual(f.stable(),before)
