"""Read-only hosted receipt lookup over real committed configuration journals."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from shutil import copyfile
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from forgepcb import configuration_confirmation_readback as readback
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_object_facts import FactCut
from forgepcb.transactions import Workspace
from test_configuration_cli import ROOT, prepare_fixture


ACTOR = "A51 合成授权操作者"


class Fixture:
    def __init__(self, test, root):
        self.t, self.root = test, root
        self.inputs = root/"independent-inputs"
        self.work = root/"synthetic-workspace"
        self.work.mkdir()
        self.db, self.anchor = self.work/"state.sqlite", self.work/"origin.txt"
        self.calls = []
        prepare_fixture(self.inputs)
        self.draft = json.loads((self.inputs/"ready.json").read_bytes())
        self.head = self.cli("init","--bundle",self.inputs/"bundle.json")

    def cli(self, action, *params, drop=False):
        out = subprocess.run([sys.executable,"-X","utf8","-B","-m","forgepcb","config",action,
            "--db",str(self.db),"--origin",str(self.anchor),*map(str,params)],cwd=ROOT,
            capture_output=True,timeout=30)
        self.t.assertEqual((out.returncode,out.stderr),(0,b""),out.stdout)
        self.calls.append(dict(action=action, stdout_bytes=len(out.stdout), discarded=drop))
        if not drop:
            return json.loads(out.stdout)

    def original(self, name, value):
        file = self.root/(name+".json")
        with file.open("x",encoding="utf-8") as out:
            json.dump(value,out,ensure_ascii=False)
        return file

    def prepare(self, draft, op):
        path = self.original(op,draft)
        prior = self.head["pin"]
        preview = self.cli("preview","--draft",path,"--pin",prior)
        self.t.assertIs(preview["can_confirm"],True)
        pending = readback.PendingConfirmation(self.anchor.read_text(encoding="ascii").strip(),prior,
                                               ACTOR,op,preview["preview_digest"])
        return pending,path

    def submit(self, pending, path, *, lose_reply=False):
        self.cli("confirm","--draft",path,"--pin",pending.parent_pin,"--actor",pending.actor,
                 "--operation-id",pending.operation_id,"--preview-digest",pending.preview_digest,drop=lose_reply)
        # Different real CLI process. Keep its true event as a consistency
        # oracle for this test, never pass it into the reader as authority.
        self.head = self.cli("show")
        event = self.head["events"][-1]
        self.t.assertEqual(event["operation_id"],pending.operation_id)
        return event

    def confirm(self, draft, op):
        pending,path = self.prepare(draft,op)
        return pending,self.submit(pending,path)

    def rebound(self):
        bundle=json.loads((self.inputs/"bundle.json").read_bytes())
        task = deepcopy(bundle["task"])
        task["generation"] = self.head["generation"]+1
        task["requirements"][0][1] = "A51 independent new task premise"
        rebound = self.cli("replace-task","--pin",self.head["pin"],"--task",self.original("new-task",task))
        self.t.assertEqual(rebound["state"],"REBOUND")
        self.head = self.cli("show")

    def observe(self):
        # This is the independent current cut held by the synthetic host,
        # never reconstructed by the readback projection from old input.
        h = self.head
        return FactCut(h["project_id"],h["pin"],h["revision"],h["generation"],"run",h["event_checkpoint"])

    def service(self):
        return ConfigurationService.open(self.db,self.anchor)

    def disk(self):
        return {f.name:(f.stat().st_mtime_ns,f.read_bytes()) for f in self.work.iterdir() if f.is_file()}


def approval(pending, cut, *, retired=None):
    signal = Event() if retired is None else retired
    return lambda workspace: readback.ReadbackAccess(workspace,cut,pending,signal)


class ConfigurationReadbackTests(TestCase):
    def fixture(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        return Fixture(self,Path(scratch.name))

    def unknown(self, reply, reason):
        self.assertEqual(reply,dict(state="UNVERIFIED",reason=reason,confirmation=None,read_only=True,
                                     draft_bytes_verified=False,authorizes_retry=False))

    def exact(self, reply, event, generation, relation):
        self.assertEqual(reply,dict(state="CONFIRMED",reason=None,read_only=True,
            draft_bytes_verified=False,authorizes_retry=False,
            confirmation=dict(event_id=event["event_id"],sequence=event["sequence"],generation=generation,
                operation_id=event["operation_id"],parent_revision=event["parent_revision"],revision=event["revision"],
                relation=relation)))

    def test_lost_exact_confirmation_retained_across_later_commit_and_task(self):
        f = self.fixture()
        f.confirm(f.draft,"initial")
        pending,path = f.prepare(f.draft | {"checks":{"spice":"AUTO"}},"lost-response")
        unsent = replace(pending,operation_id="never-sent")
        before = f.disk()
        self.unknown(readback.read(f.service(),authorize=approval(unsent,f.observe())),"confirmation_not_found_at_verified_cut")
        self.assertEqual(f.disk(),before)
        lost = f.submit(pending,path,lose_reply=True)
        found_generation = f.head["generation"]
        captured = f.observe()
        before = f.disk()
        # Confirm and native reconcile are explicitly not available to this
        # reader. The real fixture writer was a different CLI process.
        with patch.object(ConfigurationService,"confirm",side_effect=AssertionError("reader wrote")), \
             patch.object(Workspace,"confirm_configuration",side_effect=AssertionError("reader re-sent")), \
             patch.object(Workspace,"reconcile",side_effect=AssertionError("wrong write path")):
            self.exact(readback.read(f.service(),authorize=approval(pending,captured)),lost,found_generation,"CURRENT")
            self.unknown(readback.read(f.service(),authorize=approval(unsent,captured)),"confirmation_not_found_at_verified_cut")
        self.assertEqual(f.disk(),before)

        second,latest = f.confirm(f.draft | {"checks":{"spice":"MANUAL"}},"confirmed-later")
        final_generation = f.head["generation"]
        self.assertEqual(f.head["last_confirmation"]["event"],latest)
        before = f.disk()
        # Ask about a newer confirmation and then the older one, out of order.
        self.exact(readback.read(f.service(),authorize=approval(second,f.observe())),latest,final_generation,"CURRENT")
        self.exact(readback.read(f.service(),authorize=approval(pending,f.observe())),lost,found_generation,
                   "HISTORICAL_REVISION_ADVANCED")
        self.unknown(readback.read(f.service(),authorize=approval(pending,captured)),"current_pin_mismatch")
        for wrong in (replace(pending,parent_pin=captured.pin),replace(pending,actor="not-this-actor"),
                      replace(pending,preview_digest="0"*64)):
            self.unknown(readback.read(f.service(),authorize=approval(wrong,f.observe())),"confirmation_attempt_mismatch")
        self.unknown(readback.read(f.service(),authorize=approval(replace(unsent,parent_pin="0"*64),f.observe())),
                     "attempt_parent_not_in_verified_history")
        self.assertEqual(f.disk(),before)

        events = f.head["events"]
        f.rebound()
        before = f.disk()
        self.assertEqual(f.head["events"],events)
        self.exact(readback.read(f.service(),authorize=approval(second,f.observe())),latest,final_generation,
                   "HISTORICAL_TASK_ADVANCED")
        self.exact(readback.read(f.service(),authorize=approval(pending,f.observe())),lost,found_generation,
                   "HISTORICAL_REVISION_ADVANCED")
        self.assertEqual(f.disk(),before)

    def test_workspace_origin_and_missing_history_are_not_receipts(self):
        first, second = self.fixture(), self.fixture()
        old_a,event_a = first.confirm(first.draft,"coincident-operation")
        old_b,event_b = second.confirm(second.draft,"coincident-operation")
        self.assertEqual((old_a.actor,old_a.operation_id,old_a.preview_digest),
                         (old_b.actor,old_b.operation_id,old_b.preview_digest))
        self.assertNotEqual(old_a.workspace_origin,old_b.workspace_origin)
        self.assertNotEqual(old_a.parent_pin,old_b.parent_pin)
        self.assertNotEqual(event_a["event_id"],event_b["event_id"])
        before = second.disk()
        self.unknown(readback.read(second.service(),authorize=approval(old_a,second.observe())),"attempt_workspace_mismatch")
        self.exact(readback.read(second.service(),authorize=approval(old_b,second.observe())),event_b,2,"CURRENT")
        self.assertEqual(second.disk(),before)

        lost,event = first.confirm(first.draft | {"checks":{"spice":"AUTO"}},"history-gap-control")
        self.assertEqual(event["sequence"],2)
        original = first.disk()
        bad = first.root/"derived-history-gap"
        bad.mkdir()
        db = copyfile(first.db,bad/"state.sqlite")
        anchor = copyfile(first.anchor,bad/"origin.txt")
        reader = ConfigurationService.open(Path(db),Path(anchor),expected_pin=first.head["pin"])
        # Intentional fault only in a disposable copy of the verified journal.
        with closing(sqlite3.connect(db)) as conn, conn:
            self.assertEqual(conn.execute("DELETE FROM forge_transactions WHERE seq=3").rowcount,1)
        snapshot = {p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in bad.iterdir()}
        self.unknown(readback.read(reader,authorize=approval(lost,first.observe())),"confirmation_history_unverified")
        self.assertEqual({p.name:(p.read_bytes(),p.stat().st_mtime_ns) for p in bad.iterdir()},snapshot)
        self.assertEqual(first.disk(),original)

    def test_concurrent_move_and_revocation_never_publish_old_result(self):
        f = self.fixture()
        pending,event = f.confirm(f.draft,"first-committed")
        service,cut = f.service(),f.observe()
        self.exact(readback.read(service,authorize=approval(pending,cut)),event,2,"CURRENT")
        before = f.disk()
        self.unknown(readback.read(service,authorize=None),"confirmation_authority_unavailable")
        self.unknown(readback.read(service,authorize=approval(pending,replace(cut,generation=99))),"current_cut_unverified")

        count, access = [], approval(pending,cut)

        def revoke(workspace):
            count.append(1)
            return access(workspace) if len(count)==1 else None

        self.unknown(readback.read(service,authorize=revoke),"confirmation_authority_changed")
        self.assertEqual(count,[1,1])
        signal, restores, original = Event(), [], Workspace.recover

        def retire_inside_terminal(workspace, **kwargs):
            result = original(workspace,**kwargs)
            restores.append(result["pin"])
            if len(restores)==2:
                signal.set()
            return result

        with patch.object(Workspace,"recover",retire_inside_terminal):
            reply=readback.read(service,authorize=approval(pending,cut,retired=signal))
        self.unknown(reply,"confirmation_authority_changed")
        self.assertEqual(restores,[cut.pin,cut.pin])
        self.assertEqual(f.disk(),before)

        steps, after_writer = [], []
        candidate,path = f.prepare(f.draft | {"checks":{"spice":"AUTO"}},"competing-commit")

        def writer_at_terminal(workspace):
            steps.append(1)
            if len(steps)==2:
                f.submit(candidate,path)
                after_writer.append(f.disk())
            return access(workspace)

        self.unknown(readback.read(service,authorize=writer_at_terminal),"workspace_moved_during_read")
        self.assertEqual(steps,[1,1])
        self.assertEqual(f.disk(),after_writer[0])
        self.assertEqual(len(f.head["events"]),2)
