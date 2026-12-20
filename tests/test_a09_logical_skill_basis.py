"""A09: independent retained Skill record, real scoped Workspace, no Skill execution."""
from contextlib import closing
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from shutil import copyfile
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access, read as continuation
from forgepcb.logical_skill_basis import SkillAuthority, read
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import encode
from test_configuration_cli import ROOT, prepare_fixture


_SCOPE = ("check/spice", "port/sensor", "title")


class A09LogicalSkillBasisTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        originals = self.root / "originals"
        prepare_fixture(originals)
        self.bundle = json.loads((originals / "bundle.json").read_text(encoding="utf-8"))
        self.draft = json.loads((originals / "ready.json").read_text(encoding="utf-8"))
        self.draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1", "I2C2"]
        self.db = self.root / "project.sqlite"
        self.anchor = self.root / "origin.txt"
        initialized = ConfigurationService.initialize(self.db, self.anchor, self.bundle)
        self.service = ConfigurationService.open(self.db, self.anchor, expected_pin=initialized["pin"])
        self.pin = initialized["pin"]
        self.commit("DISABLED", "initial-real-confirm")
        self.serial = 0
        self.registry = {}  # Test host's independent Source -> enrolled artifact locator.

    def disk(self, db=None):
        database = db or self.db
        paths = (database, self.anchor, *sorted(database.parent.glob(database.name + "-*")))
        return tuple((p.name, p.read_bytes(), p.stat().st_mtime_ns) for p in paths)

    def commit(self, execution, operation):
        draft = deepcopy(self.draft)
        draft["checks"]["spice"] = execution
        proposal = self.service.preview(draft, expected_pin=self.pin)
        self.assertTrue(proposal["can_confirm"])
        result = self.service.confirm(draft, expected_pin=self.pin, preview_digest=proposal["preview_digest"],
                                      actor="独立夹具的合成操作者", operation_id=operation)
        self.pin = self.service.show()["pin"]
        return result["event"]

    def access(self, store, *, scope=_SCOPE, pin=None):
        return Access(store, "demo", pin or self.pin, ("configuration",), scope, ("title",))

    def artifact(self, access, *, target="check/spice", version="selection-2026.12"):
        # The host fixes its own record against a separately obtained P04 cut,
        # before calling the code under test. No Skill content is ever opened.
        bound = continuation(access.store, current_authorization=lambda: access)
        self.assertIsNotNone(bound.cut)
        state = access.store.recover(expected=access.expected_pin)
        return dict(format="forgepcb.logical-skill-selection/1", registration_reference="",
                    registration_revision="", origin=state["origin"], cut=asdict(bound.cut),
                    mode=state["task"].mode, selections=[
                        dict(family="specialized_review", skill_id="fixture-review", version=version,
                             skill_sha256=sha256(b"independently authored synthetic Skill version").hexdigest(),
                             reason_code="focused_review", requirement_id="configuration", target=target),
                    ])

    def enroll(self, doc, *, raw_transform=None):
        self.serial += 1
        ref = f"host-skill-selection/issued-{self.serial}"
        rev = f"offer-{self.serial}"
        doc = deepcopy(doc) | dict(registration_reference=ref, registration_revision=rev)
        raw = canonical(doc).encode("utf-8")
        if raw_transform is not None:
            raw = raw_transform(raw)
        source = Source(ref, rev, sha256(raw).hexdigest())
        record = self.root / f"issuer-original-{self.serial}.json"
        record.write_bytes(raw)
        self.registry[source] = record
        return source

    def read_bytes(self, source):
        return self.registry[source].read_bytes()

    def lookup(self, store, access, source, *, reader=None):
        return read(store, current_authority=lambda: SkillAuthority(access, source),
                    read_registered=self.read_bytes if reader is None else reader)

    def refused(self, result, reason):
        self.assertEqual((result.state, result.reason, result.cut, result.registration, result.selections),
                         ("UNVERIFIED", reason, None, None, ()))

    def cold(self, access, source):
        trust = self.root / "independently-kept-grant.json"
        trust.write_text(canonical(dict(pin=access.expected_pin, project=access.project_id,
                                       requirements=access.requirement_ids, targets=access.targets,
                                       protected=access.protected_objects, registration=asdict(source))),
                         encoding="utf-8")
        script = """
from dataclasses import asdict
import json, sys
from pathlib import Path
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.logical_continuation import Access
from forgepcb.logical_skill_basis import SkillAuthority, read
from forgepcb.source_checks import Source

db, origin, trusted, exact_original = map(Path, sys.argv[1:])
hold = json.loads(trusted.read_text(encoding='utf-8'))
registered = Source(**hold["registration"])
with open_circuit_audit_workspace(db, origin) as store:
    access = Access(store, hold["project"], hold["pin"], tuple(hold["requirements"]),
                    tuple(hold["targets"]), tuple(hold["protected"]))
    authority = SkillAuthority(access, registered)
    def bytes_for(source):
        assert source == registered
        return exact_original.read_bytes()
    print(json.dumps(asdict(read(store, current_authority=lambda: authority,
                                 read_registered=bytes_for)), ensure_ascii=True))
"""
        proc = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", script, str(self.db),
                               str(self.anchor), str(trust), str(self.registry[source])],
                              cwd=ROOT, capture_output=True, encoding="utf-8", timeout=25)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""), (proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    def test_same_cut_repeat_and_cold_host_read_returns_only_registered_selection(self):
        before = self.disk()
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            doc = self.artifact(access)
            doc["selections"].append(doc["selections"][0] | {
                "family": "development_stage", "target": "port/sensor", "skill_id": "fixture-stage",
                "reason_code": "current_stage",
            })
            source = self.enroll(doc)
            retrieved = []
            def reader(exact):
                retrieved.append(exact)
                return self.read_bytes(exact)
            view = self.lookup(store, access, source, reader=reader)
            self.assertEqual(view.state, "RECORDED")
            self.assertEqual(retrieved, [source])
            self.assertEqual(view.registration, source)
            self.assertEqual(asdict(view.cut), doc["cut"])
            self.assertEqual([(row.skill_id, row.target, row.version, row.reason_code) for row in view.selections],
                             [("fixture-review", "check/spice", "selection-2026.12", "focused_review"),
                              ("fixture-stage", "port/sensor", "selection-2026.12", "current_stage")])
            self.assertEqual(self.lookup(store, access, source), view)
            self.assertEqual(self.cold(access, source), json.loads(canonical(asdict(view))))
            encoded = canonical(asdict(view))
            self.assertNotIn(str(self.root), encoded)
            self.assertNotIn("requirements", encoded)
            self.assertNotIn("执行", encoded)
        self.assertEqual(self.disk(), before)

    def test_no_authority_wrong_original_or_outside_exact_current_scope_never_partially_reports(self):
        def forbidden(*_):
            self.fail("untrusted reader was invoked")
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            doc = self.artifact(access)
            source = self.enroll(doc)
            self.refused(read(store, read_registered=forbidden), "authorization_unavailable")
            with open_circuit_audit_workspace(self.db, self.anchor) as not_authorized:
                self.refused(self.lookup(not_authorized, access, source, reader=forbidden),
                             "authorization_unavailable")
            self.refused(self.lookup(store, access, source, reader=lambda _: None), "registry_unavailable")
            self.refused(self.lookup(store, access, source, reader=lambda _: b"not the retained bytes"),
                         "registry_unverified")
            noncanonical = self.enroll(doc, raw_transform=lambda raw: b" " + raw)
            self.refused(self.lookup(store, access, noncanonical), "registry_unverified")
            duplicate = self.enroll(doc, raw_transform=lambda raw: b'{"mode":"run",' + raw[1:])
            self.refused(self.lookup(store, access, duplicate), "registry_unverified")
            for patch in ({"mode": "sleep"}, {"origin": "a" * 64},
                          {"cut": dict(doc["cut"], scope_sha256="a" * 64)},
                          {"cut": dict(doc["cut"], generation=True)}):
                wrong = self.enroll(doc | patch)
                self.refused(self.lookup(store, access, wrong), "registration_cut_mismatch")
            for patch in ({"requirement_id": "hidden-goal"}, {"target": "port/ungranted"},
                          {"reason_code": "private narrative/path"}, {"version": "LATEST"},
                          {"target": "check/C:/personal/private.json"}):
                extra = doc["selections"][0] | patch
                misplaced = self.enroll(doc | {"selections": [*doc["selections"], extra]})
                self.refused(self.lookup(store, access, misplaced), "selection_scope_unverified")
            doubled = self.enroll(doc | {"selections": doc["selections"] * 2})
            self.refused(self.lookup(store, access, doubled), "selection_scope_unverified")
            type_wrong = self.enroll(doc | {"selections": "fixture-review"})
            self.refused(self.lookup(store, access, type_wrong), "selection_scope_unverified")
            unknown = self.access(store, scope=("check/not_present",))
            missing_target = self.enroll(self.artifact(unknown, target="check/not_present"))
            self.refused(self.lookup(store, unknown, missing_target), "selection_scope_unverified")

        second_db, second_anchor = self.root / "another.sqlite", self.root / "another-origin.txt"
        second = ConfigurationService.initialize(second_db, second_anchor, self.bundle)
        with open_circuit_audit_workspace(second_db, second_anchor) as store:
            current = self.access(store, pin=second["pin"])
            self.refused(self.lookup(store, current, source), "registration_cut_mismatch")

    def test_real_new_generation_and_offline_pages_do_not_reuse_old_host_authority(self):
        scope = ("check/spice",)
        base = self.service.changes(expected_pin=self.pin, scope=scope)["cursor"]
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            first_source = self.enroll(self.artifact(access))
            first = self.lookup(store, access, first_source)
            self.assertEqual(first.state, "RECORDED")
        enabled = self.commit("AUTO", "enable-offline")
        disabled = self.commit("DISABLED", "disable-offline")
        page1 = self.service.changes(expected_pin=self.pin, scope=scope, since=base, limit=1)
        self.assertIsNone(page1["cursor"])
        self.assertEqual([r["event_id"] for r in page1["changes"]], [enabled["event_id"]])
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            self.refused(self.lookup(store, access, first_source), "registration_cut_mismatch")
            current = self.enroll(self.artifact(access))
            record = self.lookup(store, access, current)
            p04 = continuation(store, current_authorization=lambda: access, prior=first.cut)
            self.assertEqual(p04.state, "REASSESS")
            self.assertEqual(record.cut, p04.cut)
            self.assertEqual((record.cut.pin, record.cut.generation, record.cut.revision,
                              record.cut.event_checkpoint),
                             tuple(page1["head"][k] for k in
                                   ("workspace_pin", "generation", "revision", "event_checkpoint")))
            task = store.recover(expected=self.pin)["task"]
        page2 = self.service.changes(expected_pin=self.pin, scope=scope, since=base, page=page1["next_page"], limit=1)
        self.assertEqual([r["event_id"] for r in page2["changes"]], [disabled["event_id"]])
        self.assertEqual(page2["cursor"]["workspace_pin"], record.cut.pin)

        named = replace(task, generation=task.generation + 1,
                        requirements=(("configuration", "真实新代的独立目标"),))
        task_file = self.root / "new-task.json"
        task_file.write_text(canonical(encode(named)), encoding="utf-8")
        command = [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", "replace-task",
                   "--db", str(self.db), "--origin", str(self.anchor), "--task", str(task_file),
                   "--pin", self.pin]
        changed = subprocess.run(command, cwd=ROOT, capture_output=True, encoding="utf-8", timeout=25)
        self.assertEqual((changed.returncode, changed.stderr, json.loads(changed.stdout)),
                         (0, "", {"state": "REBOUND"}))
        self.pin = self.service.show()["pin"]
        stable = self.disk()
        self.assertEqual(self.service.changes(expected_pin=self.pin, scope=scope, since=base,
                                              page=page1["next_page"], limit=1)["state"], "REBUILD")
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            self.refused(self.lookup(store, access, current), "registration_cut_mismatch")
            fresh = self.enroll(self.artifact(access, target="title", version="selection-2026.13"))
            view = self.lookup(store, access, fresh)
            self.assertEqual(view.state, "RECORDED")
            self.assertEqual((view.cut.revision, view.cut.event_checkpoint), (record.cut.revision,
                                                                            record.cut.event_checkpoint))
            self.assertEqual(view.cut.generation, record.cut.generation + 1)
            self.assertEqual(view.selections[0].target, "title")
        self.assertEqual(self.disk(), stable)

    def test_authority_revoked_during_real_final_sql_read_without_a_pin_change(self):
        stable = self.disk()
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            source = self.enroll(self.artifact(access))
            authority = SkillAuthority(access, source)
            active = [authority]
            read_rows = []
            auth_samples = []

            def lookup():
                answer = active[0] if active else None
                auth_samples.append(answer)
                return answer

            def revoke_during_scan(action, table, field, database, _trigger):
                if (active and action == sqlite3.SQLITE_READ
                        and (table, database) == ("forge_transactions", "main")):
                    read_rows.append(field)
                    active.clear()
                # Real SQL is not skipped, replaced or denied.
                return sqlite3.SQLITE_OK

            def load(loc):
                raw = self.read_bytes(loc)
                # Arm after the original is loaded, so only the final real
                # Workspace recovery can visit this transaction table.
                store._db.set_authorizer(revoke_during_scan)
                return raw

            try:
                view = read(store, current_authority=lookup, read_registered=load)
            finally:
                store._db.set_authorizer(None)
            self.assertEqual(len(read_rows), 1)
            self.assertFalse(active)
            self.assertEqual(store.recover(expected=access.expected_pin)["pin"], access.expected_pin)
            self.refused(view, "authorization_changed")
            self.assertIs(auth_samples[0], authority)
            self.assertIsNone(auth_samples[-1])
        self.assertEqual(self.disk(), stable)

    def test_revocation_and_last_read_tail_move_discard_selection_and_real_gap_is_unverified(self):
        with open_circuit_audit_workspace(self.db, self.anchor) as store:
            access = self.access(store)
            source = self.enroll(self.artifact(access))
            allowed = SkillAuthority(access, source)
            held = [allowed]
            def withdraw(loc):
                raw = self.read_bytes(loc)
                held.clear()
                return raw
            self.refused(read(store, current_authority=lambda: held[0] if held else None,
                              read_registered=withdraw), "authorization_changed")

            def move(loc):
                raw = self.read_bytes(loc)
                self.commit("AUTO", "actual-tail-move-during-read")
                return raw
            self.refused(read(store, current_authority=lambda: allowed, read_registered=move),
                         "workspace_moved")

        damaged = self.root / "damaged.sqlite"
        copyfile(self.db, damaged)
        with closing(sqlite3.connect(damaged)) as connection:
            self.assertEqual(connection.execute("DELETE FROM forge_transactions WHERE seq=3").rowcount, 1)
            connection.commit()
        stable = self.disk(damaged)
        with open_circuit_audit_workspace(damaged, self.anchor) as store:
            access = self.access(store)
            def forbidden(_):
                self.fail("read the host record despite the actual journal gap")
            self.refused(self.lookup(store, access, source, reader=forbidden), "workspace_unverified")
            self.assertEqual(continuation(store, current_authorization=lambda: access).state, "UNAVAILABLE")
        result = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", "changes",
                                 "--db", str(damaged), "--origin", str(self.anchor), "--pin", self.pin,
                                 "--scope", "check/spice"], cwd=ROOT, capture_output=True, encoding="utf-8", timeout=25)
        self.assertEqual((result.returncode, result.stderr, json.loads(result.stdout)["state"]), (1, "", "HOLD"))
        self.assertEqual(self.disk(damaged), stable)
