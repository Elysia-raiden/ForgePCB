"""A file delta is neither a trusted observation grant nor permission to commit."""
from contextlib import closing
from dataclasses import replace
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import capture_change as cc, project, project_host
from forgepcb.checkpoint_change import Pair
import test_placement_binding as fixture


class CheckpointTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "checkpoints.forgepcb"
        self.left, self.right = fixture.PlacementBindingTests(), fixture.PlacementBindingTests()
        for side in (self.left, self.right):
            self.addCleanup(side.doCleanups)
            side.setUp()
        self.right.load(x=10)
        self.old, self.host = self.left.host, self.right.host
        self.host.parent_root = self.old.root
        first = project.init(self.old.root, self.path, "first")
        second = self.save(first["revision"])
        visible = tuple(cc.Artifact(name, key) for name, key in (
            ("entry", "demo.eprj3"), ("board", "demo.epcb2"), ("sheet", "one.esch2")))

        def grant(record, side):
            return cc.Grant(cc.Anchor("test", "move", record["revision"], side.root,
                                     record["fingerprint"]), visible)

        self.pair = Pair(self.path, grant(first, self.old), grant(second, self.host),
                         self.old.key, self.host.key, ("board", "sheet"))

    def save(self, parent):
        with closing(project.open_state(self.path, write=True)) as db:
            return project.save(db, self.host.root, "change", parent)

    def bind(self, owner=None):
        self.host.bind_checkpoint_change(self.old, current=owner or (lambda: self.pair))

    def query(self, **extras):
        q = dict(op="checkpoint-change", observation_id=self.host.key) | extras
        out = io.StringIO()
        project_host.serve(self.host, [json.dumps(q)], out)
        return json.loads(out.getvalue())

    def test_owner_only_and_no_path_or_authorization(self):
        original = self.path.read_bytes()
        self.assertEqual(self.query()["status"], "UNVERIFIED")
        self.assertEqual(self.query(state=str(self.path))["status"], "ERROR")
        self.bind()
        result = self.query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["changed"], ["board"])
        self.assertEqual(result["protected_changes"], ["board"])
        self.assertTrue(result["full_recheck"])
        for flag in ("authorizes_write", "authorizes_dispatch", "engineering_approval"):
            self.assertFalse(result[flag])
        self.assertNotIn("demo.", str(result))
        self.assertNotIn("checkpoints.", str(result))
        self.assertEqual(self.query(), result)
        self.assertEqual(self.path.read_bytes(), original)
        self.right.load(x=10)
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_missing_coverage_wrong_parent_and_protection(self):
        p = self.pair
        left, right = p.before, p.after
        for bad in (replace(p, protected=("other",)),
                    replace(p, previous_id=p.observation_id),
                    replace(p, before=replace(left, anchor=replace(left.anchor, revision="obsolete"))),
                    replace(p, before=replace(left, visible=left.visible[:-1]),
                            after=replace(right, visible=right.visible[:-1]), protected=())):
            with self.assertRaises(ValueError):
                self.bind(lambda: bad)

    def test_previous_reobserved_same_bytes(self):
        self.bind()
        self.left.load()
        self.assertEqual(self.query(), {"status": "STALE"})

    def test_replaced_database_is_not_the_original_registration(self):
        self.bind()
        other = self.path.with_suffix(".copy")
        other.write_bytes(self.path.read_bytes())
        other.replace(self.path)
        self.assertEqual(self.query(), {"status": "STALE"})

    def test_retired_authority(self):
        self.bind()
        self.pair = None
        self.assertEqual(self.query(), {"status": "STALE"})

    def test_damaged_parent_object_not_hidden_by_live_copy(self):
        self.bind()
        with closing(project.open_state(self.path, write=True)) as db, db:
            db.execute("DELETE FROM objects WHERE digest=?", (self.old.cut.hashes["demo.epcb2"],))
        self.assertEqual(self.query(), {"status": "STALE"})

    def test_advancing_checkpoint_same_bytes_at_late_authority_sample(self):
        calls = []

        def current():
            calls.append(True)
            if len(calls) == 3:
                self.save(self.pair.after.anchor.revision)
            return self.pair

        self.bind(current)
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertEqual(len(calls), 3)

    def test_parent_bytes_change_during_authority_read(self):
        calls = []

        def current():
            calls.append(True)
            if len(calls) == 3:
                self.left.board.write_bytes(b"changed")
            return self.pair

        self.bind(current)
        self.assertEqual(self.query(), {"status": "STALE"})
