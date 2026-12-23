"""Exercise the single local authority over the checkpoint and physical views."""
from contextlib import closing
from dataclasses import replace
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import capture_change, checkpoint_change, placement_binding, project, project_host
import test_placement_change as fixture


class ReviewTests(TestCase):
    def setUp(self):
        case = self.case = fixture.ChangeTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.link(missing=True)
        old, new = self.old, self.new = case.left.host, case.right.host
        new.parent_root = old.root
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        state = self.state = Path(temp.name) / "checkpoints.forgepcb"
        first = project.init(old.root, state, "before")
        second = self.advance(first["revision"])
        files = tuple(capture_change.Artifact(*k) for k in (
            ("entry", "demo.eprj3"), ("board", "demo.epcb2"), ("page", "one.esch2")))

        def grant(host, card):
            anchor = capture_change.Anchor("demo", "move", card["revision"], host.root, card["fingerprint"])
            return capture_change.Grant(anchor, files)

        self.files = checkpoint_change.Pair(state, grant(old, first), grant(new, second),
                                           old.key, new.key, ("page",))
        self.authority = checkpoint_change.Translation("op-1", self.files, *case.scopes(), (2032000, 0))

    def advance(self, parent):
        with closing(project.open_state(self.state, write=True)) as db:
            return project.save(db, self.new.root, "next", parent)

    def bind(self, current=None):
        self.new.bind_checkpoint_review(self.old, self.case.left.data, self.case.right.data,
                                        current=current or (lambda: self.authority))

    def query(self, **override):
        msg = dict(op="checkpoint-review", observation_id=self.new.key, document="board", local_id="board-a")
        out = io.StringIO()
        project_host.serve(self.new, [json.dumps(msg | override)], out)
        return json.loads(out.getvalue())

    def test_invalid_sessions_never_consult_the_owner(self):
        empty = project_host.ProjectHost(self.old.root)
        for old, new in ((self.new, self.new), (empty, self.new), (self.old, empty)):
            for joint in (False, True):
                with self.subTest(old=old, new=new, joint=joint), self.assertRaises(ValueError):
                    def forbidden():
                        self.fail("owner probed before the observation pair was available")

                    if joint:
                        new.bind_checkpoint_review(old, self.case.left.data, self.case.right.data,
                                                   current=forbidden)
                    else:
                        new.bind_checkpoint_change(old, current=forbidden)

    def test_registration_cannot_follow_same_bytes_to_a_new_observation(self):
        def register(joint, current):
            if joint:
                self.bind(current)
            else:
                self.new.bind_checkpoint_change(self.old, current=current)

        def renew(side, joint):
            side.request({"op": "observe"})
            self.files = replace(self.files, previous_id=self.old.key, observation_id=self.new.key)
            self.authority = replace(self.authority, checkpoints=self.files,
                                     before=replace(self.authority.before, observation_id=self.old.key),
                                     after=replace(self.authority.after, observation_id=self.new.key))
            return self.authority if joint else self.files

        for joint in (False, True):
            for side in (self.old, self.new):
                with self.subTest(joint=joint, side=side):
                    renew(self.new, joint)
                    with self.assertRaises(ValueError):
                        register(joint, lambda: renew(side, joint))
                    self.assertIsNone(self.new._checkpoint_review)
                    self.assertIsNone(self.new._checkpoint_change)
                    register(joint, lambda: self.authority if joint else self.files)
                    result = self.query() if joint else self.new.request(
                        dict(op="checkpoint-change", observation_id=self.new.key))
                    self.assertEqual(result["status"], "REFERENCE_ONLY")

    def test_one_observation_joint_evidence_not_dispatch(self):
        original = self.state.read_bytes()
        self.bind()
        result = self.query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["operation_id"], "op-1")
        self.assertEqual(result["changed"], ["board"])
        self.assertEqual(result["protected_changes"], [])
        pose = result["placement"]
        self.assertEqual(pose["before"]["observation_id"], result["previous_observation_id"])
        self.assertEqual(pose["after"]["observation_id"], result["observation_id"])
        self.assertEqual(pose["delta_nm"], [2032000, 0])
        self.assertEqual(pose["after"]["gaps"], {"stackup": 1, "trace-coverage": 1})
        self.assertEqual(result["required_actions"], ["complete_native_evidence", "full_recheck"])
        self.assertTrue(result["full_recheck"])
        for flag in ("authorizes_write", "authorizes_dispatch", "engineering_approval"):
            self.assertFalse(result[flag])
        self.assertNotIn("demo.epcb2", str(result))
        self.assertEqual(self.query(), result)
        self.assertEqual(self.state.read_bytes(), original)
        self.assertEqual(self.new.request(dict(op="checkpoint-change",
                                              observation_id=self.new.key))["status"], "UNVERIFIED")

    def test_individual_permissions_cannot_be_composed_by_json(self):
        self.new.bind_checkpoint_change(self.old, current=lambda: self.files)
        self.new.bind_placement_change(self.old, self.case.left.data, self.case.right.data,
                                       current=self.case.scopes)
        self.assertEqual(self.query()["status"], "UNVERIFIED")
        self.assertEqual(self.query(operation_id="op-1")["status"], "ERROR")
        self.assertEqual(self.query(protected=[])["status"], "ERROR")
        self.bind()
        with self.assertRaises(ValueError):
            self.bind()
        for args in ({"document": "other"}, {"local_id": "another"}):
            row = self.query(**args)
            self.assertEqual(row["status"], "UNVERIFIED")
            self.assertNotIn("placement", row)
            self.assertNotIn("changed", row)

    def test_protection_and_unplanned_move_are_not_lost_on_incomplete_board(self):
        self.authority = replace(self.authority, checkpoints=replace(self.files, protected=("board",)),
                                 expected_delta_nm=(0, 0))
        self.bind()
        row = self.query()
        self.assertEqual(row["protected_changes"], ["board"])
        self.assertEqual(row["required_actions"], ["review_protected_files", "review_translation",
                                                   "complete_native_evidence", "full_recheck"])

    def test_grants_not_for_this_capture_or_project(self):
        a = self.authority
        b = a.before
        for wrong in (replace(a, before=replace(b, observation_id=self.new.key)),
                      replace(a, before=replace(b, fingerprint=a.after.fingerprint)),
                      replace(a, before=replace(b, head=replace(b.head, project_id="elsewhere"))),
                      replace(a, after=replace(a.after, document="other")),
                      replace(a, expected_delta_nm=(True, 0))):
            with self.assertRaises(ValueError):
                self.bind(lambda: wrong)

    def test_wrong_physical_parent_cannot_disclose_even_the_file_diff(self):
        self.case.link(missing=True, wrong_parent=True)
        self.authority = replace(self.authority, after=self.case.right.scope)
        self.bind()
        row = self.query()
        self.assertEqual(row["status"], "UNVERIFIED")
        self.assertNotIn("changed", row)
        self.assertNotIn("placement", row)

    def test_transient_authority_loss_is_not_repaired_by_later_reads(self):
        calls = []

        def current():
            calls.append(True)
            return None if len(calls) == 5 else self.authority

        self.bind(current)
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertIsNone(self.new.key)

    def test_change_after_pose_calculation_requires_new_observation(self):
        self.bind()
        preview = placement_binding.preview_change

        def change(*args, **kwargs):
            result = preview(*args, **kwargs)
            self.advance(self.files.after.anchor.revision)
            return result

        with patch.object(placement_binding, "preview_change", change):
            self.assertEqual(self.query(), {"status": "STALE"})

    def test_operation_changes_before_response(self):
        self.bind()
        preview = placement_binding.preview_change

        def switch(*args, **kwargs):
            result = preview(*args, **kwargs)
            self.authority = replace(self.authority, operation_id="op-2")
            return result

        with patch.object(placement_binding, "preview_change", switch):
            self.assertEqual(self.query(), {"status": "STALE"})
