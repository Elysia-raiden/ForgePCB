"""Bounded preview of two retained, separately witnessed placement observations."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import placement_binding as binding
from test_event_inputs import bound, native_child, native_root
import test_placement_binding as fixture


class ChangeTests(TestCase):
    def setUp(self):
        self.left, self.right = fixture.PlacementBindingTests(), fixture.PlacementBindingTests()
        for side in (self.left, self.right):
            self.addCleanup(side.doCleanups)
            side.setUp()
        self.right.load(x=80)
        self.link()

    def link(self, *, missing=False, x=2032000, wrong_parent=False):
        design, first, _ = native_root()
        if missing:
            first = bound(first.history, replace(first.physical, stack=None, traces=None))
        poses = tuple(replace(item, pose=replace(item.pose, x_nm=x))
                      if item.component_id == self.left.target.object_id else item
                      for item in first.physical.placements)
        second = native_child(first, design, placements=poses)
        if wrong_parent:
            second = bound(second.history, replace(second.physical, parent_sha256="0" * 64))
        for side, data in ((self.left, first), (self.right, second)):
            side.data = data
            side.scope = replace(side.scope, head=data.expected, physical_sha256=data.expected_physical_sha256)

    def scopes(self):
        return self.left.scope, self.right.scope

    def preview(self, provider=None, backwards=False):
        a, b = (self.right, self.left) if backwards else (self.left, self.right)
        return binding.preview_change(a.host, a.data, b.host, b.data, current=provider or self.scopes)

    def withheld(self, result):
        self.assertEqual(set(result), {"status"})
        self.assertIn(result["status"], ("STALE", "UNVERIFIED", "MISMATCH"))

    def test_only_selected_delta_not_an_event_or_dispatch(self):
        for missing in (False, True):
            self.link(missing=missing)
            row = self.preview()
            self.assertEqual(row["status"], "REFERENCE_ONLY")
            self.assertEqual(row["object_id"], "placement/" + self.left.target.object_id)
            self.assertEqual(row["changed"], ("x_nm",))
            self.assertEqual(row["delta_nm"], (2032000, 0))
            self.assertEqual(row["before"]["pose"]["x_nm"], 0)
            self.assertEqual(row["after"]["pose"]["x_nm"], 2032000)
            self.assertFalse(row["authorizes_dispatch"])
            self.assertFalse(row["engineering_approval"])
            self.assertEqual(row["full_recheck"], missing)
            for key, side in (("before", self.left), ("after", self.right)):
                self.assertEqual(row[key]["observation_id"], side.scope.observation_id)
                self.assertEqual(row[key]["line"], 11)
                self.assertEqual(row[key]["gaps"], {"stackup": 1, "trace-coverage": 1} if missing else {})
        self.assertNotIn("fixed", str(row))

    def test_a_new_capture_need_not_move_the_target(self):
        self.right.load()
        self.link(x=0)
        self.assertEqual(self.preview()["changed"], ())

    def test_no_result_on_nonadjacent_or_mismatching_capture(self):
        self.withheld(self.preview(lambda: tuple(reversed(self.scopes())), backwards=True))
        self.link(wrong_parent=True)
        self.withheld(self.preview())
        self.link(x=254)
        self.assertEqual(self.preview(), {"status": "MISMATCH"})

    def test_both_grants_required_and_must_survive_late_reads(self):
        left, right = self.scopes()
        for invalid in (None, (left,), (left, replace(right, locked=0)),
                        (replace(left, document="other"), right),
                        (left, replace(right, target=replace(right.target, object_id="other")))):
            self.withheld(self.preview(lambda: invalid))
        old = self.right.host.request
        observed = []

        def read_then_retire(msg):
            result = old(msg)
            self.left.host.request({"op": "observe"})
            observed.append(True)
            return result

        with patch.object(self.right.host, "request", read_then_retire):
            self.withheld(self.preview())
        self.assertTrue(observed)

    def test_no_delta_if_first_original_changed_during_second_read(self):
        old = self.right.host.request

        def read_then_change(msg):
            result = old(msg)
            self.left.board.write_bytes(b"changed")
            return result

        with patch.object(self.right.host, "request", read_then_change):
            self.assertEqual(self.preview(), {"status": "STALE"})

    def test_missing_joint_grant_during_delivery_never_reuses_individual_matches(self):
        live = [True]
        current_cut = self.right.host.cut
        validate = current_cut.current
        visited = []
        original = binding.impact

        def after_impact(*args):
            result = original(*args)
            visited.append(True)
            return result

        def check_cut(cut):
            if cut is current_cut and visited:
                live[0] = False
            return base(cut)

        base = type(current_cut).current
        with patch.object(binding, "impact", after_impact), patch.object(type(current_cut), "current", check_cut):
            result = self.preview(lambda: self.scopes() if live[0] else None)
        self.assertEqual(result, {"status": "STALE"})
        self.assertFalse(live[0])
        self.assertTrue(validate())

    def test_persistent_id_and_frame_cannot_replace_the_parent_check(self):
        self.left.data = self.right.data
        self.left.load(x=80)
        self.withheld(self.preview())

    def test_prior_bytes_must_survive_the_second_inventory(self):
        from forgepcb import project_host

        read = project_host._bytes
        changes = []
        cut = self.right.host.cut
        impact = binding.impact
        final = []

        def planned(*args):
            value = impact(*args)
            final.append(True)
            return value

        def read_and_drift(root, key, stamp):
            raw = read(root, key, stamp)
            if final and root == self.right.host.root and not changes:
                board = self.left.board
                board.write_bytes(board.read_bytes() + b"\n")
                changes.append(True)
            return raw

        with patch.object(binding, "impact", planned), patch.object(project_host, "_bytes", read_and_drift):
            result = self.preview()
        self.assertEqual(changes, [True])
        self.assertFalse(self.left.host.cut.current())
        self.assertTrue(cut.current())
        self.assertEqual(result, {"status": "STALE"})

    def inventory_interleave(self, side, action):
        original = binding._inventory
        changes = []

        def inventory(root):
            if root == side.host.root and not changes:
                changes.append(True)
                action()
            return original(root)

        with patch.object(binding, "_inventory", inventory):
            reply = self.preview()
        self.assertEqual(changes, [True])
        self.assertEqual(reply, {"status": "STALE"})

    def test_parent_observation_changes_during_joint_inventory(self):
        self.inventory_interleave(self.right, lambda: self.left.host.request({"op": "observe"}))

    def test_same_length_edit_with_restored_mtime_during_inventory(self):
        import os

        path = self.left.board
        prior = path.stat()
        raw = path.read_bytes()

        def edit():
            changed = raw.replace(b'"R1"', b'"R9"', 1)
            self.assertNotEqual(changed, raw)
            path.write_bytes(changed)
            os.utime(path, ns=(prior.st_atime_ns, prior.st_mtime_ns))
            self.assertEqual(path.stat().st_mtime_ns, prior.st_mtime_ns)
            self.assertEqual(path.stat().st_size, prior.st_size)

        self.inventory_interleave(self.left, edit)

    def test_originals_must_still_match_when_final_joint_grant_returns(self):
        import os

        cls = type(self.left.host.cut)
        verify = cls.current
        impact = binding.impact
        armed, checks, changed = [], [], []

        def start(*args):
            result = impact(*args)
            armed.append(True)
            return result

        def checked(cut):
            result = verify(cut)
            if armed:
                checks.append(cut)
            return result

        def grants():
            if len(checks) == 3 and not changed:
                path = self.left.board
                st = path.stat()
                raw = path.read_bytes()
                path.write_bytes(raw.replace(b'"R1"', b'"R8"', 1))
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
                changed.append(path.read_bytes() != raw)
            return self.scopes()

        with patch.object(binding, "impact", start), patch.object(cls, "current", checked):
            result = self.preview(grants)
        self.assertEqual(changed, [True])
        self.assertEqual(result, {"status": "STALE"})
