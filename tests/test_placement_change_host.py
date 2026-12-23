"""The request can select a previously linked target but cannot provide authority."""
import io
import json
from unittest import TestCase

from forgepcb.project_host import serve
import test_placement_change as pair


class HostChangeTests(TestCase):
    def setUp(self):
        self.p = pair.ChangeTests()
        self.addCleanup(self.p.doCleanups)
        self.p.setUp()
        self.p.link(missing=True)
        self.old, self.new = self.p.left, self.p.right
        self.host = self.new.host
        self.host.parent_root = self.old.host.root

    def register(self, current=None):
        self.host.bind_placement_change(self.old.host, self.old.data, self.new.data,
                                        current=current or self.p.scopes)

    def query(self, **changes):
        row = dict(op="placement-change", observation_id=self.host.key, document="board", local_id="board-a")
        output = io.StringIO()
        serve(self.host, [json.dumps(row | changes)], output)
        return json.loads(output.getvalue())

    def test_bound_reference_via_actual_request_loop(self):
        self.assertEqual(self.query()["status"], "UNVERIFIED")
        self.register()
        row = self.query()
        self.assertEqual(row["status"], "REFERENCE_ONLY")
        self.assertEqual(row["delta_nm"], [2032000, 0])
        self.assertEqual((row["document"], row["local_id"]), ("board", "board-a"))
        self.assertTrue(row["full_recheck"])
        self.assertFalse(row["engineering_approval"])
        self.assertFalse(row["authorizes_dispatch"])
        self.assertEqual(self.host.key, row["after"]["observation_id"])
        self.assertEqual(self.old.host.key, row["before"]["observation_id"])
        self.assertEqual(row["after"]["gaps"]["stackup"], 1)
        for args in ({"local_id": "board-b"}, {"document": "other"}, {"before": {}},
                     {"current": True}, {"root": "elsewhere"}):
            result = self.query(**args)
            self.assertIn(result["status"], ("UNVERIFIED", "ERROR"))
            self.assertNotIn("before", result)
            self.assertNotIn("delta_nm", result)
        self.assertEqual(self.query()["status"], "REFERENCE_ONLY")

    def test_observe_is_not_authority_renewal(self):
        self.register()
        old = self.host.key
        self.host.request({"op": "observe"})
        self.assertEqual(self.query(observation_id=old)["status"], "STALE")
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_retired_parent_and_owner_revoke_both_sides(self):
        live = [True]
        self.register(lambda: self.p.scopes() if live[0] else None)
        live[0] = False
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertIsNone(self.host.key)
        self.new.load(x=80)
        self.register()
        self.old.host.request({"op": "observe"})
        self.assertEqual(self.query(), {"status": "STALE"})

    def test_only_configured_predecessor_and_no_silent_replacement(self):
        self.host.parent_root = self.host.root
        with self.assertRaises(ValueError):
            self.register()
        self.host.parent_root = self.old.host.root
        self.register()
        with self.assertRaises(ValueError):
            self.register()

    def test_lost_authority_cannot_reappear_in_the_same_response(self):
        reads = []

        def provider():
            reads.append(True)
            return None if len(reads) == 3 else self.p.scopes()

        self.register(provider)
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertIsNone(self.host.key)

    def test_controlled_close_during_read_has_no_partial_answer(self):
        reads = []

        def provider():
            reads.append(True)
            if len(reads) == 3:
                self.host.request({"op": "close"})
            return self.p.scopes()

        self.register(provider)
        self.assertEqual(self.query(), {"status": "STALE"})
        self.assertTrue(self.host.closed)

    def test_last_host_check_spans_both_originals(self):
        from unittest.mock import patch
        from forgepcb import placement_binding
        self.register()
        cut = self.host.cut
        check = type(cut).current
        real = placement_binding.preview_change
        calculated, changed = [], []

        def preview(*args, **kwargs):
            value = real(*args, **kwargs)
            self.assertEqual(value["status"], "REFERENCE_ONLY")
            calculated.append(True)
            return value

        def verify(item):
            if calculated:
                if item is self.old.host.cut:
                    calculated.append(True)
                if item is cut and len(calculated) > 1 and not changed:
                    self.old.board.write_bytes(b"retired")
                    changed.append(True)
            return check(item)

        with patch.object(placement_binding, "preview_change", preview), patch.object(type(cut), "current", verify):
            result = self.query()
        self.assertTrue(changed)
        self.assertEqual(result, {"status": "STALE"})

    def test_changing_first_file_inside_host_owner_sample_retires_answer(self):
        from unittest.mock import patch
        from forgepcb import placement_binding

        live, changed = [], []
        preview = placement_binding.preview_change

        def after(*args, **kwargs):
            result = preview(*args, **kwargs)
            self.assertEqual(result["status"], "REFERENCE_ONLY")
            live.append(True)
            return result

        def sample():
            if live and not changed:
                self.old.board.write_bytes(b"changed")
                changed.append(True)
            return self.p.scopes()

        self.register(sample)
        with patch.object(placement_binding, "preview_change", after):
            self.assertEqual(self.query(), {"status": "STALE"})
        self.assertTrue(changed)

    def test_parent_setting_change_after_last_sample_retires_link(self):
        from unittest.mock import patch
        from forgepcb import placement_binding

        sampled, after, changed = [], [], []
        original = placement_binding.preview_change
        cut = self.old.host.cut
        check = type(cut).current

        def provider():
            if after:
                sampled.append(True)
            return self.p.scopes()

        def preview(*args, **kwargs):
            result = original(*args, **kwargs)
            after.append(True)
            return result

        def verify(item):
            result = check(item)
            if item is cut and len(sampled) == 2 and not changed:
                self.host.parent_root = self.host.root
                changed.append(True)
            return result

        self.register(provider)
        with patch.object(placement_binding, "preview_change", preview), patch.object(type(cut), "current", verify):
            reply = self.query()
        self.assertTrue(changed)
        self.assertEqual(reply, {"status": "STALE"})
        self.assertIsNone(self.host.key)
