"""Exercise actual wire delivery, not just the intermediate Python result."""
import json
from io import StringIO
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project_host
import test_native_endpoint_pose_review as fixtures


class PoseDeliveryTests(TestCase):
    setup_pair = fixtures.NativeEndpointPoseReviewTests.setup_pair

    def run_query(self, w, sink):
        msg = dict(op="endpoint-pose-recheck", observation_id=w.current.key,
                   target_persistent_id=w.ids["native-a"])
        project_host.serve(w.current, [json.dumps(msg)], sink)

    def test_change_during_encoding_has_no_detail(self):
        for action in ("withdraw", "observe", "retire"):
            with self.subTest(action=action):
                w = self.setup_pair()
                retire = w.current.bind_endpoint_pose_recheck(w.previous, current=w.holder)
                sink = StringIO()
                original = json.dumps
                seen = []

                def encode(answer, *args, **kwargs):
                    output = original(answer, *args, **kwargs)
                    if isinstance(answer, dict) and answer.get("status") == "REFERENCE_ONLY":
                        seen.append(sink.getvalue())
                        if action == "withdraw":
                            w.active = None
                        elif action == "observe":
                            w.previous.request({"op": "observe"})
                        else:
                            retire()
                    return output

                with patch.object(project_host.json, "dumps", side_effect=encode):
                    self.run_query(w, sink)
                self.assertEqual(seen, [""])
                self.assertEqual(json.loads(sink.getvalue()), {"status": "STALE"})
                self.assertEqual(w.query(), {"status": "STALE"})

    def test_authority_unavailable_at_wire_boundary_retires_lease(self):
        w = self.setup_pair()
        encoded = False
        original = json.dumps

        def encode(value, *args, **kwargs):
            nonlocal encoded
            wire = original(value, *args, **kwargs)
            if isinstance(value, dict) and value.get("status") == "REFERENCE_ONLY":
                encoded = True
            return wire

        def holder():
            if encoded:
                raise OSError("local owner unavailable")
            return w.active

        w.bind(holder)
        sink = StringIO()
        with patch.object(project_host.json, "dumps", side_effect=encode):
            self.run_query(w, sink)
        self.assertTrue(encoded)
        self.assertEqual(json.loads(sink.getvalue()), {"status": "STALE"})
        encoded = False
        self.assertEqual(w.query(), {"status": "STALE"})

    def test_owner_retirement_waits_for_flush_even_on_io_failure(self):
        for fail in (False, True):
            with self.subTest(fail=fail):
                w = self.setup_pair()
                retire = w.current.bind_endpoint_pose_recheck(w.previous, current=w.holder)
                started, done = Event(), Event()

                def withdraw():
                    started.set()
                    retire()
                    done.set()

                worker = Thread(target=withdraw, daemon=True)
                test = self

                class Sink(StringIO):
                    def write(self, value):
                        worker.start()
                        test.assertTrue(started.wait(2))
                        return super().write(value)

                    def flush(self):
                        test.assertFalse(done.wait(.05))
                        if fail:
                            raise OSError("sink closed")
                        super().flush()

                sink = Sink()
                if fail:
                    with self.assertRaises(OSError):
                        self.run_query(w, sink)
                else:
                    self.run_query(w, sink)
                worker.join(2)
                self.assertTrue(done.is_set())
                self.assertEqual(json.loads(sink.getvalue())["status"], "REFERENCE_ONLY")
                self.assertEqual(w.query(), {"status": "STALE"})
