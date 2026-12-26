"""Isolated synthetic checks for the explicit candidate host routes."""
from dataclasses import replace
from io import StringIO
import json
from threading import Event
from unittest import TestCase

from forgepcb import port_candidate_resume as resume
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project_host import LogicalHost, serve
from test_a50_port_candidate_resume import grant
from test_a69_port_candidate_first_read import FirstFixture, REQUEST


INITIAL = "port-candidate-initial"
CONTINUE = "port-candidate-resume"


def wire(host, *messages):
    source = StringIO("".join(json.dumps(message) + "\n" for message in messages))
    sink = StringIO()
    serve(host, source, sink)
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def observe(host):
    return wire(host, {"op": "observe"})[0]["observation_id"]


def request(key, *, op=INITIAL, **fields):
    return dict(op=op, observation_id=key, **(REQUEST | fields))


class CandidateHostTests(TestCase):
    def test_first_and_resume_preserve_existing_packets(self):
        f = FirstFixture(self)
        trusted = grant(f.scope())
        calls = []

        def owner(host, key, workspace):
            calls.append((host, key, workspace))
            return trusted(workspace)

        host = LogicalHost(f.db, f.origin, f.head["pin"], port_candidate_authorize=owner)
        key = observe(host)
        before = f.stable_workspace()
        first = wire(host, request(key))[0]
        native_first = resume.read_initial(f.service, REQUEST, authorize=trusted)
        self.assertEqual(first, dict(status="BASELINE", observation_id=key, result=json.loads(json.dumps(native_first))))
        selected = first["result"]["selected"]
        self.assertEqual(selected["candidate"]["instance"], "I2C1")
        self.assertEqual(selected["target"]["lock"]["instance"], "I2C2")
        self.assertEqual(selected["target"]["assignment"]["instance"], "I2C2")
        self.assertEqual(selected["dependency"]["state"], "DIRECT_OVERLAP")
        since = first["result"]["cursor"]
        second = wire(host, request(key, op=CONTINUE, since=since))[0]
        native_second = resume.read(f.service, REQUEST | {"since": since}, authorize=trusted)
        self.assertEqual(second, dict(status="CONTEXT", observation_id=key, result=json.loads(json.dumps(native_second))))
        self.assertEqual((native_second["cursor"], native_second["changes"], native_second["reasons"]),
                         (since, [], []))
        self.assertEqual([(h, k) for h, k, _ in calls], [(host, key)] * 4)
        self.assertIs(calls[0][2], calls[1][2])
        self.assertIs(calls[2][2], calls[3][2])
        self.assertIsNot(calls[0][2], calls[2][2])
        self.assertEqual(f.stable_workspace(), before)

    def test_current_observation_does_not_stand_in_for_historical_cursor(self):
        f = FirstFixture(self)
        old = grant(f.scope())
        old_host = LogicalHost(f.db, f.origin, f.head["pin"], port_candidate_authorize=lambda h, k, w: old(w))
        old_key = observe(old_host)
        since = wire(old_host, request(old_key))[0]["result"]["cursor"]
        f.confirm("next-unrelated-check", f.locked)
        current = grant(f.scope())
        host = LogicalHost(f.db, f.origin, f.head["pin"], port_candidate_authorize=lambda h, k, w: current(w))
        key = observe(host)
        before = f.stable_workspace()
        self.assertEqual(wire(host, request(old_key, op=CONTINUE, since=since)), [{"status": "STALE"}])
        self.assertEqual(wire(old_host, request(old_key, op=CONTINUE, since=since)), [{"status": "HOLD"}])
        result = wire(host, request(key, op=CONTINUE, since=since))[0]
        self.assertEqual((result["status"], result["observation_id"]), ("CONTEXT", key))
        packet = result["result"]
        self.assertEqual(packet["changes"], [])
        self.assertEqual(packet["reasons"], ["candidate_direct_occupancy_rechecked_at_new_cut"])
        self.assertEqual(packet["cursor"]["workspace_pin"], f.head["pin"])
        self.assertNotEqual(packet["cursor"], since)
        self.assertEqual(f.stable_workspace(), before)

    def test_exact_requests_and_independent_grant(self):
        f = FirstFixture(self)
        good = grant(f.scope())
        old_route_calls = []

        def unrelated(*args):
            old_route_calls.append(args)
            return good(args[2])

        host = LogicalHost(f.db, f.origin, f.head["pin"], feedback_authorize=unrelated,
                           fragment_authorize=unrelated, port_review_authorize=unrelated,
                           port_location_observe=unrelated, renewal_authorize=unrelated)
        key = observe(host)
        before = f.stable_workspace()
        denied = wire(host, request(key), request(key, op=CONTINUE, since={}))
        self.assertEqual(denied, [{"status": "HOLD"}] * 2)
        self.assertEqual(old_route_calls, [])
        calls = []

        def rightful(_host, key, workspace):
            calls.append(key)
            return good(workspace)

        host = LogicalHost(f.db, f.origin, f.head["pin"], port_candidate_authorize=rightful)
        key = observe(host)
        malformed = [
            request(key, pin=f.head["pin"]), request(key, access=True),
            request(key, since={}), request(key, candidate=None), request(key, op=CONTINUE),
            request(key, op=CONTINUE, since=[]), request(key, op=CONTINUE, since={}, page={}),
        ]
        self.assertEqual(wire(host, *malformed),
                         [{"status": "ERROR", "reason": "invalid_request_or_unavailable_input"}] * len(malformed))
        self.assertEqual(calls, [])
        self.assertEqual(wire(host, request(key, candidate="I2C2")), [{"status": "HOLD"}])
        since = wire(host, request(key))[0]["result"]["cursor"]
        self.assertEqual(wire(host, request(key, op=CONTINUE, since=since | {"generation": True})),
                         [{"status": "REBUILD"}])
        self.assertEqual(wire(host, request(key, op=CONTINUE, since={})), [{"status": "REBUILD"}])
        self.assertEqual(wire(host, request(key, op=CONTINUE, since=since))[0]["result"]["cursor"], since)
        self.assertEqual(f.stable_workspace(), before)

    def test_real_authority_rechecked_and_session_cannot_change(self):
        f = FirstFixture(self)
        before = f.stable_workspace()
        for move in ("withdraw", "retire", "replace-service", "replace-key", "close", "wrong-pin"):
            with self.subTest(move=move):
                retired = Event()
                trusted = grant(f.scope(), retirement=retired)
                calls = []

                def owner(host, key, workspace):
                    calls.append((key, workspace))
                    access = trusted(workspace)
                    if move == "wrong-pin":
                        scope = access.candidate.scope
                        cut = replace(scope.cut, pin="a" * 64)
                        return replace(access, candidate=replace(access.candidate, scope=replace(scope, cut=cut)))
                    if len(calls) == 2:
                        if move == "withdraw":
                            return None
                        if move == "retire":
                            retired.set()
                        if move == "replace-service":
                            host.service = ConfigurationService.open(f.db, f.origin, expected_pin=f.head["pin"])
                        if move == "replace-key":
                            observe(host)
                        if move == "close":
                            host.request({"op": "close"})
                    return access

                host = LogicalHost(f.db, f.origin, f.head["pin"], port_candidate_authorize=owner)
                key = observe(host)
                expected = "STALE" if move in ("replace-service", "replace-key", "close") else "HOLD"
                self.assertEqual(wire(host, request(key)), [{"status": expected}])
                self.assertEqual([called_key for called_key, _ in calls], [key] * (1 if move == "wrong-pin" else 2))
        self.assertEqual(f.stable_workspace(), before)

    def test_tail_changed_inside_terminal_callback_withholds_continuation(self):
        f = FirstFixture(self)
        old = grant(f.scope())
        replies = []

        def owner(_host, _key, workspace):
            replies.append(workspace)
            if len(replies) == 4:  # Second authority sample of the real continuation.
                f.confirm("tail-moved-during-read", f.locked)
            return old(workspace)

        host = LogicalHost(f.db, f.origin, f.head["pin"], port_candidate_authorize=owner)
        key = observe(host)
        since = wire(host, request(key))[0]["result"]["cursor"]
        self.assertEqual(wire(host, request(key, op=CONTINUE, since=since)), [{"status": "HOLD"}])
        self.assertEqual(len(replies), 4)
        self.assertNotEqual(f.head["pin"], since["workspace_pin"])
