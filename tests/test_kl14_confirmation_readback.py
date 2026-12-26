"""Synthetic logical-host tests for read-only reconciliation of a lost reply."""
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from forgepcb import configuration_confirmation_readback as readback
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project_host import LogicalHost, serve
from forgepcb.transactions import Workspace
from test_a51_configuration_confirmation_readback import Fixture, approval


def wire(host, *messages):
    sink = StringIO()
    serve(host, StringIO("".join(json.dumps(message) + "\n" for message in messages)), sink)
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def observe(host):
    return wire(host, {"op": "observe"})[0]["observation_id"]


def request(key, **fields):
    return dict(op="confirmation-readback", observation_id=key, **fields)


def host_for(fixture, trusted):
    return LogicalHost(fixture.db, fixture.anchor, fixture.head["pin"],
                       confirmation_readback_authorize=lambda host, key, workspace: trusted(workspace))


class ConfirmationReadbackHostTests(TestCase):
    def fixture(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        return Fixture(self, Path(scratch.name))

    def test_lost_reply_delivers_original_event_without_resend(self):
        f = self.fixture()
        pending, draft = f.prepare(f.draft, "lost-transport-reply")
        original = f.submit(pending, draft, lose_reply=True)
        trusted = approval(pending, f.observe())
        calls = []

        def holder(host, key, workspace):
            calls.append((host, key, workspace))
            return trusted(workspace)

        host = LogicalHost(f.db, f.anchor, f.head["pin"], confirmation_readback_authorize=holder)
        key = observe(host)
        before, cli_calls = f.disk(), list(f.calls)
        with patch.object(ConfigurationService, "confirm", side_effect=AssertionError("resubmitted")), \
             patch.object(Workspace, "confirm_configuration", side_effect=AssertionError("wrote")), \
             patch.object(Workspace, "reconcile", side_effect=AssertionError("write-side reconciliation")):
            reply = wire(host, request(key))[0]
            native = readback.read(f.service(), authorize=trusted)
        self.assertEqual(reply, dict(status="CONFIRMED", observation_id=key, result=native))
        self.assertEqual(native["confirmation"]["event_id"], original["event_id"])
        self.assertEqual(native["confirmation"]["operation_id"], pending.operation_id)
        self.assertEqual(native["confirmation"]["relation"], "CURRENT")
        self.assertIs(native["read_only"], True)
        self.assertIs(native["draft_bytes_verified"], False)
        self.assertIs(native["authorizes_retry"], False)
        self.assertEqual([(h, k) for h, k, _ in calls], [(host, key)] * 2)
        self.assertIs(calls[0][2], calls[1][2])
        self.assertEqual((f.disk(), f.calls), (before, cli_calls))
        submits = [call for call in f.calls if call["action"] == "confirm"]
        self.assertEqual(len(submits), 1)
        self.assertIs(submits[0]["discarded"], True)

    def test_input_is_only_the_current_observation_and_old_grants_do_not_substitute(self):
        f = self.fixture()
        pending, original = f.confirm(f.draft, "never-select-on-wire")
        trusted = approval(pending, f.observe())
        old_calls = []

        def unrelated(*args):
            old_calls.append(args)

        host = LogicalHost(f.db, f.anchor, f.head["pin"], fragment_authorize=unrelated,
                           feedback_authorize=unrelated, renewal_authorize=unrelated,
                           port_review_authorize=unrelated, port_location_observe=unrelated,
                           port_candidate_authorize=unrelated)
        key = observe(host)
        self.assertEqual(wire(host, request(key)), [{"status": "HOLD"}])
        self.assertEqual(old_calls, [])

        calls = []
        def holder(_host, key, workspace):
            calls.append(key)
            return trusted(workspace)

        host = LogicalHost(f.db, f.anchor, f.head["pin"], confirmation_readback_authorize=holder)
        current = observe(host)
        err = {"status": "ERROR", "reason": "invalid_request_or_unavailable_input"}
        invalid = [{"op": "confirmation-readback"}, request(current, operation_id=pending.operation_id),
                   request(current, actor=pending.actor), request(current, pin=f.head["pin"]),
                   request(current, preview_digest=pending.preview_digest), request(current, retry=True),
                   request(current, confirmation=original), request(current, draft=f.draft)]
        self.assertEqual(wire(host, *invalid), [err] * len(invalid))
        self.assertEqual(wire(host, request(key)), [{"status": "STALE"}])
        self.assertEqual(calls, [])
        self.assertEqual(wire(host, request(current))[0]["result"]["confirmation"]["event_id"], original["event_id"])

    def test_exact_pending_and_task_relation_are_kept_separate_from_current_view(self):
        f = self.fixture()
        original_pending, original = f.confirm(f.draft, "former-configuration")
        newest_pending, newest = f.confirm(f.draft | {"checks": {"spice": "AUTO"}}, "new-policy")
        f.rebound()
        before = f.disk()
        for pending, event, expected in (
            (original_pending, original, "HISTORICAL_REVISION_ADVANCED"),
            (newest_pending, newest, "HISTORICAL_TASK_ADVANCED"),
        ):
            with self.subTest(expected=expected):
                host = host_for(f, approval(pending, f.observe()))
                data = wire(host, request(observe(host)))[0]
                self.assertEqual(data["status"], "CONFIRMED")
                receipt = data["result"]["confirmation"]
                self.assertEqual((receipt["event_id"], receipt["relation"]), (event["event_id"], expected))
        for incorrect in (replace(original_pending, actor="another-actor"),
                          replace(original_pending, operation_id="no-matching-confirmation"),
                          replace(original_pending, preview_digest="0" * 64),
                          replace(original_pending, parent_pin="1" * 64)):
            host = host_for(f, approval(incorrect, f.observe()))
            self.assertEqual(wire(host, request(observe(host))), [{"status": "UNVERIFIED"}])
        host = host_for(f, approval(newest_pending, replace(f.observe(), pin="2" * 64)))
        self.assertEqual(wire(host, request(observe(host))), [{"status": "UNVERIFIED"}])
        self.assertEqual(f.disk(), before)

    def test_terminal_authority_and_host_lineage(self):
        f = self.fixture()
        pending, _ = f.confirm(f.draft, "confirmation-to-withhold")
        before = f.disk()
        for change in ("withdraw", "retire", "close", "renew-observation", "replace-service", "replace-attempt"):
            with self.subTest(change=change):
                retired = Event()
                trusted = approval(pending, f.observe(), retired=retired)
                calls = []

                def holder(host, key, workspace):
                    calls.append(key)
                    grant = trusted(workspace)
                    if len(calls) == 2:
                        if change == "withdraw":
                            return None
                        if change == "retire":
                            retired.set()
                        if change == "close":
                            host.request({"op": "close"})
                        if change == "renew-observation":
                            observe(host)
                        if change == "replace-service":
                            host.service = f.service()
                        if change == "replace-attempt":
                            grant = replace(grant, pending=replace(pending, actor="other"))
                    return grant

                host = LogicalHost(f.db, f.anchor, f.head["pin"], confirmation_readback_authorize=holder)
                key = observe(host)
                expected = "STALE" if change in ("close", "renew-observation", "replace-service") else "UNVERIFIED"
                self.assertEqual(wire(host, request(key)), [{"status": expected}])
                self.assertEqual(calls, [key, key])
        self.assertEqual(f.disk(), before)

    def test_terminal_writer_advances_only_its_own_transaction(self):
        f = self.fixture()
        pending, original = f.confirm(f.draft, "previous-confirmation")
        competing, draft = f.prepare(f.draft | {"checks": {"spice": "AUTO"}}, "real-later-write")
        previous = approval(pending, f.observe())
        samples = []
        changed = []

        def holder(_host, key, workspace):
            samples.append(key)
            if len(samples) == 2:
                f.submit(competing, draft)
                changed.append(f.disk())
            return previous(workspace)

        host = LogicalHost(f.db, f.anchor, f.head["pin"], confirmation_readback_authorize=holder)
        old_key = observe(host)
        self.assertEqual(wire(host, request(old_key)), [{"status": "UNVERIFIED"}])
        self.assertEqual((len(samples), len(f.head["events"]), f.disk()), (2, 2, changed[0]))
        new = host_for(f, approval(pending, f.observe()))
        current = observe(new)
        self.assertEqual(wire(new, request(old_key)), [{"status": "STALE"}])
        data = wire(new, request(current))[0]["result"]
        self.assertEqual(data["confirmation"]["event_id"], original["event_id"])
        self.assertEqual(data["confirmation"]["relation"], "HISTORICAL_REVISION_ADVANCED")
        self.assertEqual(f.disk(), changed[0])
