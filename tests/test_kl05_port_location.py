"""Explicit host location uses the existing consumer and never grants bytes."""
from dataclasses import asdict, replace
from io import StringIO
import json
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from forgepcb import port_external_source as external
from forgepcb.project_host import LogicalHost, serve
from test_port_external_source import Fixture, TARGET, SIBLING, TEXT, _source_with


def wire(host, **packet):
    out = StringIO()
    serve(host, [json.dumps(packet)], out)
    return json.loads(out.getvalue())


def observe(host):
    return wire(host, op="observe")["observation_id"]


def select(host, key, selection=TARGET, **overrides):
    fields = asdict(selection)
    if selection.candidate is None:
        del fields["candidate"]
    return wire(host, **(dict(op="port-location", observation_id=key, **fields) | overrides))


def enrolled(fixture, declaration, *, retired=None):
    proof = fixture.owner((declaration,), (declaration,), retired=retired)
    calls = []

    def owner(host, key, workspace):
        calls.append((host, key, workspace))
        return proof(workspace)

    host = LogicalHost(fixture.db, fixture.origin, fixture.cut.pin, port_location_observe=owner)
    return host, observe(host), calls


class HostPortLocationTests(TestCase):
    def test_actual_lookup_only_by_current_exact_selection(self):
        f = Fixture(self)
        conditional = replace(TARGET, candidate="I2C1")
        declaration = f.declare(conditional)
        host, key, calls = enrolled(f, declaration)
        query = wire(host, op="query", observation_id=key, target=TARGET.target)
        self.assertEqual(query["status"], "OK")
        self.assertEqual(query["result"]["rows"][TARGET.target]["assignment"]["instance"], "I2C2")
        before = f.stable()
        with patch.object(external, "read_location", wraps=external.read_location) as actual:
            answer = select(host, key, conditional)
        self.assertEqual(actual.call_count, 1)
        self.assertEqual(answer, {"status": "LOCATED", "observation_id": key,
                                  "location": {"source": asdict(f.external), "first_line": 2, "last_line": 2},
                                  "gaps": list(external._UNREAD)})
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0][2], calls[1][2])
        self.assertEqual(f.stable(), before)
        for selection in (TARGET, replace(conditional, target=SIBLING.target),
                          replace(conditional, external_endpoint="external/J7/pin3")):
            self.assertEqual(select(host, key, selection), {"status": "HOLD"})

    def test_default_bad_shape_and_end_retirement(self):
        f = Fixture(self)
        default = LogicalHost(f.db, f.origin, f.cut.pin)
        self.assertEqual(select(default, observe(default)), {"status": "HOLD"})
        retired = Event()
        host, key, calls = enrolled(f, f.declare(), retired=retired)
        for injected in ({"candidate": None}, {"mode": "run"}, {"source": asdict(f.external)},
                         {"workspace": str(f.db)}, {"location": {}}, {"constraint_kind": True}):
            self.assertEqual(select(host, key, **injected)["status"], "ERROR")
        self.assertEqual(calls, [])
        saved = external.read_location

        def withdraw_after_real_lookup(*args, **kwargs):
            obtained = saved(*args, **kwargs)
            self.assertEqual(obtained["state"], "LOCATED")
            retired.set()
            return obtained

        with patch.object(external, "read_location", side_effect=withdraw_after_real_lookup):
            self.assertEqual(select(host, key), {"status": "HOLD"})
        self.assertEqual(len(calls), 2)
        wire(host, op="close")
        self.assertEqual(select(host, key), {"status": "CLOSED"})
        reopened = LogicalHost(f.db, f.origin, f.cut.pin)
        self.assertEqual(select(reopened, key), {"status": "STALE"})

    def test_old_host_cannot_follow_newly_authorized_pin(self):
        f = Fixture(self)
        initial = f.declare()
        held = f.owner((initial,), (initial,))

        def sample(host, key, workspace):
            return held(workspace)

        host = LogicalHost(f.db, f.origin, f.cut.pin, port_location_observe=sample)
        key = observe(host)
        previous_pin = f.cut.pin
        newer = f.move_task(revise_external=True)
        f.confirm("external-cut-new", after_premise_change=True)
        f.cut = f.observe_cut()
        self.assertNotEqual(f.cut.pin, previous_pin)
        f.external = newer
        latest = f.declare()
        held = f.owner((latest,), (latest,))
        # Existing host may still have its key; holder now has valid new
        # evidence, but the older session is never moved to the offered needle.
        self.assertEqual(select(host, key), {"status": "HOLD"})
        current = LogicalHost(f.db, f.origin, f.cut.pin, port_location_observe=sample)
        self.assertEqual(select(current, key), {"status": "STALE"})
        self.assertEqual(select(current, observe(current))["location"]["source"], asdict(newer))

    def test_registered_path_is_not_a_wire_source_identifier(self):
        f = Fixture(self)
        source = _source_with(str(f.work / "owner-notes.txt"), "1", TEXT)
        f.bundle["task"]["sources"].append([asdict(source), TEXT])
        f.move_task()
        f.confirm("external-with-local-path", after_premise_change=True)
        f.cut = f.observe_cut()
        declared = f.declare(source=source)
        positive = external.read_location(f.service, TARGET, observe=f.owner((declared,), (declared,)))
        self.assertEqual(positive["state"], "LOCATED")
        host, key, _ = enrolled(f, declared)
        self.assertEqual(select(host, key), {"status": "HOLD"})
