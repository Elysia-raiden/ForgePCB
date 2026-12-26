"""P02C: public logical host's explicit one-page selection, not byte authorization."""
from base64 import b64decode
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import logical_object_facts as facts
from forgepcb.configuration_service import ConfigurationService
from forgepcb.original_index import OriginalGrant
from forgepcb.project import digest
from forgepcb.project_host import LogicalHost, serve
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode, encode
from test_configuration_cli import prepare_fixture
from test_event_inputs import design


class FragmentPageTests(TestCase):
    targets = ("circuit/parallel4", "circuit/parallel5")

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        prepare_fixture(root / "inputs")
        package = json.loads((root / "inputs/bundle.json").read_bytes())
        task = decode(TaskPackage, package["task"])
        logical = design()
        circuit, = logical.circuits
        drive, load = circuit.parts
        self.refs, self.lines = {}, {}
        circuits, sources = [], []
        for target, n in zip(self.targets, (4, 5)):
            name = target.split("/")[1]
            approved = f"Selected {n} parts.\r\n"
            text = f"Registered original\n{approved}Other line\n"
            ref = Source("synthetic:parallel", name, sha256(text.encode()).hexdigest())
            self.refs[target], self.lines[target] = ref, approved.encode()
            sources.append((ref, text))
            parts = (drive,) + tuple(replace(load, id=f"load{i}", value=45+i) for i in range(1, n))
            circuits.append(replace(circuit, id=name, parts=parts, source=ref, locator="lines:2"))
        logical = replace(logical, circuits=tuple(circuits), cases=())
        task = replace(task, sources=task.sources + tuple(sources),
                       locks=task.locks + tuple(("logical", f"part/parallel4/load{i}", "reference load")
                                                for i in (1, 2)))
        self.db, self.origin = root / "ws.sqlite", root / "origin"
        snap = ConfigurationService.initialize(self.db, self.origin,
                                              json.loads(json.dumps(dict(task=encode(task), logical=encode(logical)))))
        self.pin = snap["pin"]
        self.cut = facts.FactCut(task.project_id, self.pin, logical.revision, task.generation,
                                 task.mode, snap["event_checkpoint"])
        self.calls, self.revoke = [], False
        self.host = LogicalHost(self.db, self.origin, self.pin, fragment_authorize=self.owner)
        self.key = self.wire({"op": "observe"})["observation_id"]

    def exact_id(self, target):
        ref = self.refs[target]
        return digest(["forgepcb.logical-fact-item/1", "source", target,
                       (ref.reference, ref.revision, ref.sha256, "lines:2", "exact_extraction_locator")])

    def owner(self, host, key, workspace, cut, target, selected):
        self.calls.append(selected)
        if (host is not self.host or key != self.key or cut != self.cut or target not in self.refs
                or selected != self.exact_id(target) or (self.revoke and len(self.calls) == 2)):
            return None
        grant = OriginalGrant(facts.registered_original_binding(self.cut, self.refs[target]),
                              2, 2, 1, len(self.lines[target]), True)
        return facts.FragmentAccess(workspace, cut, target, selected, grant)

    def wire(self, request, host=None):
        buf = StringIO()
        serve(self.host if host is None else host, [json.dumps(request)], buf)
        return json.loads(buf.getvalue())

    def request(self, op, target, **fields):
        return self.wire(dict(op=op, observation_id=self.key, target=target, **fields))

    def page(self, target, **fields):
        return self.request("fragment-source-page", target, **fields)

    def read(self, target, source_id, first=2, last=2):
        return self.request("read-fragment", target, source_id=source_id, first_line=first, last_line=last)

    def available(self, target, source_id):
        result = self.read(target, source_id)
        self.assertEqual(set(result), {"status", "observation_id", "content_base64"})
        self.assertEqual(result["status"], "AVAILABLE")
        self.assertEqual(b64decode(result["content_base64"], validate=True), self.lines[target])

    def test_33_first_page_only_then_retired(self):
        target = self.targets[0]
        self.assertEqual(self.request("fragment-sources", target), {"status": "HOLD"})
        first = self.page(target)
        self.assertEqual(set(first), {"status", "observation_id", "source_ids", "start", "count",
                                      "complete", "next_cursor"})
        self.assertEqual((first["status"], first["start"], first["count"], first["complete"]),
                         ("PAGE", 0, 32, False))
        source_id, = first["source_ids"]
        self.assertEqual(source_id, self.exact_id(target))
        self.assertEqual(self.calls, [])
        self.available(target, source_id)
        second = self.page(target, cursor=first["next_cursor"])
        self.assertEqual((second["status"], second["start"], second["count"], second["complete"],
                          second["next_cursor"], second["source_ids"]), ("PAGE", 32, 1, False, None, []))
        self.assertEqual(self.read(target, source_id), {"status": "HOLD"})
        self.assertEqual(self.page(target, cursor=first["next_cursor"]), {"status": "HOLD"})
        self.assertEqual(self.calls, [source_id, source_id])

    def test_37_second_page_source_no_prefetch(self):
        target = self.targets[1]
        with patch.object(facts, "read_facts", wraps=facts.read_facts) as actual:
            first = self.page(target)
            self.assertEqual(actual.call_count, 1)
            self.assertEqual(first["source_ids"], [])
            self.assertEqual(first["count"], 32)
            self.assertTrue(first["next_cursor"])
            second = self.page(target, cursor=first["next_cursor"])
            self.assertEqual(actual.call_count, 2)
            self.assertIsInstance(actual.call_args.kwargs["page"], facts.FactCursor)
        self.assertEqual((second["start"], second["count"], second["source_ids"], second["next_cursor"]),
                         (32, 5, [self.exact_id(target)], None))
        self.available(target, second["source_ids"][0])

    def test_invalid_cursor_retires_choice_and_cannot_cross_host(self):
        target, other = self.targets
        first = self.page(target)
        source_id, = first["source_ids"]
        self.assertEqual(self.page(other, cursor=first["next_cursor"]), {"status": "HOLD"})
        self.assertEqual(self.read(target, source_id), {"status": "HOLD"})
        self.assertEqual(self.page(target, cursor=first["next_cursor"]), {"status": "HOLD"})
        fresh = self.page(target)
        borrowed = LogicalHost(self.db, self.origin, self.pin, fragment_authorize=self.owner)
        other_key = self.wire({"op": "observe"}, borrowed)["observation_id"]
        self.assertEqual(self.wire(dict(op="fragment-source-page", target=target, observation_id=other_key,
                                        cursor=fresh["next_cursor"]), borrowed), {"status": "HOLD"})
        self.assertEqual(self.page(target, cursor={"offset": 32})["status"], "ERROR")
        self.assertEqual(self.read(target, source_id), {"status": "HOLD"})
        self.assertEqual(self.calls, [])
        again = self.page(target)
        old = self.key
        self.key = self.wire({"op": "observe"})["observation_id"]
        self.assertEqual(self.wire(dict(op="fragment-source-page", target=target, observation_id=old,
                                        cursor=again["next_cursor"])), {"status": "STALE"})
        self.assertEqual(self.page(target, cursor=again["next_cursor"]), {"status": "HOLD"})
        self.available(target, self.page(target)["source_ids"][0])

    def test_context_and_independent_permission(self):
        target = self.targets[0]
        part = "part/parallel4/load1"
        self.assertEqual(self.request("fragment-sources", part)["status"], "SELECTED")
        displayed = self.page(part)
        self.assertEqual((displayed["status"], displayed["source_ids"], displayed["complete"]),
                         ("PAGE", [], True))
        target_id, = self.page(target)["source_ids"]
        self.assertEqual(self.read(target, target_id, 3, 3), {"status": "HOLD"})
        self.assertEqual(len(self.calls), 1)
        self.calls.clear()
        self.assertEqual(self.page(target)["source_ids"], [target_id])
        self.revoke = True
        self.assertEqual(self.read(target, target_id), {"status": "HOLD"})
        self.assertEqual(len(self.calls), 2)
        closed = LogicalHost(self.db, self.origin, self.pin)
        key = self.wire({"op": "observe"}, closed)["observation_id"]
        self.assertEqual(self.wire(dict(op="fragment-source-page", target=target, observation_id=key), closed),
                         {"status": "HOLD"})

    def test_task_cut_advance_between_pages(self):
        target = self.targets[0]
        first = self.page(target)
        source_id, = first["source_ids"]
        with self.host.service._workspace(write=True) as writer:
            task = writer.recover(expected=self.pin)["task"]
            writer.replace_task(replace(task, generation=task.generation+1), expected=self.pin)
        live = self.host.service.show()
        self.assertNotEqual(live["pin"], self.pin)
        self.assertEqual(live["revision"], self.cut.revision)
        self.assertEqual(self.page(target, cursor=first["next_cursor"]), {"status": "HOLD"})
        self.assertEqual(self.read(target, source_id), {"status": "HOLD"})
        self.assertEqual(self.calls, [])
