"""Only an in-process owner may retain the selected declaration references."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import client_values as values, identity as ids, identity_history as ledger
import test_client_part as fixture
from test_saved_symbol_pins import _line


class ValueTests(TestCase):
    def setUp(self):
        self.part = fixture.PartTests()
        self.part.setUp()
        self.addCleanup(self.part.doCleanups)
        self.original = self.part.instance
        self.host = self.part.host
        pins = {"1": ids.Pin("n1"), "2": ids.Pin("n2")}
        component = ids.Component((), "code", "page", "R1", "shared", pins)
        self.data = ids.Snapshot("runtime", {"page": "title"}, {"n1": "net1", "n2": "net2"}, (component,))
        self.anchor()

    def anchor(self, data=None):
        self.history = ledger.History.bootstrap(ledger.Revision("v1", 1, None, data or self.data))
        self.stable = self.history.bindings(self.history.head)[0]["persistent_id"]

    def prepare(self, *, before="", after="", board="", board_value="1k"):
        def time_cut(reply, value, row):
            stamp = dict(project="runtime", doc="page", tab="page@runtime", type=1)
            value.update(before=stamp, after=stamp)

        component = _line("COMPONENT", "c", attrs={}, partId="A")
        self.part.instance = self.original.replace(component, before + component) + after
        self.part.paired_device(tail=board, board_value=board_value, alter=time_cut, device_value="1k")
        self.raw = self.part.raw
        self.observe()

    def observe(self):
        cut = self.host.request({"op": "observe"})
        self.scope = replace(self.part.scope, observation_id=cut["observation_id"], fingerprint=cut["fingerprint"])
        self.target = values.Target(self.scope, self.history.head, None, "code", self.stable,
                                    "c", "placed", "device", "s")

    def bind(self, target=None, *, read=None, current=None):
        self.live = target or self.target
        return values.bind(self.host, self.history, self.live, current=current or (lambda: self.live),
                           read=read or (lambda: self.raw))

    def test_three_k_and_four_k_are_not_the_same_declaration(self):
        rows = []
        for literal in ("3k", "4k", "3k"):
            self.prepare(after=_line("ATTR", "v", key="Value", parentId="c", value=literal))
            reader = self.bind()
            evidence = reader()
            public = self.part.query()
            self.assertEqual(public["part_review"]["value_sources"]["page"]["external"], "DIFFERS_FROM_EXPORT")
            self.assertNotIn(evidence.page.external.declaration, json.dumps(public))
            self.assertNotIn('"' + literal + '"', json.dumps(asdict(evidence)))
            rows.append(evidence)
        a, b, c = rows
        self.assertEqual(a.board, b.board)
        self.assertEqual(a.page.external.origin, b.page.external.origin)
        self.assertNotEqual(a.page.external.declaration, b.page.external.declaration)
        self.assertEqual(a.page, c.page)
        self.assertNotEqual(a.target.scope.observation_id, c.target.scope.observation_id)

    def test_line_and_record_are_not_part_of_the_value(self):
        line = _line("ATTR", "v", key="Value", parentId="c", value="1k")
        self.prepare(before=line)
        a = self.bind()().page.external
        self.prepare(after=line)
        b = self.bind()().page.external
        self.prepare(after=_line("ATTR", "w", key="Value", parentId="c", value="1k"))
        c = self.bind()().page.external
        self.assertNotEqual(a.line, b.line)
        self.assertEqual(a.origin, b.origin)
        self.assertNotEqual(b.origin, c.origin)
        self.assertEqual(a.declaration, b.declaration)
        self.assertEqual(a.declaration, c.declaration)

    def test_distinct_states_and_independent_sides(self):
        refs = set()
        for kwargs in (None, {}, dict(value=None), dict(value=""), dict(value="1k")):
            tail = "" if kwargs is None else _line("ATTR", "v", key="Value", parentId="placed", **kwargs)
            self.prepare(board=tail, board_value="2k")
            evidence = self.bind()()
            refs.add(evidence.board.external.declaration)
            self.assertEqual(evidence.page.external.state, "NO_ROW")
            self.assertNotEqual(evidence.page.definition.declaration, evidence.board.definition.declaration)
            self.assertNotEqual(evidence.page.export.declaration, evidence.board.export.declaration)
            self.assertNotEqual(evidence.page.inline.origin, evidence.page.external.origin)
        self.assertEqual(len(refs), 5)

    def test_ambiguous_owners_never_leave_a_partial_result(self):
        line = _line("ATTR", "v", key="Value", parentId="c", value="1k")
        for extra in (_line("ATTR", "w", key="Value", parentId="c", value="1k"),
                      _line("ATTR", "m", key="Group ID", parentId="c", value=False)):
            self.prepare(after=line + extra)
            self.assertIsNone(self.bind()())

    def test_reject_old_owner_reobserve_and_revocation(self):
        self.prepare()
        reader = self.bind()
        self.assertIsNotNone(reader())
        self.observe()
        self.assertIsNone(reader())
        reader = self.bind()
        self.live = replace(self.target, board_local="other")
        self.assertIsNone(reader())
        self.live = self.target
        self.assertIsNone(reader())
        self.prepare()

        def revoke():
            self.live = None
            return self.raw

        self.assertIsNone(self.bind(read=revoke)())
        self.prepare()
        calls = []

        def switch():
            calls.append(1)
            if len(calls) == 5:
                self.host.request({"op": "observe"})
            return self.target

        self.assertIsNone(self.bind(current=switch)())
        self.assertIsNotNone(self.host.key)

    def test_same_definition_value_but_another_source_requires_new_origin(self):
        self.prepare()
        a = self.bind()()
        for path in (self.part.side.sheet, self.part.side.board):
            original = path.read_text(encoding="utf-8")
            self.assertIn('"catalogue"', original)
            path.write_text(original.replace('"catalogue"', '"new-source"'), encoding="utf-8")
        self.observe()
        b = self.bind()()
        for old, new in ((a.page, b.page), (a.board, b.board)):
            self.assertNotEqual(old.definition.origin, new.definition.origin)
            self.assertEqual(old.definition.declaration, new.definition.declaration)
            self.assertEqual(old.inline, new.inline)
            self.assertEqual(old.external, new.external)

    def test_target_and_parent_must_come_from_the_same_history(self):
        self.prepare()
        with self.assertRaises(ValueError):
            self.bind(replace(self.target, persistent_id="1" * 64))
        parent = self.history.head
        self.history, report = self.history.advance(ledger.Revision("v2", 2, parent, self.data))
        self.assertTrue(report["recorded"])
        with self.assertRaises(ValueError):
            self.bind()
        child = replace(self.target, head=self.history.head, parent=parent)
        with self.assertRaises(ValueError):
            self.bind(replace(child, parent=replace(parent, version="other")))
        self.assertEqual(self.bind(child)().target, child)

    def test_mismatched_locations_and_export_scope(self):
        for field in ("page_local", "board_local", "device", "symbol"):
            self.prepare()
            self.assertIsNone(self.bind(replace(self.target, **{field: "other"}))())
        self.prepare()
        self.raw = self.raw[1::-1] + self.raw[2:]
        self.assertIsNone(self.bind()())

    def test_incomplete_coverage_and_pin_swaps(self):
        original, = self.data.components
        for parts in ((original, replace(original, native_id="x", ref="R2")),
                      (replace(original, pins={"1": ids.Pin("n2"), "2": ids.Pin("n1")}),)):
            self.anchor(replace(self.data, components=parts))
            self.prepare()
            self.assertIsNone(self.bind()())

    def test_both_time_cut_types_must_be_page_numbers_not_booleans(self):
        for side in ("before", "after"):
            self.prepare()
            payload = json.loads(self.raw[2])
            payload["value"][side]["type"] = True
            self.raw = self.raw[:2] + (json.dumps(payload).encode(),)
            scope = replace(self.scope, page_reply_sha256=sha256(self.raw[2]).hexdigest())
            self.assertIsNone(self.bind(replace(self.target, scope=scope))())

    def test_hashed_but_unrelated_runtime_row_cannot_supply_evidence(self):
        self.prepare()
        payload = json.loads(self.raw[2])
        payload["value"]["rows"].append(dict(payload["value"]["rows"][0], uid="extra", ref="R3", id="c3"))
        self.raw = self.raw[:2] + (json.dumps(payload).encode(),)
        scope = replace(self.scope, page_reply_sha256=sha256(self.raw[2]).hexdigest())
        self.assertIsNone(self.bind(replace(self.target, scope=scope))())
