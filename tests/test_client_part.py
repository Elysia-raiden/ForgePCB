"""A client-reported subpart name cannot settle two declarations of one symbol."""

from dataclasses import replace
from hashlib import sha256
import io
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import client_netlists, project_host
from test_client_netlists import export
import test_saved_symbol_pins as fixture
from test_saved_symbol_pins import _head, _line, _definition


class PartTests(TestCase):
    def setUp(self):
        self.side = fixture.SavedSymbolPinsTests()
        self.side.setUp()
        self.addCleanup(self.side.doCleanups)
        self.host = self.side.host
        props = {"Unique ID": "code", "Designator": "R1", "Symbol": "s", "Device": "device",
                 "Footprint": "shared"}
        self.device = _head("DEVICE", "device") + _line(
            "META", "META", attributes=dict(Symbol="s", Footprint="shared"))
        self.instance = (_head("SCH_PAGE", "page") + _line("COMPONENT", "c", attrs={}, partId="A")
                         + "".join(_line("ATTR", f"a{i}", key=k, value=v, parentId="c")
                                   for i, (k, v) in enumerate(props.items())))
        self.page = _definition() + self.device + self.instance
        self.side.sheet.write_text(self.page, encoding="utf-8")

    def bind(self, *, group=..., sub="A", alter=None, reader=None, extended=True, board_device="board-device"):
        def extra(data, fields, pins):
            fields["Symbol"] = "s"
            if group is not ...:
                fields["Multi-Part Group"] = group

        first = self.host.request(dict(op="observe"))
        pair = export("device", extra=extra), export(board_device)
        response = dict(ok=True, value=dict(project="runtime", tab="page@runtime", text=pair[0].decode(), rows=[
            dict(uid="code", ref="R1", id="c", sub=sub, device=dict(uuid="device"),
                 symbol=dict(uuid="s"), footprint=dict(uuid="shared"))]))
        if alter:
            alter(response, response["value"], response["value"]["rows"][0])
        self.raw = pair + ((json.dumps(response).encode(),) if extended else ())
        self.scope = client_netlists.Scope(
            first["observation_id"], first["fingerprint"], "board", "page", "runtime",
            tuple(sha256(s).hexdigest() for s in pair), sha256(self.raw[2]).hexdigest() if extended else None)
        self.host.bind_client_netlists(self.scope, current=lambda: self.scope, read=reader or (lambda: self.raw))

    def query(self, **changes):
        args = dict(op="client-nets", observation_id=self.host.key, uid="code", document="board")
        out = io.StringIO()
        project_host.serve(self.host, [json.dumps(args | changes)], out)
        return json.loads(out.getvalue())

    def test_agreement_is_not_a_library_choice(self):
        self.bind()
        result = self.query()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        report = result["part_review"]
        self.assertTrue(report["part_keys_equal"] and report["saved_projection_equal"])
        self.assertEqual(report["local_id"], "c")
        self.assertEqual(set(report["candidates"]), {"board", "page"})
        for source in report["candidates"].values():
            self.assertIs(source["instance_key_equal"], True)
            self.assertIs(source["runtime_name_equal"], True)
        self.assertEqual(report["effective_part"], "UNVERIFIED")
        self.assertIsNone(report["selected_library"])
        self.assertFalse(result["engineering_approval"])
        self.assertEqual(result["connectivity"], "UNVERIFIED")
        self.assertEqual(self.query(page_reply_sha256="injected")["status"], "ERROR")

    def paired_device(self, *, page_source="catalogue", board_source="catalogue",
                      alternate=None, tail="", board_device="device", alter=None):
        def device(source):
            return _head("DEVICE", "device") + _line(
                "META", "META", source=source, attributes=dict(Symbol="s", Footprint="shared"))

        placement = (_line("COMPONENT", "placed", attrs={"Unique ID": "code"})
                     + _line("ATTR", "ref", parentId="placed", key="Designator", value="R1")
                     + _line("ATTR", "dev", parentId="placed", key="Device", value="device")
                     + _line("ATTR", "fp", parentId="placed", key="Footprint", value="shared"))
        board = self.side.pcb + placement + tail + _definition() + device(board_source)
        self.side.sheet.write_text(_definition() + device(page_source) + self.instance, encoding="utf-8")
        self.side.board.write_text(alternate(board) if alternate else board, encoding="utf-8")
        self.bind(board_device=board_device, alter=alter)
        return self.query()

    def test_two_identical_device_sections_still_require_separate_local_references(self):
        result = self.paired_device()
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["native_state"], "HOLD")
        self.assertEqual((result["connectivity"], result["engineering_approval"]), ("UNVERIFIED", False))
        report = result["part_review"]
        self.assertEqual(report["device_references"], {
            "page": {"component_line": 10, "device_attr_line": 14, "device_meta_line": 8},
            "board": {"component_line": 2, "device_attr_line": 4, "device_meta_line": 13},
        })
        self.assertEqual((report["effective_part"], report["library_provenance"]), ("UNVERIFIED", "UNVERIFIED"))
        self.assertIsNone(report["selected_library"])
        self.assertNotIn("catalogue", json.dumps(result))

    def test_each_board_owner_row_must_be_local_to_the_pcb(self):
        def mark(record, **fields):
            def altered(text):
                lines = text.splitlines(keepends=True)
                for i, line in enumerate(lines):
                    head, raw = line.split("||", 1)
                    if json.loads(head)["id"] == record:
                        body = json.loads(raw.removesuffix("|\n"))
                        lines[i] = head + "||" + json.dumps(body | fields) + "|\n"
                        return "".join(lines)
                self.fail("missing fixture record")
            return altered

        for record in ("placed", "dev", "ref", "fp"):
            with self.subTest(record=record, valid=True):
                local = mark(record, docType="PCB", partitionId="", groupID=0, groupId="", lineGroup=None)
                self.assertEqual(self.paired_device(alternate=local)["status"], "REFERENCE_ONLY")
            for field, value in (("docType", "SCH_PAGE"), ("docType", None), ("lineGroup", "wire"),
                                 ("groupId", False), ("groupID", False), ("groupId", 0.0),
                                 ("partitionId", False), ("partitionId", "elsewhere"), ("groupID", [])):
                with self.subTest(record=record, field=field, value=value):
                    result = self.paired_device(alternate=mark(record, **{field: value}))
                    self.assertEqual(result["status"], "UNVERIFIED")
                    self.assertNotIn("part_review", result)
                    self.assertNotIn("pins", result)

    def test_revoked_board_device_is_refused_before_binding(self):
        def revoked(board):
            return board.replace('"META", "id": "META"', '"META", "revoke": true, "id": "META"')

        with self.assertRaises(ValueError):
            self.paired_device(alternate=revoked)
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_two_device_references_fail_closed_on_unresolved_ownership_or_definition(self):
        for options in (
            dict(board_source="elsewhere"),
            dict(page_source="", board_source=""),
            dict(board_device="other"),
            dict(alternate=lambda b: b.replace('"version": "v1"', '"version": "v2"')),
            dict(alternate=lambda b: b.replace('"source": "catalogue"', '"source":"catalogue"')),
            dict(alternate=lambda b: b.replace('"DEVICE"', '"FOOTPRINT"')),
            dict(alternate=lambda b: b.replace('"Unique ID": "code"', '"Unique ID": "another"')),
            dict(alternate=lambda b: b.replace('"value": "device"', '"value": "other"')),
            dict(alternate=lambda b: b.replace('"value": "shared"', '"value": "wrong"')),
            dict(alternate=lambda b: b.replace('"Unique ID": "code"', '"Unique ID": "code", "Reuse Block": "u"')),
            dict(alternate=lambda b: b.replace('"attrs":', '"partitionId": "q", "attrs":')),
            dict(alter=lambda d, v, i: v.update(before={"doc": "page"}, after={"doc": "another"})),
            dict(alter=lambda d, v, i: v.update(before={}, after={})),
            dict(alternate=lambda b: b.replace('"value": "R1"', '"value": "R2"')),
            dict(alternate=lambda b: b.replace('"Unique ID": "code"', '"Unique ID": "code", "Device": "device"')),
            dict(tail=_line("COMPONENT", "other", attrs={"Unique ID": "code"})),
            dict(tail=_line("ATTR", "extra", parentId="other", key="Designator", value="R1")),
            dict(tail=_line("ATTR", "extra", parentId="placed", key="Device", value="device")),
        ):
            with self.subTest(options=options):
                result = self.paired_device(**options)
                self.assertEqual(result["status"], "UNVERIFIED")
                self.assertNotIn("part_review", result)
                self.assertNotIn("pins", result)

    def test_name_and_instance_agree_with_opposite_copies(self):
        marked = _definition().replace('"A"', '"B"')
        self.side.board.write_text(self.side.pcb + marked, encoding="utf-8")
        self.bind(sub="B")
        report = self.query()["part_review"]
        self.assertFalse(report["part_keys_equal"] or report["saved_projection_equal"])
        for role in ("board", "page"):
            row = report["candidates"][role]
            self.assertEqual((row["instance_key_equal"], row["runtime_name_equal"]),
                             (role == "page", role == "board"))
        self.assertIsNone(report["selected_library"])
        self.assertNotIn("pins", report)
        saved = self.host.request(dict(op="saved-symbol-pins", observation_id=self.host.key,
                                       document="page", local_id="c"))
        self.assertEqual(saved["status"], "UNVERIFIED")
        self.assertNotIn("pins", saved)

    def test_missing_keys_and_unrelated_label_changes(self):
        self.side.sheet.write_text(self.page.replace(
            '"attrs": {}, "partId": "A"', '"attrs": {}'), encoding="utf-8")
        self.side.board.write_text(self.side.pcb + _definition("02"), encoding="utf-8")
        self.bind(sub=None)
        report = self.query()["part_review"]
        self.assertTrue(report["part_keys_equal"])
        self.assertFalse(report["saved_projection_equal"])
        for source in report["candidates"].values():
            self.assertIsNone(source["instance_key_equal"])
            self.assertIsNone(source["runtime_name_equal"])

    def test_group_declaration_is_separate_from_electrical_comparison(self):
        for raw, state in ((..., "MISSING"), (None, "NULL"), ("", "EMPTY"), ("opaque-group", "PRESENT")):
            with self.subTest(state=state):
                self.bind(group=raw, extended=False)
                result = self.query()
                self.assertNotIn("part_review", result)
                self.assertEqual(result["pair_changes"], {})
                self.assertEqual(result["pair_property_differences"], 1)
                self.assertEqual(result["multi_part_group"],
                                 dict(schematic=state, pcb="MISSING", different=raw is not ...,
                                      shared_uid_differences=int(raw is not ...)))
                self.assertNotIn("opaque-group", json.dumps(result))

    def test_page_export_must_belong_to_the_bound_tab(self):
        for tab in ("other@runtime", "board@runtime", "page@another", "page@runtime ",
                    "page@other@runtime", "", None, ["page@runtime"], ...):
            def change_tab(reply, value, item):
                if tab is ...:
                    del value["tab"]
                else:
                    value["tab"] = tab

            with self.subTest(tab=tab):
                self.bind(alter=change_tab)
                result = self.query()
                self.assertEqual(result["status"], "UNVERIFIED")
                self.assertNotIn("part_review", result)
                self.assertNotIn("pins", result)

    def test_reply_substitution_fails_without_partial_disclosure(self):
        for alter in (lambda d, v, i: d.update(ok=1),
                      lambda d, v, i: v.update(project="other"),
                      lambda d, v, i: v.update(text=v["text"] + " "),
                      lambda d, v, i: v["rows"].append(i.copy()),
                      lambda d, v, i: i.update(uid="elsewhere"),
                      lambda d, v, i: i.update(id="other"),
                      lambda d, v, i: i.update(ref="R9"),
                      lambda d, v, i: i.update(symbol=dict(uuid="other")),
                      lambda d, v, i: i.update(device=dict(uuid="other")),
                      lambda d, v, i: i.update(footprint=dict(uuid="other"))):
            with self.subTest(case=alter):
                self.bind(alter=alter)
                result = self.query()
                self.assertEqual(result["status"], "UNVERIFIED")
                self.assertNotIn("pins", result)
                self.assertNotIn("part_review", result)
        self.bind()
        self.raw = (*self.raw[:2], self.raw[2] + b" ")
        self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_saved_identity_cannot_come_from_the_client(self):
        for text in (self.page.replace('"value": "code"', '"value": "different"'),
                     self.page.replace('"value": "R1"', '"value": "R3"'),
                     self.page.replace('"Symbol": "s"', '"Symbol": "other"'),
                     self.page.replace('"value": "shared"', '"value": "other"'),
                     self.page.replace('"attrs": {}', '"attrs": {"Device":"shadow"}'),
                     self.page + _line("ATTR", "extra", parentId="c", key="Device", value="device"),
                     self.page + _line("ATTR", "extra", parentId="other", key="Unique ID", value="code")):
            self.assertNotEqual(text, self.page)
            self.side.sheet.write_text(text, encoding="utf-8")
            self.bind()
            self.assertEqual(self.query()["status"], "UNVERIFIED")

    def test_saved_document_switch_during_comparison(self):
        from forgepcb import client_part

        original = client_part.compare

        def switch(*args):
            report = original(*args)
            self.host.request({"op": "observe"})
            return report

        self.bind()
        with patch.object(client_part, "compare", switch):
            self.assertEqual(self.query(), {"status": "STALE"})

    def test_retired_reply_during_read(self):
        def withdraw():
            self.scope = replace(self.scope, page_reply_sha256="a"*64)
            return self.raw

        self.bind(reader=withdraw)
        with patch("forgepcb.client_part.compare") as probe:
            self.assertEqual(self.query(), {"status": "STALE"})
            probe.assert_not_called()
        self.assertIsNone(self.host.key)
