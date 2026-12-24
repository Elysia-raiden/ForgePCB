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

    def bind(self, *, group=..., sub="A", alter=None, reader=None, extended=True):
        def extra(data, fields, pins):
            fields["Symbol"] = "s"
            if group is not ...:
                fields["Multi-Part Group"] = group

        first = self.host.request(dict(op="observe"))
        pair = export("device", extra=extra), export("board-device")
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
