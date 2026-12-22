"""Saved field agreement is not a choice of the active EDA definition."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project_host, saved_symbol_pins


def _line(kind, record_id, **body):
    return json.dumps(dict(type=kind, id=record_id, ticket=1)) + "||" + json.dumps(body) + "|\n"


def _head(kind, uid, version="v1"):
    return _line("DOCHEAD", "head", docType=kind, uuid=uid, client="local", version=version)


def _definition(number="01", version="v1", *, reverse=False):
    rows = [
        _line("PIN", "p", partId="A", x=1, y=10 if reverse else -10),
        _line("ATTR", "n", partId="A", parentId="p", key="Pin Number", value=number),
        _line("PIN", "q", partId="A"),
        _line("ATTR", "m", partId="A", parentId="q", key="Pin Number", value="1"),
    ]
    return (_head("SYMBOL", "s", version) + _line("PART", "A", title="A")
            + "".join(reversed(rows) if reverse else rows))


class SavedSymbolPinsTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.entry = self.root / "demo.eprj3"
        self.profile = dict(format="folder", name="demo", profile=dict(sheets={"page": {}}, pcbs={"board": {}}))
        self.entry.write_text(json.dumps(self.profile), encoding="utf-8")
        self.sheet = self.root / "page.esch2"
        self.board = self.root / "board.epcb2"
        self.page = (_head("SCH_PAGE", "page") + _line("COMPONENT", "c", attrs={})
                     + _line("ATTR", "symbol", key="Symbol", parentId="c", value="s"))
        self.sheet.write_text(_definition() + self.page, encoding="utf-8")
        self.pcb = _head("PCB", "board")
        self.board.write_text(self.pcb + _definition(reverse=True), encoding="utf-8")
        self.host = project_host.ProjectHost(self.root)

    def request(self):
        first = self.host.request(dict(op="observe"))
        return dict(op="saved-symbol-pins", observation_id=first["observation_id"], document="page", local_id="c")

    def unknown(self, request):
        reply = self.host.request(request)
        self.assertEqual(reply["status"], "UNVERIFIED")
        self.assertNotIn("pins", reply)
        self.assertNotIn("sources", reply)

    def test_literal_number_projection_without_library_or_gate(self):
        request = self.request()
        result = self.host.request(request)
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(result["pins"], [("p", "01"), ("q", "1")])
        self.assertEqual(result["reference"]["symbol_line"], 9)
        self.assertEqual({src["file"]: src["lines"] for src in result["sources"]},
                         {"page.esch2": [(3, 4), (5, 6)], "board.epcb2": [(7, 6), (5, 4)]})
        self.assertIsNone(result["selected_library"])
        self.assertFalse(result["engineering_approval"])
        self.assertEqual(result["connectivity"], "UNVERIFIED")
        self.assertEqual(self.host.request(dict(op="check", observation_id=request["observation_id"],
                                                required=["dual-netlist"]))["status"], "UNVERIFIED")

    def test_no_partial_map_when_any_candidate_disagrees(self):
        for rows in (_definition("9"), _definition("1"), _definition(1), _definition(version="v2"),
                     _definition().replace('"Pin Number"', '"Pin Name"'), _definition() + _definition(),
                     _definition() + _line("ATTR", "n", key="Pin Number", parentId="p", value="01"),
                     _head("FOOTPRINT", "s"), ""):
            with self.subTest(rows=rows):
                self.board.write_text(self.pcb + rows, encoding="utf-8")
                self.unknown(self.request())

    def test_literal_part_key_and_each_declaration_are_not_instance_pin_evidence(self):
        for declared, expected in (("A", True), ("a", False), ("missing/part", False),
                                   ("", None), (False, None), (None, None)):
            with self.subTest(declared=declared):
                page = self.page.replace('"attrs": {}', '"partId": ' + json.dumps(declared))
                self.sheet.write_text(_definition() + _line("META", "META", docType=2)
                                      + page, encoding="utf-8")
                self.board.write_text(self.pcb + _definition() + _line("META", "META", docType=17),
                                      encoding="utf-8")
                result = self.host.request(self.request())
                self.assertEqual(result["status"], "REFERENCE_ONLY")
                self.assertIs(result["reference"]["part_key_equal"], expected)
                self.assertEqual(result["pins"], [("p", "01"), ("q", "1")])
                by_file = {s["file"]: (s["part_line"], s["meta_line"], s["meta_doc_type"])
                           for s in result["sources"]}
                self.assertEqual(by_file, {"page.esch2": (2, 7, 2), "board.epcb2": (3, 8, 17)})
                self.assertIsNone(result["selected_library"])
                self.assertEqual(result["connectivity"], "UNVERIFIED")
                self.assertFalse(result["engineering_approval"])
                self.assertNotIn("missing/part", json.dumps(result))

    def test_declaration_unknown_never_borrowed_from_a_peer(self):
        for extra in ("", _line("META", "META", docType=True), _line("META", "META", docType="2"),
                      _line("META", "not-meta", docType=2), _line("META", "META", docType=2)
                      + _line("META", "other", docType=3)):
            with self.subTest(extra=extra):
                self.sheet.write_text(_definition() + extra + self.page, encoding="utf-8")
                self.board.write_text(self.pcb + _definition() + _line("META", "META", docType=2),
                                      encoding="utf-8")
                result = self.host.request(self.request())
                self.assertEqual(result["status"], "REFERENCE_ONLY")
                self.assertIsNone(result["reference"]["part_key_equal"])
                by_file = {s["file"]: s["meta_doc_type"] for s in result["sources"]}
                self.assertEqual(by_file, {"page.esch2": None, "board.epcb2": 2})

    def test_identity_and_literal_link_must_be_unique(self):
        request = self.request()
        self.unknown(request | {"document": "board"})
        self.unknown(request | {"local_id": "other"})
        self.sheet.write_text(_definition() + self.page + _line(
            "ATTR", "again", key="Symbol", parentId="c", value="s"), encoding="utf-8")
        self.unknown(self.request())
        self.sheet.write_text(_definition() + self.page, encoding="utf-8")
        self.profile["profile"]["sheets"] = {"other": {}}
        self.entry.write_text(json.dumps(self.profile), encoding="utf-8")
        self.unknown(self.request())

    def test_third_definition_and_invalid_kind_cannot_be_ignored(self):
        self.profile["profile"]["sheets"]["peer"] = {}
        self.entry.write_text(json.dumps(self.profile), encoding="utf-8")
        peer = self.root / "peer.esch2"
        for extra in (_definition("99"), _head("DEVICE", "s")):
            peer.write_text(extra + _head("SCH_PAGE", "peer"), encoding="utf-8")
            self.unknown(self.request())
        peer.write_text(_definition() + _head("SCH_PAGE", "peer"), encoding="utf-8")
        reply = self.host.request(self.request())
        self.assertEqual(reply["status"], "REFERENCE_ONLY")
        self.assertEqual(len(reply["sources"]), 3)

    def test_late_change_retires_observation(self):
        request = self.request()
        original = saved_symbol_pins.observe

        def advance(*args):
            value = original(*args)
            self.assertEqual(value["status"], "REFERENCE_ONLY")
            self.board.write_text(self.pcb + _definition("9"), encoding="utf-8")
            return value

        with patch.object(saved_symbol_pins, "observe", advance):
            self.assertEqual(self.host.request(request), {"status": "STALE"})
        self.assertEqual(self.host.request(request), {"status": "STALE"})
