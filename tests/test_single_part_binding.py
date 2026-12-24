"""Single-unit intent must survive writer callbacks and independent saved-page checks."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from forgepcb import emit
from test_device_preserve import raw_docs, read_row, row, snapshot
from test_emit_plan import fragment
from test_saved_symbol_pins import _definition


class SinglePartTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "out"
        self.stage = self.root / "input"
        self.sheet = self.stage / "r.esch2"
        self.board = self.stage / "r.epcb2"
        self.expected = emit.SinglePart("s", "v1", "A", (("q", "1"), ("p", "01")))
        self.circuit = {"parts": {"R8": {"value": "2200 ohm"}}}
        self.make_inputs()

    def make_inputs(self, *, sheet_part="A", board_part="A", page_symbol="s",
                    board_pin="01", page_pin="01", omit=False, source="same", duplicate=False):
        for path in self.sheet, self.board:
            sheet = path == self.sheet
            fragment(path, ["R8"])
            body, device = raw_docs(path)
            rows = list(map(read_row, body))
            rows[0][1].update(client="fixture", uuid="page" if sheet else "board")
            if sheet:
                rows[1][1]["partId"] = sheet_part
            rows.append((dict(type="ATTR", id="symbol", ticket=21),
                         dict(parentId="obj0", key="Symbol", value=page_symbol if sheet else "s")))
            head, meta = map(read_row, device)
            head[1]["client"] = "fixture"
            meta[1]["attributes"]["Symbol"] = "s"
            meta[1]["source"] = "same" if sheet else source
            symbol = _definition(page_pin if sheet else board_pin, reverse=not sheet)
            if not sheet:
                symbol = symbol.replace('"A"', f'"{board_part}"')
                if duplicate:
                    symbol += symbol.splitlines(keepends=True)[-1]
                if omit:
                    symbol = ""
            path.write_bytes(b"".join(row(*v) for v in rows) + symbol.encode()
                             + row(*head) + row(*meta))

    def write(self, *, expected=..., render=None, silk=None):
        contract = self.expected if expected is ... else expected
        binding = emit.Binding("R8", "stable8", "C8", single_part=contract)
        plan = emit.Plan((emit.Page(1, (binding,)),), {}, render, silk)
        return emit.materialize_with_pages(self.stage, self.dest, self.circuit, plan=plan)[1]

    @staticmethod
    def mark(path, kind, marker):
        rows = [read_row(raw) for doc in raw_docs(path) for raw in doc]
        next(h for h, _ in rows if h["type"] == kind).update(marker)
        path.write_bytes(b"".join(row(h, b) for h, b in rows))

    def test_edit_state_blocks_source_before_render_and_saved_review(self):
        pages = self.write()
        clean = self.dest
        for path in self.sheet, self.board:
            for i, (kind, marker) in enumerate((
                ("COMPONENT", {"pend": True}), ("COMPONENT", {"revoke": True}),
                ("DOCHEAD", {"pend": True}), ("ATTR", {"revoke": False}),
                ("ATTR", {"pend": None}), ("PIN", {"pend": True}),
                ("ATTR", {"type": "DELETE_DOC"}),
            )):
                for cold in (False, True):
                    with self.subTest(path=path.name, kind=kind, marker=marker, cold=cold):
                        subject = clean / path.name if cold else path
                        original = subject.read_bytes()
                        self.mark(subject, kind, marker)
                        try:
                            if cold:
                                with self.assertRaisesRegex(ValueError, "单 PART.*UNKNOWN"):
                                    emit.verify_pages(clean, pages)
                            else:
                                self.dest = self.root / f"out-{path.name}-{i}"
                                seen = []
                                before = snapshot(self.stage)
                                with self.assertRaisesRegex(ValueError, "单 PART.*UNKNOWN"):
                                    self.write(render=lambda *args: seen.append("render"))
                                self.assertFalse(seen)
                                self.assertFalse(self.dest.exists())
                                self.assertEqual(snapshot(self.stage), before)
                        finally:
                            subject.write_bytes(original)
        emit.verify_pages(clean, pages)

    def test_edit_state_added_by_render_is_not_published(self):
        def mark(doc, *args):
            next(h for h, b in doc if h["type"] == "COMPONENT")["revoke"] = True

        for side in ("render", "silk"):
            with self.subTest(side=side):
                self.dest = self.root / side
                with self.assertRaisesRegex(ValueError, "单 PART.*UNKNOWN"):
                    self.write(**{side: mark})
                self.assertFalse(self.dest.exists())

    def test_direct_binding_rejects_before_editing_records(self):
        self.mark(self.sheet, "COMPONENT", {"pend": True})
        docs = emit.sections(self.sheet, "SCH_PAGE")
        original = emit.sections(self.sheet, "SCH_PAGE")
        binding = emit.Binding("R8", "stable8", "C8", single_part=self.expected)
        plan = emit.Plan((emit.Page(1, (binding,)),), {}, None, None)
        with self.assertRaisesRegex(ValueError, "单 PART.*UNKNOWN"):
            emit.bind(docs, "SCH_PAGE", self.circuit["parts"], {}, plan, {"R8": binding}, sheet=1)
        self.assertEqual(docs, original)

    def test_literal_and_order_independent(self):
        before = snapshot(self.stage)
        pages = self.write()
        self.assertEqual(snapshot(self.stage), before)
        emit.verify_pages(self.dest, pages)
        self.assertEqual(pages[0].bindings[0].single_part, self.expected)

    def test_rejects_contradictions_before_copy(self):
        for data, reason in [
            (dict(sheet_part="B"), "MISMATCH"),
            (dict(board_part="B"), "MISMATCH"),
            (dict(board_pin="9"), "MISMATCH"),
            (dict(board_pin="9", page_pin="9"), "MISMATCH"),
            (dict(page_symbol="other"), "MISMATCH"),
            (dict(omit=True), "UNKNOWN"),
            (dict(duplicate=True), "UNKNOWN"),
            (dict(source="other"), "META 主体"),
        ]:
            with self.subTest(data=data):
                self.make_inputs(**data)
                before = snapshot(self.stage)
                with self.assertRaisesRegex(ValueError, reason):
                    self.write()
                self.assertFalse(self.dest.exists())
                self.assertEqual(snapshot(self.stage), before)

    def test_render_cannot_substitute_part(self):
        def change(doc, attrs, sheet):
            next(b for h, b in doc if h["type"] == "COMPONENT")["partId"] = "other"
        with self.assertRaisesRegex(ValueError, "partId"):
            self.write(render=change)
        self.assertFalse(self.dest.exists())

    def test_saved_mutations_checked_against_original_landing(self):
        landings = self.write()
        for path, key, field, new in [
            (self.sheet, "obj0", "partId", "B"),
            (self.board, "n", "value", "9"),
            (self.sheet, "head", "version", "v2"),
        ]:
            saved = self.dest / path.name
            initial = saved.read_bytes()
            rows = [read_row(raw) for doc in raw_docs(saved) for raw in doc]
            match, = [b for h, b in rows if h["id"] == key]
            match[field] = new
            saved.write_bytes(b"".join(row(h, b) for h, b in rows))
            with self.subTest(path=path, field=field):
                with self.assertRaisesRegex(ValueError, "单 PART"):
                    emit.verify_pages(self.dest, landings)
            saved.write_bytes(initial)
        emit.verify_pages(self.dest, landings)

    def test_no_implicit_single_part_contract(self):
        self.make_inputs(omit=True)
        pages = self.write(expected=None)
        emit.verify_pages(self.dest, pages)

    def test_landing_cannot_lose_required_device_check(self):
        page, = self.write()
        with self.assertRaisesRegex(ValueError, "单 PART"):
            emit.verify_pages(self.dest, (replace(page, devices=()),))

    def test_additional_page_cannot_hide_a_conflicting_copy(self):
        notes = self.stage / "notes.esch2"
        notes.write_bytes(row(dict(type="DOCHEAD", id="h", ticket=1),
                              dict(docType="SCH_PAGE", uuid="notes", client="unit"))
                          + _definition("9").encode())
        page = emit.Page(1, (emit.Binding("R8", "stable8", "C8", single_part=self.expected),))
        plan = emit.Plan((page, emit.Page(2, (), notes.name)), {}, None, None)
        with self.assertRaisesRegex(ValueError, "单 PART.*notes.esch2"):
            emit.materialize_with_pages(self.stage, self.dest, self.circuit, plan=plan)
        self.assertFalse(self.dest.exists())

    def test_bad_expectation_does_not_downgrade(self):
        with self.assertRaisesRegex(ValueError, "单 PART"):
            self.write(expected=False)
        for pins in [(), (("p", "01"), ("p", "1")), (("p", "01"), ("q", "01")), (("p", 1),)]:
            with self.subTest(pins=pins):
                with self.assertRaises(ValueError):
                    replace(self.expected, pins=pins)
        self.assertFalse(self.dest.exists())
