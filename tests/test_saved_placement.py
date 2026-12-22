"""Exercise saved placement without promoting it to an editor or netlist verdict."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project_host, saved_placement
from test_native_poses import doc, record, rows


class SavedPlacementTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        profile = dict(pcbs={"board": {}}, sheets={"page": {}})
        (self.root / "fixture.eprj3").write_text(json.dumps(dict(format="folder", name="fixture", profile=profile)),
                                                encoding="utf-8")
        (self.root / "page.esch2").write_bytes(doc("SCH_PAGE", "page").encode())
        self.board = self.root / "board.epcb2"
        self.host = project_host.ProjectHost(self.root)

    def load(self, x=42, *, top=None, bottom=None, more=(), omit_layer=False):
        records = rows(top=top, bottom=bottom)
        records[6] = record("ATTR", "reference", dict(parentId="board-a", key="Designator",
                                                     value="X9", layerId=3, x=x, y=61.5))
        if omit_layer:
            del records[1]
        self.board.write_bytes((doc("PCB", "board") + "".join(records) + "".join(more)).encode())
        initial = self.host.request({"op": "observe"})
        return dict(op="saved-placement", observation_id=initial["observation_id"],
                    document="board", local_id="board-a")

    def unknown(self, request):
        reply = self.host.request(request)
        self.assertEqual(reply["status"], "UNVERIFIED")
        for field in ("placement", "designator_position", "uid", "line"):
            self.assertNotIn(field, reply)

    def test_body_and_reference_move_independently(self):
        first = self.load()
        top = self.host.request(first)
        self.assertEqual(top["status"], "REFERENCE_ONLY")
        self.assertEqual((top["uid"], top["line"], top["designator"]), ("uid-01", 11, "X9"))
        self.assertEqual(top["placement"], dict(x_mil="125", y_mil="-40.5", side="TOP", layer_id=1,
                                                angle_mdeg=270000, locked=False))
        self.assertEqual(top["designator_position"], dict(state="OBSERVED", local_id="reference", line=8,
                                                         ticket=1, x_mil="42", y_mil="61.5", layer_id=3))
        label = self.host.request(self.load(x=43))
        self.assertEqual(label["placement"], top["placement"])
        self.assertEqual(label["designator_position"]["x_mil"], "43")
        moved = self.host.request(self.load(x=43, top={"x": 130}))
        self.assertEqual(moved["designator_position"], label["designator_position"])
        self.assertEqual(moved["placement"]["x_mil"], "130")
        self.assertEqual(self.host.request(first), {"status": "STALE"})

    def test_side_lock_and_unknown_text(self):
        request = self.load(x=False)
        self.assertEqual(self.host.request(request)["designator_position"], {"state": "UNVERIFIED"})
        answer = self.host.request(request | {"local_id": "board-b"})
        self.assertEqual(answer["uid"], "uid-1")
        self.assertTrue(answer["placement"]["locked"])
        self.assertEqual(answer["placement"]["side"], "BOTTOM")
        self.assertEqual(answer["designator_position"], {"state": "UNVERIFIED"})
        self.assertFalse(answer["engineering_approval"])
        self.assertEqual((answer["live_match"], answer["connectivity"]), ("UNVERIFIED", "UNVERIFIED"))

    def test_exact_document_and_key_no_rebinding_or_partial_placement(self):
        request = self.load()
        for values in ({"document": "page"}, {"local_id": "X9"}, {"local_id": "uid-01"}):
            self.unknown(request | values)
        self.unknown(self.load(top={"locked": 0}))
        self.unknown(self.load(top={"attrs": {"Unique ID": "uid-1"}}))
        self.unknown(self.load(omit_layer=True))
        self.unknown(self.load(more=(record("COMPONENT", "board-a", None, ticket=2),)))
        self.unknown(self.load(more=(record("ATTR", "other", dict(parentId="board-a",
                                                                   key="Designator", value="X9")),)))

    def test_withdraw_at_delivery(self):
        request = self.load()
        original = saved_placement.observe

        def withdraw(*args):
            reply = original(*args)
            self.assertEqual(reply["status"], "REFERENCE_ONLY")
            self.board.unlink()
            return reply

        with patch.object(saved_placement, "observe", withdraw):
            self.assertEqual(self.host.request(request), {"status": "STALE"})
        self.assertEqual(self.host.request(request), {"status": "STALE"})
