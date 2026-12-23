"""Host observation of saved physical layer records, not process approval."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import project_host
from test_native_poses import doc, record


def layer(key, role, use=True):
    return record("LAYER", ["LAYER", key], dict(layerType=role, use=use))


def physical(key, z, *, ticket=1, **fields):
    return record("LAYER_PHYS", ["LAYER_PHYS", key], dict(zIndex=z, **fields), ticket)


class SavedStackupTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        profile = dict(pcbs={"board": {}}, sheets={"sheet": {}})
        entry = dict(name="demo", format="folder", profile=profile)
        (root / "demo.eprj3").write_text(json.dumps(entry), encoding="utf-8")
        (root / "one.esch2").write_bytes(doc("SCH_PAGE", "sheet").encode())
        self.board = root / "one.epcb2"
        self.host = project_host.ProjectHost(root)

    def load(self, *extra):
        rows = [doc("PCB", "board"), record("CANVAS", "CANVAS", {"unit": "mil"}),
                layer(2, "BOTTOM"), layer(1, "TOP"), layer(361, "SUBSTRATE", False),
                physical(2, 80, material="", thickness=1.378),
                physical(361, 30, material="FR4", thickness=59.449, permittivity=4.5),
                physical(1, 20, thickness=1.379, material=None), *extra]
        self.board.write_bytes("".join(rows).encode())
        first = self.host.request({"op": "observe"})
        return dict(op="saved-stackup", observation_id=first["observation_id"], document="board")

    def test_saved_order_and_literal_quantities_are_not_normalized(self):
        req = self.load()
        data = self.host.request(req)
        self.assertEqual(data["status"], "REFERENCE_ONLY")
        self.assertEqual(data["observation_id"], req["observation_id"])
        self.assertEqual(data["thickness_unit"], "UNVERIFIED")
        self.assertFalse(data["engineering_approval"])
        self.assertEqual(data["manufacturing_stackup"], "UNVERIFIED")
        rows = data["layers"]
        self.assertEqual([(r["layer_id"], r["z_index"], r["role"], r["use"],
                           r["layer_line"], r["physical_line"], r["thickness_raw"],
                           r["material_state"]) for r in rows],
                         [(1, 20, "TOP", True, 4, 8, "1.379", "NULL"),
                          (361, 30, "SUBSTRATE", False, 5, 7, "59.449", "DECLARED"),
                          (2, 80, "BOTTOM", True, 3, 6, "1.378", "EMPTY")])
        self.assertEqual(rows[1]["permittivity_raw"], "4.5")
        self.assertNotIn("thickness_nm", json.dumps(data))
        self.assertNotIn("FR4", json.dumps(data))

    def test_latest_ticket_not_last_line_and_absent_not_zero(self):
        req = self.load(physical(1, 15, ticket=3), physical(1, 19, ticket=2, thickness=8))
        top = self.host.request(req)["layers"][0]
        self.assertEqual((top["physical_line"], top["physical_ticket"], top["material_state"]),
                         (9, 3, "MISSING"))
        self.assertIsNone(top["thickness_raw"])
        reply = self.host.request(self.load(layer(3, "TOP_SILK"),
                                            physical(3, 1, thickness=0, material="C:/untrusted")))
        self.assertEqual(reply["layers"][0]["thickness_raw"], "0")
        self.assertNotIn("untrusted", json.dumps(reply))

    def test_uncertain_cut_never_returns_partial_layers(self):
        for row in (physical(1, 20), physical(1, 30, ticket=2),
                    physical(1, 20, ticket=2, thickness=True),
                    physical(1, 20, ticket=2, thickness=-1),
                    physical(1, 20, ticket=2, thickness=1, unit="mm"),
                    physical(1, 20, ticket=2, layerId=True),
                    physical(1, 20, ticket=2, permittivity="4.2"),
                    physical(77, 90), record("LAYER_PHYS", ["LAYER_PHYS", 1], None, 2)):
            with self.subTest(row=row):
                data = self.host.request(self.load(row))
                self.assertEqual(data["status"], "UNVERIFIED")
                self.assertNotIn("layers", data)

    def test_quantity_omission_null_and_zero_have_distinct_wire_evidence(self):
        fields = ("thickness", "permittivity", "lossTangent")
        names = ("thickness_raw", "permittivity_raw", "loss_tangent_raw")
        states = (({}, None), (dict.fromkeys(fields), None), (dict.fromkeys(fields, 0), "0"))
        answers = []
        for values, expected in states:
            top = self.host.request(self.load(physical(1, 20, ticket=3, **values)))["layers"][0]
            for name in names:
                self.assertEqual(top[name], expected)
            answers.append(top)
        self.assertNotEqual(answers[0], answers[1])
        self.assertEqual(answers[0]["omitted_quantities"], list(fields))
        for present in answers[1:]:
            self.assertEqual(present["omitted_quantities"], [])

    def test_omissions_follow_only_the_winning_row(self):
        older = physical(1, 20, ticket=2, material="private", permittivity=3, lossTangent=1)
        winner = physical(1, 20, ticket=3, material="", thickness=None, lossTangent=0)
        for rows in ((older, winner), (winner, older)):
            reply = self.host.request(self.load(*rows))
            self.assertEqual(reply["status"], "REFERENCE_ONLY")
            top = reply["layers"][0]
            self.assertEqual(top["omitted_quantities"], ["permittivity"])
            self.assertIsNone(top["thickness_raw"])
            self.assertIsNone(top["permittivity_raw"])
            self.assertEqual(top["loss_tangent_raw"], "0")
            self.assertEqual(top["material_state"], "EMPTY")
            self.assertNotIn("private", json.dumps(reply))
            self.assertEqual(reply["thickness_unit"], "UNVERIFIED")
            self.assertEqual(reply["manufacturing_stackup"], "UNVERIFIED")
            self.assertFalse(reply["engineering_approval"])
        for field in ("thickness", "permittivity", "lossTangent"):
            invalid = physical(1, 20, ticket=3, **{field: ""})
            self.assertNotIn("layers", self.host.request(self.load(invalid)))

    def test_target_and_retirement(self):
        req = self.load()
        self.assertEqual(self.host.request(req | {"document": "sheet"})["status"], "UNVERIFIED")
        with self.assertRaises(ValueError):
            self.host.request(req | {"unit": "mil"})
        new = self.load()
        self.assertEqual(self.host.request(req), {"status": "STALE"})
        from forgepcb import saved_stackup
        original = saved_stackup.observe

        def withdraw(*args):
            answer = original(*args)
            self.assertEqual(answer["status"], "REFERENCE_ONLY")
            self.board.unlink()
            return answer

        with patch.object(saved_stackup, "observe", withdraw):
            self.assertEqual(self.host.request(new), {"status": "STALE"})
        self.assertEqual(self.host.request(new), {"status": "STALE"})

    def test_cross_kind_layer_keys_are_rejected_before_ticket_selection(self):
        for tag in ("LAYER", "LAYER_PHYS"):
            for kind, ticket in (("GROUP", 0), ("META", 8)):
                with self.subTest(tag=tag, kind=kind):
                    row = record(kind, [tag, 361], {}, ticket=ticket)
                    reply = self.host.request(self.load(row))
                    self.assertEqual(reply["status"], "UNVERIFIED")
                    self.assertNotIn("layers", reply)
        # A same-kind tombstone is still a legitimate withdrawal, not a type collision.
        deleted = record("LAYER_PHYS", ["LAYER_PHYS", 361], None, 2)
        self.assertEqual([r["layer_id"] for r in self.host.request(self.load(deleted))["layers"]], [1, 2])
