"""Scope contract for saved footprint layer metadata, using only public synthetic records."""
import json
import unittest

from forgepcb import native_poses

if __package__:
    from .test_native_poses import doc, libraries, record, rows
else:
    from test_native_poses import doc, libraries, record, rows


def local_layer(layer_id, layer_type, *, enabled=True):
    return record("LAYER", ["LAYER", layer_id], dict(layerType=layer_type, use=enabled))


def local_physical(layer_id=3, *, ticket=1, z=1, **changes):
    fields = dict(material=None, thickness=0, permittivity=None, lossTangent=None,
                  isKeepIsland=True, zIndex=z) | changes
    return record("LAYER_PHYS", ["LAYER_PHYS", layer_id], fields, ticket)


def plane(omitted=None, extra=()):
    def key(row):
        return json.loads(row.split("||", 1)[0])["id"]

    return doc("PCB", "p-b") + "".join(r for r in rows() if omitted is None or key(r) != json.dumps(omitted)) \
        + "".join(extra)


def board_data(board, library, *, before):
    return (library + board if before else board + library).encode("utf-8-sig")


class FootprintLayerContractTests(unittest.TestCase):
    def parse(self, source, *, strict=False):
        return native_poses._read_saved(source, "p-b", strict_layer_keys=strict)

    def test_footprint_physical_metadata_before_and_after_board_stays_out_of_board(self):
        _, fp, _ = libraries()
        fp += local_layer(3, "TOP_SILK") + local_physical()
        key = '["LAYER_PHYS",3]'
        # Include a board-only branch with no such key, and a distinct board
        # occurrence of the same key. Neither may use the footprint bytes.
        for board_has_layer in (False, True):
            extra = (local_layer(3, "TOP_SILK"), record("LAYER_PHYS", ["LAYER_PHYS", 3], dict(zIndex=-1))) \
                if board_has_layer else ()
            board = plane(extra=extra)
            for before in (True, False):
                for strict in (False, True):
                    with self.subTest(board_has_layer=board_has_layer, before=before, strict=strict):
                        control = self.parse(board.encode(), strict=strict)
                        found = self.parse(board_data(board, fp, before=before), strict=strict)
                        self.assertEqual(set(found.board), set(control.board))
                        self.assertTrue(all(row.document == "p-b" for row in found.board.values()))
                        if board_has_layer:
                            self.assertEqual(found.board[key].body, {"zIndex": -1})
                        else:
                            self.assertNotIn(key, found.board)
                        for poses in (True, False):
                            self.assertEqual(found.project(poses=poses), control.project(poses=poses))
                        native_poses._layers(found.project(poses=True))

    def test_footprint_cannot_supply_missing_board_layer_or_physical_row(self):
        _, fp, _ = libraries()
        fp += (local_layer(1, "TOP") + local_physical(1, thickness=1.379)
               + local_layer(2, "BOTTOM") + local_physical(2, z=2, thickness=1.378))
        for kind in ("LAYER", "LAYER_PHYS"):
            for before in (True, False):
                with self.subTest(kind=kind, before=before):
                    board = plane(omitted=[kind, 1])
                    found = self.parse(board_data(board, fp, before=before)).project(poses=True)
                    self.assertNotIn(f'["{kind}",1]', found[kind])
                    with self.assertRaisesRegex(ValueError, "双层映射"):
                        native_poses._layers(found)

    def test_same_footprint_ticket_cannot_repeat_or_conflict(self):
        _, fp, _ = libraries()
        first = local_physical(ticket=19)
        fp += local_layer(3, "TOP_SILK") + first
        for duplicate in (first, local_physical(ticket=19, z=2)):
            with self.subTest(same_payload=duplicate == first):
                with self.assertRaisesRegex(ValueError, "同一原生对象和票据重复或冲突"):
                    self.parse(board_data(plane(), fp + duplicate, before=True))

    def test_other_record_kind_cannot_occupy_footprint_physical_layer_key(self):
        _, fp, _ = libraries()
        fp += local_layer(3, "TOP_SILK")
        # A superficially ordinary PAD must not occupy this reserved key,
        # including when it is the only record using that key.
        impostor = record("PAD", ["LAYER_PHYS", 3], dict(num="01", centerX=0, centerY=0, layerId=3), 20)
        valid = local_physical(ticket=19)
        deleted = impostor.split("||")[0] + "|||\n"
        for sequence in (impostor, deleted, impostor + valid, valid + impostor):
            for before in (False, True):
                for strict in (False, True):
                    with self.subTest(sequence=sequence, before=before, strict=strict):
                        with self.assertRaisesRegex(ValueError, "物理层键由其他类型占用"):
                            self.parse(board_data(plane(), fp + sequence, before=before), strict=strict)

    def test_wrong_layer_token_or_explicit_layer_binding_in_footprint_is_refused(self):
        _, fp, _ = libraries()
        fp += local_layer(3, "TOP_SILK")
        for row in (local_physical("3"), local_physical(3, layerId=4)):
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    self.parse(board_data(plane(), fp + row, before=False))

    def test_footprint_physical_metadata_cannot_carry_net_fields(self):
        _, fp, _ = libraries()
        fp += local_layer(3, "TOP_SILK")
        for field in ("netName", "padNet"):
            bad = local_physical(ticket=19, **{field: "UNRELATED"})
            for tail in (bad, bad + local_physical(ticket=20)):
                with self.subTest(field=field, newer_valid_row=tail != bad):
                    with self.assertRaises(ValueError):
                        self.parse(board_data(plane(), fp + tail, before=True))

    def test_symbol_and_device_still_refuse_physical_layer_records(self):
        symbol, _, device = libraries()
        for kind, embedded in (("SYMBOL", symbol), ("DEVICE", device)):
            for before in (True, False):
                with self.subTest(kind=kind, before=before):
                    with self.assertRaisesRegex(ValueError, f"{kind}.*LAYER_PHYS"):
                        self.parse(board_data(plane(), embedded + local_physical(), before=before))
