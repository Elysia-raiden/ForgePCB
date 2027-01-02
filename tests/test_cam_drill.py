from hashlib import sha256
from io import BytesIO
import json
from unittest import TestCase
from zipfile import ZipFile

from forgepcb import cam_drill


PCB = "aaaaaaaaaaaaaaaa"
FP = "bbbbbbbbbbbbbbbb"
DRL = "Drill_PTH_Through.DRL"
VIA = "Drill_PTH_Through_Via.DRL"


def dump(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def record(kind, id_, body):
    if not isinstance(id_, str):
        id_ = dump(id_).decode("ascii")
    return dump({"type": kind, "ticket": 1, "id": id_}) + b"||" + dump(body) + b"|\n"


def native(*, hole="ROUND", bind=True, extra_board=b"", extra_footprint=b""):
    main = [
        record("DOCHEAD", "HEAD", {"docType": "PCB", "uuid": PCB, "client": "synthetic"}),
        record("META", "META", {"title": "Board", "board": "cccccccccccccccc"}),
        record("CANVAS", "CANVAS", {"unit": "mil", "originX": 0, "originY": 0}),
        record("LAYER", ["LAYER", 1], {"layerId": 1, "layerType": "TOP", "use": True}),
        record("LAYER", ["LAYER", 2], {"layerId": 2, "layerType": "BOTTOM", "use": True}),
        record("LAYER_PHYS", ["LAYER_PHYS", 1], {"layerId": 1, "zIndex": 1, "material": "Copper"}),
        record("LAYER_PHYS", ["LAYER_PHYS", 2], {"layerId": 2, "zIndex": 2, "material": "Copper"}),
        record("COMPONENT", "j-local", {"x": 200, "y": 200, "layerId": 1, "angle": 180,
                    "groupId": 0, "attrs": {"Unique ID": "j-uid", "Designator": "J1", "Footprint": FP}}),
        record("VIA", "normal-via", {"viaType": "NORMAL", "groupId": 0,
                    "centerX": 300, "centerY": 400, "holeDiameter": 13, "viaDiameter": 25}),
    ]
    if bind:
        main.append(record("PAD_NET", ["PAD_NET", "j-local", "1", "pad1"], {"padNet": "GND"}))
    return b"".join(main + [extra_board,
        record("DOCHEAD", "HEAD", {"docType": "FOOTPRINT", "uuid": FP, "client": "synthetic"}),
        record("META", "META", {"title": "Header"}),
        record("PAD", "pad1", {"num": "1", "centerX": -50, "centerY": 0, "layerId": 12, "plated": True,
                    "padOffsetX": 0, "padOffsetY": 0, "hole": {"holeType": hole, "width": 43.308, "height": 43.308}}),
        extra_footprint,
    ])


def drill(layer, *, via_size="0.330200", other=False):
    tools = f"T01C{via_size}\n" + ("T02C1.100023\n" if other else "")
    hits = "T01\nX7.62Y10.16\n" + ("T02\nX6.35Y5.08\n" if other else "")
    return f";TYPE=PLATED\n;Layer: {layer}\nM48\nMETRIC,LZ,0000.000000\n{tools}%\nG05\nG90\n{hits}M30\n"


def pack(full=None, vias=None, extras=()):
    with BytesIO() as raw:
        with ZipFile(raw, "w") as z:
            z.writestr(DRL, full if full is not None else drill("PTH_Through", other=True))
            if vias is not False:
                z.writestr(VIA, vias if vias is not None else drill("PTH_Through_Via"))
            for n, data in extras:
                z.writestr(n, data)
        return raw.getvalue()


def inspect(bundle, pcb=None):
    pcb = native() if pcb is None else pcb
    return cam_drill.inspect(bundle, pcb, {"schema": "forgepcb.cam-drill-observation/1",
               "zip_sha256": sha256(bundle).hexdigest(), "pcb_sha256": sha256(pcb).hexdigest(), "pcb_id": PCB})


class DrillObservationTests(TestCase):
    def test_via_file_is_projection_not_an_additional_hole(self):
        result = inspect(pack())
        self.assertEqual(result["state"], "OBSERVED")
        self.assertEqual(result["role_counts"], {"through": {"expected": 2, "observed": 2}, "vias": {"expected": 1, "observed": 1}})
        self.assertEqual(result["same_via_points_in_both_files"], 1)
        self.assertEqual(result["unique_verified_holes"], 2)
        self.assertEqual(result["saved_class_counts"], {"via": 1, "component": 1})
        self.assertFalse(any(result[k] for k in ("engineering_approval", "authorizes_write", "authorizes_fabrication")))

    def test_same_center_wrong_cutter_is_precisely_localized(self):
        result = inspect(pack(vias=drill("PTH_Through_Via", via_size="0.330201")))
        self.assertEqual(result["state"], "HOLD")
        self.assertIsNone(result["unique_verified_holes"])
        self.assertEqual(result["same_via_points_in_both_files"], 0)
        issue, = result["issues"]
        self.assertEqual((issue["role"], issue["saved_ref"], issue["expected_diameter_nm"], issue["observed_diameter_nm"]),
                         ("vias", "normal-via", 330200, 330201))

    def test_same_counts_cannot_mask_a_shifted_hit(self):
        full = drill("PTH_Through", other=True).replace("X7.62Y10.16", "X7.620001Y10.16")
        result = inspect(pack(full=full))
        self.assertEqual(result["role_counts"]["through"], {"expected": 2, "observed": 2})
        self.assertEqual(result["state"], "HOLD")
        self.assertEqual(result["same_via_points_in_both_files"], 0)
        missing, extra = result["issues"]
        self.assertEqual((missing["saved_ref"], extra["saved_ref"], extra["xy_nm"]), ("normal-via", None, (7620001, 10160000)))

    def test_same_role_conflicting_header_cannot_be_hidden_in_comments(self):
        full = drill("PTH_Through", other=True).replace("M48", ";type=NON_PLATED\nM48")
        with self.assertRaisesRegex(ValueError, "drill role"):
            inspect(pack(full=full))

    def test_missing_or_ambiguous_role_never_reads_partially(self):
        with self.assertRaisesRegex(ValueError, "both explicit drill roles"):
            inspect(pack(vias=False))
        with self.assertRaisesRegex(ValueError, "unknown, duplicate or oversized"):
            inspect(pack(extras=(("another/Drill_PTH_Through.DRL", "ignored?"),)))

    def test_repeated_xy_in_one_file_is_not_a_distinct_hole(self):
        via = drill("PTH_Through_Via").replace("M30", "X7.62Y10.16\nM30")
        with self.assertRaisesRegex(ValueError, "repeated.*drill coordinates"):
            inspect(pack(vias=via))

    def test_lz_implicit_digit_coordinates_are_not_millimeters(self):
        vias = drill("PTH_Through_Via").replace("X7.62Y10.16", "X7Y10")
        with self.assertRaisesRegex(ValueError, "unexpected vias drill command"):
            inspect(pack(vias=vias))

    def test_unknown_board_record_does_not_disappear_from_the_scope(self):
        unknown = record("UNRECOGNIZED", "other", {})
        with self.assertRaisesRegex(ValueError, "unsupported saved PCB record"):
            inspect(pack(), native(extra_board=unknown))

    def test_unknown_referenced_footprint_record_does_not_disappear(self):
        unknown = record("UNRECOGNIZED", "other", {})
        with self.assertRaisesRegex(ValueError, "unsupported footprint record"):
            inspect(pack(), native(extra_footprint=unknown))

    def test_active_board_array_is_not_a_single_base_board(self):
        array = record("PANELIZE", "PANELIZE", {"on": True, "row": 2, "column": 2})
        with self.assertRaisesRegex(ValueError, "active or unverified native panelization"):
            inspect(pack(), native(extra_board=array))

    def test_board_without_complete_pad_binding_or_with_slot_is_unverified(self):
        with self.assertRaisesRegex(ValueError, "PAD_NET roster"):
            inspect(pack(), native(bind=False))
        with self.assertRaisesRegex(ValueError, "slotted or ambiguous"):
            inspect(pack(), native(hole="SLOT"))

    def test_mismatched_pins_do_not_read_the_archive(self):
        with self.assertRaisesRegex(ValueError, "explicit pin"):
            cam_drill.inspect(pack(), native(), {"schema": "forgepcb.cam-drill-observation/1", "pcb_id": PCB,
                                               "zip_sha256": "0" * 64, "pcb_sha256": "0" * 64})
