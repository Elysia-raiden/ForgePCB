"""Small synthetic archive tests; the independent native replay lives outside the product."""

from base64 import b64encode
import json
from unittest import TestCase

from forgepcb import single_board_assembly_reference as ref
from test_assembly_workbook import bom, bom_row, pnp, pnp_row
from test_single_board_reference import B, DEV, K, OWNER, P, PATHS, PROPS
from test_single_board_reference import doc, fixtures, hashes, row, wire


def sample(*, placement_x="1.270mm", supplier=None, foreign_owner=None):
    """Represent one flat test component and two explicit worksheet exports."""
    members, old = fixtures(sch_value="1kΩ")
    native = json.loads(old["result.json"])
    owner = "test-pcb-instance"
    members[PATHS["pcb"]] = (
        doc("PCB", K) + row("META", "META", {"title": "PCB1", "board": B})
        + row("CANVAS", "CANVAS", {"originX": 0, "originY": 0, "unit": "mil"})
        + row("LAYER", '["LAYER",1]', {"layerId": 1, "layerType": "TOP", "use": True})
        + row("LAYER", '["LAYER",2]', {"layerId": 2, "layerType": "BOTTOM", "use": True})
        + row("COMPONENT", owner, {"x": 50, "y": -100, "angle": 0, "layerId": 1,
                                   "locked": False, "attrs": {"Unique ID": "test-uid"}})
        + row("ATTR", "saved-ref", {"key": "Designator", "parentId": owner, "value": "R1"})
    )
    if foreign_owner == "duplicate":
        peer = (row("COMPONENT", "other-owner", {"attrs": {}})
                + row("ATTR", "duplicate-saved-ref", {"key": "Designator", "parentId": "other-owner", "value": "R1"}))
        members[PATHS["schematic"]] = members[PATHS["schematic"]].replace(doc("DEVICE", DEV), peer + doc("DEVICE", DEV), 1)

    expected_sku = PROPS["Supplier Part"]
    b_row = list(bom_row(ref="R1", supplier=expected_sku if supplier is None else supplier))
    b_row[6] = PROPS["Manufacturer Part"]
    p_row = list(pnp_row(ref="R1", angle=0))
    p_row[3:9] = [placement_x, "-2.540mm", placement_x, "-2.540mm", "1.100mm", "-2.540mm"]
    captures = {"sch-netlist.json": old["sch-native-raw.json"], "pcb-netlist.json": old["pcb-native-raw.json"],
                "bom.xlsx": bom(tuple(b_row)), "pnp.xlsx": pnp(tuple(p_row))}
    names = {"sch-netlist": "sch-netlist.json", "pcb-netlist": "pcb-netlist.json", "bom": "bom.xlsx", "pnp": "pnp.xlsx"}
    project = native["project"]
    disk = {f: hashes(raw) for f, raw in members.items()}
    events = [dict(kind="operation", job="synthetic-assembly-read", op=op, exit=0, ok=True,
                   started=i * 100, finished=i * 100 + 50)
              for i, op in enumerate(("open-path", "sch-bind", "sch-read", "pcb-bind", "pcb-read", "close"))]
    receipt = dict(state="ACTUAL_RESTORED_NATIVE_ASSEMBLY_RAW_ONLY", role=native["role"],
                   project=project, session="synthetic-session", renderer=1, modelWrites=0, saves=0, imports=0,
                   before=disk, after=disk, closed=disk, cleanup=native["cleanup"], events=events, exports={})
    a = [{"id": "not-saved-instance" if foreign_owner == "absent" else OWNER, "uid": "test-uid", "ref": "R1"}]
    p = [{"id": owner, "uid": "test-uid", "ref": "R1", "xMil": 50, "yMil": -100, "layer": 1,
          "rotation": 0, "mpn": PROPS["Manufacturer Part"], "sku": expected_sku}]
    for role, document, event, rows, exports in (
        ("sch", P, events[2], a, ("sch-netlist",)),
        ("pcb", K, events[4], p, ("pcb-netlist", "bom", "pnp")),
    ):
        focus = {"doc": document, "tab": f"{document}@{project}", "project": project}
        statuses, originals = [], {}
        for i, k in enumerate(exports):
            name = names[k]
            data = captures[name]
            mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" if k in {"bom", "pnp"} else "text/plain"
            statuses.append({"k": k, "start": event["started"] + i * 2, "finish": event["started"] + i * 2 + 1, "ok": True})
            originals[k] = {"size": len(data), "name": name, "type": mime, "data": b64encode(data).decode("ascii")}
            receipt["exports"][k] = {"path": name, "name": name, "mime": mime, **hashes(data)}
        receipt[role] = {"before": focus, "after": focus, "rows": rows, "statuses": statuses, "errors": {}}
        captures[f"{role}-read.reply.json"] = wire({
            "transport": {k: v for k, v in event.items() if k not in {"kind", "job", "op"}},
            "value": receipt[role] | {"files": originals, "persist": {"ok": True,
                       "value": {"isFolder": True, "pendingManifest": False, "pendingDocs": []}}},
        })
    captures["result.json"] = wire(receipt)
    pin = {"schema": "forgepcb.single-board-assembly-reference/1",
           "files": {k: {"path": f, **disk[f]} for k, f in PATHS.items()},
           "captures": {k: hashes(data) for k, data in captures.items()}}
    return dict(members=members, captures=captures, pin=pin)


class SingleBoardAssemblyReferenceTests(TestCase):
    def test_archived_literal_reference_keeps_all_five_files_and_no_authority(self):
        result = ref.inspect(**sample())
        self.assertEqual((result["status"], result["identity"], result["retained_files"]), ("REFERENCE_ONLY", "UNBOUND", 5))
        self.assertEqual(result["counts"], dict(saved=1, bom_groups=1, bom_quantity=1, pick_place=1, schematic_non_instances=0))
        self.assertEqual(result["placement"]["coordinate_conflicts"], [])
        self.assertEqual(result["part_numbers"]["pcb"]["literal_matches"], 2)
        for k in ("engineering_approval", "authorizes_write", "authorizes_dispatch", "authorizes_release"):
            self.assertIs(result[k], False)

    def test_same_cut_part_and_coordinate_conflicts_are_not_hidden(self):
        out = ref.inspect(**sample(placement_x="2.470mm", supplier="TEST-OTHER-DECLARATION"))
        self.assertEqual(out["status"], "REFERENCE_ONLY")
        p, = out["placement"]["coordinate_conflicts"]
        self.assertEqual((p["ref"], p["placement_row"]), ("R1", 2))
        for side in ("schematic", "pcb"):
            mismatch, = out["part_numbers"][side]["literal_conflicts"]
            self.assertEqual((mismatch["ref"], mismatch["field"]), ("R1", "Supplier Part"))

    def test_no_saved_schematic_owner_even_with_consistent_file_pins(self):
        with self.assertRaisesRegex(ValueError, "assembly_saved_schematic_owner_mismatch"):
            ref.inspect(**sample(foreign_owner="absent"))

    def test_duplicate_saved_schematic_label_cannot_bind(self):
        with self.assertRaisesRegex(ValueError, "assembly_saved_schematic_owner_mismatch"):
            ref.inspect(**sample(foreign_owner="duplicate"))
