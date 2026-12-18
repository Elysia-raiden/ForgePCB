"""最小原生记录片段，非可制造或可打开的整板案例。"""
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import adapters, board, emit, project
from forgepcb.identity_history import History, Revision
from forgepcb.jlc_adapter import Binding, GEOMETRY, LOGICAL, StaticJLC, artifact, read_paths


FRAME = adapters.Frame((2_000_000, 3_000_000), (-1, 0), (0, 1), "back")
PROJECT = "测试::工程"
UID = "gge-稳定-3"
WIRE = "ab971cd110e21eee"
PCB_ID = "789810ffbbcc2a1c"
# 可信来源的测试替身，独立手录；不从 files()/PAD_NET 计算。
PIN_RECORD = {"native_id": UID, "package": "PKG-8", "pins": ["01", "1"]}
_DEFAULT = object()
PCB_CANVAS = dict(originX=0, originY=0, unit="mm", gridXSize=10, gridYSize=10,
                  snapXSize=1, snapYSize=1, altSnapXSize=0.1, altSnapYSize=0.1,
                  gridType="NONE", multiGridType="NONE", multiGridRatio=10,
                  highlightValue=0.5, layerBrightness="NORMAL")


def expected_pins(revision="r1", *, project=PROJECT, components=None):
    return artifact(encode(dict(format="forgepcb-jlc-pin-inventory-v1", project_id=project,
                                revision=revision, components=components if components is not None
                                else [PIN_RECORD])).encode(), location="独立可信 引脚清单.json")


def encode(value):
    return json.dumps(value, ensure_ascii=False)


def row(kind, key, body, ticket=1):
    head = {"type": kind}
    if key is not None:
        head.update(id=encode(key) if type(key) is list else key, ticket=ticket)
    return encode(head) + "||" + (encode(body) if body is not None else "") + "|\r\n"


def doc(kind, key, client="a"):
    return row("DOCHEAD", None, dict(docType=kind, client=client, uuid=key))


def attr(parent, key, value, ticket):
    return row("ATTR", f"{parent}e{ticket}", dict(parentId=parent, key=key, value=value), ticket)


def page(uid, title, ref, net, canvas):
    result = doc("SCH_PAGE", uid) + row("META", "META", dict(title=title))
    if canvas is not None:
        result += row("CANVAS", "CANVAS", canvas, 20)
    if uid == "p":
        result += row("WIRE", WIRE, dict(zIndex=10), 6) + attr(WIRE, "NET", net, 7)
    if ref is None:
        return result
    key = "ac01ad99cc891f01"
    return (result + row("COMPONENT", key, dict(x=10, y=-20, rotation=90), 2)
            + attr(key, "Unique ID", UID, 3) + attr(key, "Designator", ref, 4)
            + attr(key, "Footprint", "PKG-8", 5))


def pcb(ref, net, layers, path, extra, canvas):
    top, inner, bottom = layers
    result = doc("PCB", "board-id")
    if canvas is not None:
        result += row("CANVAS", "CANVAS", canvas, 20)
    for z, layer, role in ((2, bottom, "BOTTOM"), (1, inner, "SIGNAL"),
                           (0, top, "TOP"), (3, 11, "OUTLINE")):
        result += row("LAYER", ["LAYER", layer], dict(layerType=role, use=True, layerId=layer), z+1)
        if role != "OUTLINE":
            result += row("LAYER_PHYS", ["LAYER_PHYS", layer], dict(zIndex=z, thickness=0.35), z+5)
    return (result + row("POLY", "edge", dict(layerId=11, polyType="BOARD_OUTLINE", path=path), 8)
            + row("COMPONENT", PCB_ID, dict(x=12.5, y=-10, angle=15.625, layerId=bottom,
                                            attrs={"Unique ID": UID, "Channel ID": "$1I9"}), 9)
            + attr(PCB_ID, "Footprint", "PKG-8", 10) + attr(PCB_ID, "Designator", ref, 11)
            + row("NET", ["NET", net], dict(retLine=True), 12)
            + row("PAD_NET", ["PAD_NET", PCB_ID, "01", "e7"], dict(padNet=net), 13)
            + row("PAD_NET", ["PAD_NET", PCB_ID, "1", "e8"], dict(padNet=net), 14)
            + extra)


def files(*, title="原 名", ref="β-417", net="$3", move=False, layers=(1, 16, 2),
          path=("R", 0, 80, 100, 80, 0, 0), extra="", encoding="utf-8", pcb_canvas=PCB_CANVAS,
          sch_canvas=None):
    pages = {"p": page("p", title, None if move else ref, net, sch_canvas)}
    if move:
        pages["added"] = page("added", "新 页", ref, net, sch_canvas)
    profile = dict(sheets={key: {} for key in pages}, pcbs={"board-id": {}})
    result = {"入口 .eprj3": encode(dict(format="folder", name="工程", profile=profile)),
              "图 .epcb2": pcb(ref, net, layers, path, extra, pcb_canvas)}
    result.update({f"页 {key}.esch2": body for key, body in pages.items()})
    return tuple(artifact(body.encode(encoding), location=key) for key, body in result.items())


def bind(items, revision="r1", frame=FRAME, *, pins=_DEFAULT):
    pins = expected_pins(revision) if pins is _DEFAULT else pins
    return Binding(PROJECT, revision, "4.1.128", tuple((a.location, a.sha256) for a in items), frame,
                   pin_inventory_sha256=pins.sha256 if pins else None)


def observe(items, scope=GEOMETRY, *, binding=None, action="read", revision="r1", pins=_DEFAULT):
    pins = expected_pins(revision) if pins is _DEFAULT else pins
    reader = StaticJLC(binding or bind(items, revision, pins=pins), items[1:], pins)
    return adapters.read(reader, items[0], scope, project_id=PROJECT, revision=revision, action=action)


class JLCAdapterTests(unittest.TestCase):
    def test_same_bytes_as_project_board_and_emit_readers(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp) / "甲 乙"
            folder.mkdir()
            for item in files(encoding="utf-8-sig", sch_canvas=dict(originX=0, originY=0, yAxisDirection="up")):
                (folder / item.location).write_bytes(item.raw)
            paths = [folder / item.location for item in files()]
            items = tuple(map(artifact, paths))
            _, pcb_path, page_path = paths
            self.assertEqual(project.validate(folder, {p.name: a.sha256 for p, a in zip(paths, items)}), "工程")
            geometry = observe(items)
            self.assertEqual(geometry.status, "READ")
            self.assertEqual([int(k) for k, _ in geometry.layers], board.load(pcb_path).copper)
            edge, = [(b, n) for kind, _, b, n in board.records(pcb_path) if kind == "POLY"]
            self.assertEqual(geometry.outline.source.locator, f"{pcb_path}:{edge[1]}")
            self.assertEqual(geometry.outline.outer_nm[1][0], 2_000_000 - edge[0]["path"][3]*25400)
            doc_rows, = emit.sections(page_path, "SCH_PAGE", saved=True)
            _, sch_canvas = next((h, b) for h, b in doc_rows if h["type"] == "CANVAS")
            fields = emit.properties(doc_rows)
            key, = [h["id"] for h, b in doc_rows if h["type"] == "COMPONENT"]
            logic = observe(items, LOGICAL)
            self.assertEqual(logic.status, "READ")
            self.assertEqual(logic.canvases[1].y_direction, sch_canvas["yAxisDirection"])
            self.assertEqual(logic.canvases[1].document_kind, "SCH_PAGE")
            part, = logic.logical.components
            self.assertEqual((part.native_id, part.ref, part.package), tuple(
                fields[key][k]["value"] for k in ("Unique ID", "Designator", "Footprint")))
            self.assertEqual(set(part.pins), {"01", "1"})
            self.assertEqual(logic.logical.nets[part.pins["01"].net_id], fields[WIRE]["NET"]["value"])
            self.assertEqual([p.read_bytes() for p in paths], [a.raw for a in items])
            self.assertEqual(geometry.related, items[1:])
            kwargs = dict(binding=bind(items), project_id=PROJECT, revision="r1")
            self.assertEqual(read_paths(paths[0], tuple(paths[1:]), GEOMETRY, **kwargs), geometry)
            pin_path = folder / expected_pins().location
            pin_path.write_bytes(expected_pins().raw)
            from_disk = read_paths(paths[0], tuple(paths[1:]), LOGICAL,
                                   pin_inventory_path=pin_path, **kwargs)
            self.assertEqual(from_disk.logical, logic.logical)
            self.assertEqual(from_disk.related[-1], artifact(pin_path))
            page_path.rename(folder / "不应自动寻找.esch2")
            missing = read_paths(paths[0], tuple(paths[1:]), LOGICAL, **kwargs)
            self.assertIsNone(missing.logical)
            self.assertIn(adapters.Gap("missing_artifact", str(page_path)), missing.gaps)

    def test_canvas_supported_for_both_documents_without_moving_native_geometry(self):
        baseline = observe(files(pcb_canvas=None))
        for unit in ("mm", "mil"):
            pcb_data = PCB_CANVAS | dict(originX=25, originY=-100, unit=unit,
                                         gridType=1, multiGridType=0)
            sch_data = dict(originX=2, originY=-3, yAxisDirection="up")
            items = files(pcb_canvas=pcb_data, sch_canvas=sch_data, encoding="utf-16")
            geometry = observe(items)
            logic = observe(items, LOGICAL)
            for result in geometry, logic:
                self.assertEqual(result.status, "READ")
                self.assertEqual(result.gaps, ())
                pcb_source, sch_source = result.canvases
                self.assertEqual((pcb_source.document_kind, pcb_source.document_id),
                                 ("PCB", "board-id"))
                self.assertEqual((pcb_source.display_unit, pcb_source.y_direction), (unit, "up"))
                self.assertEqual(pcb_source.origin, (adapters.Quantity("25", "mil"),
                                                     adapters.Quantity("-100", "mil")))
                sizes = dict(pcb_source.sizes)
                self.assertEqual(sizes["gridXSize"], adapters.Quantity("10", "mil"))
                self.assertEqual(sizes["altSnapXSize"], adapters.Quantity("0.1", unit))
                self.assertEqual(sch_source.origin, (adapters.Quantity("2", "10mil"),
                                                     adapters.Quantity("-3", "10mil")))
                self.assertEqual(sch_source.y_direction, "up")
                self.assertEqual(pcb_source.record.locator, "图 .epcb2:2")
                self.assertEqual(sch_source.record.locator, "页 p.esch2:3")
                self.assertIn(pcb_source.record, result.records)
                self.assertEqual(result.related[:2], items[1:])
            self.assertEqual(geometry.outline.outer_nm, baseline.outline.outer_nm)
            self.assertEqual(geometry.placements[0].pose, baseline.placements[0].pose)
            self.assertEqual(geometry.frame, FRAME)
            self.assertEqual(geometry.frame.observed_face, "back")

    def test_canvas_conflicts_and_unknown_fields_preserve_exact_rows(self):
        bad_rows = (
            files(pcb_canvas=PCB_CANVAS | {"unit": "MM"}),
            files(pcb_canvas=PCB_CANVAS | {"yAxisDirection": "down"}),
            files(pcb_canvas=PCB_CANVAS | {"observedFace": "front"}),
            files(pcb_canvas=PCB_CANVAS | {"snapXSize": True}),
            files(extra=row("CANVAS", "not-the-singleton", PCB_CANVAS, 31)),
            files(sch_canvas={"originX": 0, "originY": 0, "yAxisDirection": "unknown"}),
        )
        for items in bad_rows:
            for scope in (LOGICAL, GEOMETRY):
                obs = observe(items, scope)
                self.assertEqual(obs.status, "UNKNOWN")
                self.assertIsNone(obs.logical)
                self.assertIn("invalid_or_unsupported_canvas", {g.reason for g in obs.gaps})
                self.assertTrue(all(o.locator.startswith(("图 .epcb2:", "页 p.esch2:")) for o in obs.opaque))
                self.assertEqual(obs.related[:2], items[1:])
        conflicting = files(extra=row("CANVAS", "CANVAS", PCB_CANVAS | {"unit": "mil"}, 20))
        for scope in (LOGICAL, GEOMETRY):
            obs = observe(conflicting, scope)
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertEqual(len([g for g in obs.gaps if g.reason == "conflicting_ticket"]), 2)
        newer = files(extra=row("CANVAS", "CANVAS", PCB_CANVAS | {"unit": "mil"}, 21))
        self.assertEqual(observe(newer).canvases[0].display_unit, "mil")
        self.assertEqual(observe(newer).canvases[0].record.ticket, 21)

    def test_pin_inventory_reports_missing_extra_and_same_count_rename(self):
        items = files()
        pcb_file = items[1]
        raw = pcb_file.raw
        for pin, local in (("01", "e7"), ("1", "e8")):
            old = row("PAD_NET", ["PAD_NET", PCB_ID, pin, local], {"padNet": "$3"},
                      13 if pin == "01" else 14).encode()
            self.assertIn(old, raw)
            deleted = (items[0], replace(pcb_file, raw=raw.replace(old, b"")), items[2])
            # 重新绑定修改后的原件本身，证明阻断来自独立脚表而非旧 native 摘要。
            obs = observe(deleted, LOGICAL)
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertIsNone(obs.logical)
            missing = [g for g in obs.gaps if g.reason == "missing_native_pin"]
            self.assertEqual({g.native_id for g in missing}, {pin})
            self.assertEqual(len(missing), 2)
            self.assertTrue(any(g.locator.endswith("#/components/0/pins") for g in missing))
            self.assertTrue(any(g.locator.startswith("图 .epcb2:") for g in missing))
            self.assertEqual(observe(deleted).status, "READ")
            extra = row("PAD_NET", ["PAD_NET", PCB_ID, "001", "e9"], {"padNet": "$3"}, 36).encode()
            for base, missing_pin in ((raw, set()), (raw.replace(old, b""), {pin})):
                changed = (items[0], replace(pcb_file, raw=base + extra), items[2])
                obs = observe(changed, LOGICAL)
                self.assertEqual(obs.status, "UNKNOWN")
                self.assertIsNone(obs.logical)
                self.assertEqual({g.native_id for g in obs.gaps if g.reason == "missing_native_pin"}, missing_pin)
                unexpected, = [g for g in obs.gaps if g.reason == "unexpected_native_pin"]
                self.assertEqual(unexpected.native_id, "001")
                self.assertEqual(unexpected.locator, f"图 .epcb2:{len(base.splitlines())+1}")
                self.assertEqual(obs.related[0], changed[1])

    def test_independent_inventory_required_but_does_not_gate_geometry(self):
        items = files()
        attempts = ((None, bind(items, pins=None), "missing_pin_inventory_evidence"),
                    (None, bind(items), "missing_pin_inventory_evidence"),
                    (expected_pins(), bind(items, pins=None), "missing_pin_inventory_evidence"),
                    (items[1], bind(items, pins=items[1]), "pin_inventory_not_independent"),
                    (expected_pins("r0"), bind(items), "untrusted_pin_inventory_bytes"))
        for pin_artifact, binding, why in attempts:
            result = observe(items, LOGICAL, pins=pin_artifact, binding=binding)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertIsNone(result.logical)
            self.assertIn(why, {g.reason for g in result.gaps})
            self.assertIn("read_only_adapter_port", adapters.mutation_blockers(result, "modify"))
            self.assertEqual(observe(items, GEOMETRY, pins=pin_artifact, binding=binding).status, "READ")

    def test_inventory_binding_mismatch_and_old_evidence_repacked(self):
        items = files()
        expected = (
            (expected_pins(project="别的工程"), "pin_inventory_binding_mismatch"),
            (expected_pins(components=[PIN_RECORD | {"package": "错封装"}]),
             "pin_inventory_package_mismatch"),
            (expected_pins(components=[PIN_RECORD | {"native_id": "别的稳定身份"}]),
             "missing_component_pin_inventory"),
            (expected_pins(components=[PIN_RECORD | {"pins": [1, "01"]}]),
             "invalid_pin_inventory_entry"),
            (expected_pins(components=[PIN_RECORD, PIN_RECORD]),
             "invalid_pin_inventory_entry"),
            (replace(expected_pins("r0"), location="新名字 清单.json"), "pin_inventory_binding_mismatch"),
            (replace(expected_pins("r0"), raw=b"\xef\xbb\xbf" + expected_pins("r0").raw, encoding="utf-8-sig"),
             "pin_inventory_binding_mismatch"),
        )
        for source, reason in expected:
            with self.subTest(source=source):
                # 用重包字节的新 SHA 包装亦不能将内部 r0 声称为 r1。
                obs = observe(items, LOGICAL, pins=source, binding=bind(items, pins=source))
                self.assertEqual(obs.status, "UNKNOWN")
                self.assertIsNone(obs.logical)
                self.assertIn(reason, {g.reason for g in obs.gaps})
                self.assertEqual(obs.related[-1], source)

    def test_legal_single_and_multiple_pins_with_independent_evidence(self):
        items = files()
        obs = observe(items, LOGICAL)
        self.assertEqual(obs.status, "READ")
        self.assertEqual(obs.logical.components[0].pins.keys(), {"01", "1"})
        for removed, stays, leaf, ticket in (("01", "1", "e7", 13), ("1", "01", "e8", 14)):
            line = row("PAD_NET", ["PAD_NET", PCB_ID, removed, leaf], {"padNet": "$3"}, ticket)
            pcb = replace(items[1], raw=items[1].raw.replace(line.encode(), b""))
            single_items = (items[0], pcb, items[2])
            # 独立合法单脚表的两个变体；保留脚领号不能零填充或系统转整型。
            witness = expected_pins(components=[PIN_RECORD | {"pins": [stays]}])
            verified = observe(single_items, LOGICAL, pins=witness)
            self.assertEqual(verified.status, "READ")
            self.assertEqual(verified.logical.components[0].pins.keys(), {stays})
            wrong = expected_pins(components=[PIN_RECORD | {"pins": [removed]}])
            obs = observe(single_items, LOGICAL, pins=wrong)
            self.assertIsNone(obs.logical)
            self.assertEqual({g.native_id for g in obs.gaps if g.reason == "missing_native_pin"}, {removed})
            self.assertEqual({g.native_id for g in obs.gaps if g.reason == "unexpected_native_pin"}, {stays})

    def test_mixed_units_bottom_mirror_and_physical_order_are_distinct(self):
        items = files(encoding="utf-16")
        result = observe(items)
        self.assertEqual(result.status, "READ")
        self.assertEqual(result.related[0].encoding, "utf-16")
        pose, = result.placements
        self.assertEqual((pose.pose.x_nm, pose.pose.y_nm, pose.pose.angle_mdeg, pose.pose.face),
                         (1_682_500, 2_746_000, 164375, "back"))
        self.assertEqual(pose.source.position[0], adapters.Quantity("12.5", "mil"))
        self.assertEqual(result.frame.native_point((pose.pose.x_nm, pose.pose.y_nm), "mil", "mil"),
                         (12.5, -10))
        self.assertEqual(result.thicknesses[0].source, adapters.Quantity("0.35", "0.1mm"))
        self.assertEqual(result.thicknesses[0].nm, 35000)
        self.assertEqual(result.rounding_error_nm, 0)
        moved = observe(files(layers=(27, 14, 3)))
        self.assertEqual(moved.status, "READ")
        self.assertEqual(moved.layers, (("27", 0), ("14", 1), ("3", 2)))
        self.assertEqual(moved.placements[0].pose, pose.pose)
        self.assertEqual(moved.placements[0].physical_layer, 2)
        same_face = observe(items, binding=bind(items, frame=replace(FRAME, x_basis=(1, 0))))
        self.assertEqual(same_face.placements[0].pose.angle_mdeg, 15625)
        self.assertEqual(same_face.placements[0].pose.face, "back")
        self.assertEqual(observe(items, LOGICAL).status, "READ")

    def test_persistent_ledger_not_display_or_page_identity(self):
        a = observe(files(), LOGICAL)
        b = observe(files(title="新 名", ref="任意_1", net="重命名", move=True, encoding="utf-16"),
                    LOGICAL, revision="r2")
        self.assertEqual((a.status, b.status), ("READ", "READ"))
        h = History.bootstrap(Revision(a.revision, 1, None, a.logical))
        h2, report = h.advance(Revision(b.revision, 2, h.head, b.logical))
        self.assertTrue(report["recorded"])
        self.assertFalse(report["write_authorized"])
        self.assertEqual(h.bindings(h.head), h2.bindings(h2.head))
        self.assertEqual(report["endpoint_changes"], [])
        self.assertEqual({x["kind"] for x in report["name_changes"]}, {"ref", "net", "page"})
        self.assertEqual(len(report["page_changes"]), 1)
        self.assertEqual(report["added_pages"], ["added"])

    def test_real_pin_delta_enters_ledger_as_change_not_renaming(self):
        items = files()
        second = "cda3bda104febe02"
        new_wire = row("WIRE", second, {"zIndex": 5}, 8) + attr(second, "NET", "other", 9)
        new_net = row("NET", ["NET", "other"], {}, 15)
        new_pin = row("PAD_NET", ["PAD_NET", PCB_ID, "01", "e7"], {"padNet": "other"}, 16)
        changed = (items[0], replace(items[1], raw=items[1].raw + (new_net + new_pin).encode()),
                   replace(items[2], raw=items[2].raw + new_wire.encode()))
        a = observe(items, LOGICAL)
        b = observe(changed, LOGICAL, revision="r2")
        self.assertEqual(b.status, "READ")
        h = History.bootstrap(Revision(a.revision, 1, None, a.logical))
        _, report = h.advance(Revision(b.revision, 2, h.head, b.logical))
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual([change["pin"] for change in report["endpoint_changes"]], ["01"])

    def test_exact_permission_and_no_write_even_on_clean_rectangle(self):
        items = files()
        scopes = [replace(GEOMETRY, object_kind="outline"), replace(LOGICAL, mode="live"),
                  replace(GEOMETRY, region="outside")]
        for scope in scopes:
            self.assertEqual(observe(items, scope).reason, ("undeclared_capability",))
        for scope in (GEOMETRY, LOGICAL):
            self.assertEqual(observe(items, scope, action="readback").reason, ("undeclared_capability",))
            for action in ("modify", "generate"):
                blocked = adapters.mutation_blockers(observe(items, scope), action)
                self.assertIn("read_only_adapter_port", blocked)
                self.assertIn("missing_readback_capability", blocked)
                with self.assertRaises(ValueError):
                    observe(items, scope, action=action)

    def test_wrong_version_revision_or_bytes(self):
        items = files()
        for binding in (replace(bind(items), editor="4.1.129"), bind(items, "r0"),
                        replace(bind(items), project_id="另一工程"), bind(files(ref="replaced"))):
            result = observe(items, LOGICAL, binding=binding)
            self.assertEqual(result.status, "STALE")
            self.assertTrue(result.gaps[0].locator)
            self.assertEqual((result.artifact, *result.related), (*items, expected_pins()))
            self.assertIsNone(result.logical)

    def test_missing_page_in_profile_or_manifest_and_wrong_header(self):
        items = files(move=True)
        for binding in (bind(items), bind(items[:-1])):
            result = observe(items[:-1], LOGICAL, binding=binding)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertIn(adapters.Gap("missing_document", "入口 .eprj3#/profile/sheets", "added"),
                          result.gaps)
            self.assertEqual((result.artifact, *result.related), (*items[:-1], expected_pins()))
            self.assertIsNone(result.logical)
        wrong = replace(items[-1], raw=items[-1].raw.replace(b"added", b"alien"))
        result = observe((*items[:-1], wrong), LOGICAL)
        self.assertIn("unexpected_or_duplicate_document", {g.reason for g in result.gaps})

    def test_unknown_primitive_and_non_rectangle_not_silently_approximated(self):
        poly = [0, 0, "L", 20, 0, 20, 7, 8, 7, 8, 10, 0, 10, 0, 0]
        items = files(path=poly, extra=row("ARC", "arc", {"layerId": 11}, 77))
        obs = observe(items)
        self.assertEqual(obs.status, "UNKNOWN")
        self.assertFalse(obs.outline.rectangular)
        self.assertEqual(len(obs.outline.outer_nm), 6)
        self.assertEqual({g.reason for g in obs.gaps}, {"non_rectangular_outline", "unsupported_primitive"})
        self.assertEqual({o.native_id for o in obs.opaque}, {"arc", "edge"})
        self.assertTrue(all(g.locator.startswith("图 .epcb2:") for g in obs.gaps))
        self.assertEqual(obs.related[0].raw, items[1].raw)
        self.assertIn("unsupported_influence", adapters.mutation_blockers(obs, "modify"))
        self.assertIsNone(obs.rounding_error_nm)
        self.assertIsNone(observe(items, LOGICAL).logical)

    def test_ticket_client_tombstone_and_old_conflict_even_after_newer(self):
        a = row("ARC", "u", {"layerId": 11}, 77)
        tomb = row("ARC", "u", None, 77)
        b = doc("PCB", "board-id", "b") + tomb
        for extra in (a + b, b + doc("PCB", "board-id") + a):
            result = observe(files(extra=extra))
            self.assertEqual(result.status, "READ")
            selected, = [r for r in result.records if r.native_id == "u"]
            self.assertEqual((selected.ticket, selected.client), (77, "b"))
        newest = row("LINE", "u", None, 78)
        for extra in (newest+a+tomb, a+tomb+newest):
            items = files(extra=extra)
            result = observe(items)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertEqual(len({g.locator for g in result.gaps if g.reason == "conflicting_ticket"}), 2)
            self.assertEqual(result.related, items[1:])

    def test_native_component_deletion_cannot_leave_old_external_identity_or_pins_live(self):
        items = files()
        latest = row("COMPONENT", PCB_ID, dict(x=12.5, y=-10, angle=15.625, layerId=2,
                                               attrs={"Unique ID": UID, "Channel ID": "$1I9"}), 90).encode()
        tomb = row("COMPONENT", PCB_ID, None, 80).encode()
        entry, pcb_source, page_source = items
        continued = (entry, replace(pcb_source, raw=pcb_source.raw+latest), page_source)
        for scope in (LOGICAL, GEOMETRY):
            self.assertEqual(observe(continued, scope).status, "READ")
            for extra in (tomb+latest, latest+tomb):
                raw = pcb_source.raw+extra
                changed = (entry, replace(pcb_source, raw=raw), page_source)
                with self.subTest(scope=scope, extra=extra):
                    result = observe(changed, scope)
                    self.assertEqual(result.status, "UNKNOWN")
                    self.assertIsNone(result.logical)
                    self.assertTrue(any(g.reason == "unproven_component_generation" for g in result.gaps))
                    self.assertEqual(result.related[0].raw, raw)

        for history in (tomb+tomb+latest, latest+latest):
            changed = (entry, replace(pcb_source, raw=pcb_source.raw+history), page_source)
            result = observe(changed, GEOMETRY)
            self.assertEqual(result.status, "UNKNOWN")
            self.assertTrue(any(g.reason == "conflicting_ticket" for g in result.gaps))

        # 原生几何只消费当前内置定位：删去旧外置属性可独立返回几何，
        # 却不能让同一旧 PAD_NET 充当新器件连接。
        raw = pcb_source.raw.replace(attr(PCB_ID, "Footprint", "PKG-8", 10).encode(), b"").replace(
            attr(PCB_ID, "Designator", "β-417", 11).encode(), b"") + tomb + latest
        changed = (entry, replace(pcb_source, raw=raw), page_source)
        self.assertEqual(observe(changed, GEOMETRY).status, "READ")
        result = observe(changed, LOGICAL)
        self.assertEqual(result.status, "UNKNOWN")
        self.assertTrue(any(g.reason == "unproven_component_generation" for g in result.gaps))

    def test_dangling_attrs_unresolved_nets_and_missing_identity_are_not_guessed(self):
        items = files()
        for before, after in (('"padNet": "$3"', '"padNet": "??"'), ('"Unique ID"', '"Unknown"'),
                              (r'\"1\",', r'\"01\",'), ('"Footprint"', '"missing"')):
            raw = items[1].raw.replace(before.encode(), after.encode())
            self.assertNotEqual(raw, items[1].raw)
            changed = (items[0], replace(items[1], raw=raw), items[2])
            obs = observe(changed, LOGICAL)
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertIsNone(obs.logical)
            self.assertTrue(obs.gaps)

    def test_fail_closed_on_bad_layer_frame_or_shape_evidence(self):
        items = files()
        for old, new in ((b'"zIndex": 2', b'"zIndex": 1'), (b'"thickness": 0.35', b'"thickness": -1'),
                         (b'"angle": 15.625', b'"angle": 15.6251'), (b'"x": 12.5', b'"mirror": true, "x": 12.5')):
            pcb_file = replace(items[1], raw=items[1].raw.replace(old, new))
            obs = observe((items[0], pcb_file, items[2]))
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertTrue(obs.gaps)
            self.assertIsNone(obs.rounding_error_nm)
        for path in ([0, 0, "L", 20, 0, 20, 10, 0, 10], ["R", 0, 5, 12, 5, 0, 1]):
            obs = observe(files(path=path))
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertIsNone(obs.outline)
            self.assertIn("unsupported_outline", {g.reason for g in obs.gaps})

    def test_strict_json_encoding_precision_and_eof(self):
        items = files()
        raw = items[1].raw
        def result(data):
            return observe((items[0], artifact(data, location=items[1].location), items[2]))
        self.assertEqual(result(raw[:-3]).status, "READ")
        for data in (raw[:-4], raw+b"\xff", raw.replace(b"12.5", b"12.500001"),
                     raw.replace(b'"ticket": 9', b'"ticket": 9, "ticket": 10'),
                     raw.replace(b'"ticket": 9', b'"ticket": true'),
                     raw.replace(b'"ticket": 9', b'"pend": false, "ticket": 9')):
            obs = result(data)
            self.assertEqual(obs.status, "UNKNOWN")
            self.assertEqual(obs.related[0].raw, data)
            self.assertTrue(obs.gaps)
