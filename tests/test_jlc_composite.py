"""静态复合原生最小片段：不生成整板、不调用客户端。"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from forgepcb import adapters
from forgepcb.jlc_adapter import (Binding, CompositeJLC, GEOMETRY, LOGICAL, StaticJLC,
                                  artifact, read_paths)


PCB = "板-0"
SHEET = "图-β"
DEVICE = "库-甲"
PROJECT = "板 证据"
REV = "保存-v3"
OWNER = "8f8c7db0"
UID = "持久-id"
FRAME = adapters.Frame((25_400, 0), (-1, 0), (0, 1), "back")
META = dict(title="库器件", source="", tags=["示意"], images=[],
            attributes={"Symbol": "symbol-ref", "Footprint": "pkg-ref", "Value": "0Ω"})


def j(value):
    return json.dumps(value, ensure_ascii=False)


def row(kind, key, body, ticket=1):
    hdr = {"type": kind}
    if key is not None:
        hdr.update(ticket=ticket, id=j(key) if type(key) is list else key)
    return f"{j(hdr)}||{j(body) if body is not None else ''}|\r\n"


def head(kind, uid):
    return row("DOCHEAD", None, dict(docType=kind, uuid=uid, client="same-client"))


def device(ident=DEVICE, rows=None):
    return head("DEVICE", ident) + (row("META", "META", META, 30) if rows is None else rows)


def component():
    return row("COMPONENT", OWNER, dict(x=5.5, y=-2, angle=270, layerId=2,
                                         attrs={"Unique ID": UID}), 20)


def board(include_component=True):
    rows = head("PCB", PCB)
    rows += row("CANVAS","CANVAS",dict(originX=7, originY=-11, unit="mm"), 1)
    for layer, role, z in ((2, "BOTTOM", 4), (1, "TOP", 0), (11, "OUTLINE", None)):
        rows += row("LAYER", ["LAYER", layer], dict(use=True, layerType=role), 2+layer)
        if z is not None:
            rows += row("LAYER_PHYS", ["LAYER_PHYS", layer], dict(zIndex=z, thickness=0.35), 6+layer)
    rows += row("POLY", "框", dict(layerId=11, polyType="BOARD_OUTLINE",
                                    path=["R", 0, 80, 100, 80, 0, 0]), 10)
    if include_component:
        rows += component()
    rows += row("META", "META", {"title": "PCB"}, 30)
    return rows


def items(content, *, encoding="utf-8", sch_content=None, others=()):
    entry = j(dict(format="folder", profile=dict(pcbs={PCB:{}}, sheets={SHEET:{}})))
    sheet = head("SCH_PAGE", SHEET) + row("META", "META", {"title":"页"}, 1)
    raw = [("工程 入口.eprj3", entry), ("板 片段.epcb2", content),
           ("原理 页.esch2", sheet if sch_content is None else sch_content), *others]
    return tuple(artifact(t.encode(encoding), location=f) for f,t in raw)


def binding(raw):
    return Binding(PROJECT, REV, "4.1.128", tuple((f.location, f.sha256) for f in raw), FRAME)


def read(raw, *, scope=GEOMETRY, via=CompositeJLC, action="read", source=None, revision=REV):
    adapter = via(source or binding(raw), raw[1:])
    return adapters.read(adapter, raw[0], scope, project_id=PROJECT, revision=revision, action=action)


class CompositeTests(unittest.TestCase):
    def test_official_device_meta_in_either_order_verifies_same_board_facts_and_bytes(self):
        main = board()
        legacy = read(items(main), via=StaticJLC)
        self.assertEqual(legacy.status, "READ")
        first = device()
        # A different DEVICE and PCB can have the same local META key, ticket, and client.
        later = device("库-乙", row("META", "META", META | {"title": "不同库文档"}, 30))
        for content, offset in ((first + later + main, 4), (main + first + later, 0),
                                (first + main + later, 2)):
            for encoding in ("utf-8", "utf-8-sig", "utf-16"):
                with self.subTest(offset=offset, encoding=encoding):
                    raw = items(content, encoding=encoding)
                    got = read(raw)
                    self.assertEqual(got.status, "READ", got.gaps)
                    self.assertIs(got.artifact, raw[0])
                    self.assertIs(got.related[0], raw[1])
                    self.assertEqual(got.related[0].sha256, raw[1].sha256)
                    self.assertEqual(got.related[0].raw, content.encode(encoding))
                    self.assertEqual(got.frame, FRAME)
                    self.assertEqual(got.outline.outer_nm, legacy.outline.outer_nm)
                    self.assertEqual(got.layers, (("1",0),("2",1)))
                    self.assertEqual(tuple(t.nm for t in got.thicknesses), (None, None))
                    self.assertEqual(tuple(t.source.value for t in got.thicknesses), ("0.35", "0.35"))
                    placed, = got.placements
                    self.assertEqual(placed.source.instance, ())
                    self.assertEqual(placed.source.native_id, UID)
                    self.assertEqual((placed.pose.x_nm, placed.pose.y_nm, placed.pose.angle_mdeg,
                                      placed.pose.face, placed.physical_layer),
                                     (-114300,-50800,270000,"back",1))
                    self.assertEqual(placed.pose, legacy.placements[0].pose)
                    self.assertEqual(placed.source.locator,
                                     f"{raw[1].location}:{main.splitlines().index(component().strip())+1+offset}")
                    self.assertEqual(len(got.opaque), 2)
                    self.assertTrue(all(o.kind == "DEVICE/META" and not o.affects(GEOMETRY)
                                        for o in got.opaque))
                    board_meta, = [r for r in got.records if r.native_id == "META"
                                   and r.locator.startswith(raw[1].location)]
                    self.assertEqual(board_meta.locator, f"{raw[1].location}:{len(main.splitlines())+offset}")
                    self.assertEqual(got.gaps, ())
                    self.assertEqual(read(raw, via=StaticJLC).status, "UNKNOWN")

    def test_device_tombstone_and_latest_are_scoped_to_native_document(self):
        library = device(rows=(row("META", "META", META, 18) + row("META", "META", None, 30)
                               + row("META", "META", META | {"title":"adopted"}, 40)))
        for main in (board()+library, library+board()):
            got = read(items(main))
            self.assertEqual(got.status, "READ")
            self.assertEqual({o.reason for o in got.opaque},
                             {"historical_device_metadata", "device_metadata_tombstone",
                              "opaque_device_metadata"})
            self.assertEqual(len([r for r in got.records if r.native_id == "META"]), 2)
            self.assertEqual(got.placements[0].source.native_id, UID)
        deleted = device(rows=row("META", "META", META, 18) + row("META", "META", None, 30))
        got = read(items(board()+deleted))
        self.assertEqual(got.status, "READ")
        self.assertIn("device_metadata_tombstone", {o.reason for o in got.opaque})

    def test_scoped_tickets_conflicts_duplicate_headers_and_multiple_primary_block(self):
        variants = (
            (device(rows=row("META", "META", META, 30) + row("META","META", None, 30)) + board(),
             "conflicting_device_ticket"),
            (device() + board() + head("PCB", PCB), "duplicate_document_uuid"),
            (device() + board() + head("PCB", "板-1") + component(), "multiple_primary_documents"),
            (device(PCB) + board(), "duplicate_document_uuid"),
            (device() + board() + device(), "duplicate_document_uuid"),
            (device(SHEET) + board(), "duplicate_document_uuid"),
            (board()+device(rows=""), "missing_device_metadata"),
        )
        for native, reason in variants:
            with self.subTest(reason=reason, native=native[:160]):
                raw = items(native)
                got = read(raw)
                self.assertEqual(got.status, "UNKNOWN")
                self.assertTrue(any(g.reason == reason for g in got.gaps), got.gaps)
                self.assertTrue(any(o.reason == reason and o.affects(GEOMETRY) for o in got.opaque))
                self.assertEqual(got.related[0].raw, raw[1].raw)
                self.assertIn("incomplete_or_stale_observation", adapters.mutation_blockers(got, "modify"))

    def test_unknown_or_unscoped_records_never_fill_pcb_evidence(self):
        unknown = (
            (head("FOOTPRINT","封装")+"".join((component(),row("PAD","e7",{},999)))+board(),
             "unsupported_document","FOOTPRINT/PAD"),
            (device(rows=row("META","META",META | {"x":99})) + board(), "unsupported_device_record",
             "DEVICE/META"),
            (device(rows=row("META","META",META | {"attributes":{"Placement Transform":"90"}})) + board(),
             "unsupported_device_record", "DEVICE/META"),
            (device(rows=row("META","META",META | {"images":[{}]})) + board(), "unsupported_device_record",
             "DEVICE/META"),
            (device(rows=row("META","META",META) + component()) + board(False),
             "unsupported_device_record","DEVICE/COMPONENT"),
            (component()+device()+board(False), "unscoped_native_record", "COMPONENT"),
            (device()+board()+row("ARC","额外",{"layerId":1}),"unsupported_primitive","ARC"),
        )
        for native, reason, blocked in unknown:
            with self.subTest(reason=reason, blocked=blocked):
                got = read(items(native))
                self.assertEqual(got.status, "UNKNOWN", got.gaps)
                self.assertIn(reason, {g.reason for g in got.gaps})
                self.assertTrue(any(o.kind == blocked and o.affects(GEOMETRY)
                                    and o.locator.startswith("板 片段.epcb2:") for o in got.opaque))
                self.assertIn("unsupported_influence", adapters.mutation_blockers(got, "generate"))
                if reason == "unscoped_native_record" or blocked == "DEVICE/COMPONENT":
                    self.assertFalse(got.placements)

    def test_wrong_scope_malformed_header_and_digest_drift_disallow_projection(self):
        raw = items(board()+device())
        self.assertEqual(read(raw, scope=LOGICAL).reason, ("undeclared_capability",))
        self.assertEqual(read(raw, action="readback").reason, ("undeclared_capability",))
        with self.assertRaises(ValueError):
            read(raw, action="modify")
        stale = read(raw, source=binding(items(board()+device("另版"))))
        self.assertEqual(stale.status, "STALE")
        self.assertIsNone(stale.placements)
        self.assertIn(adapters.Gap("unbound_or_changed_bytes", raw[1].location), stale.gaps)
        self.assertEqual(read(raw, revision="旧版").status, "STALE")
        result = read(items(board(), sch_content=head("SCH_PAGE",SHEET)+device()))
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIn("unsupported_device_container", {g.reason for g in result.gaps})
        malformed = head("DEVICE",DEVICE).replace('"client": "same-client"', '"client": false')
        result = read(items(malformed+board()))
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIn(adapters.Gap("invalid_record", "板 片段.epcb2:1", DEVICE), result.gaps)

    def test_path_wrapper_reads_explicit_files_without_modifying_or_chasing_links(self):
        content = device(rows=row("META","META", META | {"source":"/尚未存在/ 不能跟随"})) + board()
        raw = items(content, encoding="utf-16")
        with TemporaryDirectory() as temp:
            paths = tuple(Path(temp)/f.location for f in raw)
            for f,p in zip(raw,paths,strict=True):
                p.write_bytes(f.raw)
            source = binding(tuple(map(artifact,paths)))
            got = read_paths(paths[0],paths[1:],GEOMETRY,binding=source,project_id=PROJECT,
                             revision=REV,composite=True)
            self.assertEqual(got.status, "READ",got.gaps)
            self.assertEqual(tuple(p.read_bytes() for p in paths),tuple(f.raw for f in raw))
            self.assertEqual(got.related[0].location,str(paths[1]))
            self.assertEqual(len(list(Path(temp).iterdir())), len(paths))
            self.assertEqual(read_paths(paths[0],paths[1:],GEOMETRY,binding=source,
                                        project_id=PROJECT,revision=REV).status,"UNKNOWN")
