"""合成回包与现有导出入口；只替换客户端响应，不在本机运行 EDA。"""
import json
import shutil
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import __main__ as cli, nets

import test_export_snapshot as snapshot_cases


COUNT = {"drc": True, "ground": True}
_MISSING = object()


class GroundExportCoverage(TestCase):
    def setUp(self):
        self.fixture = snapshot_cases.ExportSnapshotTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.out = self.fixture.home / "only-on-release" / "export.json"

    def _run(self, opts, edited):
        def adapter(cmd):
            raw = json.loads(self.fixture.adapter(cmd, opts))
            if cmd[2] == "run":
                edited(raw["value"])
            return json.dumps(raw)
        return patch.object(cli, "run", side_effect=adapter)

    def exported(self, options, edited):
        with self._run(options, edited):
            report = cli.export(self.fixture.options(options))
        source = self.fixture.out.read_bytes()
        _, _, evidence = nets.decode(source)
        self.assertEqual(evidence["fingerprint"], self.fixture.fingerprint)
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)
        self.fixture.out.unlink()
        return report, json.loads(source)["value"]

    def rejected(self, options, edited, location):
        with self._run(options, edited), patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaises(ValueError) as observed:
                cli.export(self.fixture.options(options))
            self.assertIn("UNKNOWN", str(observed.exception))
            self.assertIn(location, str(observed.exception))
            seal.assert_not_called()
        self.assertFalse(self.fixture.out.exists())
        self.assertFalse(self.fixture.out.parent.exists())
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)

    def test_existing_export_does_not_invent_or_require_count_when_not_requested(self):
        for options in ({}, {"drc": True}):
            with self.subTest(options=options):
                result, payload = self.exported(options, lambda _: None)
                self.assertNotIn("ground_fills", result)
                self.assertNotIn("groundFills", payload)
                self.assertEqual(result["connectivity"], "PASS")

    def test_counts_must_be_explicit_positive_integers_before_seal(self):
        for count in (_MISSING, None, 0, -1, True, False, "1", 1.0, 1.5, [], {}):
            def change(value):
                if count is _MISSING:
                    del value["groundFills"]
                else:
                    value["groundFills"] = count
            with self.subTest(count=count):
                self.rejected(COUNT, change, "value.groundFills")

    def test_counts_supported_and_valid_fail_still_has_its_own_receipt(self):
        for count in (1, 3):
            with self.subTest(count=count):
                report, raw = self.exported(COUNT, lambda value: value.update(groundFills=count))
                self.assertEqual((report["status"], report["ground_fills"], raw["groundFills"]),
                                 ("PASS", count, count))
        def drc_fail(value):
            check = {"pass": False, "issues": [{"name": "synthetic-violation"}]}
            value["drc"]["layout"] = check
        def connection_fail(value):
            value["pcb"]["components"]["unit"]["pinInfoMap"]["01"]["net"] = "N2"
        for change, field in ((drc_fail, "native"), (connection_fail, "connectivity")):
            with self.subTest(field=field):
                report, raw = self.exported(COUNT, change)
                failure = report[field]["status"] if field == "native" else report[field]
                self.assertEqual((report["status"], failure, raw["groundFills"]), ("FAIL", "FAIL", 1))

    def test_cannot_silently_downgrade_ground_request_without_drc(self):
        with patch.object(cli, "run") as adapter, patch.object(nets, "seal") as seal:
            with self.assertRaisesRegex(ValueError, "地铜计数.*DRC"):
                cli.export(self.fixture.options({"ground": True}))
            adapter.assert_not_called()
            seal.assert_not_called()
        self.assertFalse(self.fixture.out.exists())

    def test_geometry_payload_shape_presence_version_parent_target_and_count(self):
        opts = COUNT | {"ground_geometry": True}

        def root(values, **changes):
            values["groundGeometry"].update(changes)

        def omit_key(values, key):
            del values["groundGeometry"][key]

        for edit, field in (
                (lambda v: v.pop("groundGeometry"), "groundGeometry"),
                (lambda v: v.update(groundGeometry={}), "groundGeometry.schema"),
                (lambda v: v.update(groundGeometry=None), "groundGeometry"),
                (lambda v: root(v, unknown=True), "groundGeometry"),
                (lambda v: root(v, schema=True), "groundGeometry.schema"),
                (lambda v: root(v, schema=42), "groundGeometry.schema"),
                (lambda v: omit_key(v, "boundary"), "groundGeometry.boundary"),
                (lambda v: root(v, pour_id=" "), "groundGeometry.pour_id"),
                (lambda v: root(v, parent_id="other-parent"), "groundGeometry.parent_id"),
                (lambda v: root(v, net="SENSE"), "groundGeometry.net"),
                (lambda v: root(v, layer=1), "groundGeometry.layer"),
                (lambda v: root(v, layer=2.0), "groundGeometry.layer"),
                (lambda v: root(v, fills=[]), "groundGeometry.fills"),
                (lambda v: v.update(groundFills=2), "value.groundFills"),
                (lambda v: v.update(groundFills=True), "value.groundFills")):
            with self.subTest(field=field):
                self.rejected(opts, edit, field)

    def test_geometry_fill_and_paths_are_indexed_and_no_incomplete_receipt_is_written(self):
        opts = COUNT | {"ground_geometry": True}

        def duplicate(value):
            fills = value["groundGeometry"]["fills"]
            fills.append(fills[0].copy())
            value["groundFills"] = 2

        self.rejected(opts, duplicate, "groundGeometry.fills[1].id")
        for patch_raw, where in (
                ({"id": ""}, ".fills[0].id"),
                ({"fill": 1}, ".fills[0].fill"),
                ({"strokeWidth": -0.5}, ".fills[0].strokeWidth"),
                ({"strokeWidth": True}, ".fills[0].strokeWidth"),
                ({"path": []}, ".fills[0].path"),
                ({"path": [["R", 0, 0, 4, 5, 0, 0], []]}, ".fills[0].path[1]"),
                ({"path": ["R", 2, 3, 4]}, ".fills[0].path"),
                ({"path": [0, 0, "ARC", 180, 8]}, ".fills[0].path[5]"),
                ({"path": [0, 0, "L", 1, 2, "BAD", 3]}, ".fills[0].path[5]"),
                ({"path": ["R", 2, 3, 4, True, 0, 0]}, ".fills[0].path[4]"),
                ({"path": [0, 0, "L", 1, float("inf")]}, ".fills[0].path[4]")):
            def amend(value):
                value["groundGeometry"]["fills"][0].update(patch_raw)
            with self.subTest(path=patch_raw):
                self.rejected(opts, amend, "groundGeometry"+where)

    def test_geometry_preserves_all_flat_nested_rings_arcs_and_strokes_even_on_valid_fail(self):
        opts = COUNT | {"ground_geometry": True}
        rings = [["R", 0, 50, 70, 25, 15, 3],
                 [20, 32, "ARC", 180, 30, 32, "ARC", 180, 20, 32]]
        observed = dict(schema=1, pour_id="G-raw", parent_id="G-raw", net="GND", layer=2,
                        boundary=["R", 0, 99, 100, 99, 0, 0],
                        fills=[
                            dict(id="region+hole", fill=True, strokeWidth=0, path=rings),
                            dict(id="stroke-one", fill=False, strokeWidth=0.125,
                                 path=[0.5, 20, "L", 18, 21.5, 22, 24, "ARC", -90, 35, 29]),
                            dict(id="stroke-two", fill=False, strokeWidth=0.25, path=[[1, 2, "L", 5, 6]]),
                        ])
        for fail in (False, True):
            def edit(values):
                values.update(groundGeometry=observed, groundFills=3)
                if fail:
                    values["pcb"]["components"]["unit"]["pinInfoMap"]["01"]["net"] = "other"
            with self.subTest(fail=fail):
                report, payload = self.exported(opts, edit)
                self.assertEqual(report["status"], "FAIL" if fail else "PASS")
                self.assertEqual(report["ground_fills"], 3)
                self.assertEqual(payload["groundGeometry"], observed)
                self.assertNotIn("physical", report)

# 合成启动器仅向实际 export-nets.js 注入 API；真正运行 Node 与 Python export，
# 不调用 EDA，也不伪造 Python 收到的成功结果。
_NODE = shutil.which("node")
_NODE_CLIENT = r"""
const fs = require("node:fs");
const path = require("node:path");
const argv = process.argv.slice(2);
const pick = key => argv.includes(key) ? argv[argv.indexOf(key)+1] : undefined;
const send = value => process.stdout.write(JSON.stringify({ok:true,value}));
(async () => {
  if (argv[0] === "doctor") return send({ok:true,version:"synthetic-node"});
  const fixture = JSON.parse(fs.readFileSync(path.join(__dirname,"node-fixture.json"),"utf8"));
  const opts = JSON.parse(pick("--args") || "{}");
  const source = fs.readFileSync(pick("--file"),"utf8");
  if (fixture.drift) fs.writeFileSync(path.join(pick("--dir"),"local.ecfg"),"changed");
  const side = {version:"2.0.0",projectId:"synthetic",components:{one:{
    props:{"Unique ID":"unit","Designator":"J7"},pinInfoMap:{"01":{number:"01",net:"N1"}}
  }}};
  const net = {getNetlistFile:async () => ({text:async () => JSON.stringify(side)})};
  const drc = {check:async (_,__,issues) => issues ? [] : true};
  const shape = {getSource:() => fixture.path};
  const fills = fixture.sparse ? Array(2) : fixture.fills;
  if (Array.isArray(fills) && fixture.withGeometry) {
    for (const row of fills) row.path = shape;
  }
  const pour = {
    getState_PrimitiveId:() => "ground",
    getState_Net:() => "GND",
    getState_Layer:() => 2,
    getState_ComplexPolygon:() => shape,
    getCopperRegion:async () => ({
      getState_PourPrimitiveId:() => "ground",getState_PourFills:() => fills,
    }),
  };
  const eda = {
    dmt_EditorControl:{openDocument:async id => id, activateDocument:async () => true,
                       waitForDocumentReady:async () => true},
    sch_Document:{waitForAllDocsConsistent:async () => ({ok:true})},
    sch_ManufactureData:net, pcb_ManufactureData:net, sch_Drc:drc, pcb_Drc:drc,
    pcb_Document:{getCalculatingRatlineStatus:async () => "active",
                  getRatlines:async () => ({items:[],hasMore:false,total:0})},
    pcb_PrimitiveComponent:{getAll:async () => []},
    pcb_PrimitivePour:{getAll:async (...filters) => {
      if (!opts.ground || JSON.stringify(filters) !== JSON.stringify(opts.ground_geometry ? [] : ["GND",2])) {
        throw Error("unexpected native selection");
      }
      return fixture.sparsePours ? Array(1) : fixture.arrayLikePours ? {length:1,0:pour} : [pour];
    }},
  };
  const body = new (Object.getPrototypeOf(async function(){}).constructor)(
    "eda","pagesOf","pcbsOf","__args",source);
  send(await body(eda,async () => [{uuid:"sheet"}],async () => [{uuid:"board"}],opts));
})().catch(error => {process.stderr.write(String(error)); process.exitCode=1;});
"""


@skipUnless(_NODE, "需要 Node.js 才能运行隔离的合成导出 API")
class NativeCollectionCoverage(TestCase):
    def setUp(self):
        self.fixture = snapshot_cases.ExportSnapshotTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        (self.fixture.scripts / "eda.js").write_text(_NODE_CLIENT, encoding="utf-8")

    def args(self, opts, data):
        (self.fixture.scripts / "node-fixture.json").write_text(json.dumps(data), encoding="utf-8")
        args = self.fixture.options(opts)
        args.node = _NODE
        return args

    def rejected(self, opts, data, reason):
        with patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaisesRegex((RuntimeError, ValueError), reason):
                cli.export(self.args(opts, data))
            seal.assert_not_called()
        self.assertFalse(self.fixture.out.exists())
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)

    def test_malformed_native_collections_are_not_positive_count_evidence(self):
        for data in (dict(fills="not-an-array"), dict(fills={"length": 3}), dict(fills=[None]),
                     dict(fills=[1]), dict(fills=[[]]), dict(sparse=True),
                     dict(arrayLikePours=True, fills=[{}]), dict(sparsePours=True, fills=[{}])):
            with self.subTest(data=data):
                self.rejected(COUNT, data, "客户端导出失败")

    def test_valid_count_unrequested_and_geometry_remain_distinct(self):
        opts = COUNT | {"ground_geometry": True}
        data = dict(fills=[{}, {}])
        got = cli.export(self.args(COUNT, data))
        payload = json.loads(self.fixture.out.read_bytes())["value"]
        self.assertEqual((got["ground_fills"], payload["groundFills"]), (2, 2))
        self.assertNotIn("groundGeometry", payload)
        self.fixture.out.unlink()
        self.rejected(opts, data, "客户端导出失败")

        got = cli.export(self.args({"drc": True}, dict(fills="not-an-array")))
        self.assertNotIn("ground_fills", got)
        self.assertNotIn("groundFills", json.loads(self.fixture.out.read_bytes())["value"])
        self.fixture.out.unlink()
        paths = [["R", 1.25, 20.5, 11, 10, 0, 0], [2.125, 9, "ARC", 180, 4.5, 9]]
        items = [dict(id="raw-stroke", fill=False, lineWidth=0.125)]
        got = cli.export(self.args(opts, dict(fills=items, withGeometry=True, path=paths)))
        _, _, seal = nets.decode(self.fixture.out.read_bytes())
        value = json.loads(self.fixture.out.read_bytes())["value"]
        self.assertEqual((got["ground_fills"], seal["editor"]), (1, "synthetic-node"))
        self.assertEqual(value["groundGeometry"]["boundary"], paths)
        self.assertEqual(value["groundGeometry"]["fills"],
                         [dict(id="raw-stroke", fill=False, strokeWidth=0.125, path=paths)])

    def test_native_collection_check_does_not_mask_changed_reopened_bytes(self):
        self.rejected(COUNT, dict(fills="not-an-array", drift=True), r"重开副本已变化.*\.ecfg")
