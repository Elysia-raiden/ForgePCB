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
        self.fixture.ground_original(owner="G-raw", boundary=observed["boundary"], fills=observed["fills"])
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

    def test_equal_count_with_wrong_face_member_is_refused_before_seal(self):
        opts = COUNT | {"ground_geometry": True}
        boundary = ["R", 22, 50, 48, 28, 0, 0]
        bottom = dict(id="bottom-solid", fill=True, strokeWidth=0,
                      path=["R", 25, 45, 30, 20, 0, 0])
        other_face = dict(id="top-solid", fill=True, strokeWidth=0,
                          path=["R", 10, 40, 20, 10, 0, 0])
        self.fixture.ground_original(boundary=boundary, fills=[bottom])

        def observe(value, row):
            value["groundGeometry"]["fills"] = [row]

        self.rejected(opts, lambda v: observe(v, other_face), "raw.fills[0].id")
        self.rejected(opts, lambda v: observe(v, bottom | {"path": other_face["path"]}), "raw.fills[0].path")
        board = self.fixture.native["boards/pcb.epcb2"]
        wrong_role = board.replace(b'"layerType": "BOTTOM"', b'"layerType": "SIGNAL"')
        self.assertNotEqual(board, wrong_role)
        self.fixture.native["boards/pcb.epcb2"] = wrong_role
        self.fixture.write(self.fixture.root, "boards/pcb.epcb2", wrong_role)
        self.fixture.unchanged = self.fixture.bytes_at(self.fixture.root)
        self.rejected(opts, lambda v: observe(v, bottom), "saved.layers")
        self.fixture.ground_original(boundary=boundary, fills=[bottom])
        report, raw = self.exported(opts, lambda v: observe(v, bottom))
        self.assertEqual((report["status"], raw["groundGeometry"]["fills"]), ("PASS", [bottom]))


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
    props:{"Unique ID":"unit","Designator":"J7"},pinInfoMap:{
      "01":{number:"01",net:fixture.endpointNet ?? "N1"}}
  }}};
  if (fixture.endpointNet !== undefined) side.components.one.pinInfoMap["1"] = {number:"1",net:"GND"};
  const trace = event => {
    if (fixture.rawNetlists) fs.appendFileSync(path.join(__dirname,"netlist-calls.log"),event+"\n");
  };
  const net = (observed, side) => ({getNetlistFile:async () => {
    trace(side+" file");
    return {text:async () => {
      trace(side+" text");
      if (fixture.textError === side) throw Error("private synthetic read path");
      return fixture.rawNetlists && Object.prototype.hasOwnProperty.call(fixture.rawNetlists, side)
        ? fixture.rawNetlists[side] : JSON.stringify(observed);
    }};
  }});
  const other = JSON.parse(JSON.stringify(side));
  if (fixture.connectionFail) other.components.one.pinInfoMap["01"].net = "N2";
  if (fixture.pcbPinNumber) other.components.one.pinInfoMap["01"].number = fixture.pcbPinNumber;
  const drc = bad => ({check:async (_,__,issues) => issues ? [] : !bad});
  function mutateFills(stage) {
    if (fixture.changeAt !== stage) return;
    const changedPath = {getSource:() => ["R", 10, 20, 30, 40, 0, 0]};
    const replacement = {id:"alternate",fill:false,lineWidth:0.75,path:changedPath};
    switch (fixture.change) {
      case "append": fills.push(replacement); break;
      case "delete": fills.pop(); break;
      case "replace": fills[1] = replacement; break;
      case "inherited": {
        const prototype = Object.create(Array.prototype);
        prototype[1] = replacement;
        delete fills[1];
        Object.setPrototypeOf(fills, prototype);
        break;
      }
      case "reorder": fills.reverse(); break;
      case "id": fills[1].id = replacement.id; break;
      case "fill": fills[1].fill = !fills[1].fill; break;
      case "width": fills[1].lineWidth = replacement.lineWidth; break;
      case "path": Object.defineProperty(fills[1], "path", {value:changedPath}); break;
      case "method": polygons[1].getSource = changedPath.getSource; break;
    }
  }
  const shapeFor = (key, raw) => {
    if (fixture.hole?.key === key) {
      const indices = fixture.hole.at;
      let array = raw;
      for (const index of indices.slice(0, -1)) array = array[index];
      const i = indices.at(-1);
      const missing = array[i];
      delete array[i];
      if (fixture.hole.inherit) {
        // 仅该原生数组的局部原型，正常原型和其他数组不变。
        const local = Object.create(Object.getPrototypeOf(array));
        Object.defineProperty(local, i, {value:missing});
        Object.setPrototypeOf(array, local);
      }
    }
    let reads = 0;
    return {getSource:() => {
      if (fixture.noGeometry || ++reads !== 1) throw Error("unexpected geometry read");
      mutateFills(key);
      if (fixture.changeEarlier && key === "fills[1]") {
        // 仍是语法合法的路径，更能区分取值瞬间的观测与序列化时的内容。
        fixture.boundary[3] = 402.5;
        fixture.paths[0][1][4] = 702.25;
      }
      return raw;
    }};
  };
  const shape = shapeFor("boundary", fixture.boundary ?? fixture.path);
  const fills = fixture.sparse ? Array(2) : fixture.fills;
  const polygons = [];
  if (Array.isArray(fills) && fixture.withGeometry) {
    for (let i = 0; i < fills.length; i++) {
      const path = shapeFor("fills["+i+"]", fixture.paths?.[i] ?? fixture.path);
      polygons.push(path);
      if (fixture.noGeometry) {
        for (const key of ["id","fill","lineWidth"]) {
          Object.defineProperty(fills[i], key, {get:() => {throw Error("unexpected fill field read");}});
        }
      }
      if (fixture.dataSecondPath && i === 1) {
        fills[i].path = path;
        continue;
      }
      let pathReads = 0;
      Object.defineProperty(fills[i], "path", {configurable:true, get:() => {
        if (fixture.noGeometry || ++pathReads !== 1) throw Error("unexpected fill path read");
        mutateFills("path["+i+"]");
        return fixture.freshWrapper ? {...path} : path;
      }});
    }
  }
  let collectionReads = 0;
  const pour = {
    getState_PrimitiveId:() => "ground",
    getState_Net:() => fixture.pourNet ?? "GND",
    getState_Layer:() => 2,
    getState_ComplexPolygon:() => {
      if (fixture.noGeometry) throw Error("unexpected boundary read");
      return shape;
    },
    getCopperRegion:async () => ({
      getState_PourPrimitiveId:() => "ground", getState_PourFills:() => {
        if (++collectionReads !== 1) throw Error("unexpected second collection read");
        return fills;
      },
    }),
  };
  const eda = {
    dmt_EditorControl:{openDocument:async id => id, activateDocument:async () => true,
                       waitForDocumentReady:async () => true},
    sch_Document:{waitForAllDocsConsistent:async () => ({ok:true})},
    sch_ManufactureData:net(side, "sch"), pcb_ManufactureData:net(other, "pcb"),
    sch_Drc:drc(false), pcb_Drc:drc(fixture.drcFail),
    pcb_Document:{getCalculatingRatlineStatus:async () => "active",
                  getRatlines:async () => ({items:[],hasMore:false,total:0})},
    pcb_PrimitiveComponent:{getAll:async () => {mutateFills("poses"); return [];}},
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
        data = dict(fills=items, withGeometry=True, path=paths)
        self.saved_node_original(data)
        got = cli.export(self.args(opts, data))
        _, _, seal = nets.decode(self.fixture.out.read_bytes())
        value = json.loads(self.fixture.out.read_bytes())["value"]
        self.assertEqual((got["ground_fills"], seal["editor"]), (1, "synthetic-node"))
        self.assertEqual(value["groundGeometry"]["boundary"], paths)
        self.assertEqual(value["groundGeometry"]["fills"],
                         [dict(id="raw-stroke", fill=False, strokeWidth=0.125, path=paths)])

    def test_native_collection_check_does_not_mask_changed_reopened_bytes(self):
        self.rejected(COUNT, dict(fills="not-an-array", drift=True), r"重开副本已变化.*\.ecfg")


    @staticmethod
    def observed_paths():
        return dict(withGeometry=True, boundary=["R", 1.5, 51, 71.25, 26, 15, 3],
                    paths=[
                        [["R", 2, 50, 69, 25, 15, 3],
                         [2.125, 9, "ARC", 180, 4.5, 9, "ARC", 180, 2.125, 9]],
                        [0.5, 20, "L", 18, 21.5, 22.25, 24, "ARC", -90, 35, 29],
                    ],
                    fills=[dict(id="native-raw-region", fill=True, lineWidth=0),
                           dict(id="native-raw-stroke", fill=False, lineWidth=0.125)])

    def saved_node_original(self, native):
        boundary = native.get("boundary", native.get("path"))
        paths = native.get("paths") or [native["path"]] * len(native["fills"])
        fills = [dict(id=o["id"], fill=o["fill"], strokeWidth=o["lineWidth"], path=path)
                 for o, path in zip(native["fills"], paths, strict=True)]
        self.fixture.ground_original(net=native.get("pourNet", "GND"), boundary=boundary, fills=fills)

    def export_paths(self, opts, data):
        if opts.get("ground_geometry"):
            self.saved_node_original(data)
        got = cli.export(self.args(opts, data))
        raw = self.fixture.out.read_bytes()
        _, _, proof = nets.decode(raw)
        native = json.loads(raw)["value"]
        self.assertEqual((got["ground_fills"], proof["fingerprint"], proof["editor"]),
                         (2, self.fixture.fingerprint, "synthetic-node"))
        self.assertEqual(self.fixture.bytes_at(self.fixture.root), self.fixture.unchanged)
        self.fixture.out.unlink()
        return raw, native, got

    def test_missing_own_slots_in_eda_paths_cannot_be_serialized_as_observed_geometry(self):
        opts = COUNT | {"ground_geometry": True}
        for key, indices in (("boundary", [3]), ("fills[0]", [0]), ("fills[0]", [1, 4])):
            for inherit in (False, True):
                with self.subTest(path=key, indices=indices, inherit=inherit):
                    data = self.observed_paths() | {"hole": dict(key=key, at=indices, inherit=inherit)}
                    self.rejected(opts, data, "客户端导出失败")

    def test_path_snapshot_keeps_earlier_source_bytes_when_later_getter_changes_them(self):
        opts = COUNT | {"ground_geometry": True}
        data = self.observed_paths()
        raw, native, got = self.export_paths(opts, data)
        self.assertEqual(got["status"], "PASS")
        self.assertEqual(native["groundGeometry"], dict(
            schema=1, pour_id="ground", parent_id="ground", net="GND", layer=2,
            boundary=data["boundary"],
            fills=[dict(id=row["id"], fill=row["fill"], strokeWidth=row["lineWidth"], path=path)
                   for row, path in zip(data["fills"], data["paths"])]))
        changed, _, _ = self.export_paths(opts, data | {"changeEarlier": True})
        self.assertEqual(changed, raw)

    def test_count_does_not_request_geometry_and_real_failures_keep_raw_paths(self):
        data = self.observed_paths() | {"noGeometry": True, "hole": {
            "key": "boundary", "at": [3], "inherit": True}}
        _, native, _ = self.export_paths(COUNT, data)
        self.assertNotIn("groundGeometry", native)

        opts = COUNT | {"ground_geometry": True}
        for key, field in (("drcFail", "native"), ("connectionFail", "connectivity")):
            with self.subTest(check=key):
                data = self.observed_paths() | {key: True}
                _, native, got = self.export_paths(opts, data)
                failure = got[field]["status"] if field == "native" else got[field]
                self.assertEqual((got["status"], failure), ("FAIL", "FAIL"))
                self.assertEqual(native["groundGeometry"]["boundary"], data["boundary"])
                self.assertEqual([row["path"] for row in native["groundGeometry"]["fills"]], data["paths"])

    def test_geometry_failure_does_not_mask_reopened_copy_drift(self):
        opts = COUNT | {"ground_geometry": True}
        data = self.observed_paths() | {"drift": True, "hole": {
            "key": "fills[0]", "at": [1, 4], "inherit": True}}
        self.rejected(opts, data, r"重开副本已变化.*\.ecfg")


    def test_geometry_never_seals_changed_members_or_order(self):
        opts = COUNT | {"ground_geometry": True}
        for at, changes in (
                ("boundary", ("append", "delete", "replace", "inherited", "reorder")),
                ("fills[0]", ("replace",)),
                ("poses", ("append", "delete", "reorder"))):
            for change in changes:
                with self.subTest(at=at, change=change):
                    data = self.observed_paths() | {"changeAt": at, "change": change}
                    self.rejected(opts, data, "客户端导出失败")

    def test_geometry_never_seals_changed_record_fields(self):
        opts = COUNT | {"ground_geometry": True}
        for at, changes in (("boundary", ("id", "fill", "width", "path", "method")),
                            ("path[0]", ("id", "path")),
                            ("fills[0]", ("path", "method")),
                            ("poses", ("id", "width"))):
            for change in changes:
                with self.subTest(at=at, change=change):
                    data = self.observed_paths() | {"changeAt": at, "change": change}
                    self.rejected(opts, data, "客户端导出失败")
        self.rejected(opts, self.observed_paths() | {
            "dataSecondPath": True, "changeAt": "path[0]", "change": "method"}, "客户端导出失败")

    def test_stable_accessor_may_return_a_fresh_wrapper_without_a_second_read(self):
        opts = COUNT | {"ground_geometry": True}
        data = self.observed_paths()
        raw, _, got = self.export_paths(opts, data)
        self.assertEqual(got["status"], "PASS")
        observed, _, _ = self.export_paths(opts, data | {"freshWrapper": True})
        self.assertEqual(observed, raw)

    def test_count_mode_pins_even_late_collection_changes_without_touching_geometry(self):
        data = self.observed_paths() | {"noGeometry": True}
        _, native, _ = self.export_paths(COUNT, data)
        self.assertNotIn("groundGeometry", native)
        for change in ("append", "delete", "replace", "inherited", "reorder"):
            with self.subTest(change=change):
                self.rejected(COUNT, data | {"changeAt": "poses", "change": change}, "客户端导出失败")


    def test_explicit_role_cannot_use_count_only_export(self):
        opts = COUNT | {"ground_target": dict(net="RTN_A", object_id="unit", pin="01")}
        with patch.object(cli, "run") as adapter, self.assertRaisesRegex(ValueError, "需要同版几何"):
            cli.export(self.args(opts, {}))
        adapter.assert_not_called()
        self.assertFalse(self.fixture.out.exists())

    def test_real_node_reopen_keeps_two_actual_names_and_rejects_wrong_unrewritten_net(self):
        for net in ("RTN_A", "GND_ISO"):
            opts = COUNT | {"ground_geometry": True, "ground_target": dict(net=net, object_id="unit", pin="01")}
            data = dict(fills=[dict(id="calibrated", fill=True, lineWidth=0)], withGeometry=True,
                        path=["R", 22, 50, 48, 28, 0, 0], endpointNet=net, pourNet=net)
            with self.subTest(net=net):
                self.saved_node_original(data)
                report = cli.export(self.args(opts, data))
                observed = json.loads(self.fixture.out.read_bytes())["value"]
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(observed["groundGeometry"]["net"], net)
                self.assertEqual(observed["pcb"]["components"]["one"]["pinInfoMap"]["1"]["net"], "GND")
                self.fixture.out.unlink()
                self.rejected(opts, data | {"pourNet": "GND"}, r"value\.groundGeometry\.net")
                self.rejected(opts, data | {"connectionFail": True}, "客户端导出失败")
                self.rejected(opts, data | {"pcbPinNumber": "1"}, "客户端导出失败")
