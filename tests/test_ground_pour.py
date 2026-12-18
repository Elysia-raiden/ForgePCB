"""用 Node 执行原生生成脚本；合成 API 记录实际调用，不连接 EDA。"""
import json
from pathlib import Path
import shutil
import subprocess
from unittest import TestCase, skipUnless


_NODE = shutil.which("node")
_SCRIPT = Path(__file__).resolve().parents[1] / "forgepcb" / "ground-pour.js"
_HARNESS = r"""
const fs = require("node:fs");
const source = fs.readFileSync(process.argv[1], "utf8");
const scenario = JSON.parse(process.argv[2]);
const calls = [];
const trace = (name, args) => calls.push([name, args]);

const inherited = Array(1);
Object.setPrototypeOf(inherited, {0: {}});
const collection = {
  empty: [],
  one: [Object.create(null)],
  several: [{}, {editorField: {}}],
  text: "abc",
  emptyText: "",
  arrayLike: {length: 1, 0: {}},
  emptyArrayLike: {length: 0},
  sparse: Array(2),
  inherited,
  nullRecord: [{}, null],
  number: [1],
  nested: [[]],
  absent: undefined,
};
const fills = collection[scenario.fills ?? "several"];
let reads = 0;
const border = {rebuildCopperRegion: async (...args) => {
  trace("rebuild", args);
  if (scenario.fail === "rebuild") return null;
  return {getState_PourFills: (...args) => {
    trace("read", args);
    if (scenario.fail === "read" || ++reads !== 1) throw Error("读取失败");
    return fills;
  }};
}};
const eda = {
  dmt_EditorControl: {
    openDocument: async id => id,
    activateDocument: async () => true,
    waitForDocumentReady: async () => true,
  },
  pcb_PrimitivePour: {
    getAll: async (...args) => {
      trace("getAll", args);
      if (scenario.fail === "getAll") throw Error("枚举失败");
      return collection[scenario.pours ?? "empty"];
    },
    create: async (...args) => {
      trace("create", args);
      return scenario.fail === "create" ? null : border;
    },
  },
  pcb_MathPolygon: {createPolygon: (...args) => {
    trace("polygon", args);
    return "synthetic-polygon";
  }},
  pcb_Document: {save: async (...args) => {
    trace("save", args);
    if (scenario.fail === "saveThrow") throw Error("保存异常");
    if (scenario.changeOnSave) fills.length = 0;
    return scenario.fail !== "save";
  }},
};
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const run = new AsyncFunction("eda", "pcbsOf", "__args", source);
(async () => {
  let observed;
  try {
    observed = {value: await run(eda, async () => [{uuid: "synthetic-board"}], scenario.args)};
  } catch (error) {
    observed = {error: error.message};
  }
  process.stdout.write(JSON.stringify({...observed, calls}));
})();
"""
_BEFORE_READ = ["getAll", "polygon", "create", "rebuild"]
_VALIDATED = _BEFORE_READ + ["read"]


@skipUnless(_NODE, "需要 Node.js 才能运行隔离的合成覆铜 API")
class GroundPourScriptTests(TestCase):
    def observe(self, **scenario):
        args = {"width": 150, "height": 120, "groundMarginMil": 18}
        result = subprocess.run(
            [_NODE, "-e", _HARNESS, str(_SCRIPT), json.dumps(dict(scenario, args=args))],
            text=True, encoding="utf-8", capture_output=True, check=True, timeout=10,
        )
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def rejected(self, calls, reason, **scenario):
        result = self.observe(**scenario)
        self.assertEqual([name for name, _ in result.pop("calls")], calls)
        self.assertEqual(set(result), {"error"})
        self.assertIn(reason, result["error"])

    def test_existing_pours_must_be_a_real_empty_array_before_any_creation(self):
        for case in ("text", "emptyText", "arrayLike", "emptyArrayLike", "absent"):
            with self.subTest(case=case):
                self.rejected(["getAll"], "已有覆铜记录数组", pours=case)
        for case in ("one", "sparse", "nullRecord"):
            with self.subTest(case=case):
                self.rejected(["getAll"], "不能覆盖已有覆铜", pours=case)
        self.rejected(["getAll"], "枚举失败", fail="getAll")

    def test_invalid_native_fills_do_not_save(self):
        for case, message in (
                ("text", "记录数组"), ("arrayLike", "记录数组"),
                ("sparse", "空位"), ("inherited", "空位"),
                ("nullRecord", "非记录"), ("number", "非记录"), ("nested", "非记录"),
                ("empty", "未生成实铜"), ("absent", "记录数组")):
            with self.subTest(case=case):
                self.rejected(_VALIDATED, message, fills=case)

    def test_generation_and_native_save_failures_never_produce_a_count(self):
        for fail, calls, reason in (
                ("create", _BEFORE_READ[:-1], "未创建"),
                ("rebuild", _BEFORE_READ, "未生成实铜"),
                ("read", _VALIDATED, "读取失败"),
                ("save", _VALIDATED + ["save"], "保存失败"),
                ("saveThrow", _VALIDATED + ["save"], "保存异常")):
            with self.subTest(fail=fail):
                self.rejected(calls, reason, fail=fail)

    def test_saves_only_once_and_counts_the_validated_read_not_post_save_state(self):
        # 保存后的列表变化不能改变此前已核验的计数，也不应触发第二次读取。
        for fills, count, change in (("one", 1, False), ("several", 2, True)):
            with self.subTest(fills=fills):
                self.assertEqual(self.observe(fills=fills, changeOnSave=change), {
                    "value": {"fills": count},
                    "calls": [
                        ["getAll", []],
                        ["polygon", [["R", 18, 102, 114, 84, 0, 0]]],
                        ["create", ["GND", 2, "synthetic-polygon", "solid", False, "GND", 1, 10, False]],
                        ["rebuild", []], ["read", []], ["save", []],
                    ],
                })
