"""在实际 Node 中运行三个原生脚本；只注入合成 EDA API。"""
import json
from pathlib import Path
import shutil
import subprocess
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import __main__ as cli, nets

import test_export_snapshot as snapshot_cases


_NODE = shutil.which("node")
_SCRIPTS = Path(__file__).resolve().parents[1] / "forgepcb"
_BOARD_ARG = {"width": 160, "height": 120, "groundMarginMil": 22}
_PAGE_IDS = ["legacy-Sch:1", "legacy-Sch:2"]
_BOARD_ID = "legacy-Pcb:1"
_BOARD_SCRIPTS = ("ground-pour.js", "fabrication.js")
_ALL = (*_BOARD_SCRIPTS, "export-nets.js")
_MANUFACTURE = ["gerber", "positions", "bom", "ipc"]
_HARNESS = r"""
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const take = name => args.includes(name) ? args[args.indexOf(name)+1] : undefined;
const report = value => process.stdout.write(JSON.stringify({ok:true,value}));
if (args[0] === "doctor") {
  report({ok:true,version:"synthetic-native-handshake"});
} else (async () => {
  const fixture = JSON.parse(fs.readFileSync(path.join(__dirname,"scenario.json"),"utf8"));
  const source = fs.readFileSync(take("--file"),"utf8");
  const opts = JSON.parse(take("--args") || "{}");
  const calls = [];
  const call = (name, arg) => calls.push(arg === undefined ? [name] : [name,arg]);
  const sheet = uuid => ({name:"same display name",uuid});
  const doc = "legacy-Pcb:1";
  const catalog = (kind, ids) => {
    const rows = ids.map(sheet);
    const last = rows.length-1;
    switch (kind) {
      case "empty": return [];
      case "arrayLike": return {...rows,length:rows.length};
      case "noOwnIndex": {
        const inherited = Object.create(Array.prototype);
        inherited[last] = rows[last];
        delete rows[last];
        Object.setPrototypeOf(rows,inherited);
        break;
      }
      case "noIndex": delete rows[last]; break;
      case "badRow": rows[last] = false; break;
      case "missingId": delete rows[last].uuid; break;
      case "blankId": rows[last].uuid = "   "; break;
      case "numberId": rows[last].uuid = 5; break;
      case "inheritedId": {
        Object.setPrototypeOf(rows[last], {uuid:rows[last].uuid});
        delete rows[last].uuid;
        break;
      }
      case "duplicate": rows[last].uuid = ids[0]; break;
      case "aliasBoard": rows[last].uuid = doc; break;
      case "another": rows.push(sheet("different board")); break;
    }
    return rows;
  };
  const sheets = catalog(fixture.pages, ["legacy-Sch:1", "legacy-Sch:2"]);
  const boards = catalog(fixture.boards, [doc]);
  const response = (name, ordinary, uuid) => {
    if (fixture.stage !== name || (fixture.at && fixture.at !== uuid)) return ordinary;
    if (fixture.noReply) return undefined;
    if (fixture.thrown) throw Error("synthetic reply exception");
    return fixture.response;
  };

  const schSide = {version:"2.0.0",projectId:"synthetic",components:{one:{
    props:{"Unique ID":"unit","Designator":"J7"},pinInfoMap:{"01":{number:"01",net:"N1"}}
  }}};
  const net = name => async () => {
    call(name);
    return {text:async () => JSON.stringify(schSide)};
  };
  // 返回句柄不等于 UUID 的正常新调用，以及沿用 UUID 字符串的旧调用。
  const handle = uuid => fixture.legacyTabs ? uuid : "tab.for/" + uuid;
  let docUuid;
  const file = name => async () => {
    call(name);
    return {size:3, arrayBuffer:async () => Uint8Array.from([3, 4, 5]).buffer};
  };
  const eda = {
    dmt_EditorControl:{
      openDocument:async uuid => {
        call("open",uuid);
        docUuid = uuid;
        if (fixture.mutateAfterFirstOpen && uuid === "legacy-Sch:1") {
          sheets[1].uuid = "modified sheet after selection";
          boards[0].uuid = "modified board after selection";
        }
        return response("open",handle(uuid),uuid);
      },
      activateDocument:async tab => {
        call("activate",tab);
        return response("activate",true,docUuid);
      },
      waitForDocumentReady:async tab => {
        call("ready",tab);
        return response("ready",true,docUuid);
      },
    },
    sch_Document:{waitForAllDocsConsistent:async () => {
      call("consistent");
      const result = fixture.legacyTabs ? {ok:true}
        : {ok:true,timeout:false,startTime:10,endTime:11};
      return response("consistent",result);
    }},
    sch_ManufactureData:{getNetlistFile:net("sch-netlist")},
    pcb_ManufactureData:{getNetlistFile:net("pcb-netlist"), getGerberFile:file("gerber"),
      getPickAndPlaceFile:file("positions"), getBomFile:file("bom"), getIpcD356AFile:file("ipc")},
    pcb_PrimitivePour:{
      getAll:async () => {call("getAll"); return [];},
      create:async () => {
        call("create");
        return {rebuildCopperRegion:async () => {
          call("rebuild");
          return {getState_PourFills:() => {call("fills"); return [{}];}};
        }};
      },
    },
    pcb_MathPolygon:{createPolygon:points => {call("polygon",points); return {};}},
    pcb_Document:{save:async () => {call("save"); return response("save",true);}},
  };
  const body = new (Object.getPrototypeOf(async function(){}).constructor)(
    "eda","pagesOf","pcbsOf","__args",source);
  try {
    report(await body(eda,async () => {call("pages"); return sheets;},
                          async () => {call("boards"); return boards;},opts));
  } catch (error) {
    process.stderr.write(error.message);
    process.exitCode = 1;
  } finally {
    fs.writeFileSync(path.join(__dirname,"calls.json"), JSON.stringify(calls));
  }
})().catch(error => {process.stderr.write(String(error)); process.exitCode=2;});
"""


@skipUnless(_NODE, "需要 Node.js 才能运行隔离的合成文档握手")
class NativeHandshakeTests(TestCase):
    def setUp(self):
        self.work = snapshot_cases.ExportSnapshotTests()
        self.work.setUp()
        self.addCleanup(self.work.doCleanups)
        self.client = self.work.scripts / "eda.js"
        self.client.write_text(_HARNESS, encoding="utf-8")

    def configure(self, **scenario):
        (self.work.scripts / "scenario.json").write_text(json.dumps(scenario), encoding="utf-8")
        (self.work.scripts / "calls.json").unlink(missing_ok=True)

    def calls(self):
        return json.loads((self.work.scripts / "calls.json").read_bytes())

    def observe(self, script, **scenario):
        self.configure(**scenario)
        return subprocess.run(
            [_NODE, str(self.client), "run", "--file", str(_SCRIPTS / script),
             "--args", json.dumps(_BOARD_ARG if script == _BOARD_SCRIPTS[0] else {})],
            capture_output=True, encoding="utf-8", timeout=10,
        )

    def reject(self, script, calls, reason, **scenario):
        result = self.observe(script, **scenario)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn(reason, result.stderr)
        self.assertEqual([row[0] for row in self.calls()], calls)

    def test_all_scripts_refuse_non_authoritative_single_board_before_open(self):
        for script in _ALL:
            for boards in ("arrayLike", "noOwnIndex", "noIndex", "badRow", "missingId",
                           "blankId", "numberId", "inheritedId", "empty", "another"):
                with self.subTest(script=script, boards=boards):
                    enumerated = ["pages", "boards"] if script == "export-nets.js" else ["boards"]
                    self.reject(script, enumerated, "准备", boards=boards)

    def test_even_later_schematic_entries_are_checked_before_the_first_open(self):
        for pages in ("arrayLike", "noOwnIndex", "noIndex", "missingId", "blankId", "numberId",
                      "inheritedId", "empty", "duplicate", "aliasBoard"):
            with self.subTest(pages=pages):
                self.reject("export-nets.js", ["pages", "boards"], "准备", pages=pages)

    def test_open_requires_a_tab_id_activate_and_ready_require_explicit_true(self):
        stages = (
            ("open", ["open"], "标签 ID", (True, 1, {}, "", "   ", None)),
            ("activate", ["open", "activate"], "激活", ("false", 1, {}, False, None)),
            ("ready", ["open", "activate", "ready"], "就绪", ("false", 1, {}, False, None)),
        )
        for script in _ALL:
            enumerated = ["pages", "boards"] if script == "export-nets.js" else ["boards"]
            for stage, calls, reason, replies in stages:
                for response in replies:
                    with self.subTest(script=script, stage=stage, response=response):
                        self.reject(script, enumerated + calls, reason, stage=stage, response=response)
            self.reject(script, enumerated + ["open"], "标签 ID", stage="open", noReply=True)

    def test_explicit_save_failures_and_unknown_replies_never_report_count_or_retry(self):
        calls = ["boards", "open", "activate", "ready", "getAll", "polygon", "create", "rebuild",
                 "fills", "save"]
        for reply in ("false", 1, "true", {}, None):
            with self.subTest(reply=reply):
                self.reject("ground-pour.js", calls, "未确认保存结果", stage="save", response=reply)
        self.reject("ground-pour.js", calls, "保存失败", stage="save", response=False)
        self.reject("ground-pour.js", calls, "未确认保存结果", stage="save", noReply=True)
        self.reject("ground-pour.js", calls, "保存异常", stage="save", thrown=True)

    def test_legacy_and_normal_opaque_handles_and_fixed_targets_reach_the_correct_consumers(self):
        for legacy in (True, False):
            tab = (lambda uuid: uuid) if legacy else (lambda uuid: "tab.for/" + uuid)

            def handshake(uuid):
                return [["open", uuid], ["activate", tab(uuid)], ["ready", tab(uuid)]]

            for script in _ALL:
                with self.subTest(legacy=legacy, script=script):
                    result = self.observe(script, legacyTabs=legacy, mutateAfterFirstOpen=True)
                    self.assertEqual((result.returncode, result.stderr), (0, ""))
                    value = json.loads(result.stdout)["value"]
                    calls = self.calls()
                    if script == "ground-pour.js":
                        self.assertEqual(value, {"fills": 1})
                        self.assertEqual(calls[:4], [["boards"], *handshake(_BOARD_ID)])
                        self.assertEqual([x[0] for x in calls[4:]],
                                         ["getAll", "polygon", "create", "rebuild", "fills", "save"])
                    elif script == "fabrication.js":
                        self.assertEqual(value, {name: {"size": 3, "data": "AwQF"}
                                                 for name in _MANUFACTURE})
                        self.assertEqual(calls, [["boards"], *handshake(_BOARD_ID),
                                                 *([name] for name in _MANUFACTURE)])
                    else:
                        sch, pcb = value.pop("sch"), value.pop("pcb")
                        self.assertEqual((sch, value), (pcb, {}))
                        self.assertEqual(calls, [["pages"], ["boards"],
                                                 *handshake(_PAGE_IDS[0]), *handshake(_PAGE_IDS[1]),
                                                 ["consistent"], ["sch-netlist"],
                                                 *handshake(_BOARD_ID), ["pcb-netlist"]])

    def test_schematic_consistency_is_a_structured_positive_confirmation_not_truthiness(self):
        calls = ["pages", "boards", "open", "activate", "ready", "open", "activate", "ready", "consistent"]
        for response in (True, None, [], {"ok": "false"}, {"ok": 1}, {"ok": False}, {"timeout": False}):
            with self.subTest(response=response):
                self.reject("export-nets.js", calls, "一致性未确认", stage="consistent", response=response)
        self.reject("export-nets.js", calls, "同步超时", stage="consistent",
                    response={"ok": False, "timeout": True})

    def test_late_board_handshake_error_keeps_schematic_read_but_prevents_seal(self):
        args = self.work.options({})
        args.node = _NODE
        self.configure(stage="ready", at=_BOARD_ID, response="false")
        with patch.object(nets, "seal", wraps=nets.seal) as seal:
            with self.assertRaisesRegex(RuntimeError, "客户端导出失败"):
                cli.export(args)
            seal.assert_not_called()
        self.assertEqual([row[0] for row in self.calls()], [
            "pages", "boards", "open", "activate", "ready", "open", "activate", "ready",
            "consistent", "sch-netlist", "open", "activate", "ready",
        ])
        self.assertFalse(self.work.out.exists())
        self.assertEqual(self.work.bytes_at(self.work.root), self.work.unchanged)
        self.configure(legacyTabs=True)
        result = cli.export(args)
        self.assertEqual(result["connectivity"], "PASS")
        self.assertEqual(nets.decode(self.work.out.read_bytes())[2]["fingerprint"], self.work.fingerprint)
